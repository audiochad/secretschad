use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use auth_chad_core::row::Table;
use auth_chad_core::sql::Sql;
use auth_chad_core::store::{Query, RawRow};
use auth_chad_core::{Prefix, Reader, Value};
use secrets_core::envelope::EnvKeyWrap;
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Device, Env, Id, IdKind, Project, Secret, User};
use secrets_core::keys::{EncryptionPublic, PublicKeys, VerifyingKey, XWingKey};
use secrets_core::log::SignedEntry;
use secrets_core::ports::UnixTime;
use secrets_core::record::{HASH_LEN, Record};
use secrets_core::wrap::Suite;
use secrets_server_app::{
    AuditAction, AuditEvent, AuditStore, Batch, Commit, Conflict, Health, KeyStore, Principal, Profile, ProfileStore,
    ProjectStore, StoreError, Wrap, WrapSlot,
};
use tokio::sync::{Mutex, MutexGuard};
use tokio_postgres::config::{Host, SslMode};
use tokio_postgres::error::SqlState;
use tokio_postgres::{Client, Config, NoTls, Row, Transaction};
use tokio_postgres_rustls::MakeRustlsConnect;

pub use tokio_postgres::Config as PostgresConfig;

const SCHEMA: &str = include_str!("schema.sql");
/// Versions 1 to 8 were drafts with their own account tables.
const VERSION: i32 = 103;
/// From version 100: the address of a profile.
const TO_101: &str = "ALTER TABLE profiles ADD COLUMN email TEXT;";
/// From version 101: the envelopes of user devices are authchad's. Those devices are approved again.
const TO_102: &str = "DROP TABLE device_envelopes;";
/// From version 102: X-Wing keys (`key || binding`), and the suite of each wrap. Every earlier wrap is `x25519`.
const TO_103: &str = "ALTER TABLE public_keys ADD COLUMN xwing BYTEA; ALTER TABLE wraps ADD COLUMN suite TEXT NOT NULL DEFAULT 'x25519';";
const MIGRATION_LOCK: i64 = 0x7365_6372_6574_7301;
const KIND_USER: i16 = 0;
const KIND_DEVICE: i16 = 1;

const LATEST: &str = "SELECT r.body FROM secrets s JOIN records r
    ON r.project = s.project AND r.env = s.env AND r.secret = s.secret AND r.version = s.version";

struct Inner {
    sql: Sql,
    clients: Vec<Mutex<Client>>,
    next: AtomicUsize,
}

#[derive(Clone)]
pub struct PostgresStore {
    inner: Arc<Inner>,
}

fn backend<E>(_: E) -> StoreError {
    StoreError::Backend
}

fn on_unique(conflict: Conflict) -> impl Fn(tokio_postgres::Error) -> StoreError {
    move |e| {
        if e.code() == Some(&SqlState::UNIQUE_VIOLATION) { StoreError::Conflict(conflict) } else { StoreError::Backend }
    }
}

fn valid_schema(name: &str) -> bool {
    let b = name.as_bytes();
    b.first().is_some_and(u8::is_ascii_lowercase)
        && b.len() <= 63
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn is_local(host: &Host) -> bool {
    match host {
        Host::Tcp(name) => name == "localhost" || name.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback()),
        #[cfg(unix)]
        Host::Unix(_) => true,
    }
}

fn effective_ssl_mode(config: &Config) -> SslMode {
    let local =
        config.get_hosts().iter().all(is_local) && config.get_hostaddrs().iter().all(std::net::IpAddr::is_loopback);
    match config.get_ssl_mode() {
        SslMode::Prefer if local => SslMode::Disable,
        SslMode::Prefer => SslMode::Require,
        explicit => explicit,
    }
}

/// The TLS provider of the connection to PostgreSQL. It offers the hybrid key exchange X25519MLKEM768 first, so that a
/// recorded connection (records, wraps, envelopes) stays secret against a future quantum computer. X25519 and the NIST
/// curves are the fallback for a server without it. The CLI uses the same order.
fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    let kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    Arc::new(rustls::crypto::CryptoProvider { kx_groups, ..default_provider() })
}

/// The provider is given explicitly: the process has no default provider, and other crates bring `ring` too.
fn tls_config() -> Result<rustls::ClientConfig, StoreError> {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let config = rustls::ClientConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .map_err(backend)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}

async fn open(config: &Config) -> Result<Client, StoreError> {
    if config.get_ssl_mode() == SslMode::Disable {
        let (client, connection) = config.connect(NoTls).await.map_err(backend)?;
        tokio::spawn(async move { connection.await.is_ok() });
        Ok(client)
    } else {
        let (client, connection) = config.connect(MakeRustlsConnect::new(tls_config()?)).await.map_err(backend)?;
        tokio::spawn(async move { connection.await.is_ok() });
        Ok(client)
    }
}

async fn migrate(client: &mut Client, schema: &str) -> Result<(), StoreError> {
    let tx = client.transaction().await.map_err(backend)?;
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK]).await.map_err(backend)?;
    tx.batch_execute(&format!(
        "CREATE SCHEMA IF NOT EXISTS {schema}; SET LOCAL search_path TO {schema};
         CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);"
    ))
    .await
    .map_err(backend)?;
    let row = tx.query_opt("SELECT version FROM schema_version", &[]).await.map_err(backend)?;
    let version: i32 = row.map_or(Ok(0), |r| r.try_get(0)).map_err(backend)?;
    match version {
        0 => {
            tx.batch_execute(SCHEMA).await.map_err(backend)?;
            tx.execute("INSERT INTO schema_version (version) VALUES ($1)", &[&VERSION]).await.map_err(backend)?;
        }
        100..=102 => {
            let steps = [(100, TO_101), (101, TO_102), (102, TO_103)];
            for (_, sql) in steps.iter().filter(|(from, _)| *from >= version) {
                tx.batch_execute(sql).await.map_err(backend)?;
            }
            tx.execute("UPDATE schema_version SET version = $1", &[&VERSION]).await.map_err(backend)?;
        }
        VERSION => {}
        _ => return Err(StoreError::Backend),
    }
    tx.commit().await.map_err(backend)
}

impl PostgresStore {
    pub async fn connect(config: &Config, schema: &str, pool: usize) -> Result<Self, StoreError> {
        if !valid_schema(schema) {
            return Err(StoreError::Backend);
        }
        let sql = auth_chad_postgres::sql(schema, &Prefix::default()).map_err(backend)?;
        let mut config = config.clone();
        config.ssl_mode(effective_ssl_mode(&config));
        let mut clients = Vec::with_capacity(pool.max(1));
        for i in 0..pool.max(1) {
            let mut client = open(&config).await?;
            if i == 0 {
                migrate(&mut client, schema).await?;
                auth_chad_postgres::migrate(&mut client, &sql, &[]).await.map_err(backend)?;
            }
            client.batch_execute(&format!("SET search_path TO {schema}")).await.map_err(backend)?;
            clients.push(Mutex::new(client));
        }
        Ok(Self { inner: Arc::new(Inner { sql, clients, next: AtomicUsize::new(0) }) })
    }

    async fn client(&self) -> Result<MutexGuard<'_, Client>, StoreError> {
        let i = self.inner.next.fetch_add(1, Ordering::Relaxed) % self.inner.clients.len();
        Ok(self.inner.clients.get(i).ok_or(StoreError::Backend)?.lock().await)
    }
}

fn principal_parts(p: &Principal) -> (i16, &[u8]) {
    match p {
        Principal::User(u) => (KIND_USER, u.as_bytes()),
        Principal::Device(d) => (KIND_DEVICE, d.as_bytes()),
    }
}

fn array<const N: usize>(row: &Row, i: usize) -> Result<[u8; N], StoreError> {
    row.try_get::<_, &[u8]>(i).map_err(backend)?.try_into().map_err(backend)
}

fn id<K: IdKind>(row: &Row, i: usize) -> Result<Id<K>, StoreError> {
    array(row, i).map(Id::from_bytes)
}

fn principal(row: &Row, kind: usize, who: usize) -> Result<Principal, StoreError> {
    match row.try_get::<_, i16>(kind).map_err(backend)? {
        KIND_USER => id::<User>(row, who).map(Principal::User),
        KIND_DEVICE => id::<Device>(row, who).map(Principal::Device),
        _ => Err(StoreError::Backend),
    }
}

fn bodies<T: serde::de::DeserializeOwned>(rows: &[Row]) -> Result<Vec<T>, StoreError> {
    rows.iter().map(|r| serde_json::from_str(r.try_get::<_, &str>(0).map_err(backend)?).map_err(backend)).collect()
}

fn big(n: u64) -> Result<i64, StoreError> {
    i64::try_from(n).map_err(backend)
}

fn unsigned(n: i64) -> Result<u64, StoreError> {
    u64::try_from(n).map_err(backend)
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn ip_from(bytes: &[u8]) -> Result<IpAddr, StoreError> {
    match (<[u8; 4]>::try_from(bytes), <[u8; 16]>::try_from(bytes)) {
        (Ok(v4), _) => Ok(v4.into()),
        (_, Ok(v6)) => Ok(v6.into()),
        _ => Err(StoreError::Backend),
    }
}

async fn insert_audit(tx: &Transaction<'_>, events: &[AuditEvent]) -> Result<(), StoreError> {
    if events.is_empty() {
        return Ok(());
    }
    let insert = tx
        .prepare(
            "INSERT INTO audit (time, kind, actor, device, ip, action, project, env, secret, number)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .await
        .map_err(backend)?;
    for e in events {
        let (kind, actor) = e.actor.as_ref().map(principal_parts).unzip();
        let params: [&(dyn tokio_postgres::types::ToSql + Sync); 10] = [
            &big(e.time.0)?,
            &kind,
            &actor,
            &e.device.as_ref().map(|d| d.as_bytes().as_slice()),
            &e.ip.map(ip_bytes),
            &e.action.as_str(),
            &e.project.as_ref().map(|p| p.as_bytes().as_slice()),
            &e.env.as_ref().map(|v| v.as_bytes().as_slice()),
            &e.secret.as_ref().map(|s| s.as_bytes().as_slice()),
            &e.number.map(big).transpose()?,
        ];
        tx.execute(&insert, &params).await.map_err(backend)?;
    }
    Ok(())
}

async fn apply_access(tx: &Transaction<'_>, c: &Commit<'_>, project: &[u8]) -> Result<(), StoreError> {
    insert_audit(tx, c.audit).await?;
    if c.entries.is_empty() {
        for r in c.records {
            let env = r.body.env_id.as_bytes().as_slice();
            let sql = "SELECT 1 FROM rotation_required WHERE project = $1 AND env = $2";
            if tx.query_opt(sql, &[&project, &env]).await.map_err(backend)?.is_some() {
                return Err(StoreError::Conflict(Conflict::RotationRequired));
            }
        }
    }
    for env in c.rotated {
        let env = env.as_bytes().as_slice();
        tx.execute("DELETE FROM rotation_required WHERE project = $1 AND env = $2", &[&project, &env])
            .await
            .map_err(backend)?;
    }
    for change in c.access {
        let (kind, who) = principal_parts(&change.principal);
        let sql = if change.visible {
            "INSERT INTO project_access (project, kind, principal) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"
        } else {
            "DELETE FROM project_access WHERE project = $1 AND kind = $2 AND principal = $3"
        };
        tx.execute(sql, &[&project, &kind, &who]).await.map_err(backend)?;
    }
    Ok(())
}

/// A new identity key deletes the user's wraps (`rewrapped`), and a removal the slots that serve no one (`dropped`). Each re-wrap replaces the `x25519` wrap of its slot; a
/// slot without one fails the whole commit.
async fn replace_wraps(tx: &Transaction<'_>, c: &Commit<'_>) -> Result<(), StoreError> {
    let project = c.project.as_bytes().as_slice();
    if let Some(who) = &c.rewrapped {
        let (kind, recipient) = principal_parts(who);
        let sql = "DELETE FROM wraps WHERE project = $1 AND kind = $2 AND recipient = $3";
        tx.execute(sql, &[&project, &kind, &recipient]).await.map_err(backend)?;
    }
    for slot in c.dropped {
        let (kind, recipient) = principal_parts(&slot.recipient);
        let (env, epoch) = (slot.env.as_bytes().as_slice(), i64::from(slot.epoch));
        let sql = "DELETE FROM wraps WHERE project = $1 AND env = $2 AND epoch = $3 AND kind = $4 AND recipient = $5";
        tx.execute(sql, &[&project, &env, &epoch, &kind, &recipient]).await.map_err(backend)?;
    }
    let replace_wrap = tx
        .prepare(
            "UPDATE wraps SET sealed = $1, suite = $2
             WHERE project = $3 AND env = $4 AND epoch = $5 AND kind = $6 AND recipient = $7 AND suite = 'x25519'",
        )
        .await
        .map_err(backend)?;
    for w in c.replaced {
        let (kind, who) = principal_parts(&w.recipient);
        let (env, epoch, sealed, suite) =
            (w.env.as_bytes().as_slice(), i64::from(w.epoch), w.sealed.to_vec(), w.sealed.suite().as_str());
        let params: [&(dyn tokio_postgres::types::ToSql + Sync); 7] =
            [&sealed, &suite, &project, &env, &epoch, &kind, &who];
        if tx.execute(&replace_wrap, &params).await.map_err(backend)? != 1 {
            return Err(StoreError::Conflict(Conflict::State));
        }
    }
    Ok(())
}

async fn apply(tx: &Transaction<'_>, c: &Commit<'_>, entries: &[String], records: &[String]) -> Result<(), StoreError> {
    let conflict = |k| Err(StoreError::Conflict(k));
    let project = c.project.as_bytes().as_slice();
    let row = tx.query_opt("SELECT head FROM projects WHERE id = $1 FOR UPDATE", &[&project]).await.map_err(backend)?;
    let head = row.as_ref().map_or(Ok(0), |r| r.try_get::<_, i64>(0)).map_err(backend)?;
    if unsigned(head)? != c.expected_seq {
        return conflict(Conflict::Head);
    }
    if !c.entries.is_empty() {
        let new_head = big(c.expected_seq + c.entries.len() as u64)?;
        if row.is_some() {
            tx.execute("UPDATE projects SET head = $2 WHERE id = $1", &[&project, &new_head]).await.map_err(backend)?;
        } else {
            tx.execute("INSERT INTO projects (id, head) VALUES ($1, $2)", &[&project, &new_head])
                .await
                .map_err(on_unique(Conflict::Head))?;
        }
        let insert =
            tx.prepare("INSERT INTO log_entries (project, seq, body) VALUES ($1, $2, $3)").await.map_err(backend)?;
        for (i, (e, body)) in c.entries.iter().zip(entries).enumerate() {
            if e.entry.project_id != *c.project || e.entry.seq != c.expected_seq + 1 + i as u64 {
                return conflict(Conflict::Head);
            }
            tx.execute(&insert, &[&project, &big(e.entry.seq)?, body]).await.map_err(on_unique(Conflict::Head))?;
        }
    }
    replace_wraps(tx, c).await?;
    let insert_wrap = tx
        .prepare(
            "INSERT INTO wraps (project, env, epoch, kind, recipient, sealed, suite) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .await
        .map_err(backend)?;
    for w in c.wraps {
        let (kind, who) = principal_parts(&w.recipient);
        let (env, epoch, sealed, suite) =
            (w.env.as_bytes().as_slice(), i64::from(w.epoch), w.sealed.to_vec(), w.sealed.suite().as_str());
        let params: [&(dyn tokio_postgres::types::ToSql + Sync); 7] =
            [&project, &env, &epoch, &kind, &who, &sealed, &suite];
        tx.execute(&insert_wrap, &params).await.map_err(on_unique(Conflict::Duplicate))?;
    }
    let current = tx
        .prepare("SELECT version FROM secrets WHERE project = $1 AND env = $2 AND secret = $3 FOR UPDATE")
        .await
        .map_err(backend)?;
    let clear = tx
        .prepare("UPDATE secrets SET name_hmac = NULL WHERE project = $1 AND env = $2 AND secret = $3")
        .await
        .map_err(backend)?;
    let insert_record = tx
        .prepare("INSERT INTO records (project, env, secret, version, body) VALUES ($1, $2, $3, $4, $5)")
        .await
        .map_err(backend)?;
    for (r, body) in c.records.iter().zip(records) {
        let b = &r.body;
        if b.project_id != *c.project {
            return conflict(Conflict::Version);
        }
        let (env, secret) = (b.env_id.as_bytes().as_slice(), b.secret_id.as_bytes().as_slice());
        let row = tx.query_opt(&current, &[&project, &env, &secret]).await.map_err(backend)?;
        let latest = row.map_or(Ok(0), |r| r.try_get::<_, i64>(0)).map_err(backend)?;
        if unsigned(latest)? + 1 != b.version {
            return conflict(Conflict::Version);
        }
        tx.execute(&clear, &[&project, &env, &secret]).await.map_err(backend)?;
        tx.execute(&insert_record, &[&project, &env, &secret, &big(b.version)?, body])
            .await
            .map_err(on_unique(Conflict::Version))?;
    }
    let owner = tx
        .prepare("SELECT secret FROM secrets WHERE project = $1 AND env = $2 AND name_hmac = $3")
        .await
        .map_err(backend)?;
    let upsert = tx
        .prepare(
            "INSERT INTO secrets (project, env, secret, version, name_hmac) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (project, env, secret) DO UPDATE SET version = EXCLUDED.version, name_hmac = EXCLUDED.name_hmac",
        )
        .await
        .map_err(backend)?;
    for r in c.records {
        let b = &r.body;
        let (env, secret, hmac) =
            (b.env_id.as_bytes().as_slice(), b.secret_id.as_bytes().as_slice(), b.name_hmac.as_slice());
        if let Some(row) = tx.query_opt(&owner, &[&project, &env, &hmac]).await.map_err(backend)? {
            let other: Id<Secret> = id(&row, 0)?;
            if other != b.secret_id {
                return conflict(Conflict::Name(other));
            }
        }
        tx.execute(&upsert, &[&project, &env, &secret, &big(b.version)?, &hmac])
            .await
            .map_err(on_unique(Conflict::Duplicate))?;
    }
    apply_access(tx, c, project).await
}

impl KeyStore for PostgresStore {
    async fn keys(&self, fingerprints: &[Fingerprint]) -> Result<Vec<PublicKeys>, StoreError> {
        let fprs: Vec<&[u8]> = fingerprints.iter().map(|f| f.as_bytes().as_slice()).collect();
        let client = self.client().await?;
        let rows = client
            .query("SELECT sig, enc, xwing FROM public_keys WHERE fpr = ANY($1)", &[&fprs])
            .await
            .map_err(backend)?;
        rows.iter()
            .map(|r| {
                let sig = VerifyingKey::from_bytes(&array(r, 0)?).map_err(backend)?;
                let xwing = r.try_get::<_, Option<&[u8]>>(2).map_err(backend)?;
                let xwing = xwing.map(|x| XWingKey::from_slice(&sig, x)).transpose().map_err(backend)?;
                Ok(PublicKeys { sig, enc: EncryptionPublic(array(r, 1)?), xwing })
            })
            .collect()
    }

    async fn put_keys(&self, keys: &PublicKeys) -> Result<(), StoreError> {
        let (fpr, sig, enc) = (*keys.fingerprint().as_bytes(), keys.sig.to_bytes(), keys.enc.0);
        let xwing = keys.xwing.as_ref().map(XWingKey::to_vec);
        let client = self.client().await?;
        client
            .execute(
                "INSERT INTO public_keys (fpr, sig, enc, xwing) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (fpr) DO UPDATE SET xwing = excluded.xwing
                 WHERE public_keys.xwing IS NULL AND excluded.xwing IS NOT NULL",
                &[&fpr.as_slice(), &sig.as_slice(), &enc.as_slice(), &xwing.as_deref()],
            )
            .await
            .map(|_| ())
            .map_err(backend)
    }
}

impl ProjectStore for PostgresStore {
    async fn log_entries(&self, project: &Id<Project>) -> Result<Vec<SignedEntry>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query("SELECT body FROM log_entries WHERE project = $1 ORDER BY seq", &[&project.as_bytes().as_slice()])
            .await
            .map_err(backend)?;
        bodies(&rows)
    }

    async fn wraps(
        &self,
        project: &Id<Project>,
        recipient: &Principal,
        env: Option<&Id<Env>>,
    ) -> Result<Vec<Wrap>, StoreError> {
        let (kind, who) = principal_parts(recipient);
        let env = env.map(|e| e.as_bytes().as_slice());
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT env, epoch, kind, recipient, sealed, suite FROM wraps
                 WHERE project = $1 AND kind = $2 AND recipient = $3 AND ($4::BYTEA IS NULL OR env = $4)
                 ORDER BY env, epoch",
                &[&project.as_bytes().as_slice(), &kind, &who, &env],
            )
            .await
            .map_err(backend)?;
        rows.iter()
            .map(|r| {
                Ok(Wrap {
                    env: id(r, 0)?,
                    epoch: u32::try_from(r.try_get::<_, i64>(1).map_err(backend)?).map_err(backend)?,
                    recipient: principal(r, 2, 3)?,
                    sealed: EnvKeyWrap::from_parts(
                        Suite::parse(r.try_get::<_, &str>(5).map_err(backend)?).map_err(backend)?,
                        r.try_get::<_, &[u8]>(4).map_err(backend)?,
                    )
                    .map_err(backend)?,
                })
            })
            .collect()
    }

    async fn wrap_recipients(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        epoch: u32,
    ) -> Result<Vec<Principal>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT kind, recipient FROM wraps WHERE project = $1 AND env = $2 AND epoch = $3",
                &[&project.as_bytes().as_slice(), &env.as_bytes().as_slice(), &i64::from(epoch)],
            )
            .await
            .map_err(backend)?;
        rows.iter().map(|r| principal(r, 0, 1)).collect()
    }

    async fn wrap_slots(&self, project: &Id<Project>, suite: Suite) -> Result<Vec<WrapSlot>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT env, epoch, kind, recipient FROM wraps WHERE project = $1 AND suite = $2",
                &[&project.as_bytes().as_slice(), &suite.as_str()],
            )
            .await
            .map_err(backend)?;
        rows.iter()
            .map(|r| {
                let epoch = u32::try_from(r.try_get::<_, i64>(1).map_err(backend)?).map_err(backend)?;
                Ok(WrapSlot { env: id(r, 0)?, epoch, recipient: principal(r, 2, 3)? })
            })
            .collect()
    }

    async fn latest_records(&self, project: &Id<Project>, env: &Id<Env>) -> Result<Vec<Record>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                &format!("{LATEST} WHERE s.project = $1 AND s.env = $2 ORDER BY s.secret"),
                &[&project.as_bytes().as_slice(), &env.as_bytes().as_slice()],
            )
            .await
            .map_err(backend)?;
        bodies(&rows)
    }

    async fn latest_record(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> Result<Option<Record>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                &format!("{LATEST} WHERE s.project = $1 AND s.env = $2 AND s.secret = $3"),
                &[&project.as_bytes().as_slice(), &env.as_bytes().as_slice(), &secret.as_bytes().as_slice()],
            )
            .await
            .map_err(backend)?;
        Ok(bodies(&rows)?.pop())
    }

    async fn record_by_name(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        name_hmac: &[u8; HASH_LEN],
    ) -> Result<Option<Record>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                &format!("{LATEST} WHERE s.project = $1 AND s.env = $2 AND s.name_hmac = $3"),
                &[&project.as_bytes().as_slice(), &env.as_bytes().as_slice(), &name_hmac.as_slice()],
            )
            .await
            .map_err(backend)?;
        Ok(bodies(&rows)?.pop())
    }

    async fn record_versions(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> Result<Vec<Record>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT body FROM records WHERE project = $1 AND env = $2 AND secret = $3 ORDER BY version",
                &[&project.as_bytes().as_slice(), &env.as_bytes().as_slice(), &secret.as_bytes().as_slice()],
            )
            .await
            .map_err(backend)?;
        bodies(&rows)
    }

    async fn commit(&self, batch: Batch<'_>) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        for (user, seen) in batch.projects_seen {
            let user = user.as_bytes().as_slice();
            let lock = "SELECT 1 FROM profiles WHERE owner = $1 FOR UPDATE";
            if tx.query_opt(lock, &[&user]).await.map_err(backend)?.is_none() {
                return Err(StoreError::Conflict(Conflict::State));
            }
            let visible = "SELECT COUNT(*) FROM project_access WHERE kind = $1 AND principal = $2";
            let row = tx.query_one(visible, &[&KIND_USER, &user]).await.map_err(backend)?;
            let projects: i64 = row.try_get(0).map_err(backend)?;
            if usize::try_from(projects).ok() != Some(*seen) {
                return Err(StoreError::Conflict(Conflict::Projects));
            }
        }
        auth_chad_postgres::apply(&tx, &self.inner.sql, batch.auth).await?;
        for c in batch.projects {
            let entries = json_all(c.entries)?;
            let records = json_all(c.records)?;
            apply(&tx, c, &entries, &records).await?;
        }
        if let Some(p) = batch.new_profile {
            let sql = "INSERT INTO profiles (owner, display_name, fpr, admin, email) VALUES ($1, $2, $3, $4, $5)";
            let (owner, fpr) = (p.user.as_bytes().as_slice(), p.fpr.as_bytes().as_slice());
            tx.execute(sql, &[&owner, &p.display_name, &fpr, &p.admin, &p.email])
                .await
                .map_err(on_unique(Conflict::Duplicate))?;
        }
        if let Some((user, fpr)) = batch.new_fingerprint {
            let (user, fpr) = (user.as_bytes().as_slice(), fpr.as_bytes().as_slice());
            let sql = "UPDATE profiles SET fpr = $1 WHERE owner = $2";
            if tx.execute(sql, &[&fpr, &user]).await.map_err(backend)? != 1 {
                return Err(StoreError::Conflict(Conflict::State));
            }
            let visible = "SELECT COUNT(*) FROM project_access WHERE kind = $1 AND principal = $2";
            let row = tx.query_one(visible, &[&KIND_USER, &user]).await.map_err(backend)?;
            let projects: i64 = row.try_get(0).map_err(backend)?;
            if usize::try_from(projects).ok() != Some(batch.projects.len()) {
                return Err(StoreError::Conflict(Conflict::Projects));
            }
        }
        if let Some((user, email)) = batch.new_email {
            let sql = "UPDATE profiles SET email = $1 WHERE owner = $2";
            if tx.execute(sql, &[&email, &user.as_bytes().as_slice()]).await.map_err(backend)? != 1 {
                return Err(StoreError::Conflict(Conflict::State));
            }
        }
        for (project, env) in batch.rotation_flags {
            let sql = "INSERT INTO rotation_required (project, env) VALUES ($1, $2) ON CONFLICT DO NOTHING";
            let (project, env) = (project.as_bytes().as_slice(), env.as_bytes().as_slice());
            tx.execute(sql, &[&project, &env]).await.map_err(backend)?;
        }
        if let Some((project, expected)) = batch.delete_project {
            let project = project.as_bytes().as_slice();
            let row = tx
                .query_opt("SELECT head FROM projects WHERE id = $1 FOR UPDATE", &[&project])
                .await
                .map_err(backend)?;
            let head = row.map(|r| r.try_get::<_, i64>(0)).transpose().map_err(backend)?;
            if head.and_then(|h| u64::try_from(h).ok()) != Some(expected) {
                return Err(StoreError::Conflict(Conflict::Head));
            }
            for table in ["records", "secrets", "wraps", "project_access", "rotation_required", "log_entries", "audit"]
            {
                let sql = format!("DELETE FROM {table} WHERE project = $1");
                tx.execute(sql.as_str(), &[&project]).await.map_err(backend)?;
            }
            tx.execute("DELETE FROM projects WHERE id = $1", &[&project]).await.map_err(backend)?;
        }
        if let Some(user) = batch.delete_profile {
            let user = user.as_bytes().as_slice();
            let visible = "SELECT COUNT(*) FROM project_access WHERE kind = $1 AND principal = $2";
            let row = tx.query_one(visible, &[&KIND_USER, &user]).await.map_err(backend)?;
            let projects: i64 = row.try_get(0).map_err(backend)?;
            if projects != 0 {
                return Err(StoreError::Conflict(Conflict::Projects));
            }
            if tx.execute("DELETE FROM profiles WHERE owner = $1", &[&user]).await.map_err(backend)? != 1 {
                return Err(StoreError::Conflict(Conflict::State));
            }
        }
        tx.commit().await.map_err(on_unique(Conflict::Head))
    }

    async fn rotation_required(&self, project: &Id<Project>) -> Result<Vec<Id<Env>>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT env FROM rotation_required WHERE project = $1 ORDER BY env",
                &[&project.as_bytes().as_slice()],
            )
            .await
            .map_err(backend)?;
        rows.iter().map(|r| id(r, 0)).collect()
    }

    async fn projects(&self) -> Result<Vec<Id<Project>>, StoreError> {
        let client = self.client().await?;
        let rows = client.query("SELECT id FROM projects ORDER BY id", &[]).await.map_err(backend)?;
        rows.iter().map(|r| id(r, 0)).collect()
    }

    async fn projects_for(&self, who: &Principal) -> Result<Vec<Id<Project>>, StoreError> {
        let (kind, principal) = principal_parts(who);
        let client = self.client().await?;
        let rows = client
            .query(
                "SELECT project FROM project_access WHERE kind = $1 AND principal = $2 ORDER BY project",
                &[&kind, &principal],
            )
            .await
            .map_err(backend)?;
        rows.iter().map(|r| id(r, 0)).collect()
    }
}

fn json_all<T: serde::Serialize>(items: &[T]) -> Result<Vec<String>, StoreError> {
    items.iter().map(|i| serde_json::to_string(i).map_err(backend)).collect()
}

impl Reader for PostgresStore {
    async fn get_raw(
        &self,
        table: &'static Table,
        key: &[Value],
    ) -> Result<Option<RawRow>, auth_chad_core::StoreError> {
        let client = self.client().await.map_err(|_| auth_chad_core::StoreError)?;
        auth_chad_postgres::get(&*client, &self.inner.sql, table, key).await
    }

    async fn find_raw(&self, query: &Query) -> Result<Vec<RawRow>, auth_chad_core::StoreError> {
        let client = self.client().await.map_err(|_| auth_chad_core::StoreError)?;
        auth_chad_postgres::find(&*client, &self.inner.sql, query).await
    }
}

impl Health for PostgresStore {
    async fn ping(&self) -> Result<(), StoreError> {
        let client = self.client().await?;
        client.query_one("SELECT 1", &[]).await.map(|_| ()).map_err(backend)
    }
}

impl ProfileStore for PostgresStore {
    async fn profile(&self, user: &Id<User>) -> Result<Option<Profile>, StoreError> {
        let client = self.client().await?;
        let sql = "SELECT display_name, fpr, admin, email FROM profiles WHERE owner = $1";
        let row = client.query_opt(sql, &[&user.as_bytes().as_slice()]).await.map_err(backend)?;
        row.map(|r| {
            Ok(Profile {
                user: *user,
                display_name: r.try_get(0).map_err(backend)?,
                fpr: Fingerprint::from_bytes(array(&r, 1)?),
                admin: r.try_get(2).map_err(backend)?,
                email: r.try_get(3).map_err(backend)?,
            })
        })
        .transpose()
    }

    async fn prune_expired(&self, now: UnixTime) -> Result<u64, StoreError> {
        let client = self.client().await?;
        let now = auth_chad_core::UnixTime(now.0);
        Ok(auth_chad_postgres::prune(&*client, &self.inner.sql, now).await?)
    }
}

fn optional_id<K: IdKind>(r: &Row, i: usize) -> Result<Option<Id<K>>, StoreError> {
    let bytes: Option<&[u8]> = r.try_get(i).map_err(backend)?;
    bytes.map(|b| b.try_into().map(Id::from_bytes).map_err(backend)).transpose()
}

const AUDIT_COLUMNS: &str = "SELECT id, time, kind, actor, device, ip, action, project, env, secret, number FROM audit";

fn audit_from(r: &Row) -> Result<(u64, AuditEvent), StoreError> {
    let kind: Option<i16> = r.try_get(2).map_err(backend)?;
    let ip: Option<&[u8]> = r.try_get(5).map_err(backend)?;
    let number: Option<i64> = r.try_get(10).map_err(backend)?;
    let event = AuditEvent {
        time: UnixTime(unsigned(r.try_get(1).map_err(backend)?)?),
        actor: kind.map(|_| principal(r, 2, 3)).transpose()?,
        device: optional_id(r, 4)?,
        ip: ip.map(ip_from).transpose()?,
        action: AuditAction::parse(r.try_get(6).map_err(backend)?).ok_or(StoreError::Backend)?,
        project: optional_id(r, 7)?,
        env: optional_id(r, 8)?,
        secret: optional_id(r, 9)?,
        number: number.map(unsigned).transpose()?,
    };
    Ok((unsigned(r.try_get(0).map_err(backend)?)?, event))
}

impl AuditStore for PostgresStore {
    async fn append_audit(&self, events: &[AuditEvent]) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        insert_audit(&tx, events).await?;
        tx.commit().await.map_err(backend)
    }

    async fn audit(
        &self,
        project: &Id<Project>,
        before: Option<u64>,
        limit: u32,
    ) -> Result<Vec<(u64, AuditEvent)>, StoreError> {
        let of = project.as_bytes().as_slice();
        let before = before.and_then(|b| i64::try_from(b).ok()).unwrap_or(i64::MAX);
        let client = self.client().await?;
        let rows = client
            .query(
                &format!("{AUDIT_COLUMNS} WHERE project = $1 AND id < $2 ORDER BY id DESC LIMIT $3"),
                &[&of, &before, &i64::from(limit)],
            )
            .await
            .map_err(backend)?;
        rows.iter().map(audit_from).collect()
    }

    async fn prune_audit(&self, events: UnixTime, ips: UnixTime) -> Result<(), StoreError> {
        let client = self.client().await?;
        client.execute("DELETE FROM audit WHERE time < $1", &[&big(events.0)?]).await.map_err(backend)?;
        let sql = "UPDATE audit SET ip = NULL WHERE ip IS NOT NULL AND time < $1";
        client.execute(sql, &[&big(ips.0)?]).await.map_err(backend)?;
        let time = |t: UnixTime| auth_chad_core::UnixTime(t.0);
        Ok(auth_chad_postgres::prune_events(&*client, &self.inner.sql, time(events), time(ips)).await?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    /// The way back from schema version 10 to 9 of authchad (its recipe `start`).
    const TO_9: &str = "ALTER TABLE auth_sessions DROP COLUMN method; ALTER TABLE auth_identities DROP COLUMN revoked;
        DROP INDEX auth_tokens_session_expires; CREATE INDEX auth_tokens_session ON auth_tokens (session);
        CREATE INDEX auth_tokens_expires ON auth_tokens (expires);";

    async fn store() -> super::PostgresStore {
        let url = std::env::var("SECRETS_TEST_PG").unwrap();
        let config: super::Config = url.parse().unwrap();
        let schema = format!("t{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        super::PostgresStore::connect(&config, &schema, 2).await.unwrap()
    }

    fn block_on<F: Future<Output = ()>>(f: F) {
        if std::env::var("SECRETS_TEST_PG").is_ok_and(|v| !v.is_empty()) {
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f);
        }
    }

    secrets_store_tests::conformance!(store().await, block_on);

    #[test]
    fn a_version_100_schema_gets_addresses_and_keeps_its_profiles() {
        use secrets_server_app::{Batch, Profile, ProfileStore, ProjectStore};
        block_on(async {
            let url = std::env::var("SECRETS_TEST_PG").unwrap();
            let config: super::Config = url.parse().unwrap();
            let schema = format!("v100_{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
            let jane = secrets_store_tests::fixtures::Person::new(3);
            let fpr = jane.public().fingerprint();
            let mut client = super::open(&config).await.unwrap();
            let tx = client.transaction().await.unwrap();
            let old = include_str!("schema-100.sql");
            let setup = format!(
                "CREATE SCHEMA {schema}; SET LOCAL search_path TO {schema}; {old}
                 CREATE TABLE schema_version (version INTEGER NOT NULL); INSERT INTO schema_version VALUES (100);"
            );
            tx.batch_execute(&setup).await.unwrap();
            let sql = "INSERT INTO profiles (owner, display_name, fpr, admin) VALUES ($1, 'Jane Doe', $2, TRUE)";
            tx.execute(sql, &[&jane.id.as_bytes().as_slice(), &fpr.as_bytes().as_slice()]).await.unwrap();
            let (sig, enc) = (jane.public().sig.to_bytes(), jane.public().enc.0);
            let sql = "INSERT INTO public_keys (fpr, sig, enc) VALUES ($1, $2, $3)";
            tx.execute(sql, &[&fpr.as_bytes().as_slice(), &sig.as_slice(), &enc.as_slice()]).await.unwrap();
            tx.commit().await.unwrap();
            let store = super::PostgresStore::connect(&config, &schema, 1).await.unwrap();
            let old_keys = secrets_core::keys::PublicKeys { xwing: None, ..jane.public() };
            let keys = secrets_server_app::KeyStore::keys(&store, &[fpr]).await.unwrap();
            assert_eq!(keys, vec![old_keys], "a key from before X-Wing");
            let before = Profile { user: jane.id, display_name: "Jane Doe".into(), fpr, admin: true, email: None };
            assert_eq!(store.profile(&jane.id).await.unwrap(), Some(before.clone()));
            let batch = Batch { new_email: Some((&jane.id, "Jane@example.com")), ..Batch::default() };
            store.commit(batch).await.unwrap();
            let email = Some("Jane@example.com".into());
            assert_eq!(store.profile(&jane.id).await.unwrap(), Some(Profile { email, ..before }));
            let client = super::open(&config).await.unwrap();
            let old = format!("SELECT to_regclass('{schema}.device_envelopes') IS NULL");
            assert!(client.query_one(&old, &[]).await.unwrap().get::<_, bool>(0), "the envelopes are authchad's");
            assert!(super::PostgresStore::connect(&config, &schema, 1).await.is_ok(), "migrates once");
        });
    }

    /// The test server ran authchad 0.3.0: schema version 7, user devices with `x25519` envelopes, recovery keys of
    /// Ed25519 only.
    #[test]
    fn auth_schema_7_moves_to_10_and_keeps_logins_device_envelopes_and_recovery_keys() {
        use auth_chad_core::row::Field;
        use auth_chad_core::rows::{DeviceSuite, RecoveryKey};
        use auth_chad_core::{Reader, UnixTime, UserId, Write};
        use secrets_server_app::{Batch, ProjectStore};
        use secrets_store_tests::fixtures::{DEVICE, Person, device_keys, seed_device, seed_session, seed_user};
        block_on(async {
            let url = std::env::var("SECRETS_TEST_PG").unwrap();
            let config: super::Config = url.parse().unwrap();
            let schema = format!("auth7_{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
            let jane = Person::new(4);
            let user = UserId(*jane.id.as_bytes());
            let key = RecoveryKey { user, verifier: [7; 32], created: UnixTime(1), mldsa: None, mldsa_added: None };
            {
                let store = super::PostgresStore::connect(&config, &schema, 1).await.unwrap();
                seed_user(&store, &jane, "jane", false).await;
                seed_device(&store, &jane, &DEVICE, &device_keys()).await;
                seed_session(&store, &jane, "jane-token", &[5; 32]).await;
                store.commit(Batch::auth(vec![Write::insert(key.clone())])).await.unwrap();
            }
            let client = super::open(&config).await.unwrap();
            let downgrade = format!(
                "SET search_path TO {schema}; {TO_9}
                 ALTER TABLE auth_device_requests DROP COLUMN enc_suite; ALTER TABLE auth_envelopes DROP COLUMN suite;
                 ALTER TABLE auth_recovery_keys DROP COLUMN mldsa, DROP COLUMN mldsa_added;
                 UPDATE auth_meta SET version = 7;"
            );
            client.batch_execute(&downgrade).await.unwrap();
            let store = super::PostgresStore::connect(&config, &schema, 1).await.unwrap();
            let device = auth_chad_core::DeviceId(*DEVICE.as_bytes());
            let envelope = auth_chad_e2ee::device_envelope(&store, user, device).await.unwrap().unwrap();
            assert_eq!(envelope.suite, DeviceSuite::X25519, "the device still opens its envelope");
            let stored = store.get::<RecoveryKey>(&[user.store()]).await.unwrap().unwrap().row;
            assert_eq!(stored, key, "the recovery key works as before, Ed25519 only");
            let row = client.query_one(&format!("SELECT version FROM {schema}.auth_meta"), &[]).await.unwrap();
            assert_eq!(row.get::<_, i64>(0), 10);
            let login = format!(
                "SELECT s.method FROM {schema}.auth_sessions s JOIN {schema}.auth_tokens t ON t.session = s.id"
            );
            let method = client.query_one(&login, &[]).await.unwrap().get::<_, String>(0);
            assert_eq!(method, "passkey", "the login stays");
            let sql = format!("SELECT suite FROM {schema}.auth_envelopes WHERE method = 'device'");
            assert_eq!(client.query_one(&sql, &[]).await.unwrap().get::<_, String>(0), "x25519");
            assert!(super::PostgresStore::connect(&config, &schema, 1).await.is_ok(), "migrates once");
        });
    }

    #[test]
    fn a_counted_user_needs_a_profile_row() {
        use secrets_server_app::{Batch, Commit, Conflict, ProjectStore, StoreError};
        use secrets_store_tests::fixtures::{PROJECT, Person, new_project};
        block_on(async {
            let store = store().await;
            let owner = Person::new(1);
            let (entries, wraps) = new_project(&owner, &PROJECT);
            let commit = Commit { entries: &entries, wraps: &wraps, ..Commit::new(&PROJECT, 0) };
            let batch = Batch { projects: &[commit], projects_seen: &[(owner.id, 0)], ..Batch::default() };
            assert_eq!(store.commit(batch).await, Err(StoreError::Conflict(Conflict::State)));
            assert_eq!(store.log_entries(&PROJECT).await.unwrap(), vec![]);
        });
    }

    #[test]
    fn remote_hosts_require_tls_unless_disabled() {
        use tokio_postgres::config::SslMode;
        let mode = |url: &str| super::effective_ssl_mode(&url.parse().unwrap());
        assert_eq!(mode("postgres://u@db.example.com/s"), SslMode::Require);
        assert_eq!(mode("postgres://u@203.0.113.5/s"), SslMode::Require);
        assert_eq!(mode("postgres://u@db.example.com/s?sslmode=disable"), SslMode::Disable);
        assert_eq!(mode("postgres://u@localhost,db.example.com/s"), SslMode::Require);
        assert_eq!(mode("postgres://u@localhost/s"), SslMode::Disable);
        assert_eq!(mode("postgres://u@127.0.0.1/s"), SslMode::Disable);
        assert_eq!(mode("postgres://u@localhost/s?sslmode=require"), SslMode::Require);
        assert_eq!(mode("postgres:///s?host=/run/postgresql"), SslMode::Disable);
        assert_eq!(mode("postgres:///s?hostaddr=203.0.113.5"), SslMode::Require);
        assert_eq!(mode("postgres://u@localhost/s?hostaddr=203.0.113.5"), SslMode::Require);
    }

    #[test]
    fn required_tls_never_falls_back_to_plaintext() {
        block_on(async {
            let mut config: super::Config = std::env::var("SECRETS_TEST_PG").unwrap().parse().unwrap();
            config.ssl_mode(tokio_postgres::config::SslMode::Require);
            let opened = super::PostgresStore::connect(&config, "tls_test", 1).await;
            assert_eq!(opened.err(), Some(secrets_server_app::StoreError::Backend));
        });
    }

    #[test]
    fn tls_offers_the_hybrid_key_exchange_first() {
        use rustls::NamedGroup;
        let config = super::tls_config().unwrap();
        let groups: Vec<NamedGroup> = config.crypto_provider().kx_groups.iter().map(|g| g.name()).collect();
        let order = [NamedGroup::X25519MLKEM768, NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1];
        assert_eq!(groups, order);
        assert!(
            config.crypto_provider().kx_groups.iter().all(|g| g.usable_for_version(rustls::ProtocolVersion::TLSv1_3))
        );
    }

    #[test]
    fn schema_names_are_validated() {
        assert!(super::valid_schema("secrets"));
        assert!(super::valid_schema("t123_4"));
        for bad in ["", "1abc", "Secrets", "a;drop", "a b", &"a".repeat(64)] {
            assert!(!super::valid_schema(bad), "{bad}");
        }
    }
}
