use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use secrets_core::envelope::IdentityEnvelope;
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Device, Env, Id, IdKind, Project, Secret, User};
use secrets_core::keys::{EncryptionPublic, PublicKeys, VerifyingKey};
use secrets_core::log::SignedEntry;
use secrets_core::ports::UnixTime;
use secrets_core::record::{HASH_LEN, Record};
use secrets_core::wrap::Sealed;
use secrets_server_app::{
    AccessToken, AccountStore, AuditAction, AuditEvent, AuditScope, AuditStore, Code, Commit, Conflict, DeviceOwner,
    DeviceRecord, DeviceRequest, DeviceStore, Health, IdentityReplacement, InviteRecord, KeyStore, NewUser,
    PasskeyRecord, Principal, ProjectStore, RequestStatus, Session, StoreError, StoredRequest, TokenStore, UserRecord,
    Wrap,
};
use tokio::sync::{Mutex, MutexGuard};
use tokio_postgres::config::{Host, SslMode};
use tokio_postgres::error::SqlState;
use tokio_postgres::{Client, Config, NoTls, Row, Transaction};
use tokio_postgres_rustls::MakeRustlsConnect;

pub use tokio_postgres::Config as PostgresConfig;

const SCHEMA: &[&str] = &[
    include_str!("schema_v1.sql"),
    include_str!("schema_v2.sql"),
    include_str!("schema_v3.sql"),
    include_str!("schema_v4.sql"),
    include_str!("schema_v5.sql"),
    include_str!("schema_v6.sql"),
    include_str!("schema_v7.sql"),
    include_str!("schema_v8.sql"),
];
const MIGRATION_LOCK: i64 = 0x7365_6372_6574_7301;
const KIND_USER: i16 = 0;
const KIND_DEVICE: i16 = 1;

const LATEST: &str = "SELECT r.body FROM secrets s JOIN records r
    ON r.project = s.project AND r.env = s.env AND r.secret = s.secret AND r.version = s.version";

struct Inner {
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

async fn open(config: &Config) -> Result<Client, StoreError> {
    if config.get_ssl_mode() == SslMode::Disable {
        let (client, connection) = config.connect(NoTls).await.map_err(backend)?;
        tokio::spawn(async move { connection.await.is_ok() });
        Ok(client)
    } else {
        let (client, connection) = config.connect(MakeRustlsConnect::with_webpki_roots()).await.map_err(backend)?;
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
    let version = usize::try_from(version).map_err(backend)?;
    if version < SCHEMA.len() {
        for sql in SCHEMA.iter().skip(version) {
            tx.batch_execute(sql).await.map_err(backend)?;
        }
        let latest = i32::try_from(SCHEMA.len()).map_err(backend)?;
        tx.execute("DELETE FROM schema_version", &[]).await.map_err(backend)?;
        tx.execute("INSERT INTO schema_version (version) VALUES ($1)", &[&latest]).await.map_err(backend)?;
    }
    tx.commit().await.map_err(backend)
}

impl PostgresStore {
    pub async fn connect(config: &Config, schema: &str, pool: usize) -> Result<Self, StoreError> {
        if !valid_schema(schema) {
            return Err(StoreError::Backend);
        }
        let mut config = config.clone();
        config.ssl_mode(effective_ssl_mode(&config));
        let mut clients = Vec::with_capacity(pool.max(1));
        for i in 0..pool.max(1) {
            let mut client = open(&config).await?;
            if i == 0 {
                migrate(&mut client, schema).await?;
            }
            client.batch_execute(&format!("SET search_path TO {schema}")).await.map_err(backend)?;
            clients.push(Mutex::new(client));
        }
        Ok(Self { inner: Arc::new(Inner { clients, next: AtomicUsize::new(0) }) })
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

const STATUS_PENDING: i16 = 0;
const STATUS_APPROVED: i16 = 1;
const STATUS_DENIED: i16 = 2;
const STATUS_REDEEMED: i16 = 3;

fn owner_parts(o: &DeviceOwner) -> (i16, &[u8]) {
    match o {
        DeviceOwner::User(u) => (KIND_USER, u.as_bytes()),
        DeviceOwner::Machine(u) => (KIND_DEVICE, u.as_bytes()),
    }
}

async fn approve(tx: &Transaction<'_>, user_code: &[u8; 32], device: &DeviceRecord) -> Result<(), StoreError> {
    let (kind, owner) = owner_parts(&device.owner);
    let changed = tx
        .execute(
            "UPDATE device_requests SET status = $1, approver = $2 WHERE user_code = $3 AND status = $4",
            &[&STATUS_APPROVED, &owner, &user_code.as_slice(), &STATUS_PENDING],
        )
        .await
        .map_err(backend)?;
    if changed != 1 {
        return Err(StoreError::Conflict(Conflict::State));
    }
    tx.execute(
        "INSERT INTO devices (id, kind, owner, name, fpr, created, revoked) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        &[
            &device.id.as_bytes().as_slice(),
            &kind,
            &owner,
            &device.name,
            &device.fpr.as_bytes().as_slice(),
            &big(device.created.0)?,
            &device.revoked,
        ],
    )
    .await
    .map(|_| ())
    .map_err(on_unique(Conflict::Duplicate))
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
            "INSERT INTO audit (time, kind, actor, device, ip, action, project, env, secret, number, target)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .await
        .map_err(backend)?;
    for e in events {
        let (kind, actor) = e.actor.as_ref().map(principal_parts).unzip();
        let params: [&(dyn tokio_postgres::types::ToSql + Sync); 11] = [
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
            &e.target.as_ref().map(|d| d.as_bytes().as_slice()),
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
    if let Some(approval) = c.approval {
        approve(tx, approval.user_code, approval.device).await?;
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
    if let Some(who) = &c.rewrapped {
        let (kind, recipient) = principal_parts(who);
        let sql = "DELETE FROM wraps WHERE project = $1 AND kind = $2 AND recipient = $3";
        tx.execute(sql, &[&project, &kind, &recipient]).await.map_err(backend)?;
    }
    let insert_wrap = tx
        .prepare("INSERT INTO wraps (project, env, epoch, kind, recipient, sealed) VALUES ($1, $2, $3, $4, $5, $6)")
        .await
        .map_err(backend)?;
    for w in c.wraps {
        let (kind, who) = principal_parts(&w.recipient);
        let params: [&(dyn tokio_postgres::types::ToSql + Sync); 6] =
            [&project, &w.env.as_bytes().as_slice(), &i64::from(w.epoch), &kind, &who, &w.sealed.to_vec()];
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
        let rows =
            client.query("SELECT sig, enc FROM public_keys WHERE fpr = ANY($1)", &[&fprs]).await.map_err(backend)?;
        rows.iter()
            .map(|r| {
                Ok(PublicKeys {
                    sig: VerifyingKey::from_bytes(&array(r, 0)?).map_err(backend)?,
                    enc: EncryptionPublic(array(r, 1)?),
                })
            })
            .collect()
    }

    async fn put_keys(&self, keys: &PublicKeys) -> Result<(), StoreError> {
        let (fpr, sig, enc) = (*keys.fingerprint().as_bytes(), keys.sig.to_bytes(), keys.enc.0);
        let client = self.client().await?;
        client
            .execute(
                "INSERT INTO public_keys (fpr, sig, enc) VALUES ($1, $2, $3) ON CONFLICT (fpr) DO NOTHING",
                &[&fpr.as_slice(), &sig.as_slice(), &enc.as_slice()],
            )
            .await
            .map(|_| ())
            .map_err(backend)
    }
}

async fn apply_json(tx: &Transaction<'_>, c: &Commit<'_>) -> Result<(), StoreError> {
    let entries = c.entries.iter().map(|e| serde_json::to_string(e).map_err(backend)).collect::<Result<Vec<_>, _>>()?;
    let records = c.records.iter().map(|r| serde_json::to_string(r).map_err(backend)).collect::<Result<Vec<_>, _>>()?;
    apply(tx, c, &entries, &records).await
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
                "SELECT env, epoch, kind, recipient, sealed FROM wraps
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
                    sealed: Sealed::from_slice(r.try_get::<_, &[u8]>(4).map_err(backend)?).map_err(backend)?,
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

    async fn commit(&self, commit: Commit<'_>) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        apply_json(&tx, &commit).await?;
        tx.commit().await.map_err(on_unique(Conflict::Head))
    }
}

impl Health for PostgresStore {
    async fn ping(&self) -> Result<(), StoreError> {
        self.client().await?.execute("SELECT 1", &[]).await.map(|_| ()).map_err(backend)
    }
}

impl TokenStore for PostgresStore {
    async fn access_token(&self, hash: &[u8; 32]) -> Result<Option<AccessToken>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT kind, principal, jkt, expires, device, session FROM access_tokens WHERE hash = $1",
                &[&hash.as_slice()],
            )
            .await
            .map_err(backend)?;
        row.map(|r| {
            Ok(AccessToken {
                principal: principal(&r, 0, 1)?,
                device: r
                    .try_get::<_, Option<&[u8]>>(4)
                    .map_err(backend)?
                    .map(|b| b.try_into().map(Id::from_bytes).map_err(backend))
                    .transpose()?,
                session: r
                    .try_get::<_, Option<&[u8]>>(5)
                    .map_err(backend)?
                    .map(|b| b.try_into().map_err(backend))
                    .transpose()?,
                jkt: array(&r, 2)?,
                expires: UnixTime(unsigned(r.try_get(3).map_err(backend)?)?),
            })
        })
        .transpose()
    }

    async fn put_access_token(&self, hash: &[u8; 32], token: &AccessToken) -> Result<(), StoreError> {
        let (kind, who) = principal_parts(&token.principal);
        let client = self.client().await?;
        client
            .execute(
                "INSERT INTO access_tokens (hash, kind, principal, jkt, expires, device, session) VALUES ($1, $2, $3, $4, $5, $6, $7)",
                &[
                    &hash.as_slice(),
                    &kind,
                    &who,
                    &token.jkt.as_slice(),
                    &big(token.expires.0)?,
                    &token.device.as_ref().map(|d| d.as_bytes().as_slice()),
                    &token.session.as_ref().map(<[u8; 16]>::as_slice),
                ],
            )
            .await
            .map(|_| ())
            .map_err(on_unique(Conflict::Duplicate))
    }
}

fn status_from(row: &Row) -> Result<RequestStatus, StoreError> {
    match row.try_get::<_, i16>(1).map_err(backend)? {
        STATUS_PENDING => Ok(RequestStatus::Pending),
        STATUS_APPROVED => id::<User>(row, 2).map(RequestStatus::Approved),
        STATUS_DENIED => Ok(RequestStatus::Denied),
        STATUS_REDEEMED => Ok(RequestStatus::Redeemed),
        _ => Err(StoreError::Backend),
    }
}

const DEVICE_COLUMNS: &str = "SELECT id, kind, owner, name, fpr, created, revoked FROM devices";

fn device_from(r: &Row) -> Result<DeviceRecord, StoreError> {
    let owner: Id<User> = id(r, 2)?;
    let user = r.try_get::<_, i16>(1).map_err(backend)? == KIND_USER;
    Ok(DeviceRecord {
        id: id(r, 0)?,
        owner: if user { DeviceOwner::User(owner) } else { DeviceOwner::Machine(owner) },
        name: r.try_get(3).map_err(backend)?,
        fpr: Fingerprint::from_bytes(array(r, 4)?),
        created: UnixTime(unsigned(r.try_get(5).map_err(backend)?)?),
        revoked: r.try_get(6).map_err(backend)?,
    })
}

impl DeviceStore for PostgresStore {
    async fn create_device_request(
        &self,
        device_code: &[u8; 32],
        user_code: &[u8; 32],
        request: &DeviceRequest,
    ) -> Result<(), StoreError> {
        let body = serde_json::to_string(request).map_err(backend)?;
        let client = self.client().await?;
        client
            .execute(
                "INSERT INTO device_requests (device_code, user_code, body, status) VALUES ($1, $2, $3, $4)",
                &[&device_code.as_slice(), &user_code.as_slice(), &body, &STATUS_PENDING],
            )
            .await
            .map(|_| ())
            .map_err(on_unique(Conflict::Duplicate))
    }

    async fn device_request(&self, code: Code<'_>) -> Result<Option<StoredRequest>, StoreError> {
        let (sql, hash) = match code {
            Code::Device(h) => {
                ("SELECT body, status, approver, last_poll FROM device_requests WHERE device_code = $1", h)
            }
            Code::User(h) => ("SELECT body, status, approver, last_poll FROM device_requests WHERE user_code = $1", h),
        };
        let client = self.client().await?;
        let row = client.query_opt(sql, &[&hash.as_slice()]).await.map_err(backend)?;
        row.map(|r| {
            Ok(StoredRequest {
                request: serde_json::from_str(r.try_get::<_, &str>(0).map_err(backend)?).map_err(backend)?,
                status: status_from(&r)?,
                last_poll: r
                    .try_get::<_, Option<i64>>(3)
                    .map_err(backend)?
                    .map(|t| unsigned(t).map(UnixTime))
                    .transpose()?,
            })
        })
        .transpose()
    }

    async fn record_poll(&self, device_code: &[u8; 32], now: UnixTime) -> Result<(), StoreError> {
        let client = self.client().await?;
        client
            .execute(
                "UPDATE device_requests SET last_poll = $1 WHERE device_code = $2",
                &[&big(now.0)?, &device_code.as_slice()],
            )
            .await
            .map(|_| ())
            .map_err(backend)
    }

    async fn deny_device_request(&self, user_code: &[u8; 32], audit: &[AuditEvent]) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        let changed = tx
            .execute(
                "UPDATE device_requests SET status = $1 WHERE user_code = $2 AND status = $3",
                &[&STATUS_DENIED, &user_code.as_slice(), &STATUS_PENDING],
            )
            .await
            .map_err(backend)?;
        if changed != 1 {
            return Err(StoreError::Conflict(Conflict::State));
        }
        insert_audit(&tx, audit).await?;
        tx.commit().await.map_err(backend)
    }

    async fn approve_user_device(
        &self,
        user_code: &[u8; 32],
        device: &DeviceRecord,
        envelope: &Sealed<64>,
        audit: &[AuditEvent],
    ) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        approve(&tx, user_code, device).await?;
        tx.execute(
            "INSERT INTO identity_envelopes (device, sealed) VALUES ($1, $2)",
            &[&device.id.as_bytes().as_slice(), &envelope.to_vec()],
        )
        .await
        .map_err(backend)?;
        insert_audit(&tx, audit).await?;
        tx.commit().await.map_err(backend)
    }

    async fn redeem_device_request(&self, device_code: &[u8; 32], audit: &[AuditEvent]) -> Result<bool, StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        let redeemed = tx
            .execute(
                "UPDATE device_requests SET status = $1 WHERE device_code = $2 AND status = $3",
                &[&STATUS_REDEEMED, &device_code.as_slice(), &STATUS_APPROVED],
            )
            .await
            .map_err(backend)?;
        if redeemed != 1 {
            return Ok(false);
        }
        insert_audit(&tx, audit).await?;
        tx.commit().await.map(|()| true).map_err(backend)
    }

    async fn device(&self, device: &Id<Device>) -> Result<Option<DeviceRecord>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt(&format!("{DEVICE_COLUMNS} WHERE id = $1"), &[&device.as_bytes().as_slice()])
            .await
            .map_err(backend)?;
        row.as_ref().map(device_from).transpose()
    }

    async fn user_devices(&self, user: &Id<User>) -> Result<Vec<DeviceRecord>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                &format!("{DEVICE_COLUMNS} WHERE kind = $1 AND owner = $2 ORDER BY created, id"),
                &[&KIND_USER, &user.as_bytes().as_slice()],
            )
            .await
            .map_err(backend)?;
        rows.iter().map(device_from).collect()
    }

    async fn revoke_device(
        &self,
        device: &Id<Device>,
        flags: &[(Id<Project>, Id<Env>)],
        audit: &[AuditEvent],
    ) -> Result<(), StoreError> {
        let device = device.as_bytes().as_slice();
        let mut flags = flags.to_vec();
        flags.sort_unstable();
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        for (project, _) in &flags {
            let project = project.as_bytes().as_slice();
            tx.execute("SELECT 1 FROM projects WHERE id = $1 FOR UPDATE", &[&project]).await.map_err(backend)?;
        }
        let sql = "UPDATE devices SET revoked = TRUE WHERE id = $1 AND NOT revoked";
        if tx.execute(sql, &[&device]).await.map_err(backend)? != 1 {
            return Err(StoreError::Conflict(Conflict::State));
        }
        tx.execute("DELETE FROM access_tokens WHERE device = $1", &[&device]).await.map_err(backend)?;
        tx.execute("DELETE FROM identity_envelopes WHERE device = $1", &[&device]).await.map_err(backend)?;
        for (project, env) in &flags {
            let (project, env) = (project.as_bytes().as_slice(), env.as_bytes().as_slice());
            let sql = "INSERT INTO rotation_required (project, env) VALUES ($1, $2) ON CONFLICT DO NOTHING";
            tx.execute(sql, &[&project, &env]).await.map_err(backend)?;
        }
        insert_audit(&tx, audit).await?;
        tx.commit().await.map_err(backend)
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

    async fn identity_envelope(&self, device: &Id<Device>) -> Result<Option<Sealed<64>>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt("SELECT sealed FROM identity_envelopes WHERE device = $1", &[&device.as_bytes().as_slice()])
            .await
            .map_err(backend)?;
        row.map(|r| Sealed::from_slice(r.try_get::<_, &[u8]>(0).map_err(backend)?).map_err(backend)).transpose()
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

const USER_COLUMNS: &str = "SELECT id, handle, display_name, fpr, created, disabled, admin FROM users";
const PASSKEY_COLUMNS: &str = "SELECT credential_id, owner, public_key, sign_count, envelope, created FROM passkeys";
const INVITE_COLUMNS: &str = "SELECT hash, admin, expires FROM invites";

fn user_from(r: &Row) -> Result<UserRecord, StoreError> {
    Ok(UserRecord {
        id: id(r, 0)?,
        handle: r.try_get(1).map_err(backend)?,
        display_name: r.try_get(2).map_err(backend)?,
        fpr: Fingerprint::from_bytes(array(r, 3)?),
        created: UnixTime(unsigned(r.try_get(4).map_err(backend)?)?),
        disabled: r.try_get(5).map_err(backend)?,
        admin: r.try_get(6).map_err(backend)?,
    })
}

fn invite_from(r: &Row) -> Result<InviteRecord, StoreError> {
    Ok(InviteRecord {
        hash: array(r, 0)?,
        admin: r.try_get(1).map_err(backend)?,
        expires: UnixTime(unsigned(r.try_get(2).map_err(backend)?)?),
    })
}

fn passkey_from(r: &Row) -> Result<PasskeyRecord, StoreError> {
    Ok(PasskeyRecord {
        credential_id: r.try_get(0).map_err(backend)?,
        user: id(r, 1)?,
        public_key: r.try_get(2).map_err(backend)?,
        sign_count: u32::try_from(r.try_get::<_, i64>(3).map_err(backend)?).map_err(backend)?,
        envelope: serde_json::from_str(r.try_get::<_, &str>(4).map_err(backend)?).map_err(backend)?,
        created: UnixTime(unsigned(r.try_get(5).map_err(backend)?)?),
    })
}

async fn insert_passkey(client: &impl tokio_postgres::GenericClient, p: &PasskeyRecord) -> Result<(), StoreError> {
    let envelope = serde_json::to_string(&p.envelope).map_err(backend)?;
    client
        .execute(
            "INSERT INTO passkeys (credential_id, owner, public_key, sign_count, envelope, created) VALUES ($1, $2, $3, $4, $5, $6)",
            &[
                &p.credential_id,
                &p.user.as_bytes().as_slice(),
                &p.public_key,
                &i64::from(p.sign_count),
                &envelope,
                &big(p.created.0)?,
            ],
        )
        .await
        .map(|_| ())
        .map_err(on_unique(Conflict::Duplicate))
}

fn optional_id<K: IdKind>(r: &Row, i: usize) -> Result<Option<Id<K>>, StoreError> {
    let bytes: Option<&[u8]> = r.try_get(i).map_err(backend)?;
    bytes.map(|b| b.try_into().map(Id::from_bytes).map_err(backend)).transpose()
}

const AUDIT_COLUMNS: &str =
    "SELECT id, time, kind, actor, device, ip, action, project, env, secret, number, target FROM audit";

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
        target: optional_id(r, 11)?,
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
        scope: AuditScope,
        before: Option<u64>,
        limit: u32,
    ) -> Result<Vec<(u64, AuditEvent)>, StoreError> {
        let (filter, of) = match &scope {
            AuditScope::Project(p) => ("project = $1", p.as_bytes().as_slice()),
            AuditScope::Account(u) => ("project IS NULL AND kind = 0 AND actor = $1", u.as_bytes().as_slice()),
        };
        let before = before.and_then(|b| i64::try_from(b).ok()).unwrap_or(i64::MAX);
        let client = self.client().await?;
        let rows = client
            .query(
                &format!("{AUDIT_COLUMNS} WHERE {filter} AND id < $2 ORDER BY id DESC LIMIT $3"),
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
        Ok(())
    }
}

impl AccountStore for PostgresStore {
    async fn replace_identity(&self, commits: &[Commit<'_>], new: IdentityReplacement<'_>) -> Result<(), StoreError> {
        let (user, keep) = (new.user.as_bytes().as_slice(), new.keep_session.as_slice());
        let envelope = serde_json::to_string(new.envelope).map_err(backend)?;
        let recovery = serde_json::to_string(new.recovery).map_err(backend)?;
        let mut order: Vec<&Commit<'_>> = commits.iter().collect();
        order.sort_unstable_by_key(|c| *c.project);
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        for c in order {
            apply_json(&tx, c).await?;
        }
        let visible = "SELECT COUNT(*) FROM project_access WHERE kind = $1 AND principal = $2";
        let projects: i64 = tx.query_one(visible, &[&KIND_USER, &user]).await.map_err(backend)?.get(0);
        if usize::try_from(projects).ok() != Some(commits.len()) {
            return Err(StoreError::Conflict(Conflict::Projects));
        }
        let sql = "UPDATE passkeys SET envelope = $1, sign_count = $2 WHERE owner = $3 AND credential_id = $4";
        let count = i64::from(new.sign_count);
        if tx.execute(sql, &[&envelope, &count, &user, &new.credential_id]).await.map_err(backend)? != 1 {
            return Err(StoreError::Conflict(Conflict::State));
        }
        let sql = "DELETE FROM passkeys WHERE owner = $1 AND credential_id <> $2";
        tx.execute(sql, &[&user, &new.credential_id]).await.map_err(backend)?;
        let sql = "UPDATE users SET fpr = $1, recovery = $2 WHERE id = $3";
        tx.execute(sql, &[&new.fpr.as_bytes().as_slice(), &recovery, &user]).await.map_err(backend)?;
        let sql = "DELETE FROM access_tokens WHERE session IN (SELECT id FROM sessions WHERE owner = $1 AND id <> $2)";
        tx.execute(sql, &[&user, &keep]).await.map_err(backend)?;
        tx.execute("DELETE FROM sessions WHERE owner = $1 AND id <> $2", &[&user, &keep]).await.map_err(backend)?;
        let devices = "(SELECT id FROM devices WHERE kind = $1 AND owner = $2)";
        for sql in [
            format!("DELETE FROM access_tokens WHERE device IN {devices}"),
            format!("DELETE FROM identity_envelopes WHERE device IN {devices}"),
            "UPDATE devices SET revoked = TRUE WHERE kind = $1 AND owner = $2".to_owned(),
        ] {
            tx.execute(&sql, &[&KIND_USER, &user]).await.map_err(backend)?;
        }
        insert_audit(&tx, new.audit).await?;
        tx.commit().await.map_err(on_unique(Conflict::Head))
    }

    async fn create_invite(&self, invite: &InviteRecord, audit: &[AuditEvent]) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        tx.execute(
            "INSERT INTO invites (hash, admin, expires) VALUES ($1, $2, $3)",
            &[&invite.hash.as_slice(), &invite.admin, &big(invite.expires.0)?],
        )
        .await
        .map_err(on_unique(Conflict::Duplicate))?;
        insert_audit(&tx, audit).await?;
        tx.commit().await.map_err(backend)
    }

    async fn invite(&self, hash: &[u8; 32]) -> Result<Option<InviteRecord>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt(&format!("{INVITE_COLUMNS} WHERE hash = $1"), &[&hash.as_slice()])
            .await
            .map_err(backend)?;
        row.as_ref().map(invite_from).transpose()
    }

    async fn invites(&self, now: UnixTime) -> Result<Vec<InviteRecord>, StoreError> {
        let client = self.client().await?;
        let sql = format!("{INVITE_COLUMNS} WHERE expires > $1 ORDER BY expires, hash");
        let rows = client.query(&sql, &[&big(now.0)?]).await.map_err(backend)?;
        rows.iter().map(invite_from).collect()
    }

    async fn delete_invite(&self, hash: &[u8; 32], audit: &[AuditEvent]) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        if tx.execute("DELETE FROM invites WHERE hash = $1", &[&hash.as_slice()]).await.map_err(backend)? != 1 {
            return Err(StoreError::Conflict(Conflict::State));
        }
        insert_audit(&tx, audit).await?;
        tx.commit().await.map_err(backend)
    }

    async fn create_user(&self, new: NewUser<'_>) -> Result<(), StoreError> {
        let recovery = serde_json::to_string(new.recovery).map_err(backend)?;
        let u = new.user;
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        if tx.execute("DELETE FROM invites WHERE hash = $1", &[&new.invite.as_slice()]).await.map_err(backend)? != 1 {
            return Err(StoreError::Conflict(Conflict::State));
        }
        tx.execute(
            "INSERT INTO users (id, handle, display_name, fpr, created, disabled, admin, recovery) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                &u.id.as_bytes().as_slice(),
                &u.handle,
                &u.display_name,
                &u.fpr.as_bytes().as_slice(),
                &big(u.created.0)?,
                &u.disabled,
                &u.admin,
                &recovery,
            ],
        )
        .await
        .map_err(on_unique(Conflict::Duplicate))?;
        insert_passkey(&tx, new.passkey).await?;
        insert_audit(&tx, new.audit).await?;
        tx.commit().await.map_err(backend)
    }

    async fn user(&self, user: &Id<User>) -> Result<Option<UserRecord>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt(&format!("{USER_COLUMNS} WHERE id = $1"), &[&user.as_bytes().as_slice()])
            .await
            .map_err(backend)?;
        row.as_ref().map(user_from).transpose()
    }

    async fn user_by_handle(&self, handle: &str) -> Result<Option<UserRecord>, StoreError> {
        let client = self.client().await?;
        let row = client.query_opt(&format!("{USER_COLUMNS} WHERE handle = $1"), &[&handle]).await.map_err(backend)?;
        row.as_ref().map(user_from).transpose()
    }

    async fn passkey(&self, credential_id: &[u8]) -> Result<Option<PasskeyRecord>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt(&format!("{PASSKEY_COLUMNS} WHERE credential_id = $1"), &[&credential_id])
            .await
            .map_err(backend)?;
        row.as_ref().map(passkey_from).transpose()
    }

    async fn passkeys(&self, user: &Id<User>) -> Result<Vec<PasskeyRecord>, StoreError> {
        let client = self.client().await?;
        let rows = client
            .query(
                &format!("{PASSKEY_COLUMNS} WHERE owner = $1 ORDER BY created, credential_id"),
                &[&user.as_bytes().as_slice()],
            )
            .await
            .map_err(backend)?;
        rows.iter().map(passkey_from).collect()
    }

    async fn set_sign_count(&self, credential_id: &[u8], count: u32) -> Result<(), StoreError> {
        let client = self.client().await?;
        client
            .execute(
                "UPDATE passkeys SET sign_count = $1 WHERE credential_id = $2",
                &[&i64::from(count), &credential_id],
            )
            .await
            .map(|_| ())
            .map_err(backend)
    }

    async fn add_passkey(&self, passkey: &PasskeyRecord, audit: &[AuditEvent]) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        insert_passkey(&tx, passkey).await?;
        insert_audit(&tx, audit).await?;
        tx.commit().await.map_err(backend)
    }

    async fn remove_passkey(
        &self,
        user: &Id<User>,
        credential_id: &[u8],
        audit: &[AuditEvent],
    ) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        let owner = user.as_bytes().as_slice();
        tx.execute("SELECT id FROM users WHERE id = $1 FOR UPDATE", &[&owner]).await.map_err(backend)?;
        let count: i64 = tx
            .query_one("SELECT COUNT(*) FROM passkeys WHERE owner = $1", &[&owner])
            .await
            .map_err(backend)?
            .try_get(0)
            .map_err(backend)?;
        if count <= 1 {
            return Err(StoreError::Conflict(Conflict::State));
        }
        let removed = tx
            .execute("DELETE FROM passkeys WHERE owner = $1 AND credential_id = $2", &[&owner, &credential_id])
            .await
            .map_err(backend)?;
        if removed != 1 {
            return Err(StoreError::Conflict(Conflict::State));
        }
        insert_audit(&tx, audit).await?;
        tx.commit().await.map_err(backend)
    }

    async fn recovery_envelope(&self, user: &Id<User>) -> Result<Option<IdentityEnvelope>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt("SELECT recovery FROM users WHERE id = $1", &[&user.as_bytes().as_slice()])
            .await
            .map_err(backend)?;
        row.map(|r| serde_json::from_str(r.try_get::<_, &str>(0).map_err(backend)?).map_err(backend)).transpose()
    }

    async fn set_recovery_envelope(
        &self,
        user: &Id<User>,
        envelope: &IdentityEnvelope,
        audit: &[AuditEvent],
    ) -> Result<(), StoreError> {
        let json = serde_json::to_string(envelope).map_err(backend)?;
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        tx.execute("UPDATE users SET recovery = $1 WHERE id = $2", &[&json, &user.as_bytes().as_slice()])
            .await
            .map_err(backend)?;
        insert_audit(&tx, audit).await?;
        tx.commit().await.map_err(backend)
    }

    async fn create_session(&self, session: &Session, audit: &[AuditEvent]) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        tx.execute(
            "INSERT INTO sessions (id, owner, jkt, created, renewed) VALUES ($1, $2, $3, $4, $5)",
            &[
                &session.id.as_slice(),
                &session.user.as_bytes().as_slice(),
                &session.jkt.as_slice(),
                &big(session.created.0)?,
                &big(session.renewed.0)?,
            ],
        )
        .await
        .map_err(backend)?;
        insert_audit(&tx, audit).await?;
        tx.commit().await.map_err(backend)
    }

    async fn session(&self, session: &[u8; 16]) -> Result<Option<Session>, StoreError> {
        let client = self.client().await?;
        let row = client
            .query_opt("SELECT id, owner, jkt, created, renewed FROM sessions WHERE id = $1", &[&session.as_slice()])
            .await
            .map_err(backend)?;
        row.map(|r| {
            Ok(Session {
                id: array(&r, 0)?,
                user: id(&r, 1)?,
                jkt: array(&r, 2)?,
                created: UnixTime(unsigned(r.try_get(3).map_err(backend)?)?),
                renewed: UnixTime(unsigned(r.try_get(4).map_err(backend)?)?),
            })
        })
        .transpose()
    }

    async fn renew_session(&self, session: &[u8; 16], now: UnixTime) -> Result<(), StoreError> {
        let client = self.client().await?;
        client
            .execute("UPDATE sessions SET renewed = $1 WHERE id = $2", &[&big(now.0)?, &session.as_slice()])
            .await
            .map(|_| ())
            .map_err(backend)
    }

    async fn delete_session(&self, session: &[u8; 16]) -> Result<(), StoreError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(backend)?;
        tx.execute("DELETE FROM access_tokens WHERE session = $1", &[&session.as_slice()]).await.map_err(backend)?;
        tx.execute("DELETE FROM sessions WHERE id = $1", &[&session.as_slice()]).await.map_err(backend)?;
        tx.commit().await.map_err(backend)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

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
    fn schema_names_are_validated() {
        assert!(super::valid_schema("secrets"));
        assert!(super::valid_schema("t123_4"));
        for bad in ["", "1abc", "Secrets", "a;drop", "a b", &"a".repeat(64)] {
            assert!(!super::valid_schema(bad), "{bad}");
        }
    }
}
