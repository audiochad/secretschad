use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use auth_chad_core::row::Table;
use auth_chad_core::sql::Sql;
use auth_chad_core::store::{Query, RawRow};
use auth_chad_core::{Prefix, Reader, Value, Writes};
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params};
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

const SCHEMA: &str = include_str!("schema.sql");
/// Versions 1 to 8 were drafts with their own account tables.
const VERSION: i64 = 103;
/// From version 100: the address of a profile.
const TO_101: &str = "ALTER TABLE profiles ADD COLUMN email TEXT;";
/// From version 101: the envelopes of user devices are authchad's. Those devices are approved again.
const TO_102: &str = "DROP TABLE device_envelopes;";
/// From version 102: X-Wing keys (`key || binding`), and the suite of each wrap. Every earlier wrap is `x25519`.
const TO_103: &str =
    "ALTER TABLE public_keys ADD COLUMN xwing BLOB; ALTER TABLE wraps ADD COLUMN suite TEXT NOT NULL DEFAULT 'x25519';";
const KIND_USER: i64 = 0;
const KIND_DEVICE: i64 = 1;

struct Inner {
    sql: Sql,
    writer: Mutex<Connection>,
    readers: Vec<Mutex<Connection>>,
    next: AtomicUsize,
}

#[derive(Clone)]
pub struct SqliteStore {
    inner: Arc<Inner>,
}

fn backend<E>(_: E) -> StoreError {
    StoreError::Backend
}

fn configure(conn: &Connection, wal: bool) -> rusqlite::Result<()> {
    if wal {
        conn.pragma_update(None, "journal_mode", "WAL")?;
    }
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.busy_timeout(std::time::Duration::from_secs(5))
}

fn migrate(conn: &mut Connection, sql: &Sql) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(backend)?;
    let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(backend)?;
    match version {
        0 => {
            tx.execute_batch(SCHEMA).map_err(backend)?;
            tx.pragma_update(None, "user_version", VERSION).map_err(backend)?;
        }
        100..=102 => {
            let steps = [(100, TO_101), (101, TO_102), (102, TO_103)];
            for (_, sql) in steps.iter().filter(|(from, _)| *from >= version) {
                tx.execute_batch(sql).map_err(backend)?;
            }
            tx.pragma_update(None, "user_version", VERSION).map_err(backend)?;
        }
        VERSION => {}
        _ => return Err(StoreError::Backend),
    }
    auth_chad_sqlite::migrate(&tx, sql, &[]).map_err(backend)?;
    tx.commit().map_err(backend)
}

impl SqliteStore {
    pub fn open(path: &Path, readers: usize) -> Result<Self, StoreError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let read_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        Self::build(
            || Connection::open_with_flags(path, flags),
            || Connection::open_with_flags(path, read_flags),
            readers,
            true,
        )
    }

    pub fn memory(name: &str) -> Result<Self, StoreError> {
        let uri = format!("file:{name}?mode=memory&cache=shared");
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        Self::build(|| Connection::open_with_flags(&uri, flags), || Connection::open_with_flags(&uri, flags), 2, false)
    }

    fn build(
        open_writer: impl Fn() -> rusqlite::Result<Connection>,
        open_reader: impl Fn() -> rusqlite::Result<Connection>,
        readers: usize,
        wal: bool,
    ) -> Result<Self, StoreError> {
        let mut writer = open_writer().map_err(backend)?;
        configure(&writer, wal).map_err(backend)?;
        let sql = auth_chad_sqlite::sql(&Prefix::default());
        migrate(&mut writer, &sql)?;
        let readers = (0..readers.max(1))
            .map(|_| {
                let conn = open_reader()?;
                configure(&conn, false)?;
                Ok(Mutex::new(conn))
            })
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(backend)?;
        Ok(Self { inner: Arc::new(Inner { sql, writer: Mutex::new(writer), readers, next: AtomicUsize::new(0) }) })
    }

    async fn read<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let i = inner.next.fetch_add(1, Ordering::Relaxed) % inner.readers.len();
            let conn = inner.readers.get(i).ok_or(StoreError::Backend)?.lock().map_err(backend)?;
            f(&conn)
        })
        .await
        .map_err(backend)?
    }

    async fn write<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let mut conn = inner.writer.lock().map_err(backend)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(backend)?;
            let out = f(&tx)?;
            tx.commit().map_err(backend)?;
            Ok(out)
        })
        .await
        .map_err(backend)?
    }
}

fn blob<K: IdKind>(id: &Id<K>) -> [u8; 16] {
    *id.as_bytes()
}

fn principal_parts(p: &Principal) -> (i64, [u8; 16]) {
    match p {
        Principal::User(u) => (KIND_USER, blob(u)),
        Principal::Device(d) => (KIND_DEVICE, blob(d)),
    }
}

fn principal_from(kind: i64, bytes: [u8; 16]) -> Result<Principal, StoreError> {
    match kind {
        KIND_USER => Ok(Principal::User(Id::<User>::from_bytes(bytes))),
        KIND_DEVICE => Ok(Principal::Device(Id::<Device>::from_bytes(bytes))),
        _ => Err(StoreError::Backend),
    }
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<String, StoreError> {
    serde_json::to_string(value).map_err(backend)
}

fn from_json<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, StoreError> {
    serde_json::from_str(text).map_err(backend)
}

fn seq(n: u64) -> Result<i64, StoreError> {
    i64::try_from(n).map_err(backend)
}

fn is_constraint(e: &rusqlite::Error) -> bool {
    e.sqlite_error_code() == Some(ErrorCode::ConstraintViolation)
}
type KeyRow = ([u8; 32], [u8; 32], Option<Vec<u8>>);
type WrapRow = (Vec<u8>, u32, i64, [u8; 16], Vec<u8>, String);
type RecordRow = (Id<Env>, Id<Secret>, u64, [u8; HASH_LEN], String);

fn wrap_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WrapRow> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?))
}

fn query_bodies<T: serde::de::DeserializeOwned>(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<Vec<T>, StoreError> {
    let mut stmt = conn.prepare_cached(sql).map_err(backend)?;
    let rows = stmt.query_map(params, |r| r.get::<_, String>(0)).map_err(backend)?;
    rows.map(|r| r.map_err(backend).and_then(|text| from_json(&text))).collect()
}

struct OwnedCommit {
    project: [u8; 16],
    expected_seq: u64,
    entries: Vec<(u64, String)>,
    wraps: Vec<(Wrap, Vec<u8>)>,
    records: Vec<RecordRow>,
    access: Vec<(Principal, bool)>,
    rotated: Vec<[u8; 16]>,
    rewrapped: Option<Principal>,
    replaced: Vec<(Wrap, Vec<u8>)>,
    dropped: Vec<WrapSlot>,
    audit: Vec<AuditEvent>,
}

fn own(commit: &Commit<'_>) -> Result<OwnedCommit, StoreError> {
    let mut entries = Vec::with_capacity(commit.entries.len());
    for e in commit.entries {
        if e.entry.project_id != *commit.project {
            return Err(StoreError::Conflict(Conflict::Head));
        }
        entries.push((e.entry.seq, to_json(e)?));
    }
    let mut records = Vec::with_capacity(commit.records.len());
    for r in commit.records {
        let b = &r.body;
        if b.project_id != *commit.project {
            return Err(StoreError::Conflict(Conflict::Version));
        }
        records.push((b.env_id, b.secret_id, b.version, b.name_hmac, to_json(r)?));
    }
    let owned = OwnedCommit {
        project: blob(commit.project),
        expected_seq: commit.expected_seq,
        entries,
        wraps: commit.wraps.iter().map(|w| (w.clone(), w.sealed.to_vec())).collect(),
        records,
        access: commit.access.iter().map(|a| (a.principal, a.visible)).collect(),
        rotated: commit.rotated.iter().map(blob).collect(),
        rewrapped: commit.rewrapped,
        replaced: commit.replaced.iter().map(|w| (w.clone(), w.sealed.to_vec())).collect(),
        dropped: commit.dropped.to_vec(),
        audit: commit.audit.to_vec(),
    };
    Ok(owned)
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

fn insert_audit(tx: &Transaction<'_>, events: &[AuditEvent]) -> Result<(), StoreError> {
    let mut insert = tx
        .prepare_cached(
            "INSERT INTO audit (time, kind, actor, device, ip, action, project, env, secret, number)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .map_err(backend)?;
    for e in events {
        let (kind, actor) = e.actor.as_ref().map(principal_parts).unzip();
        insert
            .execute(params![
                seq(e.time.0)?,
                kind,
                actor,
                e.device.as_ref().map(blob),
                e.ip.map(ip_bytes),
                e.action.as_str(),
                e.project.as_ref().map(blob),
                e.env.as_ref().map(blob),
                e.secret.as_ref().map(blob),
                e.number.map(seq).transpose()?,
            ])
            .map_err(backend)?;
    }
    Ok(())
}

fn apply_access(tx: &Transaction<'_>, c: &OwnedCommit) -> Result<(), StoreError> {
    insert_audit(tx, &c.audit)?;
    if c.entries.is_empty() {
        let mut flagged =
            tx.prepare_cached("SELECT 1 FROM rotation_required WHERE project = ?1 AND env = ?2").map_err(backend)?;
        for (env, ..) in &c.records {
            if flagged.exists(params![&c.project, blob(env)]).map_err(backend)? {
                return Err(StoreError::Conflict(Conflict::RotationRequired));
            }
        }
    }
    for env in &c.rotated {
        tx.execute("DELETE FROM rotation_required WHERE project = ?1 AND env = ?2", params![&c.project, env])
            .map_err(backend)?;
    }
    for (principal, visible) in &c.access {
        let (kind, who) = principal_parts(principal);
        let sql = if *visible {
            "INSERT OR IGNORE INTO project_access (project, kind, principal) VALUES (?1, ?2, ?3)"
        } else {
            "DELETE FROM project_access WHERE project = ?1 AND kind = ?2 AND principal = ?3"
        };
        tx.execute(sql, params![&c.project, kind, who]).map_err(backend)?;
    }
    Ok(())
}

/// Each re-wrap replaces the `x25519` wrap of its slot; a slot without one fails the whole commit.
fn replace_wraps(tx: &Transaction<'_>, c: &OwnedCommit) -> Result<(), StoreError> {
    let mut replace_wrap = tx
        .prepare_cached(
            "UPDATE wraps SET sealed = ?1, suite = ?2
             WHERE project = ?3 AND env = ?4 AND epoch = ?5 AND kind = ?6 AND recipient = ?7 AND suite = 'x25519'",
        )
        .map_err(backend)?;
    for (w, sealed) in &c.replaced {
        let (kind, recipient) = principal_parts(&w.recipient);
        let suite = w.sealed.suite().as_str();
        let changed = replace_wrap
            .execute(params![sealed, suite, &c.project, blob(&w.env), w.epoch, kind, recipient])
            .map_err(backend)?;
        if changed != 1 {
            return Err(StoreError::Conflict(Conflict::State));
        }
    }
    Ok(())
}

fn apply(tx: &Transaction<'_>, c: &OwnedCommit) -> Result<(), StoreError> {
    let conflict = |k| Err(StoreError::Conflict(k));
    let head: i64 = tx
        .query_row("SELECT head FROM projects WHERE id = ?1", [&c.project], |r| r.get(0))
        .optional()
        .map_err(backend)?
        .unwrap_or(0);
    let head = u64::try_from(head).map_err(backend)?;
    if head != c.expected_seq {
        return conflict(Conflict::Head);
    }
    if !c.entries.is_empty() {
        let new_head = seq(c.expected_seq + c.entries.len() as u64)?;
        tx.execute(
            "INSERT INTO projects (id, head) VALUES (?1, ?2) ON CONFLICT (id) DO UPDATE SET head = excluded.head",
            params![&c.project, new_head],
        )
        .map_err(backend)?;
        let mut insert =
            tx.prepare_cached("INSERT INTO log_entries (project, seq, body) VALUES (?1, ?2, ?3)").map_err(backend)?;
        for (i, (s, body)) in c.entries.iter().enumerate() {
            if *s != c.expected_seq + 1 + i as u64 {
                return conflict(Conflict::Head);
            }
            insert.execute(params![&c.project, seq(*s)?, body]).map_err(backend)?;
        }
    }
    if let Some(who) = &c.rewrapped {
        let (kind, recipient) = principal_parts(who);
        tx.execute(
            "DELETE FROM wraps WHERE project = ?1 AND kind = ?2 AND recipient = ?3",
            params![&c.project, kind, recipient],
        )
        .map_err(backend)?;
    }
    for slot in &c.dropped {
        let (kind, recipient) = principal_parts(&slot.recipient);
        tx.execute(
            "DELETE FROM wraps WHERE project = ?1 AND env = ?2 AND epoch = ?3 AND kind = ?4 AND recipient = ?5",
            params![&c.project, blob(&slot.env), slot.epoch, kind, recipient],
        )
        .map_err(backend)?;
    }
    replace_wraps(tx, c)?;
    let mut insert_wrap = tx
        .prepare_cached(
            "INSERT INTO wraps (project, env, epoch, kind, recipient, sealed, suite) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .map_err(backend)?;
    for (w, sealed) in &c.wraps {
        let (kind, recipient) = principal_parts(&w.recipient);
        let suite = w.sealed.suite().as_str();
        match insert_wrap.execute(params![&c.project, blob(&w.env), w.epoch, kind, recipient, sealed, suite]) {
            Err(e) if is_constraint(&e) => return conflict(Conflict::Duplicate),
            other => other.map_err(backend)?,
        };
    }
    let mut current = tx
        .prepare_cached("SELECT version FROM secrets WHERE project = ?1 AND env = ?2 AND secret = ?3")
        .map_err(backend)?;
    let mut clear_name = tx
        .prepare_cached("UPDATE secrets SET name_hmac = NULL WHERE project = ?1 AND env = ?2 AND secret = ?3")
        .map_err(backend)?;
    let mut insert_record = tx
        .prepare_cached("INSERT INTO records (project, env, secret, version, body) VALUES (?1, ?2, ?3, ?4, ?5)")
        .map_err(backend)?;
    for (env, secret, version, _, body) in &c.records {
        let latest: i64 = current
            .query_row(params![&c.project, blob(env), blob(secret)], |r| r.get(0))
            .optional()
            .map_err(backend)?
            .unwrap_or(0);
        let latest = u64::try_from(latest).map_err(backend)?;
        if latest + 1 != *version {
            return conflict(Conflict::Version);
        }
        clear_name.execute(params![&c.project, blob(env), blob(secret)]).map_err(backend)?;
        match insert_record.execute(params![&c.project, blob(env), blob(secret), seq(*version)?, body]) {
            Err(e) if is_constraint(&e) => return conflict(Conflict::Version),
            other => other.map_err(backend)?,
        };
    }
    let mut owner = tx
        .prepare_cached("SELECT secret FROM secrets WHERE project = ?1 AND env = ?2 AND name_hmac = ?3")
        .map_err(backend)?;
    let mut upsert = tx
        .prepare_cached(
            "INSERT INTO secrets (project, env, secret, version, name_hmac) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (project, env, secret) DO UPDATE SET version = excluded.version, name_hmac = excluded.name_hmac",
        )
        .map_err(backend)?;
    for (env, secret, version, name_hmac, _) in &c.records {
        let other: Option<[u8; 16]> =
            owner.query_row(params![&c.project, blob(env), name_hmac], |r| r.get(0)).optional().map_err(backend)?;
        if let Some(other) = other.filter(|o| o != secret.as_bytes()) {
            return conflict(Conflict::Name(Id::from_bytes(other)));
        }
        upsert.execute(params![&c.project, blob(env), blob(secret), seq(*version)?, name_hmac]).map_err(backend)?;
    }
    apply_access(tx, c)
}

impl KeyStore for SqliteStore {
    async fn keys(&self, fingerprints: &[Fingerprint]) -> Result<Vec<PublicKeys>, StoreError> {
        let fprs: Vec<[u8; 20]> = fingerprints.iter().map(|f| *f.as_bytes()).collect();
        self.read(move |c| {
            let mut stmt =
                c.prepare_cached("SELECT sig, enc, xwing FROM public_keys WHERE fpr = ?1").map_err(backend)?;
            let mut out = Vec::with_capacity(fprs.len());
            for fpr in &fprs {
                let row: Option<KeyRow> =
                    stmt.query_row([fpr], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional().map_err(backend)?;
                if let Some((sig, enc, xwing)) = row {
                    let sig = VerifyingKey::from_bytes(&sig).map_err(backend)?;
                    let xwing = xwing.map(|x| XWingKey::from_slice(&sig, &x)).transpose().map_err(backend)?;
                    out.push(PublicKeys { sig, enc: EncryptionPublic(enc), xwing });
                }
            }
            Ok(out)
        })
        .await
    }

    async fn put_keys(&self, keys: &PublicKeys) -> Result<(), StoreError> {
        let (fpr, sig, enc) = (*keys.fingerprint().as_bytes(), keys.sig.to_bytes(), keys.enc.0);
        let xwing = keys.xwing.as_ref().map(XWingKey::to_vec);
        self.write(move |tx| {
            tx.execute(
                "INSERT INTO public_keys (fpr, sig, enc, xwing) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (fpr) DO UPDATE SET xwing = excluded.xwing
                 WHERE public_keys.xwing IS NULL AND excluded.xwing IS NOT NULL",
                params![fpr, sig, enc, xwing],
            )
            .map(|_| ())
            .map_err(backend)
        })
        .await
    }
}

impl ProjectStore for SqliteStore {
    async fn log_entries(&self, project: &Id<Project>) -> Result<Vec<SignedEntry>, StoreError> {
        let project = blob(project);
        self.read(move |c| query_bodies(c, "SELECT body FROM log_entries WHERE project = ?1 ORDER BY seq", [&project]))
            .await
    }

    async fn wraps(
        &self,
        project: &Id<Project>,
        recipient: &Principal,
        env: Option<&Id<Env>>,
    ) -> Result<Vec<Wrap>, StoreError> {
        let (project, recipient) = (blob(project), *recipient);
        let env = env.map(blob);
        self.read(move |c| {
            let (kind, who) = principal_parts(&recipient);
            let mut stmt = c
                .prepare_cached(
                    "SELECT env, epoch, kind, recipient, sealed, suite FROM wraps
                     WHERE project = ?1 AND kind = ?2 AND recipient = ?3 AND (?4 IS NULL OR env = ?4)
                     ORDER BY env, epoch",
                )
                .map_err(backend)?;
            let rows = stmt.query_map(params![project, kind, who, env], wrap_from_row).map_err(backend)?;
            rows.map(|row| {
                let (env, epoch, kind, who, sealed, suite) = row.map_err(backend)?;
                Ok(Wrap {
                    env: Id::from_bytes(env.as_slice().try_into().map_err(backend)?),
                    epoch,
                    recipient: principal_from(kind, who)?,
                    sealed: EnvKeyWrap::from_parts(Suite::parse(&suite).map_err(backend)?, &sealed).map_err(backend)?,
                })
            })
            .collect()
        })
        .await
    }

    async fn wrap_recipients(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        epoch: u32,
    ) -> Result<Vec<Principal>, StoreError> {
        let (project, env) = (blob(project), blob(env));
        self.read(move |c| {
            let mut stmt = c
                .prepare_cached("SELECT kind, recipient FROM wraps WHERE project = ?1 AND env = ?2 AND epoch = ?3")
                .map_err(backend)?;
            let rows = stmt.query_map(params![project, env, epoch], |r| Ok((r.get(0)?, r.get(1)?))).map_err(backend)?;
            rows.map(|row| row.map_err(backend).and_then(|(kind, who)| principal_from(kind, who))).collect()
        })
        .await
    }

    async fn wrap_slots(&self, project: &Id<Project>, suite: Suite) -> Result<Vec<WrapSlot>, StoreError> {
        let project = blob(project);
        self.read(move |c| {
            let mut stmt = c
                .prepare_cached("SELECT env, epoch, kind, recipient FROM wraps WHERE project = ?1 AND suite = ?2")
                .map_err(backend)?;
            let rows = stmt
                .query_map(params![project, suite.as_str()], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u32>(1)?, r.get(2)?, r.get(3)?))
                })
                .map_err(backend)?;
            rows.map(|row| {
                let (env, epoch, kind, who) = row.map_err(backend)?;
                let env = Id::from_bytes(env.as_slice().try_into().map_err(backend)?);
                Ok(WrapSlot { env, epoch, recipient: principal_from(kind, who)? })
            })
            .collect()
        })
        .await
    }

    async fn latest_records(&self, project: &Id<Project>, env: &Id<Env>) -> Result<Vec<Record>, StoreError> {
        let (project, env) = (blob(project), blob(env));
        self.read(move |c| {
            query_bodies(
                c,
                "SELECT r.body FROM secrets s JOIN records r
                 ON r.project = s.project AND r.env = s.env AND r.secret = s.secret AND r.version = s.version
                 WHERE s.project = ?1 AND s.env = ?2 ORDER BY s.secret",
                params![project, env],
            )
        })
        .await
    }

    async fn latest_record(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> Result<Option<Record>, StoreError> {
        let (project, env, secret) = (blob(project), blob(env), blob(secret));
        self.read(move |c| {
            let mut found: Vec<Record> = query_bodies(
                c,
                "SELECT r.body FROM secrets s JOIN records r
                 ON r.project = s.project AND r.env = s.env AND r.secret = s.secret AND r.version = s.version
                 WHERE s.project = ?1 AND s.env = ?2 AND s.secret = ?3",
                params![project, env, secret],
            )?;
            Ok(found.pop())
        })
        .await
    }

    async fn record_by_name(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        name_hmac: &[u8; HASH_LEN],
    ) -> Result<Option<Record>, StoreError> {
        let (project, env, name_hmac) = (blob(project), blob(env), *name_hmac);
        self.read(move |c| {
            let mut found: Vec<Record> = query_bodies(
                c,
                "SELECT r.body FROM secrets s JOIN records r
                 ON r.project = s.project AND r.env = s.env AND r.secret = s.secret AND r.version = s.version
                 WHERE s.project = ?1 AND s.env = ?2 AND s.name_hmac = ?3",
                params![project, env, name_hmac],
            )?;
            Ok(found.pop())
        })
        .await
    }

    async fn record_versions(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> Result<Vec<Record>, StoreError> {
        let (project, env, secret) = (blob(project), blob(env), blob(secret));
        self.read(move |c| {
            query_bodies(
                c,
                "SELECT body FROM records WHERE project = ?1 AND env = ?2 AND secret = ?3 ORDER BY version",
                params![project, env, secret],
            )
        })
        .await
    }

    async fn commit(&self, batch: Batch<'_>) -> Result<(), StoreError> {
        let owned = OwnedBatch::of(batch)?;
        let inner = Arc::clone(&self.inner);
        self.write(move |tx| owned.apply(tx, &inner.sql)).await
    }

    async fn rotation_required(&self, project: &Id<Project>) -> Result<Vec<Id<Env>>, StoreError> {
        let project = blob(project);
        self.read(move |c| {
            let mut stmt = c
                .prepare_cached("SELECT env FROM rotation_required WHERE project = ?1 ORDER BY env")
                .map_err(backend)?;
            let rows = stmt.query_map([project], |r| r.get::<_, [u8; 16]>(0)).map_err(backend)?;
            rows.map(|r| r.map(Id::from_bytes).map_err(backend)).collect()
        })
        .await
    }

    async fn projects(&self) -> Result<Vec<Id<Project>>, StoreError> {
        self.read(move |c| {
            let mut stmt = c.prepare_cached("SELECT id FROM projects ORDER BY id").map_err(backend)?;
            let rows = stmt.query_map([], |r| r.get::<_, [u8; 16]>(0)).map_err(backend)?;
            rows.map(|r| r.map(Id::from_bytes).map_err(backend)).collect()
        })
        .await
    }

    async fn projects_for(&self, who: &Principal) -> Result<Vec<Id<Project>>, StoreError> {
        let (kind, principal) = principal_parts(who);
        self.read(move |c| {
            let mut stmt = c
                .prepare_cached(
                    "SELECT project FROM project_access WHERE kind = ?1 AND principal = ?2 ORDER BY project",
                )
                .map_err(backend)?;
            let rows = stmt.query_map(params![kind, principal], |r| r.get::<_, [u8; 16]>(0)).map_err(backend)?;
            rows.map(|r| r.map(Id::from_bytes).map_err(backend)).collect()
        })
        .await
    }
}

struct OwnedBatch {
    projects: Vec<OwnedCommit>,
    auth: Writes,
    profile: Option<Profile>,
    fingerprint: Option<([u8; 16], [u8; 20])>,
    email: Option<([u8; 16], String)>,
    flags: Vec<([u8; 16], [u8; 16])>,
    seen: Vec<([u8; 16], usize)>,
    deleted: Option<[u8; 16]>,
    project_gone: Option<([u8; 16], u64)>,
}

impl OwnedBatch {
    fn of(batch: Batch<'_>) -> Result<Self, StoreError> {
        Ok(Self {
            projects: batch.projects.iter().map(own).collect::<Result<_, _>>()?,
            auth: batch.auth,
            profile: batch.new_profile.cloned(),
            fingerprint: batch.new_fingerprint.map(|(u, f)| (blob(u), *f.as_bytes())),
            email: batch.new_email.map(|(u, e)| (blob(u), e.to_owned())),
            flags: batch.rotation_flags.iter().map(|(p, e)| (blob(p), blob(e))).collect(),
            seen: batch.projects_seen.iter().map(|(u, n)| (blob(u), *n)).collect(),
            deleted: batch.delete_profile.map(blob),
            project_gone: batch.delete_project.map(|(p, head)| (blob(p), head)),
        })
    }

    fn apply(self, tx: &Transaction<'_>, sql: &Sql) -> Result<(), StoreError> {
        for (user, seen) in &self.seen {
            let visible = "SELECT COUNT(*) FROM project_access WHERE kind = ?1 AND principal = ?2";
            let projects: i64 = tx.query_row(visible, params![KIND_USER, user], |r| r.get(0)).map_err(backend)?;
            if usize::try_from(projects).ok() != Some(*seen) {
                return Err(StoreError::Conflict(Conflict::Projects));
            }
        }
        auth_chad_sqlite::apply(tx, sql, self.auth)?;
        for c in &self.projects {
            apply(tx, c)?;
        }
        let run = |sql: &str, params: &[&dyn rusqlite::ToSql]| tx.execute(sql, params).map_err(backend);
        if let Some(p) = &self.profile {
            let sql = "INSERT INTO profiles (owner, display_name, fpr, admin, email) VALUES (?1, ?2, ?3, ?4, ?5)";
            match tx.execute(sql, params![blob(&p.user), p.display_name, p.fpr.as_bytes(), p.admin, p.email]) {
                Err(e) if is_constraint(&e) => return Err(StoreError::Conflict(Conflict::Duplicate)),
                other => other.map_err(backend)?,
            };
        }
        if let Some((user, fpr)) = &self.fingerprint {
            let visible = "SELECT COUNT(*) FROM project_access WHERE kind = ?1 AND principal = ?2";
            let projects: i64 = tx.query_row(visible, params![KIND_USER, user], |r| r.get(0)).map_err(backend)?;
            if usize::try_from(projects).ok() != Some(self.projects.len()) {
                return Err(StoreError::Conflict(Conflict::Projects));
            }
            if run("UPDATE profiles SET fpr = ?1 WHERE owner = ?2", &[fpr, user])? != 1 {
                return Err(StoreError::Conflict(Conflict::State));
            }
        }
        if let Some((user, email)) = &self.email
            && tx.execute("UPDATE profiles SET email = ?1 WHERE owner = ?2", params![email, user]).map_err(backend)?
                != 1
        {
            return Err(StoreError::Conflict(Conflict::State));
        }
        for (project, env) in &self.flags {
            run("INSERT OR IGNORE INTO rotation_required (project, env) VALUES (?1, ?2)", &[project, env])?;
        }
        if let Some((project, expected)) = &self.project_gone {
            let head: Option<i64> = tx
                .query_row("SELECT head FROM projects WHERE id = ?1", [project], |r| r.get(0))
                .optional()
                .map_err(backend)?;
            if head.and_then(|h| u64::try_from(h).ok()) != Some(*expected) {
                return Err(StoreError::Conflict(Conflict::Head));
            }
            for table in ["records", "secrets", "wraps", "project_access", "rotation_required", "log_entries", "audit"]
            {
                run(&format!("DELETE FROM {table} WHERE project = ?1"), &[project])?;
            }
            run("DELETE FROM projects WHERE id = ?1", &[project])?;
        }
        if let Some(user) = &self.deleted {
            let visible = "SELECT COUNT(*) FROM project_access WHERE kind = ?1 AND principal = ?2";
            let projects: i64 = tx.query_row(visible, params![KIND_USER, user], |r| r.get(0)).map_err(backend)?;
            if projects != 0 {
                return Err(StoreError::Conflict(Conflict::Projects));
            }
            if run("DELETE FROM profiles WHERE owner = ?1", &[user])? != 1 {
                return Err(StoreError::Conflict(Conflict::State));
            }
        }
        Ok(())
    }
}

impl Reader for SqliteStore {
    async fn get_raw(
        &self,
        table: &'static Table,
        key: &[Value],
    ) -> Result<Option<RawRow>, auth_chad_core::StoreError> {
        let (inner, key) = (Arc::clone(&self.inner), key.to_vec());
        self.read(move |c| Ok(auth_chad_sqlite::get(c, &inner.sql, table, &key)?))
            .await
            .map_err(|_| auth_chad_core::StoreError)
    }

    async fn find_raw(&self, query: &Query) -> Result<Vec<RawRow>, auth_chad_core::StoreError> {
        let (inner, query) = (Arc::clone(&self.inner), query.clone());
        self.read(move |c| Ok(auth_chad_sqlite::find(c, &inner.sql, &query)?))
            .await
            .map_err(|_| auth_chad_core::StoreError)
    }
}

impl Health for SqliteStore {
    async fn ping(&self) -> Result<(), StoreError> {
        self.read(|c| c.query_row("SELECT 1", [], |_| Ok(())).map_err(backend)).await
    }
}

impl ProfileStore for SqliteStore {
    async fn profile(&self, user: &Id<User>) -> Result<Option<Profile>, StoreError> {
        let (user, id) = (*user, blob(user));
        self.read(move |c| {
            let sql = "SELECT display_name, fpr, admin, email FROM profiles WHERE owner = ?1";
            let mut stmt = c.prepare_cached(sql).map_err(backend)?;
            let row: Option<(String, [u8; 20], bool, Option<String>)> = stmt
                .query_row([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .optional()
                .map_err(backend)?;
            let profile = |(display_name, fpr, admin, email)| Profile {
                user,
                display_name,
                fpr: Fingerprint::from_bytes(fpr),
                admin,
                email,
            };
            Ok(row.map(profile))
        })
        .await
    }

    async fn prune_expired(&self, now: UnixTime) -> Result<u64, StoreError> {
        let inner = Arc::clone(&self.inner);
        let now = auth_chad_core::UnixTime(now.0);
        self.write(move |tx| Ok(auth_chad_sqlite::prune(tx, &inner.sql, now)?)).await
    }
}

fn unix(t: i64) -> Result<UnixTime, StoreError> {
    u64::try_from(t).map(UnixTime).map_err(backend)
}

const AUDIT_COLUMNS: &str = "SELECT id, time, kind, actor, device, ip, action, project, env, secret, number FROM audit";

struct AuditRow {
    id: i64,
    time: i64,
    actor: Option<(i64, [u8; 16])>,
    device: Option<[u8; 16]>,
    ip: Option<Vec<u8>>,
    action: String,
    project: Option<[u8; 16]>,
    env: Option<[u8; 16]>,
    secret: Option<[u8; 16]>,
    number: Option<i64>,
}

fn audit_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuditRow> {
    Ok(AuditRow {
        id: r.get(0)?,
        time: r.get(1)?,
        actor: r.get::<_, Option<i64>>(2)?.zip(r.get::<_, Option<[u8; 16]>>(3)?),
        device: r.get(4)?,
        ip: r.get(5)?,
        action: r.get(6)?,
        project: r.get(7)?,
        env: r.get(8)?,
        secret: r.get(9)?,
        number: r.get(10)?,
    })
}

fn audit_from(r: &AuditRow) -> Result<(u64, AuditEvent), StoreError> {
    let event = AuditEvent {
        time: unix(r.time)?,
        actor: r.actor.map(|(kind, who)| principal_from(kind, who)).transpose()?,
        device: r.device.map(Id::from_bytes),
        ip: r.ip.as_deref().map(ip_from).transpose()?,
        action: AuditAction::parse(&r.action).ok_or(StoreError::Backend)?,
        project: r.project.map(Id::from_bytes),
        env: r.env.map(Id::from_bytes),
        secret: r.secret.map(Id::from_bytes),
        number: r.number.map(u64::try_from).transpose().map_err(backend)?,
    };
    Ok((u64::try_from(r.id).map_err(backend)?, event))
}

impl AuditStore for SqliteStore {
    async fn append_audit(&self, events: &[AuditEvent]) -> Result<(), StoreError> {
        let events = events.to_vec();
        self.write(move |tx| insert_audit(tx, &events)).await
    }

    async fn audit(
        &self,
        project: &Id<Project>,
        before: Option<u64>,
        limit: u32,
    ) -> Result<Vec<(u64, AuditEvent)>, StoreError> {
        let of = blob(project);
        let before = before.and_then(|b| i64::try_from(b).ok()).unwrap_or(i64::MAX);
        self.read(move |c| {
            let mut stmt = c
                .prepare_cached(&format!("{AUDIT_COLUMNS} WHERE project = ?1 AND id < ?2 ORDER BY id DESC LIMIT ?3"))
                .map_err(backend)?;
            let rows = stmt.query_map(params![of, before, limit], audit_row).map_err(backend)?;
            rows.map(|r| r.map_err(backend).and_then(|r| audit_from(&r))).collect()
        })
        .await
    }

    async fn prune_audit(&self, events: UnixTime, ips: UnixTime) -> Result<(), StoreError> {
        let time = |t: UnixTime| auth_chad_core::UnixTime(t.0);
        let (account, addresses) = (time(events), time(ips));
        let (events, ips) = (seq(events.0)?, seq(ips.0)?);
        let inner = Arc::clone(&self.inner);
        self.write(move |tx| {
            auth_chad_sqlite::prune_events(tx, &inner.sql, account, addresses)?;
            tx.execute("DELETE FROM audit WHERE time < ?1", [events]).map_err(backend)?;
            tx.execute("UPDATE audit SET ip = NULL WHERE ip IS NOT NULL AND time < ?1", [ips]).map_err(backend)?;
            Ok(())
        })
        .await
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

    fn store() -> super::SqliteStore {
        super::SqliteStore::memory(&format!("conformance-{}", NEXT.fetch_add(1, Ordering::Relaxed))).unwrap()
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(f)
    }

    secrets_store_tests::conformance!(store(), block_on);

    #[test]
    fn file_database_persists_and_migrates_once() {
        use secrets_server_app::KeyStore;
        let dir = std::env::temp_dir().join(format!("secrets-store-sqlite-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.db");
        let keys = secrets_store_tests::fixtures::Person::new(1).public();
        {
            let store = super::SqliteStore::open(&path, 2).unwrap();
            block_on(store.put_keys(&keys)).unwrap();
        }
        let store = super::SqliteStore::open(&path, 2).unwrap();
        assert_eq!(block_on(store.keys(&[keys.fingerprint()])).unwrap(), vec![keys]);
        let conn = rusqlite::Connection::open(&path).unwrap();
        let mode: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0)).unwrap();
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!((mode.as_str(), version), ("wal", 103));
        drop((store, conn));
        std::fs::remove_dir_all(&dir).unwrap();
    }
    #[test]
    fn a_version_100_database_gets_addresses_and_keeps_its_profiles() {
        use secrets_core::envelope::{EnvKeyRef, wrap_env_key_x25519};
        use secrets_server_app::{Batch, KeyStore, Profile, ProfileStore};
        use secrets_store_tests::fixtures::{ENV, PROJECT, SeqRng, env_key};
        let dir = std::env::temp_dir().join(format!("secrets-store-sqlite-v100-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.db");
        let jane = secrets_store_tests::fixtures::Person::new(3);
        let fpr = jane.public().fingerprint();
        let at = EnvKeyRef { project: &PROJECT, env: &ENV, epoch: 1 };
        let old_wrap =
            wrap_env_key_x25519(&mut SeqRng(1), &env_key(&ENV, 1), at, &jane.id, &jane.public().enc).unwrap();
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(include_str!("schema-100.sql")).unwrap();
            conn.pragma_update(None, "user_version", 100).unwrap();
            let sql = "INSERT INTO profiles (owner, display_name, fpr, admin) VALUES (?1, 'Jane Doe', ?2, 1)";
            conn.execute(sql, rusqlite::params![jane.id.as_bytes(), fpr.as_bytes()]).unwrap();
            let sql = "INSERT INTO public_keys (fpr, sig, enc) VALUES (?1, ?2, ?3)";
            let (sig, enc) = (jane.public().sig.to_bytes(), jane.public().enc.0);
            conn.execute(sql, rusqlite::params![fpr.as_bytes(), sig, enc]).unwrap();
            conn.execute("INSERT INTO projects (id, head) VALUES (?1, 0)", [PROJECT.as_bytes()]).unwrap();
            let sql = "INSERT INTO wraps (project, env, epoch, kind, recipient, sealed) VALUES (?1, ?2, 1, 0, ?3, ?4)";
            let params = rusqlite::params![PROJECT.as_bytes(), ENV.as_bytes(), jane.id.as_bytes(), old_wrap.to_vec()];
            conn.execute(sql, params).unwrap();
        }
        let store = super::SqliteStore::open(&path, 1).unwrap();
        let old_keys = secrets_core::keys::PublicKeys { xwing: None, ..jane.public() };
        assert_eq!(block_on(store.keys(&[fpr])).unwrap(), vec![old_keys], "a key from before X-Wing");
        let wraps =
            block_on(secrets_server_app::ProjectStore::wraps(&store, &PROJECT, &jane.principal(), None)).unwrap();
        assert_eq!(wraps.iter().map(|w| &w.sealed).collect::<Vec<_>>(), vec![&old_wrap], "a wrap from before suites");
        let old = Profile { user: jane.id, display_name: "Jane Doe".into(), fpr, admin: true, email: None };
        assert_eq!(block_on(store.profile(&jane.id)).unwrap(), Some(old.clone()));
        let batch = Batch { new_email: Some((&jane.id, "Jane@example.com")), ..Batch::default() };
        block_on(secrets_server_app::ProjectStore::commit(&store, batch)).unwrap();
        let email = Some("Jane@example.com".into());
        assert_eq!(block_on(store.profile(&jane.id)).unwrap(), Some(Profile { email, ..old }));
        drop(store);
        let conn = rusqlite::Connection::open(&path).unwrap();
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        assert_eq!(version, 103);
        let old: bool =
            conn.prepare("SELECT 1 FROM sqlite_master WHERE name = 'device_envelopes'").unwrap().exists([]).unwrap();
        assert!(!old, "the envelopes of user devices are authchad's");
        drop(conn);
        assert!(super::SqliteStore::open(&path, 1).is_ok(), "migrates once");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_version_101_database_drops_the_old_device_envelopes() {
        let dir = std::env::temp_dir().join(format!("secrets-store-sqlite-v101-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.db");
        drop(super::SqliteStore::open(&path, 1).unwrap());
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE device_envelopes (device BLOB PRIMARY KEY, owner BLOB NOT NULL, sealed BLOB NOT NULL) STRICT, WITHOUT ROWID;
             INSERT INTO device_envelopes VALUES (x'01', x'02', x'03');
             ALTER TABLE public_keys DROP COLUMN xwing; ALTER TABLE wraps DROP COLUMN suite;
             PRAGMA user_version = 101;",
        )
        .unwrap();
        drop(conn);
        drop(super::SqliteStore::open(&path, 1).unwrap());
        let conn = rusqlite::Connection::open(&path).unwrap();
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        let old = conn.prepare("SELECT 1 FROM sqlite_master WHERE name = 'device_envelopes'").unwrap().exists([]);
        assert_eq!((version, old.unwrap()), (103, false), "a user device approved before is approved again");
        drop(conn);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The test server ran authchad 0.3.0: schema version 7, user devices with `x25519` envelopes, recovery keys of
    /// Ed25519 only.
    #[test]
    fn auth_schema_7_moves_to_10_and_keeps_logins_device_envelopes_and_recovery_keys() {
        use auth_chad_core::row::Field;
        use auth_chad_core::rows::{DeviceSuite, RecoveryKey};
        use auth_chad_core::{Reader, UserId, Write};
        use secrets_server_app::{Batch, ProjectStore};
        use secrets_store_tests::fixtures::{DEVICE, Person, device_keys, seed_device, seed_session, seed_user};
        let dir = std::env::temp_dir().join(format!("secrets-store-sqlite-auth7-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.db");
        let jane = Person::new(4);
        let user = UserId(*jane.id.as_bytes());
        let key = RecoveryKey {
            user,
            verifier: [7; 32],
            created: auth_chad_core::UnixTime(1),
            mldsa: None,
            mldsa_added: None,
        };
        {
            let store = super::SqliteStore::open(&path, 1).unwrap();
            block_on(seed_user(&store, &jane, "jane", false));
            block_on(seed_device(&store, &jane, &DEVICE, &device_keys()));
            block_on(seed_session(&store, &jane, "jane-token", &[5; 32]));
            block_on(store.commit(Batch::auth(vec![Write::insert(key.clone())]))).unwrap();
        }
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(TO_9).unwrap();
        conn.execute_batch(
            "ALTER TABLE auth_device_requests DROP COLUMN enc_suite; ALTER TABLE auth_envelopes DROP COLUMN suite;
             ALTER TABLE auth_recovery_keys DROP COLUMN mldsa; ALTER TABLE auth_recovery_keys DROP COLUMN mldsa_added;
             UPDATE auth_meta SET version = 7;",
        )
        .unwrap();
        drop(conn);
        let store = super::SqliteStore::open(&path, 1).unwrap();
        let device = auth_chad_core::DeviceId(*DEVICE.as_bytes());
        let envelope = block_on(auth_chad_e2ee::device_envelope(&store, user, device)).unwrap().unwrap();
        assert_eq!(envelope.suite, DeviceSuite::X25519, "the device still opens its envelope");
        let stored = block_on(store.get::<RecoveryKey>(&[user.store()])).unwrap().unwrap().row;
        assert_eq!(stored, key, "the recovery key works as before, Ed25519 only");
        drop(store);
        let conn = rusqlite::Connection::open(&path).unwrap();
        let version: i64 = conn.query_row("SELECT version FROM auth_meta", [], |r| r.get(0)).unwrap();
        let suite: String =
            conn.query_row("SELECT suite FROM auth_envelopes WHERE method = 'device'", [], |r| r.get(0)).unwrap();
        assert_eq!((version, suite.as_str()), (10, "x25519"));
        let login = "SELECT s.method FROM auth_sessions s JOIN auth_tokens t ON t.session = s.id";
        let method: String = conn.query_row(login, [], |r| r.get(0)).unwrap();
        assert_eq!(method, "passkey", "the login stays");
        drop(conn);
        assert!(super::SqliteStore::open(&path, 1).is_ok(), "migrates once");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn auth_schema_4_gets_the_core_tables_only_and_keeps_its_rows() {
        use secrets_server_app::KeyStore;
        let dir = std::env::temp_dir().join(format!("secrets-store-sqlite-v4-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.db");
        let keys = secrets_store_tests::fixtures::Person::new(2).public();
        {
            let store = super::SqliteStore::open(&path, 1).unwrap();
            block_on(store.put_keys(&keys)).unwrap();
        }
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(TO_9).unwrap();
        conn.execute_batch(
            "DROP TABLE auth_limits; DROP TABLE auth_leases; DROP TABLE auth_features;
             ALTER TABLE auth_device_requests DROP COLUMN enc_key; ALTER TABLE auth_device_requests DROP COLUMN enc_suite;
             ALTER TABLE auth_envelopes DROP COLUMN suite; ALTER TABLE auth_recovery_keys DROP COLUMN mldsa;
             ALTER TABLE auth_recovery_keys DROP COLUMN mldsa_added; UPDATE auth_meta SET version = 4;",
        )
        .unwrap();
        drop(conn);
        let store = super::SqliteStore::open(&path, 1).unwrap();
        assert_eq!(block_on(store.keys(&[keys.fingerprint()])).unwrap(), vec![keys]);
        let conn = rusqlite::Connection::open(&path).unwrap();
        let version: i64 = conn.query_row("SELECT version FROM auth_meta", [], |r| r.get(0)).unwrap();
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'auth_%'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(version, 10);
        assert!(tables.iter().any(|t| t == "auth_leases") && tables.iter().any(|t| t == "auth_limits"));
        assert!(!tables.iter().any(|t| t == "auth_tenants" || t == "auth_memberships" || t == "auth_places"));
        drop((store, conn));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
