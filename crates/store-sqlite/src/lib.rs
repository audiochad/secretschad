use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params};
use secrets_core::envelope::IdentityEnvelope;
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::Device as DeviceKind;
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
const KIND_USER: i64 = 0;
const KIND_DEVICE: i64 = 1;

struct Inner {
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

fn migrate(conn: &mut Connection) -> rusqlite::Result<()> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let version = usize::try_from(version).unwrap_or(usize::MAX);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (i, sql) in SCHEMA.iter().enumerate().skip(version) {
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", i64::try_from(i + 1).unwrap_or(i64::MAX))?;
    }
    tx.commit()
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
        migrate(&mut writer).map_err(backend)?;
        let readers = (0..readers.max(1))
            .map(|_| {
                let conn = open_reader()?;
                configure(&conn, false)?;
                Ok(Mutex::new(conn))
            })
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(backend)?;
        Ok(Self { inner: Arc::new(Inner { writer: Mutex::new(writer), readers, next: AtomicUsize::new(0) }) })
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

type WrapRow = (Vec<u8>, u32, i64, [u8; 16], Vec<u8>);
type TokenRow = (i64, [u8; 16], [u8; 32], i64, Option<[u8; 16]>, Option<[u8; 16]>);
type UserRow = ([u8; 16], String, String, [u8; 20], i64, bool, bool);
type InviteRow = ([u8; 32], bool, i64);
type PasskeyRow = (Vec<u8>, [u8; 16], Vec<u8>, u32, String, i64);
type SessionRow = ([u8; 16], [u8; 16], [u8; 32], i64, i64);
type RequestRow = (String, i64, Option<[u8; 16]>, Option<i64>);
type DeviceRow = ([u8; 16], i64, [u8; 16], String, [u8; 20], i64, bool);
type RecordRow = (Id<Env>, Id<Secret>, u64, [u8; HASH_LEN], String);

fn wrap_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WrapRow> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?))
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
    audit: Vec<AuditEvent>,
    approval: Option<([u8; 32], DeviceRecord)>,
}

const STATUS_PENDING: i64 = 0;
const STATUS_APPROVED: i64 = 1;
const STATUS_DENIED: i64 = 2;
const STATUS_REDEEMED: i64 = 3;

fn owner_parts(o: &DeviceOwner) -> (i64, [u8; 16]) {
    match o {
        DeviceOwner::User(u) => (KIND_USER, blob(u)),
        DeviceOwner::Machine(u) => (KIND_DEVICE, blob(u)),
    }
}

fn approve(tx: &Transaction<'_>, user_code: &[u8; 32], device: &DeviceRecord) -> Result<(), StoreError> {
    let (kind, owner) = owner_parts(&device.owner);
    let changed = tx
        .execute(
            "UPDATE device_requests SET status = ?1, approver = ?2 WHERE user_code = ?3 AND status = ?4",
            params![STATUS_APPROVED, owner, user_code, STATUS_PENDING],
        )
        .map_err(backend)?;
    if changed != 1 {
        return Err(StoreError::Conflict(Conflict::State));
    }
    match tx.execute(
        "INSERT INTO devices (id, kind, owner, name, fpr, created, revoked) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            blob(&device.id),
            kind,
            owner,
            device.name,
            device.fpr.as_bytes(),
            seq(device.created.0)?,
            device.revoked
        ],
    ) {
        Err(e) if is_constraint(&e) => Err(StoreError::Conflict(Conflict::Duplicate)),
        other => other.map(|_| ()).map_err(backend),
    }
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
        wraps: commit.wraps.iter().map(|w| (*w, w.sealed.to_vec())).collect(),
        records,
        access: commit.access.iter().map(|a| (a.principal, a.visible)).collect(),
        rotated: commit.rotated.iter().map(blob).collect(),
        rewrapped: commit.rewrapped,
        audit: commit.audit.to_vec(),
        approval: commit.approval.map(|a| (*a.user_code, a.device.clone())),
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
            "INSERT INTO audit (time, kind, actor, device, ip, action, project, env, secret, number, target)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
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
                e.target.as_ref().map(blob),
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
    if let Some((user_code, device)) = &c.approval {
        approve(tx, user_code, device)?;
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
    let mut insert_wrap = tx
        .prepare_cached(
            "INSERT INTO wraps (project, env, epoch, kind, recipient, sealed) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .map_err(backend)?;
    for (w, sealed) in &c.wraps {
        let (kind, recipient) = principal_parts(&w.recipient);
        match insert_wrap.execute(params![&c.project, blob(&w.env), w.epoch, kind, recipient, sealed]) {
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
            let mut stmt = c.prepare_cached("SELECT sig, enc FROM public_keys WHERE fpr = ?1").map_err(backend)?;
            let mut out = Vec::with_capacity(fprs.len());
            for fpr in &fprs {
                let row: Option<([u8; 32], [u8; 32])> =
                    stmt.query_row([fpr], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(backend)?;
                if let Some((sig, enc)) = row {
                    out.push(PublicKeys {
                        sig: VerifyingKey::from_bytes(&sig).map_err(backend)?,
                        enc: EncryptionPublic(enc),
                    });
                }
            }
            Ok(out)
        })
        .await
    }

    async fn put_keys(&self, keys: &PublicKeys) -> Result<(), StoreError> {
        let (fpr, sig, enc) = (*keys.fingerprint().as_bytes(), keys.sig.to_bytes(), keys.enc.0);
        self.write(move |tx| {
            tx.execute("INSERT OR IGNORE INTO public_keys (fpr, sig, enc) VALUES (?1, ?2, ?3)", params![fpr, sig, enc])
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
                    "SELECT env, epoch, kind, recipient, sealed FROM wraps
                     WHERE project = ?1 AND kind = ?2 AND recipient = ?3 AND (?4 IS NULL OR env = ?4)
                     ORDER BY env, epoch",
                )
                .map_err(backend)?;
            let rows = stmt.query_map(params![project, kind, who, env], wrap_from_row).map_err(backend)?;
            rows.map(|row| {
                let (env, epoch, kind, who, sealed) = row.map_err(backend)?;
                Ok(Wrap {
                    env: Id::from_bytes(env.as_slice().try_into().map_err(backend)?),
                    epoch,
                    recipient: principal_from(kind, who)?,
                    sealed: Sealed::from_slice(&sealed).map_err(backend)?,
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

    async fn commit(&self, commit: Commit<'_>) -> Result<(), StoreError> {
        let owned = own(&commit)?;
        self.write(move |tx| apply(tx, &owned)).await
    }
}

impl Health for SqliteStore {
    async fn ping(&self) -> Result<(), StoreError> {
        self.read(|c| c.query_row("SELECT 1", [], |_| Ok(())).map_err(backend)).await
    }
}

impl TokenStore for SqliteStore {
    async fn access_token(&self, hash: &[u8; 32]) -> Result<Option<AccessToken>, StoreError> {
        let hash = *hash;
        self.read(move |c| {
            let row: Option<TokenRow> = c
                .prepare_cached(
                    "SELECT kind, principal, jkt, expires, device, session FROM access_tokens WHERE hash = ?1",
                )
                .map_err(backend)?
                .query_row([hash], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
                .optional()
                .map_err(backend)?;
            row.map(|(kind, who, jkt, expires, device, session)| {
                Ok(AccessToken {
                    principal: principal_from(kind, who)?,
                    device: device.map(Id::from_bytes),
                    session,
                    jkt,
                    expires: UnixTime(u64::try_from(expires).map_err(backend)?),
                })
            })
            .transpose()
        })
        .await
    }

    async fn put_access_token(&self, hash: &[u8; 32], token: &AccessToken) -> Result<(), StoreError> {
        let (hash, token) = (*hash, *token);
        let expires = seq(token.expires.0)?;
        self.write(move |tx| {
            let (kind, who) = principal_parts(&token.principal);
            match tx.execute(
                "INSERT INTO access_tokens (hash, kind, principal, jkt, expires, device, session) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![hash, kind, who, token.jkt, expires, token.device.as_ref().map(blob), token.session],
            ) {
                Err(e) if is_constraint(&e) => Err(StoreError::Conflict(Conflict::Duplicate)),
                other => other.map(|_| ()).map_err(backend),
            }
        })
        .await
    }
}

fn status_from(code: i64, approver: Option<[u8; 16]>) -> Result<RequestStatus, StoreError> {
    match (code, approver) {
        (STATUS_PENDING, _) => Ok(RequestStatus::Pending),
        (STATUS_APPROVED, Some(u)) => Ok(RequestStatus::Approved(Id::from_bytes(u))),
        (STATUS_DENIED, _) => Ok(RequestStatus::Denied),
        (STATUS_REDEEMED, _) => Ok(RequestStatus::Redeemed),
        _ => Err(StoreError::Backend),
    }
}

const DEVICE_COLUMNS: &str = "SELECT id, kind, owner, name, fpr, created, revoked FROM devices";

fn device_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceRow> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
}

fn device_from(row: DeviceRow) -> Result<DeviceRecord, StoreError> {
    let (id, kind, owner, name, fpr, created, revoked) = row;
    let owner = Id::<User>::from_bytes(owner);
    Ok(DeviceRecord {
        id: Id::from_bytes(id),
        owner: if kind == KIND_USER { DeviceOwner::User(owner) } else { DeviceOwner::Machine(owner) },
        name,
        fpr: Fingerprint::from_bytes(fpr),
        created: unix(created)?,
        revoked,
    })
}

impl DeviceStore for SqliteStore {
    async fn create_device_request(
        &self,
        device_code: &[u8; 32],
        user_code: &[u8; 32],
        request: &DeviceRequest,
    ) -> Result<(), StoreError> {
        let (device_code, user_code, body) = (*device_code, *user_code, to_json(request)?);
        self.write(move |tx| {
            match tx.execute(
                "INSERT INTO device_requests (device_code, user_code, body, status) VALUES (?1, ?2, ?3, ?4)",
                params![device_code, user_code, body, STATUS_PENDING],
            ) {
                Err(e) if is_constraint(&e) => Err(StoreError::Conflict(Conflict::Duplicate)),
                other => other.map(|_| ()).map_err(backend),
            }
        })
        .await
    }

    async fn device_request(&self, code: Code<'_>) -> Result<Option<StoredRequest>, StoreError> {
        let (sql, hash) = match code {
            Code::Device(h) => {
                ("SELECT body, status, approver, last_poll FROM device_requests WHERE device_code = ?1", *h)
            }
            Code::User(h) => ("SELECT body, status, approver, last_poll FROM device_requests WHERE user_code = ?1", *h),
        };
        self.read(move |c| {
            let row: Option<RequestRow> = c
                .prepare_cached(sql)
                .map_err(backend)?
                .query_row([hash], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .optional()
                .map_err(backend)?;
            row.map(|(body, status, approver, last_poll)| {
                Ok(StoredRequest {
                    request: from_json(&body)?,
                    status: status_from(status, approver)?,
                    last_poll: last_poll.map(|t| u64::try_from(t).map(UnixTime)).transpose().map_err(backend)?,
                })
            })
            .transpose()
        })
        .await
    }

    async fn record_poll(&self, device_code: &[u8; 32], now: UnixTime) -> Result<(), StoreError> {
        let (code, now) = (*device_code, seq(now.0)?);
        self.write(move |tx| {
            tx.execute("UPDATE device_requests SET last_poll = ?1 WHERE device_code = ?2", params![now, code])
                .map(|_| ())
                .map_err(backend)
        })
        .await
    }

    async fn deny_device_request(&self, user_code: &[u8; 32], audit: &[AuditEvent]) -> Result<(), StoreError> {
        let (code, audit) = (*user_code, audit.to_vec());
        self.write(move |tx| {
            let changed = tx
                .execute(
                    "UPDATE device_requests SET status = ?1 WHERE user_code = ?2 AND status = ?3",
                    params![STATUS_DENIED, code, STATUS_PENDING],
                )
                .map_err(backend)?;
            if changed == 1 { insert_audit(tx, &audit) } else { Err(StoreError::Conflict(Conflict::State)) }
        })
        .await
    }

    async fn approve_user_device(
        &self,
        user_code: &[u8; 32],
        device: &DeviceRecord,
        envelope: &Sealed<64>,
        audit: &[AuditEvent],
    ) -> Result<(), StoreError> {
        let (code, device, sealed, audit) = (*user_code, device.clone(), envelope.to_vec(), audit.to_vec());
        self.write(move |tx| {
            approve(tx, &code, &device)?;
            tx.execute(
                "INSERT INTO identity_envelopes (device, sealed) VALUES (?1, ?2)",
                params![blob(&device.id), sealed],
            )
            .map_err(backend)?;
            insert_audit(tx, &audit)
        })
        .await
    }

    async fn redeem_device_request(&self, device_code: &[u8; 32], audit: &[AuditEvent]) -> Result<bool, StoreError> {
        let (code, audit) = (*device_code, audit.to_vec());
        self.write(move |tx| {
            let redeemed = tx
                .execute(
                    "UPDATE device_requests SET status = ?1 WHERE device_code = ?2 AND status = ?3",
                    params![STATUS_REDEEMED, code, STATUS_APPROVED],
                )
                .map_err(backend)?;
            if redeemed == 1 { insert_audit(tx, &audit).map(|()| true) } else { Ok(false) }
        })
        .await
    }

    async fn device(&self, id: &Id<DeviceKind>) -> Result<Option<DeviceRecord>, StoreError> {
        let id = blob(id);
        self.read(move |c| {
            let row = c
                .prepare_cached(&format!("{DEVICE_COLUMNS} WHERE id = ?1"))
                .map_err(backend)?
                .query_row([id], device_row)
                .optional()
                .map_err(backend)?;
            row.map(device_from).transpose()
        })
        .await
    }

    async fn user_devices(&self, user: &Id<User>) -> Result<Vec<DeviceRecord>, StoreError> {
        let owner = blob(user);
        self.read(move |c| {
            let mut stmt = c
                .prepare_cached(&format!("{DEVICE_COLUMNS} WHERE kind = ?1 AND owner = ?2 ORDER BY created, id"))
                .map_err(backend)?;
            let rows = stmt.query_map(params![KIND_USER, owner], device_row).map_err(backend)?;
            rows.map(|r| r.map_err(backend).and_then(device_from)).collect()
        })
        .await
    }

    async fn revoke_device(
        &self,
        device: &Id<DeviceKind>,
        flags: &[(Id<Project>, Id<Env>)],
        audit: &[AuditEvent],
    ) -> Result<(), StoreError> {
        let (id, audit) = (blob(device), audit.to_vec());
        let flags: Vec<([u8; 16], [u8; 16])> = flags.iter().map(|(p, e)| (blob(p), blob(e))).collect();
        self.write(move |tx| {
            if tx.execute("UPDATE devices SET revoked = 1 WHERE id = ?1 AND revoked = 0", [id]).map_err(backend)? != 1 {
                return Err(StoreError::Conflict(Conflict::State));
            }
            tx.execute("DELETE FROM access_tokens WHERE device = ?1", [id]).map_err(backend)?;
            tx.execute("DELETE FROM identity_envelopes WHERE device = ?1", [id]).map_err(backend)?;
            for (project, env) in &flags {
                tx.execute(
                    "INSERT OR IGNORE INTO rotation_required (project, env) VALUES (?1, ?2)",
                    params![project, env],
                )
                .map_err(backend)?;
            }
            insert_audit(tx, &audit)
        })
        .await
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

    async fn identity_envelope(&self, device: &Id<DeviceKind>) -> Result<Option<Sealed<64>>, StoreError> {
        let id = blob(device);
        self.read(move |c| {
            let row: Option<Vec<u8>> = c
                .prepare_cached("SELECT sealed FROM identity_envelopes WHERE device = ?1")
                .map_err(backend)?
                .query_row([id], |r| r.get(0))
                .optional()
                .map_err(backend)?;
            row.map(|b| Sealed::from_slice(&b).map_err(backend)).transpose()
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

fn unix(t: i64) -> Result<UnixTime, StoreError> {
    u64::try_from(t).map(UnixTime).map_err(backend)
}

fn user_from(row: UserRow) -> Result<UserRecord, StoreError> {
    let (id, handle, display_name, fpr, created, disabled, admin) = row;
    Ok(UserRecord {
        id: Id::from_bytes(id),
        handle,
        display_name,
        fpr: Fingerprint::from_bytes(fpr),
        created: unix(created)?,
        disabled,
        admin,
    })
}

fn invite_from((hash, admin, expires): InviteRow) -> Result<InviteRecord, StoreError> {
    Ok(InviteRecord { hash, admin, expires: unix(expires)? })
}

fn passkey_from(row: PasskeyRow) -> Result<PasskeyRecord, StoreError> {
    let (credential_id, user, public_key, sign_count, envelope, created) = row;
    Ok(PasskeyRecord {
        credential_id,
        user: Id::from_bytes(user),
        public_key,
        sign_count,
        envelope: from_json(&envelope)?,
        created: unix(created)?,
    })
}

const USER_COLUMNS: &str = "SELECT id, handle, display_name, fpr, created, disabled, admin FROM users";
const PASSKEY_COLUMNS: &str = "SELECT credential_id, user, public_key, sign_count, envelope, created FROM passkeys";
const INVITE_COLUMNS: &str = "SELECT hash, admin, expires FROM invites";

fn user_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserRow> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
}

fn invite_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<InviteRow> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
}

fn passkey_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PasskeyRow> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
}

fn insert_passkey(tx: &Transaction<'_>, p: &PasskeyRecord) -> Result<(), StoreError> {
    let envelope = to_json(&p.envelope)?;
    match tx.execute(
        "INSERT INTO passkeys (credential_id, user, public_key, sign_count, envelope, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![p.credential_id, blob(&p.user), p.public_key, p.sign_count, envelope, seq(p.created.0)?],
    ) {
        Err(e) if is_constraint(&e) => Err(StoreError::Conflict(Conflict::Duplicate)),
        other => other.map(|_| ()).map_err(backend),
    }
}

const AUDIT_COLUMNS: &str =
    "SELECT id, time, kind, actor, device, ip, action, project, env, secret, number, target FROM audit";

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
    target: Option<[u8; 16]>,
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
        target: r.get(11)?,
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
        target: r.target.map(Id::from_bytes),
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
        scope: AuditScope,
        before: Option<u64>,
        limit: u32,
    ) -> Result<Vec<(u64, AuditEvent)>, StoreError> {
        let (filter, of) = match scope {
            AuditScope::Project(p) => ("project = ?1", blob(&p)),
            AuditScope::Account(u) => ("project IS NULL AND kind = 0 AND actor = ?1", blob(&u)),
        };
        let before = before.and_then(|b| i64::try_from(b).ok()).unwrap_or(i64::MAX);
        self.read(move |c| {
            let mut stmt = c
                .prepare_cached(&format!("{AUDIT_COLUMNS} WHERE {filter} AND id < ?2 ORDER BY id DESC LIMIT ?3"))
                .map_err(backend)?;
            let rows = stmt.query_map(params![of, before, limit], audit_row).map_err(backend)?;
            rows.map(|r| r.map_err(backend).and_then(|r| audit_from(&r))).collect()
        })
        .await
    }

    async fn prune_audit(&self, events: UnixTime, ips: UnixTime) -> Result<(), StoreError> {
        let (events, ips) = (seq(events.0)?, seq(ips.0)?);
        self.write(move |tx| {
            tx.execute("DELETE FROM audit WHERE time < ?1", [events]).map_err(backend)?;
            tx.execute("UPDATE audit SET ip = NULL WHERE ip IS NOT NULL AND time < ?1", [ips]).map_err(backend)?;
            Ok(())
        })
        .await
    }
}

impl AccountStore for SqliteStore {
    async fn replace_identity(&self, commits: &[Commit<'_>], new: IdentityReplacement<'_>) -> Result<(), StoreError> {
        let commits = commits.iter().map(own).collect::<Result<Vec<_>, _>>()?;
        let (user, fpr, keep) = (blob(new.user), *new.fpr.as_bytes(), *new.keep_session);
        let (credential, count) = (new.credential_id.to_vec(), new.sign_count);
        let (envelope, recovery, audit) = (to_json(new.envelope)?, to_json(new.recovery)?, new.audit.to_vec());
        self.write(move |tx| {
            for c in &commits {
                apply(tx, c)?;
            }
            let visible = "SELECT COUNT(*) FROM project_access WHERE kind = ?1 AND principal = ?2";
            let projects: i64 = tx.query_row(visible, params![KIND_USER, user], |r| r.get(0)).map_err(backend)?;
            if usize::try_from(projects).ok() != Some(commits.len()) {
                return Err(StoreError::Conflict(Conflict::Projects));
            }
            let run = |sql: &str, params: &[&dyn rusqlite::ToSql]| tx.execute(sql, params).map_err(backend);
            let sql = "UPDATE passkeys SET envelope = ?1, sign_count = ?2 WHERE user = ?3 AND credential_id = ?4";
            if run(sql, &[&envelope, &count, &user, &credential])? != 1 {
                return Err(StoreError::Conflict(Conflict::State));
            }
            run("DELETE FROM passkeys WHERE user = ?1 AND credential_id <> ?2", &[&user, &credential])?;
            run("UPDATE users SET fpr = ?1, recovery = ?2 WHERE id = ?3", &[&fpr, &recovery, &user])?;
            run(
                "DELETE FROM access_tokens WHERE session IN (SELECT id FROM sessions WHERE user = ?1 AND id <> ?2)",
                &[&user, &keep],
            )?;
            run("DELETE FROM sessions WHERE user = ?1 AND id <> ?2", &[&user, &keep])?;
            let devices = "(SELECT id FROM devices WHERE kind = ?1 AND owner = ?2)";
            run(&format!("DELETE FROM access_tokens WHERE device IN {devices}"), &[&KIND_USER, &user])?;
            run(&format!("DELETE FROM identity_envelopes WHERE device IN {devices}"), &[&KIND_USER, &user])?;
            run("UPDATE devices SET revoked = 1 WHERE kind = ?1 AND owner = ?2", &[&KIND_USER, &user])?;
            insert_audit(tx, &audit)
        })
        .await
    }

    async fn create_invite(&self, invite: &InviteRecord, audit: &[AuditEvent]) -> Result<(), StoreError> {
        let (hash, admin, expires, audit) = (invite.hash, invite.admin, seq(invite.expires.0)?, audit.to_vec());
        self.write(move |tx| {
            let sql = "INSERT INTO invites (hash, admin, expires) VALUES (?1, ?2, ?3)";
            match tx.execute(sql, params![hash, admin, expires]) {
                Err(e) if is_constraint(&e) => return Err(StoreError::Conflict(Conflict::Duplicate)),
                other => other.map_err(backend)?,
            };
            insert_audit(tx, &audit)
        })
        .await
    }

    async fn invite(&self, hash: &[u8; 32]) -> Result<Option<InviteRecord>, StoreError> {
        let hash = *hash;
        self.read(move |c| {
            let sql = format!("{INVITE_COLUMNS} WHERE hash = ?1");
            let row = c.query_row(&sql, [hash], invite_row).optional().map_err(backend)?;
            row.map(invite_from).transpose()
        })
        .await
    }

    async fn invites(&self, now: UnixTime) -> Result<Vec<InviteRecord>, StoreError> {
        let now = seq(now.0)?;
        self.read(move |c| {
            let mut stmt =
                c.prepare(&format!("{INVITE_COLUMNS} WHERE expires > ?1 ORDER BY expires, hash")).map_err(backend)?;
            let rows = stmt.query_map([now], invite_row).map_err(backend)?;
            rows.map(|r| r.map_err(backend).and_then(invite_from)).collect()
        })
        .await
    }

    async fn delete_invite(&self, hash: &[u8; 32], audit: &[AuditEvent]) -> Result<(), StoreError> {
        let (hash, audit) = (*hash, audit.to_vec());
        self.write(move |tx| {
            if tx.execute("DELETE FROM invites WHERE hash = ?1", [hash]).map_err(backend)? != 1 {
                return Err(StoreError::Conflict(Conflict::State));
            }
            insert_audit(tx, &audit)
        })
        .await
    }

    async fn create_user(&self, new: NewUser<'_>) -> Result<(), StoreError> {
        let (user, passkey, recovery, invite, audit) =
            (new.user.clone(), new.passkey.clone(), to_json(new.recovery)?, *new.invite, new.audit.to_vec());
        self.write(move |tx| {
            if tx.execute("DELETE FROM invites WHERE hash = ?1", [invite]).map_err(backend)? != 1 {
                return Err(StoreError::Conflict(Conflict::State));
            }
            match tx.execute(
                "INSERT INTO users (id, handle, display_name, fpr, created, disabled, admin, recovery) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![blob(&user.id), user.handle, user.display_name, user.fpr.as_bytes(), seq(user.created.0)?, user.disabled, user.admin, recovery],
            ) {
                Err(e) if is_constraint(&e) => return Err(StoreError::Conflict(Conflict::Duplicate)),
                other => other.map_err(backend)?,
            };
            insert_passkey(tx, &passkey)?;
            insert_audit(tx, &audit)
        })
        .await
    }

    async fn user(&self, id: &Id<User>) -> Result<Option<UserRecord>, StoreError> {
        let id = blob(id);
        self.read(move |c| {
            let row =
                c.query_row(&format!("{USER_COLUMNS} WHERE id = ?1"), [id], user_row).optional().map_err(backend)?;
            row.map(user_from).transpose()
        })
        .await
    }

    async fn user_by_handle(&self, handle: &str) -> Result<Option<UserRecord>, StoreError> {
        let handle = handle.to_owned();
        self.read(move |c| {
            let row = c
                .query_row(&format!("{USER_COLUMNS} WHERE handle = ?1"), [handle], user_row)
                .optional()
                .map_err(backend)?;
            row.map(user_from).transpose()
        })
        .await
    }

    async fn passkey(&self, credential_id: &[u8]) -> Result<Option<PasskeyRecord>, StoreError> {
        let id = credential_id.to_vec();
        self.read(move |c| {
            let row = c
                .query_row(&format!("{PASSKEY_COLUMNS} WHERE credential_id = ?1"), [id], passkey_row)
                .optional()
                .map_err(backend)?;
            row.map(passkey_from).transpose()
        })
        .await
    }

    async fn passkeys(&self, user: &Id<User>) -> Result<Vec<PasskeyRecord>, StoreError> {
        let user = blob(user);
        self.read(move |c| {
            let mut stmt = c
                .prepare_cached(&format!("{PASSKEY_COLUMNS} WHERE user = ?1 ORDER BY created, credential_id"))
                .map_err(backend)?;
            let rows = stmt.query_map([user], passkey_row).map_err(backend)?;
            rows.map(|r| r.map_err(backend).and_then(passkey_from)).collect()
        })
        .await
    }

    async fn set_sign_count(&self, credential_id: &[u8], count: u32) -> Result<(), StoreError> {
        let id = credential_id.to_vec();
        self.write(move |tx| {
            tx.execute("UPDATE passkeys SET sign_count = ?1 WHERE credential_id = ?2", params![count, id])
                .map(|_| ())
                .map_err(backend)
        })
        .await
    }

    async fn add_passkey(&self, passkey: &PasskeyRecord, audit: &[AuditEvent]) -> Result<(), StoreError> {
        let (passkey, audit) = (passkey.clone(), audit.to_vec());
        self.write(move |tx| insert_passkey(tx, &passkey).and_then(|()| insert_audit(tx, &audit))).await
    }

    async fn remove_passkey(
        &self,
        user: &Id<User>,
        credential_id: &[u8],
        audit: &[AuditEvent],
    ) -> Result<(), StoreError> {
        let (user, id, audit) = (blob(user), credential_id.to_vec(), audit.to_vec());
        self.write(move |tx| {
            let owned: i64 =
                tx.query_row("SELECT COUNT(*) FROM passkeys WHERE user = ?1", [user], |r| r.get(0)).map_err(backend)?;
            if owned <= 1 {
                return Err(StoreError::Conflict(Conflict::State));
            }
            let removed = tx
                .execute("DELETE FROM passkeys WHERE user = ?1 AND credential_id = ?2", params![user, id])
                .map_err(backend)?;
            if removed == 1 { insert_audit(tx, &audit) } else { Err(StoreError::Conflict(Conflict::State)) }
        })
        .await
    }

    async fn recovery_envelope(&self, user: &Id<User>) -> Result<Option<IdentityEnvelope>, StoreError> {
        let user = blob(user);
        self.read(move |c| {
            let row: Option<String> = c
                .query_row("SELECT recovery FROM users WHERE id = ?1", [user], |r| r.get(0))
                .optional()
                .map_err(backend)?;
            row.map(|t| from_json(&t)).transpose()
        })
        .await
    }

    async fn set_recovery_envelope(
        &self,
        user: &Id<User>,
        envelope: &IdentityEnvelope,
        audit: &[AuditEvent],
    ) -> Result<(), StoreError> {
        let (user, json, audit) = (blob(user), to_json(envelope)?, audit.to_vec());
        self.write(move |tx| {
            tx.execute("UPDATE users SET recovery = ?1 WHERE id = ?2", params![json, user]).map_err(backend)?;
            insert_audit(tx, &audit)
        })
        .await
    }

    async fn create_session(&self, session: &Session, audit: &[AuditEvent]) -> Result<(), StoreError> {
        let (s, audit) = (*session, audit.to_vec());
        self.write(move |tx| {
            tx.execute(
                "INSERT INTO sessions (id, user, jkt, created, renewed) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![s.id, blob(&s.user), s.jkt, seq(s.created.0)?, seq(s.renewed.0)?],
            )
            .map_err(backend)?;
            insert_audit(tx, &audit)
        })
        .await
    }

    async fn session(&self, id: &[u8; 16]) -> Result<Option<Session>, StoreError> {
        let id = *id;
        self.read(move |c| {
            let row: Option<SessionRow> = c
                .query_row("SELECT id, user, jkt, created, renewed FROM sessions WHERE id = ?1", [id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })
                .optional()
                .map_err(backend)?;
            row.map(|(id, user, jkt, created, renewed)| {
                Ok(Session { id, user: Id::from_bytes(user), jkt, created: unix(created)?, renewed: unix(renewed)? })
            })
            .transpose()
        })
        .await
    }

    async fn renew_session(&self, id: &[u8; 16], now: UnixTime) -> Result<(), StoreError> {
        let (id, now) = (*id, seq(now.0)?);
        self.write(move |tx| {
            tx.execute("UPDATE sessions SET renewed = ?1 WHERE id = ?2", params![now, id]).map(|_| ()).map_err(backend)
        })
        .await
    }

    async fn delete_session(&self, id: &[u8; 16]) -> Result<(), StoreError> {
        let id = *id;
        self.write(move |tx| {
            tx.execute("DELETE FROM access_tokens WHERE session = ?1", [id]).map_err(backend)?;
            tx.execute("DELETE FROM sessions WHERE id = ?1", [id]).map(|_| ()).map_err(backend)
        })
        .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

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
        assert_eq!((mode.as_str(), version), ("wal", 8));
        drop((store, conn));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
