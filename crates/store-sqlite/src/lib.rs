use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params};
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::Device as DeviceKind;
use secrets_core::id::{Device, Env, Id, IdKind, Project, Secret, User};
use secrets_core::keys::{EncryptionPublic, PublicKeys, VerifyingKey};
use secrets_core::log::SignedEntry;
use secrets_core::ports::UnixTime;
use secrets_core::record::{HASH_LEN, Record};
use secrets_core::wrap::Sealed;
use secrets_server_app::{
    AccessToken, Code, Commit, Conflict, DeviceOwner, DeviceRecord, DeviceRequest, DeviceStore, Health, KeyStore,
    Principal, ProjectStore, RequestStatus, StoreError, StoredRequest, TokenStore, Wrap,
};

const SCHEMA: &[&str] = &[include_str!("schema_v1.sql"), include_str!("schema_v2.sql"), include_str!("schema_v3.sql")];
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
type TokenRow = (i64, [u8; 16], [u8; 32], i64, Option<[u8; 16]>);
type RequestRow = (String, i64, Option<[u8; 16]>, Option<i64>);
type DeviceRow = (i64, [u8; 16], String, [u8; 20], i64, bool);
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
            approval: commit.approval.map(|a| (*a.user_code, a.device.clone())),
        };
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
                .prepare_cached("SELECT kind, principal, jkt, expires, device FROM access_tokens WHERE hash = ?1")
                .map_err(backend)?
                .query_row([hash], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
                .optional()
                .map_err(backend)?;
            row.map(|(kind, who, jkt, expires, device)| {
                Ok(AccessToken {
                    principal: principal_from(kind, who)?,
                    device: device.map(Id::from_bytes),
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
                "INSERT INTO access_tokens (hash, kind, principal, jkt, expires, device) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![hash, kind, who, token.jkt, expires, token.device.as_ref().map(blob)],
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

    async fn deny_device_request(&self, user_code: &[u8; 32]) -> Result<(), StoreError> {
        let code = *user_code;
        self.write(move |tx| {
            let changed = tx
                .execute(
                    "UPDATE device_requests SET status = ?1 WHERE user_code = ?2 AND status = ?3",
                    params![STATUS_DENIED, code, STATUS_PENDING],
                )
                .map_err(backend)?;
            if changed == 1 { Ok(()) } else { Err(StoreError::Conflict(Conflict::State)) }
        })
        .await
    }

    async fn approve_user_device(
        &self,
        user_code: &[u8; 32],
        device: &DeviceRecord,
        envelope: &Sealed<64>,
    ) -> Result<(), StoreError> {
        let (code, device, sealed) = (*user_code, device.clone(), envelope.to_vec());
        self.write(move |tx| {
            approve(tx, &code, &device)?;
            tx.execute(
                "INSERT INTO identity_envelopes (device, sealed) VALUES (?1, ?2)",
                params![blob(&device.id), sealed],
            )
            .map(|_| ())
            .map_err(backend)
        })
        .await
    }

    async fn redeem_device_request(&self, device_code: &[u8; 32]) -> Result<bool, StoreError> {
        let code = *device_code;
        self.write(move |tx| {
            tx.execute(
                "UPDATE device_requests SET status = ?1 WHERE device_code = ?2 AND status = ?3",
                params![STATUS_REDEEMED, code, STATUS_APPROVED],
            )
            .map(|n| n == 1)
            .map_err(backend)
        })
        .await
    }

    async fn device(&self, id: &Id<DeviceKind>) -> Result<Option<DeviceRecord>, StoreError> {
        let id = *id;
        self.read(move |c| {
            let row: Option<DeviceRow> = c
                .prepare_cached("SELECT kind, owner, name, fpr, created, revoked FROM devices WHERE id = ?1")
                .map_err(backend)?
                .query_row([blob(&id)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
                .optional()
                .map_err(backend)?;
            row.map(|(kind, owner, name, fpr, created, revoked)| {
                let owner = Id::<User>::from_bytes(owner);
                Ok(DeviceRecord {
                    id,
                    owner: if kind == KIND_USER { DeviceOwner::User(owner) } else { DeviceOwner::Machine(owner) },
                    name,
                    fpr: Fingerprint::from_bytes(fpr),
                    created: UnixTime(u64::try_from(created).map_err(backend)?),
                    revoked,
                })
            })
            .transpose()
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
        assert_eq!((mode.as_str(), version), ("wal", 3));
        drop((store, conn));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
