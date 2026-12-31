use secrets_core::envelope::{EnvKey, EnvKeyRef, wrap_env_key};
use secrets_core::id::{Device, Env, Id, Project, Secret, User};
use secrets_core::keys::{KeyPair, PublicKeys};
use secrets_core::log::{EntryBody, Head, RotateReason, SignedEntry, sign_entry};
use secrets_core::ports::{FixedClock, UnixTime};
use secrets_core::record::{EnvSubkeys, Record, RecordContext, Writer, seal_record};
pub use secrets_core::testing::SeqRng;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use secrets_core::testing::ManualClock;
use secrets_server_app::{
    App, Batch, Caller, Limits, MailSettings, MemoryAuditBuffer, MemoryMail, Notices, Ports, Principal, Profile,
    Random, Settings, Store, Wrap,
};

use auth_chad_core::proof::Claims;
use auth_chad_core::{Authenticated, Binding, DeviceId, Level, SessionId, Subject, Tenant, UserId, Write, rows};

use crate::MemStore;

pub const CLOCK: FixedClock = FixedClock(UnixTime(1_795_464_840));
pub const PROJECT: Id<Project> =
    Id::from_bytes([0x34, 0xfd, 0x76, 0x1e, 0xfa, 0xf9, 0x63, 0xe3, 0xc2, 0x34, 0xc4, 0x91, 0xfa, 0x2d, 0xb7, 0x12]);
pub const ENV: Id<Env> = Id::from_bytes([20; 16]);
pub const ENV2: Id<Env> = Id::from_bytes([21; 16]);
pub const DEVICE: Id<Device> = Id::from_bytes([30; 16]);

pub struct Person {
    pub id: Id<User>,
    pub keys: KeyPair,
}

impl Person {
    pub fn new(n: u8) -> Self {
        Self { id: Id::from_bytes([n; 16]), keys: KeyPair::generate(&mut SeqRng(n.wrapping_mul(41))).unwrap() }
    }

    pub fn public(&self) -> PublicKeys {
        self.keys.public()
    }

    pub const fn principal(&self) -> Principal {
        Principal::User(self.id)
    }
}

pub fn device_keys() -> KeyPair {
    KeyPair::generate(&mut SeqRng(200)).unwrap()
}

pub fn env_key(env: &Id<Env>, epoch: u32) -> EnvKey {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(env.as_bytes());
    bytes[16..20].copy_from_slice(&epoch.to_be_bytes());
    EnvKey::from_bytes(bytes)
}

pub fn commitment(project: &Id<Project>, env: &Id<Env>, epoch: u32) -> [u8; 32] {
    env_key(env, epoch).commitment(EnvKeyRef { project, env, epoch }).unwrap()
}

pub fn wrap(project: &Id<Project>, env: &Id<Env>, epoch: u32, recipient: Principal, keys: &PublicKeys) -> Wrap {
    let at = EnvKeyRef { project, env, epoch };
    let key = env_key(env, epoch);
    let sealed = match &recipient {
        Principal::User(u) => wrap_env_key(&mut SeqRng(7), &key, at, u, keys),
        Principal::Device(d) => wrap_env_key(&mut SeqRng(7), &key, at, d, keys),
    }
    .unwrap();
    Wrap { env: *env, epoch, recipient, sealed }
}

pub fn sign(by: &Person, project: &Id<Project>, prev: Option<Head>, body: EntryBody) -> SignedEntry {
    sign_entry(&CLOCK, &by.keys.sig, &by.id, project, prev, body).unwrap()
}

pub fn chain(by: &Person, project: &Id<Project>, prev: Option<Head>, bodies: Vec<EntryBody>) -> Vec<SignedEntry> {
    let mut head = prev;
    bodies
        .into_iter()
        .map(|body| {
            let e = sign(by, project, head, body);
            head = Some(e.head().unwrap());
            e
        })
        .collect()
}

pub fn new_project(owner: &Person, project: &Id<Project>) -> (Vec<SignedEntry>, Vec<Wrap>) {
    project_with(owner, project, [0; 32])
}

/// Another project of the owner: its ID comes from the nonce.
pub fn nth_project(owner: &Person, n: u8) -> (Id<Project>, Vec<SignedEntry>, Vec<Wrap>) {
    let nonce = [n; 32];
    let id = secrets_core::log::project_id(&owner.id, &owner.public().fingerprint(), &nonce).unwrap();
    let (entries, wraps) = project_with(owner, &id, nonce);
    (id, entries, wraps)
}

fn project_with(owner: &Person, project: &Id<Project>, nonce: [u8; 32]) -> (Vec<SignedEntry>, Vec<Wrap>) {
    let entries = chain(
        owner,
        project,
        None,
        vec![
            EntryBody::Genesis {
                project_name: "app".into(),
                user_id: owner.id,
                identity_fpr: owner.public().fingerprint(),
                nonce,
            },
            EntryBody::EnvCreate { env_id: ENV, env_name: "production".into() },
            EntryBody::Rotate {
                env_id: ENV,
                epoch: 1,
                reason: RotateReason::Create,
                key_commitment: commitment(project, &ENV, 1),
            },
        ],
    );
    (entries, vec![wrap(project, &ENV, 1, owner.principal(), &owner.public())])
}

pub struct RecordSpec<'a> {
    pub project: &'a Id<Project>,
    pub env: &'a Id<Env>,
    pub secret: Id<Secret>,
    pub version: u64,
    pub epoch: u32,
    pub log_seq: u64,
    pub prev: Option<&'a Record>,
    pub name: &'a str,
    pub value: Option<&'a str>,
}

pub fn record(signer: &KeyPair, writer: Writer, spec: &RecordSpec<'_>) -> Record {
    let keys = EnvSubkeys::derive(&env_key(spec.env, spec.epoch), spec.env, spec.epoch).unwrap();
    let ctx = RecordContext {
        project: spec.project,
        env: spec.env,
        secret: &spec.secret,
        version: spec.version,
        epoch: spec.epoch,
        log_seq: spec.log_seq,
        prev: spec.prev,
        writer,
    };
    seal_record(
        &mut SeqRng(u8::try_from(spec.version % 256).unwrap_or(0)),
        &CLOCK,
        &keys,
        &signer.sig,
        ctx,
        spec.name,
        spec.value.map(secrets_core::value::TypedValue::string),
    )
    .unwrap()
}

pub fn secret(n: u8) -> Id<Secret> {
    Id::from_bytes([n; 16])
}

pub const ISSUER: &str = "https://secrets-api.example.com";
pub const WEB_APP: &str = "https://secrets.example.com";
pub const NOW: u64 = 1_795_464_840;
/// The key of ceremonies and nonces in tests.
pub const MASTER: [u8; 32] = [7; 32];

#[derive(Default)]
pub struct SeqRandom(AtomicU64);

impl Random for SeqRandom {
    fn fill(&self, buf: &mut [u8]) {
        let n = self.0.fetch_add(1, Ordering::Relaxed) + 1;
        for (i, chunk) in buf.chunks_mut(8).enumerate() {
            let mixed = (n ^ (i as u64) << 48).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            chunk.copy_from_slice(&mixed.to_be_bytes()[..chunk.len()]);
        }
    }
}

pub struct MemPorts;

impl Ports for MemPorts {
    type Store = MemStore;
    type Clock = Arc<ManualClock>;
    type Random = SeqRandom;
    type Audit = MemoryAuditBuffer;
    type Mail = Arc<MemoryMail>;
    type Entitlements = Limits;
}

pub struct MemApp {
    pub app: App<MemPorts>,
    pub store: MemStore,
    pub clock: Arc<ManualClock>,
    /// What the server sent.
    pub mail: Arc<MemoryMail>,
}

/// An application that mails every notice.
pub fn mem_app() -> MemApp {
    mem_app_with(Limits::default(), Some(MailSettings { notices: Notices::ALL }))
}

/// An application with these limits, and that mails every notice.
pub fn limited_app(limits: Limits) -> MemApp {
    mem_app_with(limits, Some(MailSettings { notices: Notices::ALL }))
}

pub fn mem_app_with(limits: Limits, mail_settings: Option<MailSettings>) -> MemApp {
    mem_app_signup(limits, mail_settings, secrets_server_app::SignupSettings::default())
}

/// An application with open signup, these signup settings, and mail.
pub fn open_app(signup: secrets_server_app::SignupSettings) -> MemApp {
    let signup = secrets_server_app::SignupSettings { mode: secrets_server_app::SignupMode::Open, ..signup };
    mem_app_signup(Limits::default(), Some(MailSettings { notices: Notices::ALL }), signup)
}

pub fn mem_app_signup(
    limits: Limits,
    mail_settings: Option<MailSettings>,
    signup: secrets_server_app::SignupSettings,
) -> MemApp {
    let store = MemStore::default();
    let clock = Arc::new(ManualClock::new(NOW));
    let settings = Settings {
        issuer: ISSUER.into(),
        web_app: WEB_APP.into(),
        web_origins: vec![WEB_APP.into()].into(),
        rp_id: "secrets.example.com".into(),
        auth_path: "/v1/auth".into(),
        server_version: "0.0.0",
        mail: mail_settings,
        brand: secrets_server_app::Brand::SECRETSCHAD,
        signup,
    };
    let random = SeqRandom::default();
    let mail = Arc::new(MemoryMail::default());
    let audit = MemoryAuditBuffer::default();
    let app = App::new(settings, &MASTER, store.clone(), Arc::clone(&clock), random, audit, limits, Arc::clone(&mail))
        .unwrap();
    MemApp { app, store, clock, mail }
}

/// A caller that was authenticated, with a passkey used now.
pub fn caller(principal: Principal) -> Caller {
    caller_at(principal, Some(NOW))
}

pub fn caller_at(principal: Principal, proved_at: Option<u64>) -> Caller {
    let (subject, device) = match principal {
        Principal::User(u) => (Subject::User(UserId(*u.as_bytes())), None),
        Principal::Device(d) => (Subject::Machine(DeviceId(*d.as_bytes())), Some(DeviceId(*d.as_bytes()))),
    };
    let who = Authenticated::assert(Claims {
        subject,
        tenant: Tenant::ROOT,
        level: Level::FirstParty,
        binding: Binding::Key([0; 32]),
        session: None,
        device,
        proved_at: proved_at.map(auth_chad_core::UnixTime),
        scopes: vec![],
        view: None,
        method: Some(auth_chad_core::Method::Passkey),
    });
    Caller::new(who, None).unwrap()
}

/// The address of a seeded user: `alice@example.com` for `alice`.
pub fn email_of(name: &str) -> String {
    format!("{name}@example.com")
}

/// A user with an account, the address `<name>@example.com` and a profile. A second call changes nothing.
pub async fn seed_user(store: &impl Store, person: &Person, name: &str, admin: bool) {
    seed_account(store, person, name, Some(&email_of(name)), admin).await;
}

/// A user whose identity key the server has without its X-Wing key, as for an account from before X-Wing.
pub async fn seed_user_before_xwing(store: &impl Store, person: &Person, name: &str) {
    let old = PublicKeys { xwing: None, ..person.public() };
    seed_account_with(store, person, &old, name, Some(&email_of(name)), false).await;
}

/// A user from before addresses: the account's identifier is a handle, and the profile has no address.
pub async fn seed_legacy_user(store: &impl Store, person: &Person, handle: &str, admin: bool) {
    seed_account(store, person, handle, None, admin).await;
}

async fn seed_account(store: &impl Store, person: &Person, name: &str, email: Option<&str>, admin: bool) {
    seed_account_with(store, person, &person.public(), name, email, admin).await;
}

async fn seed_account_with(
    store: &impl Store,
    person: &Person,
    keys: &PublicKeys,
    name: &str,
    email: Option<&str>,
    admin: bool,
) {
    store.put_keys(keys).await.unwrap();
    let account = rows::User {
        id: UserId(*person.id.as_bytes()),
        identifier: Some(email.map_or_else(|| name.into(), str::to_lowercase)),
        created: auth_chad_core::UnixTime(1),
        disabled: false,
        hold_until: None,
        recovered_at: None,
    };
    let profile = Profile {
        user: person.id,
        display_name: name.into(),
        fpr: person.public().fingerprint(),
        admin,
        email: email.map(Into::into),
    };
    let batch = Batch { new_profile: Some(&profile), ..Batch::auth(vec![Write::insert(account)]) };
    store.commit(batch).await.ok();
}

/// A browser session that does not end, with a passkey used at `NOW`.
pub async fn seed_session(store: &impl Store, person: &Person, token: &str, seed: &[u8; 32]) {
    let later = auth_chad_core::UnixTime(NOW + 100_000_000);
    let jkt = auth_chad_keys::SigningKey::ed25519(seed).public().thumbprint();
    let hash = auth_chad_core::token_hash(token);
    let mut id = [0; 16];
    id.copy_from_slice(&hash[..16]);
    let session = rows::Session {
        id: SessionId(id),
        user: UserId(*person.id.as_bytes()),
        tenant: Tenant::ROOT,
        kind: rows::SessionKind::Browser,
        method: auth_chad_core::Method::Passkey,
        jkt: Some(jkt),
        credential: vec![],
        created: later,
        renewed: later,
        proved_at: auth_chad_core::UnixTime(NOW),
        parent: None,
        actor: None,
        read_only: false,
        expires: later,
    };
    let row = rows::Token {
        hash,
        kind: rows::TokenKind::Access,
        tenant: Tenant::ROOT,
        user: Some(session.user),
        device: None,
        session: Some(session.id),
        grant: None,
        jkt: Some(jkt),
        used: false,
        expires: later,
    };
    store.commit(Batch::auth(vec![Write::insert(session), Write::insert(row)])).await.ok();
}

fn device_row(person: &Person, id: &Id<Device>, keys: &KeyPair, kind: rows::DeviceKind, name: &str) -> rows::Device {
    let key = auth_chad_keys::SigningKey::ed25519(&keys.sig.seed()).public();
    let enc = secrets_core::encoding::b64_encode(&keys.public().enc.0);
    let scope = if kind == rows::DeviceKind::User { "user" } else { "machine" };
    rows::Device {
        id: DeviceId(*id.as_bytes()),
        tenant: Tenant::ROOT,
        kind,
        user: UserId(*person.id.as_bytes()),
        name: name.into(),
        public_key: auth_chad_keys::canonical(&key),
        jkt: key.thumbprint(),
        scope: scope.into(),
        data: format!(r#"{{"enc_key":"{enc}","client_info":""}}"#),
        created: auth_chad_core::UnixTime(1),
        revoked: false,
    }
}

/// An approved device of a user, with the identity key sealed to it as an approving client seals it.
pub async fn seed_device(store: &impl Store, person: &Person, id: &Id<Device>, keys: &KeyPair) {
    store.put_keys(&keys.public()).await.unwrap();
    let device = device_row(person, id, keys, rows::DeviceKind::User, "laptop");
    let label = person.id.encode();
    let to = auth_chad_e2ee::DeviceContext {
        namespace: secrets_server_app::NAMESPACE,
        user: label.as_str(),
        device: DeviceId(*id.as_bytes()),
    };
    let mut draws = auth_chad_testing::SeqDraws::default();
    let suite = auth_chad_e2ee::DeviceSuite::X25519;
    let sealed =
        auth_chad_e2ee::seal_to_device(&mut draws, suite, &keys.public().enc.0, to, &person.keys.secret_bytes());
    let world = auth_chad_testing::World::default();
    let user = UserId(*person.id.as_bytes());
    let envelope = auth_chad_e2ee::attach_device(&world.ctx(), user, device.id, &sealed.unwrap());
    store.commit(Batch::auth(vec![Write::insert(device), envelope])).await.unwrap();
}

/// A machine device that `approver` approved, without grants.
pub async fn seed_machine(store: &impl Store, approver: &Person, id: &Id<Device>, keys: &KeyPair, name: &str) {
    store.put_keys(&keys.public()).await.unwrap();
    let device = device_row(approver, id, keys, rows::DeviceKind::Machine, name);
    store.commit(Batch::auth(vec![Write::insert(device)])).await.unwrap();
}

/// A machine device whose key set the server has without its X-Wing key, as for a machine from before X-Wing.
pub async fn seed_machine_before_xwing(store: &impl Store, approver: &Person, id: &Id<Device>, keys: &KeyPair) {
    store.put_keys(&PublicKeys { xwing: None, ..keys.public() }).await.unwrap();
    let device = device_row(approver, id, keys, rows::DeviceKind::Machine, "machine");
    store.commit(Batch::auth(vec![Write::insert(device)])).await.unwrap();
}

/// The keys of a second device.
pub fn machine_keys() -> KeyPair {
    KeyPair::generate(&mut SeqRng(201)).unwrap()
}

/// The mails in the outbox, oldest first: recipient and mail.
pub fn queued(store: &MemStore) -> Vec<(String, secrets_server_app::Mail)> {
    let mut rows: Vec<rows::Outbox> = crate::block_on(auth_chad_core::Reader::find_by::<rows::Outbox>(
        store,
        "attempts",
        auth_chad_core::row::Field::store(0u32),
    ))
    .unwrap()
    .into_iter()
    .map(|r| r.row)
    .collect();
    rows.sort_by_key(|r| r.id);
    rows.iter()
        .filter_map(|r| secrets_server_app::mail::read(&r.kind, &r.to, &r.data).map(|m| (r.to.clone(), m)))
        .collect()
}

std::thread_local! {
    static TICKS: std::cell::Cell<u16> = const { std::cell::Cell::new(0) };
}

/// Runs `f` with the context that authchad's routes give their flows: the application's time, config and keys. Each
/// context of a test has a later millisecond, so that its rows sort in order.
pub fn in_ctx<T>(m: &MemApp, ip: Option<&str>, f: impl FnOnce(&auth_chad_core::Ctx<'_>) -> T) -> T {
    let millis = TICKS.with(|t| {
        let next = (t.get() + 1) % 1000;
        t.set(next);
        next
    });
    let config = m.app.auth_config();
    let keys = auth_chad_core::Keys::new(&MASTER, &config.namespace).unwrap();
    let now = auth_chad_core::UnixTime(secrets_core::ports::Clock::now(&*m.clock).0);
    let tenant = auth_chad_core::Tenant::ROOT;
    f(&auth_chad_core::Ctx { now, millis, tenant, config, keys: &keys, ip, device: None })
}

/// The application's random source, for authchad's flows in tests.
pub struct Dice<'a>(pub &'a App<MemPorts>);

impl auth_chad_core::Draws for Dice<'_> {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        self.0.random_fill(out);
    }
}
