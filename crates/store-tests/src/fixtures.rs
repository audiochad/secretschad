use secrets_core::envelope::{EnvKey, EnvKeyRef, wrap_env_key};
use secrets_core::id::{Device, Env, Id, Project, Secret, User};
use secrets_core::keys::{KeyPair, PublicKeys};
use secrets_core::log::{EntryBody, Head, RotateReason, SignedEntry, sign_entry};
use secrets_core::ports::{FixedClock, UnixTime};
use secrets_core::record::{EnvSubkeys, Record, RecordContext, Writer, seal_record};
pub use secrets_core::testing::SeqRng;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use secrets_core::testing::ManualClock;
use secrets_server_app::{App, MemoryAuditBuffer, MemoryReplayGuard, Ports, Principal, Random, Settings, Wrap};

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
        Self { id: Id::from_bytes([n; 16]), keys: KeyPair::generate(&mut SeqRng(n.wrapping_mul(41))) }
    }

    pub fn public(&self) -> PublicKeys {
        self.keys.public()
    }

    pub const fn principal(&self) -> Principal {
        Principal::User(self.id)
    }
}

pub fn device_keys() -> KeyPair {
    KeyPair::generate(&mut SeqRng(200))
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
        Principal::User(u) => wrap_env_key(&mut SeqRng(7), &key, at, u, &keys.enc),
        Principal::Device(d) => wrap_env_key(&mut SeqRng(7), &key, at, d, &keys.enc),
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
    let entries = chain(
        owner,
        project,
        None,
        vec![
            EntryBody::Genesis {
                project_name: "app".into(),
                user_id: owner.id,
                identity_fpr: owner.public().fingerprint(),
                nonce: [0; 32],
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
        spec.value,
    )
    .unwrap()
}

pub fn secret(n: u8) -> Id<Secret> {
    Id::from_bytes([n; 16])
}

pub const ISSUER: &str = "https://secrets-api.example.com";
pub const WEB_APP: &str = "https://secrets.example.com";
pub const NOW: u64 = 1_795_464_840;

#[derive(Default)]
pub struct SeqRandom(AtomicU8);

impl Random for SeqRandom {
    fn fill(&self, buf: &mut [u8]) {
        let start = self.0.fetch_add(1, Ordering::Relaxed);
        let mut rng = SeqRng(start.wrapping_mul(97));
        rand_core::Rng::fill_bytes(&mut rng, buf);
    }
}

pub struct MemPorts;

impl Ports for MemPorts {
    type Store = Arc<MemStore>;
    type Replay = MemoryReplayGuard;
    type Clock = Arc<ManualClock>;
    type Random = SeqRandom;
    type Audit = MemoryAuditBuffer;
}

pub struct MemApp {
    pub app: App<MemPorts>,
    pub store: Arc<MemStore>,
    pub clock: Arc<ManualClock>,
}

pub fn mem_app() -> MemApp {
    let store = Arc::new(MemStore::default());
    let clock = Arc::new(ManualClock::new(NOW));
    let settings = Settings {
        issuer: ISSUER.into(),
        web_app: WEB_APP.into(),
        web_origins: vec![WEB_APP.into()].into(),
        rp_id: "secrets.example.com".into(),
        server_version: "0.0.0",
    };
    let app = App::new(
        settings,
        Arc::clone(&store),
        MemoryReplayGuard::default(),
        Arc::clone(&clock),
        SeqRandom::default(),
        MemoryAuditBuffer::default(),
    );
    MemApp { app, store, clock }
}
