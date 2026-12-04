use alloc::vec;

use super::*;
use crate::keys::KeyPair;
use crate::ports::{FixedClock, UnixTime};
use crate::testing::SeqRng;

struct Person {
    id: Id<User>,
    keys: KeyPair,
}

impl Person {
    fn new(n: u8) -> Self {
        Self { id: Id::from_bytes([n; 16]), keys: KeyPair::generate(&mut SeqRng(n.wrapping_mul(41))).unwrap() }
    }

    fn fpr(&self) -> Fingerprint {
        self.keys.public().fingerprint()
    }
}

struct People {
    a: Person,
    b: Person,
    c: Person,
    outsider: Person,
}

fn people() -> People {
    People { a: Person::new(1), b: Person::new(2), c: Person::new(3), outsider: Person::new(4) }
}

const CLOCK: FixedClock = FixedClock(UnixTime(1_795_464_840));
const PROJECT: Id<Project> =
    Id::from_bytes([0x34, 0xfd, 0x76, 0x1e, 0xfa, 0xf9, 0x63, 0xe3, 0xc2, 0x34, 0xc4, 0x91, 0xfa, 0x2d, 0xb7, 0x12]);
const ENV: Id<Env> = Id::from_bytes([20; 16]);
const ENV2: Id<Env> = Id::from_bytes([21; 16]);
const DEVICE: Id<Device> = Id::from_bytes([30; 16]);

fn device_keys() -> PublicKeys {
    KeyPair::generate(&mut SeqRng(200)).unwrap().public()
}

struct Log {
    dir: Vec<PublicKeys>,
    entries: Vec<SignedEntry>,
    state: ProjectState,
}

fn sign(by: &Person, prev: Option<Head>, body: EntryBody) -> SignedEntry {
    sign_entry(&CLOCK, &by.keys.sig, &by.id, &PROJECT, prev, body).unwrap()
}

fn genesis(by: &Person) -> SignedEntry {
    sign(
        by,
        None,
        EntryBody::Genesis { project_name: "app".into(), user_id: by.id, identity_fpr: by.fpr(), nonce: [0; 32] },
    )
}

impl Log {
    fn new(p: &People) -> Self {
        let dir = [&p.a, &p.b, &p.c, &p.outsider].iter().map(|x| x.keys.public()).collect::<Vec<_>>();
        let first = genesis(&p.a);
        let state = ProjectState::genesis(&first, dir.as_slice()).unwrap();
        let mut log = Self { dir, entries: vec![first], state };
        log.commit(&[
            (&p.a, EntryBody::EnvCreate { env_id: ENV, env_name: "production".into() }),
            (&p.a, EntryBody::Rotate { env_id: ENV, epoch: 1, reason: RotateReason::Create, key_commitment: [0; 32] }),
        ])
        .unwrap();
        log
    }

    fn signed(&self, batch: &[(&Person, EntryBody)]) -> Vec<SignedEntry> {
        let mut head = self.state.head();
        batch
            .iter()
            .map(|(by, body)| {
                let e = sign(by, Some(head), body.clone());
                head = e.head().unwrap();
                e
            })
            .collect()
    }

    fn commit(&mut self, batch: &[(&Person, EntryBody)]) -> Result<(), Error> {
        let signed = self.signed(batch);
        self.state.extend(&signed, self.dir.as_slice())?;
        self.entries.extend(signed);
        Ok(())
    }

    fn add(&mut self, by: &Person, who: &Person, role: Role) -> Result<(), Error> {
        self.commit(&[(by, EntryBody::MemberAdd { user_id: who.id, identity_fpr: who.fpr(), role })])
    }

    fn epoch(&self, env: &Id<Env>) -> u32 {
        self.state.env(env).unwrap().epoch
    }

    fn removal(&self, who: &Person) -> Vec<(&'static str, EntryBody)> {
        let rotations: Vec<Rotation> = self
            .state
            .envs()
            .iter()
            .filter(|e| e.status != EnvStatus::Deleted)
            .map(|e| Rotation { env_id: e.id, epoch: e.epoch + 1 })
            .collect();
        let mut out = vec![(
            "remove",
            EntryBody::MemberRemove { user_id: who.id, devices: vec![], rotations: rotations.clone() },
        )];
        out.extend(rotations.into_iter().map(|r| {
            (
                "rotate",
                EntryBody::Rotate {
                    env_id: r.env_id,
                    epoch: r.epoch,
                    reason: RotateReason::Removal,
                    key_commitment: [0; 32],
                },
            )
        }));
        out
    }
}

fn by<'a>(person: &'a Person, steps: Vec<(&'static str, EntryBody)>) -> Vec<(&'a Person, EntryBody)> {
    steps.into_iter().map(|(_, b)| (person, b)).collect()
}

fn log_err(e: LogError) -> Result<(), Error> {
    Err(Error::Log(e))
}

#[test]
fn new_project_replays() {
    let p = people();
    let log = Log::new(&p);
    let state = replay(&log.entries, log.dir.as_slice()).unwrap();
    assert_eq!(state.head(), log.state.head());
    assert_eq!(state.head().seq, 3);
    assert_eq!(state.name(), "app");
    assert_eq!(state.members(), &[Member { user: p.a.id, fpr: p.a.fpr(), role: Role::Owner }]);
    assert_eq!(
        state.env(&ENV).map(|e| (e.name.as_str(), e.epoch, e.status)),
        Some(("production", 1, EnvStatus::Active))
    );
}

#[test]
fn json_round_trip_keeps_entries_valid() {
    let p = people();
    let mut log = Log::new(&p);
    log.add(&p.a, &p.b, Role::Writer).unwrap();
    let json = serde_json::to_string(&log.entries).unwrap();
    let back: Vec<SignedEntry> = serde_json::from_str(&json).unwrap();
    assert_eq!(back, log.entries);
    assert_eq!(replay(&back, log.dir.as_slice()).unwrap().head(), log.state.head());
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let add = &v[3];
    assert_eq!(add["type"], "member_add");
    assert_eq!(add["body"]["role"], "writer");
    assert_eq!(add["seq"], 4);
    assert!(v[0]["prev_hash"].is_null());
    assert_eq!(add["prev_hash"].as_str().unwrap().len(), 43);
}

#[test]
fn genesis_rules() {
    let p = people();
    let dir = [p.a.keys.public()];
    let ok = genesis(&p.a);
    assert!(ProjectState::genesis(&ok, dir.as_slice()).is_ok());
    let mut e = ok;
    e.entry.seq = 2;
    assert_eq!(ProjectState::genesis(&e, dir.as_slice()).err(), Some(LogError::Chain.into()));
    let other = sign(
        &p.b,
        None,
        EntryBody::Genesis { project_name: "app".into(), user_id: p.a.id, identity_fpr: p.a.fpr(), nonce: [0; 32] },
    );
    assert_eq!(ProjectState::genesis(&other, dir.as_slice()).err(), Some(LogError::Inconsistent.into()));
    let unknown = genesis(&p.b);
    assert_eq!(ProjectState::genesis(&unknown, dir.as_slice()).err(), Some(LogError::UnknownKey.into()));
    let bad_name = sign(
        &p.a,
        None,
        EntryBody::Genesis { project_name: "App".into(), user_id: p.a.id, identity_fpr: p.a.fpr(), nonce: [0; 32] },
    );
    assert_eq!(ProjectState::genesis(&bad_name, dir.as_slice()).err(), Some(Error::InvalidName));
    let not_genesis = sign(&p.a, None, EntryBody::ProjectRename { project_name: "x".into() });
    assert_eq!(ProjectState::genesis(&not_genesis, dir.as_slice()).err(), Some(LogError::Chain.into()));
    assert_eq!(replay(&[], dir.as_slice()).err(), Some(LogError::Chain.into()));
}

#[test]
fn chain_and_signature_are_checked() {
    let p = people();
    let mut log = Log::new(&p);
    let body = EntryBody::ProjectRename { project_name: "renamed".into() };
    let good = log.signed(&[(&p.a, body.clone())]).remove(0);
    let dir = log.dir.clone();
    let try_one = |e: SignedEntry| log.state.clone().apply(&e, dir.as_slice());

    let mut e = good.clone();
    e.entry.seq = 5;
    assert_eq!(try_one(e), log_err(LogError::Chain));
    let mut e = good.clone();
    e.entry.prev_hash = Some([0; 32]);
    assert_eq!(try_one(e), log_err(LogError::Chain));
    let mut e = good.clone();
    e.entry.prev_hash = None;
    assert_eq!(try_one(e), log_err(LogError::Chain));
    let mut e = good.clone();
    e.entry.project_id = Id::from_bytes([11; 16]);
    assert_eq!(try_one(e), log_err(LogError::Project));
    let mut e = good.clone();
    e.sig[10] ^= 1;
    assert_eq!(try_one(e), Err(Error::BadSignature));
    let mut e = good.clone();
    e.entry.body = EntryBody::ProjectRename { project_name: "other".into() };
    assert_eq!(try_one(e), Err(Error::BadSignature));
    let mut forged = log.signed(&[(&p.b, body.clone())]).remove(0);
    forged.entry.author = p.a.id;
    assert_eq!(try_one(forged), Err(Error::BadSignature));
    let outsider = log.signed(&[(&p.outsider, body)]).remove(0);
    assert_eq!(try_one(outsider), log_err(LogError::NotMember));

    log.state.apply(&good, log.dir.as_slice()).unwrap();
    assert_eq!(log.state.name(), "renamed");
}

#[test]
fn reordered_or_truncated_logs_fail() {
    let p = people();
    let mut log = Log::new(&p);
    log.add(&p.a, &p.b, Role::Reader).unwrap();
    let mut swapped = log.entries.clone();
    swapped.swap(1, 3);
    assert!(replay(&swapped, log.dir.as_slice()).is_err());
    let mut dropped = log.entries.clone();
    dropped.remove(2);
    assert_eq!(replay(&dropped, log.dir.as_slice()).err(), Some(LogError::Chain.into()));
    assert_eq!(replay(&log.entries[..2], log.dir.as_slice()).err(), Some(LogError::PendingRotation.into()));
}

#[test]
fn only_owners_manage_the_project() {
    let p = people();
    let mut log = Log::new(&p);
    log.add(&p.a, &p.b, Role::Writer).unwrap();
    let attempts = [
        EntryBody::MemberAdd { user_id: p.c.id, identity_fpr: p.c.fpr(), role: Role::Reader },
        EntryBody::MemberRole { user_id: p.a.id, role: Role::Reader },
        EntryBody::MemberRemove {
            user_id: p.a.id,
            devices: vec![],
            rotations: vec![Rotation { env_id: ENV, epoch: 2 }],
        },
        EntryBody::EnvCreate { env_id: ENV2, env_name: "staging".into() },
        EntryBody::EnvRename { env_id: ENV, env_name: "prod".into() },
        EntryBody::EnvDelete { env_id: ENV },
        EntryBody::DeviceGrant {
            device_id: DEVICE,
            device_fpr: device_keys().fingerprint(),
            env_id: ENV,
            access: Access::Read,
        },
        EntryBody::Rotate { env_id: ENV, epoch: 2, reason: RotateReason::Manual, key_commitment: [0; 32] },
        EntryBody::ProjectRename { project_name: "mine".into() },
    ];
    for body in attempts {
        assert_eq!(log.commit(&[(&p.b, body.clone())]), log_err(LogError::Forbidden), "{body:?}");
    }
}

#[test]
fn members_and_roles() {
    let p = people();
    let mut log = Log::new(&p);
    log.add(&p.a, &p.b, Role::Reader).unwrap();
    assert_eq!(log.add(&p.a, &p.b, Role::Writer), log_err(LogError::Inconsistent));
    let role = |user: Id<User>, role| EntryBody::MemberRole { user_id: user, role };
    assert_eq!(log.commit(&[(&p.a, role(p.b.id, Role::Reader))]), log_err(LogError::Inconsistent));
    assert_eq!(log.commit(&[(&p.a, role(p.c.id, Role::Reader))]), log_err(LogError::Inconsistent));
    assert_eq!(log.commit(&[(&p.a, role(p.a.id, Role::Writer))]), log_err(LogError::LastOwner));
    log.commit(&[(&p.a, role(p.b.id, Role::Owner))]).unwrap();
    log.commit(&[(&p.b, role(p.a.id, Role::Writer))]).unwrap();
    assert_eq!(log.state.member(&p.a.id).map(|m| m.role), Some(Role::Writer));
    assert_eq!(log.add(&p.a, &p.c, Role::Reader), log_err(LogError::Forbidden));
}

#[test]
fn removal_must_rotate_every_live_env_in_the_same_commit() {
    let p = people();
    let mut log = Log::new(&p);
    log.commit(&[
        (&p.a, EntryBody::EnvCreate { env_id: ENV2, env_name: "staging".into() }),
        (&p.a, EntryBody::Rotate { env_id: ENV2, epoch: 1, reason: RotateReason::Create, key_commitment: [0; 32] }),
    ])
    .unwrap();
    log.add(&p.a, &p.b, Role::Writer).unwrap();
    let full = log.removal(&p.b);
    let remove = |rotations| EntryBody::MemberRemove { user_id: p.b.id, devices: vec![], rotations };
    let rot = |env_id, epoch| Rotation { env_id, epoch };

    assert_eq!(log.commit(&by(&p.a, full[..2].to_vec())), log_err(LogError::PendingRotation));
    assert_eq!(log.commit(&[(&p.a, remove(vec![rot(ENV, 2)]))]), log_err(LogError::Inconsistent));
    assert_eq!(log.commit(&[(&p.a, remove(vec![rot(ENV2, 2), rot(ENV, 2)]))]), log_err(LogError::Inconsistent));
    assert_eq!(log.commit(&[(&p.a, remove(vec![rot(ENV, 3), rot(ENV2, 2)]))]), log_err(LogError::Inconsistent));
    assert_eq!(log.commit(&[(&p.a, remove(vec![]))]), log_err(LogError::Inconsistent));

    let mut wrong_order = full.clone();
    wrong_order.swap(1, 2);
    assert_eq!(log.commit(&by(&p.a, wrong_order)), log_err(LogError::Inconsistent));
    let mut manual = full.clone();
    manual[1].1 = EntryBody::Rotate { env_id: ENV, epoch: 2, reason: RotateReason::Manual, key_commitment: [0; 32] };
    assert_eq!(log.commit(&by(&p.a, manual)), log_err(LogError::Inconsistent));
    let mut sneaky = full.clone();
    sneaky.insert(1, ("rename", EntryBody::ProjectRename { project_name: "x".into() }));
    assert_eq!(log.commit(&by(&p.a, sneaky)), log_err(LogError::PendingRotation));

    let before = log.state.head();
    assert!(log.commit(&by(&p.a, full[..1].to_vec())).is_err());
    assert_eq!(log.state.head(), before);

    log.commit(&by(&p.a, full)).unwrap();
    assert!(log.state.member(&p.b.id).is_none());
    assert_eq!((log.epoch(&ENV), log.epoch(&ENV2)), (2, 2));
    assert_eq!(replay(&log.entries, log.dir.as_slice()).unwrap().head(), log.state.head());
}

#[test]
fn rotations_in_a_removal_commit_come_from_its_author() {
    let p = people();
    let mut log = Log::new(&p);
    log.add(&p.a, &p.b, Role::Owner).unwrap();
    log.add(&p.a, &p.c, Role::Reader).unwrap();
    let steps = log.removal(&p.c);
    let mixed = vec![(&p.a, steps[0].1.clone()), (&p.b, steps[1].1.clone())];
    assert_eq!(log.commit(&mixed), log_err(LogError::PendingRotation));
}

#[test]
fn last_owner_cannot_leave_or_be_removed() {
    let p = people();
    let mut log = Log::new(&p);
    let leave = |user: &Person| EntryBody::MemberRemove { user_id: user.id, devices: vec![], rotations: vec![] };
    assert_eq!(log.commit(&[(&p.a, leave(&p.a))]), log_err(LogError::LastOwner));
    log.add(&p.a, &p.b, Role::Owner).unwrap();
    log.commit(&[(&p.a, leave(&p.a))]).unwrap();
    assert!(log.state.member(&p.a.id).is_none());
    assert_eq!(log.commit(&[(&p.b, leave(&p.b))]), log_err(LogError::LastOwner));
}

#[test]
fn leaving_requires_a_later_rotation() {
    let p = people();
    let mut log = Log::new(&p);
    log.add(&p.a, &p.b, Role::Reader).unwrap();
    let with_rotation = EntryBody::MemberRemove {
        user_id: p.b.id,
        devices: vec![],
        rotations: vec![Rotation { env_id: ENV, epoch: 2 }],
    };
    assert_eq!(log.commit(&[(&p.b, with_rotation)]), log_err(LogError::Inconsistent));
    log.commit(&[(&p.b, EntryBody::MemberRemove { user_id: p.b.id, devices: vec![], rotations: vec![] })]).unwrap();
    assert_eq!(log.state.env(&ENV).map(|e| e.status), Some(EnvStatus::RotationRequired));
    assert_eq!(
        log.commit(&[(&p.b, EntryBody::ProjectRename { project_name: "x".into() })]),
        log_err(LogError::NotMember)
    );
    let removal_reason =
        EntryBody::Rotate { env_id: ENV, epoch: 2, reason: RotateReason::Removal, key_commitment: [0; 32] };
    assert_eq!(log.commit(&[(&p.a, removal_reason)]), log_err(LogError::Inconsistent));
    log.commit(&[(
        &p.a,
        EntryBody::Rotate { env_id: ENV, epoch: 2, reason: RotateReason::Manual, key_commitment: [0; 32] },
    )])
    .unwrap();
    assert_eq!(log.state.env(&ENV).map(|e| e.status), Some(EnvStatus::Active));
}

#[test]
fn removed_member_can_be_added_again_with_a_new_key() {
    let p = people();
    let mut log = Log::new(&p);
    log.add(&p.a, &p.b, Role::Writer).unwrap();
    let steps = log.removal(&p.b);
    log.commit(&by(&p.a, steps)).unwrap();
    let new_b = Person { id: p.b.id, keys: KeyPair::generate(&mut SeqRng(250)).unwrap() };
    log.dir.push(new_b.keys.public());
    log.add(&p.a, &new_b, Role::Reader).unwrap();
    assert_eq!(log.state.member(&p.b.id).map(|m| m.fpr), Some(new_b.fpr()));
    assert_eq!(replay(&log.entries, log.dir.as_slice()).unwrap().head(), log.state.head());
}

#[test]
fn environment_rules() {
    let p = people();
    let mut log = Log::new(&p);
    let create = |id, name: &str| EntryBody::EnvCreate { env_id: id, env_name: name.into() };
    let first_rotate =
        |id| EntryBody::Rotate { env_id: id, epoch: 1, reason: RotateReason::Create, key_commitment: [0; 32] };
    assert_eq!(log.commit(&[(&p.a, create(ENV2, "staging"))]), log_err(LogError::PendingRotation));
    assert_eq!(
        log.commit(&[(&p.a, create(ENV2, "production")), (&p.a, first_rotate(ENV2))]),
        log_err(LogError::Inconsistent)
    );
    assert_eq!(log.commit(&[(&p.a, create(ENV, "other")), (&p.a, first_rotate(ENV))]), log_err(LogError::Inconsistent));
    assert_eq!(log.commit(&[(&p.a, create(ENV2, "Bad Name"))]), Err(Error::InvalidName));
    let manual = EntryBody::Rotate { env_id: ENV2, epoch: 1, reason: RotateReason::Manual, key_commitment: [0; 32] };
    assert_eq!(log.commit(&[(&p.a, create(ENV2, "staging")), (&p.a, manual)]), log_err(LogError::Inconsistent));
    log.commit(&[(&p.a, create(ENV2, "staging")), (&p.a, first_rotate(ENV2))]).unwrap();

    let rename = |id, name: &str| EntryBody::EnvRename { env_id: id, env_name: name.into() };
    assert_eq!(log.commit(&[(&p.a, rename(ENV2, "production"))]), log_err(LogError::Inconsistent));
    assert_eq!(log.commit(&[(&p.a, rename(ENV2, "staging"))]), log_err(LogError::Inconsistent));
    log.commit(&[(&p.a, rename(ENV2, "preview"))]).unwrap();

    let skip = EntryBody::Rotate { env_id: ENV2, epoch: 3, reason: RotateReason::Manual, key_commitment: [0; 32] };
    assert_eq!(log.commit(&[(&p.a, skip)]), log_err(LogError::Inconsistent));

    log.commit(&[(&p.a, EntryBody::EnvDelete { env_id: ENV2 })]).unwrap();
    assert!(log.state.env(&ENV2).is_none());
    assert_eq!(log.commit(&[(&p.a, EntryBody::EnvDelete { env_id: ENV2 })]), log_err(LogError::Inconsistent));
    assert_eq!(log.commit(&[(&p.a, rename(ENV2, "again"))]), log_err(LogError::Inconsistent));
    let rotate_deleted =
        EntryBody::Rotate { env_id: ENV2, epoch: 2, reason: RotateReason::Manual, key_commitment: [0; 32] };
    assert_eq!(log.commit(&[(&p.a, rotate_deleted)]), log_err(LogError::Inconsistent));
    assert_eq!(
        log.commit(&[(&p.a, create(ENV2, "reused")), (&p.a, first_rotate(ENV2))]),
        log_err(LogError::Inconsistent)
    );
    log.commit(&[(&p.a, create(Id::from_bytes([22; 16]), "preview")), (&p.a, first_rotate(Id::from_bytes([22; 16])))])
        .unwrap();
}

#[test]
fn device_grants() {
    let p = people();
    let mut log = Log::new(&p);
    let dev = device_keys();
    let grant = |env_id, fpr, access| EntryBody::DeviceGrant { device_id: DEVICE, device_fpr: fpr, env_id, access };
    log.commit(&[(&p.a, grant(ENV, dev.fingerprint(), Access::Read))]).unwrap();
    assert_eq!(
        log.commit(&[(&p.a, grant(ENV, dev.fingerprint(), Access::ReadWrite))]),
        log_err(LogError::Inconsistent)
    );
    log.commit(&[
        (&p.a, EntryBody::EnvCreate { env_id: ENV2, env_name: "staging".into() }),
        (&p.a, EntryBody::Rotate { env_id: ENV2, epoch: 1, reason: RotateReason::Create, key_commitment: [0; 32] }),
    ])
    .unwrap();
    let other_fpr = p.c.fpr();
    assert_eq!(log.commit(&[(&p.a, grant(ENV2, other_fpr, Access::Read))]), log_err(LogError::Inconsistent));
    assert_eq!(
        log.commit(&[(&p.a, grant(Id::from_bytes([99; 16]), dev.fingerprint(), Access::Read))]),
        log_err(LogError::Inconsistent)
    );
    log.commit(&[(&p.a, grant(ENV2, dev.fingerprint(), Access::ReadWrite))]).unwrap();
    assert_eq!(log.state.grants().len(), 2);

    let ungrant = |rotations| EntryBody::DeviceUngrant { device_id: DEVICE, env_id: ENV, rotations };
    assert_eq!(log.commit(&[(&p.a, ungrant(vec![]))]), log_err(LogError::Inconsistent));
    let r = Rotation { env_id: ENV, epoch: 2 };
    assert_eq!(log.commit(&[(&p.a, ungrant(vec![r]))]), log_err(LogError::PendingRotation));
    log.commit(&[
        (&p.a, ungrant(vec![r])),
        (&p.a, EntryBody::Rotate { env_id: ENV, epoch: 2, reason: RotateReason::Removal, key_commitment: [0; 32] }),
    ])
    .unwrap();
    assert_eq!(log.state.grants().iter().map(|g| g.env).collect::<Vec<_>>(), vec![ENV2]);
    assert_eq!(
        log.commit(&[(&p.a, ungrant(vec![Rotation { env_id: ENV, epoch: 3 }]))]),
        log_err(LogError::Inconsistent)
    );

    log.commit(&[(&p.a, EntryBody::EnvDelete { env_id: ENV2 })]).unwrap();
    assert_eq!(log.state.grants(), &[]);
    assert_eq!(log.commit(&[(&p.a, grant(ENV2, dev.fingerprint(), Access::Read))]), log_err(LogError::Inconsistent));
}

fn record(writer: Writer, env_id: Id<Env>, epoch: u32, log_seq: u64) -> RecordBody {
    RecordBody {
        project_id: PROJECT,
        env_id,
        secret_id: Id::from_bytes([40; 16]),
        version: 1,
        epoch,
        name_hmac: [0; 32],
        name_nonce: [0; 24],
        name_ciphertext: Vec::new(),
        nonce: Vec::new(),
        ciphertext: Vec::new(),
        deleted: true,
        log_seq,
        prev_record_hash: None,
        created_at: String::new(),
        writer,
    }
}

#[test]
fn record_writers_are_checked_against_the_log_at_their_seq() {
    let p = people();
    let mut log = Log::new(&p);
    let dev = device_keys();
    log.add(&p.a, &p.b, Role::Writer).unwrap();
    log.add(&p.a, &p.c, Role::Reader).unwrap();
    log.commit(&[(
        &p.a,
        EntryBody::DeviceGrant {
            device_id: DEVICE,
            device_fpr: dev.fingerprint(),
            env_id: ENV,
            access: Access::ReadWrite,
        },
    )])
    .unwrap();
    let at_6 = log.state.head().seq;
    assert_eq!(at_6, 6);
    let s = &log.state;
    let user = |x: &Person| Writer::User(x.id);
    assert_eq!(s.authorize_record(&record(user(&p.a), ENV, 1, 3), &p.a.keys.public()), Ok(()));
    assert_eq!(s.authorize_record(&record(user(&p.b), ENV, 1, 6), &p.b.keys.public()), Ok(()));
    assert_eq!(s.authorize_record(&record(user(&p.b), ENV, 1, 3), &p.b.keys.public()), Err(Error::Integrity));
    assert_eq!(s.authorize_record(&record(user(&p.c), ENV, 1, 6), &p.c.keys.public()), Err(Error::Integrity));
    assert_eq!(s.authorize_record(&record(user(&p.b), ENV, 1, 6), &p.c.keys.public()), Err(Error::Integrity));
    assert_eq!(s.authorize_record(&record(user(&p.b), ENV, 2, 6), &p.b.keys.public()), Err(Error::Integrity));
    assert_eq!(s.authorize_record(&record(user(&p.b), ENV, 1, 7), &p.b.keys.public()), Err(Error::Integrity));
    assert_eq!(s.authorize_record(&record(user(&p.b), ENV, 1, 0), &p.b.keys.public()), Err(Error::Integrity));
    assert_eq!(s.authorize_record(&record(user(&p.b), ENV2, 1, 6), &p.b.keys.public()), Err(Error::Integrity));
    assert_eq!(
        s.authorize_record(&record(user(&p.outsider), ENV, 1, 6), &p.outsider.keys.public()),
        Err(Error::Integrity)
    );
    let mut other_project = record(user(&p.b), ENV, 1, 6);
    other_project.project_id = Id::from_bytes([11; 16]);
    assert_eq!(s.authorize_record(&other_project, &p.b.keys.public()), Err(Error::Integrity));
    assert_eq!(s.authorize_record(&record(Writer::Device(DEVICE), ENV, 1, 6), &dev), Ok(()));
    assert_eq!(s.authorize_record(&record(Writer::Device(DEVICE), ENV, 1, 5), &dev), Err(Error::Integrity));
    assert_eq!(
        s.authorize_record(&record(Writer::Device(DEVICE), ENV, 1, 6), &p.a.keys.public()),
        Err(Error::Integrity)
    );

    let steps = log.removal(&p.b);
    log.commit(&by(&p.a, steps)).unwrap();
    let s = &log.state;
    let head = s.head().seq;
    assert_eq!(s.authorize_record(&record(user(&p.b), ENV, 1, 6), &p.b.keys.public()), Ok(()));
    assert_eq!(s.authorize_record(&record(user(&p.b), ENV, 2, head), &p.b.keys.public()), Err(Error::Integrity));
    assert_eq!(s.authorize_record(&record(user(&p.b), ENV, 1, head - 1), &p.b.keys.public()), Err(Error::Integrity));
    assert_eq!(s.authorize_record(&record(user(&p.a), ENV, 1, head), &p.a.keys.public()), Err(Error::Integrity));
    assert_eq!(s.authorize_record(&record(user(&p.a), ENV, 2, head), &p.a.keys.public()), Ok(()));
    assert_eq!(s.authorize_record(&record(Writer::Device(DEVICE), ENV, 2, head), &dev), Ok(()));
}

#[test]
fn no_writes_while_rotation_is_required() {
    let p = people();
    let mut log = Log::new(&p);
    log.add(&p.a, &p.b, Role::Reader).unwrap();
    log.commit(&[(&p.b, EntryBody::MemberRemove { user_id: p.b.id, devices: vec![], rotations: vec![] })]).unwrap();
    let left = log.state.head().seq;
    let a = Writer::User(p.a.id);
    assert_eq!(log.state.authorize_record(&record(a, ENV, 1, left), &p.a.keys.public()), Err(Error::Integrity));
    log.commit(&[(
        &p.a,
        EntryBody::Rotate { env_id: ENV, epoch: 2, reason: RotateReason::Manual, key_commitment: [0; 32] },
    )])
    .unwrap();
    let head = log.state.head().seq;
    assert_eq!(log.state.authorize_record(&record(a, ENV, 2, head), &p.a.keys.public()), Ok(()));
    assert_eq!(log.state.authorize_record(&record(a, ENV, 1, left - 1), &p.a.keys.public()), Ok(()));
}

#[test]
fn checkpoints_detect_forks_and_rollbacks() {
    let p = people();
    let mut log = Log::new(&p);
    let cp = log.state.head();
    assert_eq!(log.state.check_checkpoint(&cp), Ok(()));
    log.add(&p.a, &p.b, Role::Reader).unwrap();
    assert_eq!(log.state.check_checkpoint(&cp), Ok(()));
    let newer = log.state.head();

    let mut fork = Log::new(&p);
    fork.add(&p.a, &p.c, Role::Reader).unwrap();
    assert_eq!(fork.state.check_checkpoint(&cp), Ok(()));
    assert_eq!(fork.state.check_checkpoint(&newer), log_err(LogError::Rollback));
    let short = replay(&log.entries[..3], log.dir.as_slice()).unwrap();
    assert_eq!(short.check_checkpoint(&newer), log_err(LogError::Rollback));
    assert_eq!(log.state.check_checkpoint(&Head { seq: 0, hash: [0; 32] }), log_err(LogError::Rollback));
}

#[test]
fn labels() {
    for ok in ["a", "prod", "my-app_2", "0", &"a".repeat(64)] {
        assert_eq!(validate_label(ok), Ok(()), "{ok}");
    }
    for bad in ["", "-a", "_a", "A", "a b", "a.b", "é", &"a".repeat(65)] {
        assert_eq!(validate_label(bad), Err(Error::InvalidName), "{bad}");
    }
}

#[test]
fn env_keys_must_match_the_signed_commitment() {
    let p = people();
    let mut log = Log::new(&p);
    let key = EnvKey::from_bytes([9; 32]);
    let at = EnvKeyRef { project: &PROJECT, env: &ENV, epoch: 2 };
    let rotate = EntryBody::Rotate {
        env_id: ENV,
        epoch: 2,
        reason: RotateReason::Manual,
        key_commitment: key.commitment(at).unwrap(),
    };
    log.commit(&[(&p.a, rotate)]).unwrap();
    assert_eq!(log.state.check_env_key(&ENV, 2, &key), Ok(()));
    assert_eq!(log.state.check_env_key(&ENV, 2, &EnvKey::from_bytes([8; 32])), Err(Error::Integrity));
    assert_eq!(log.state.check_env_key(&ENV, 1, &key), Err(Error::Integrity));
    assert_eq!(log.state.check_env_key(&ENV, 3, &key), Err(Error::Integrity));
    assert_eq!(log.state.check_env_key(&ENV2, 2, &key), Err(Error::Integrity));
}

#[test]
fn the_project_id_is_bound_to_its_first_owner() {
    let p = people();
    assert_eq!(project_id(&p.a.id, &p.a.fpr(), &[0; 32]), Ok(PROJECT));
    assert_ne!(project_id(&p.b.id, &p.a.fpr(), &[0; 32]), Ok(PROJECT));
    assert_ne!(project_id(&p.a.id, &p.b.fpr(), &[0; 32]), Ok(PROJECT));
    assert_ne!(project_id(&p.a.id, &p.a.fpr(), &[1; 32]), Ok(PROJECT));
    let dir = [p.a.keys.public(), p.b.keys.public()];
    let forge = |by: &Person, user_id, identity_fpr, nonce| {
        let body = EntryBody::Genesis { project_name: "app".into(), user_id, identity_fpr, nonce };
        ProjectState::genesis(&sign(by, None, body), dir.as_slice()).err()
    };
    assert_eq!(forge(&p.a, p.a.id, p.a.fpr(), [0; 32]), None);
    assert_eq!(forge(&p.b, p.b.id, p.b.fpr(), [0; 32]), Some(LogError::Project.into()), "another owner");
    assert_eq!(forge(&p.a, p.a.id, p.a.fpr(), [1; 32]), Some(LogError::Project.into()), "another nonce");
    let own_id = Person { id: p.a.id, keys: KeyPair::from_secret_bytes(&p.b.keys.secret_bytes()).unwrap() };
    assert_eq!(forge(&own_id, p.a.id, p.b.fpr(), [0; 32]), Some(LogError::Project.into()), "another key");
}

fn rekey(who: &Person, new: &Person, rotations: Vec<Rotation>) -> EntryBody {
    EntryBody::MemberRekey { user_id: who.id, identity_fpr: new.fpr(), rotations }
}

fn rotate_to(epoch: u32, reason: RotateReason) -> EntryBody {
    EntryBody::Rotate { env_id: ENV, epoch, reason, key_commitment: [0; 32] }
}

#[test]
fn an_owner_replaces_their_key_and_rotates_with_the_new_one() {
    let p = people();
    let mut log = Log::new(&p);
    let new = Person { id: p.a.id, keys: KeyPair::generate(&mut SeqRng(230)).unwrap() };
    log.dir.push(new.keys.public());
    let due = vec![Rotation { env_id: ENV, epoch: 2 }];
    let body = rekey(&p.a, &new, due.clone());
    let removal = rotate_to(2, RotateReason::Removal);
    assert_eq!(log.commit(&[(&p.a, body.clone())]), log_err(LogError::PendingRotation));
    let no_rotation = rekey(&p.a, &new, vec![]);
    assert_eq!(log.commit(&[(&p.a, no_rotation), (&new, removal.clone())]), log_err(LogError::Inconsistent));
    assert_eq!(log.commit(&[(&p.a, body.clone()), (&p.a, removal.clone())]), Err(Error::BadSignature), "old key");
    assert_eq!(log.commit(&[(&new, body.clone()), (&new, removal.clone())]), Err(Error::BadSignature), "new key only");
    let same = rekey(&p.a, &p.a, due);
    assert_eq!(log.commit(&[(&p.a, same), (&p.a, removal.clone())]), log_err(LogError::Inconsistent));
    log.commit(&[(&p.a, body), (&new, removal)]).unwrap();
    assert_eq!(log.state.member(&p.a.id).map(|m| (m.fpr, m.role)), Some((new.fpr(), Role::Owner)));
    assert_eq!(log.state.env(&ENV).map(|e| (e.epoch, e.status)), Some((2, EnvStatus::Active)));
    let rename = EntryBody::ProjectRename { project_name: "x".into() };
    assert_eq!(log.commit(&[(&p.a, rename.clone())]), Err(Error::BadSignature));
    log.commit(&[(&new, rename)]).unwrap();
    assert_eq!(replay(&log.entries, log.dir.as_slice()).unwrap().head(), log.state.head());

    let writer = Writer::User(p.a.id);
    let head = log.state.head().seq;
    let ok = |epoch, seq, keys: &PublicKeys| log.state.authorize_record(&record(writer, ENV, epoch, seq), keys).is_ok();
    assert!(ok(1, 3, &p.a.keys.public()), "old records stay valid");
    assert!(!ok(1, 3, &new.keys.public()) && !ok(2, head, &p.a.keys.public()));
    assert!(ok(2, head, &new.keys.public()));
}

#[test]
fn other_members_replace_their_key_and_wait_for_an_owner() {
    let p = people();
    let mut log = Log::new(&p);
    log.add(&p.a, &p.b, Role::Writer).unwrap();
    let new = Person { id: p.b.id, keys: KeyPair::generate(&mut SeqRng(231)).unwrap() };
    log.dir.push(new.keys.public());
    let due = vec![Rotation { env_id: ENV, epoch: 2 }];
    assert_eq!(log.commit(&[(&p.a, rekey(&p.b, &new, vec![]))]), log_err(LogError::Forbidden), "only for yourself");
    assert_eq!(log.commit(&[(&p.outsider, rekey(&p.outsider, &new, vec![]))]), log_err(LogError::NotMember));
    assert_eq!(log.commit(&[(&p.b, rekey(&p.b, &new, due))]), log_err(LogError::Inconsistent));
    log.commit(&[(&p.b, rekey(&p.b, &new, vec![]))]).unwrap();
    assert_eq!(log.state.env(&ENV).map(|e| (e.epoch, e.status)), Some((1, EnvStatus::RotationRequired)));
    let head = log.state.head().seq;
    let b = Writer::User(p.b.id);
    let blocked = log.state.authorize_record(&record(b, ENV, 1, head), &new.keys.public());
    assert_eq!(blocked, Err(Error::Integrity));
    log.commit(&[(&p.a, rotate_to(2, RotateReason::Manual))]).unwrap();
    let head = log.state.head().seq;
    assert_eq!(log.state.authorize_record(&record(b, ENV, 2, head), &new.keys.public()), Ok(()));
    assert_eq!(log.state.authorize_record(&record(b, ENV, 2, head), &p.b.keys.public()), Err(Error::Integrity));
}

#[test]
fn a_removal_ends_the_machines_that_the_owner_names() {
    let p = people();
    let mut log = Log::new(&p);
    log.commit(&[
        (&p.a, EntryBody::EnvCreate { env_id: ENV2, env_name: "staging".into() }),
        (&p.a, EntryBody::Rotate { env_id: ENV2, epoch: 1, reason: RotateReason::Create, key_commitment: [0; 32] }),
    ])
    .unwrap();
    log.add(&p.a, &p.b, Role::Owner).unwrap();
    let other: Id<Device> = Id::from_bytes([31; 16]);
    let keys = device_keys();
    let grant = |device_id, env_id| EntryBody::DeviceGrant {
        device_id,
        device_fpr: keys.fingerprint(),
        env_id,
        access: Access::ReadWrite,
    };
    log.commit(&[(&p.b, grant(DEVICE, ENV)), (&p.b, grant(DEVICE, ENV2)), (&p.a, grant(other, ENV))]).unwrap();
    let by_whom = |log: &Log| log.state.grants().iter().map(|g| (g.device, g.by)).collect::<Vec<_>>();
    assert_eq!(by_whom(&log), [(DEVICE, p.b.id), (DEVICE, p.b.id), (other, p.a.id)]);
    let before = log.state.head().seq;

    let with = |log: &Log, ended: Vec<Id<Device>>| {
        let mut steps = log.removal(&p.b);
        if let EntryBody::MemberRemove { devices, .. } = &mut steps[0].1 {
            *devices = ended;
        }
        by(&p.a, steps)
    };
    for bad in [vec![DEVICE, DEVICE], vec![Id::from_bytes([32; 16])], vec![other, DEVICE, other]] {
        assert_eq!(log.commit(&with(&log, bad)), log_err(LogError::Inconsistent));
    }
    let leave = EntryBody::MemberRemove { user_id: p.b.id, devices: vec![DEVICE], rotations: vec![] };
    assert_eq!(log.commit(&[(&p.b, leave)]), log_err(LogError::Inconsistent), "who leaves ends no machine");

    log.commit(&with(&log, vec![DEVICE])).unwrap();
    assert_eq!(by_whom(&log), [(other, p.a.id)]);
    let head = log.state.head().seq;
    let writes = |device, env, epoch, seq| {
        log.state.authorize_record(&record(Writer::Device(device), env, epoch, seq), &keys).is_ok()
    };
    assert!(writes(DEVICE, ENV, 1, before) && writes(DEVICE, ENV2, 1, before), "old records stay valid");
    assert!(!writes(DEVICE, ENV, 2, head) && !writes(DEVICE, ENV2, 2, head) && writes(other, ENV, 2, head));
    let back = replay(&log.entries, log.dir.as_slice()).unwrap();
    assert_eq!((back.head(), back.grants()), (log.state.head(), log.state.grants()));

    log.commit(&[(&p.a, EntryBody::EnvDelete { env_id: ENV2 })]).unwrap();
    assert_eq!(by_whom(&log), [(other, p.a.id)], "another environment");
}

#[test]
fn the_machines_of_a_removal_are_signed() {
    let p = people();
    let mut log = Log::new(&p);
    log.add(&p.a, &p.b, Role::Reader).unwrap();
    let device_fpr = device_keys().fingerprint();
    log.commit(&[(&p.a, EntryBody::DeviceGrant { device_id: DEVICE, device_fpr, env_id: ENV, access: Access::Read })])
        .unwrap();
    let plain = log.signed(&by(&p.a, log.removal(&p.b)));
    let mut json = serde_json::to_value(&plain).unwrap();
    assert!(json[0]["body"].get("devices").is_none());
    json[0]["body"]["devices"] = serde_json::json!([DEVICE]);
    let forged: Vec<SignedEntry> = serde_json::from_value(json).unwrap();
    assert_eq!(log.state.clone().extend(&forged, log.dir.as_slice()), Err(Error::BadSignature));
}

fn unchecked(body: EntryBody) -> SignedEntry {
    let entry = Entry {
        project_id: Id::from_bytes([1; 16]),
        seq: 0,
        prev_hash: None,
        body,
        author: Id::from_bytes([1; 16]),
        created_at: String::new(),
    };
    SignedEntry { entry, sig: [0; 64] }
}

#[test]
fn entitled_slots_follow_removals() {
    let (owner, bob) = (Id::from_bytes([1; 16]), Id::from_bytes([2; 16]));
    let (env, device) = (Id::from_bytes([20; 16]), Id::from_bytes([30; 16]));
    let p = people();
    let fpr = p.a.keys.public().fingerprint();
    let rotate =
        |epoch| EntryBody::Rotate { env_id: env, epoch, reason: RotateReason::Manual, key_commitment: [0; 32] };
    let add = EntryBody::MemberAdd { user_id: bob, identity_fpr: fpr, role: Role::Reader };
    let remove = EntryBody::MemberRemove { user_id: bob, devices: vec![device], rotations: vec![] };
    let grant = EntryBody::DeviceGrant { device_id: device, device_fpr: fpr, env_id: env, access: Access::Read };
    let bodies = vec![
        EntryBody::Genesis { project_name: "p".into(), user_id: owner, identity_fpr: fpr, nonce: [0; 32] },
        EntryBody::EnvCreate { env_id: env, env_name: "e".into() },
        rotate(1),
        add.clone(),
        grant,
        rotate(2),
        remove,
        rotate(3),
        add,
        rotate(4),
    ];
    let entries: Vec<SignedEntry> = bodies.into_iter().map(unchecked).collect();
    let slot = |epoch, recipient| Slot { env, epoch, recipient };
    let (o, b) = (Writer::User(owner), Writer::User(bob));
    let mut want = vec![slot(1, o), slot(2, o), slot(3, o), slot(4, o), slot(3, b), slot(4, b)];
    want.sort_unstable();
    assert_eq!(entitled_slots(&entries), want, "a removal ends the earlier slots of the member and its machines");
}

#[test]
fn entitled_slots_of_a_large_log_are_fast() {
    let fpr = people().a.keys.public().fingerprint();
    let user = |n: u8| Id::from_bytes([n; 16]);
    let env = |n: u8| Id::from_bytes([100 + n; 16]);
    let mut bodies =
        vec![EntryBody::Genesis { project_name: "p".into(), user_id: user(0), identity_fpr: fpr, nonce: [0; 32] }];
    for e in 0..5 {
        bodies.push(EntryBody::EnvCreate { env_id: env(e), env_name: "e".into() });
    }
    for m in 1..50 {
        bodies.push(EntryBody::MemberAdd { user_id: user(m), identity_fpr: fpr, role: Role::Reader });
    }
    for epoch in 1..=300 {
        if epoch % 6 == 0 {
            let m = u8::try_from(epoch / 6).unwrap();
            bodies.push(EntryBody::MemberRemove { user_id: user(m), devices: vec![], rotations: vec![] });
            bodies.push(EntryBody::MemberAdd { user_id: user(m), identity_fpr: fpr, role: Role::Reader });
        }
        for e in 0..5 {
            let key_commitment = [0; 32];
            bodies.push(EntryBody::Rotate { env_id: env(e), epoch, reason: RotateReason::Manual, key_commitment });
        }
    }
    let entries: Vec<SignedEntry> = bodies.into_iter().map(unchecked).collect();
    let started = std::time::Instant::now();
    let slots = entitled_slots(&entries);
    let took = started.elapsed();
    assert!(slots.len() > 30_000, "{}", slots.len());
    assert!(took < core::time::Duration::from_secs(1), "{took:?} for {} slots", slots.len());
}
