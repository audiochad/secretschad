#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_core::rows::RecoveryKey;
use auth_chad_core::{UserId, Write};
use secrets_core::envelope::{EnvKeyRef, wrap_env_key_x25519};
use secrets_core::id::{Env, Id};
use secrets_core::keys::PublicKeys;
use secrets_core::log::{Access, EntryBody, Role, RotateReason, Rotation, SignedEntry};
use secrets_core::ports::UnixTime;
use secrets_core::wrap::Suite;
use secrets_server_app::{
    App, AppError, Batch, Commit, Forgotten, KeyStore, PolicySettings, Principal, ProjectStore, SuiteStatus, Wrap,
    WrapSlot,
};
use secrets_store_tests::block_on;
use secrets_store_tests::fixtures::{
    DEVICE, ENV, ENV2, MemPorts, NOW, PROJECT, Person, SeqRng, chain, commitment, device_keys, env_key, mem_app,
    new_project, nth_project, seed_device, seed_user, wrap,
};

struct World {
    app: App<MemPorts>,
    owner: Person,
    bob: Person,
    carol: Person,
}

fn world_with(policy: PolicySettings) -> World {
    let m = mem_app();
    let w = World { app: m.app.with_policy(policy), owner: Person::new(1), bob: Person::new(2), carol: Person::new(3) };
    block_on(async {
        for p in [&w.owner, &w.bob, &w.carol] {
            w.app.store().put_keys(&p.public()).await.unwrap();
        }
        w.app.store().put_keys(&device_keys().public()).await.unwrap();
        let (entries, wraps) = new_project(&w.owner, &PROJECT);
        w.app.create_project(&w.owner.principal(), &entries, &wraps).await.unwrap();
    });
    w
}

fn world() -> World {
    world_with(PolicySettings::default())
}

/// An `x25519` wrap, as a client makes it for a key set without an X-Wing key.
fn old_wrap(env: &Id<Env>, epoch: u32, who: &Person) -> Wrap {
    let at = EnvKeyRef { project: &PROJECT, env, epoch };
    let sealed = wrap_env_key_x25519(&mut SeqRng(9), &env_key(env, epoch), at, &who.id, &who.public().enc);
    Wrap { env: *env, epoch, recipient: who.principal(), sealed: sealed.unwrap() }
}

fn rotate(env: Id<Env>, epoch: u32, reason: RotateReason) -> EntryBody {
    EntryBody::Rotate { env_id: env, epoch, reason, key_commitment: commitment(&PROJECT, &env, epoch) }
}

impl World {
    fn entries(&self) -> Vec<SignedEntry> {
        block_on(self.app.store().log_entries(&PROJECT)).unwrap()
    }

    fn append(&self, bodies: Vec<EntryBody>, wraps: &[Wrap]) -> Result<(), AppError> {
        self.append_by(&self.owner, bodies, wraps)
    }

    fn append_by(&self, by: &Person, bodies: Vec<EntryBody>, wraps: &[Wrap]) -> Result<(), AppError> {
        let log = self.entries();
        let entries = chain(by, &PROJECT, Some(log.last().unwrap().head().unwrap()), bodies);
        block_on(self.app.append_log(&by.principal(), &PROJECT, log.len() as u64, &entries, wraps, &[])).map(|_| ())
    }

    fn leave(&self, who: &Person) {
        let body = EntryBody::MemberRemove { user_id: who.id, devices: vec![], rotations: vec![] };
        self.append_by(who, vec![body], &[]).unwrap();
    }

    fn add(&self, who: &Person, wraps: &[Wrap]) -> Result<(), AppError> {
        let body =
            EntryBody::MemberAdd { user_id: who.id, identity_fpr: who.public().fingerprint(), role: Role::Reader };
        self.append(vec![body], wraps)
    }

    fn slots(&self) -> Vec<WrapSlot> {
        let store = self.app.store();
        let mut out = block_on(store.wrap_slots(&PROJECT, Suite::X25519)).unwrap();
        out.extend(block_on(store.wrap_slots(&PROJECT, Suite::XWing)).unwrap());
        out.sort_unstable();
        out
    }

    fn slots_of(&self, who: Principal) -> Vec<(Id<Env>, u32)> {
        self.slots().into_iter().filter(|s| s.recipient == who).map(|s| (s.env, s.epoch)).collect()
    }
}

fn sorted(mut slots: Vec<(Id<Env>, u32)>) -> Vec<(Id<Env>, u32)> {
    slots.sort_unstable();
    slots
}

#[test]
fn a_removal_deletes_the_wraps_of_its_past_recipients() {
    let w = world();
    let (owner, bob, device) = (w.owner.principal(), w.bob.principal(), Principal::Device(DEVICE));
    let dev = device_keys().public();
    w.add(&w.bob, &[old_wrap(&ENV, 1, &w.bob)]).unwrap();
    let env2 =
        vec![EntryBody::EnvCreate { env_id: ENV2, env_name: "staging".into() }, rotate(ENV2, 1, RotateReason::Create)];
    w.append(
        env2,
        &[wrap(&PROJECT, &ENV2, 1, owner, &w.owner.public()), wrap(&PROJECT, &ENV2, 1, bob, &w.bob.public())],
    )
    .unwrap();
    let grant = |env| EntryBody::DeviceGrant {
        device_id: DEVICE,
        device_fpr: dev.fingerprint(),
        env_id: env,
        access: Access::Read,
    };
    w.append(
        vec![grant(ENV), grant(ENV2)],
        &[wrap(&PROJECT, &ENV, 1, device, &dev), wrap(&PROJECT, &ENV2, 1, device, &dev)],
    )
    .unwrap();
    let to_all = |env: &Id<Env>, epoch| {
        [wrap(&PROJECT, env, epoch, owner, &w.owner.public()), wrap(&PROJECT, env, epoch, bob, &w.bob.public())]
    };
    let mut wraps = to_all(&ENV, 2).to_vec();
    wraps.push(wrap(&PROJECT, &ENV, 2, device, &dev));
    w.append(vec![rotate(ENV, 2, RotateReason::Manual)], &wraps).unwrap();
    assert_eq!(w.slots_of(device), sorted(vec![(ENV, 1), (ENV, 2), (ENV2, 1)]));

    let ungrant = EntryBody::DeviceUngrant {
        device_id: DEVICE,
        env_id: ENV,
        rotations: vec![Rotation { env_id: ENV, epoch: 3 }],
    };
    w.append(vec![ungrant, rotate(ENV, 3, RotateReason::Removal)], &to_all(&ENV, 3)).unwrap();
    assert_eq!(w.slots_of(device), vec![(ENV2, 1)], "an ended grant takes the wraps of its environment only");
    assert_eq!(w.slots_of(bob), sorted(vec![(ENV, 1), (ENV, 2), (ENV, 3), (ENV2, 1)]));

    let remove = EntryBody::MemberRemove {
        user_id: w.bob.id,
        devices: vec![DEVICE],
        rotations: vec![Rotation { env_id: ENV, epoch: 4 }, Rotation { env_id: ENV2, epoch: 2 }],
    };
    let wraps = [wrap(&PROJECT, &ENV, 4, owner, &w.owner.public()), wrap(&PROJECT, &ENV2, 2, owner, &w.owner.public())];
    w.append(vec![remove, rotate(ENV, 4, RotateReason::Removal), rotate(ENV2, 2, RotateReason::Removal)], &wraps)
        .unwrap();
    assert_eq!(w.slots_of(bob), vec![], "every epoch and suite of a removed member goes");
    assert_eq!(w.slots_of(device), vec![], "a machine in the removal loses its other grants and their wraps");
    let owners = sorted(vec![(ENV, 1), (ENV, 2), (ENV, 3), (ENV, 4), (ENV2, 1), (ENV2, 2)]);
    assert_eq!(w.slots_of(owner), owners);

    let again = wrap(&PROJECT, &ENV, 4, bob, &w.bob.public());
    w.add(&w.bob, &[wrap(&PROJECT, &ENV2, 2, bob, &w.bob.public()), again]).unwrap();
    assert_eq!(w.slots_of(bob), sorted(vec![(ENV, 4), (ENV2, 2)]), "a member added again holds only new wraps");
}

#[test]
fn a_member_who_leaves_loses_the_wraps_at_once() {
    let w = world();
    w.add(&w.bob, &[wrap(&PROJECT, &ENV, 1, w.bob.principal(), &w.bob.public())]).unwrap();
    w.leave(&w.bob);
    assert_eq!(w.slots_of(w.bob.principal()), vec![]);
    assert_eq!(w.slots_of(w.owner.principal()), vec![(ENV, 1)]);
}

/// Stores wraps as a server from before this change kept them, without a log change.
fn keep_as_before(w: &World, kept: &[Wrap]) {
    let legacy = Commit { wraps: kept, ..Commit::new(&PROJECT, w.entries().len() as u64) };
    block_on(w.app.store().commit(Batch { projects: &[legacy], ..Batch::default() })).unwrap();
}

fn forget(w: &World, apply: bool) -> Forgotten {
    block_on(w.app.forget_past_wraps(apply)).unwrap()
}

#[test]
fn the_cleanup_forgets_past_recipients_only() {
    let w = world();
    assert_eq!(forget(&w, true), Forgotten::default());
    w.add(&w.bob, &[wrap(&PROJECT, &ENV, 1, w.bob.principal(), &w.bob.public())]).unwrap();
    w.add(&w.carol, &[old_wrap(&ENV, 1, &w.carol)]).unwrap();
    let remove = EntryBody::MemberRemove {
        user_id: w.bob.id,
        devices: vec![],
        rotations: vec![Rotation { env_id: ENV, epoch: 2 }],
    };
    let wraps = [
        wrap(&PROJECT, &ENV, 2, w.owner.principal(), &w.owner.public()),
        wrap(&PROJECT, &ENV, 2, w.carol.principal(), &w.carol.public()),
    ];
    w.append(vec![remove, rotate(ENV, 2, RotateReason::Removal)], &wraps).unwrap();
    keep_as_before(&w, &[wrap(&PROJECT, &ENV, 1, w.bob.principal(), &w.bob.public()), old_wrap(&ENV2, 1, &w.bob)]);
    let current = w.slots().into_iter().filter(|s| s.recipient != w.bob.principal()).collect::<Vec<_>>();
    let head = w.entries().len();

    let planned = Forgotten { wraps: 2, projects: 1, skipped: 0 };
    assert_eq!(forget(&w, false), planned, "a dry run counts");
    assert_eq!(w.slots_of(w.bob.principal()).len(), 2, "a dry run deletes nothing");
    assert_eq!(forget(&w, true), planned);
    assert_eq!(w.slots(), current, "the entitled wraps of current recipients stay, of every suite");
    assert_eq!(w.slots_of(w.carol.principal()), vec![(ENV, 1), (ENV, 2)]);
    assert_eq!(forget(&w, true), Forgotten::default());
    assert_eq!(w.entries().len(), head, "the cleanup appends nothing to the log");

    let (other, entries, wraps) = nth_project(&Person::new(9), 5);
    let unknown = Commit { entries: &entries, wraps: &wraps, ..Commit::new(&other, 0) };
    block_on(w.app.store().commit(Batch { projects: &[unknown], ..Batch::default() })).unwrap();
    assert_eq!(forget(&w, true), Forgotten { skipped: 1, ..Forgotten::default() }, "a log that does not verify");
    assert_eq!(block_on(w.app.store().wrap_slots(&other, Suite::XWing)).unwrap().len(), 1, "keeps its wraps");
}

#[test]
fn a_member_added_again_keeps_only_the_new_membership() {
    let w = world();
    w.add(&w.bob, &[old_wrap(&ENV, 1, &w.bob)]).unwrap();
    let remove = EntryBody::MemberRemove {
        user_id: w.bob.id,
        devices: vec![],
        rotations: vec![Rotation { env_id: ENV, epoch: 2 }],
    };
    let owners = [wrap(&PROJECT, &ENV, 2, w.owner.principal(), &w.owner.public())];
    w.append(vec![remove, rotate(ENV, 2, RotateReason::Removal)], &owners).unwrap();
    w.add(&w.bob, &[wrap(&PROJECT, &ENV, 2, w.bob.principal(), &w.bob.public())]).unwrap();
    w.append(
        vec![rotate(ENV, 3, RotateReason::Manual)],
        &[
            wrap(&PROJECT, &ENV, 3, w.owner.principal(), &w.owner.public()),
            wrap(&PROJECT, &ENV, 3, w.bob.principal(), &w.bob.public()),
        ],
    )
    .unwrap();
    keep_as_before(&w, &[old_wrap(&ENV, 1, &w.bob)]);
    assert_eq!(w.slots_of(w.bob.principal()), vec![(ENV, 1), (ENV, 2), (ENV, 3)]);

    assert_eq!(forget(&w, true), Forgotten { wraps: 1, projects: 1, skipped: 0 });
    assert_eq!(
        w.slots_of(w.bob.principal()),
        vec![(ENV, 2), (ENV, 3)],
        "the earlier membership goes, the current stays"
    );
    assert_eq!(w.slots_of(w.owner.principal()), vec![(ENV, 1), (ENV, 2), (ENV, 3)]);
}

#[test]
fn a_deleted_environment_loses_every_wrap() {
    let w = world();
    let owner = w.owner.principal();
    w.add(&w.bob, &[wrap(&PROJECT, &ENV, 1, w.bob.principal(), &w.bob.public())]).unwrap();
    let env2 =
        vec![EntryBody::EnvCreate { env_id: ENV2, env_name: "staging".into() }, rotate(ENV2, 1, RotateReason::Create)];
    let wraps = [
        wrap(&PROJECT, &ENV2, 1, owner, &w.owner.public()),
        wrap(&PROJECT, &ENV2, 1, w.bob.principal(), &w.bob.public()),
    ];
    w.append(env2, &wraps).unwrap();
    w.append(vec![EntryBody::EnvDelete { env_id: ENV2 }], &[]).unwrap();
    assert!(w.slots().iter().all(|s| s.env == ENV), "the deletion takes the wraps of its environment");
    assert_eq!(w.slots().len(), 2);

    keep_as_before(&w, &[old_wrap(&ENV2, 1, &w.owner)]);
    assert_eq!(forget(&w, true), Forgotten { wraps: 1, projects: 1, skipped: 0 });
    assert!(w.slots().iter().all(|s| s.env == ENV));
}

#[test]
fn x25519_wraps_to_xwing_key_sets_end_at_their_date() {
    let ended = PolicySettings { x25519_wraps_until: Some(UnixTime(NOW)), ..PolicySettings::default() };
    let w = world_with(ended);
    assert_eq!(w.add(&w.bob, &[old_wrap(&ENV, 1, &w.bob)]), Err(AppError::X25519Ended));
    w.add(&w.bob, &[wrap(&PROJECT, &ENV, 1, w.bob.principal(), &w.bob.public())]).unwrap();
    let before_xwing = Person::new(4);
    block_on(w.app.store().put_keys(&PublicKeys { xwing: None, ..before_xwing.public() })).unwrap();
    w.add(&before_xwing, &[old_wrap(&ENV, 1, &before_xwing)]).unwrap();

    let not_yet = PolicySettings { x25519_wraps_until: Some(UnixTime(NOW + 1)), ..PolicySettings::default() };
    let w = world_with(not_yet);
    w.add(&w.bob, &[old_wrap(&ENV, 1, &w.bob)]).unwrap();
    let w = world();
    w.add(&w.bob, &[old_wrap(&ENV, 1, &w.bob)]).unwrap();
}

#[test]
fn x25519_wraps_end_for_a_new_project_too() {
    let m = mem_app();
    let ended = PolicySettings { x25519_wraps_until: Some(UnixTime(NOW)), ..PolicySettings::default() };
    let end = auth_chad_core::UnixTime(NOW + 5);
    let ended = PolicySettings { ed25519_verifier_until: Some(end), x25519_envelopes_until: Some(end), ..ended };
    let app = m.app.with_policy(ended);
    assert_eq!(app.auth_config().ed25519_verifier_until, Some(end), "the end date reaches authchad's Config");
    assert_eq!(app.auth_config().policy.x25519_envelopes_until, Some(end));
    let owner = Person::new(1);
    block_on(app.store().put_keys(&owner.public())).unwrap();
    let (entries, _) = new_project(&owner, &PROJECT);
    let refused = block_on(app.create_project(&owner.principal(), &entries, &[old_wrap(&ENV, 1, &owner)]));
    assert_eq!(refused, Err(AppError::X25519Ended));
}

#[test]
fn the_suite_status_counts_without_names() {
    let w = world();
    let store = w.app.store();
    let dave = Person::new(4);
    block_on(async {
        seed_user(store, &w.owner, "owner", true).await;
        seed_user(store, &w.bob, "bob", false).await;
        seed_device(store, &w.owner, &DEVICE, &device_keys()).await;
        let key = |who: &Person, mldsa: Option<Vec<u8>>| {
            Write::insert(RecoveryKey {
                user: UserId(*who.id.as_bytes()),
                verifier: [1; 32],
                created: auth_chad_core::UnixTime(1),
                mldsa,
                mldsa_added: None,
            })
        };
        store.commit(Batch::auth(vec![key(&w.owner, Some(vec![2; 1952])), key(&w.bob, None)])).await.unwrap();
        store.put_keys(&PublicKeys { xwing: None, ..dave.public() }).await.unwrap();
    });
    w.add(&w.bob, &[old_wrap(&ENV, 1, &w.bob)]).unwrap();
    w.add(&dave, &[old_wrap(&ENV, 1, &dave)]).unwrap();
    w.add(&w.carol, &[wrap(&PROJECT, &ENV, 1, w.carol.principal(), &w.carol.public())]).unwrap();
    w.leave(&w.carol);

    let status = block_on(w.app.suite_status()).unwrap();
    let want = SuiteStatus {
        envelopes_xwing: 0,
        envelopes_x25519: 1,
        devices_without_envelope: 0,
        recovery_composite: 1,
        recovery_ed25519_only: 1,
        wraps_xwing: 1,
        wraps_x25519: 2,
        wraps_x25519_rewrappable: 1,
        key_sets_without_xwing: 1,
        projects_unverified: 0,
    };
    assert_eq!(status, want);
}
