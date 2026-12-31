use auth_chad_core::rows::{Device, DeviceKind, DeviceRequest, DeviceSuite, RequestState};
use auth_chad_core::{Authenticated, DeviceId, Tenant, UnixTime, UserId, Write};
use auth_chad_keys::SigningKey;
use secrets_core::id::{Device as DeviceKindId, Env, Id};
use secrets_core::keys::KeyPair;
use secrets_core::log::{Access, EntryBody, Role};
use secrets_server_app::{AppError, Approval, Caller, LIMITS, Principal, ProjectStore, makes_admin, valid_names};
use secrets_store_tests::block_on;
use secrets_store_tests::fixtures::{
    DEVICE, ENV, MemApp, PROJECT, Person, caller, chain, device_keys, mem_app, new_project, seed_user, wrap,
};

struct World {
    m: MemApp,
    owner: Person,
    bob: Person,
}

fn world() -> World {
    let w = World { m: mem_app(), owner: Person::new(1), bob: Person::new(2) };
    block_on(async {
        seed_user(&w.m.store, &w.owner, "owner", true).await;
        seed_user(&w.m.store, &w.bob, "bob", false).await;
        let (entries, wraps) = new_project(&w.owner, &PROJECT);
        w.m.app.create_project(&w.owner.principal(), &entries, &wraps).await.unwrap();
    });
    w
}

fn who(p: &Person) -> Authenticated {
    caller(p.principal()).who().clone()
}

fn request(scope: &str, keys: &KeyPair) -> DeviceRequest {
    let key = SigningKey::ed25519(&keys.sig.seed()).public();
    let enc = secrets_core::encoding::b64_encode(&keys.public().enc.0);
    DeviceRequest {
        hash: [1; 32],
        user_code: [2; 32],
        tenant: Tenant::ROOT,
        device: DeviceId(*DEVICE.as_bytes()),
        name: "laptop".into(),
        public_key: auth_chad_keys::canonical(&key),
        jkt: key.thumbprint(),
        scope: scope.into(),
        data: format!(r#"{{"enc_key":"{enc}","client_info":"test"}}"#),
        ip: None,
        created: UnixTime(1),
        expires: UnixTime(u64::MAX),
        state: RequestState::Pending,
        last_poll: None,
        enc_key: (scope == "user").then(|| keys.public().enc.0.to_vec()),
        enc_suite: (scope == "user").then_some(DeviceSuite::X25519),
    }
}

/// The row that the account API adds when it approves the request.
fn approved(r: &DeviceRequest, user: &Person, kind: DeviceKind) -> Device {
    Device {
        id: r.device,
        tenant: Tenant::ROOT,
        kind,
        user: UserId(*user.id.as_bytes()),
        name: r.name.clone(),
        public_key: r.public_key.clone(),
        jkt: r.jkt,
        scope: r.scope.clone(),
        data: r.data.clone(),
        created: UnixTime(1),
        revoked: false,
    }
}

impl World {
    fn add(&self, p: &Person, role: Role) {
        let head = block_on(self.m.store.log_entries(&PROJECT)).unwrap().last().unwrap().head().unwrap();
        let body = EntryBody::MemberAdd { user_id: p.id, identity_fpr: p.public().fingerprint(), role };
        let entries = chain(&self.owner, &PROJECT, Some(head), vec![body]);
        let wraps = [wrap(&PROJECT, &ENV, 1, p.principal(), &p.public())];
        block_on(self.m.app.append_log(&self.owner.principal(), &PROJECT, head.seq, &entries, &wraps, &[])).unwrap();
    }
}

#[test]
fn names_invites_and_limits() {
    assert_eq!((LIMITS.browser_idle, LIMITS.browser_absolute, LIMITS.device_code), (3600, 43_200, 600));
    assert!(!valid_names(None, "Jane Doe"), "an invite from before addresses");
    assert!(valid_names(Some("jane@example.com"), "Jane Doe"));
    assert!(valid_names(Some("jane"), "Jane Doe"), "an account from before addresses");
    assert!(!valid_names(Some("Jane Doe"), "Jane Doe"));
    assert!(!valid_names(Some("jane"), " "));
    assert!(!valid_names(Some("jane"), &"x".repeat(65)));
    assert!(!valid_names(Some("jane"), "a\u{7}b"));
    assert!(!makes_admin("admin") && !makes_admin(""), "an invite from before addresses");
}

#[test]
fn handles() {
    for ok in ["abc", "jane_doe", "jane-doe", "j4ne", "007", "___", "---", &"a".repeat(32)] {
        assert!(secrets_server_app::valid_handle(ok), "{ok}");
    }
    for bad in ["", "ab", "Jane", "jane doe", "jane.doe", "jan\u{e9}", "jane/", &"a".repeat(33)] {
        assert!(!secrets_server_app::valid_handle(bad), "{bad}");
    }
}

#[test]
fn only_admins_invite() {
    let w = world();
    let app = &w.m.app;
    assert!(block_on(app.is_admin(&who(&w.owner))));
    assert!(!block_on(app.is_admin(&who(&w.bob))));
    assert!(!block_on(app.is_admin(caller(Principal::Device(DEVICE)).who())), "nor a machine");
}

#[test]
fn who_may_approve_a_device() {
    let w = world();
    w.add(&w.bob, Role::Writer);
    let app = &w.m.app;
    let machine = format!("env:{PROJECT}/{ENV}:read");
    let may = |p: &Authenticated, scope: &str| block_on(app.may_approve(p, scope));
    assert!(may(&who(&w.bob), "user"), "the person, for a device of their own");
    assert!(may(&who(&w.bob), "machine"), "anyone, for a machine that asks for no project");
    assert!(may(&who(&w.owner), &machine), "an owner");
    assert!(!may(&who(&w.bob), &machine), "not a writer");
    assert!(!may(&who(&Person::new(9)), &machine), "not a stranger");
    assert!(!may(caller(Principal::Device(DEVICE)).who(), "user"), "not a machine");
    assert!(!may(&who(&w.owner), "admin"));
}

#[test]
fn a_user_device_approval_commits_authchad_s_envelope_and_checks_the_encryption_key() {
    use auth_chad_e2ee::{DeviceEnvelope, attach_device, device_envelope};
    let w = world();
    let app = &w.m.app;
    let keys = device_keys();
    let r = request("user", &keys);
    let (bob, device) = (UserId(*w.bob.id.as_bytes()), DeviceId(*DEVICE.as_bytes()));
    let envelope = DeviceEnvelope { suite: DeviceSuite::X25519, enc: vec![1; 32], ciphertext: [2; 64], tag: [3; 16] };
    let ctx = auth_chad_testing::World::default();
    let writes = || {
        vec![Write::insert(approved(&r, &w.bob, DeviceKind::User)), attach_device(&ctx.ctx(), bob, device, &envelope)]
    };
    let machine = request("machine", &keys);
    let wrong = block_on(app.commit_approve(&caller(w.bob.principal()), &machine, Approval::User, writes())).err();
    assert_eq!(wrong, Some(AppError::Forbidden), "a machine gets no identity");
    let other = DeviceRequest { enc_key: Some(vec![9; 32]), ..r.clone() };
    let twice = block_on(app.commit_approve(&caller(w.bob.principal()), &other, Approval::User, writes())).err();
    assert_eq!(
        twice,
        Some(AppError::Invalid(secrets_core::Error::InvalidKey)),
        "authchad seals to the key of the data"
    );
    assert_eq!(secrets_store_tests::fixtures::queued(&w.m.store), vec![], "a refused approval mails nothing");
    block_on(app.commit_approve(&caller(w.bob.principal()), &r, Approval::User, writes())).unwrap();
    assert_eq!(block_on(device_envelope(&w.m.store, bob, device)), Ok(Some(envelope)), "in the same commit");
    let notice = secrets_server_app::Mail::Device { name: "laptop".into(), machine: false };
    assert_eq!(secrets_store_tests::fixtures::queued(&w.m.store), vec![("bob@example.com".into(), notice)]);
    let device = Caller::new(device_of(&w.bob, DeviceId(*DEVICE.as_bytes())), None).unwrap();
    let me = block_on(app.me_keys(&device)).unwrap();
    assert_eq!(me.device.fpr, keys.public().fingerprint());
}

#[test]
fn an_xwing_device_seals_to_its_signed_xwing_key_and_a_moved_device_keeps_its_old_data() {
    use auth_chad_e2ee::{DeviceEnvelope, attach_device};
    use secrets_core::encoding::b64_encode;
    let w = world();
    let app = &w.m.app;
    let keys = device_keys();
    let x = keys.public().xwing.unwrap();
    let old = request("user", &keys);
    let data = format!(
        r#"{{"enc_key":"{}","client_info":"test","xwing":{{"key":"{}","binding":"{}"}}}}"#,
        b64_encode(&keys.public().enc.0),
        b64_encode(x.key()),
        b64_encode(&x.binding().0)
    );
    let xwing = Some(DeviceSuite::XWing);
    let new = DeviceRequest { data, enc_key: Some(x.key().to_vec()), enc_suite: xwing, ..old.clone() };
    let (bob, device) = (UserId(*w.bob.id.as_bytes()), DeviceId(*DEVICE.as_bytes()));
    let envelope = DeviceEnvelope { suite: DeviceSuite::XWing, enc: vec![1; 1120], ciphertext: [2; 64], tag: [3; 16] };
    let ctx = auth_chad_testing::World::default();
    let writes = |r: &DeviceRequest| {
        vec![Write::insert(approved(r, &w.bob, DeviceKind::User)), attach_device(&ctx.ctx(), bob, device, &envelope)]
    };
    let by = caller(w.bob.principal());
    let invalid = Some(AppError::Invalid(secrets_core::Error::InvalidKey));
    let unsigned = DeviceRequest { enc_key: Some(vec![9; 1216]), ..new.clone() };
    let refused = block_on(app.commit_approve(&by, &unsigned, Approval::User, writes(&unsigned))).err();
    assert_eq!(refused, invalid, "a new device seals to the X-Wing key that its key signed");
    let bare = DeviceRequest { enc_key: Some(x.key().to_vec()), enc_suite: xwing, ..old.clone() };
    let refused = block_on(app.commit_approve(&by, &bare, Approval::User, writes(&bare))).err();
    assert_eq!(refused, invalid, "a new device has its X-Wing key in its data");
    let x25519 = Some(DeviceSuite::X25519);
    let downgrade = DeviceRequest { enc_key: Some(keys.public().enc.0.to_vec()), enc_suite: x25519, ..new.clone() };
    let refused = block_on(app.commit_approve(&by, &downgrade, Approval::User, writes(&downgrade))).err();
    assert_eq!(refused, invalid, "a device with an X-Wing key gets no X25519 envelope");
    block_on(app.commit_approve(&by, &new, Approval::User, writes(&new))).unwrap();
    let again = DeviceRequest { enc_key: Some(vec![9; 1216]), ..new };
    let refused = block_on(app.commit_approve(&by, &again, Approval::User, Vec::new())).err();
    assert_eq!(refused, invalid, "a device with an X-Wing key asks again only with that key");
    let moved = DeviceRequest { enc_key: Some(vec![9; 1216]), enc_suite: xwing, ..old };
    block_on(app.commit_approve(&by, &moved, Approval::User, Vec::new())).unwrap();
    let to = || "bob@example.com".to_owned();
    let new_device = (to(), secrets_server_app::Mail::Device { name: "laptop".into(), machine: false });
    let new_key = (to(), secrets_server_app::Mail::DeviceKey { name: "laptop".into() });
    assert_eq!(
        secrets_store_tests::fixtures::queued(&w.m.store),
        vec![new_device, new_key],
        "a new device gets the new-device notice; an approval again gets the new-key notice"
    );
}

/// A user device acts as its user.
fn device_of(p: &Person, device: DeviceId) -> Authenticated {
    use auth_chad_core::proof::Claims;
    use auth_chad_core::{Binding, Level, Subject};
    Authenticated::assert(Claims {
        subject: Subject::User(UserId(*p.id.as_bytes())),
        tenant: Tenant::ROOT,
        level: Level::FirstParty,
        binding: Binding::Key([0; 32]),
        session: None,
        device: Some(device),
        proved_at: None,
        scopes: vec![],
        view: None,
        method: None,
    })
}

/// Tenants are off, so authchad never answers such a key. If it did, it must not act as a person or a device.
#[test]
fn a_key_of_a_tenant_is_no_caller() {
    use auth_chad_core::proof::Claims;
    use auth_chad_core::{Binding, Level, Subject};
    let who = Authenticated::assert(Claims {
        subject: Subject::Tenant(Tenant([7; 16])),
        tenant: Tenant([7; 16]),
        level: Level::FirstParty,
        binding: Binding::Key([0; 32]),
        session: None,
        device: None,
        proved_at: None,
        scopes: vec![],
        view: None,
        method: None,
    });
    let machine = format!("env:{PROJECT}/{ENV}:read");
    assert!(!block_on(world().m.app.may_approve(&who, &machine)));
    assert_eq!(Caller::new(who, None).err(), Some(AppError::Forbidden));
}

#[test]
fn a_machine_gets_exactly_the_grants_it_asked_for() {
    let w = world();
    let app = &w.m.app;
    let keys = device_keys();
    let grant = |env: Id<Env>, device: Id<DeviceKindId>, access| EntryBody::DeviceGrant {
        device_id: device,
        device_fpr: keys.public().fingerprint(),
        env_id: env,
        access,
    };
    let head = || block_on(w.m.store.log_entries(&PROJECT)).unwrap().last().unwrap().head().unwrap();
    let entries = |body| chain(&w.owner, &PROJECT, Some(head()), vec![body]);
    let wraps = [wrap(&PROJECT, &ENV, 1, Principal::Device(DEVICE), &keys.public())];
    let r = request(&format!("env:{PROJECT}/{ENV}:read"), &keys);
    let writes = || vec![Write::insert(approved(&r, &w.owner, DeviceKind::Machine))];
    let mut from = caller(w.owner.principal());
    from.ip = Some([192, 0, 2, 9].into());
    let commit = |r: &DeviceRequest, given: &[_]| {
        let approval = Approval::Machine { entries: given, wraps: &wraps };
        block_on(app.commit_approve(&from, r, approval, writes()))
    };
    let other = entries(grant(ENV, Id::from_bytes([77; 16]), Access::Read));
    assert_eq!(commit(&r, &other).err(), Some(AppError::Invalid(secrets_core::Error::Integrity)), "its own ID");
    let wide = entries(grant(ENV, DEVICE, Access::ReadWrite));
    assert_eq!(commit(&r, &wide).err(), Some(AppError::Invalid(secrets_core::Error::Integrity)), "its access");
    let p256 = SigningKey::es256(&[3; 32]).unwrap().public();
    let ecdsa = DeviceRequest { public_key: auth_chad_keys::canonical(&p256), ..r.clone() };
    assert_eq!(
        commit(&ecdsa, &entries(grant(ENV, DEVICE, Access::Read))).err(),
        Some(AppError::Forbidden),
        "Ed25519 keys only"
    );
    let head = commit(&r, &entries(grant(ENV, DEVICE, Access::Read))).unwrap().unwrap();
    assert_eq!(head.seq, 4);
    let machines = block_on(app.project_devices(&caller(w.owner.principal()), &PROJECT)).unwrap();
    assert_eq!(machines.len(), 1);
    let audit = block_on(app.audit_page(&caller(w.owner.principal()), &PROJECT, None)).unwrap();
    let newest = audit.iter().max_by_key(|(n, _)| *n).unwrap();
    assert_eq!(newest.1.ip, from.ip, "the project audit has the address of the approval");
}

#[test]
fn a_rename_on_the_account_api_is_for_own_user_devices_and_flags_nothing() {
    let w = world();
    let app = &w.m.app;
    let keys = device_keys();
    let r = request("user", &keys);
    let mine = approved(&r, &w.owner, DeviceKind::User);
    block_on(app.commit_approve(&caller(w.owner.principal()), &r, Approval::User, vec![Write::insert(mine.clone())]))
        .unwrap();
    let machine = Device { kind: DeviceKind::Machine, ..mine.clone() };
    let owner = caller(w.owner.principal());
    assert_eq!(block_on(app.commit_rename(&owner, &machine, vec![])).err(), Some(AppError::Forbidden));
    assert_eq!(block_on(app.commit_rename(&caller(w.bob.principal()), &mine, vec![])).err(), Some(AppError::Forbidden));
    block_on(app.commit_rename(&owner, &mine, vec![])).unwrap();
    assert_eq!(block_on(app.store().rotation_required(&PROJECT)).unwrap(), vec![], "a name needs no rotation");
}

#[test]
fn revoking_a_user_device_waits_for_rotations() {
    let w = world();
    let app = &w.m.app;
    let keys = device_keys();
    let r = request("user", &keys);
    let mine = approved(&r, &w.owner, DeviceKind::User);
    block_on(app.commit_approve(&caller(w.owner.principal()), &r, Approval::User, vec![Write::insert(mine.clone())]))
        .unwrap();
    let machine = Device { kind: DeviceKind::Machine, ..mine.clone() };
    assert_eq!(
        block_on(app.commit_revoke(&caller(w.owner.principal()), &machine, vec![])).err(),
        Some(AppError::Forbidden)
    );
    assert_eq!(block_on(app.commit_revoke(&caller(w.bob.principal()), &mine, vec![])).err(), Some(AppError::Forbidden));
    block_on(app.commit_revoke(&caller(w.owner.principal()), &mine, vec![])).unwrap();
    assert_eq!(block_on(app.store().rotation_required(&PROJECT)).unwrap(), vec![ENV]);
}

#[test]
fn undoing_a_recovery_treats_its_devices_as_revoked() {
    let w = world();
    let app = &w.m.app;
    let keys = device_keys();
    let r = request("user", &keys);
    let mine = approved(&r, &w.owner, DeviceKind::User);
    block_on(app.commit_approve(&caller(w.owner.principal()), &r, Approval::User, vec![Write::insert(mine.clone())]))
        .unwrap();
    block_on(app.commit_undo(&caller(w.owner.principal()), &[], vec![])).unwrap();
    assert_eq!(block_on(app.store().rotation_required(&PROJECT)).unwrap(), vec![], "nothing revoked, nothing changes");
    block_on(app.commit_undo(&caller(w.owner.principal()), &[mine], vec![])).unwrap();
    assert_eq!(block_on(app.store().rotation_required(&PROJECT)).unwrap(), vec![ENV]);
}
