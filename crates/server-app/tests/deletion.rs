#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_core::row::Field;
use auth_chad_core::rows::{Event, Session, User as Account};
use auth_chad_core::{Code, DeviceId, Reader, UserId};
use secrets_core::id::{Id, Project};
use secrets_core::log::{EntryBody, EnvStatus, Role, SignedEntry, replay};
use secrets_server_app::{
    AppError, AuthStore, Batch, Caller, Conflict, DELETE_FRESH, DeletePlan, KeyStore, ProfileStore, ProjectLeave,
    ProjectStore, Wrap,
};
use secrets_store_tests::block_on;
use secrets_store_tests::fixtures::{
    DEVICE, Dice, ENV, MemApp, PROJECT, Person, caller, caller_at, chain, device_keys, in_ctx, mem_app, new_project,
    seed_device, seed_session, seed_user, wrap,
};

struct World {
    m: MemApp,
    alice: Person,
    bob: Person,
}

fn world() -> World {
    let w = World { m: mem_app(), alice: Person::new(1), bob: Person::new(2) };
    block_on(async {
        seed_user(&w.m.store, &w.alice, "alice", false).await;
        seed_user(&w.m.store, &w.bob, "bob", false).await;
        let (entries, wraps) = new_project(&w.alice, &PROJECT);
        w.m.app.create_project(&w.alice.principal(), &entries, &wraps).await.unwrap();
    });
    w
}

impl World {
    fn entries(&self) -> Vec<SignedEntry> {
        block_on(self.m.store.log_entries(&PROJECT)).unwrap()
    }

    fn next(&self, by: &Person, body: EntryBody) -> Vec<SignedEntry> {
        let head = self.entries().last().unwrap().head().unwrap();
        chain(by, &PROJECT, Some(head), vec![body])
    }

    fn append(&self, by: &Person, body: EntryBody, wraps: &[Wrap]) {
        let entries = self.next(by, body);
        let head = self.entries().len() as u64;
        block_on(self.m.app.append_log(&by.principal(), &PROJECT, head, &entries, wraps, &[])).unwrap();
    }

    fn add_bob(&self, role: Role) {
        let body = EntryBody::MemberAdd { user_id: self.bob.id, identity_fpr: self.bob.public().fingerprint(), role };
        self.append(&self.alice, body, &[wrap(&PROJECT, &ENV, 1, self.bob.principal(), &self.bob.public())]);
    }

    fn leave(&self, who: &Person) -> Vec<ProjectLeave> {
        let body = EntryBody::MemberRemove { user_id: who.id, devices: vec![], rotations: vec![] };
        vec![ProjectLeave { project: PROJECT, entries: self.next(who, body) }]
    }

    fn account(&self, who: &Person) -> Option<Account> {
        block_on(self.m.store.get::<Account>(&[UserId(*who.id.as_bytes()).store()])).unwrap().map(|s| s.row)
    }
}

/// What authchad's `me/delete` does: its own deletion, after the fresh passkey and the typed address, then the hook.
fn delete(w: &World, me: &Caller, confirm: &str, leaves: &[ProjectLeave]) -> Result<(), AppError> {
    in_ctx(&w.m, None, |ctx| {
        block_on(async {
            let fresh = me.who.fresh::<DELETE_FRESH>(ctx.now).map_err(|_| AppError::Auth(Code::StepUp))?;
            let store = AuthStore(w.m.store.clone());
            let decided = auth_chad_account::delete(ctx, &store, &mut Dice(&w.m.app), fresh, confirm).await?;
            w.m.app.commit_delete(me, &decided.out, leaves, decided.writes).await
        })
    })
}

#[test]
fn the_only_owner_is_refused_and_told_which_projects() {
    let w = world();
    w.add_bob(Role::Writer);
    let me = caller(w.alice.principal());
    let plan = block_on(w.m.app.delete_plan(&me)).unwrap();
    let name = replay(&w.entries(), [w.alice.public(), w.bob.public()].as_slice()).unwrap().name().to_owned();
    assert_eq!(plan, DeletePlan { sole_owner: vec![(PROJECT, name)], projects: vec![PROJECT] });
    assert_eq!(delete(&w, &me, "alice@example.com", &w.leave(&w.alice)), Err(AppError::SoleOwner));
    let bobs = block_on(w.m.app.delete_plan(&caller(w.bob.principal()))).unwrap();
    assert_eq!(bobs, DeletePlan { sole_owner: vec![], projects: vec![PROJECT] }, "a writer blocks nothing");
    assert!(w.account(&w.alice).is_some());
}

#[test]
fn a_deletion_leaves_every_project_and_frees_the_address() {
    let w = world();
    w.add_bob(Role::Owner);
    block_on(seed_session(&w.m.store, &w.alice, "alice-session", &[3; 32]));
    block_on(seed_device(&w.m.store, &w.alice, &DEVICE, &device_keys()));
    let me = caller(w.alice.principal());
    delete(&w, &me, " Alice@Example.com ", &w.leave(&w.alice)).unwrap();

    assert_eq!(w.account(&w.alice), None);
    assert_eq!(block_on(w.m.store.profile(&w.alice.id)).unwrap(), None);
    let sealed = block_on(auth_chad_e2ee::device_envelope(
        &w.m.store,
        UserId(*w.alice.id.as_bytes()),
        DeviceId(*DEVICE.as_bytes()),
    ));
    assert_eq!(sealed, Ok(None), "authchad's envelope of the device goes with the account");
    let id = UserId(*w.alice.id.as_bytes());
    assert_eq!(block_on(w.m.store.find_by::<Session>("user", id.store())).unwrap().len(), 0);
    let events = block_on(w.m.store.find_by::<Event>("user", Some(id).store())).unwrap();
    let actions: Vec<&str> = events.iter().map(|e| e.row.action.as_str()).collect();
    assert_eq!(actions, ["account_delete"], "the account's own events go, one event without an address or IP stays");
    assert_eq!(events[0].row.ip, None);
    assert_eq!(block_on(w.m.store.projects_for(&w.alice.principal())).unwrap(), Vec::<Id<Project>>::new());
    let alices = block_on(w.m.store.wraps(&PROJECT, &w.alice.principal(), None)).unwrap();
    assert_eq!(alices, vec![], "the leave of the deletion drops the wraps in the same transaction");
    assert_eq!(block_on(w.m.store.wraps(&PROJECT, &w.bob.principal(), None)).unwrap().len(), 1);

    let keys = block_on(w.m.store.keys(&[w.alice.public().fingerprint(), w.bob.public().fingerprint()])).unwrap();
    let state = replay(&w.entries(), keys.as_slice()).unwrap();
    assert!(state.member(&w.alice.id).is_none() && state.member(&w.bob.id).is_some_and(|m| m.role == Role::Owner));
    assert!(state.envs().iter().all(|e| e.status == EnvStatus::RotationRequired), "the leave marks every environment");

    block_on(w.m.app.host_invite("alice@example.com", false)).unwrap();
    let bob = caller(w.bob.principal());
    assert_eq!(block_on(w.m.app.user_by_email(&bob, "alice@example.com")).err(), Some(AppError::NotFound));
}

#[test]
fn a_deletion_needs_a_fresh_passkey_and_the_typed_address() {
    let w = world();
    w.add_bob(Role::Owner);
    let leave = w.leave(&w.alice);
    let stale = caller_at(w.alice.principal(), Some(secrets_store_tests::fixtures::NOW - 901));
    assert_eq!(delete(&w, &stale, "alice@example.com", &leave), Err(AppError::Auth(Code::StepUp)));
    let none = caller_at(w.alice.principal(), None);
    assert_eq!(delete(&w, &none, "alice@example.com", &leave), Err(AppError::Auth(Code::StepUp)));
    let me = caller(w.alice.principal());
    assert_eq!(delete(&w, &me, "bob@example.com", &leave), Err(AppError::Unconfirmed));
    assert!(w.account(&w.alice).is_some());
}

#[test]
fn every_project_needs_exactly_its_leave() {
    let w = world();
    w.add_bob(Role::Owner);
    let me = caller(w.alice.principal());
    let missing = delete(&w, &me, "alice@example.com", &[]);
    assert_eq!(missing, Err(AppError::Conflict(Conflict::Projects)));
    let rename = EntryBody::ProjectRename { project_name: "other".into() };
    let other = vec![ProjectLeave { project: PROJECT, entries: w.next(&w.alice, rename) }];
    let refused = delete(&w, &me, "alice@example.com", &other);
    assert_eq!(refused, Err(AppError::Invalid(secrets_core::Error::Integrity)));
    let removes_bob = EntryBody::MemberRemove { user_id: w.bob.id, devices: vec![], rotations: vec![] };
    let wrong = vec![ProjectLeave { project: PROJECT, entries: w.next(&w.alice, removes_bob) }];
    let refused = delete(&w, &me, "alice@example.com", &wrong);
    assert_eq!(refused, Err(AppError::Invalid(secrets_core::Error::Integrity)));
    assert!(w.account(&w.alice).is_some());
}

#[test]
fn an_account_in_no_project_is_deleted_at_once() {
    let w = world();
    let me = caller(w.bob.principal());
    assert_eq!(block_on(w.m.app.delete_plan(&me)).unwrap(), DeletePlan::default());
    delete(&w, &me, "bob@example.com", &[]).unwrap();
    assert_eq!(w.account(&w.bob), None);
    assert_eq!(delete(&w, &me, "bob@example.com", &[]), Err(AppError::NotFound));
}

#[test]
fn an_account_without_an_address_is_refused() {
    let w = world();
    let id = UserId(*w.bob.id.as_bytes());
    let stored = block_on(w.m.store.get::<Account>(&[id.store()])).unwrap().unwrap();
    let row = Account { identifier: None, ..stored.row };
    block_on(w.m.store.commit(Batch::auth(vec![stored.replace(row)]))).unwrap();
    let me = caller(w.bob.principal());
    assert_eq!(delete(&w, &me, "delete", &[]), Err(AppError::Unconfirmed), "authchad's word for no identifier");
    assert!(w.account(&w.bob).is_some());
}

fn project_name(w: &World) -> String {
    replay(&w.entries(), [w.alice.public(), w.bob.public()].as_slice()).unwrap().name().to_owned()
}

#[test]
fn only_an_owner_deletes_a_project_with_a_fresh_passkey_and_its_name() {
    let w = world();
    w.add_bob(Role::Writer);
    let name = project_name(&w);
    let bob = caller(w.bob.principal());
    assert_eq!(block_on(w.m.app.delete_project(&bob, &PROJECT, &name)), Err(AppError::Forbidden), "a writer");
    let stale = caller_at(w.alice.principal(), Some(secrets_store_tests::fixtures::NOW - 901));
    assert_eq!(block_on(w.m.app.delete_project(&stale, &PROJECT, &name)), Err(AppError::Auth(Code::StepUp)));
    let me = caller(w.alice.principal());
    assert_eq!(block_on(w.m.app.delete_project(&me, &PROJECT, "another name")), Err(AppError::Unconfirmed));
    let outsider = Person::new(9);
    block_on(seed_user(&w.m.store, &outsider, "carol", false));
    let refused = block_on(w.m.app.delete_project(&caller(outsider.principal()), &PROJECT, &name));
    assert_eq!(refused, Err(AppError::NotFound), "a non-member does not see it");
    assert_eq!(w.entries().len(), 4);
}

#[test]
fn a_deleted_project_is_gone_for_members_and_machines() {
    let w = world();
    w.add_bob(Role::Writer);
    let dev = device_keys();
    block_on(w.m.store.put_keys(&dev.public())).unwrap();
    let machine = secrets_server_app::Principal::Device(DEVICE);
    let grant = EntryBody::DeviceGrant {
        device_id: DEVICE,
        device_fpr: dev.public().fingerprint(),
        env_id: ENV,
        access: secrets_core::log::Access::Read,
    };
    w.append(&w.alice, grant, &[wrap(&PROJECT, &ENV, 1, machine, &dev.public())]);
    assert_eq!(block_on(w.m.store.projects_for(&machine)).unwrap(), vec![PROJECT]);
    let name = project_name(&w);
    block_on(w.m.app.delete_project(&caller(w.alice.principal()), &PROJECT, &format!(" {name} "))).unwrap();
    for who in [w.alice.principal(), w.bob.principal(), machine] {
        assert_eq!(block_on(w.m.store.projects_for(&who)).unwrap(), Vec::<Id<Project>>::new());
        assert_eq!(block_on(w.m.app.log(&who, &PROJECT, 0)).err(), Some(AppError::NotFound));
    }
    assert_eq!(block_on(w.m.store.wraps(&PROJECT, &machine, None)).unwrap(), vec![], "the grant's wraps go");
    let id = UserId(*w.alice.id.as_bytes());
    let events = block_on(w.m.store.find_by::<Event>("user", Some(id).store())).unwrap();
    let deleted = events.iter().find(|e| e.row.action == "project_delete").unwrap();
    assert_eq!(deleted.row.target.as_deref(), Some(PROJECT.encode().as_str()), "the event names the ID only");
    assert_eq!(deleted.row.ip, None);
}

#[test]
fn an_account_is_deleted_after_its_sole_owner_projects() {
    let w = world();
    w.add_bob(Role::Writer);
    let me = caller(w.alice.principal());
    assert_eq!(delete(&w, &me, "alice@example.com", &w.leave(&w.alice)), Err(AppError::SoleOwner));
    block_on(w.m.app.delete_project(&me, &PROJECT, &project_name(&w))).unwrap();
    assert_eq!(block_on(w.m.app.delete_plan(&me)).unwrap(), DeletePlan::default());
    delete(&w, &me, "alice@example.com", &[]).unwrap();
    assert_eq!(w.account(&w.alice), None);
}

#[test]
fn the_last_enabled_admin_keeps_the_account() {
    let w = world();
    let admin = Person::new(5);
    block_on(seed_user(&w.m.store, &admin, "root", true));
    let me = caller(admin.principal());
    assert_eq!(delete(&w, &me, "root@example.com", &[]), Err(AppError::LastAdmin));
    let other = Person::new(6);
    block_on(seed_user(&w.m.store, &other, "second", true));
    delete(&w, &me, "root@example.com", &[]).unwrap();
}
