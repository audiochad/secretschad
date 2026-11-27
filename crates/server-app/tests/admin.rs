#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_core::row::Field;
use auth_chad_core::rows::{Device, Session, Token, User as Account};
use auth_chad_core::{DeviceId, Reader, UserId};
use secrets_core::id::{Device as DeviceKind, Id};
use secrets_server_app::{AccessPlan, AdminError, ProfileStore, ProjectStore};
use secrets_store_tests::block_on;
use secrets_store_tests::fixtures::{
    DEVICE, ENV, MemApp, PROJECT, Person, device_keys, mem_app, new_project, seed_device, seed_session, seed_user,
};

struct World {
    m: MemApp,
    admin: Person,
    alice: Person,
}

fn world() -> World {
    let w = World { m: mem_app(), admin: Person::new(2), alice: Person::new(1) };
    block_on(async {
        seed_user(&w.m.store, &w.admin, "root", true).await;
        seed_user(&w.m.store, &w.alice, "alice", false).await;
        let (entries, wraps) = new_project(&w.alice, &PROJECT);
        w.m.app.create_project(&w.alice.principal(), &entries, &wraps).await.unwrap();
        seed_device(&w.m.store, &w.alice, &DEVICE, &device_keys()).await;
        seed_session(&w.m.store, &w.alice, "alice-token", &[5; 32]).await;
    });
    w
}

fn account(w: &World, p: &Person) -> Account {
    block_on(w.m.store.get::<Account>(&[UserId(*p.id.as_bytes()).store()])).unwrap().unwrap().row
}

fn device(w: &World, id: &Id<DeviceKind>) -> Device {
    block_on(w.m.store.get::<Device>(&[DeviceId(*id.as_bytes()).store()])).unwrap().unwrap().row
}

fn sessions(w: &World, p: &Person) -> usize {
    block_on(w.m.store.find_by::<Session>("user", UserId(*p.id.as_bytes()).store())).unwrap().len()
}

fn tokens(w: &World, p: &Person) -> usize {
    block_on(w.m.store.find_by::<Token>("user", Some(UserId(*p.id.as_bytes())).store())).unwrap().len()
}

#[test]
fn users_lists_every_account_without_project_names() {
    let w = world();
    let users = block_on(w.m.app.users()).unwrap();
    let handles: Vec<&str> = users.iter().map(|u| u.handle.as_str()).collect();
    assert_eq!(handles, ["alice", "root"]);
    let alice = &users[0];
    assert_eq!((alice.admin, alice.disabled, alice.projects, alice.devices), (false, false, 1, 1));
    assert_eq!(alice.display_name, "alice");
    assert!(users[1].admin);
    assert_eq!(users[1].projects, 0);
}

#[test]
fn a_dry_run_changes_nothing() {
    let w = world();
    let plan = block_on(w.m.app.set_access("alice", true, false)).unwrap();
    let expect =
        AccessPlan { handle: "alice".into(), disable: true, changed: true, devices: 1, projects: 1, environments: 1 };
    assert_eq!(plan, expect);
    assert!(!account(&w, &w.alice).disabled);
    assert!(!device(&w, &DEVICE).revoked);
    assert_eq!(sessions(&w, &w.alice), 1);
    assert_eq!(block_on(w.m.store.rotation_required(&PROJECT)).unwrap(), Vec::new());
}

#[test]
fn disable_revokes_devices_ends_sessions_and_marks_environments() {
    let w = world();
    let plan = block_on(w.m.app.set_access("alice", true, true)).unwrap();
    assert_eq!((plan.devices, plan.environments), (1, 1));
    assert!(account(&w, &w.alice).disabled);
    assert!(device(&w, &DEVICE).revoked);
    assert_eq!((sessions(&w, &w.alice), tokens(&w, &w.alice)), (0, 0));
    assert_eq!(block_on(w.m.store.device_envelope(&DEVICE)).unwrap(), None);
    assert_eq!(block_on(w.m.store.rotation_required(&PROJECT)).unwrap(), vec![ENV]);
    assert!(block_on(w.m.app.user_by_handle("alice")).is_err());
    let again = block_on(w.m.app.set_access("alice", true, true)).unwrap();
    assert!(!again.changed);
    let mut actions: Vec<String> = block_on(w.m.app.activity(10)).unwrap().into_iter().map(|a| a.action).collect();
    actions.sort();
    assert_eq!(actions, ["device_revoke", "disable"]);
}

#[test]
fn enable_restores_login_but_not_revoked_devices() {
    let w = world();
    block_on(w.m.app.set_access("alice", true, true)).unwrap();
    let plan = block_on(w.m.app.set_access("alice", false, true)).unwrap();
    assert!(plan.changed && !plan.disable);
    assert_eq!((plan.devices, plan.environments), (0, 0));
    assert!(!account(&w, &w.alice).disabled);
    assert!(block_on(w.m.app.user_by_handle("alice")).is_ok());
    assert!(device(&w, &DEVICE).revoked);
    assert_eq!(block_on(w.m.app.users()).unwrap()[0].devices, 0);
    let activity = block_on(w.m.app.activity(1)).unwrap();
    assert_eq!((activity[0].action.as_str(), activity[0].handle.as_deref()), ("enable", Some("alice")));
}

#[test]
fn the_last_enabled_admin_stays() {
    let w = world();
    assert_eq!(block_on(w.m.app.set_access("root", true, false)), Err(AdminError::LastAdmin));
    assert_eq!(block_on(w.m.app.set_access("root", true, true)), Err(AdminError::LastAdmin));
    assert!(!account(&w, &w.admin).disabled);
    let second = Person::new(3);
    block_on(seed_user(&w.m.store, &second, "second", true));
    assert!(block_on(w.m.app.set_access("root", true, true)).unwrap().changed);
    assert_eq!(block_on(w.m.app.set_access("second", true, true)), Err(AdminError::LastAdmin));
}

#[test]
fn an_unknown_handle_is_not_found() {
    let w = world();
    assert_eq!(block_on(w.m.app.set_access("nobody", true, false)), Err(AdminError::NotFound));
    assert_eq!(block_on(w.m.app.set_access("nobody", false, true)), Err(AdminError::NotFound));
}
