#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_core::row::Field;
use auth_chad_core::rows::{Device, Invite, Outbox, Session, Token, User as Account};
use auth_chad_core::{DeviceId, Reader, Tenant, UnixTime, UserId, Write};
use secrets_core::id::{Device as DeviceKind, Id};
use secrets_core::log::{Access, EntryBody};
use secrets_server_app::Batch;
use secrets_server_app::{
    AccessOptions, AccessPlan, AdminError, MachinePlan, MachineProject, MailStatus, Principal, ProjectStore,
};
use secrets_store_tests::block_on;
use secrets_store_tests::fixtures::{
    DEVICE, ENV, MemApp, PROJECT, Person, caller, chain, device_keys, machine_keys, mem_app, new_project, seed_device,
    seed_machine, seed_session, seed_user, wrap,
};

const MACHINE: Id<DeviceKind> = Id::from_bytes([31; 16]);

const fn opts(disable: bool, apply: bool) -> AccessOptions {
    AccessOptions { disable, revoke_machines: false, apply }
}

/// A machine that alice approves, with a grant on `ENV`.
fn with_machine(w: &World) {
    let keys = machine_keys();
    block_on(async {
        seed_machine(&w.m.store, &w.alice, &MACHINE, &keys, "ci").await;
        let log = w.m.store.log_entries(&PROJECT).await.unwrap();
        let head = log.last().unwrap().head().unwrap();
        let grant = EntryBody::DeviceGrant {
            device_id: MACHINE,
            device_fpr: keys.public().fingerprint(),
            env_id: ENV,
            access: Access::Read,
        };
        let entries = chain(&w.alice, &PROJECT, Some(head), vec![grant]);
        let wraps = [wrap(&PROJECT, &ENV, 1, Principal::Device(MACHINE), &keys.public())];
        w.m.app.append_log(&w.alice.principal(), &PROJECT, log.len() as u64, &entries, &wraps, &[]).await.unwrap();
    });
}

fn ci() -> MachinePlan {
    MachinePlan {
        name: "ci".into(),
        projects: vec![MachineProject { name: "app".into(), environments: vec!["production".into()] }],
    }
}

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
    let emails: Vec<Option<&str>> = users.iter().map(|u| u.email.as_deref()).collect();
    assert_eq!(emails, [Some("alice@example.com"), Some("root@example.com")]);
    assert!(users.iter().all(|u| u.handle.is_none()));
    let alice = &users[0];
    assert_eq!((alice.admin, alice.disabled, alice.projects, alice.devices), (false, false, 1, 1));
    assert_eq!(alice.display_name, "alice");
    assert!(users[1].admin);
    assert_eq!(users[1].projects, 0);
}

#[test]
fn mail_status_counts_the_outbox() {
    let w = world();
    assert_eq!(block_on(w.m.app.mail_status()).unwrap(), MailStatus::default());
    block_on(w.m.app.host_invite("jane@example.com", false)).unwrap();
    w.m.clock.advance(90);
    block_on(w.m.app.host_invite("john@example.com", false)).unwrap();
    w.m.clock.advance(10);
    let first = block_on(w.m.store.find_by::<Outbox>("attempts", 0u32.store())).unwrap().remove(0);
    let failed = Outbox { attempts: 2, ..first.row.clone() };
    block_on(w.m.store.commit(Batch::auth(vec![first.replace(failed)]))).unwrap();
    let status = block_on(w.m.app.mail_status()).unwrap();
    assert_eq!(status, MailStatus { waiting: 2, oldest_age: Some(100), retried: 1 });
    assert_eq!(w.m.mail.sent().len(), 0);
}

#[test]
fn a_dry_run_changes_nothing() {
    let w = world();
    let plan = block_on(w.m.app.set_access("alice@example.com", opts(true, false))).unwrap();
    let expect = AccessPlan {
        name: "alice@example.com".into(),
        disable: true,
        changed: true,
        devices: 1,
        projects: 1,
        environments: 1,
        invites: 0,
        member_of: 1,
        machines: Vec::new(),
        revoke_machines: false,
    };
    assert_eq!(plan, expect);
    assert!(!account(&w, &w.alice).disabled);
    assert!(!device(&w, &DEVICE).revoked);
    assert_eq!(sessions(&w, &w.alice), 1);
    assert_eq!(block_on(w.m.store.rotation_required(&PROJECT)).unwrap(), Vec::new());
}

#[test]
fn disable_revokes_devices_ends_sessions_and_marks_environments() {
    let w = world();
    let plan = block_on(w.m.app.set_access("alice@example.com", opts(true, true))).unwrap();
    assert_eq!((plan.devices, plan.environments), (1, 1));
    assert!(account(&w, &w.alice).disabled);
    assert!(device(&w, &DEVICE).revoked);
    assert_eq!((sessions(&w, &w.alice), tokens(&w, &w.alice)), (0, 0));
    assert_eq!(sealed(&w, &w.alice, &DEVICE), None, "authchad's revocation deletes the envelope");
    assert_eq!(block_on(w.m.store.rotation_required(&PROJECT)).unwrap(), vec![ENV]);
    assert!(block_on(w.m.app.user_by_email(&caller(w.admin.principal()), "alice@example.com")).is_err());
    let again = block_on(w.m.app.set_access("alice@example.com", opts(true, true))).unwrap();
    assert!(!again.changed);
    let mut actions: Vec<String> = block_on(w.m.app.activity(10)).unwrap().into_iter().map(|a| a.action).collect();
    actions.sort();
    assert_eq!(actions, ["device_revoke", "disable"]);
}

#[test]
fn enable_restores_login_but_not_revoked_devices() {
    let w = world();
    block_on(w.m.app.set_access("alice@example.com", opts(true, true))).unwrap();
    let plan = block_on(w.m.app.set_access("alice@example.com", opts(false, true))).unwrap();
    assert!(plan.changed && !plan.disable);
    assert_eq!((plan.devices, plan.environments), (0, 0));
    assert!(!account(&w, &w.alice).disabled);
    assert!(block_on(w.m.app.user_by_email(&caller(w.admin.principal()), "alice@example.com")).is_ok());
    assert!(device(&w, &DEVICE).revoked);
    assert_eq!(block_on(w.m.app.users()).unwrap()[0].devices, 0);
    let activity = block_on(w.m.app.activity(1)).unwrap();
    assert_eq!((activity[0].action.as_str(), activity[0].who.as_deref()), ("enable", Some("alice@example.com")));
}

#[test]
fn the_last_enabled_admin_stays() {
    let w = world();
    assert_eq!(block_on(w.m.app.set_access("root@example.com", opts(true, false))), Err(AdminError::LastAdmin));
    assert_eq!(block_on(w.m.app.set_access("root@example.com", opts(true, true))), Err(AdminError::LastAdmin));
    assert!(!account(&w, &w.admin).disabled);
    let second = Person::new(3);
    block_on(seed_user(&w.m.store, &second, "second", true));
    assert!(block_on(w.m.app.set_access("root@example.com", opts(true, true))).unwrap().changed);
    assert_eq!(block_on(w.m.app.set_access("second@example.com", opts(true, true))), Err(AdminError::LastAdmin));
}

#[test]
fn an_unknown_account_is_not_found() {
    let w = world();
    assert_eq!(block_on(w.m.app.set_access("nobody@example.com", opts(true, false))), Err(AdminError::NotFound));
    assert_eq!(block_on(w.m.app.set_access("nobody", opts(false, true))), Err(AdminError::NotFound));
}

#[test]
fn machines_stay_without_the_flag() {
    let w = world();
    with_machine(&w);
    let plan = block_on(w.m.app.set_access("alice@example.com", opts(true, true))).unwrap();
    assert_eq!((plan.machines, plan.revoke_machines), (vec![ci()], false));
    assert!(!device(&w, &MACHINE).revoked);
    assert!(device(&w, &DEVICE).revoked);
}

#[test]
fn revoke_machines_lists_and_revokes_them() {
    let w = world();
    with_machine(&w);
    let with = |apply| AccessOptions { disable: true, revoke_machines: true, apply };
    let dry = block_on(w.m.app.set_access("alice@example.com", with(false))).unwrap();
    assert_eq!((dry.machines, dry.revoke_machines, dry.environments), (vec![ci()], true, 1));
    assert!(!device(&w, &MACHINE).revoked);
    block_on(w.m.app.set_access("alice@example.com", with(true))).unwrap();
    assert!(device(&w, &MACHINE).revoked && device(&w, &DEVICE).revoked);
    assert_eq!(block_on(w.m.store.rotation_required(&PROJECT)).unwrap(), vec![ENV]);
}

#[test]
fn disable_deletes_the_open_invites_of_the_user() {
    let w = world();
    let alice = Some(UserId(*w.alice.id.as_bytes()));
    let invite = |n: u8, expires: u64| Invite {
        hash: [n; 32],
        tenant: Tenant::ROOT,
        creator: alice,
        identifier: None,
        data: String::new(),
        created: UnixTime(1),
        expires: UnixTime(expires),
    };
    block_on(w.m.store.commit(Batch::auth(vec![
        Write::insert(invite(1, u64::MAX / 2)),
        Write::insert(invite(2, u64::MAX / 2)),
        Write::insert(invite(3, 0)),
    ])))
    .unwrap();
    assert_eq!(block_on(w.m.app.set_access("alice@example.com", opts(true, false))).unwrap().invites, 2);
    block_on(w.m.app.set_access("alice@example.com", opts(true, true))).unwrap();
    assert_eq!(block_on(w.m.store.find_by::<Invite>("creator", alice.store())).unwrap().len(), 0);
}

#[test]
fn the_second_pass_revokes_a_device_that_escaped_the_first() {
    let w = world();
    block_on(w.m.app.set_access("alice@example.com", opts(true, true))).unwrap();
    let late = Id::from_bytes([40; 16]);
    block_on(seed_device(&w.m.store, &w.alice, &late, &machine_keys()));
    block_on(w.m.app.cut_leftovers(w.alice.id, false, &[(PROJECT, ENV)])).unwrap();
    assert!(device(&w, &late).revoked);
    assert_eq!(sealed(&w, &w.alice, &late), None);
}

fn sealed(w: &World, p: &Person, device: &Id<secrets_core::id::Device>) -> Option<auth_chad_e2ee::DeviceEnvelope> {
    let (user, device) = (UserId(*p.id.as_bytes()), DeviceId(*device.as_bytes()));
    block_on(auth_chad_e2ee::device_envelope(&w.m.store, user, device)).unwrap()
}

#[test]
fn the_second_pass_revokes_a_machine_that_escaped_the_first() {
    let w = world();
    block_on(w.m.app.set_access("alice@example.com", opts(true, true))).unwrap();
    with_machine(&w);
    block_on(w.m.app.cut_leftovers(w.alice.id, false, &[])).unwrap();
    assert!(!device(&w, &MACHINE).revoked);
    block_on(w.m.app.cut_leftovers(w.alice.id, true, &[])).unwrap();
    assert!(device(&w, &MACHINE).revoked);
    assert_eq!(block_on(w.m.store.rotation_required(&PROJECT)).unwrap(), vec![ENV]);
}

#[test]
fn addresses_are_case_insensitive_and_admin_actions_are_not_last_seen() {
    let w = world();
    let plan = block_on(w.m.app.set_access(" Alice@EXAMPLE.com", opts(true, true))).unwrap();
    assert_eq!(plan.name, "alice@example.com");
    block_on(w.m.app.set_access("ALICE@example.com", opts(false, true))).unwrap();
    assert_eq!(block_on(w.m.app.set_access("alice", opts(false, true))), Err(AdminError::NotFound), "no handle");
    let alice = block_on(w.m.app.users()).unwrap().into_iter().find(|u| u.display_name == "alice").unwrap();
    assert_eq!(alice.last_seen, None, "only the events of a disable and an enable");
}
