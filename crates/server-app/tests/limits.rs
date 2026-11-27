#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use secrets_core::id::{Device, Env, Id, Project};
use secrets_core::log::{Access, EntryBody, Role, RotateReason, SignedEntry};
use secrets_server_app::{AppError, CreateProjects, KeyStore, Limit, Limits, Principal, ProjectStore, Refusal, Wrap};
use secrets_store_tests::block_on;
use secrets_store_tests::fixtures::{
    DEVICE, ENV, MemApp, PROJECT, Person, chain, commitment, device_keys, limited_app, nth_project, seed_user, wrap,
};

const STAGING: Id<Env> = Id::from_bytes([22; 16]);
const DEV: Id<Env> = Id::from_bytes([23; 16]);

struct World {
    m: MemApp,
    owner: Person,
    bob: Person,
}

fn world(limits: Limits) -> World {
    let w = World { m: limited_app(limits), owner: Person::new(1), bob: Person::new(2) };
    block_on(async {
        for p in [&w.owner, &w.bob] {
            w.m.store.put_keys(&p.public()).await.unwrap();
        }
        w.m.store.put_keys(&device_keys().public()).await.unwrap();
    });
    w
}

fn refused(limit: Limit, max: u32) -> Result<(), AppError> {
    Err(AppError::Refused(Refusal::Limit { limit, max }))
}

impl World {
    /// A new project of `by`; the owner's first one is `PROJECT`.
    fn create(&self, by: &Person, n: u8) -> Result<Id<Project>, AppError> {
        let (id, entries, wraps) = nth_project(by, n);
        block_on(self.m.app.create_project(&by.principal(), &entries, &wraps)).map(|_| id)
    }

    fn next(&self, bodies: Vec<EntryBody>) -> (u64, Vec<SignedEntry>) {
        let entries = block_on(self.m.store.log_entries(&PROJECT)).unwrap();
        let head = entries.last().unwrap().head().unwrap();
        (head.seq, chain(&self.owner, &PROJECT, Some(head), bodies))
    }

    fn append(&self, seq: u64, entries: &[SignedEntry], wraps: &[Wrap]) -> Result<(), AppError> {
        block_on(self.m.app.append_log(&self.owner.principal(), &PROJECT, seq, entries, wraps, &[])).map(|_| ())
    }

    fn change(&self, bodies: Vec<EntryBody>, wraps: &[Wrap]) -> Result<(), AppError> {
        let (seq, entries) = self.next(bodies);
        self.append(seq, &entries, wraps)
    }

    fn new_env(&self, env: Id<Env>) -> (Vec<EntryBody>, Vec<Wrap>) {
        let bodies = vec![
            EntryBody::EnvCreate { env_id: env, env_name: format!("env-{}", env.as_bytes()[0]) },
            EntryBody::Rotate {
                env_id: env,
                epoch: 1,
                reason: RotateReason::Create,
                key_commitment: commitment(&PROJECT, &env, 1),
            },
        ];
        (bodies, vec![wrap(&PROJECT, &env, 1, self.owner.principal(), &self.owner.public())])
    }

    fn create_env(&self, env: Id<Env>) -> Result<(), AppError> {
        let (bodies, wraps) = self.new_env(env);
        self.change(bodies, &wraps)
    }

    /// Adds bob, with the keys of these environments.
    fn add_bob(&self, role: Role, envs: &[Id<Env>]) -> Result<(), AppError> {
        let body = EntryBody::MemberAdd { user_id: self.bob.id, identity_fpr: self.bob.public().fingerprint(), role };
        let wraps: Vec<Wrap> =
            envs.iter().map(|e| wrap(&PROJECT, e, 1, self.bob.principal(), &self.bob.public())).collect();
        self.change(vec![body], &wraps)
    }

    fn grant(&self, device: Id<Device>) -> Result<(), AppError> {
        let keys = device_keys().public();
        let body = EntryBody::DeviceGrant {
            device_id: device,
            device_fpr: keys.fingerprint(),
            env_id: ENV,
            access: Access::Read,
        };
        self.change(vec![body], &[wrap(&PROJECT, &ENV, 1, Principal::Device(device), &keys)])
    }
}

#[test]
fn default_limits_nothing() {
    let w = world(Limits::default());
    for n in 0..3 {
        w.create(&w.owner, n).unwrap();
    }
    w.create_env(STAGING).unwrap();
    w.add_bob(Role::Writer, &[ENV, STAGING]).unwrap();
    w.grant(DEVICE).unwrap();
}

#[test]
fn projects_per_account_counts_owned_projects() {
    let w = world(Limits { projects_per_account: 1, ..Limits::default() });
    assert_eq!(w.create(&w.owner, 0), Ok(PROJECT));
    assert_eq!(w.create(&w.owner, 1).map(|_| ()), refused(Limit::ProjectsPerAccount, 1));
    w.create(&w.bob, 0).unwrap();
    assert_eq!(w.create(&w.bob, 1).map(|_| ()), refused(Limit::ProjectsPerAccount, 1));
    assert_eq!(block_on(w.m.store.projects_for(&w.owner.principal())).unwrap(), vec![PROJECT]);
}

#[test]
fn a_project_where_the_account_is_no_owner_does_not_count() {
    let w = world(Limits { projects_per_account: 1, ..Limits::default() });
    w.create(&w.owner, 0).unwrap();
    w.add_bob(Role::Writer, &[ENV]).unwrap();
    w.create(&w.bob, 0).unwrap();
}

#[test]
fn only_admins_create_projects() {
    let limits = Limits { create_projects: CreateProjects::Admins, ..Limits::default() };
    let w = world(limits);
    assert_eq!(w.create(&w.bob, 0), Err(AppError::Refused(Refusal::AdminsOnly)));
    block_on(seed_user(&w.m.store, &w.bob, "bob", false));
    assert_eq!(w.create(&w.bob, 0), Err(AppError::Refused(Refusal::AdminsOnly)));
    block_on(seed_user(&w.m.store, &w.owner, "jane", true));
    w.create(&w.owner, 0).unwrap();
    w.create_env(STAGING).unwrap();
    w.add_bob(Role::Owner, &[ENV, STAGING]).unwrap();
    assert_eq!(block_on(w.m.app.limits(&w.bob.id)).unwrap(), (limits, false));
    assert_eq!(block_on(w.m.app.limits(&w.owner.id)).unwrap(), (limits, true));
}

#[test]
fn envs_per_project() {
    let w = world(Limits { envs_per_project: 2, ..Limits::default() });
    w.create(&w.owner, 0).unwrap();
    w.create_env(STAGING).unwrap();
    assert_eq!(w.create_env(DEV), refused(Limit::EnvsPerProject, 2));
    w.change(vec![EntryBody::EnvDelete { env_id: STAGING }], &[]).unwrap();
    w.create_env(DEV).unwrap();
}

#[test]
fn envs_per_project_counts_the_first_environment() {
    let w = world(Limits { envs_per_project: 1, ..Limits::default() });
    w.create(&w.owner, 0).unwrap();
    assert_eq!(w.create_env(STAGING), refused(Limit::EnvsPerProject, 1));
}

#[test]
fn members_per_project() {
    let w = world(Limits { members_per_project: 1, ..Limits::default() });
    w.create(&w.owner, 0).unwrap();
    assert_eq!(w.add_bob(Role::Writer, &[ENV]), refused(Limit::MembersPerProject, 1));
    w.change(vec![EntryBody::ProjectRename { project_name: "renamed".into() }], &[]).unwrap();
}

#[test]
fn machines_per_project_counts_devices() {
    let w = world(Limits { machines_per_project: 1, ..Limits::default() });
    w.create(&w.owner, 0).unwrap();
    w.grant(DEVICE).unwrap();
    assert_eq!(w.grant(Id::from_bytes([31; 16])), refused(Limit::MachinesPerProject, 1));
}

#[test]
fn two_changes_at_the_limit_one_commits() {
    let w = world(Limits { envs_per_project: 2, ..Limits::default() });
    w.create(&w.owner, 0).unwrap();
    let ((first, first_wraps), (second, second_wraps)) = (w.new_env(STAGING), w.new_env(DEV));
    let (seq, first) = w.next(first);
    let (_, second) = w.next(second);
    w.append(seq, &first, &first_wraps).unwrap();
    assert_eq!(w.append(seq, &second, &second_wraps), Err(AppError::Precondition(seq + 2)));
    assert_eq!(w.create_env(DEV), refused(Limit::EnvsPerProject, 2));
}
