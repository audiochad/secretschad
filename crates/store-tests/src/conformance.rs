use auth_chad_core::rows::Used;
use auth_chad_core::{Row, Write};
use secrets_core::id::{Id, Project, User};
use secrets_core::log::{EntryBody, RotateReason};
use secrets_core::ports::UnixTime;
use secrets_core::record::{Record, Writer};
use secrets_server_app::{
    AccessChange, AuditAction, AuditEvent, Batch, Commit, Conflict, Principal, Profile, Store, StoreError,
};

use crate::fixtures::{
    DEVICE, ENV, ENV2, PROJECT, Person, RecordSpec, chain, commitment, device_keys, new_project, record, secret, wrap,
};

const OTHER: Id<Project> = Id::from_bytes([11; 16]);

async fn one<S: Store>(store: &S, commit: Commit<'_>) -> Result<(), StoreError> {
    store.commit(Batch { projects: &[commit], ..Batch::default() }).await
}

async fn seeded<S: Store>(store: &S, owner: &Person, project: &Id<Project>) {
    store.put_keys(&owner.public()).await.unwrap();
    let (entries, wraps) = new_project(owner, project);
    let commit = Commit {
        rotated: &[],
        rewrapped: None,
        replaced: &[],
        dropped: &[],
        audit: &[],
        access: &[],
        project,
        expected_seq: 0,
        entries: &entries,
        wraps: &wraps,
        records: &[],
    };
    one(store, commit).await.unwrap();
}

fn rec(owner: &Person, project: &Id<Project>, n: u8, version: u64, prev: Option<&Record>, name: &str) -> Record {
    let spec = RecordSpec {
        project,
        env: &ENV,
        secret: secret(n),
        version,
        epoch: 1,
        log_seq: 3,
        prev,
        name,
        value: Some("v"),
    };
    record(&owner.keys, Writer::User(owner.id), &spec)
}

async fn write<S: Store>(store: &S, project: &Id<Project>, seq: u64, records: &[Record]) -> Result<(), StoreError> {
    let commit = Commit {
        rotated: &[],
        rewrapped: None,
        replaced: &[],
        dropped: &[],
        audit: &[],
        access: &[],
        project,
        expected_seq: seq,
        entries: &[],
        wraps: &[],
        records,
    };
    one(store, commit).await
}

pub async fn empty_store<S: Store>(store: S) {
    assert_eq!(store.ping().await, Ok(()));
    assert_eq!(store.log_entries(&PROJECT).await.unwrap(), vec![]);
    assert_eq!(store.keys(&[Person::new(1).public().fingerprint()]).await.unwrap(), vec![]);
    assert_eq!(store.latest_records(&PROJECT, &ENV).await.unwrap(), vec![]);
    assert_eq!(store.latest_record(&PROJECT, &ENV, &secret(1)).await.unwrap(), None);
    assert_eq!(store.record_by_name(&PROJECT, &ENV, &[0; 32]).await.unwrap(), None);
    assert_eq!(store.record_versions(&PROJECT, &ENV, &secret(1)).await.unwrap(), vec![]);
    assert_eq!(store.wraps(&PROJECT, &Principal::User(Person::new(1).id), None).await.unwrap(), vec![]);
}

pub async fn keys_round_trip<S: Store>(store: S) {
    let (a, b, c) = (Person::new(1), Person::new(2), Person::new(3));
    store.put_keys(&a.public()).await.unwrap();
    store.put_keys(&b.public()).await.unwrap();
    store.put_keys(&a.public()).await.unwrap();
    let mut got =
        store.keys(&[a.public().fingerprint(), c.public().fingerprint(), b.public().fingerprint()]).await.unwrap();
    got.sort_unstable_by_key(|k| *k.fingerprint().as_bytes());
    let mut want = vec![a.public(), b.public()];
    want.sort_unstable_by_key(|k| *k.fingerprint().as_bytes());
    assert_eq!(got, want);
}

pub async fn keys_gain_an_xwing_key_once<S: Store>(store: S) {
    let a = Person::new(1);
    let old = secrets_core::keys::PublicKeys { xwing: None, ..a.public() };
    store.put_keys(&old).await.unwrap();
    assert_eq!(store.keys(&[old.fingerprint()]).await.unwrap(), vec![old.clone()]);
    store.put_keys(&a.public()).await.unwrap();
    assert_eq!(store.keys(&[old.fingerprint()]).await.unwrap(), vec![a.public()]);
    store.put_keys(&old).await.unwrap();
    assert_eq!(store.keys(&[old.fingerprint()]).await.unwrap(), vec![a.public()], "an X-Wing key stays");
}

pub async fn wraps_keep_their_suite<S: Store>(store: S) {
    use secrets_core::envelope::{EnvKeyRef, wrap_env_key_x25519};
    use secrets_core::wrap::Suite;
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    let new = wrap(&PROJECT, &ENV, 1, Principal::Device(DEVICE), &device_keys().public());
    let at = EnvKeyRef { project: &PROJECT, env: &ENV2, epoch: 1 };
    let key = crate::fixtures::env_key(&ENV2, 1);
    let mut rng = crate::fixtures::SeqRng(9);
    let sealed = wrap_env_key_x25519(&mut rng, &key, at, &DEVICE, &device_keys().public().enc).unwrap();
    let old = secrets_server_app::Wrap { env: ENV2, epoch: 1, recipient: Principal::Device(DEVICE), sealed };
    let head = store.log_entries(&PROJECT).await.unwrap().last().unwrap().head().unwrap();
    let entries =
        chain(&owner, &PROJECT, Some(head), vec![EntryBody::ProjectRename { project_name: "renamed".into() }]);
    let wraps = [new.clone(), old.clone()];
    let commit = Commit { entries: &entries, wraps: &wraps, ..Commit::new(&PROJECT, 3) };
    one(&store, commit).await.unwrap();
    let got = store.wraps(&PROJECT, &Principal::Device(DEVICE), None).await.unwrap();
    let suites: Vec<Suite> = got.iter().map(|w| w.sealed.suite()).collect();
    assert_eq!(suites, vec![Suite::XWing, Suite::X25519]);
    assert_eq!(got, vec![new, old]);
}

pub async fn x25519_wraps_are_replaced_in_place<S: Store>(store: S) {
    use secrets_core::envelope::{EnvKeyRef, wrap_env_key_x25519};
    use secrets_core::wrap::Suite;
    use secrets_server_app::{Wrap, WrapSlot};
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    let device = Principal::Device(DEVICE);
    let old = |env| {
        let key = crate::fixtures::env_key(env, 1);
        let at = EnvKeyRef { project: &PROJECT, env, epoch: 1 };
        let sealed =
            wrap_env_key_x25519(&mut crate::fixtures::SeqRng(9), &key, at, &DEVICE, &device_keys().public().enc);
        Wrap { env: *env, epoch: 1, recipient: device, sealed: sealed.unwrap() }
    };
    let new = |env, epoch| wrap(&PROJECT, env, epoch, device, &device_keys().public());
    let head = store.log_entries(&PROJECT).await.unwrap().last().unwrap().head().unwrap();
    let entries =
        chain(&owner, &PROJECT, Some(head), vec![EntryBody::ProjectRename { project_name: "renamed".into() }]);
    let wraps = [old(&ENV), old(&ENV2)];
    one(&store, Commit { entries: &entries, wraps: &wraps, ..Commit::new(&PROJECT, 3) }).await.unwrap();
    let slots = |suite| {
        let store = &store;
        async move {
            let mut got = store.wrap_slots(&PROJECT, suite).await.unwrap();
            got.sort_unstable();
            got
        }
    };
    let mut legacy = vec![wraps[0].slot(), wraps[1].slot()];
    legacy.sort_unstable();
    assert_eq!(slots(Suite::X25519).await, legacy);
    assert_eq!(slots(Suite::XWing).await, vec![WrapSlot { env: ENV, epoch: 1, recipient: owner.principal() }]);
    assert_eq!(store.wrap_slots(&OTHER, Suite::X25519).await.unwrap(), vec![]);

    let owners = wrap(&PROJECT, &ENV, 1, owner.principal(), &owner.public());
    for refused in [vec![new(&ENV, 1), new(&ENV, 2)], vec![new(&ENV, 1), owners]] {
        let commit = Commit { replaced: &refused, ..Commit::new(&PROJECT, 4) };
        assert_eq!(one(&store, commit).await, Err(StoreError::Conflict(Conflict::State)));
        assert_eq!(slots(Suite::X25519).await, legacy, "a refused commit replaces nothing");
    }
    let stale = [new(&ENV, 1)];
    let commit = Commit { replaced: &stale, ..Commit::new(&PROJECT, 3) };
    assert_eq!(one(&store, commit).await, Err(StoreError::Conflict(Conflict::Head)));

    let replaced = [new(&ENV, 1), new(&ENV2, 1)];
    one(&store, Commit { replaced: &replaced, ..Commit::new(&PROJECT, 4) }).await.unwrap();
    assert_eq!(slots(Suite::X25519).await, vec![]);
    assert_eq!(store.wraps(&PROJECT, &device, None).await.unwrap(), replaced.to_vec());
    assert_eq!(store.log_entries(&PROJECT).await.unwrap().len(), 4, "a replacement appends nothing to the log");
    let again = Commit { replaced: &replaced, ..Commit::new(&PROJECT, 4) };
    assert_eq!(one(&store, again).await, Err(StoreError::Conflict(Conflict::State)), "an xwing wrap stays");
}

pub async fn past_recipients_lose_their_wraps<S: Store>(store: S) {
    use secrets_core::envelope::{EnvKeyRef, wrap_env_key_x25519};
    use secrets_server_app::{Wrap, WrapSlot};
    let (owner, bob) = (Person::new(1), Person::new(2));
    seeded(&store, &owner, &PROJECT).await;
    seeded(&store, &owner, &OTHER).await;
    let device = Principal::Device(DEVICE);
    let old = |env| {
        let at = EnvKeyRef { project: &PROJECT, env, epoch: 1 };
        let key = crate::fixtures::env_key(env, 1);
        let sealed =
            wrap_env_key_x25519(&mut crate::fixtures::SeqRng(9), &key, at, &DEVICE, &device_keys().public().enc);
        Wrap { env: *env, epoch: 1, recipient: device, sealed: sealed.unwrap() }
    };
    let head = store.log_entries(&PROJECT).await.unwrap().last().unwrap().head().unwrap();
    let entries =
        chain(&owner, &PROJECT, Some(head), vec![EntryBody::ProjectRename { project_name: "renamed".into() }]);
    let wraps = [
        old(&ENV),
        wrap(&PROJECT, &ENV, 2, device, &device_keys().public()),
        old(&ENV2),
        wrap(&PROJECT, &ENV, 1, bob.principal(), &bob.public()),
        wrap(&PROJECT, &ENV2, 1, bob.principal(), &bob.public()),
    ];
    one(&store, Commit { entries: &entries, wraps: &wraps, ..Commit::new(&PROJECT, 3) }).await.unwrap();
    let elsewhere = [wrap(&OTHER, &ENV, 1, device, &device_keys().public())];
    one(&store, Commit { wraps: &elsewhere, ..Commit::new(&OTHER, 3) }).await.unwrap();
    let slots = || {
        let store = &store;
        async move {
            let mut got = store.wrap_slots(&PROJECT, secrets_core::wrap::Suite::X25519).await.unwrap();
            got.extend(store.wrap_slots(&PROJECT, secrets_core::wrap::Suite::XWing).await.unwrap());
            got.sort_unstable();
            got
        }
    };
    let before = slots().await;
    assert_eq!(before.len(), 6);

    let slot = |env, epoch, recipient| WrapSlot { env, epoch, recipient };
    let dropped = [slot(ENV, 1, device), slot(ENV, 1, bob.principal()), slot(ENV2, 1, bob.principal())];
    let stale = Commit { dropped: &dropped, ..Commit::new(&PROJECT, 3) };
    assert_eq!(one(&store, stale).await, Err(StoreError::Conflict(Conflict::Head)));
    assert_eq!(slots().await, before, "a refused commit deletes nothing");

    let again = [wrap(&PROJECT, &ENV, 1, device, &device_keys().public())];
    let commit = Commit { dropped: &dropped, wraps: &again, ..Commit::new(&PROJECT, 4) };
    one(&store, commit).await.unwrap();
    let mut want =
        vec![slot(ENV, 1, owner.principal()), slot(ENV, 1, device), slot(ENV, 2, device), slot(ENV2, 1, device)];
    want.sort_unstable();
    assert_eq!(slots().await, want, "exactly the dropped slots go, of any suite, before the new wraps");
    let got = store.wraps(&PROJECT, &device, Some(&ENV)).await.unwrap();
    assert!(got.contains(&again[0]), "the new wrap of a dropped slot is stored");
    assert_eq!(store.wraps(&OTHER, &device, None).await.unwrap(), elsewhere.to_vec(), "other projects keep theirs");
    assert_eq!(store.log_entries(&PROJECT).await.unwrap().len(), 4, "dropping appends nothing to the log");
}

pub async fn every_project_is_listed<S: Store>(store: S) {
    assert_eq!(store.projects().await.unwrap(), vec![]);
    let owner = Person::new(1);
    seeded(&store, &owner, &OTHER).await;
    seeded(&store, &owner, &PROJECT).await;
    let mut want = vec![PROJECT, OTHER];
    want.sort_unstable();
    assert_eq!(store.projects().await.unwrap(), want);
    let batch = Batch { delete_project: Some((&OTHER, 3)), ..Batch::default() };
    store.commit(batch).await.unwrap();
    assert_eq!(store.projects().await.unwrap(), vec![PROJECT]);
}

pub async fn commit_and_read_back<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    let (entries, wraps) = new_project(&owner, &PROJECT);
    assert_eq!(store.log_entries(&PROJECT).await.unwrap(), entries);
    assert_eq!(store.wraps(&PROJECT, &owner.principal(), None).await.unwrap(), wraps);
    assert_eq!(store.wraps(&PROJECT, &owner.principal(), Some(&ENV)).await.unwrap(), wraps);
    assert_eq!(store.wraps(&PROJECT, &owner.principal(), Some(&ENV2)).await.unwrap(), vec![]);
    assert_eq!(store.wrap_recipients(&PROJECT, &ENV, 1).await.unwrap(), vec![owner.principal()]);
    assert_eq!(store.wrap_recipients(&PROJECT, &ENV, 2).await.unwrap(), vec![]);
}

pub async fn stale_head_conflicts<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    let (entries, wraps) = new_project(&owner, &PROJECT);
    let again = Commit {
        rotated: &[],
        rewrapped: None,
        replaced: &[],
        dropped: &[],
        audit: &[],
        access: &[],
        project: &PROJECT,
        expected_seq: 0,
        entries: &entries,
        wraps: &wraps,
        records: &[],
    };
    assert_eq!(one(&store, again).await, Err(StoreError::Conflict(Conflict::Head)));
    let r = rec(&owner, &PROJECT, 1, 1, None, "A");
    assert_eq!(write(&store, &PROJECT, 2, core::slice::from_ref(&r)).await, Err(StoreError::Conflict(Conflict::Head)));
    assert_eq!(write(&store, &PROJECT, 4, core::slice::from_ref(&r)).await, Err(StoreError::Conflict(Conflict::Head)));
    assert_eq!(store.log_entries(&PROJECT).await.unwrap().len(), 3);
    assert_eq!(store.latest_records(&PROJECT, &ENV).await.unwrap(), vec![]);
}

pub async fn failed_commit_changes_nothing<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    let head = store.log_entries(&PROJECT).await.unwrap().last().unwrap().head().unwrap();
    let entries = chain(
        &owner,
        &PROJECT,
        Some(head),
        vec![EntryBody::Rotate {
            env_id: ENV,
            epoch: 2,
            reason: RotateReason::Manual,
            key_commitment: commitment(&PROJECT, &ENV, 2),
        }],
    );
    let dup = wrap(&PROJECT, &ENV, 1, owner.principal(), &owner.public());
    let r = rec(&owner, &PROJECT, 1, 1, None, "A");
    let commit = Commit {
        rotated: &[],
        rewrapped: None,
        replaced: &[],
        dropped: &[],
        audit: &[],
        access: &[],
        project: &PROJECT,
        expected_seq: 3,
        entries: &entries,
        wraps: &[dup],
        records: core::slice::from_ref(&r),
    };
    assert_eq!(one(&store, commit).await, Err(StoreError::Conflict(Conflict::Duplicate)));
    assert_eq!(store.log_entries(&PROJECT).await.unwrap().len(), 3);
    assert_eq!(store.latest_record(&PROJECT, &ENV, &secret(1)).await.unwrap(), None);
    assert_eq!(store.wrap_recipients(&PROJECT, &ENV, 1).await.unwrap().len(), 1);
}

pub async fn records_versions_and_names<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    let v1 = rec(&owner, &PROJECT, 1, 1, None, "A");
    write(&store, &PROJECT, 3, core::slice::from_ref(&v1)).await.unwrap();
    let v2 = rec(&owner, &PROJECT, 1, 2, Some(&v1), "RENAMED");
    write(&store, &PROJECT, 3, core::slice::from_ref(&v2)).await.unwrap();
    assert_eq!(store.latest_record(&PROJECT, &ENV, &secret(1)).await.unwrap(), Some(v2.clone()));
    assert_eq!(store.record_versions(&PROJECT, &ENV, &secret(1)).await.unwrap(), vec![v1.clone(), v2.clone()]);
    assert_eq!(store.record_by_name(&PROJECT, &ENV, &v2.body.name_hmac).await.unwrap(), Some(v2.clone()));
    assert_eq!(store.record_by_name(&PROJECT, &ENV, &v1.body.name_hmac).await.unwrap(), None);
    assert_eq!(store.latest_records(&PROJECT, &ENV).await.unwrap(), vec![v2]);
}

pub async fn version_rules<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    let v1 = rec(&owner, &PROJECT, 1, 1, None, "A");
    let v2 = rec(&owner, &PROJECT, 1, 2, Some(&v1), "A");
    let v3 = rec(&owner, &PROJECT, 1, 3, Some(&v2), "A");
    assert_eq!(
        write(&store, &PROJECT, 3, core::slice::from_ref(&v2)).await,
        Err(StoreError::Conflict(Conflict::Version))
    );
    write(&store, &PROJECT, 3, core::slice::from_ref(&v1)).await.unwrap();
    assert_eq!(
        write(&store, &PROJECT, 3, core::slice::from_ref(&v1)).await,
        Err(StoreError::Conflict(Conflict::Version))
    );
    assert_eq!(
        write(&store, &PROJECT, 3, core::slice::from_ref(&v3)).await,
        Err(StoreError::Conflict(Conflict::Version))
    );
    assert_eq!(
        write(&store, &PROJECT, 3, &[v2.clone(), v2.clone()]).await,
        Err(StoreError::Conflict(Conflict::Version))
    );
    assert_eq!(store.record_versions(&PROJECT, &ENV, &secret(1)).await.unwrap(), vec![v1]);
}

pub async fn name_conflict_names_the_existing_secret<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    let a = rec(&owner, &PROJECT, 1, 1, None, "SAME");
    let b = rec(&owner, &PROJECT, 2, 1, None, "SAME");
    write(&store, &PROJECT, 3, core::slice::from_ref(&a)).await.unwrap();
    assert_eq!(
        write(&store, &PROJECT, 3, core::slice::from_ref(&b)).await,
        Err(StoreError::Conflict(Conflict::Name(secret(1))))
    );
    let c = rec(&owner, &PROJECT, 3, 1, None, "OTHER");
    let d = rec(&owner, &PROJECT, 4, 1, None, "OTHER");
    assert_eq!(write(&store, &PROJECT, 3, &[c, d]).await, Err(StoreError::Conflict(Conflict::Name(secret(3)))));
    assert_eq!(store.latest_records(&PROJECT, &ENV).await.unwrap(), vec![a]);
}

pub async fn rotation_commit_moves_every_secret<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    let a1 = rec(&owner, &PROJECT, 1, 1, None, "A");
    let b1 = rec(&owner, &PROJECT, 2, 1, None, "B");
    write(&store, &PROJECT, 3, &[a1.clone(), b1.clone()]).await.unwrap();
    let head = store.log_entries(&PROJECT).await.unwrap().last().unwrap().head().unwrap();
    let entries = chain(
        &owner,
        &PROJECT,
        Some(head),
        vec![EntryBody::Rotate {
            env_id: ENV,
            epoch: 2,
            reason: RotateReason::Manual,
            key_commitment: commitment(&PROJECT, &ENV, 2),
        }],
    );
    let wraps = [wrap(&PROJECT, &ENV, 2, owner.principal(), &owner.public())];
    let at2 = |n, prev: &Record, name| {
        let spec = RecordSpec {
            project: &PROJECT,
            env: &ENV,
            secret: secret(n),
            version: 2,
            epoch: 2,
            log_seq: 4,
            prev: Some(prev),
            name,
            value: Some("v"),
        };
        record(&owner.keys, Writer::User(owner.id), &spec)
    };
    let (a2, b2) = (at2(1, &a1, "A"), at2(2, &b1, "B"));
    let commit = Commit {
        rotated: &[],
        rewrapped: None,
        replaced: &[],
        dropped: &[],
        audit: &[],
        access: &[],
        project: &PROJECT,
        expected_seq: 3,
        entries: &entries,
        wraps: &wraps,
        records: &[a2.clone(), b2.clone()],
    };
    one(&store, commit).await.unwrap();
    assert_eq!(store.log_entries(&PROJECT).await.unwrap().len(), 4);
    assert_eq!(store.wrap_recipients(&PROJECT, &ENV, 2).await.unwrap(), vec![owner.principal()]);
    assert_eq!(store.record_by_name(&PROJECT, &ENV, &a2.body.name_hmac).await.unwrap(), Some(a2.clone()));
    assert_eq!(store.record_by_name(&PROJECT, &ENV, &a1.body.name_hmac).await.unwrap(), None);
    let mut latest = store.latest_records(&PROJECT, &ENV).await.unwrap();
    latest.sort_unstable_by_key(|r| r.body.secret_id);
    assert_eq!(latest, vec![a2, b2]);
}

pub async fn wraps_filter_by_recipient_and_env<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    let dev = device_keys().public();
    let device_wrap = wrap(&PROJECT, &ENV, 1, Principal::Device(DEVICE), &dev);
    let head = store.log_entries(&PROJECT).await.unwrap().last().unwrap().head().unwrap();
    let entries =
        chain(&owner, &PROJECT, Some(head), vec![EntryBody::ProjectRename { project_name: "renamed".into() }]);
    let commit = Commit {
        rotated: &[],
        rewrapped: None,
        replaced: &[],
        dropped: &[],
        audit: &[],
        access: &[],
        project: &PROJECT,
        expected_seq: 3,
        entries: &entries,
        wraps: std::slice::from_ref(&device_wrap),
        records: &[],
    };
    one(&store, commit).await.unwrap();
    assert_eq!(store.wraps(&PROJECT, &Principal::Device(DEVICE), None).await.unwrap(), vec![device_wrap]);
    assert_eq!(store.wraps(&PROJECT, &owner.principal(), None).await.unwrap().len(), 1);
    let mut recipients = store.wrap_recipients(&PROJECT, &ENV, 1).await.unwrap();
    recipients.sort_unstable();
    assert_eq!(recipients, vec![owner.principal(), Principal::Device(DEVICE)]);
}

pub async fn projects_are_isolated<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    seeded(&store, &owner, &OTHER).await;
    let a = rec(&owner, &PROJECT, 1, 1, None, "A");
    let b = rec(&owner, &OTHER, 1, 1, None, "A");
    write(&store, &PROJECT, 3, core::slice::from_ref(&a)).await.unwrap();
    write(&store, &OTHER, 3, core::slice::from_ref(&b)).await.unwrap();
    assert_eq!(store.latest_records(&PROJECT, &ENV).await.unwrap(), vec![a.clone()]);
    assert_eq!(store.latest_records(&OTHER, &ENV).await.unwrap(), vec![b]);
    assert_eq!(
        write(&store, &PROJECT, 3, core::slice::from_ref(&rec(&owner, &OTHER, 2, 1, None, "B"))).await,
        Err(StoreError::Conflict(Conflict::Version))
    );
    assert_eq!(store.log_entries(&OTHER).await.unwrap().len(), 3);
}

pub async fn concurrent_commits_one_wins<S: Store>(store: S) {
    let owner = Person::new(1);
    store.put_keys(&owner.public()).await.unwrap();
    let (entries, wraps) = new_project(&owner, &PROJECT);
    let create = Commit {
        rotated: &[],
        rewrapped: None,
        replaced: &[],
        dropped: &[],
        audit: &[],
        access: &[],
        project: &PROJECT,
        expected_seq: 0,
        entries: &entries,
        wraps: &wraps,
        records: &[],
    };
    let (a, b) = crate::join(one(&store, create), one(&store, create)).await;
    assert_eq!([a, b].iter().filter(|r| r.is_ok()).count(), 1);
    assert!([a, b].contains(&Err(StoreError::Conflict(Conflict::Head))));
    let head = entries.last().unwrap().head().unwrap();
    let first = chain(&owner, &PROJECT, Some(head), vec![EntryBody::ProjectRename { project_name: "one".into() }]);
    let second = chain(&owner, &PROJECT, Some(head), vec![EntryBody::ProjectRename { project_name: "two".into() }]);
    let c1 = Commit {
        rotated: &[],
        rewrapped: None,
        replaced: &[],
        dropped: &[],
        audit: &[],
        access: &[],
        project: &PROJECT,
        expected_seq: 3,
        entries: &first,
        wraps: &[],
        records: &[],
    };
    let c2 = Commit {
        rotated: &[],
        rewrapped: None,
        replaced: &[],
        dropped: &[],
        audit: &[],
        access: &[],
        project: &PROJECT,
        expected_seq: 3,
        entries: &second,
        wraps: &[],
        records: &[],
    };
    let (a, b) = crate::join(one(&store, c1), one(&store, c2)).await;
    assert_eq!([a, b].iter().filter(|r| r.is_ok()).count(), 1);
    assert!([a, b].contains(&Err(StoreError::Conflict(Conflict::Head))));
    assert_eq!(store.log_entries(&PROJECT).await.unwrap().len(), 4);
}

async fn counted<S: Store>(store: &S, c: Commit<'_>, user: &Id<User>, seen: usize) -> Result<(), StoreError> {
    store.commit(Batch { projects: &[c], projects_seen: &[(*user, seen)], ..Batch::default() }).await
}

/// Two new projects that counted the same projects of the user: one commits.
pub async fn counted_projects_one_wins<S: Store>(store: S) {
    let owner = Person::new(1);
    let jane = profile(1);
    store.put_keys(&owner.public()).await.unwrap();
    store.commit(Batch { new_profile: Some(&jane), ..Batch::default() }).await.unwrap();
    let access = [AccessChange { principal: owner.principal(), visible: true }];
    let ids = [PROJECT, OTHER, Id::from_bytes([12; 16])];
    let made: Vec<_> = ids.iter().map(|p| new_project(&owner, p)).collect();
    let c: Vec<Commit<'_>> = ids
        .iter()
        .zip(&made)
        .map(|(p, (entries, wraps))| Commit { entries, wraps, access: &access, ..Commit::new(p, 0) })
        .collect();
    let guarded = |c, seen| counted(&store, c, &jane.user, seen);
    let (a, b) = crate::join(guarded(c[0], 0), guarded(c[1], 0)).await;
    assert_eq!([a, b].iter().filter(|r| r.is_ok()).count(), 1, "{a:?} {b:?}");
    assert!([a, b].contains(&Err(StoreError::Conflict(Conflict::Projects))));
    assert_eq!(store.projects_for(&owner.principal()).await.unwrap().len(), 1);
    assert_eq!(guarded(c[2], 0).await, Err(StoreError::Conflict(Conflict::Projects)));
    guarded(c[2], 1).await.unwrap();
    assert_eq!(store.projects_for(&owner.principal()).await.unwrap().len(), 2);
}

fn mark(n: u8) -> Used {
    Used { hash: [n; 32], expires: auth_chad_core::UnixTime(1000) }
}

async fn marked<S: Store>(store: &S, n: u8) -> bool {
    store.get::<Used>(&mark(n).key()).await.unwrap().is_some()
}

fn profile(n: u8) -> Profile {
    let person = Person::new(n);
    let email = (n == 1).then(|| "Jane.Doe@example.com".into());
    Profile {
        user: person.id,
        display_name: "Jane Doe".into(),
        fpr: person.public().fingerprint(),
        admin: n == 1,
        email,
    }
}

pub async fn project_index<S: Store>(store: S) {
    let owner = Person::new(1);
    store.put_keys(&owner.public()).await.unwrap();
    let (entries, wraps) = new_project(&owner, &PROJECT);
    let me = [AccessChange { principal: owner.principal(), visible: true }];
    let device = Principal::Device(DEVICE);
    let add = [AccessChange { principal: device, visible: true }];
    let remove = [AccessChange { principal: device, visible: false }];
    one(&store, Commit { access: &me, entries: &entries, wraps: &wraps, ..Commit::new(&PROJECT, 0) }).await.unwrap();
    assert_eq!(store.projects_for(&owner.principal()).await.unwrap(), vec![PROJECT]);
    assert_eq!(store.projects_for(&device).await.unwrap(), vec![]);
    one(&store, Commit { access: &add, ..Commit::new(&PROJECT, 3) }).await.unwrap();
    assert_eq!(store.projects_for(&device).await.unwrap(), vec![PROJECT]);
    one(&store, Commit { access: &remove, ..Commit::new(&PROJECT, 3) }).await.unwrap();
    assert_eq!(store.projects_for(&device).await.unwrap(), vec![]);
    assert_eq!(store.projects_for(&owner.principal()).await.unwrap(), vec![PROJECT]);
}

pub async fn batches_are_atomic<S: Store>(store: S) {
    let owner = Person::new(1);
    store.put_keys(&owner.public()).await.unwrap();
    let (entries, wraps) = new_project(&owner, &PROJECT);
    let create = [Commit { entries: &entries, wraps: &wraps, ..Commit::new(&PROJECT, 0) }];
    let jane = profile(1);
    let flags = [(PROJECT, ENV)];
    let batch = || Batch {
        projects: &create,
        auth: vec![Write::insert(mark(1))],
        new_profile: Some(&jane),
        rotation_flags: &flags,
        ..Batch::default()
    };
    let twice = Batch { auth: vec![Write::insert(mark(1)), Write::insert(mark(1))], ..batch() };
    assert_eq!(store.commit(twice).await, Err(StoreError::Conflict(Conflict::Duplicate)));
    assert_eq!(store.log_entries(&PROJECT).await.unwrap(), vec![], "a refused account change stops the project");
    assert_eq!(store.profile(&jane.user).await.unwrap(), None);
    assert!(!marked(&store, 1).await);

    store.commit(batch()).await.unwrap();
    assert_eq!(store.log_entries(&PROJECT).await.unwrap(), entries);
    assert_eq!(store.profile(&jane.user).await.unwrap(), Some(jane.clone()));
    assert_eq!(store.rotation_required(&PROJECT).await.unwrap(), vec![ENV]);
    assert!(marked(&store, 1).await);

    let stale = Batch { projects: &create, ..Batch::auth(vec![Write::insert(mark(2))]) };
    assert_eq!(store.commit(stale).await, Err(StoreError::Conflict(Conflict::Head)));
    assert!(!marked(&store, 2).await, "a refused project change stops the account");
    let row = store.get::<Used>(&mark(1).key()).await.unwrap().unwrap();
    store.commit(Batch::auth(vec![row.delete()])).await.unwrap();
    assert_eq!(store.commit(Batch::auth(vec![row.delete()])).await, Err(StoreError::Conflict(Conflict::State)));
    store.commit(Batch::auth(vec![Write::insert(mark(3))])).await.unwrap();
    assert_eq!(store.prune_expired(UnixTime(999)).await, Ok(0));
    assert_eq!(store.prune_expired(UnixTime(1000)).await, Ok(1));
    assert!(!marked(&store, 3).await);
}

pub async fn flags_stop_writes_until_a_rotation<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    let r1 = rec(&owner, &PROJECT, 1, 1, None, "A");
    write(&store, &PROJECT, 3, core::slice::from_ref(&r1)).await.unwrap();
    store.commit(Batch { rotation_flags: &[(PROJECT, ENV)], ..Batch::default() }).await.unwrap();
    store.commit(Batch { rotation_flags: &[(PROJECT, ENV)], ..Batch::default() }).await.unwrap();
    let r2 = rec(&owner, &PROJECT, 1, 2, Some(&r1), "A");
    let refused = write(&store, &PROJECT, 3, core::slice::from_ref(&r2)).await;
    assert_eq!(refused, Err(StoreError::Conflict(Conflict::RotationRequired)));
    let head = store.log_entries(&PROJECT).await.unwrap().last().unwrap().head().unwrap();
    let rename = vec![EntryBody::ProjectRename { project_name: "x".into() }];
    let entries = chain(&owner, &PROJECT, Some(head), rename);
    let records = core::slice::from_ref(&r2);
    one(&store, Commit { entries: &entries, records, rotated: &[ENV], ..Commit::new(&PROJECT, 3) }).await.unwrap();
    assert_eq!(store.rotation_required(&PROJECT).await.unwrap(), vec![]);
    let r3 = rec(&owner, &PROJECT, 1, 3, Some(&r2), "A");
    write(&store, &PROJECT, 4, core::slice::from_ref(&r3)).await.unwrap();
}

pub async fn identity_replacement<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    seeded(&store, &owner, &OTHER).await;
    let (jane, bob) = (profile(1), profile(2));
    for p in [&jane, &bob] {
        store.commit(Batch { new_profile: Some(p), ..Batch::default() }).await.unwrap();
    }
    let access = [AccessChange { principal: owner.principal(), visible: true }];
    for id in [PROJECT, OTHER] {
        one(&store, Commit { access: &access, ..Commit::new(&id, 3) }).await.unwrap();
    }
    let new =
        Person { id: owner.id, keys: secrets_core::keys::KeyPair::generate(&mut crate::fixtures::SeqRng(99)).unwrap() };
    let fpr = new.public().fingerprint();
    let mut logs = Vec::new();
    for id in [PROJECT, OTHER] {
        let head = store.log_entries(&id).await.unwrap().last().unwrap().head().unwrap();
        let rename = vec![EntryBody::ProjectRename { project_name: "renamed".into() }];
        let w = wrap(&id, &ENV, 1, owner.principal(), &new.public());
        logs.push((id, chain(&owner, &id, Some(head), rename), w));
    }
    let commits = |seq: u64| {
        logs.iter()
            .map(|(id, entries, w)| Commit {
                entries,
                wraps: core::slice::from_ref(w),
                rewrapped: Some(owner.principal()),
                ..Commit::new(id, seq)
            })
            .collect::<Vec<_>>()
    };
    let batch = |projects| Batch { projects, new_fingerprint: Some((&jane.user, &fpr)), ..Batch::default() };
    let late = commits(9);
    assert_eq!(store.commit(batch(&late)).await, Err(StoreError::Conflict(Conflict::Head)));
    let some = commits(3);
    assert_eq!(store.commit(batch(&some[..1])).await, Err(StoreError::Conflict(Conflict::Projects)));
    assert_eq!(store.log_entries(&PROJECT).await.unwrap().len(), 3, "all or nothing");
    assert_eq!(store.profile(&jane.user).await.unwrap(), Some(jane.clone()));
    store.commit(batch(&some)).await.unwrap();
    for (id, _, w) in &logs {
        assert_eq!(store.log_entries(id).await.unwrap().len(), 4);
        assert_eq!(store.wraps(id, &owner.principal(), None).await.unwrap(), vec![w.clone()]);
    }
    assert_eq!(store.profile(&jane.user).await.unwrap(), Some(Profile { fpr, ..jane }));
    assert_eq!(store.profile(&bob.user).await.unwrap(), Some(bob));
}

pub async fn addresses_change_with_their_key<S: Store>(store: S) {
    let (jane, bob) = (profile(1), profile(2));
    for p in [&jane, &bob] {
        store.commit(Batch { new_profile: Some(p), ..Batch::default() }).await.unwrap();
    }
    let twice = Batch { auth: vec![Write::insert(mark(1)), Write::insert(mark(1))], ..Batch::default() };
    let refused = Batch { new_email: Some((&bob.user, "bob@example.com")), ..twice };
    assert_eq!(store.commit(refused).await, Err(StoreError::Conflict(Conflict::Duplicate)));
    assert_eq!(store.profile(&bob.user).await.unwrap(), Some(bob.clone()), "all or nothing");
    let change = Batch {
        auth: vec![Write::insert(mark(2))],
        new_email: Some((&bob.user, "Bob@example.com")),
        ..Batch::default()
    };
    store.commit(change).await.unwrap();
    assert_eq!(store.profile(&bob.user).await.unwrap(), Some(Profile { email: Some("Bob@example.com".into()), ..bob }));
    assert_eq!(store.profile(&jane.user).await.unwrap(), Some(jane));
    let nobody = Person::new(9).id;
    let missing = Batch { new_email: Some((&nobody, "x@example.com")), ..Batch::default() };
    assert_eq!(store.commit(missing).await, Err(StoreError::Conflict(Conflict::State)));
}

pub async fn profiles_go_with_their_account<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    let (jane, bob) = (profile(1), profile(2));
    for p in [&jane, &bob] {
        store.commit(Batch { new_profile: Some(p), ..Batch::default() }).await.unwrap();
    }
    let shown = [AccessChange { principal: owner.principal(), visible: true }];
    one(&store, Commit { access: &shown, ..Commit::new(&PROJECT, 3) }).await.unwrap();
    let delete = |projects| Batch { projects, delete_profile: Some(&jane.user), ..Batch::default() };
    assert_eq!(store.commit(delete(&[])).await, Err(StoreError::Conflict(Conflict::Projects)), "still a member");
    let failing = Batch { auth: vec![Write::insert(mark(1)), Write::insert(mark(1))], ..delete(&[]) };
    assert!(store.commit(failing).await.is_err());
    assert_eq!(store.profile(&jane.user).await.unwrap(), Some(jane.clone()), "all or nothing");
    let hidden = [AccessChange { principal: owner.principal(), visible: false }];
    let leave = [Commit { access: &hidden, ..Commit::new(&PROJECT, 3) }];
    store.commit(delete(&leave)).await.unwrap();
    assert_eq!(store.profile(&jane.user).await.unwrap(), None);
    assert_eq!(store.profile(&bob.user).await.unwrap(), Some(bob));
    assert_eq!(store.projects_for(&owner.principal()).await.unwrap(), vec![]);
    assert_eq!(store.commit(delete(&[])).await, Err(StoreError::Conflict(Conflict::State)), "deleted already");
}

pub async fn projects_are_deleted_with_their_rows<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    seeded(&store, &owner, &OTHER).await;
    let shown = [AccessChange { principal: owner.principal(), visible: true }];
    let event = AuditEvent {
        time: UnixTime(1),
        actor: Some(owner.principal()),
        device: None,
        ip: None,
        action: AuditAction::ProjectRename,
        project: Some(PROJECT),
        env: None,
        secret: None,
        number: None,
    };
    for id in [PROJECT, OTHER] {
        one(&store, Commit { access: &shown, ..Commit::new(&id, 3) }).await.unwrap();
    }
    store.append_audit(&[event, AuditEvent { project: Some(OTHER), ..event }]).await.unwrap();
    store.commit(Batch { rotation_flags: &[(PROJECT, ENV)], ..Batch::default() }).await.unwrap();
    let r1 = rec(&owner, &PROJECT, 1, 1, None, "A");
    write(&store, &PROJECT, 3, core::slice::from_ref(&r1)).await.ok();
    let stale = Batch { delete_project: Some((&PROJECT, 2)), ..Batch::default() };
    assert_eq!(store.commit(stale).await, Err(StoreError::Conflict(Conflict::Head)), "a change came in between");
    let missing = Batch { delete_project: Some((&Id::from_bytes([77; 16]), 0)), ..Batch::default() };
    assert_eq!(store.commit(missing).await, Err(StoreError::Conflict(Conflict::Head)));
    store.commit(Batch { delete_project: Some((&PROJECT, 3)), ..Batch::default() }).await.unwrap();
    assert_eq!(store.log_entries(&PROJECT).await.unwrap(), vec![]);
    assert_eq!(store.wraps(&PROJECT, &owner.principal(), None).await.unwrap(), vec![]);
    assert_eq!(store.latest_records(&PROJECT, &ENV).await.unwrap(), vec![]);
    assert_eq!(store.rotation_required(&PROJECT).await.unwrap(), vec![]);
    assert_eq!(store.audit(&PROJECT, None, 10).await.unwrap(), vec![]);
    assert_eq!(store.projects_for(&owner.principal()).await.unwrap(), vec![OTHER]);
    assert_eq!(store.log_entries(&OTHER).await.unwrap().len(), 3);
    assert_eq!(store.audit(&OTHER, None, 10).await.unwrap().len(), 1);
}

pub async fn audit_rows<S: Store>(store: S) {
    let owner = Person::new(1);
    let (entries, wraps) = new_project(&owner, &PROJECT);
    let event = |n: u64, ip: Option<std::net::IpAddr>| AuditEvent {
        time: UnixTime(n),
        actor: Some(owner.principal()),
        device: Some(DEVICE),
        ip,
        action: AuditAction::SecretWrite,
        project: Some(PROJECT),
        env: Some(ENV),
        secret: Some(secret(1)),
        number: Some(n),
    };
    let v4 = Some([203, 0, 113, 7].into());
    let v6 = Some(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
    let bare = AuditEvent {
        actor: Some(Principal::Device(DEVICE)),
        device: None,
        env: None,
        secret: None,
        number: None,
        action: AuditAction::ProjectRename,
        ..event(3, None)
    };
    let nobody = AuditEvent { actor: None, ..event(4, None) };
    let rows = |list: Vec<(u64, AuditEvent)>| list.into_iter().map(|(_, e)| e).collect::<Vec<_>>();
    assert_eq!(store.audit(&PROJECT, None, 10).await.unwrap(), vec![]);
    store.append_audit(&[]).await.unwrap();

    let first = [event(1, v4)];
    let commit = Commit { entries: &entries, wraps: &wraps, audit: &first, ..Commit::new(&PROJECT, 0) };
    one(&store, commit).await.unwrap();
    assert_eq!(one(&store, commit).await, Err(StoreError::Conflict(Conflict::Head)));
    assert_eq!(rows(store.audit(&PROJECT, None, 10).await.unwrap()), first, "a failed commit leaves no row");
    let bad = rec(&owner, &PROJECT, 1, 2, None, "A");
    let late = Commit { records: core::slice::from_ref(&bad), audit: &first, ..Commit::new(&PROJECT, 3) };
    assert_eq!(one(&store, late).await, Err(StoreError::Conflict(Conflict::Version)));
    let elsewhere = AuditEvent { project: Some(OTHER), ..event(9, None) };
    let nowhere = AuditEvent { project: None, ..event(9, None) };
    store.append_audit(&[event(2, v6), elsewhere, nowhere, bare, nobody]).await.unwrap();
    let all = store.audit(&PROJECT, None, 10).await.unwrap();
    assert_eq!(rows(all.clone()), vec![nobody, bare, event(2, v6), event(1, v4)], "newest first");
    assert!(all.windows(2).all(|w| w[0].0 > w[1].0));
    assert_eq!(rows(store.audit(&OTHER, None, 10).await.unwrap()), vec![elsewhere]);

    let page = store.audit(&PROJECT, None, 3).await.unwrap();
    assert_eq!(page, all[..3]);
    assert_eq!(store.audit(&PROJECT, Some(page[2].0), 3).await.unwrap(), all[3..]);
    assert_eq!(store.audit(&PROJECT, Some(all[3].0), 3).await.unwrap(), vec![]);
    assert_eq!(store.audit(&PROJECT, Some(u64::MAX), 10).await.unwrap(), all);

    store.prune_audit(UnixTime(1), UnixTime(2)).await.unwrap();
    let left = rows(store.audit(&PROJECT, None, 10).await.unwrap());
    assert_eq!(left, vec![nobody, bare, event(2, v6), event(1, None)], "only the old address goes");
    store.prune_audit(UnixTime(3), UnixTime(3)).await.unwrap();
    assert_eq!(rows(store.audit(&PROJECT, None, 10).await.unwrap()), vec![nobody, bare]);
    assert_eq!(rows(store.audit(&OTHER, None, 10).await.unwrap()), vec![elsewhere]);
    store.prune_audit(UnixTime(100), UnixTime(100)).await.unwrap();
    store.append_audit(&[event(200, None)]).await.unwrap();
    let again = store.audit(&PROJECT, None, 10).await.unwrap();
    assert!(again.len() == 1 && again[0].0 > all[0].0, "IDs are never reused");
}

#[macro_export]
macro_rules! conformance {
    ($make:expr, $block_on:path) => {
        $crate::conformance!(@each $make, $block_on;
            empty_store,
            keys_round_trip,
            keys_gain_an_xwing_key_once,
            wraps_keep_their_suite,
            x25519_wraps_are_replaced_in_place,
            past_recipients_lose_their_wraps,
            every_project_is_listed,
            commit_and_read_back,
            stale_head_conflicts,
            failed_commit_changes_nothing,
            records_versions_and_names,
            version_rules,
            name_conflict_names_the_existing_secret,
            rotation_commit_moves_every_secret,
            wraps_filter_by_recipient_and_env,
            projects_are_isolated,
            concurrent_commits_one_wins,
            counted_projects_one_wins,
            project_index,
            batches_are_atomic,
            flags_stop_writes_until_a_rotation,
            identity_replacement,
            addresses_change_with_their_key,
            profiles_go_with_their_account,
            projects_are_deleted_with_their_rows,
            audit_rows
        );
    };
    (@each $make:expr, $block_on:path; $($name:ident),*) => {
        $(
            #[test]
            fn $name() {
                $block_on(async { $crate::conformance::$name($make).await });
            }
        )*
    };
}
