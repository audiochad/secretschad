use secrets_core::id::{Id, Project};
use secrets_core::log::{EntryBody, RotateReason};
use secrets_core::ports::UnixTime;
use secrets_core::record::{Record, Writer};
use secrets_core::wrap::Sealed;
use secrets_server_app::{
    AccessChange, AccessToken, AuditAction, AuditEvent, AuditScope, Code, Commit, Conflict, DeviceOwner, DeviceRecord,
    DeviceRequest, IdentityReplacement, InviteRecord, MachineApproval, NewUser, PasskeyRecord, Principal,
    RequestStatus, Scope, Session, Store, StoreError, UserRecord,
};

use crate::fixtures::{
    DEVICE, ENV, ENV2, PROJECT, Person, RecordSpec, chain, commitment, device_keys, new_project, record, secret, wrap,
};

const OTHER: Id<Project> = Id::from_bytes([11; 16]);

async fn seeded<S: Store>(store: &S, owner: &Person, project: &Id<Project>) {
    store.put_keys(&owner.public()).await.unwrap();
    let (entries, wraps) = new_project(owner, project);
    let commit = Commit {
        rotated: &[],
        rewrapped: None,
        audit: &[],
        access: &[],
        approval: None,
        project,
        expected_seq: 0,
        entries: &entries,
        wraps: &wraps,
        records: &[],
    };
    store.commit(commit).await.unwrap();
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
    store
        .commit(Commit {
            rotated: &[],
            rewrapped: None,
            audit: &[],
            access: &[],
            approval: None,
            project,
            expected_seq: seq,
            entries: &[],
            wraps: &[],
            records,
        })
        .await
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
        audit: &[],
        access: &[],
        approval: None,
        project: &PROJECT,
        expected_seq: 0,
        entries: &entries,
        wraps: &wraps,
        records: &[],
    };
    assert_eq!(store.commit(again).await, Err(StoreError::Conflict(Conflict::Head)));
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
        audit: &[],
        access: &[],
        approval: None,
        project: &PROJECT,
        expected_seq: 3,
        entries: &entries,
        wraps: &[dup],
        records: core::slice::from_ref(&r),
    };
    assert_eq!(store.commit(commit).await, Err(StoreError::Conflict(Conflict::Duplicate)));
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
        audit: &[],
        access: &[],
        approval: None,
        project: &PROJECT,
        expected_seq: 3,
        entries: &entries,
        wraps: &wraps,
        records: &[a2.clone(), b2.clone()],
    };
    store.commit(commit).await.unwrap();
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
        audit: &[],
        access: &[],
        approval: None,
        project: &PROJECT,
        expected_seq: 3,
        entries: &entries,
        wraps: &[device_wrap],
        records: &[],
    };
    store.commit(commit).await.unwrap();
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
        audit: &[],
        access: &[],
        approval: None,
        project: &PROJECT,
        expected_seq: 0,
        entries: &entries,
        wraps: &wraps,
        records: &[],
    };
    let (a, b) = crate::join(store.commit(create), store.commit(create)).await;
    assert_eq!([a, b].iter().filter(|r| r.is_ok()).count(), 1);
    assert!([a, b].contains(&Err(StoreError::Conflict(Conflict::Head))));
    let head = entries.last().unwrap().head().unwrap();
    let first = chain(&owner, &PROJECT, Some(head), vec![EntryBody::ProjectRename { project_name: "one".into() }]);
    let second = chain(&owner, &PROJECT, Some(head), vec![EntryBody::ProjectRename { project_name: "two".into() }]);
    let c1 = Commit {
        rotated: &[],
        rewrapped: None,
        audit: &[],
        access: &[],
        approval: None,
        project: &PROJECT,
        expected_seq: 3,
        entries: &first,
        wraps: &[],
        records: &[],
    };
    let c2 = Commit {
        rotated: &[],
        rewrapped: None,
        audit: &[],
        access: &[],
        approval: None,
        project: &PROJECT,
        expected_seq: 3,
        entries: &second,
        wraps: &[],
        records: &[],
    };
    let (a, b) = crate::join(store.commit(c1), store.commit(c2)).await;
    assert_eq!([a, b].iter().filter(|r| r.is_ok()).count(), 1);
    assert!([a, b].contains(&Err(StoreError::Conflict(Conflict::Head))));
    assert_eq!(store.log_entries(&PROJECT).await.unwrap().len(), 4);
}

pub async fn access_tokens<S: Store>(store: S) {
    let token = AccessToken {
        principal: Principal::Device(DEVICE),
        device: Some(DEVICE),
        session: None,
        jkt: [7; 32],
        expires: UnixTime(1_800_000_000),
    };
    let user_token =
        AccessToken { principal: Person::new(1).principal(), device: None, session: Some([9; 16]), ..token };
    assert_eq!(store.access_token(&[1; 32]).await.unwrap(), None);
    store.put_access_token(&[1; 32], &token).await.unwrap();
    store.put_access_token(&[2; 32], &user_token).await.unwrap();
    assert_eq!(store.access_token(&[1; 32]).await.unwrap(), Some(token));
    assert_eq!(store.access_token(&[2; 32]).await.unwrap(), Some(user_token));
    assert_eq!(store.put_access_token(&[1; 32], &user_token).await, Err(StoreError::Conflict(Conflict::Duplicate)));
    assert_eq!(store.access_token(&[1; 32]).await.unwrap(), Some(token));
}

fn device_request(n: u8) -> DeviceRequest {
    DeviceRequest {
        device_id: secrets_core::id::Id::from_bytes([n; 16]),
        scope: Scope::User,
        name: "laptop".into(),
        fpr: device_keys().public().fingerprint(),
        client_info: "secrets-chad/0.1.0 linux-x86_64".into(),
        created: 100,
        expires: 700,
    }
}

fn device_record(request: &DeviceRequest, owner: DeviceOwner) -> DeviceRecord {
    DeviceRecord {
        id: request.device_id,
        owner,
        name: request.name.clone(),
        fpr: request.fpr,
        created: UnixTime(200),
        revoked: false,
    }
}

pub async fn device_requests<S: Store>(store: S) {
    let owner = Person::new(1);
    let (a, b) = (device_request(40), device_request(41));
    store.create_device_request(&[1; 32], &[2; 32], &a).await.unwrap();
    assert_eq!(
        store.create_device_request(&[1; 32], &[3; 32], &b).await,
        Err(StoreError::Conflict(Conflict::Duplicate))
    );
    assert_eq!(
        store.create_device_request(&[4; 32], &[2; 32], &b).await,
        Err(StoreError::Conflict(Conflict::Duplicate))
    );
    let by_device = store.device_request(Code::Device(&[1; 32])).await.unwrap().unwrap();
    assert_eq!(
        (by_device.request.clone(), by_device.status, by_device.last_poll),
        (a.clone(), RequestStatus::Pending, None)
    );
    assert_eq!(store.device_request(Code::User(&[2; 32])).await.unwrap(), Some(by_device));
    assert_eq!(store.device_request(Code::User(&[1; 32])).await.unwrap(), None);
    store.record_poll(&[1; 32], UnixTime(150)).await.unwrap();
    assert_eq!(store.device_request(Code::Device(&[1; 32])).await.unwrap().unwrap().last_poll, Some(UnixTime(150)));
    assert!(!store.redeem_device_request(&[1; 32], &[]).await.unwrap());
    store.deny_device_request(&[2; 32], &[]).await.unwrap();
    assert_eq!(store.device_request(Code::Device(&[1; 32])).await.unwrap().unwrap().status, RequestStatus::Denied);
    assert_eq!(store.deny_device_request(&[2; 32], &[]).await, Err(StoreError::Conflict(Conflict::State)));
    let envelope = Sealed { enc: [5; 32], ciphertext: [6; 64], tag: [7; 16] };
    let denied = device_record(&a, DeviceOwner::User(owner.id));
    assert_eq!(
        store.approve_user_device(&[2; 32], &denied, &envelope, &[]).await,
        Err(StoreError::Conflict(Conflict::State))
    );
    assert_eq!(store.device(&a.device_id).await.unwrap(), None);

    store.create_device_request(&[8; 32], &[9; 32], &b).await.unwrap();
    let device = device_record(&b, DeviceOwner::User(owner.id));
    store.approve_user_device(&[9; 32], &device, &envelope, &[]).await.unwrap();
    assert_eq!(
        store.device_request(Code::Device(&[8; 32])).await.unwrap().unwrap().status,
        RequestStatus::Approved(owner.id)
    );
    assert_eq!(store.device(&b.device_id).await.unwrap(), Some(device.clone()));
    assert_eq!(store.identity_envelope(&b.device_id).await.unwrap(), Some(envelope));
    assert_eq!(
        store.approve_user_device(&[9; 32], &device, &envelope, &[]).await,
        Err(StoreError::Conflict(Conflict::State))
    );
    assert!(store.redeem_device_request(&[8; 32], &[]).await.unwrap());
    assert!(!store.redeem_device_request(&[8; 32], &[]).await.unwrap());
    assert_eq!(store.device_request(Code::Device(&[8; 32])).await.unwrap().unwrap().status, RequestStatus::Redeemed);
}

pub async fn machine_approval_and_project_index<S: Store>(store: S) {
    let owner = Person::new(1);
    store.put_keys(&owner.public()).await.unwrap();
    let (entries, wraps) = new_project(&owner, &PROJECT);
    let me = [AccessChange { principal: owner.principal(), visible: true }];
    let create = Commit {
        rotated: &[],
        rewrapped: None,
        audit: &[],
        access: &me,
        approval: None,
        project: &PROJECT,
        expected_seq: 0,
        entries: &entries,
        wraps: &wraps,
        records: &[],
    };
    store.commit(create).await.unwrap();
    assert_eq!(store.projects_for(&owner.principal()).await.unwrap(), vec![PROJECT]);
    assert_eq!(store.projects_for(&Principal::Device(DEVICE)).await.unwrap(), vec![]);

    let mut request = device_request(30);
    request.device_id = DEVICE;
    store.create_device_request(&[1; 32], &[2; 32], &request).await.unwrap();
    let device = device_record(&request, DeviceOwner::Machine(owner.id));
    let head = entries.last().unwrap().head().unwrap();
    let grant = chain(&owner, &PROJECT, Some(head), vec![EntryBody::ProjectRename { project_name: "granted".into() }]);
    let add = [AccessChange { principal: Principal::Device(DEVICE), visible: true }];
    let approval = MachineApproval { user_code: &[2; 32], device: &device };
    let commit = Commit {
        rotated: &[],
        rewrapped: None,
        audit: &[],
        access: &add,
        approval: Some(approval),
        project: &PROJECT,
        expected_seq: 3,
        entries: &grant,
        wraps: &[],
        records: &[],
    };
    store.commit(commit).await.unwrap();
    assert_eq!(store.device(&DEVICE).await.unwrap(), Some(device.clone()));
    assert_eq!(
        store.device_request(Code::User(&[2; 32])).await.unwrap().unwrap().status,
        RequestStatus::Approved(owner.id)
    );
    assert_eq!(store.projects_for(&Principal::Device(DEVICE)).await.unwrap(), vec![PROJECT]);

    let head = grant.last().unwrap().head().unwrap();
    let again = chain(&owner, &PROJECT, Some(head), vec![EntryBody::ProjectRename { project_name: "again".into() }]);
    let commit = Commit {
        rotated: &[],
        rewrapped: None,
        audit: &[],
        access: &[],
        approval: Some(approval),
        project: &PROJECT,
        expected_seq: 4,
        entries: &again,
        wraps: &[],
        records: &[],
    };
    assert!(store.commit(commit).await.is_err());
    assert_eq!(store.log_entries(&PROJECT).await.unwrap().len(), 4);

    let remove = [AccessChange { principal: Principal::Device(DEVICE), visible: false }];
    let commit = Commit {
        rotated: &[],
        rewrapped: None,
        audit: &[],
        access: &remove,
        approval: None,
        project: &PROJECT,
        expected_seq: 4,
        entries: &again,
        wraps: &[],
        records: &[],
    };
    store.commit(commit).await.unwrap();
    assert_eq!(store.projects_for(&Principal::Device(DEVICE)).await.unwrap(), vec![]);
    assert_eq!(store.projects_for(&owner.principal()).await.unwrap(), vec![PROJECT]);
}

fn envelope(n: u8) -> secrets_core::envelope::IdentityEnvelope {
    secrets_core::envelope::IdentityEnvelope { salt: [n; 32], nonce: [n; 24], ciphertext: [n; 64], tag: [n; 16] }
}

fn user_record(n: u8, handle: &str) -> UserRecord {
    UserRecord {
        id: secrets_core::id::Id::from_bytes([n; 16]),
        handle: handle.into(),
        display_name: "Jane Doe".into(),
        fpr: Person::new(n).public().fingerprint(),
        created: UnixTime(100),
        disabled: false,
        admin: false,
    }
}

fn passkey(user: &UserRecord, cred: &[u8]) -> PasskeyRecord {
    PasskeyRecord {
        credential_id: cred.to_vec(),
        user: user.id,
        public_key: vec![1, 2, 3],
        sign_count: 0,
        envelope: envelope(5),
        created: UnixTime(100),
    }
}

const fn invite(n: u8) -> InviteRecord {
    InviteRecord { hash: [n; 32], admin: false, expires: UnixTime(1000) }
}

pub async fn invites<S: Store>(store: S) {
    let jane = UserRecord { admin: true, ..user_record(1, "jane") };
    let event = |n: u64, action| AuditEvent {
        time: UnixTime(n),
        actor: Some(jane_principal(&jane)),
        device: None,
        ip: None,
        action,
        project: None,
        env: None,
        secret: None,
        number: None,
        target: None,
    };
    let (created, cancelled) = (event(1, AuditAction::InviteCreate), event(2, AuditAction::InviteCancel));
    let admin = InviteRecord { admin: true, ..invite(3) };
    let late = InviteRecord { expires: UnixTime(2000), ..invite(1) };
    store.create_invite(&late, &[]).await.unwrap();
    store.create_invite(&admin, &[]).await.unwrap();
    store.create_invite(&invite(2), &[created]).await.unwrap();
    let again = store.create_invite(&admin, &[cancelled]).await;
    assert_eq!(again, Err(StoreError::Conflict(Conflict::Duplicate)));
    assert_eq!(store.invite(&[3; 32]).await.unwrap(), Some(admin));
    assert_eq!(store.invites(UnixTime(999)).await.unwrap(), vec![invite(2), admin, late]);
    assert_eq!(store.invites(UnixTime(1000)).await.unwrap(), vec![late]);
    assert_eq!(store.invites(UnixTime(2000)).await.unwrap(), vec![]);
    store.delete_invite(&[2; 32], &[cancelled]).await.unwrap();
    let gone = store.delete_invite(&[2; 32], &[created]).await;
    assert_eq!(gone, Err(StoreError::Conflict(Conflict::State)));
    assert_eq!(store.invites(UnixTime(0)).await.unwrap(), vec![admin, late]);
    let rows = store.audit(AuditScope::Account(jane.id), None, 50).await.unwrap();
    assert_eq!(rows.into_iter().map(|(_, e)| e).collect::<Vec<_>>(), vec![cancelled, created]);

    let key = passkey(&jane, b"cred-a");
    let new = NewUser { user: &jane, passkey: &key, recovery: &envelope(6), invite: &[3; 32], audit: &[] };
    store.create_user(new).await.unwrap();
    assert_eq!(store.user(&jane.id).await.unwrap(), Some(jane.clone()));
    assert_eq!(store.user_by_handle("jane").await.unwrap(), Some(jane));
}

pub async fn accounts<S: Store>(store: S) {
    store.create_invite(&invite(1), &[]).await.unwrap();
    store.create_invite(&invite(2), &[]).await.unwrap();
    assert_eq!(store.create_invite(&invite(1), &[]).await, Err(StoreError::Conflict(Conflict::Duplicate)));
    assert_eq!(store.invite(&[1; 32]).await.unwrap(), Some(invite(1)));
    assert_eq!(store.invite(&[9; 32]).await.unwrap(), None);
    let jane = user_record(1, "jane");
    let key_a = passkey(&jane, b"cred-a");
    let new = NewUser { user: &jane, passkey: &key_a, recovery: &envelope(6), invite: &[1; 32], audit: &[] };
    store.create_user(new).await.unwrap();
    assert_eq!(store.invite(&[1; 32]).await.unwrap(), None);
    assert_eq!(store.create_user(new).await, Err(StoreError::Conflict(Conflict::State)));
    let clash = user_record(2, "jane");
    let key_c = passkey(&clash, b"cred-c");
    let dup = NewUser { user: &clash, passkey: &key_c, recovery: &envelope(6), invite: &[2; 32], audit: &[] };
    assert_eq!(store.create_user(dup).await, Err(StoreError::Conflict(Conflict::Duplicate)));
    assert_eq!(store.invite(&[2; 32]).await.unwrap(), Some(invite(2)));
    assert_eq!(store.user(&jane.id).await.unwrap(), Some(jane.clone()));
    assert_eq!(store.user_by_handle("jane").await.unwrap(), Some(jane.clone()));
    assert_eq!(store.user_by_handle("nobody").await.unwrap(), None);
    assert_eq!(store.passkey(b"cred-a").await.unwrap(), Some(key_a.clone()));
    store.set_sign_count(b"cred-a", 7).await.unwrap();
    assert_eq!(store.passkey(b"cred-a").await.unwrap().unwrap().sign_count, 7);
    assert_eq!(store.remove_passkey(&jane.id, b"cred-a", &[]).await, Err(StoreError::Conflict(Conflict::State)));
    let key_b = passkey(&jane, b"cred-b");
    store.add_passkey(&key_b, &[]).await.unwrap();
    assert_eq!(store.add_passkey(&key_b, &[]).await, Err(StoreError::Conflict(Conflict::Duplicate)));
    assert_eq!(store.passkeys(&jane.id).await.unwrap().len(), 2);
    store.remove_passkey(&jane.id, b"cred-a", &[]).await.unwrap();
    assert_eq!(store.passkeys(&jane.id).await.unwrap(), vec![key_b]);
    assert_eq!(store.recovery_envelope(&jane.id).await.unwrap(), Some(envelope(6)));
    store.set_recovery_envelope(&jane.id, &envelope(8), &[]).await.unwrap();
    assert_eq!(store.recovery_envelope(&jane.id).await.unwrap(), Some(envelope(8)));

    let session = Session { id: [3; 16], user: jane.id, jkt: [4; 32], created: UnixTime(100), renewed: UnixTime(100) };
    store.create_session(&session, &[]).await.unwrap();
    assert_eq!(store.session(&[3; 16]).await.unwrap(), Some(session));
    store.renew_session(&[3; 16], UnixTime(150)).await.unwrap();
    assert_eq!(store.session(&[3; 16]).await.unwrap().unwrap().renewed, UnixTime(150));
    let token = AccessToken {
        principal: jane_principal(&jane),
        device: None,
        session: Some([3; 16]),
        jkt: [4; 32],
        expires: UnixTime(999),
    };
    store.put_access_token(&[5; 32], &token).await.unwrap();
    store.delete_session(&[3; 16]).await.unwrap();
    assert_eq!(store.session(&[3; 16]).await.unwrap(), None);
    assert_eq!(store.access_token(&[5; 32]).await.unwrap(), None);
}

const fn jane_principal(user: &UserRecord) -> Principal {
    Principal::User(user.id)
}

pub async fn revocation<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    let r1 = rec(&owner, &PROJECT, 1, 1, None, "A");
    write(&store, &PROJECT, 3, core::slice::from_ref(&r1)).await.unwrap();
    let (a, b) = (device_request(40), device_request(41));
    let envelope = Sealed { enc: [5; 32], ciphertext: [6; 64], tag: [7; 16] };
    for (n, request) in [(1u8, &a), (2, &b)] {
        store.create_device_request(&[n; 32], &[n + 10; 32], request).await.unwrap();
        let device = device_record(request, DeviceOwner::User(owner.id));
        store.approve_user_device(&[n + 10; 32], &device, &envelope, &[]).await.unwrap();
        let token = AccessToken {
            principal: owner.principal(),
            device: Some(request.device_id),
            session: None,
            jkt: [7; 32],
            expires: UnixTime(1_800_000_000),
        };
        store.put_access_token(&[n + 20; 32], &token).await.unwrap();
    }
    let ids = |list: Vec<DeviceRecord>| list.iter().map(|d| (d.id, d.revoked)).collect::<Vec<_>>();
    assert_eq!(ids(store.user_devices(&owner.id).await.unwrap()), vec![(a.device_id, false), (b.device_id, false)]);
    assert_eq!(ids(store.user_devices(&Person::new(2).id).await.unwrap()), vec![]);
    assert_eq!(store.rotation_required(&PROJECT).await.unwrap(), vec![]);

    store.revoke_device(&a.device_id, &[(PROJECT, ENV)], &[]).await.unwrap();
    assert_eq!(store.revoke_device(&a.device_id, &[], &[]).await, Err(StoreError::Conflict(Conflict::State)));
    assert_eq!(store.revoke_device(&DEVICE, &[], &[]).await, Err(StoreError::Conflict(Conflict::State)));
    assert_eq!(ids(store.user_devices(&owner.id).await.unwrap()), vec![(a.device_id, true), (b.device_id, false)]);
    assert!(store.device(&a.device_id).await.unwrap().unwrap().revoked);
    assert_eq!(store.access_token(&[21; 32]).await.unwrap(), None);
    assert!(store.access_token(&[22; 32]).await.unwrap().is_some());
    assert_eq!(store.identity_envelope(&a.device_id).await.unwrap(), None);
    assert_eq!(store.identity_envelope(&b.device_id).await.unwrap(), Some(envelope));
    assert_eq!(store.rotation_required(&PROJECT).await.unwrap(), vec![ENV]);
    assert_eq!(store.rotation_required(&OTHER).await.unwrap(), vec![]);

    let r2 = rec(&owner, &PROJECT, 1, 2, Some(&r1), "A");
    let blocked = write(&store, &PROJECT, 3, core::slice::from_ref(&r2)).await;
    assert_eq!(blocked, Err(StoreError::Conflict(Conflict::RotationRequired)));
    assert_eq!(store.record_versions(&PROJECT, &ENV, &secret(1)).await.unwrap().len(), 1);
    store.revoke_device(&b.device_id, &[(PROJECT, ENV)], &[]).await.unwrap();
    let head = store.log_entries(&PROJECT).await.unwrap().last().unwrap().head().unwrap();
    let entries = chain(&owner, &PROJECT, Some(head), vec![EntryBody::ProjectRename { project_name: "x".into() }]);
    let other_env = Commit { entries: &entries, rotated: &[ENV2], ..Commit::new(&PROJECT, 3) };
    store.commit(other_env).await.unwrap();
    assert_eq!(store.rotation_required(&PROJECT).await.unwrap(), vec![ENV]);
    let head = entries.last().unwrap().head().unwrap();
    let entries = chain(&owner, &PROJECT, Some(head), vec![EntryBody::ProjectRename { project_name: "y".into() }]);
    let rotated =
        Commit { entries: &entries, records: core::slice::from_ref(&r2), rotated: &[ENV], ..Commit::new(&PROJECT, 4) };
    store.commit(rotated).await.unwrap();
    assert_eq!(store.rotation_required(&PROJECT).await.unwrap(), vec![]);
    let r3 = rec(&owner, &PROJECT, 1, 3, Some(&r2), "A");
    write(&store, &PROJECT, 5, core::slice::from_ref(&r3)).await.unwrap();
}

pub async fn identity_replacement<S: Store>(store: S) {
    let owner = Person::new(1);
    seeded(&store, &owner, &PROJECT).await;
    seeded(&store, &owner, &OTHER).await;
    let (jane, bob) = (user_record(1, "jane"), user_record(2, "bob"));
    let (key_a, key_b) = (passkey(&jane, b"cred-a"), passkey(&jane, b"cred-b"));
    let key_bob = passkey(&bob, b"cred-bob");
    for (n, user, key) in [(1, &jane, &key_a), (2, &bob, &key_bob)] {
        store.create_invite(&invite(n), &[]).await.unwrap();
        store
            .create_user(NewUser { user, passkey: key, recovery: &envelope(6), invite: &[n; 32], audit: &[] })
            .await
            .unwrap();
    }
    store.add_passkey(&key_b, &[]).await.unwrap();
    for (n, user) in [(3u8, &jane), (4, &jane), (5, &bob)] {
        let session = Session { id: [n; 16], user: user.id, jkt: [4; 32], created: UnixTime(1), renewed: UnixTime(1) };
        store.create_session(&session, &[]).await.unwrap();
        let principal = jane_principal(user);
        let token = AccessToken { principal, device: None, session: Some([n; 16]), jkt: [4; 32], expires: UnixTime(9) };
        store.put_access_token(&[n; 32], &token).await.unwrap();
    }
    let request = device_request(40);
    store.create_device_request(&[1; 32], &[2; 32], &request).await.unwrap();
    let sealed = Sealed { enc: [5; 32], ciphertext: [6; 64], tag: [7; 16] };
    store
        .approve_user_device(&[2; 32], &device_record(&request, DeviceOwner::User(jane.id)), &sealed, &[])
        .await
        .unwrap();

    for id in [PROJECT, OTHER] {
        let access = [AccessChange { principal: owner.principal(), visible: true }];
        let rename = EntryBody::ProjectRename { project_name: "seen".into() };
        let head = store.log_entries(&id).await.unwrap().last().unwrap().head().unwrap();
        let entries = chain(&owner, &id, Some(head), vec![rename]);
        store.commit(Commit { entries: &entries, access: &access, ..Commit::new(&id, 3) }).await.unwrap();
    }
    let new = Person { id: owner.id, keys: secrets_core::keys::KeyPair::generate(&mut crate::fixtures::SeqRng(99)) };
    let mut logs = Vec::new();
    for id in [PROJECT, OTHER] {
        let head = store.log_entries(&id).await.unwrap().last().unwrap().head().unwrap();
        let rename = EntryBody::ProjectRename { project_name: "renamed".into() };
        logs.push((
            id,
            chain(&owner, &id, Some(head), vec![rename]),
            wrap(&id, &ENV, 1, owner.principal(), &new.public()),
        ));
    }
    let fpr = new.public().fingerprint();
    let replacement = IdentityReplacement {
        user: &jane.id,
        fpr: &fpr,
        credential_id: b"cred-a",
        sign_count: 12,
        envelope: &envelope(20),
        recovery: &envelope(21),
        keep_session: &[3; 16],
        audit: &[],
    };
    let commits = |second_head| {
        let heads = [4, second_head];
        logs.iter()
            .zip(heads)
            .map(|((id, entries, w), head)| Commit {
                entries,
                wraps: core::slice::from_ref(w),
                rewrapped: Some(owner.principal()),
                ..Commit::new(id, head)
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(store.replace_identity(&commits(9), replacement).await, Err(StoreError::Conflict(Conflict::Head)));
    let wrong = IdentityReplacement { credential_id: b"cred-bob", ..replacement };
    assert_eq!(store.replace_identity(&commits(4), wrong).await, Err(StoreError::Conflict(Conflict::State)));
    let some = commits(4);
    let missing = store.replace_identity(&some[..1], replacement).await;
    assert_eq!(missing, Err(StoreError::Conflict(Conflict::Projects)));
    assert_eq!(store.log_entries(&PROJECT).await.unwrap().len(), 4, "all or nothing");
    assert_eq!(store.user(&jane.id).await.unwrap().unwrap().fpr, jane.fpr);
    assert_eq!(store.passkeys(&jane.id).await.unwrap().len(), 2);

    store.replace_identity(&commits(4), replacement).await.unwrap();
    for (id, _, w) in &logs {
        assert_eq!(store.log_entries(id).await.unwrap().len(), 5);
        assert_eq!(store.wraps(id, &owner.principal(), None).await.unwrap(), vec![*w]);
    }
    assert_eq!(store.user(&jane.id).await.unwrap(), Some(UserRecord { fpr, ..jane.clone() }));
    assert_eq!(store.recovery_envelope(&jane.id).await.unwrap(), Some(envelope(21)));
    let kept = PasskeyRecord { envelope: envelope(20), sign_count: 12, ..key_a };
    assert_eq!(store.passkeys(&jane.id).await.unwrap(), vec![kept]);
    assert!(store.session(&[3; 16]).await.unwrap().is_some() && store.access_token(&[3; 32]).await.unwrap().is_some());
    assert!(store.session(&[4; 16]).await.unwrap().is_none() && store.access_token(&[4; 32]).await.unwrap().is_none());
    assert!(store.device(&request.device_id).await.unwrap().unwrap().revoked);
    assert_eq!(store.identity_envelope(&request.device_id).await.unwrap(), None);
    assert_eq!(store.user(&bob.id).await.unwrap(), Some(bob.clone()));
    assert_eq!(store.passkeys(&bob.id).await.unwrap(), vec![key_bob]);
    assert!(store.session(&[5; 16]).await.unwrap().is_some() && store.access_token(&[5; 32]).await.unwrap().is_some());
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
        target: None,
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
    assert_eq!(store.audit(AuditScope::Project(PROJECT), None, 10).await.unwrap(), vec![]);
    store.append_audit(&[]).await.unwrap();

    let first = [event(1, v4)];
    let commit = Commit { entries: &entries, wraps: &wraps, audit: &first, ..Commit::new(&PROJECT, 0) };
    store.commit(commit).await.unwrap();
    assert_eq!(store.commit(commit).await, Err(StoreError::Conflict(Conflict::Head)));
    assert_eq!(
        rows(store.audit(AuditScope::Project(PROJECT), None, 10).await.unwrap()),
        first,
        "a failed commit leaves no row"
    );
    let bad = rec(&owner, &PROJECT, 1, 2, None, "A");
    let late = Commit { records: core::slice::from_ref(&bad), audit: &first, ..Commit::new(&PROJECT, 3) };
    assert_eq!(store.commit(late).await, Err(StoreError::Conflict(Conflict::Version)));
    let elsewhere = AuditEvent { project: Some(OTHER), ..event(9, None) };
    let nowhere = AuditEvent { project: None, ..event(9, None) };
    store.append_audit(&[event(2, v6), elsewhere, nowhere, bare, nobody]).await.unwrap();
    let all = store.audit(AuditScope::Project(PROJECT), None, 10).await.unwrap();
    assert_eq!(rows(all.clone()), vec![nobody, bare, event(2, v6), event(1, v4)], "newest first");
    assert!(all.windows(2).all(|w| w[0].0 > w[1].0));
    assert_eq!(rows(store.audit(AuditScope::Project(OTHER), None, 10).await.unwrap()), vec![elsewhere]);

    let page = store.audit(AuditScope::Project(PROJECT), None, 3).await.unwrap();
    assert_eq!(page, all[..3]);
    assert_eq!(store.audit(AuditScope::Project(PROJECT), Some(page[2].0), 3).await.unwrap(), all[3..]);
    assert_eq!(store.audit(AuditScope::Project(PROJECT), Some(all[3].0), 3).await.unwrap(), vec![]);
    assert_eq!(store.audit(AuditScope::Project(PROJECT), Some(u64::MAX), 10).await.unwrap(), all);

    store.prune_audit(UnixTime(1), UnixTime(2)).await.unwrap();
    let left = rows(store.audit(AuditScope::Project(PROJECT), None, 10).await.unwrap());
    assert_eq!(left, vec![nobody, bare, event(2, v6), event(1, None)], "only the old address goes");
    store.prune_audit(UnixTime(3), UnixTime(3)).await.unwrap();
    assert_eq!(rows(store.audit(AuditScope::Project(PROJECT), None, 10).await.unwrap()), vec![nobody, bare]);
    assert_eq!(rows(store.audit(AuditScope::Project(OTHER), None, 10).await.unwrap()), vec![elsewhere]);
    store.prune_audit(UnixTime(100), UnixTime(100)).await.unwrap();
    store.append_audit(&[event(200, None)]).await.unwrap();
    let again = store.audit(AuditScope::Project(PROJECT), None, 10).await.unwrap();
    assert!(again.len() == 1 && again[0].0 > all[0].0, "IDs are never reused");
}

pub async fn account_audit_rows<S: Store>(store: S) {
    let (jane, bob) = (user_record(1, "jane"), user_record(2, "bob"));
    let row = |n: u64, user: &UserRecord, action| AuditEvent {
        time: UnixTime(n),
        actor: Some(jane_principal(user)),
        device: None,
        ip: Some([203, 0, 113, 7].into()),
        action,
        project: None,
        env: None,
        secret: None,
        number: None,
        target: None,
    };
    let at = |n, action| [row(n, &jane, action)];
    let account = |user: &UserRecord| AuditScope::Account(user.id);
    let rows = |list: Vec<(u64, AuditEvent)>| list.into_iter().rev().map(|(_, e)| e).collect::<Vec<_>>();
    let mut want = Vec::new();
    macro_rules! stored {
        ($event:expr, $call:expr) => {
            $call.await.unwrap();
            want.extend($event);
            assert_eq!(rows(store.audit(account(&jane), None, 50).await.unwrap()), want);
        };
    }
    macro_rules! refused {
        ($call:expr) => {
            assert!($call.await.is_err());
            assert_eq!(rows(store.audit(account(&jane), None, 50).await.unwrap()), want, "no row for a refused change");
        };
    }

    let (key_a, key_b) = (passkey(&jane, b"cred-a"), passkey(&jane, b"cred-b"));
    let refusal = at(99, AuditAction::Login);
    let e = at(1, AuditAction::Signup);
    let new = NewUser { user: &jane, passkey: &key_a, recovery: &envelope(6), invite: &[1; 32], audit: &e };
    refused!(store.create_user(NewUser { audit: &refusal, ..new }));
    store.create_invite(&invite(1), &[]).await.unwrap();
    stored!(e, store.create_user(new));
    store.create_invite(&invite(1), &[]).await.unwrap();
    refused!(store.create_user(NewUser { audit: &refusal, ..new }));

    let session = Session { id: [3; 16], user: jane.id, jkt: [4; 32], created: UnixTime(1), renewed: UnixTime(1) };
    let e = at(2, AuditAction::Login);
    stored!(e, store.create_session(&session, &e));
    refused!(store.remove_passkey(&jane.id, b"cred-a", &refusal));
    let e = at(3, AuditAction::PasskeyAdd);
    stored!(e, store.add_passkey(&key_b, &e));
    refused!(store.add_passkey(&key_b, &refusal));
    let e = at(4, AuditAction::PasskeyRemove);
    stored!(e, store.remove_passkey(&jane.id, b"cred-b", &e));
    let e = at(5, AuditAction::RecoveryKeySet);
    stored!(e, store.set_recovery_envelope(&jane.id, &envelope(8), &e));

    let sealed = Sealed { enc: [5; 32], ciphertext: [6; 64], tag: [7; 16] };
    let (a, b) = (device_request(40), device_request(41));
    store.create_device_request(&[1; 32], &[2; 32], &a).await.unwrap();
    store.create_device_request(&[3; 32], &[4; 32], &b).await.unwrap();
    let device = device_record(&a, DeviceOwner::User(jane.id));
    assert!(!store.redeem_device_request(&[1; 32], &refusal).await.unwrap());
    let e = [AuditEvent { target: Some(a.device_id), ..row(6, &jane, AuditAction::DeviceApprove) }];
    stored!(e, store.approve_user_device(&[2; 32], &device, &sealed, &e));
    refused!(store.approve_user_device(&[2; 32], &device, &sealed, &refusal));
    let e = [AuditEvent { device: Some(a.device_id), ..row(7, &jane, AuditAction::DeviceLogin) }];
    stored!(e, store.redeem_device_request(&[1; 32], &e));
    assert!(!store.redeem_device_request(&[1; 32], &refusal).await.unwrap());
    let e = [AuditEvent { target: Some(b.device_id), ..row(8, &jane, AuditAction::DeviceDeny) }];
    stored!(e, store.deny_device_request(&[4; 32], &e));
    refused!(store.deny_device_request(&[4; 32], &refusal));
    let e = [AuditEvent { target: Some(a.device_id), ..row(9, &jane, AuditAction::DeviceRevoke) }];
    stored!(e, store.revoke_device(&a.device_id, &[], &e));
    refused!(store.revoke_device(&a.device_id, &[], &refusal));

    let fpr = Person::new(9).public().fingerprint();
    let e = at(10, AuditAction::IdentityReplace);
    let replacement = IdentityReplacement {
        user: &jane.id,
        fpr: &fpr,
        credential_id: b"cred-a",
        sign_count: 1,
        envelope: &envelope(20),
        recovery: &envelope(21),
        keep_session: &[3; 16],
        audit: &e,
    };
    let wrong = IdentityReplacement { credential_id: b"cred-x", audit: &refusal, ..replacement };
    refused!(store.replace_identity(&[], wrong));
    stored!(e, store.replace_identity(&[], replacement));

    let theirs = row(11, &bob, AuditAction::Login);
    let machine = AuditEvent { actor: Some(Principal::Device(Id::from_bytes(*jane.id.as_bytes()))), ..theirs };
    let project = AuditEvent { project: Some(PROJECT), ..row(12, &jane, AuditAction::SecretRead) };
    store.append_audit(&[theirs, machine, project]).await.unwrap();
    assert_eq!(rows(store.audit(account(&bob), None, 50).await.unwrap()), vec![theirs]);
    assert_eq!(rows(store.audit(AuditScope::Project(PROJECT), None, 50).await.unwrap()), vec![project]);
    let all = store.audit(account(&jane), None, 50).await.unwrap();
    assert_eq!(rows(all.clone()), want, "only the account's own rows");
    assert_eq!(store.audit(account(&jane), None, 4).await.unwrap(), all[..4]);
    assert_eq!(store.audit(account(&jane), Some(all[3].0), 50).await.unwrap(), all[4..]);
}

#[macro_export]
macro_rules! conformance {
    ($make:expr, $block_on:path) => {
        $crate::conformance!(@each $make, $block_on;
            empty_store,
            keys_round_trip,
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
            access_tokens,
            device_requests,
            machine_approval_and_project_index,
            accounts,
            revocation,
            identity_replacement,
            invites,
            account_audit_rows,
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
