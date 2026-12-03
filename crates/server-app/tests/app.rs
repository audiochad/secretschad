#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use secrets_core::id::{Env, Id};
use secrets_core::log::{Access, EntryBody, Role, RotateReason, Rotation, SignedEntry};
use secrets_core::record::{Record, Writer};
use secrets_core::{Error, LogError};
use secrets_server_app::{App, AppError, Conflict, KeyStore, Principal, ProjectStore, Wrap};
use secrets_store_tests::block_on;
use secrets_store_tests::fixtures::{
    DEVICE, ENV, ENV2, MemPorts, PROJECT, Person, RecordSpec, chain, commitment, device_keys, mem_app, new_project,
    record, secret, wrap,
};

struct World {
    app: App<MemPorts>,
    owner: Person,
    bob: Person,
    carol: Person,
}

fn world() -> World {
    let w = World { app: mem_app().app, owner: Person::new(1), bob: Person::new(2), carol: Person::new(3) };
    block_on(async {
        for p in [&w.owner, &w.bob, &w.carol] {
            w.app.store().put_keys(&p.public()).await.unwrap();
        }
        w.app.store().put_keys(&device_keys().public()).await.unwrap();
    });
    w
}

impl World {
    fn create(&self) {
        let (entries, wraps) = new_project(&self.owner, &PROJECT);
        block_on(self.app.create_project(&self.owner.principal(), &entries, &wraps)).unwrap();
    }

    fn entries(&self) -> Vec<SignedEntry> {
        block_on(self.app.store().log_entries(&PROJECT)).unwrap()
    }

    fn next(&self, by: &Person, bodies: Vec<EntryBody>) -> Vec<SignedEntry> {
        let head = self.entries().last().unwrap().head().unwrap();
        chain(by, &PROJECT, Some(head), bodies)
    }

    fn head(&self) -> u64 {
        self.entries().len() as u64
    }

    fn append(&self, by: &Person, bodies: Vec<EntryBody>, wraps: &[Wrap], records: &[Record]) -> Result<(), AppError> {
        let entries = self.next(by, bodies);
        block_on(self.app.append_log(&by.principal(), &PROJECT, self.head(), &entries, wraps, records)).map(|_| ())
    }

    fn add(&self, who: &Person, role: Role) {
        let body = EntryBody::MemberAdd { user_id: who.id, identity_fpr: who.public().fingerprint(), role };
        self.append(
            &self.owner,
            vec![body],
            &[wrap(&PROJECT, &ENV, self.epoch(), who.principal(), &who.public())],
            &[],
        )
        .unwrap();
    }

    fn epoch(&self) -> u32 {
        let entries = self.entries();
        entries
            .iter()
            .filter_map(|e| match e.entry.body {
                EntryBody::Rotate { env_id, epoch, .. } if env_id == ENV => Some(epoch),
                _ => None,
            })
            .max()
            .unwrap_or(0)
    }

    fn rec(&self, by: &Person, n: u8, version: u64, prev: Option<&Record>, name: &str) -> Record {
        let spec = RecordSpec {
            project: &PROJECT,
            env: &ENV,
            secret: secret(n),
            version,
            epoch: self.epoch(),
            log_seq: self.head(),
            prev,
            name,
            value: Some("value"),
        };
        record(&by.keys, Writer::User(by.id), &spec)
    }

    fn write(&self, by: &Principal, records: &[Record]) -> Result<(), AppError> {
        block_on(self.app.write_records(by, &PROJECT, &ENV, records))
    }
}

#[test]
fn create_project_checks_author_keys_and_wraps() {
    let w = world();
    let (entries, wraps) = new_project(&w.owner, &PROJECT);
    let create = |who: &Principal, e: &[SignedEntry], wr: &[Wrap]| block_on(w.app.create_project(who, e, wr));
    assert_eq!(create(&w.owner.principal(), &entries, &[]), Err(AppError::Wraps));
    let extra = wrap(&PROJECT, &ENV, 1, w.bob.principal(), &w.bob.public());
    assert_eq!(create(&w.owner.principal(), &entries, &[wraps[0].clone(), extra]), Err(AppError::Wraps));
    assert_eq!(create(&w.bob.principal(), &entries, &wraps), Err(AppError::Forbidden));
    assert_eq!(create(&Principal::Device(DEVICE), &entries, &wraps), Err(AppError::Forbidden));
    assert_eq!(
        create(&w.owner.principal(), &entries[..2], &wraps),
        Err(AppError::Invalid(LogError::PendingRotation.into()))
    );
    let stranger = Person::new(9);
    let (theirs, their_wraps) = new_project(&stranger, &PROJECT);
    assert_eq!(
        create(&stranger.principal(), &theirs, &their_wraps),
        Err(AppError::Invalid(LogError::UnknownKey.into()))
    );
    assert!(create(&w.owner.principal(), &entries, &wraps).is_ok());
    assert_eq!(create(&w.owner.principal(), &entries, &wraps), Err(AppError::Conflict(Conflict::Head)));
}

#[test]
fn log_and_wraps_are_visible_to_members_only() {
    let w = world();
    w.create();
    let log = |who: &Principal, after| block_on(w.app.log(who, &PROJECT, after));
    assert_eq!(log(&w.owner.principal(), 0).unwrap().len(), 3);
    assert_eq!(log(&w.owner.principal(), 2).unwrap().len(), 1);
    assert_eq!(log(&w.bob.principal(), 0), Err(AppError::NotFound));
    assert_eq!(log(&Principal::Device(DEVICE), 0), Err(AppError::NotFound));
    assert_eq!(block_on(w.app.log(&w.owner.principal(), &Id::from_bytes([99; 16]), 0)), Err(AppError::NotFound));
    w.add(&w.bob, Role::Reader);
    assert_eq!(log(&w.bob.principal(), 0).unwrap().len(), 4);
    let wraps = block_on(w.app.wraps(&w.bob.principal(), &PROJECT, Some(&ENV))).unwrap();
    assert_eq!(wraps.len(), 1);
    assert_eq!(wraps[0].recipient, w.bob.principal());
    assert_eq!(block_on(w.app.wraps(&w.bob.principal(), &PROJECT, Some(&ENV2))), Err(AppError::NotFound));
}

#[test]
fn appends_need_wraps_for_every_new_recipient() {
    let w = world();
    w.create();
    let add =
        EntryBody::MemberAdd { user_id: w.bob.id, identity_fpr: w.bob.public().fingerprint(), role: Role::Writer };
    assert_eq!(w.append(&w.owner, vec![add.clone()], &[], &[]), Err(AppError::Wraps));
    let wrong_epoch = wrap(&PROJECT, &ENV, 2, w.bob.principal(), &w.bob.public());
    assert_eq!(w.append(&w.owner, vec![add.clone()], &[wrong_epoch], &[]), Err(AppError::Wraps));
    let again = wrap(&PROJECT, &ENV, 1, w.owner.principal(), &w.owner.public());
    let good = wrap(&PROJECT, &ENV, 1, w.bob.principal(), &w.bob.public());
    assert_eq!(w.append(&w.owner, vec![add.clone()], &[good.clone(), again], &[]), Err(AppError::Wraps));
    assert_eq!(w.append(&w.bob, vec![add.clone()], std::slice::from_ref(&good), &[]), Err(AppError::NotFound));
    let unknown = Person::new(9);
    let add_unknown =
        EntryBody::MemberAdd { user_id: unknown.id, identity_fpr: unknown.public().fingerprint(), role: Role::Reader };
    let unknown_wrap = wrap(&PROJECT, &ENV, 1, unknown.principal(), &unknown.public());
    assert!(w.append(&w.owner, vec![add_unknown], &[unknown_wrap], &[]).is_ok());
    assert!(w.append(&w.owner, vec![add], &[good], &[]).is_ok());
}

#[test]
fn secret_writes_follow_roles_epochs_and_versions() {
    let w = world();
    w.create();
    w.add(&w.bob, Role::Writer);
    w.add(&w.carol, Role::Reader);
    let v1 = w.rec(&w.bob, 1, 1, None, "API_KEY");
    assert_eq!(w.write(&w.owner.principal(), core::slice::from_ref(&v1)), Err(AppError::Forbidden));
    assert_eq!(w.write(&w.carol.principal(), &[w.rec(&w.carol, 2, 1, None, "X")]), Err(AppError::Forbidden));
    assert_eq!(w.write(&Person::new(9).principal(), core::slice::from_ref(&v1)), Err(AppError::NotFound));
    let mut forged = v1.clone();
    forged.sig[0] ^= 1;
    assert_eq!(w.write(&w.bob.principal(), &[forged]), Err(AppError::Invalid(Error::BadSignature)));
    let mut wrong_epoch = w.rec(&w.bob, 1, 1, None, "API_KEY");
    wrong_epoch.body.epoch = 2;
    assert!(w.write(&w.bob.principal(), &[wrong_epoch]).is_err());
    w.write(&w.bob.principal(), core::slice::from_ref(&v1)).unwrap();
    assert_eq!(w.write(&w.bob.principal(), core::slice::from_ref(&v1)), Err(AppError::Conflict(Conflict::Version)));
    let skip = w.rec(&w.bob, 1, 3, Some(&v1), "API_KEY");
    assert_eq!(w.write(&w.bob.principal(), &[skip]), Err(AppError::Conflict(Conflict::Version)));
    let dup_name = w.rec(&w.bob, 2, 1, None, "API_KEY");
    assert_eq!(w.write(&w.bob.principal(), &[dup_name]), Err(AppError::Conflict(Conflict::Name(secret(1)))));
    let v2 = w.rec(&w.bob, 1, 2, Some(&v1), "API_KEY");
    w.write(&w.bob.principal(), core::slice::from_ref(&v2)).unwrap();
    let read = |who: &Principal| block_on(w.app.latest_records(who, &PROJECT, &ENV));
    assert_eq!(read(&w.carol.principal()).unwrap(), vec![v2.clone()]);
    assert_eq!(read(&Person::new(9).principal()), Err(AppError::NotFound));
    assert_eq!(block_on(w.app.record_by_name(&w.carol.principal(), &PROJECT, &ENV, &v2.body.name_hmac)).unwrap(), v2);
    assert_eq!(block_on(w.app.record_versions(&w.carol.principal(), &PROJECT, &ENV, &secret(1))).unwrap().len(), 2);
    assert_eq!(
        block_on(w.app.latest_record(&w.carol.principal(), &PROJECT, &ENV, &secret(5))),
        Err(AppError::NotFound)
    );
}

fn removal(w: &World, who: &Person, with_records: impl Fn(u64) -> Vec<Record>) -> Result<(), AppError> {
    let bodies = vec![
        EntryBody::MemberRemove {
            user_id: who.id,
            devices: vec![],
            rotations: vec![Rotation { env_id: ENV, epoch: 2 }],
        },
        EntryBody::Rotate {
            env_id: ENV,
            epoch: 2,
            reason: RotateReason::Removal,
            key_commitment: commitment(&PROJECT, &ENV, 2),
        },
    ];
    let head_after = w.head() + 2;
    let wraps = [wrap(&PROJECT, &ENV, 2, w.owner.principal(), &w.owner.public())];
    w.append(&w.owner, bodies, &wraps, &with_records(head_after))
}

#[test]
fn removal_must_reencrypt_every_secret_and_cut_access() {
    let w = world();
    w.create();
    w.add(&w.bob, Role::Writer);
    let a1 = w.rec(&w.bob, 1, 1, None, "A");
    let b1 = w.rec(&w.bob, 2, 1, None, "B");
    w.write(&w.bob.principal(), &[a1.clone(), b1.clone()]).unwrap();
    let at2 = |n, prev: &Record, name, log_seq| {
        let spec = RecordSpec {
            project: &PROJECT,
            env: &ENV,
            secret: secret(n),
            version: 2,
            epoch: 2,
            log_seq,
            prev: Some(prev),
            name,
            value: Some("value"),
        };
        record(&w.owner.keys, Writer::User(w.owner.id), &spec)
    };
    assert_eq!(removal(&w, &w.bob, |_| vec![]), Err(AppError::Records));
    assert_eq!(removal(&w, &w.bob, |s| vec![at2(1, &a1, "A", s)]), Err(AppError::Records));
    assert_eq!(removal(&w, &w.bob, |s| vec![at2(1, &a1, "A", s), at2(1, &a1, "A", s)]), Err(AppError::Records));
    assert_eq!(removal(&w, &w.bob, |s| vec![at2(1, &a1, "A", s), at2(2, &b1, "B", s - 1)]), Err(AppError::Records));
    let bodies = vec![
        EntryBody::MemberRemove {
            user_id: w.bob.id,
            devices: vec![],
            rotations: vec![Rotation { env_id: ENV, epoch: 2 }],
        },
        EntryBody::Rotate {
            env_id: ENV,
            epoch: 2,
            reason: RotateReason::Removal,
            key_commitment: commitment(&PROJECT, &ENV, 2),
        },
    ];
    let s = w.head() + 2;
    let keep_bob = [
        wrap(&PROJECT, &ENV, 2, w.owner.principal(), &w.owner.public()),
        wrap(&PROJECT, &ENV, 2, w.bob.principal(), &w.bob.public()),
    ];
    assert_eq!(
        w.append(&w.owner, bodies, &keep_bob, &[at2(1, &a1, "A", s), at2(2, &b1, "B", s)]),
        Err(AppError::Wraps)
    );
    removal(&w, &w.bob, |s| vec![at2(1, &a1, "A", s), at2(2, &b1, "B", s)]).unwrap();
    assert_eq!(w.epoch(), 2);
    assert_eq!(block_on(w.app.latest_records(&w.bob.principal(), &PROJECT, &ENV)), Err(AppError::NotFound));
    let latest = block_on(w.app.latest_records(&w.owner.principal(), &PROJECT, &ENV)).unwrap();
    assert!(latest.iter().all(|r| r.body.epoch == 2 && r.body.version == 2));
}

#[test]
fn leaving_blocks_writes_until_an_owner_rotates() {
    let w = world();
    w.create();
    w.add(&w.bob, Role::Writer);
    w.append(&w.bob, vec![EntryBody::MemberRemove { user_id: w.bob.id, devices: vec![], rotations: vec![] }], &[], &[])
        .unwrap();
    let r = w.rec(&w.owner, 1, 1, None, "A");
    assert_eq!(w.write(&w.owner.principal(), &[r]), Err(AppError::Forbidden));
    let rotate = EntryBody::Rotate {
        env_id: ENV,
        epoch: 2,
        reason: RotateReason::Manual,
        key_commitment: commitment(&PROJECT, &ENV, 2),
    };
    w.append(&w.owner, vec![rotate], &[wrap(&PROJECT, &ENV, 2, w.owner.principal(), &w.owner.public())], &[]).unwrap();
    w.write(&w.owner.principal(), &[w.rec(&w.owner, 1, 1, None, "A")]).unwrap();
}

#[test]
fn machine_devices_use_their_grants() {
    let w = world();
    w.create();
    let dev = device_keys();
    let dev_p = Principal::Device(DEVICE);
    let grant = |env: Id<Env>, access| EntryBody::DeviceGrant {
        device_id: DEVICE,
        device_fpr: dev.public().fingerprint(),
        env_id: env,
        access,
    };
    assert_eq!(w.append(&w.owner, vec![grant(ENV, Access::ReadWrite)], &[], &[]), Err(AppError::Wraps));
    w.append(&w.owner, vec![grant(ENV, Access::ReadWrite)], &[wrap(&PROJECT, &ENV, 1, dev_p, &dev.public())], &[])
        .unwrap();
    assert_eq!(block_on(w.app.log(&dev_p, &PROJECT, 0)).unwrap().len(), 4);
    assert_eq!(block_on(w.app.wraps(&dev_p, &PROJECT, None)).unwrap().len(), 1);
    let spec = RecordSpec {
        project: &PROJECT,
        env: &ENV,
        secret: secret(1),
        version: 1,
        epoch: 1,
        log_seq: w.head(),
        prev: None,
        name: "FROM_CI",
        value: Some("x"),
    };
    let by_device = record(&dev, Writer::Device(DEVICE), &spec);
    w.write(&dev_p, core::slice::from_ref(&by_device)).unwrap();
    let as_user = record(&dev, Writer::User(w.owner.id), &RecordSpec { secret: secret(2), name: "OTHER", ..spec });
    assert_eq!(w.write(&dev_p, &[as_user]), Err(AppError::Forbidden));
    assert_eq!(block_on(w.app.latest_records(&dev_p, &PROJECT, &ENV)).unwrap(), vec![by_device]);
    assert_eq!(block_on(w.app.append_log(&dev_p, &PROJECT, w.head(), &[], &[], &[])), Err(AppError::Forbidden));
    let stale = w.next(&w.owner, vec![EntryBody::ProjectRename { project_name: "x".into() }]);
    assert_eq!(
        block_on(w.app.append_log(&w.owner.principal(), &PROJECT, w.head() - 1, &stale, &[], &[])),
        Err(AppError::Precondition(w.head()))
    );
    let keys = block_on(w.app.project_keys(&dev_p, &PROJECT)).unwrap();
    assert_eq!(keys.len(), 2);
}
