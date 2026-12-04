use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::encoding::aad;
use crate::envelope::{COMMITMENT_LEN, EnvKey, EnvKeyRef};
use crate::fingerprint::Fingerprint;
use crate::id::{Device, Env, Id, Project, User};
use crate::keys::{PublicKeys, Purpose, Signature, SigningKey};
use crate::ports::Clock;
use crate::record::{HASH_LEN, RecordBody, Writer};
use crate::time::rfc3339;
use crate::{Error, LogError};

pub const MAX_LABEL_LEN: usize = 64;
pub const NONCE_LEN: usize = 32;

pub fn project_id(owner: &Id<User>, identity_fpr: &Fingerprint, nonce: &[u8; NONCE_LEN]) -> Result<Id<Project>, Error> {
    let input = aad(b"secrets/v1/project-id", &[owner.encode().as_str().as_bytes(), identity_fpr.as_bytes(), nonce])?;
    let digest: [u8; HASH_LEN] = Sha256::digest(input).into();
    let (id, _) = digest.split_first_chunk().ok_or(Error::InvalidLength)?;
    Ok(Id::from_bytes(*id))
}

pub fn validate_label(label: &str) -> Result<(), Error> {
    let bytes = label.as_bytes();
    let valid_first = bytes.first().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let valid_rest = bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
    if valid_first && valid_rest && bytes.len() <= MAX_LABEL_LEN { Ok(()) } else { Err(Error::InvalidName) }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Owner,
    Writer,
    Reader,
}

impl Role {
    #[inline]
    pub const fn can_write(self) -> bool {
        matches!(self, Self::Owner | Self::Writer)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Access {
    Read,
    ReadWrite,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RotateReason {
    Create,
    Manual,
    Removal,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Rotation {
    pub env_id: Id<Env>,
    pub epoch: u32,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "body", rename_all = "snake_case")]
pub enum EntryBody {
    Genesis {
        project_name: String,
        user_id: Id<User>,
        identity_fpr: Fingerprint,
        #[serde(with = "crate::serde_b64::array")]
        nonce: [u8; NONCE_LEN],
    },
    MemberAdd {
        user_id: Id<User>,
        identity_fpr: Fingerprint,
        role: Role,
    },
    MemberRole {
        user_id: Id<User>,
        role: Role,
    },
    MemberRemove {
        user_id: Id<User>,
        /// Machines that lose every grant in this project with the member.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        devices: Vec<Id<Device>>,
        rotations: Vec<Rotation>,
    },
    MemberRekey {
        user_id: Id<User>,
        identity_fpr: Fingerprint,
        rotations: Vec<Rotation>,
    },
    EnvCreate {
        env_id: Id<Env>,
        env_name: String,
    },
    EnvRename {
        env_id: Id<Env>,
        env_name: String,
    },
    EnvDelete {
        env_id: Id<Env>,
    },
    DeviceGrant {
        device_id: Id<Device>,
        device_fpr: Fingerprint,
        env_id: Id<Env>,
        access: Access,
    },
    DeviceUngrant {
        device_id: Id<Device>,
        env_id: Id<Env>,
        rotations: Vec<Rotation>,
    },
    Rotate {
        env_id: Id<Env>,
        epoch: u32,
        reason: RotateReason,
        #[serde(with = "crate::serde_b64::array")]
        key_commitment: [u8; COMMITMENT_LEN],
    },
    ProjectRename {
        project_name: String,
    },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub project_id: Id<Project>,
    pub seq: u64,
    #[serde(with = "crate::serde_b64::option_array")]
    pub prev_hash: Option<[u8; HASH_LEN]>,
    #[serde(flatten)]
    pub body: EntryBody,
    pub author: Id<User>,
    pub created_at: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SignedEntry {
    #[serde(flatten)]
    pub entry: Entry,
    #[serde(with = "crate::serde_b64::array")]
    pub sig: [u8; 64],
}

impl SignedEntry {
    pub fn hash(&self) -> Result<[u8; HASH_LEN], Error> {
        Ok(Sha256::digest(crate::jcs::to_vec(self)?).into())
    }

    pub fn head(&self) -> Result<Head, Error> {
        Ok(Head { seq: self.entry.seq, hash: self.hash()? })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Head {
    pub seq: u64,
    pub hash: [u8; HASH_LEN],
}

pub fn sign_entry<C: Clock>(
    clock: &C,
    signer: &SigningKey,
    author: &Id<User>,
    project: &Id<Project>,
    prev: Option<Head>,
    body: EntryBody,
) -> Result<SignedEntry, Error> {
    let entry = Entry {
        project_id: *project,
        seq: prev.map_or(Some(1), |h| h.seq.checked_add(1)).ok_or(LogError::Chain)?,
        prev_hash: prev.map(|h| h.hash),
        body,
        author: *author,
        created_at: String::from(rfc3339(clock.now()).as_str()),
    };
    let sig = signer.sign(Purpose::Log, &entry)?;
    Ok(SignedEntry { entry, sig: sig.0 })
}

pub trait KeyDirectory {
    fn keys(&self, fpr: &Fingerprint) -> Option<PublicKeys>;
}

impl<D: KeyDirectory + ?Sized> KeyDirectory for &D {
    #[inline]
    fn keys(&self, fpr: &Fingerprint) -> Option<PublicKeys> {
        (**self).keys(fpr)
    }
}

impl KeyDirectory for [PublicKeys] {
    fn keys(&self, fpr: &Fingerprint) -> Option<PublicKeys> {
        self.iter().find(|k| k.fingerprint() == *fpr).cloned()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Member {
    pub user: Id<User>,
    pub fpr: Fingerprint,
    pub role: Role,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EnvStatus {
    Active,
    RotationRequired,
    Deleted,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Environment {
    pub id: Id<Env>,
    pub name: String,
    pub epoch: u32,
    pub status: EnvStatus,
}

impl Environment {
    #[inline]
    fn live(&self) -> bool {
        self.status != EnvStatus::Deleted
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Grant {
    pub device: Id<Device>,
    pub fpr: Fingerprint,
    pub env: Id<Env>,
    pub access: Access,
    /// The owner who signed it.
    pub by: Id<User>,
}

#[derive(Clone, Copy, Debug)]
struct AccessEvent {
    seq: u64,
    writer: Writer,
    env: Option<Id<Env>>,
    fpr: Fingerprint,
    write: bool,
}

#[derive(Clone, Copy, Debug)]
struct EnvEvent {
    seq: u64,
    env: Id<Env>,
    epoch: u32,
    writable: bool,
}

#[derive(Clone, Copy, Debug)]
struct KeyCommitment {
    env: Id<Env>,
    epoch: u32,
    value: [u8; COMMITMENT_LEN],
}

#[derive(Clone, Debug)]
struct Pending {
    author: Id<User>,
    reason: RotateReason,
    rotations: Vec<Rotation>,
}

#[derive(Clone, Debug)]
pub struct ProjectState {
    project: Id<Project>,
    name: String,
    members: Vec<Member>,
    envs: Vec<Environment>,
    grants: Vec<Grant>,
    hashes: Vec<[u8; HASH_LEN]>,
    pending: Option<Pending>,
    access: Vec<AccessEvent>,
    env_events: Vec<EnvEvent>,
    commitments: Vec<KeyCommitment>,
}

fn check(ok: bool, err: LogError) -> Result<(), Error> {
    if ok { Ok(()) } else { Err(err.into()) }
}

fn verify<D: KeyDirectory + ?Sized>(dir: &D, fpr: &Fingerprint, entry: &SignedEntry) -> Result<(), Error> {
    let keys = dir.keys(fpr).filter(|k| k.fingerprint() == *fpr).ok_or(LogError::UnknownKey)?;
    keys.sig.verify(Purpose::Log, &entry.entry, &Signature(entry.sig))
}

pub fn replay<D: KeyDirectory + ?Sized>(entries: &[SignedEntry], dir: &D) -> Result<ProjectState, Error> {
    let (first, rest) = entries.split_first().ok_or(LogError::Chain)?;
    let mut state = ProjectState::genesis(first, dir)?;
    for entry in rest {
        state.apply(entry, dir)?;
    }
    check(state.pending.is_none(), LogError::PendingRotation)?;
    Ok(state)
}

impl ProjectState {
    pub fn genesis<D: KeyDirectory + ?Sized>(entry: &SignedEntry, dir: &D) -> Result<Self, Error> {
        let e = &entry.entry;
        let EntryBody::Genesis { project_name, user_id, identity_fpr, nonce } = &e.body else {
            return Err(LogError::Chain.into());
        };
        check(e.seq == 1 && e.prev_hash.is_none(), LogError::Chain)?;
        check(e.author == *user_id, LogError::Inconsistent)?;
        validate_label(project_name)?;
        verify(dir, identity_fpr, entry)?;
        check(project_id(user_id, identity_fpr, nonce)? == e.project_id, LogError::Project)?;
        let writer = Writer::User(*user_id);
        Ok(Self {
            project: e.project_id,
            name: project_name.clone(),
            members: alloc::vec![Member { user: *user_id, fpr: *identity_fpr, role: Role::Owner }],
            envs: Vec::new(),
            grants: Vec::new(),
            hashes: alloc::vec![entry.hash()?],
            pending: None,
            access: alloc::vec![AccessEvent { seq: 1, writer, env: None, fpr: *identity_fpr, write: true }],
            env_events: Vec::new(),
            commitments: Vec::new(),
        })
    }

    pub fn extend<D: KeyDirectory + ?Sized>(&mut self, entries: &[SignedEntry], dir: &D) -> Result<(), Error> {
        let mut next = self.clone();
        for entry in entries {
            next.apply(entry, dir)?;
        }
        check(next.pending.is_none(), LogError::PendingRotation)?;
        *self = next;
        Ok(())
    }

    #[inline]
    pub const fn project(&self) -> &Id<Project> {
        &self.project
    }

    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[inline]
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    #[inline]
    pub fn envs(&self) -> &[Environment] {
        &self.envs
    }

    #[inline]
    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }

    pub fn member(&self, user: &Id<User>) -> Option<&Member> {
        self.members.iter().find(|m| m.user == *user)
    }

    pub fn env(&self, env: &Id<Env>) -> Option<&Environment> {
        self.envs.iter().find(|e| e.id == *env && e.live())
    }

    pub fn head(&self) -> Head {
        let hash = self.hashes.last().copied().unwrap_or_default();
        Head { seq: self.hashes.len() as u64, hash }
    }

    pub fn check_checkpoint(&self, checkpoint: &Head) -> Result<(), Error> {
        let index = usize::try_from(checkpoint.seq).ok().and_then(|s| s.checked_sub(1));
        let found = index.and_then(|i| self.hashes.get(i));
        check(found == Some(&checkpoint.hash), LogError::Rollback)
    }

    pub fn check_env_key(&self, env: &Id<Env>, epoch: u32, key: &EnvKey) -> Result<(), Error> {
        let at = EnvKeyRef { project: &self.project, env, epoch };
        let committed = self.commitments.iter().find(|c| c.env == *env && c.epoch == epoch);
        match committed {
            Some(c) if c.value == key.commitment(at)? => Ok(()),
            _ => Err(Error::Integrity),
        }
    }

    pub fn authorize_record(&self, record: &RecordBody, writer_keys: &PublicKeys) -> Result<(), Error> {
        let at = record.log_seq;
        if record.project_id != self.project || at == 0 || at > self.head().seq {
            return Err(Error::Integrity);
        }
        let env_ok = self
            .env_events
            .iter()
            .rev()
            .filter(|e| e.seq <= at)
            .find(|e| e.env == record.env_id)
            .is_some_and(|e| e.writable && e.epoch == record.epoch);
        let scope = match record.writer {
            Writer::User(_) => None,
            Writer::Device(_) => Some(record.env_id),
        };
        let fpr = writer_keys.fingerprint();
        let writer_ok = self
            .access
            .iter()
            .rev()
            .filter(|a| a.seq <= at)
            .find(|a| a.writer == record.writer && a.env == scope)
            .is_some_and(|a| a.write && a.fpr == fpr);
        if env_ok && writer_ok { Ok(()) } else { Err(Error::Integrity) }
    }

    fn owners(&self) -> usize {
        self.members.iter().filter(|m| m.role == Role::Owner).count()
    }

    fn member_index(&self, user: &Id<User>) -> Result<usize, Error> {
        self.members.iter().position(|m| m.user == *user).ok_or_else(|| LogError::Inconsistent.into())
    }

    fn env_index(&self, env: &Id<Env>) -> Result<usize, Error> {
        self.envs.iter().position(|e| e.id == *env && e.live()).ok_or_else(|| LogError::Inconsistent.into())
    }

    fn label_free(&self, label: &str, except: Option<&Id<Env>>) -> Result<(), Error> {
        validate_label(label)?;
        let taken = self.envs.iter().any(|e| e.live() && e.name == label && Some(&e.id) != except);
        check(!taken, LogError::Inconsistent)
    }

    fn env_event(&mut self, seq: u64, index: usize, writable: bool) {
        if let Some(env) = self.envs.get(index) {
            self.env_events.push(EnvEvent { seq, env: env.id, epoch: env.epoch, writable });
        }
    }

    fn start_removal(
        &mut self,
        seq: u64,
        author: Id<User>,
        rotations: &[Rotation],
        envs: &[usize],
    ) -> Result<(), Error> {
        let expected = envs
            .iter()
            .filter_map(|&i| self.envs.get(i))
            .map(|e| e.epoch.checked_add(1).map(|epoch| Rotation { env_id: e.id, epoch }));
        check(expected.eq(rotations.iter().map(|r| Some(*r))), LogError::Inconsistent)?;
        for &i in envs {
            self.env_event(seq, i, false);
        }
        if !rotations.is_empty() {
            self.pending = Some(Pending { author, reason: RotateReason::Removal, rotations: rotations.to_vec() });
        }
        Ok(())
    }

    pub fn apply<D: KeyDirectory + ?Sized>(&mut self, entry: &SignedEntry, dir: &D) -> Result<(), Error> {
        let e = &entry.entry;
        check(e.project_id == self.project, LogError::Project)?;
        let head = self.head();
        check(head.seq.checked_add(1) == Some(e.seq) && e.prev_hash == Some(head.hash), LogError::Chain)?;
        let author = *self.member(&e.author).ok_or(LogError::NotMember)?;
        verify(dir, &author.fpr, entry)?;
        if let Some(p) = &self.pending {
            check(matches!(e.body, EntryBody::Rotate { .. }) && p.author == e.author, LogError::PendingRotation)?;
        }
        let owner_only = !matches!(e.body, EntryBody::MemberRemove { .. } | EntryBody::MemberRekey { .. });
        check(author.role == Role::Owner || !owner_only, LogError::Forbidden)?;
        let seq = e.seq;
        match &e.body {
            EntryBody::Genesis { .. } => return Err(LogError::Inconsistent.into()),
            EntryBody::MemberAdd { user_id, identity_fpr, role } => {
                self.member_add(seq, user_id, identity_fpr, *role)?;
            }
            EntryBody::MemberRole { user_id, role } => self.member_role(seq, user_id, *role)?,
            EntryBody::MemberRemove { user_id, devices, rotations } => {
                self.member_remove(seq, &author, user_id, devices, rotations)?;
            }
            EntryBody::MemberRekey { user_id, identity_fpr, rotations } => {
                self.member_rekey(seq, &author, user_id, identity_fpr, rotations)?;
            }
            EntryBody::EnvCreate { env_id, env_name } => self.env_create(seq, &e.author, env_id, env_name)?,
            EntryBody::EnvRename { env_id, env_name } => self.env_rename(env_id, env_name)?,
            EntryBody::EnvDelete { env_id } => self.env_delete(seq, env_id)?,
            EntryBody::DeviceGrant { device_id, device_fpr, env_id, access } => {
                let (device, fpr, env, access, by) = (*device_id, *device_fpr, *env_id, *access, e.author);
                self.device_grant(seq, Grant { device, fpr, env, access, by })?;
            }
            EntryBody::DeviceUngrant { device_id, env_id, rotations } => {
                self.device_ungrant(seq, &e.author, device_id, env_id, rotations)?;
            }
            EntryBody::Rotate { env_id, epoch, reason, key_commitment } => {
                self.rotate(seq, Rotation { env_id: *env_id, epoch: *epoch }, *reason)?;
                self.commitments.push(KeyCommitment { env: *env_id, epoch: *epoch, value: *key_commitment });
            }
            EntryBody::ProjectRename { project_name } => {
                validate_label(project_name)?;
                check(*project_name != self.name, LogError::Inconsistent)?;
                self.name.clone_from(project_name);
            }
        }
        self.hashes.push(entry.hash()?);
        Ok(())
    }

    fn member_add(&mut self, seq: u64, user: &Id<User>, fpr: &Fingerprint, role: Role) -> Result<(), Error> {
        check(self.member(user).is_none(), LogError::Inconsistent)?;
        self.members.push(Member { user: *user, fpr: *fpr, role });
        self.access.push(AccessEvent {
            seq,
            writer: Writer::User(*user),
            env: None,
            fpr: *fpr,
            write: role.can_write(),
        });
        Ok(())
    }

    fn member_role(&mut self, seq: u64, user: &Id<User>, role: Role) -> Result<(), Error> {
        let i = self.member_index(user)?;
        let current = self.members.get(i).copied().ok_or(LogError::Inconsistent)?;
        check(current.role != role, LogError::Inconsistent)?;
        check(current.role != Role::Owner || self.owners() > 1, LogError::LastOwner)?;
        if let Some(m) = self.members.get_mut(i) {
            m.role = role;
        }
        let writer = Writer::User(*user);
        self.access.push(AccessEvent { seq, writer, env: None, fpr: current.fpr, write: role.can_write() });
        Ok(())
    }

    fn member_remove(
        &mut self,
        seq: u64,
        author: &Member,
        user: &Id<User>,
        devices: &[Id<Device>],
        rotations: &[Rotation],
    ) -> Result<(), Error> {
        let leave = *user == author.user;
        check(author.role == Role::Owner || leave, LogError::Forbidden)?;
        let i = self.member_index(user)?;
        let target = self.members.get(i).copied().ok_or(LogError::Inconsistent)?;
        check(target.role != Role::Owner || self.owners() > 1, LogError::LastOwner)?;
        let live = self.live_envs();
        if leave {
            check(rotations.is_empty() && devices.is_empty(), LogError::Inconsistent)?;
            self.require_rotation(seq, &live);
        } else {
            let once = |(n, d): (usize, &Id<Device>)| devices.iter().position(|x| x == d) == Some(n);
            let granted = |d: &Id<Device>| self.grants.iter().any(|g| g.device == *d);
            let valid = devices.iter().all(granted) && devices.iter().enumerate().all(once);
            check(valid, LogError::Inconsistent)?;
            self.start_removal(seq, author.user, rotations, &live)?;
            self.end_grants(seq, |g| devices.contains(&g.device));
        }
        self.members.remove(i);
        self.access.push(AccessEvent { seq, writer: Writer::User(*user), env: None, fpr: target.fpr, write: false });
        Ok(())
    }

    fn live_envs(&self) -> Vec<usize> {
        (0..self.envs.len()).filter(|&j| self.envs.get(j).is_some_and(Environment::live)).collect()
    }

    fn end_grants(&mut self, seq: u64, ends: impl Fn(&Grant) -> bool) {
        let ended = self.grants.iter().filter(|g| ends(g)).map(|g| AccessEvent {
            seq,
            writer: Writer::Device(g.device),
            env: Some(g.env),
            fpr: g.fpr,
            write: false,
        });
        self.access.extend(ended);
        self.grants.retain(|g| !ends(g));
    }

    fn require_rotation(&mut self, seq: u64, live: &[usize]) {
        for &j in live {
            if let Some(env) = self.envs.get_mut(j) {
                env.status = EnvStatus::RotationRequired;
            }
            self.env_event(seq, j, false);
        }
    }

    fn member_rekey(
        &mut self,
        seq: u64,
        author: &Member,
        user: &Id<User>,
        fpr: &Fingerprint,
        rotations: &[Rotation],
    ) -> Result<(), Error> {
        check(author.user == *user, LogError::Forbidden)?;
        check(author.fpr != *fpr, LogError::Inconsistent)?;
        let i = self.member_index(user)?;
        let live = self.live_envs();
        if author.role == Role::Owner {
            self.start_removal(seq, *user, rotations, &live)?;
        } else {
            check(rotations.is_empty(), LogError::Inconsistent)?;
            self.require_rotation(seq, &live);
        }
        if let Some(m) = self.members.get_mut(i) {
            m.fpr = *fpr;
        }
        let writer = Writer::User(*user);
        self.access.push(AccessEvent { seq, writer, env: None, fpr: *fpr, write: author.role.can_write() });
        Ok(())
    }

    fn env_create(&mut self, seq: u64, author: &Id<User>, env: &Id<Env>, name: &str) -> Result<(), Error> {
        check(!self.envs.iter().any(|x| x.id == *env), LogError::Inconsistent)?;
        self.label_free(name, None)?;
        self.envs.push(Environment { id: *env, name: String::from(name), epoch: 0, status: EnvStatus::Active });
        self.env_event(seq, self.envs.len() - 1, false);
        let rotations = alloc::vec![Rotation { env_id: *env, epoch: 1 }];
        self.pending = Some(Pending { author: *author, reason: RotateReason::Create, rotations });
        Ok(())
    }

    fn env_rename(&mut self, env: &Id<Env>, name: &str) -> Result<(), Error> {
        let i = self.env_index(env)?;
        check(self.envs.get(i).is_some_and(|x| x.name != name), LogError::Inconsistent)?;
        self.label_free(name, Some(env))?;
        if let Some(x) = self.envs.get_mut(i) {
            name.clone_into(&mut x.name);
        }
        Ok(())
    }

    fn env_delete(&mut self, seq: u64, env: &Id<Env>) -> Result<(), Error> {
        let i = self.env_index(env)?;
        if let Some(x) = self.envs.get_mut(i) {
            x.status = EnvStatus::Deleted;
        }
        self.env_event(seq, i, false);
        self.end_grants(seq, |g| g.env == *env);
        Ok(())
    }

    fn device_grant(&mut self, seq: u64, grant: Grant) -> Result<(), Error> {
        self.env_index(&grant.env)?;
        let mut same_device = self.grants.iter().filter(|g| g.device == grant.device);
        check(same_device.all(|g| g.env != grant.env && g.fpr == grant.fpr), LogError::Inconsistent)?;
        self.grants.push(grant);
        let writer = Writer::Device(grant.device);
        let write = grant.access == Access::ReadWrite;
        self.access.push(AccessEvent { seq, writer, env: Some(grant.env), fpr: grant.fpr, write });
        Ok(())
    }

    fn device_ungrant(
        &mut self,
        seq: u64,
        author: &Id<User>,
        device: &Id<Device>,
        env: &Id<Env>,
        rotations: &[Rotation],
    ) -> Result<(), Error> {
        let this = |g: &Grant| g.device == *device && g.env == *env;
        check(self.grants.iter().any(this), LogError::Inconsistent)?;
        let i = self.env_index(env)?;
        self.start_removal(seq, *author, rotations, &[i])?;
        self.end_grants(seq, this);
        Ok(())
    }

    fn rotate(&mut self, seq: u64, rotation: Rotation, reason: RotateReason) -> Result<(), Error> {
        let i = self.env_index(&rotation.env_id)?;
        let current = self.envs.get(i).map(|x| x.epoch).ok_or(LogError::Inconsistent)?;
        check(current.checked_add(1) == Some(rotation.epoch), LogError::Inconsistent)?;
        match &mut self.pending {
            Some(p) => {
                check(p.reason == reason && p.rotations.first() == Some(&rotation), LogError::Inconsistent)?;
                p.rotations.remove(0);
                if p.rotations.is_empty() {
                    self.pending = None;
                }
            }
            None => check(reason == RotateReason::Manual, LogError::Inconsistent)?,
        }
        if let Some(x) = self.envs.get_mut(i) {
            x.epoch = rotation.epoch;
            x.status = EnvStatus::Active;
        }
        self.env_event(seq, i, true);
        Ok(())
    }
}

/// Where a wrap is: the key of one epoch of one environment, for one recipient.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Slot {
    pub env: Id<Env>,
    pub epoch: u32,
    pub recipient: Writer,
}

/// The slots that the log gives a key to, sorted: each member gets the current epoch of every environment when added,
/// and every epoch made while a member; each machine the same for the environments of its grants. A removal ends
/// this: a member removed and added again, or a machine whose grant ended and was given again, gets only the epochs
/// of its new membership or grant. History from before a recipient joined is not in it. The entries must be a
/// verified log. The slots are held by recipient, so a removal costs one lookup.
pub fn entitled_slots(entries: &[SignedEntry]) -> Vec<Slot> {
    let mut members: BTreeSet<Id<User>> = BTreeSet::new();
    let mut grants: BTreeSet<(Id<Device>, Id<Env>)> = BTreeSet::new();
    let mut envs: BTreeMap<Id<Env>, u32> = BTreeMap::new();
    let mut held: BTreeMap<Writer, BTreeSet<(Id<Env>, u32)>> = BTreeMap::new();
    let give = |held: &mut BTreeMap<Writer, BTreeSet<(Id<Env>, u32)>>, recipient: Writer, env: Id<Env>, epoch: u32| {
        if epoch > 0 {
            held.entry(recipient).or_default().insert((env, epoch));
        }
    };
    for e in entries {
        match &e.entry.body {
            EntryBody::Genesis { user_id, .. } => {
                members.insert(*user_id);
            }
            EntryBody::MemberAdd { user_id, .. } => {
                members.insert(*user_id);
                for (env, epoch) in &envs {
                    give(&mut held, Writer::User(*user_id), *env, *epoch);
                }
            }
            EntryBody::MemberRemove { user_id, devices, .. } => {
                members.remove(user_id);
                grants.retain(|(d, _)| !devices.contains(d));
                held.remove(&Writer::User(*user_id));
                for d in devices {
                    held.remove(&Writer::Device(*d));
                }
            }
            EntryBody::EnvCreate { env_id, .. } => {
                envs.insert(*env_id, 0);
            }
            EntryBody::EnvDelete { env_id } => {
                envs.remove(env_id);
                grants.retain(|(_, env)| env != env_id);
            }
            EntryBody::DeviceGrant { device_id, env_id, .. } => {
                grants.insert((*device_id, *env_id));
                if let Some(epoch) = envs.get(env_id) {
                    give(&mut held, Writer::Device(*device_id), *env_id, *epoch);
                }
            }
            EntryBody::DeviceUngrant { device_id, env_id, .. } => {
                grants.remove(&(*device_id, *env_id));
                if let Some(slots) = held.get_mut(&Writer::Device(*device_id)) {
                    slots.retain(|(env, _)| env != env_id);
                }
            }
            EntryBody::Rotate { env_id, epoch, .. } => {
                if let Some(current) = envs.get_mut(env_id) {
                    *current = *epoch;
                }
                for m in &members {
                    give(&mut held, Writer::User(*m), *env_id, *epoch);
                }
                for (d, _) in grants.iter().filter(|(_, env)| env == env_id) {
                    give(&mut held, Writer::Device(*d), *env_id, *epoch);
                }
            }
            EntryBody::MemberRole { .. }
            | EntryBody::MemberRekey { .. }
            | EntryBody::EnvRename { .. }
            | EntryBody::ProjectRename { .. } => {}
        }
    }
    let mut out: Vec<Slot> = held
        .into_iter()
        .flat_map(|(recipient, slots)| slots.into_iter().map(move |(env, epoch)| Slot { env, epoch, recipient }))
        .collect();
    out.sort_unstable();
    out
}

#[cfg(test)]
mod tests;
