use core::future::Future;

use auth_chad_core::row::{Table, Value};
use auth_chad_core::store::{Query, RawRow};
use auth_chad_core::{CommitError, Reader, Writes};

use crate::audit::{AuditBuffer, AuditEvent};
use crate::entitlements::Entitlements;
use secrets_core::envelope::EnvKeyWrap;
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Device, Env, Id, Project, Secret, User};
use secrets_core::keys::PublicKeys;
use secrets_core::log::Access;
use secrets_core::log::SignedEntry;
use secrets_core::ports::{Clock, UnixTime};
use secrets_core::record::{HASH_LEN, Record, Writer};
use secrets_core::wrap::Suite;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Principal {
    User(Id<User>),
    Device(Id<Device>),
}

impl Principal {
    #[inline]
    pub const fn as_writer(&self) -> Writer {
        match *self {
            Self::User(u) => Writer::User(u),
            Self::Device(d) => Writer::Device(d),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Wrap {
    pub env: Id<Env>,
    pub epoch: u32,
    pub recipient: Principal,
    pub sealed: EnvKeyWrap,
}

/// Where a wrap is: the environment key of one epoch, for one recipient.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct WrapSlot {
    pub env: Id<Env>,
    pub epoch: u32,
    pub recipient: Principal,
}

impl Wrap {
    #[inline]
    pub const fn slot(&self) -> WrapSlot {
        WrapSlot { env: self.env, epoch: self.epoch, recipient: self.recipient }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Conflict {
    Head,
    Version,
    Name(Id<Secret>),
    Duplicate,
    State,
    Projects,
    RotationRequired,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum StoreError {
    #[error("conflict")]
    Conflict(Conflict),
    #[error("storage backend failed")]
    Backend,
}

impl From<auth_chad_core::StoreError> for StoreError {
    fn from(_: auth_chad_core::StoreError) -> Self {
        Self::Backend
    }
}

impl From<CommitError> for StoreError {
    fn from(e: CommitError) -> Self {
        match e {
            CommitError::Duplicate(_) => Self::Conflict(Conflict::Duplicate),
            CommitError::Stale(_) => Self::Conflict(Conflict::State),
            CommitError::Backend => Self::Backend,
        }
    }
}

/// The store as authchad sees it: its writes are a batch of their own.
#[derive(Clone, Debug)]
pub struct AuthStore<S>(pub S);

impl<S: Store> Reader for AuthStore<S> {
    fn get_raw(
        &self,
        table: &'static Table,
        key: &[Value],
    ) -> impl Future<Output = Result<Option<RawRow>, auth_chad_core::StoreError>> + Send {
        self.0.get_raw(table, key)
    }

    fn find_raw(&self, query: &Query) -> impl Future<Output = Result<Vec<RawRow>, auth_chad_core::StoreError>> + Send {
        self.0.find_raw(query)
    }
}

impl<S: Store> auth_chad_core::Store for AuthStore<S> {
    async fn commit(&self, writes: Writes) -> Result<(), CommitError> {
        let table = writes.first().map_or("", |w| w.table().name);
        self.0.commit(Batch::auth(writes)).await.map_err(|e| match e {
            StoreError::Conflict(Conflict::Duplicate) => CommitError::Duplicate(table),
            StoreError::Conflict(_) => CommitError::Stale(table),
            StoreError::Backend => CommitError::Backend,
        })
    }

    async fn prune(&self, now: auth_chad_core::UnixTime) -> Result<u64, auth_chad_core::StoreError> {
        self.0.prune_expired(UnixTime(now.0)).await.map_err(|_| auth_chad_core::StoreError)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccessChange {
    pub principal: Principal,
    pub visible: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Commit<'a> {
    pub project: &'a Id<Project>,
    pub expected_seq: u64,
    pub entries: &'a [SignedEntry],
    pub wraps: &'a [Wrap],
    pub records: &'a [Record],
    pub access: &'a [AccessChange],
    pub rotated: &'a [Id<Env>],
    pub rewrapped: Option<Principal>,
    /// `xwing` wraps, each in place of the `x25519` wrap of its slot. A slot without an `x25519` wrap is
    /// `Conflict::State`, and nothing is stored.
    pub replaced: &'a [Wrap],
    /// Recipients whose wraps in an environment go, of every epoch and suite: a member who was removed, or a machine
    /// whose grant ended. The store deletes them before it stores `wraps`.
    pub dropped: &'a [(Id<Env>, Principal)],
    pub audit: &'a [AuditEvent],
}

impl<'a> Commit<'a> {
    pub const fn new(project: &'a Id<Project>, expected_seq: u64) -> Self {
        Self {
            project,
            expected_seq,
            entries: &[],
            wraps: &[],
            records: &[],
            access: &[],
            rotated: &[],
            rewrapped: None,
            replaced: &[],
            dropped: &[],
            audit: &[],
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DeviceOwner {
    User(Id<User>),
    Machine(Id<User>),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceRecord {
    pub id: Id<Device>,
    pub owner: DeviceOwner,
    pub name: String,
    pub fpr: Fingerprint,
    pub created: UnixTime,
    pub revoked: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EnvAccess {
    pub env: Id<Env>,
    pub access: Access,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Scope {
    User,
    Machine {
        project: Id<Project>,
        envs: Vec<EnvAccess>,
    },
    /// A machine. The person who approves it chooses the project, the environments and the access.
    Unassigned,
}

/// What this application knows about a user, besides the account.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Profile {
    pub user: Id<User>,
    pub display_name: String,
    pub fpr: Fingerprint,
    pub admin: bool,
    /// The address of the account as written, for display and mail. Its lookup key is the account's identifier.
    pub email: Option<String>,
}

/// One transaction: projects, account and profile. All or nothing.
#[derive(Debug, Default)]
pub struct Batch<'a> {
    pub projects: &'a [Commit<'a>],
    pub auth: Writes,
    pub new_profile: Option<&'a Profile>,
    /// A new identity key of a user. The projects of this batch must be all that they see. (authchad's writes in
    /// `auth` delete the envelopes of the old key, those of user devices too.)
    pub new_fingerprint: Option<(&'a Id<User>, &'a Fingerprint)>,
    pub rotation_flags: &'a [(Id<Project>, Id<Env>)],
    /// A new address of a user, with the write of its key in `auth`.
    pub new_email: Option<(&'a Id<User>, &'a str)>,
    /// For each user, sorted by ID, how many projects the user sees before the batch. The store checks each under a
    /// lock of the user, so two batches that both counted the same projects cannot both commit.
    pub projects_seen: &'a [(Id<User>, usize)],
    /// A deleted account: its profile and its address go.
    pub delete_profile: Option<&'a Id<User>>,
    /// A deleted project, with the log head that its deletion saw: its log, wraps, records, access rows, rotation marks
    /// and audit rows go. Another head is `Conflict::Head`.
    pub delete_project: Option<(&'a Id<Project>, u64)>,
}

impl Batch<'_> {
    pub fn auth(writes: Writes) -> Self {
        Self { auth: writes, ..Self::default() }
    }
}

pub trait Health: Send + Sync {
    fn ping(&self) -> impl Future<Output = Result<(), StoreError>> + Send;
}

pub trait KeyStore: Send + Sync {
    fn keys(&self, fingerprints: &[Fingerprint]) -> impl Future<Output = Result<Vec<PublicKeys>, StoreError>> + Send;

    fn put_keys(&self, keys: &PublicKeys) -> impl Future<Output = Result<(), StoreError>> + Send;
}

pub trait ProjectStore: Send + Sync {
    fn log_entries(&self, project: &Id<Project>) -> impl Future<Output = Result<Vec<SignedEntry>, StoreError>> + Send;

    fn wraps(
        &self,
        project: &Id<Project>,
        recipient: &Principal,
        env: Option<&Id<Env>>,
    ) -> impl Future<Output = Result<Vec<Wrap>, StoreError>> + Send;

    fn wrap_recipients(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        epoch: u32,
    ) -> impl Future<Output = Result<Vec<Principal>, StoreError>> + Send;

    /// The slots of the project whose wrap has this suite, in no fixed order.
    fn wrap_slots(
        &self,
        project: &Id<Project>,
        suite: Suite,
    ) -> impl Future<Output = Result<Vec<WrapSlot>, StoreError>> + Send;

    fn latest_records(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
    ) -> impl Future<Output = Result<Vec<Record>, StoreError>> + Send;

    fn latest_record(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> impl Future<Output = Result<Option<Record>, StoreError>> + Send;

    fn record_by_name(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        name_hmac: &[u8; HASH_LEN],
    ) -> impl Future<Output = Result<Option<Record>, StoreError>> + Send;

    fn record_versions(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> impl Future<Output = Result<Vec<Record>, StoreError>> + Send;

    fn commit(&self, batch: Batch<'_>) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn projects_for(&self, who: &Principal) -> impl Future<Output = Result<Vec<Id<Project>>, StoreError>> + Send;

    /// Every project of the instance, sorted.
    fn projects(&self) -> impl Future<Output = Result<Vec<Id<Project>>, StoreError>> + Send;

    fn rotation_required(&self, project: &Id<Project>)
    -> impl Future<Output = Result<Vec<Id<Env>>, StoreError>> + Send;
}

pub trait ProfileStore: Send + Sync {
    fn profile(&self, user: &Id<User>) -> impl Future<Output = Result<Option<Profile>, StoreError>> + Send;

    /// Removes expired tokens, invites, requests and marks. Returns how many.
    fn prune_expired(&self, now: UnixTime) -> impl Future<Output = Result<u64, StoreError>> + Send;
}

pub trait AuditStore: Send + Sync {
    fn append_audit(&self, events: &[AuditEvent]) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn audit(
        &self,
        project: &Id<Project>,
        before: Option<u64>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<(u64, AuditEvent)>, StoreError>> + Send;

    fn prune_audit(&self, events: UnixTime, ips: UnixTime) -> impl Future<Output = Result<(), StoreError>> + Send;
}

pub trait Random: Send + Sync {
    fn fill(&self, buf: &mut [u8]);
}

/// Sends one message, for example over SMTP. An error tries again later.
pub use auth_chad_mail::{MailError, Transport as MailTransport};

pub trait Ports: Send + Sync + 'static {
    type Store: Store + Clone + 'static;
    type Clock: Clock + Send + Sync + 'static;
    type Random: Random + 'static;
    type Audit: AuditBuffer + 'static;
    type Mail: MailTransport + 'static;
    type Entitlements: Entitlements + 'static;
}

pub trait Store: Health + KeyStore + ProjectStore + ProfileStore + AuditStore + Reader {}

impl<T: Health + KeyStore + ProjectStore + ProfileStore + AuditStore + Reader> Store for T {}
