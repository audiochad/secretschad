use core::future::Future;
use std::sync::Arc;

use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Device, Env, Id, Project, Secret, User};
use secrets_core::keys::PublicKeys;
use secrets_core::log::Access;
use secrets_core::log::SignedEntry;
use secrets_core::ports::{Clock, UnixTime};
use secrets_core::record::{HASH_LEN, Record, Writer};
use secrets_core::wrap::Sealed;
use serde::{Deserialize, Serialize};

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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Wrap {
    pub env: Id<Env>,
    pub epoch: u32,
    pub recipient: Principal,
    pub sealed: Sealed<32>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Conflict {
    Head,
    Version,
    Name(Id<Secret>),
    Duplicate,
    State,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum StoreError {
    #[error("conflict")]
    Conflict(Conflict),
    #[error("storage backend failed")]
    Backend,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccessChange {
    pub principal: Principal,
    pub visible: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct MachineApproval<'a> {
    pub user_code: &'a [u8; 32],
    pub device: &'a DeviceRecord,
}

#[derive(Clone, Copy, Debug)]
pub struct Commit<'a> {
    pub project: &'a Id<Project>,
    pub expected_seq: u64,
    pub entries: &'a [SignedEntry],
    pub wraps: &'a [Wrap],
    pub records: &'a [Record],
    pub access: &'a [AccessChange],
    pub approval: Option<MachineApproval<'a>>,
}

impl<'a> Commit<'a> {
    pub const fn new(project: &'a Id<Project>, expected_seq: u64) -> Self {
        Self { project, expected_seq, entries: &[], wraps: &[], records: &[], access: &[], approval: None }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "user", rename_all = "lowercase")]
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

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct EnvAccess {
    pub env: Id<Env>,
    pub access: Access,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Scope {
    User,
    Machine { project: Id<Project>, envs: Vec<EnvAccess> },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeviceRequest {
    pub device_id: Id<Device>,
    pub scope: Scope,
    pub name: String,
    pub fpr: Fingerprint,
    pub client_info: String,
    pub created: u64,
    pub expires: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RequestStatus {
    Pending,
    Approved(Id<User>),
    Denied,
    Redeemed,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredRequest {
    pub request: DeviceRequest,
    pub status: RequestStatus,
    pub last_poll: Option<UnixTime>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Code<'a> {
    Device(&'a [u8; 32]),
    User(&'a [u8; 32]),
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

    fn commit(&self, commit: Commit<'_>) -> impl Future<Output = Result<(), StoreError>> + Send;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccessToken {
    pub principal: Principal,
    pub device: Option<Id<Device>>,
    pub jkt: [u8; 32],
    pub expires: UnixTime,
}

pub trait TokenStore: Send + Sync {
    fn access_token(&self, hash: &[u8; 32]) -> impl Future<Output = Result<Option<AccessToken>, StoreError>> + Send;

    fn put_access_token(
        &self,
        hash: &[u8; 32],
        token: &AccessToken,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

pub trait ReplayGuard: Send + Sync {
    fn first_use(&self, jti: &str, now: UnixTime, until: UnixTime) -> bool;
}

pub trait DeviceStore: Send + Sync {
    fn create_device_request(
        &self,
        device_code: &[u8; 32],
        user_code: &[u8; 32],
        request: &DeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn device_request(&self, code: Code<'_>) -> impl Future<Output = Result<Option<StoredRequest>, StoreError>> + Send;

    fn record_poll(&self, device_code: &[u8; 32], now: UnixTime)
    -> impl Future<Output = Result<(), StoreError>> + Send;

    fn deny_device_request(&self, user_code: &[u8; 32]) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn approve_user_device(
        &self,
        user_code: &[u8; 32],
        device: &DeviceRecord,
        envelope: &Sealed<64>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn redeem_device_request(&self, device_code: &[u8; 32]) -> impl Future<Output = Result<bool, StoreError>> + Send;

    fn device(&self, id: &Id<Device>) -> impl Future<Output = Result<Option<DeviceRecord>, StoreError>> + Send;

    fn identity_envelope(
        &self,
        device: &Id<Device>,
    ) -> impl Future<Output = Result<Option<Sealed<64>>, StoreError>> + Send;

    fn projects_for(&self, who: &Principal) -> impl Future<Output = Result<Vec<Id<Project>>, StoreError>> + Send;
}

pub trait Random: Send + Sync {
    fn fill(&self, buf: &mut [u8]);
}

pub trait Ports: Send + Sync + 'static {
    type Store: Store + 'static;
    type Replay: ReplayGuard + 'static;
    type Clock: Clock + Send + Sync + 'static;
    type Random: Random + 'static;
}

pub trait Store: Health + KeyStore + ProjectStore + TokenStore + DeviceStore {}

impl<T: Health + KeyStore + ProjectStore + TokenStore + DeviceStore> Store for T {}

impl<T: Health + ?Sized> Health for Arc<T> {
    fn ping(&self) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).ping()
    }
}

impl<T: KeyStore + ?Sized> KeyStore for Arc<T> {
    fn keys(&self, fingerprints: &[Fingerprint]) -> impl Future<Output = Result<Vec<PublicKeys>, StoreError>> + Send {
        (**self).keys(fingerprints)
    }

    fn put_keys(&self, keys: &PublicKeys) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).put_keys(keys)
    }
}

impl<T: TokenStore + ?Sized> TokenStore for Arc<T> {
    fn access_token(&self, hash: &[u8; 32]) -> impl Future<Output = Result<Option<AccessToken>, StoreError>> + Send {
        (**self).access_token(hash)
    }

    fn put_access_token(
        &self,
        hash: &[u8; 32],
        token: &AccessToken,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).put_access_token(hash, token)
    }
}

impl<T: ProjectStore + ?Sized> ProjectStore for Arc<T> {
    fn log_entries(&self, project: &Id<Project>) -> impl Future<Output = Result<Vec<SignedEntry>, StoreError>> + Send {
        (**self).log_entries(project)
    }

    fn wraps(
        &self,
        project: &Id<Project>,
        recipient: &Principal,
        env: Option<&Id<Env>>,
    ) -> impl Future<Output = Result<Vec<Wrap>, StoreError>> + Send {
        (**self).wraps(project, recipient, env)
    }

    fn wrap_recipients(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        epoch: u32,
    ) -> impl Future<Output = Result<Vec<Principal>, StoreError>> + Send {
        (**self).wrap_recipients(project, env, epoch)
    }

    fn latest_records(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
    ) -> impl Future<Output = Result<Vec<Record>, StoreError>> + Send {
        (**self).latest_records(project, env)
    }

    fn latest_record(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> impl Future<Output = Result<Option<Record>, StoreError>> + Send {
        (**self).latest_record(project, env, secret)
    }

    fn record_by_name(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        name_hmac: &[u8; HASH_LEN],
    ) -> impl Future<Output = Result<Option<Record>, StoreError>> + Send {
        (**self).record_by_name(project, env, name_hmac)
    }

    fn record_versions(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> impl Future<Output = Result<Vec<Record>, StoreError>> + Send {
        (**self).record_versions(project, env, secret)
    }

    fn commit(&self, commit: Commit<'_>) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).commit(commit)
    }
}

impl<T: DeviceStore + ?Sized> DeviceStore for Arc<T> {
    fn create_device_request(
        &self,
        device_code: &[u8; 32],
        user_code: &[u8; 32],
        request: &DeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).create_device_request(device_code, user_code, request)
    }

    fn device_request(&self, code: Code<'_>) -> impl Future<Output = Result<Option<StoredRequest>, StoreError>> + Send {
        (**self).device_request(code)
    }

    fn record_poll(
        &self,
        device_code: &[u8; 32],
        now: UnixTime,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).record_poll(device_code, now)
    }

    fn deny_device_request(&self, user_code: &[u8; 32]) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).deny_device_request(user_code)
    }

    fn approve_user_device(
        &self,
        user_code: &[u8; 32],
        device: &DeviceRecord,
        envelope: &Sealed<64>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).approve_user_device(user_code, device, envelope)
    }

    fn redeem_device_request(&self, device_code: &[u8; 32]) -> impl Future<Output = Result<bool, StoreError>> + Send {
        (**self).redeem_device_request(device_code)
    }

    fn device(&self, id: &Id<Device>) -> impl Future<Output = Result<Option<DeviceRecord>, StoreError>> + Send {
        (**self).device(id)
    }

    fn identity_envelope(
        &self,
        device: &Id<Device>,
    ) -> impl Future<Output = Result<Option<Sealed<64>>, StoreError>> + Send {
        (**self).identity_envelope(device)
    }

    fn projects_for(&self, who: &Principal) -> impl Future<Output = Result<Vec<Id<Project>>, StoreError>> + Send {
        (**self).projects_for(who)
    }
}
