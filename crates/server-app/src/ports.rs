use core::future::Future;
use std::sync::Arc;

use crate::audit::{AuditBuffer, AuditEvent, AuditScope};
use secrets_core::envelope::IdentityEnvelope;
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
    pub rotated: &'a [Id<Env>],
    pub rewrapped: Option<Principal>,
    pub audit: &'a [AuditEvent],
    pub approval: Option<MachineApproval<'a>>,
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
            audit: &[],
            approval: None,
        }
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
    pub session: Option<[u8; 16]>,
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

    fn deny_device_request(
        &self,
        user_code: &[u8; 32],
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn approve_user_device(
        &self,
        user_code: &[u8; 32],
        device: &DeviceRecord,
        envelope: &Sealed<64>,
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn redeem_device_request(
        &self,
        device_code: &[u8; 32],
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    fn device(&self, id: &Id<Device>) -> impl Future<Output = Result<Option<DeviceRecord>, StoreError>> + Send;

    fn identity_envelope(
        &self,
        device: &Id<Device>,
    ) -> impl Future<Output = Result<Option<Sealed<64>>, StoreError>> + Send;

    fn projects_for(&self, who: &Principal) -> impl Future<Output = Result<Vec<Id<Project>>, StoreError>> + Send;

    fn user_devices(&self, user: &Id<User>) -> impl Future<Output = Result<Vec<DeviceRecord>, StoreError>> + Send;

    fn revoke_device(
        &self,
        device: &Id<Device>,
        flags: &[(Id<Project>, Id<Env>)],
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn rotation_required(&self, project: &Id<Project>)
    -> impl Future<Output = Result<Vec<Id<Env>>, StoreError>> + Send;
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UserRecord {
    pub id: Id<User>,
    pub handle: String,
    pub display_name: String,
    pub fpr: Fingerprint,
    pub created: UnixTime,
    pub disabled: bool,
    pub admin: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct InviteRecord {
    pub hash: [u8; 32],
    pub admin: bool,
    pub expires: UnixTime,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PasskeyRecord {
    pub credential_id: Vec<u8>,
    pub user: Id<User>,
    pub public_key: Vec<u8>,
    pub sign_count: u32,
    pub envelope: IdentityEnvelope,
    pub created: UnixTime,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Session {
    pub id: [u8; 16],
    pub user: Id<User>,
    pub jkt: [u8; 32],
    pub created: UnixTime,
    pub renewed: UnixTime,
}

#[derive(Clone, Copy, Debug)]
pub struct NewUser<'a> {
    pub user: &'a UserRecord,
    pub passkey: &'a PasskeyRecord,
    pub recovery: &'a IdentityEnvelope,
    pub invite: &'a [u8; 32],
    pub audit: &'a [AuditEvent],
}

#[derive(Clone, Copy, Debug)]
pub struct IdentityReplacement<'a> {
    pub user: &'a Id<User>,
    pub fpr: &'a Fingerprint,
    pub credential_id: &'a [u8],
    pub sign_count: u32,
    pub envelope: &'a IdentityEnvelope,
    pub recovery: &'a IdentityEnvelope,
    pub keep_session: &'a [u8; 16],
    pub audit: &'a [AuditEvent],
}

pub trait AccountStore: Send + Sync {
    fn replace_identity(
        &self,
        commits: &[Commit<'_>],
        new: IdentityReplacement<'_>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn create_invite(
        &self,
        invite: &InviteRecord,
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn invite(&self, hash: &[u8; 32]) -> impl Future<Output = Result<Option<InviteRecord>, StoreError>> + Send;

    fn invites(&self, now: UnixTime) -> impl Future<Output = Result<Vec<InviteRecord>, StoreError>> + Send;

    fn delete_invite(
        &self,
        hash: &[u8; 32],
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn create_user(&self, new: NewUser<'_>) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn user(&self, id: &Id<User>) -> impl Future<Output = Result<Option<UserRecord>, StoreError>> + Send;

    fn user_by_handle(&self, handle: &str) -> impl Future<Output = Result<Option<UserRecord>, StoreError>> + Send;

    fn passkey(&self, credential_id: &[u8]) -> impl Future<Output = Result<Option<PasskeyRecord>, StoreError>> + Send;

    fn passkeys(&self, user: &Id<User>) -> impl Future<Output = Result<Vec<PasskeyRecord>, StoreError>> + Send;

    fn set_sign_count(&self, credential_id: &[u8], count: u32) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn add_passkey(
        &self,
        passkey: &PasskeyRecord,
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn remove_passkey(
        &self,
        user: &Id<User>,
        credential_id: &[u8],
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn recovery_envelope(
        &self,
        user: &Id<User>,
    ) -> impl Future<Output = Result<Option<IdentityEnvelope>, StoreError>> + Send;

    fn set_recovery_envelope(
        &self,
        user: &Id<User>,
        envelope: &IdentityEnvelope,
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn create_session(
        &self,
        session: &Session,
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn session(&self, id: &[u8; 16]) -> impl Future<Output = Result<Option<Session>, StoreError>> + Send;

    fn renew_session(&self, id: &[u8; 16], now: UnixTime) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn delete_session(&self, id: &[u8; 16]) -> impl Future<Output = Result<(), StoreError>> + Send;
}

pub trait AuditStore: Send + Sync {
    fn append_audit(&self, events: &[AuditEvent]) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn audit(
        &self,
        scope: AuditScope,
        before: Option<u64>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<(u64, AuditEvent)>, StoreError>> + Send;

    fn prune_audit(&self, events: UnixTime, ips: UnixTime) -> impl Future<Output = Result<(), StoreError>> + Send;
}

impl<T: AuditStore + ?Sized> AuditStore for Arc<T> {
    fn append_audit(&self, events: &[AuditEvent]) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).append_audit(events)
    }

    fn audit(
        &self,
        scope: AuditScope,
        before: Option<u64>,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<(u64, AuditEvent)>, StoreError>> + Send {
        (**self).audit(scope, before, limit)
    }

    fn prune_audit(&self, events: UnixTime, ips: UnixTime) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).prune_audit(events, ips)
    }
}

pub trait Random: Send + Sync {
    fn fill(&self, buf: &mut [u8]);
}

pub trait Ports: Send + Sync + 'static {
    type Store: Store + 'static;
    type Replay: ReplayGuard + 'static;
    type Clock: Clock + Send + Sync + 'static;
    type Random: Random + 'static;
    type Audit: AuditBuffer + 'static;
}

pub trait Store: Health + KeyStore + ProjectStore + TokenStore + DeviceStore + AccountStore + AuditStore {}

impl<T: Health + KeyStore + ProjectStore + TokenStore + DeviceStore + AccountStore + AuditStore> Store for T {}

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

    fn deny_device_request(
        &self,
        user_code: &[u8; 32],
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).deny_device_request(user_code, audit)
    }

    fn approve_user_device(
        &self,
        user_code: &[u8; 32],
        device: &DeviceRecord,
        envelope: &Sealed<64>,
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).approve_user_device(user_code, device, envelope, audit)
    }

    fn redeem_device_request(
        &self,
        device_code: &[u8; 32],
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        (**self).redeem_device_request(device_code, audit)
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

    fn user_devices(&self, user: &Id<User>) -> impl Future<Output = Result<Vec<DeviceRecord>, StoreError>> + Send {
        (**self).user_devices(user)
    }

    fn revoke_device(
        &self,
        device: &Id<Device>,
        flags: &[(Id<Project>, Id<Env>)],
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).revoke_device(device, flags, audit)
    }

    fn rotation_required(
        &self,
        project: &Id<Project>,
    ) -> impl Future<Output = Result<Vec<Id<Env>>, StoreError>> + Send {
        (**self).rotation_required(project)
    }
}

impl<T: AccountStore + ?Sized> AccountStore for Arc<T> {
    fn replace_identity(
        &self,
        commits: &[Commit<'_>],
        new: IdentityReplacement<'_>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).replace_identity(commits, new)
    }

    fn create_invite(
        &self,
        invite: &InviteRecord,
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).create_invite(invite, audit)
    }

    fn invite(&self, hash: &[u8; 32]) -> impl Future<Output = Result<Option<InviteRecord>, StoreError>> + Send {
        (**self).invite(hash)
    }

    fn invites(&self, now: UnixTime) -> impl Future<Output = Result<Vec<InviteRecord>, StoreError>> + Send {
        (**self).invites(now)
    }

    fn delete_invite(
        &self,
        hash: &[u8; 32],
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).delete_invite(hash, audit)
    }

    fn create_user(&self, new: NewUser<'_>) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).create_user(new)
    }

    fn user(&self, id: &Id<User>) -> impl Future<Output = Result<Option<UserRecord>, StoreError>> + Send {
        (**self).user(id)
    }

    fn user_by_handle(&self, handle: &str) -> impl Future<Output = Result<Option<UserRecord>, StoreError>> + Send {
        (**self).user_by_handle(handle)
    }

    fn passkey(&self, credential_id: &[u8]) -> impl Future<Output = Result<Option<PasskeyRecord>, StoreError>> + Send {
        (**self).passkey(credential_id)
    }

    fn passkeys(&self, user: &Id<User>) -> impl Future<Output = Result<Vec<PasskeyRecord>, StoreError>> + Send {
        (**self).passkeys(user)
    }

    fn set_sign_count(&self, credential_id: &[u8], count: u32) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).set_sign_count(credential_id, count)
    }

    fn add_passkey(
        &self,
        passkey: &PasskeyRecord,
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).add_passkey(passkey, audit)
    }

    fn remove_passkey(
        &self,
        user: &Id<User>,
        credential_id: &[u8],
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).remove_passkey(user, credential_id, audit)
    }

    fn recovery_envelope(
        &self,
        user: &Id<User>,
    ) -> impl Future<Output = Result<Option<IdentityEnvelope>, StoreError>> + Send {
        (**self).recovery_envelope(user)
    }

    fn set_recovery_envelope(
        &self,
        user: &Id<User>,
        envelope: &IdentityEnvelope,
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).set_recovery_envelope(user, envelope, audit)
    }

    fn create_session(
        &self,
        session: &Session,
        audit: &[AuditEvent],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).create_session(session, audit)
    }

    fn session(&self, id: &[u8; 16]) -> impl Future<Output = Result<Option<Session>, StoreError>> + Send {
        (**self).session(id)
    }

    fn renew_session(&self, id: &[u8; 16], now: UnixTime) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).renew_session(id, now)
    }

    fn delete_session(&self, id: &[u8; 16]) -> impl Future<Output = Result<(), StoreError>> + Send {
        (**self).delete_session(id)
    }
}
