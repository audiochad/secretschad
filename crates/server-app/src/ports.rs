use core::future::Future;
use std::sync::Arc;

use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Device, Env, Id, Project, Secret, User};
use secrets_core::keys::PublicKeys;
use secrets_core::log::SignedEntry;
use secrets_core::ports::UnixTime;
use secrets_core::record::{HASH_LEN, Record, Writer};
use secrets_core::wrap::Sealed;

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
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum StoreError {
    #[error("conflict")]
    Conflict(Conflict),
    #[error("storage backend failed")]
    Backend,
}

#[derive(Clone, Copy, Debug)]
pub struct Commit<'a> {
    pub project: &'a Id<Project>,
    pub expected_seq: u64,
    pub entries: &'a [SignedEntry],
    pub wraps: &'a [Wrap],
    pub records: &'a [Record],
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

pub trait Store: Health + KeyStore + ProjectStore + TokenStore {}

impl<T: Health + KeyStore + ProjectStore + TokenStore> Store for T {}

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
