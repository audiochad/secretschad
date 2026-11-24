use secrets_core::encoding::b64_encode;
use secrets_core::ports::{Clock, UnixTime};

use crate::app::App;
use crate::audit::{AuditAction, AuditEvent};
use crate::auth::{Caller, token_hash};
use crate::error::AppError;
use crate::ports::{AccountStore, Conflict, InviteRecord, Ports, StoreError};

pub const INVITE_TTL_SECS: u64 = 7 * 24 * 3600;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewInvite {
    pub token: String,
    pub expires: UnixTime,
}

impl<P: Ports> App<P> {
    async fn issue_invite(&self, admin: bool, audit: &[AuditEvent]) -> Result<NewInvite, AppError> {
        let token = b64_encode(&self.random_bytes::<32>());
        let expires = UnixTime(self.clock.now().0 + INVITE_TTL_SECS);
        let invite = InviteRecord { hash: token_hash(&token), admin, expires };
        self.store.create_invite(&invite, audit).await?;
        Ok(NewInvite { token, expires })
    }

    async fn check_admin(&self, caller: &Caller) -> Result<(), AppError> {
        if self.me(caller).await?.admin { Ok(()) } else { Err(AppError::Forbidden) }
    }

    pub(crate) async fn open_invite(&self, hash: &[u8; 32]) -> Result<InviteRecord, AppError> {
        let now = self.clock.now();
        self.store.invite(hash).await?.filter(|i| i.expires > now).ok_or(AppError::NotFound)
    }

    pub async fn host_invite(&self, admin: bool) -> Result<String, AppError> {
        Ok(self.issue_invite(admin, &[]).await?.token)
    }

    pub async fn create_invite(&self, caller: &Caller) -> Result<NewInvite, AppError> {
        self.check_admin(caller).await?;
        let audit = [self.account_event(&caller.into(), AuditAction::InviteCreate)];
        self.issue_invite(false, &audit).await
    }

    pub async fn invites(&self, caller: &Caller) -> Result<Vec<InviteRecord>, AppError> {
        self.check_admin(caller).await?;
        Ok(self.store.invites(self.clock.now()).await?)
    }

    pub async fn cancel_invite(&self, caller: &Caller, hash: &[u8; 32]) -> Result<(), AppError> {
        self.check_admin(caller).await?;
        let audit = [self.account_event(&caller.into(), AuditAction::InviteCancel)];
        self.store.delete_invite(hash, &audit).await.map_err(|e| match e {
            StoreError::Conflict(Conflict::State) => AppError::NotFound,
            e => e.into(),
        })
    }

    pub async fn check_invite(&self, invite: &str) -> Result<(), AppError> {
        self.open_invite(&token_hash(invite)).await.map(|_| ())
    }
}
