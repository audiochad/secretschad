//! The account API of auth-chad, with this application's rules in its hooks.

use std::sync::Arc;

use auth_chad_axum::{Auth, Hooks};
use auth_chad_core::rows::{Device, DeviceKind, DeviceRequest};
use auth_chad_core::{Authenticated, Clock, Code, Draws, Error, Tenant, UnixTime, Writes};
use auth_chad_signup::Created;
use secrets_api::{ApproveRequest, SignupApp};
use secrets_core::keys::PublicKeys;
use secrets_core::ports::Clock as _;
use secrets_server_app::{
    App, AppError, Approval, AuthStore, Conflict, Ports, Wrap, device_kind, invite_data, valid_names, valid_request,
};
use serde::Deserialize as _;

use crate::HttpOptions;
use crate::routes::to_wrap;

/// The account API of this application.
pub type Accounts<P> = Auth<AuthStore<<P as Ports>::Store>, Rules<P>, AppClock<P>, AppDraws<P>>;

/// The rules of this application, for the account API.
pub struct Rules<P: Ports>(pub Arc<App<P>>);

/// The clock of the application.
pub struct AppClock<P: Ports>(pub Arc<App<P>>);

impl<P: Ports> Clock for AppClock<P> {
    fn now(&self) -> UnixTime {
        UnixTime(self.0.clock().now().0)
    }
}

/// The random source of the application.
pub struct AppDraws<P: Ports>(pub Arc<App<P>>);

impl<P: Ports> Clone for AppDraws<P> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<P: Ports> Draws for AppDraws<P> {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        self.0.random_fill(out);
    }
}

/// The account API: invite-only, key-bound, end-to-end encrypted, below the application's `auth_path`. `master` is the
/// one of the application.
pub fn accounts<P: Ports>(
    app: &Arc<App<P>>,
    master: &[u8; 32],
    options: &HttpOptions,
) -> Result<Arc<Accounts<P>>, Error> {
    let origins: Vec<&str> = app.settings().web_origins.iter().map(AsRef::as_ref).collect();
    let auth = Auth::new(app.auth_config().clone(), master, AuthStore(app.store().clone()))?
        .with_hooks(Rules(Arc::clone(app)))
        .with_sources(AppClock(Arc::clone(app)), AppDraws(Arc::clone(app)))
        .with_e2ee()
        .with_web_origins(&origins)
        .mounted_at(&app.settings().auth_path)
        .with_limit(Some(options.rate_limits.auth_per_minute));
    Ok(Arc::new(if options.hide_ips { auth.without_addresses() } else { auth }))
}

/// A refusal of the account API for a refusal of the application.
fn refusal(e: AppError) -> Error {
    Error(match e {
        AppError::NotFound => Code::NotFound,
        AppError::Forbidden => Code::Forbidden,
        AppError::Conflict(Conflict::Duplicate) => Code::Taken,
        AppError::Conflict(_) | AppError::Precondition(_) => Code::Conflict,
        AppError::Invalid(_) | AppError::Wraps | AppError::Records => Code::InvalidRequest,
        AppError::Auth(code) => code,
        AppError::Backend => Code::Backend,
    })
}

impl<P: Ports> Hooks<AuthStore<P::Store>> for Rules<P> {
    async fn commit_signup(
        &self,
        _: &AuthStore<P::Store>,
        created: &Created,
        app: &serde_json::Value,
        writes: Writes,
    ) -> Result<(), Error> {
        let signup = SignupApp::deserialize(app).map_err(|_| Code::InvalidRequest)?;
        let keys = PublicKeys::try_from(&signup.identity).map_err(|_| Code::InvalidRequest)?;
        self.0.commit_signup(created, &keys, writes).await.map_err(refusal)
    }

    fn valid_names(&self, identifier: Option<&str>, display_name: &str) -> bool {
        valid_names(identifier, display_name)
    }

    fn invite_data(
        &self,
        _: &AuthStore<P::Store>,
        _: &Authenticated,
        _: Tenant,
        asked: &str,
    ) -> impl Future<Output = Option<String>> + Send {
        core::future::ready(invite_data(asked))
    }

    fn may_request_device(&self, scope: &str, data: &str) -> impl Future<Output = bool> + Send {
        core::future::ready(valid_request(scope, data))
    }

    fn device_kind(&self, scope: &str, _: &str, _: DeviceKind) -> Option<DeviceKind> {
        device_kind(scope)
    }

    async fn commit_approve(
        &self,
        _: &AuthStore<P::Store>,
        who: &Authenticated,
        request: &DeviceRequest,
        _: DeviceKind,
        app: &serde_json::Value,
        writes: Writes,
    ) -> Result<(), Error> {
        let asked = ApproveRequest::deserialize(app).map_err(|_| Code::InvalidRequest)?;
        let wraps: Vec<Wrap>;
        let approval = match &asked {
            ApproveRequest::User { envelope } => Approval::User(envelope),
            ApproveRequest::Machine { entries, wraps: given } => {
                wraps = given.iter().map(to_wrap).collect();
                Approval::Machine { entries, wraps: &wraps }
            }
        };
        self.0.commit_approve(who, request, approval, writes).await.map(|_| ()).map_err(refusal)
    }

    async fn commit_revoke(
        &self,
        _: &AuthStore<P::Store>,
        who: &Authenticated,
        device: &Device,
        writes: Writes,
    ) -> Result<(), Error> {
        self.0.commit_revoke(who, device, writes).await.map_err(refusal)
    }

    async fn commit_undo(
        &self,
        _: &AuthStore<P::Store>,
        who: &Authenticated,
        revoked: &[Device],
        writes: Writes,
    ) -> Result<(), Error> {
        self.0.commit_undo(who, revoked, writes).await.map_err(refusal)
    }

    async fn may_invite(&self, _: &AuthStore<P::Store>, who: &Authenticated, tenant: Tenant) -> bool {
        tenant == Tenant::ROOT && self.0.is_admin(who).await
    }

    async fn may_approve(&self, who: &Authenticated, scope: &str, _: &str) -> bool {
        self.0.may_approve(who, scope).await
    }
}
