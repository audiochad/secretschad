//! The account API of authchad, with this application's rules in its hooks.

use std::sync::Arc;

use auth_chad_axum::{Auth, By, Hooks, Mail, Refusal};
use auth_chad_core::email::Address;
use auth_chad_core::rows::{Device, DeviceKind, DeviceRequest};
use auth_chad_core::{Authenticated, Clock, Code, CommitError, Draws, Error, Tenant, UnixTime, UserId, Writes};
use auth_chad_signup::Created;
use secrets_api::{ApproveRequest, DeleteAccountApp, ExportApp, SignupApp};
use secrets_core::keys::PublicKeys;
use secrets_core::ports::Clock as _;
use secrets_server_app::{
    App, AppError, Approval, AuthStore, Caller, Conflict, Deleted, Ports, ProjectLeave, SignupMode, Wrap, device_kind,
    open_invite_data, valid_names, valid_request,
};
use serde::Deserialize as _;

use crate::HttpOptions;
use crate::error::status_and_code;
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

/// The account API: invite-only, key-bound, end-to-end encrypted, below the application's `auth_path`, with account
/// deletion and export. With `[mail]`, a person changes the address with a mailed code, and in the open signup mode
/// anyone proves an address with one to get an invite. `master` is the one of the application.
pub fn accounts<P: Ports>(
    app: &Arc<App<P>>,
    master: &[u8; 32],
    options: &HttpOptions,
) -> Result<Arc<Accounts<P>>, Error> {
    let settings = app.settings();
    let origins: Vec<&str> = settings.web_origins.iter().map(AsRef::as_ref).collect();
    let auth = Auth::new(app.auth_config().clone(), master, AuthStore(app.store().clone()))?
        .with_hooks(Rules(Arc::clone(app)))
        .with_sources(AppClock(Arc::clone(app)), AppDraws(Arc::clone(app)))
        .with_e2ee()
        .with_web_origins(&origins)
        .mounted_at(&settings.auth_path)
        .with_limit(Some(options.rate_limits.auth_per_minute))
        .with_account_deletion()
        .with_account_export();
    let auth = match (settings.mail.is_some(), settings.signup.mode) {
        (false, _) => auth,
        (true, SignupMode::Invite) => auth.with_email_identity(),
        (true, SignupMode::Open) => auth.with_open_signup(settings.signup.open())?,
    };
    let auth = match &options.client_ip_header {
        Some(name) => auth.with_client_ip_header(name.as_str())?,
        None => auth,
    };
    Ok(Arc::new(if options.hide_ips { auth.without_addresses() } else { auth }))
}

/// A refusal of the account API for a refusal of the application: the library's code where one means the same, else
/// the code that the application's own routes give.
fn refusal(e: AppError) -> Refusal {
    match e {
        AppError::NotFound => Code::NotFound.into(),
        AppError::Forbidden => Code::Forbidden.into(),
        AppError::Conflict(Conflict::Duplicate) => Code::Taken.into(),
        // authchad approves again after this code, for a device that polled at the same moment.
        AppError::Conflict(Conflict::State) => Code::Conflict.into(),
        AppError::Auth(code) => code.into(),
        AppError::Backend => Code::Backend.into(),
        other => {
            let (status, code) = status_and_code(other);
            Refusal::App(status, code)
        }
    }
}

/// The caller of the application for the one who acts in the account API.
fn caller(by: By<'_>) -> Result<Caller, Refusal> {
    Caller::new(by.who.clone(), by.ip.and_then(|ip| ip.parse().ok())).map_err(refusal)
}

impl<P: Ports> Hooks<AuthStore<P::Store>> for Rules<P> {
    async fn commit_signup(
        &self,
        _: &AuthStore<P::Store>,
        created: &Created,
        app: &serde_json::Value,
        writes: Writes,
    ) -> Result<(), Refusal> {
        let signup = SignupApp::deserialize(app).map_err(|_| Code::InvalidRequest)?;
        let keys = PublicKeys::try_from(&signup.identity).map_err(|_| Code::InvalidRequest)?;
        self.0.commit_signup(created, &keys, writes).await.map_err(refusal)
    }

    fn valid_names(&self, identifier: Option<&str>, display_name: &str) -> bool {
        valid_names(identifier, display_name)
    }

    /// Invites come from `POST /v1/invites` and the host, for one address: the account API makes none.
    fn invite_data(
        &self,
        _: &AuthStore<P::Store>,
        _: &Authenticated,
        _: Tenant,
        _: &str,
    ) -> impl Future<Output = Option<String>> + Send {
        core::future::ready(None)
    }

    async fn notice_address(&self, _: &AuthStore<P::Store>, user: UserId, _: Option<&str>) -> Option<String> {
        self.0.passkey_notice_address(user).await
    }

    async fn find_account(&self, _: &AuthStore<P::Store>, name: &str) -> Option<UserId> {
        self.0.find_account(name).await
    }

    async fn commit_recovery(&self, _: &AuthStore<P::Store>, user: UserId, writes: Writes) -> Result<(), CommitError> {
        self.0.commit_recovery(user, writes).await.map_err(|e| match e {
            AppError::Conflict(Conflict::Duplicate) => CommitError::Duplicate("recovery"),
            AppError::Conflict(_) => CommitError::Stale("recovery"),
            _ => CommitError::Backend,
        })
    }

    async fn commit_identifier(
        &self,
        _: &AuthStore<P::Store>,
        user: UserId,
        address: &Address,
        writes: Writes,
    ) -> Result<(), Refusal> {
        self.0.commit_identifier(user, address, writes).await.map_err(refusal)
    }

    fn open_invite_data(&self, address: &Address) -> String {
        open_invite_data(address)
    }

    /// The leaves of the projects come in `app`: authchad signs nothing for this application.
    async fn commit_delete(
        &self,
        _: &AuthStore<P::Store>,
        by: By<'_>,
        deleted: &Deleted,
        app: &serde_json::Value,
        writes: Writes,
    ) -> Result<(), Refusal> {
        let asked = DeleteAccountApp::deserialize(app).map_err(|_| Code::InvalidRequest)?;
        let leaves: Vec<ProjectLeave> = asked
            .projects
            .into_iter()
            .map(|p| ProjectLeave { project: p.project_id, entries: p.change.entries })
            .collect();
        self.0.commit_delete(&caller(by)?, deleted, &leaves, writes).await.map_err(refusal)
    }

    async fn export_data(&self, _: &AuthStore<P::Store>, user: UserId) -> serde_json::Value {
        let Ok(Some(profile)) = self.0.export_profile(user).await else { return serde_json::Value::Null };
        let app = ExportApp { email: profile.email, display_name: profile.display_name };
        serde_json::to_value(app).unwrap_or_default()
    }

    async fn send(&self, mail: Mail<'_>) -> bool {
        self.0.send(mail).await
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
        by: By<'_>,
        request: &DeviceRequest,
        _: DeviceKind,
        app: &serde_json::Value,
        writes: Writes,
    ) -> Result<(), Refusal> {
        let asked = ApproveRequest::deserialize(app).map_err(|_| Code::InvalidRequest)?;
        let wraps: Vec<Wrap>;
        let approval = match &asked {
            ApproveRequest::User => Approval::User,
            ApproveRequest::Machine { entries, wraps: given } => {
                wraps = given.iter().map(to_wrap).collect();
                Approval::Machine { entries, wraps: &wraps }
            }
        };
        self.0.commit_approve(&caller(by)?, request, approval, writes).await.map(|_| ()).map_err(refusal)
    }

    async fn commit_revoke(
        &self,
        _: &AuthStore<P::Store>,
        by: By<'_>,
        device: &Device,
        writes: Writes,
    ) -> Result<(), Refusal> {
        self.0.commit_revoke(&caller(by)?, device, writes).await.map_err(refusal)
    }

    async fn commit_rename(
        &self,
        _: &AuthStore<P::Store>,
        by: By<'_>,
        device: &Device,
        writes: Writes,
    ) -> Result<(), Refusal> {
        self.0.commit_rename(&caller(by)?, device, writes).await.map_err(refusal)
    }

    async fn commit_undo(
        &self,
        _: &AuthStore<P::Store>,
        by: By<'_>,
        revoked: &[Device],
        writes: Writes,
    ) -> Result<(), Refusal> {
        self.0.commit_undo(&caller(by)?, revoked, writes).await.map_err(refusal)
    }

    async fn may_invite(&self, _: &AuthStore<P::Store>, who: &Authenticated, tenant: Tenant) -> bool {
        tenant == Tenant::ROOT && self.0.is_admin(who).await
    }

    async fn may_approve(&self, who: &Authenticated, scope: &str, _: &str) -> bool {
        self.0.may_approve(who, scope).await
    }
}
