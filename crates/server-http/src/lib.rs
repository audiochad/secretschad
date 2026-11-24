mod accounts;
mod error;
mod extract;
mod oauth;
mod routes;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderValue, StatusCode, header};
use axum::routing::{delete, get, post, put};
use secrets_server_app::{App, Ports};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

pub use error::{ApiError, Failure};

pub const SMALL_BODY: usize = 128 * 1024;
pub const BULK_BODY: usize = 1024 * 1024;
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

pub trait Fail {
    fn fail(&self, failure: impl Into<Failure>) -> ApiError;
}

impl<P: Ports> Fail for App<P> {
    fn fail(&self, failure: impl Into<Failure>) -> ApiError {
        ApiError::new(&self.settings().issuer, failure.into())
    }
}

pub fn router<P: Ports>(app: Arc<App<P>>) -> Router {
    let bulk = DefaultBodyLimit::max(BULK_BODY);
    Router::new()
        .route("/.well-known/secrets-server", get(routes::discovery::<P>))
        .route("/healthz", get(routes::health::<P>))
        .route("/oauth/device_authorization", post(oauth::device_authorization::<P>))
        .route("/oauth/token", post(oauth::token::<P>))
        .route("/v1/device_requests/{code}", get(oauth::device_request::<P>))
        .route("/v1/device_requests/{code}/approve", post(oauth::approve::<P>).layer(bulk))
        .route("/v1/device_requests/{code}/deny", post(oauth::deny::<P>))
        .route("/v1/me/keys", get(oauth::me_keys::<P>))
        .route("/v1/invites/{token}", get(accounts::invite::<P>))
        .route("/v1/signup/start", post(accounts::signup_start::<P>))
        .route("/v1/signup/finish", post(accounts::signup_finish::<P>))
        .route("/v1/login/start", post(accounts::login_start::<P>))
        .route("/v1/login/finish", post(accounts::login_finish::<P>))
        .route("/v1/recovery/start", post(accounts::recovery_start::<P>))
        .route("/v1/recovery/finish", post(accounts::recovery_finish::<P>))
        .route("/v1/session/renew", post(accounts::renew::<P>))
        .route("/v1/logout", post(accounts::logout::<P>))
        .route("/v1/me", get(accounts::me::<P>))
        .route("/v1/me/passkeys", get(accounts::passkeys::<P>).post(accounts::add_passkey::<P>))
        .route("/v1/me/passkeys/start", post(accounts::add_passkey_start::<P>))
        .route("/v1/me/passkeys/{id}", delete(accounts::remove_passkey::<P>))
        .route("/v1/me/recovery", put(accounts::set_recovery::<P>))
        .route("/v1/users/{handle}", get(accounts::user_by_handle::<P>))
        .route("/v1/projects", get(routes::projects::<P>).post(routes::create_project::<P>).layer(bulk))
        .route("/v1/projects/{p}/log", get(routes::log::<P>).post(routes::append_log::<P>).layer(bulk))
        .route("/v1/projects/{p}/keys", get(routes::project_keys::<P>))
        .route("/v1/projects/{p}/wraps", get(routes::wraps::<P>))
        .route(
            "/v1/projects/{p}/envs/{e}/secrets",
            get(routes::secrets::<P>).put(routes::write_secrets::<P>).layer(bulk),
        )
        .route("/v1/projects/{p}/envs/{e}/secrets/{s}", get(routes::secret::<P>))
        .route("/v1/projects/{p}/envs/{e}/secrets/{s}/versions", get(routes::versions::<P>))
        .route("/v1/projects/{p}/envs/{e}/secrets/{s}/records/{v}", get(routes::version::<P>))
        .fallback(routes::not_found::<P>)
        .layer(axum::middleware::from_fn_with_state(Arc::clone(&app), routes::nonce_header::<P>))
        .layer(DefaultBodyLimit::max(SMALL_BODY))
        .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("no-store")))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, REQUEST_TIMEOUT))
        .with_state(app)
}
