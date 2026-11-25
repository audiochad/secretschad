mod accounts;
mod error;
mod extract;
mod oauth;
mod ops;
mod routes;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, header};
use axum::routing::{delete, get, post, put};
use secrets_server_app::{App, Ports};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

pub use error::{ApiError, Failure};
pub use ops::{HttpOptions, LogField, LogFormat, LogSink, NoLog, RateLimits, RequestLogConfig};

pub const SMALL_BODY: usize = 128 * 1024;
pub const BULK_BODY: usize = 1024 * 1024;
pub const IDENTITY_BODY: usize = 8 * 1024 * 1024;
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
    router_with(app, HttpOptions::default(), NoLog)
}

fn cors(origins: &[Box<str>]) -> CorsLayer {
    let allowed: Vec<HeaderValue> = origins.iter().filter_map(|o| HeaderValue::from_str(o).ok()).collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(allowed))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, header::IF_MATCH, HeaderName::from_static("dpop")])
        .expose_headers([
            HeaderName::from_static("dpop-nonce"),
            header::WWW_AUTHENTICATE,
            HeaderName::from_static("x-request-id"),
        ])
        .max_age(Duration::from_secs(600))
}

pub fn router_with<P: Ports, W: LogSink>(app: Arc<App<P>>, options: HttpOptions, sink: W) -> Router {
    let ops = Arc::new(ops::Ops::new(Arc::clone(&app), options, sink));
    let cors = cors(&app.settings().web_origins);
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
        .route("/v1/invites", get(accounts::invites::<P>).post(accounts::create_invite::<P>))
        .route("/v1/invites/{token}", get(accounts::invite::<P>).delete(accounts::cancel_invite::<P>))
        .route("/v1/signup/start", post(accounts::signup_start::<P>))
        .route("/v1/signup/finish", post(accounts::signup_finish::<P>))
        .route("/v1/login/start", post(accounts::login_start::<P>))
        .route("/v1/login/finish", post(accounts::login_finish::<P>))
        .route("/v1/recovery/start", post(accounts::recovery_start::<P>))
        .route("/v1/recovery/finish", post(accounts::recovery_finish::<P>))
        .route("/v1/session/renew", post(accounts::renew::<P>))
        .route("/v1/logout", post(accounts::logout::<P>))
        .route("/v1/step-up/start", post(accounts::step_up_start::<P>))
        .route("/v1/step-up/finish", post(accounts::step_up_finish::<P>))
        .route("/v1/me", get(accounts::me::<P>))
        .route("/v1/me/passkeys", get(accounts::passkeys::<P>).post(accounts::add_passkey::<P>))
        .route("/v1/me/passkeys/start", post(accounts::add_passkey_start::<P>))
        .route("/v1/me/passkeys/{id}", delete(accounts::remove_passkey::<P>))
        .route("/v1/me/audit", get(accounts::events::<P>))
        .route("/v1/me/devices", get(oauth::devices::<P>))
        .route("/v1/me/devices/{id}", delete(oauth::revoke_device::<P>))
        .route("/v1/me/identity/start", post(accounts::replace_identity_start::<P>))
        .route("/v1/me/identity", post(accounts::replace_identity::<P>).layer(DefaultBodyLimit::max(IDENTITY_BODY)))
        .route("/v1/me/recovery", put(accounts::set_recovery::<P>))
        .route("/v1/users/{handle}", get(accounts::user_by_handle::<P>))
        .route("/v1/projects", get(routes::projects::<P>).post(routes::create_project::<P>).layer(bulk))
        .route("/v1/projects/{p}/log", get(routes::log::<P>).post(routes::append_log::<P>).layer(bulk))
        .route("/v1/projects/{p}/keys", get(routes::project_keys::<P>))
        .route("/v1/projects/{p}/people", get(accounts::project_people::<P>))
        .route("/v1/projects/{p}/devices", get(oauth::project_devices::<P>))
        .route("/v1/projects/{p}/audit", get(routes::audit::<P>))
        .route("/v1/projects/{p}/pending", get(oauth::pending::<P>))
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
        .layer(axum::middleware::from_fn_with_state(ops, ops::middleware::<P, W>))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, REQUEST_TIMEOUT))
        .layer(cors)
        .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("no-store")))
        .with_state(app)
}
