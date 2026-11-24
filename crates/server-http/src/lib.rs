mod error;
mod extract;
mod routes;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderValue, StatusCode, header};
use axum::routing::{get, post};
use secrets_core::ports::Clock;
use secrets_server_app::{App, Auth, ReplayGuard, Store};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

pub use error::{ApiError, Failure};

pub const SMALL_BODY: usize = 128 * 1024;
pub const BULK_BODY: usize = 1024 * 1024;
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

pub trait Ports: Send + Sync + 'static {
    type Store: Store + 'static;
    type Replay: ReplayGuard + 'static;
    type Clock: Clock + Send + Sync + 'static;
}

#[derive(Clone, Debug)]
pub struct Site {
    pub issuer: Arc<str>,
    pub web_app: Arc<str>,
    pub server_version: &'static str,
}

pub struct Services<P: Ports> {
    pub app: App<P::Store>,
    pub auth: Auth<P::Store, P::Replay, P::Clock>,
    pub site: Site,
}

impl<P: Ports> Services<P> {
    pub fn fail(&self, failure: impl Into<Failure>) -> ApiError {
        ApiError::new(Arc::clone(&self.site.issuer), failure.into())
    }
}

pub fn router<P: Ports>(services: Arc<Services<P>>) -> Router {
    let bulk = DefaultBodyLimit::max(BULK_BODY);
    Router::new()
        .route("/.well-known/secrets-server", get(routes::discovery::<P>))
        .route("/healthz", get(routes::health::<P>))
        .route("/v1/projects", post(routes::create_project::<P>).layer(bulk))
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
        .layer(axum::middleware::from_fn_with_state(Arc::clone(&services), routes::nonce_header::<P>))
        .layer(DefaultBodyLimit::max(SMALL_BODY))
        .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("no-store")))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, REQUEST_TIMEOUT))
        .with_state(services)
}
