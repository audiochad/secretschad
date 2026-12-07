mod accounts;
mod auth;
mod devices;
mod error;
mod extract;
mod ops;
mod routes;
mod signup;
mod web;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, header};
use axum::routing::{get, post};
use secrets_server_app::{App, Ports};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

pub use auth::{Accounts, AppClock, AppDraws, Rules, accounts};
/// The mail part of [`work`]: sends the mails that wait in the outbox, each under a lease.
pub use auth_chad_axum::deliver;
/// The background work of the account API: call it every few seconds.
pub use auth_chad_axum::work;
pub use error::{ApiError, Failure};
pub use ops::{HttpOptions, LogField, LogFormat, LogSink, NoLog, RateLimits, RequestLogConfig};
pub use web::{BundleError, MAX_BUNDLE, WebBundle};

/// Most prune batches in one call of [`work_without_mail`], as in [`work`]. The next call continues.
const PRUNE_BATCHES: usize = 100;

/// [`work`] without [`deliver`]: removes expired rows and runs the work of places. A server with a separate mail worker
/// calls it instead of [`work`].
pub async fn work_without_mail<A: auth_chad_axum::Service>(auth: &A) -> Result<(), auth_chad_core::Error> {
    use auth_chad_core::Store as _;
    let p = auth.auth();
    for _ in 0..PRUNE_BATCHES {
        if p.store.prune(p.now).await? == 0 {
            break;
        }
    }
    auth_chad_axum::run_places(auth).await?;
    Ok(())
}

pub const SMALL_BODY: usize = 128 * 1024;
pub const BULK_BODY: usize = 1024 * 1024;
pub const IDENTITY_BODY: usize = 8 * 1024 * 1024;
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

pub trait Fail {
    fn fail(&self, failure: impl Into<Failure>) -> ApiError;
}

impl<P: Ports> Fail for App<P> {
    fn fail(&self, failure: impl Into<Failure>) -> ApiError {
        ApiError::new(failure.into())
    }
}

/// The routes of this application and the account API, with default options.
pub fn router<P: Ports>(app: Arc<App<P>>, master: &[u8; 32]) -> Result<Router, auth_chad_core::Error> {
    let options = HttpOptions::default();
    let accounts = accounts(&app, master, &options)?;
    Ok(router_with(app, &accounts, options, NoLog))
}

fn cors(origins: &[Box<str>]) -> CorsLayer {
    let allowed: Vec<HeaderValue> = origins.iter().filter_map(|o| HeaderValue::from_str(o).ok()).collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(allowed))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, header::IF_MATCH, HeaderName::from_static("dpop")])
        .expose_headers([
            HeaderName::from_static("dpop-nonce"),
            header::WWW_AUTHENTICATE,
            HeaderName::from_static("x-request-id"),
        ])
        .max_age(Duration::from_secs(600))
}

/// The deletion of an account carries a signed leave of every project, so it gets the bulk limit of this application's
/// own routes. The other routes of the account API keep the small one.
async fn delete_body(
    axum::extract::State(path): axum::extract::State<Arc<str>>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if req.uri().path() == &*path {
        DefaultBodyLimit::max(BULK_BODY).apply(&mut req);
    }
    next.run(req).await
}

/// The routes of this application, authenticated by the account API, and the account API itself.
pub fn router_with<P: Ports, W: LogSink>(
    app: Arc<App<P>>,
    accounts: &Arc<Accounts<P>>,
    options: HttpOptions,
    sink: W,
) -> Router {
    let web = options.web_bundle.clone();
    let ops = Arc::new(ops::Ops::new(Arc::clone(&app), options, sink));
    let cors = cors(&app.settings().web_origins);
    let delete: Arc<str> = format!("{}/me/delete", app.settings().auth_path).into();
    let bulk = DefaultBodyLimit::max(BULK_BODY);
    let own = Router::new()
        .route("/.well-known/secrets-server", get(routes::discovery::<P>))
        .route("/healthz", get(routes::health::<P>))
        .route("/v1/me", get(accounts::me::<P>))
        .route("/v1/me/keys", get(devices::me_keys::<P>).put(accounts::add_xwing_key::<P>))
        .route("/v1/me/identity/start", post(accounts::replace_identity_start::<P>))
        .route("/v1/me/identity", post(accounts::replace_identity::<P>).layer(DefaultBodyLimit::max(IDENTITY_BODY)))
        .route("/v1/users/{email}", get(accounts::user_by_email::<P>))
        .route("/v1/invites", post(accounts::invite::<P>))
        .route("/v1/me/delete", get(accounts::delete_plan::<P>))
        .route("/v1/signup", get(signup::info::<P>))
        .route("/v1/projects", get(routes::projects::<P>).post(routes::create_project::<P>).layer(bulk))
        .route("/v1/projects/{p}", axum::routing::delete(routes::delete_project::<P>))
        .route("/v1/projects/{p}/log", get(routes::log::<P>).post(routes::append_log::<P>).layer(bulk))
        .route("/v1/projects/{p}/keys", get(routes::project_keys::<P>))
        .route("/v1/projects/{p}/people", get(accounts::project_people::<P>))
        .route("/v1/projects/{p}/devices", get(devices::project_devices::<P>))
        .route("/v1/projects/{p}/devices/{d}", axum::routing::patch(devices::rename_machine::<P>))
        .route("/v1/projects/{p}/audit", get(routes::audit::<P>))
        .route("/v1/projects/{p}/pending", get(devices::pending::<P>))
        .route("/v1/projects/{p}/wraps", get(routes::wraps::<P>))
        .route("/v1/projects/{p}/rewraps", get(routes::rewrap_slots::<P>).post(routes::rewrap::<P>).layer(bulk))
        .route(
            "/v1/projects/{p}/envs/{e}/secrets",
            get(routes::secrets::<P>).put(routes::write_secrets::<P>).layer(bulk),
        )
        .route("/v1/projects/{p}/envs/{e}/secrets/{s}", get(routes::secret::<P>))
        .route("/v1/projects/{p}/envs/{e}/secrets/{s}/versions", get(routes::versions::<P>))
        .route("/v1/projects/{p}/envs/{e}/secrets/{s}/records/{v}", get(routes::version::<P>))
        .fallback(routes::not_found::<P>);
    let own = accounts
        .layer(own)
        .layer(axum::middleware::from_fn_with_state(Arc::clone(&app), routes::nonce_header::<P>))
        .layer(cors)
        .with_state(app);
    let routes = Router::new()
        .merge(own)
        .merge(accounts.router().layer(axum::middleware::from_fn_with_state(delete, delete_body)))
        .merge(accounts.oauth_router())
        .layer(DefaultBodyLimit::max(SMALL_BODY))
        .layer(axum::middleware::from_fn_with_state(ops, ops::middleware::<P, W>))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, REQUEST_TIMEOUT))
        .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("no-store")));
    match web {
        Some(web) => routes.layer(axum::middleware::from_fn_with_state(web, web::serve)),
        None => routes,
    }
}
