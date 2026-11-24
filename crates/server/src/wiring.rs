use std::future::Future;
use std::sync::Arc;

use secrets_core::ports::{Clock, UnixTime};
use secrets_server_app::{App, MemoryReplayGuard, Ports, Random, Settings, Store};
use secrets_server_http::{HttpOptions, LogField, LogFormat, LogSink, RateLimits, RequestLogConfig, router_with};
use tokio::net::TcpListener;

use crate::config::{Config, ConfigError, Database};

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UnixTime {
        UnixTime(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct StdoutSink;

impl LogSink for StdoutSink {
    fn write_line(&self, line: &str) {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        writeln!(out, "{line}").ok();
    }
}

fn http_options(config: &Config) -> HttpOptions {
    let log = &config.request_log;
    HttpOptions {
        request_log: log.enabled.then(|| RequestLogConfig {
            format: if log.format == "logfmt" { LogFormat::Logfmt } else { LogFormat::Json },
            fields: log.fields.iter().filter_map(|f| LogField::parse(f)).collect(),
        }),
        client_ip_header: (!config.client_ip_header.is_empty())
            .then(|| axum::http::HeaderName::try_from(config.client_ip_header.as_str()).ok())
            .flatten(),
        rate_limits: RateLimits {
            auth_per_minute: config.rate_limits.auth_per_minute,
            writes_per_minute: config.rate_limits.writes_per_minute,
        },
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OsRandom;

impl Random for OsRandom {
    fn fill(&self, buf: &mut [u8]) {
        if getrandom::fill(buf).is_err() {
            std::process::abort();
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("{0}")]
    Config(#[from] ConfigError),
    #[error("cannot read {0}")]
    Read(String),
    #[cfg(feature = "postgres")]
    #[error("{0} must not be readable by group or others (chmod 600)")]
    Permissions(String),
    #[error("cannot listen on the public address")]
    Listen,
    #[error("cannot open the database")]
    Database,
    #[error("the operating system random source failed")]
    Random,
    #[error("server stopped with an I/O error")]
    Serve,
}

pub struct Wired<S>(std::marker::PhantomData<S>);

impl<S: Store + Clone + 'static> Ports for Wired<S> {
    type Store = S;
    type Replay = MemoryReplayGuard;
    type Clock = SystemClock;
    type Random = OsRandom;
}

fn app<S: Store + Clone + 'static>(store: S, config: &Config) -> Result<Arc<App<Wired<S>>>, StartError> {
    let mut probe = [0u8; 1];
    getrandom::fill(&mut probe).map_err(|_| StartError::Random)?;
    let settings = Settings {
        issuer: config.issuer.as_str().into(),
        web_app: config.web_origins.first().map_or("", String::as_str).into(),
        web_origins: config.web_origins.iter().map(|o| o.as_str().into()).collect(),
        rp_id: config.rp_id.as_str().into(),
        server_version: env!("CARGO_PKG_VERSION"),
    };
    Ok(Arc::new(App::new(settings, store, MemoryReplayGuard::default(), SystemClock, OsRandom)))
}

async fn serve<S: Store + Clone + 'static>(
    store: S,
    config: &Config,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), StartError> {
    let routes = router_with(app(store, config)?, http_options(config), StdoutSink);
    axum::serve(listener, routes.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|_| StartError::Serve)
}

#[cfg(feature = "postgres")]
fn read_secret_file(path: &str) -> Result<Vec<u8>, StartError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|_| StartError::Read(path.into()))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(StartError::Permissions(path.into()));
        }
    }
    let mut bytes = std::fs::read(path).map_err(|_| StartError::Read(path.into()))?;
    while bytes.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        bytes.pop();
    }
    Ok(bytes)
}

pub enum Task {
    Serve(TcpListener, std::pin::Pin<Box<dyn Future<Output = ()> + Send>>),
    Invite,
}

async fn run_task<S: Store + Clone + 'static>(
    store: S,
    config: &Config,
    task: Task,
) -> Result<Option<String>, StartError> {
    match task {
        Task::Serve(listener, shutdown) => serve(store, config, listener, shutdown).await.map(|()| None),
        Task::Invite => {
            let token = app(store, config)?.create_invite().await.map_err(|_| StartError::Database)?;
            let web = config.web_origins.first().map_or("", String::as_str);
            Ok(Some(format!("{web}/signup?invite={token}")))
        }
    }
}

pub async fn start(config: Config, task: Task) -> Result<Option<String>, StartError> {
    match Database::parse(&config.database)? {
        #[cfg(feature = "sqlite")]
        Database::Sqlite(path) => {
            let store = secrets_store_sqlite::SqliteStore::open(&path, 4).map_err(|_| StartError::Database)?;
            run_task(store, &config, task).await
        }
        #[cfg(feature = "postgres")]
        Database::Postgres(url) => {
            let mut pg: secrets_store_postgres::PostgresConfig = url.parse().map_err(|_| StartError::Database)?;
            if !config.database_password_file.is_empty() {
                pg.password(read_secret_file(&config.database_password_file)?);
            }
            let store = secrets_store_postgres::PostgresStore::connect(&pg, "secrets", 8)
                .await
                .map_err(|_| StartError::Database)?;
            run_task(store, &config, task).await
        }
        #[allow(unreachable_patterns)]
        _ => Err(StartError::Database),
    }
}

pub async fn bind(config: &Config) -> Result<TcpListener, StartError> {
    TcpListener::bind(config.public_listen).await.map_err(|_| StartError::Listen)
}

pub async fn shutdown_signal() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        let terminate = async {
            match term.as_mut() {
                Some(t) => {
                    t.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = interrupt => {}
            () = terminate => {}
        }
    }
    #[cfg(not(unix))]
    {
        interrupt.await.ok();
    }
}
