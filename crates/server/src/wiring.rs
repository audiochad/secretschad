use std::future::Future;
use std::sync::Arc;

use secrets_core::ports::{Clock, UnixTime};
use secrets_server_app::{App, Auth, MemoryReplayGuard, Store};
use secrets_server_http::{Ports, Services, Site, router};
use tokio::net::TcpListener;

use crate::config::{Config, ConfigError, Database};

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UnixTime {
        UnixTime(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()))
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
}

fn services<S: Store + Clone + 'static>(store: S, config: &Config) -> Result<Arc<Services<Wired<S>>>, StartError> {
    let mut nonce_key = [0u8; 32];
    getrandom::fill(&mut nonce_key).map_err(|_| StartError::Random)?;
    let issuer: Arc<str> = config.issuer.as_str().into();
    let web_app: Arc<str> = config.web_origins.first().map_or("", String::as_str).into();
    Ok(Arc::new(Services {
        app: App::new(store.clone()),
        auth: Auth::new(store, MemoryReplayGuard::default(), SystemClock, nonce_key, &issuer),
        site: Site { issuer, web_app, server_version: env!("CARGO_PKG_VERSION") },
    }))
}

async fn serve<S: Store + Clone + 'static>(
    store: S,
    config: &Config,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), StartError> {
    let app = router(services(store, config)?);
    axum::serve(listener, app).with_graceful_shutdown(shutdown).await.map_err(|_| StartError::Serve)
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

pub async fn start(
    config: Config,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), StartError> {
    match Database::parse(&config.database)? {
        #[cfg(feature = "sqlite")]
        Database::Sqlite(path) => {
            let store = secrets_store_sqlite::SqliteStore::open(&path, 4).map_err(|_| StartError::Database)?;
            serve(store, &config, listener, shutdown).await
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
            serve(store, &config, listener, shutdown).await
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
