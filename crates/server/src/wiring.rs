use std::future::Future;
use std::sync::Arc;

use secrets_core::ports::{Clock, UnixTime};
use secrets_server_app::{
    AccessOptions, AdminError, App, AppError, Limits, MailSettings, MemoryAuditBuffer, Ports, Random, Settings,
    SettingsError, Store,
};
use secrets_server_http::{
    Accounts, BundleError, HttpOptions, LogField, LogFormat, LogSink, MAX_BUNDLE, RateLimits, RequestLogConfig,
    WebBundle, accounts, deliver, router_with, work, work_without_mail,
};
use tokio::net::TcpListener;

use crate::admin::{self, Admin};
use crate::config::{Audit, Config, ConfigError, Database, Worker};
use crate::smtp::ServerMail;
use auth_chad_mail::smtp::{FileError, Login, secret_file};

const AUDIT_FLUSH: std::time::Duration = std::time::Duration::from_secs(1);
const AUDIT_PRUNE: std::time::Duration = std::time::Duration::from_secs(3600);
/// How often the account API removes expired rows, and how often a mail worker looks for waiting mails.
const ACCOUNT_WORK: std::time::Duration = std::time::Duration::from_secs(5);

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
        hide_ips: config.audit.ip_days == 0,
        web_bundle: None,
    }
}

/// Every regular file below `root`, with `/` between segments. Refuses links and a bundle above the size limit.
fn read_bundle(root: &std::path::Path) -> Result<Vec<(String, Vec<u8>)>, StartError> {
    let bad = |path: &std::path::Path| StartError::Read(path.display().to_string());
    let mut files = Vec::new();
    let mut total = 0usize;
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|_| bad(&dir))? {
            let path = entry.map_err(|_| bad(&dir))?.path();
            let kind = path.symlink_metadata().map_err(|_| bad(&path))?.file_type();
            if kind.is_dir() {
                dirs.push(path);
                continue;
            }
            if !kind.is_file() {
                return Err(StartError::WebBundle(format!("{} is not a regular file", path.display())));
            }
            let name = path.strip_prefix(root).ok().and_then(|p| {
                p.components().map(|c| c.as_os_str().to_str()).collect::<Option<Vec<_>>>().map(|v| v.join("/"))
            });
            let name = name.ok_or_else(|| bad(&path))?;
            let body = std::fs::read(&path).map_err(|_| bad(&path))?;
            total += body.len();
            if total > MAX_BUNDLE {
                return Err(StartError::WebBundle(BundleError::Size.to_string()));
            }
            files.push((name, body));
        }
    }
    Ok(files)
}

fn web_bundle(config: &Config) -> Result<Option<Arc<WebBundle>>, StartError> {
    if config.serve_web_bundle.is_empty() {
        return Ok(None);
    }
    let files = read_bundle(std::path::Path::new(&config.serve_web_bundle))?;
    let bundle = WebBundle::new(files, &config.auth_path).map_err(|e| StartError::WebBundle(e.to_string()))?;
    Ok(Some(Arc::new(bundle)))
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
    #[error("{0}")]
    Settings(#[from] SettingsError),
    #[error("the account API refused its configuration")]
    Accounts,
    #[error("cannot read {0}")]
    Read(String),
    #[error("{0} must not be readable by group or others (chmod 600)")]
    Permissions(String),
    #[error("{0}")]
    WebBundle(String),
    #[error("cannot listen on the public address")]
    Listen,
    #[error("cannot open the database")]
    Database,
    #[error("the operating system random source failed")]
    Random,
    #[error("server stopped with an I/O error")]
    Serve,
    #[error("no account {0} on this server")]
    NoAccount(String),
    #[error("{0} is the last enabled admin: give another account the admin flag first")]
    LastAdmin(String),
    #[error("not a valid email address: {0} (use ASCII only, and write an internationalized domain in its xn-- form)")]
    Address(String),
    #[error("another account has the address {0}")]
    Taken(String),
    #[error("this server sends no mail: configure [mail] in server.toml")]
    MailOff,
    #[error("the mail server did not take the message: check [mail] and the server's network")]
    MailFailed,
    #[error("the [mail] settings do not make an SMTP client")]
    Mail,
    #[error(
        "[mail] worker is \"in-process\": the server sends the mails itself (set worker = \"separate\" for a mail worker)"
    )]
    WorkerInProcess,
}

impl StartError {
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::NoAccount(_) => 5,
            Self::Address(_) => 2,
            _ => 1,
        }
    }
}

pub struct Wired<S>(std::marker::PhantomData<S>);

impl<S: Store + Clone + 'static> Ports for Wired<S> {
    type Store = S;
    type Clock = SystemClock;
    type Random = OsRandom;
    type Audit = MemoryAuditBuffer;
    type Mail = ServerMail;
    type Entitlements = Limits;
}

/// The key of ceremonies, nonces and links: new at each start, so a restart ends the open ones.
fn master() -> Result<[u8; 32], StartError> {
    let mut master = [0u8; 32];
    getrandom::fill(&mut master).map_err(|_| StartError::Random)?;
    Ok(master)
}

/// A separate mail worker sends the mails: the server process only queues them.
fn separate_worker(config: &Config) -> bool {
    config.mail.as_ref().is_some_and(|m| m.worker == Worker::Separate)
}

/// `send`: the process sends mail, so it reads the SMTP credentials. Without it, it only queues.
fn app<S: Store + Clone + 'static>(
    store: S,
    config: &Config,
    master: &[u8; 32],
    send: bool,
) -> Result<Arc<App<Wired<S>>>, StartError> {
    let mail = match config.mail.as_ref().filter(|_| send) {
        None => ServerMail::Off,
        Some(m) => {
            let text = |path: &str| String::from_utf8(read_secret_file(path)?).map_err(|_| StartError::Mail);
            let login = if m.password_file.is_empty() {
                None
            } else {
                Some(Login { username: text(&m.username_file)?, password: text(&m.password_file)? })
            };
            let hello = config.issuer.split_once("://").map_or("localhost", |(_, h)| h.split(':').next().unwrap_or(h));
            ServerMail::smtp(m, login, hello).ok_or(StartError::Mail)?
        }
    };
    let settings = Settings {
        issuer: config.issuer.as_str().into(),
        web_app: config.web_origins.first().map_or("", String::as_str).into(),
        web_origins: config.web_origins.iter().map(|o| o.as_str().into()).collect(),
        rp_id: config.rp_id.as_str().into(),
        auth_path: config.auth_path.as_str().into(),
        server_version: env!("CARGO_PKG_VERSION"),
        mail: config.mail.as_ref().map(|m| MailSettings { notices: m.notices() }),
        brand: config.brand.brand()?,
        signup: config.signup.settings(),
    };
    let audit = MemoryAuditBuffer::default();
    let limits = config.limits.limits();
    let app = App::new(settings, master, store, SystemClock, OsRandom, audit, limits, mail)?;
    Ok(Arc::new(app.with_policy(config.policy.settings())))
}

/// Stores the audit rows of reads, removes old audit rows and runs the background work of the account API. `mail`:
/// that work sends the waiting mails too; without it, a mail worker sends them.
async fn housekeeping<P: Ports>(
    app: Arc<App<P>>,
    accounts: Arc<Accounts<P>>,
    keep: Audit,
    mail: bool,
    mut stopped: tokio::sync::oneshot::Receiver<()>,
) {
    let mut tick = tokio::time::interval(AUDIT_FLUSH);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let (mut last_prune, mut last_work) = (None, None);
    let due = |last: Option<tokio::time::Instant>, every| last.is_none_or(|t| t.elapsed() >= every);
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            _ = tick.tick() => {}
        }
        app.flush_audit().await.ok();
        if due(last_work, ACCOUNT_WORK) {
            if mail {
                work(accounts.as_ref()).await.ok();
            } else {
                work_without_mail(accounts.as_ref()).await.ok();
            }
            last_work = Some(tokio::time::Instant::now());
        }
        if due(last_prune, AUDIT_PRUNE) {
            app.prune_audit(keep.days, keep.ip_days).await.ok();
            last_prune = Some(tokio::time::Instant::now());
        }
    }
    app.flush_audit().await.ok();
}

/// Deletes the wraps that serve no one, once, while the server already answers: a commit carries the log head that it
/// read, so it is safe beside requests. Writes counts only, never an ID.
async fn forget_past_wraps<P: Ports>(app: Arc<App<P>>) {
    use std::io::Write as _;
    let line = match app.forget_past_wraps(true).await {
        Ok(f) if f.wraps == 0 && f.skipped == 0 => return,
        Ok(f) => admin::forgotten(&f, false),
        Err(_) => {
            "the cleanup of wraps that serve no one could not list the projects; it runs again at the next start\n"
                .into()
        }
    };
    write!(std::io::stderr(), "secrets-server: {line}").ok();
}

/// Sends the waiting mails every few seconds until `stop`. A send that started ends before it stops.
async fn mail_worker<P: Ports>(accounts: Arc<Accounts<P>>, stop: impl Future<Output = ()>) {
    let mut tick = tokio::time::interval(ACCOUNT_WORK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut stop = std::pin::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            _ = tick.tick() => {}
        }
        deliver(accounts.as_ref()).await.ok();
    }
}

async fn serve<S: Store + Clone + 'static>(
    store: S,
    config: &Config,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), StartError> {
    let master = master()?;
    let separate = separate_worker(config);
    let app = app(store, config, &master, !separate)?;
    let options = HttpOptions { web_bundle: web_bundle(config)?, ..http_options(config) };
    let accounts = accounts(&app, &master, &options).map_err(|_| StartError::Accounts)?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let work = tokio::spawn(housekeeping(Arc::clone(&app), Arc::clone(&accounts), config.audit, !separate, stopped));
    tokio::spawn(forget_past_wraps(Arc::clone(&app)));
    let routes = router_with(app, &accounts, options, StdoutSink);
    let served = axum::serve(listener, routes.into_make_service_with_connect_info::<std::net::SocketAddr>())
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|_| StartError::Serve);
    drop(stop);
    work.await.map_err(|_| StartError::Serve)?;
    served
}

fn read_secret_file(path: &str) -> Result<Vec<u8>, StartError> {
    secret_file(path).map_err(|e| match e {
        FileError::Permissions => StartError::Permissions(path.into()),
        FileError::Read | FileError::Text => StartError::Read(path.into()),
    })
}

pub enum Task<'a> {
    Serve(TcpListener, std::pin::Pin<Box<dyn Future<Output = ()> + Send>>),
    /// Sends the waiting mails until the future ends. Opens no listener.
    MailWorker(std::pin::Pin<Box<dyn Future<Output = ()> + Send>>),
    Admin(Admin<'a>),
}

/// Who sends the mails: `off`, `in-process` or `separate`.
fn mail_mode(config: &Config) -> &'static str {
    match config.mail.as_ref().map(|m| m.worker) {
        None => "off",
        Some(Worker::InProcess) => "in-process",
        Some(Worker::Separate) => "separate",
    }
}

async fn run_mail_worker<S: Store + Clone + 'static>(
    store: S,
    config: &Config,
    stop: impl Future<Output = ()>,
) -> Result<(), StartError> {
    match config.mail.as_ref().map(|m| m.worker) {
        None => return Err(StartError::MailOff),
        Some(Worker::InProcess) => return Err(StartError::WorkerInProcess),
        Some(Worker::Separate) => {}
    }
    let master = master()?;
    let app = app(store, config, &master, true)?;
    let accounts = accounts(&app, &master, &http_options(config)).map_err(|_| StartError::Accounts)?;
    mail_worker(accounts, stop).await;
    Ok(())
}

fn admin_error(who: &str, email: &str, e: AdminError) -> StartError {
    match e {
        AdminError::NotFound => StartError::NoAccount(who.into()),
        AdminError::LastAdmin => StartError::LastAdmin(who.into()),
        AdminError::Address => StartError::Address(email.into()),
        AdminError::Taken => StartError::Taken(email.into()),
        AdminError::App(e) => app_error(email, &e),
    }
}

fn app_error(email: &str, e: &AppError) -> StartError {
    match e {
        AppError::Auth(auth_chad_core::Code::InvalidRequest) => StartError::Address(email.into()),
        AppError::Conflict(secrets_server_app::Conflict::Duplicate) => StartError::Taken(email.into()),
        AppError::MailOff => StartError::MailOff,
        AppError::MailFailed => StartError::MailFailed,
        _ => StartError::Database,
    }
}

/// Runs the task. Returns what to print.
async fn run_task<S: Store + Clone + 'static>(store: S, config: &Config, task: Task<'_>) -> Result<String, StartError> {
    let admin = match task {
        Task::Serve(listener, shutdown) => {
            return serve(store, config, listener, shutdown).await.map(|()| String::new());
        }
        Task::MailWorker(stop) => return run_mail_worker(store, config, stop).await.map(|()| String::new()),
        Task::Admin(admin) => admin,
    };
    let app = app(store, config, &master()?, true)?;
    match admin {
        Admin::Invite { email, admin } => {
            let made = app.host_invite(email, admin).await.map_err(|e| app_error(email, &e))?;
            Ok(admin::invite(&made))
        }
        Admin::SetEmail { who, email } => {
            let change = app.set_email(who, email).await.map_err(|e| admin_error(who, email, e))?;
            Ok(admin::email_change(&change))
        }
        Admin::MailTest { email } => {
            let to = app.mail_test(email).await.map_err(|e| app_error(email, &e))?;
            Ok(format!("sent a test mail to {to}\n"))
        }
        Admin::Users { json } => {
            let users = app.users().await.map_err(|_| StartError::Database)?;
            Ok(admin::users(&users, json))
        }
        Admin::Access { who, disable, dry_run, revoke_machines } => {
            let options = AccessOptions { disable, revoke_machines, apply: !dry_run };
            let plan = app.set_access(who, options).await.map_err(|e| admin_error(who, who, e))?;
            Ok(admin::plan(&plan, dry_run))
        }
        Admin::Activity { limit, json } => {
            let rows = app.activity(limit).await.map_err(|_| StartError::Database)?;
            Ok(admin::activity(&rows, json, config.audit.ip_days > 0))
        }
        Admin::MailStatus { json } => {
            let status = app.mail_status().await.map_err(|_| StartError::Database)?;
            Ok(admin::mail_status(&status, mail_mode(config), json))
        }
        Admin::ForgetPastWraps { dry_run } => {
            let done = app.forget_past_wraps(!dry_run).await.map_err(|_| StartError::Database)?;
            Ok(admin::forgotten(&done, dry_run))
        }
        Admin::Suites { json } => {
            let status = app.suite_status().await.map_err(|_| StartError::Database)?;
            Ok(admin::suites(&status, json))
        }
    }
}

pub async fn start(config: Config, task: Task<'_>) -> Result<String, StartError> {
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

#[cfg(all(test, feature = "sqlite"))]
#[allow(clippy::unwrap_used)]
mod tests {
    use secrets_core::id::Id;
    use secrets_server_app::{AuditAction, AuditBuffer, AuditEvent, AuditStore};
    use secrets_store_sqlite::SqliteStore;

    use super::*;

    const TEXT: &str = "issuer = \"https://api.example.com\"\nweb_origins = [\"https://secrets.example.com\"]";

    #[tokio::test]
    async fn buffered_audit_rows_are_stored_at_shutdown() {
        let config = crate::config::load(TEXT, |_| None).unwrap();
        let dir = std::env::temp_dir().join(format!("secrets-audit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = SqliteStore::open(&dir.join("s.db"), 2).unwrap();
        let app = app(store.clone(), &config, &[1; 32], true).unwrap();
        let accounts = accounts(&app, &[1; 32], &http_options(&config)).unwrap();
        let project = Id::from_bytes([1; 16]);
        let event = |time, ip: Option<[u8; 4]>| AuditEvent {
            time: UnixTime(time),
            actor: None,
            device: None,
            ip: ip.map(Into::into),
            action: AuditAction::SecretRead,
            project: Some(project),
            env: None,
            secret: None,
            number: None,
        };
        let now = SystemClock.now().0;
        let last_week = event(now - 7 * 86_400, Some([203, 0, 113, 7]));
        let last_month = event(now - 40 * 86_400, Some([203, 0, 113, 7]));
        store.append_audit(&[event(now - 400 * 86_400, None), last_month, last_week]).await.unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(housekeeping(Arc::clone(&app), accounts, config.audit, true, stopped));
        while store.audit(&project, None, 10).await.unwrap().len() != 2 {
            tokio::task::yield_now().await;
        }
        app.audit_buffer().push(event(now, None)).unwrap();
        drop(stop);
        task.await.unwrap();
        let rows: Vec<AuditEvent> =
            store.audit(&project, None, 10).await.unwrap().into_iter().map(|(_, e)| e).collect();
        assert_eq!(rows, vec![event(now, None), last_week, AuditEvent { ip: None, ..last_month }]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn admin_commands_on_a_sqlite_database() {
        use secrets_server_app::ProjectStore;
        use secrets_store_tests::fixtures::{
            DEVICE, ENV, PROJECT, Person, device_keys, new_project, seed_device, seed_legacy_user, seed_session,
            seed_user,
        };
        let dir = std::env::temp_dir().join(format!("secrets-admin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("s.db");
        let config =
            crate::config::load(&format!("{TEXT}\ndatabase = \"sqlite://{}\"", db.display()), |_| None).unwrap();
        let store = SqliteStore::open(&db, 2).unwrap();
        let (alice, root, carol) = (Person::new(1), Person::new(2), Person::new(3));
        seed_user(&store, &root, "root", true).await;
        seed_user(&store, &alice, "alice", false).await;
        seed_legacy_user(&store, &carol, "carol", false).await;
        let (entries, wraps) = new_project(&alice, &PROJECT);
        app(store.clone(), &config, &[1; 32], true)
            .unwrap()
            .create_project(&alice.principal(), &entries, &wraps)
            .await
            .unwrap();
        seed_device(&store, &alice, &DEVICE, &device_keys()).await;
        seed_session(&store, &alice, "alice-token", &[5; 32]).await;
        let run = |a| start(config.clone(), Task::Admin(a));
        let users = run(Admin::Users { json: false }).await.unwrap();
        assert!(users.contains("\n@carol (no email)\tcarol\t1970-01-01T00:00:01Z\t"), "{users}");
        assert!(users.starts_with("alice@example.com\talice\t1970-01-01T00:00:01Z\t-\t-\tenabled\t1\t1\n"), "{users}");
        let set = run(Admin::SetEmail { who: "@carol", email: "Carol@Example.com" }).await.unwrap();
        assert_eq!(set, "the account now has the address Carol@example.com\n");
        let taken = run(Admin::SetEmail { who: "carol@example.com", email: "alice@example.com" }).await;
        assert!(matches!(taken, Err(StartError::Taken(_))));
        let handle_gone = run(Admin::SetEmail { who: "carol", email: "c@example.com" }).await;
        assert!(matches!(handle_gone, Err(StartError::NoAccount(_))), "the handle works only until an address");
        let bad = run(Admin::SetEmail { who: "carol@example.com", email: "carol" }).await;
        assert!(matches!(bad, Err(StartError::Address(_))));
        let users = run(Admin::Users { json: false }).await.unwrap();
        assert!(users.contains("Carol@example.com\tcarol\t") && !users.contains("@carol"), "{users}");
        let mail = run(Admin::MailTest { email: "alice@example.com" }).await;
        assert!(matches!(mail, Err(StartError::MailOff)));
        let status = run(Admin::MailStatus { json: false }).await.unwrap();
        assert_eq!(status, "mail\toff\nwaiting\t0\noldest_age_seconds\t-\nretried\t0\n");
        let dry = run(Admin::ForgetPastWraps { dry_run: true }).await.unwrap();
        assert_eq!(
            dry,
            "would delete 0 wraps that serve no one in 0 projects; skipped 0 projects (log not verified or changed)\n"
        );
        let suites = run(Admin::Suites { json: false }).await.unwrap();
        assert!(suites.starts_with("device_envelopes_xwing\t0\ndevice_envelopes_x25519\t1\n"), "{suites}");
        assert!(suites.contains("\nwraps_xwing\t1\nwraps_x25519\t0\n"), "{suites}");
        assert!(!suites.contains("alice") && !suites.contains(PROJECT.encode().as_str()), "{suites}");
        let dry = run(Admin::Access { who: "alice@example.com", disable: true, dry_run: true, revoke_machines: false })
            .await
            .unwrap();
        assert!(
            dry.contains(
                "revoke 1 user devices\ndelete 0 open server invites of alice@example.com\nmark 1 environments in 1 projects"
            ),
            "{dry}"
        );
        assert_eq!(store.rotation_required(&PROJECT).await.unwrap(), Vec::new());
        run(Admin::Access { who: "alice@example.com", disable: true, dry_run: false, revoke_machines: false })
            .await
            .unwrap();
        assert_eq!(store.rotation_required(&PROJECT).await.unwrap(), vec![ENV]);
        let users = run(Admin::Users { json: false }).await.unwrap();
        assert!(
            users.contains("alice@example.com\talice\t1970-01-01T00:00:01Z\t") && users.contains("\tdisabled\t1\t0\n"),
            "{users}"
        );
        let last =
            run(Admin::Access { who: "root@example.com", disable: true, dry_run: false, revoke_machines: false }).await;
        assert!(matches!(last, Err(StartError::LastAdmin(_))));
        run(Admin::Access { who: "alice@example.com", disable: false, dry_run: false, revoke_machines: false })
            .await
            .unwrap();
        let activity = run(Admin::Activity { limit: 10, json: false }).await.unwrap();
        assert!(activity.contains("\talice@example.com\tenable\t"), "{activity}");
        assert!(activity.contains("\tCarol@example.com\temail_set\t"), "{activity}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn mail_status_counts_waiting_mail_in_sqlite() {
        let dir = std::env::temp_dir().join(format!("secrets-mail-status-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let text = format!(
            "{TEXT}\ndatabase = \"sqlite://{}\"\n[mail]\nworker = \"separate\"\nhost = \"smtp.example.com\"\nfrom = \"secrets@example.com\"",
            dir.join("s.db").display()
        );
        let config = crate::config::load(&text, |_| None).unwrap();
        let run = |a| start(config.clone(), Task::Admin(a));
        let made = run(Admin::Invite { email: "jane@example.com", admin: false }).await.unwrap();
        assert!(made.contains("\nmailed to jane@example.com"), "{made}");
        let status = run(Admin::MailStatus { json: true }).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&status).unwrap();
        assert_eq!(
            (&parsed["mail"], &parsed["waiting"], &parsed["retried"]),
            (&"separate".into(), &1.into(), &0.into())
        );
        assert!(!status.contains("jane"), "{status}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_a_bundle_directory() {
        let dir = std::env::temp_dir().join(format!("secrets-bundle-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("signup")).unwrap();
        for (name, text) in [("index.html", "i"), ("signup/index.html", "s"), ("_headers", "/*\n  X-A: 1\n")] {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let config =
            crate::config::load(&format!("{TEXT}\nserve_web_bundle = \"{}\"", dir.display()), |_| None).unwrap();
        let mut files = read_bundle(&dir).unwrap();
        files.sort();
        let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["_headers", "index.html", "signup/index.html"]);
        assert!(web_bundle(&config).unwrap().is_some());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hostname", dir.join("link.txt")).unwrap();
            assert!(matches!(read_bundle(&dir), Err(StartError::WebBundle(_))));
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(matches!(web_bundle(&config), Err(StartError::Read(_))));
    }

    #[test]
    fn zero_ip_days_hides_addresses() {
        let options = |extra: &str| http_options(&crate::config::load(&format!("{TEXT}{extra}"), |_| None).unwrap());
        assert!(!options("").hide_ips);
        assert!(options("\n[audit]\nip_days = 0").hide_ips);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod mail_tests {
    use std::time::Duration;

    use secrets_core::testing::ManualClock;
    use secrets_server_app::{MailError, MailTransport, MemoryMail, Message};
    use secrets_store_tests::MemStore;
    use secrets_store_tests::fixtures::{ISSUER, MASTER, MemApp, NOW, SeqRandom, WEB_APP, mem_app, queued};

    use super::*;

    const TEXT: &str = "issuer = \"https://api.example.com\"\nweb_origins = [\"https://secrets.example.com\"]";
    const MAIL: &str = "[mail]\nhost = \"smtp.example.com\"\nfrom = \"secrets@example.com\"";

    fn config(extra: &str) -> Config {
        crate::config::load(&format!("{TEXT}\n{extra}"), |_| None).unwrap()
    }

    /// An application that mails, its account API, its outbox and what it sent.
    fn mailing() -> (Arc<App<secrets_store_tests::fixtures::MemPorts>>, MemStore, Arc<MemoryMail>, Arc<ManualClock>) {
        let MemApp { app, store, clock, mail } = mem_app();
        (Arc::new(app), store, mail, clock)
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_with_a_separate_worker_queues_and_never_sends() {
        let (app, store, mail, _) = mailing();
        let accounts = accounts(&app, &MASTER, &HttpOptions::default()).unwrap();
        app.host_invite("jane@example.com", false).await.unwrap();
        let keep = config("").audit;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(housekeeping(Arc::clone(&app), Arc::clone(&accounts), keep, false, stopped));
        tokio::time::sleep(Duration::from_secs(60)).await;
        drop(stop);
        server.await.unwrap();
        assert_eq!(mail.sent().len(), 0);
        assert_eq!(queued(&store).len(), 1);
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(housekeeping(Arc::clone(&app), accounts, keep, true, stopped));
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(stop);
        server.await.unwrap();
        assert_eq!(mail.sent().len(), 1, "in process, the server sends");
        assert_eq!(queued(&store).len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_mail_worker_sends_waiting_mail_until_it_stops() {
        let (app, store, mail, _) = mailing();
        let accounts = accounts(&app, &MASTER, &HttpOptions::default()).unwrap();
        app.host_invite("jane@example.com", false).await.unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let worker = tokio::spawn(mail_worker(accounts, async move {
            stopped.await.ok();
        }));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(mail.sent().len(), 1);
        app.host_invite("john@example.com", false).await.unwrap();
        tokio::time::sleep(ACCOUNT_WORK).await;
        assert_eq!(mail.sent().len(), 2);
        assert_eq!(queued(&store).len(), 0);
        stop.send(()).unwrap();
        worker.await.unwrap();
    }

    #[tokio::test]
    async fn a_failed_send_waits_for_its_lease() {
        let (app, _, mail, clock) = mailing();
        let first = accounts(&app, &MASTER, &HttpOptions::default()).unwrap();
        let second = accounts(&app, &MASTER, &HttpOptions::default()).unwrap();
        app.host_invite("jane@example.com", false).await.unwrap();
        mail.fail(true);
        assert_eq!(deliver(first.as_ref()).await.unwrap(), 0);
        mail.fail(false);
        assert_eq!(deliver(second.as_ref()).await.unwrap(), 0, "the lease of the failed send holds");
        clock.advance(60);
        assert_eq!(deliver(second.as_ref()).await.unwrap(), 1);
        assert_eq!(deliver(first.as_ref()).await.unwrap(), 0);
        assert_eq!(mail.sent().len(), 1);
    }

    /// A transport that holds each send until the test releases it.
    #[derive(Default)]
    struct Gate {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
        sent: MemoryMail,
    }

    impl MailTransport for Gate {
        async fn send(&self, message: &Message) -> Result<(), MailError> {
            self.entered.notify_one();
            self.release.notified().await;
            self.sent.send(message).await
        }
    }

    struct GatePorts;

    impl Ports for GatePorts {
        type Store = MemStore;
        type Clock = Arc<ManualClock>;
        type Random = SeqRandom;
        type Audit = MemoryAuditBuffer;
        type Mail = Arc<Gate>;
        type Entitlements = Limits;
    }

    fn gated(store: &MemStore, clock: &Arc<ManualClock>, gate: &Arc<Gate>) -> Arc<App<GatePorts>> {
        let settings = Settings {
            issuer: ISSUER.into(),
            web_app: WEB_APP.into(),
            web_origins: vec![WEB_APP.into()].into(),
            rp_id: "secrets.example.com".into(),
            auth_path: "/v1/auth".into(),
            server_version: "0.0.0",
            mail: Some(MailSettings { notices: secrets_server_app::Notices::ALL }),
            brand: secrets_server_app::Brand::SECRETSCHAD,
            signup: secrets_server_app::SignupSettings::default(),
        };
        let (random, audit, limits) = (SeqRandom::default(), MemoryAuditBuffer::default(), Limits::default());
        let app =
            App::new(settings, &MASTER, store.clone(), Arc::clone(clock), random, audit, limits, Arc::clone(gate));
        Arc::new(app.unwrap())
    }

    #[tokio::test]
    async fn two_workers_send_a_mail_once() {
        let (store, clock, gate) = (MemStore::default(), Arc::new(ManualClock::new(NOW)), Arc::new(Gate::default()));
        let (one, two) = (gated(&store, &clock, &gate), gated(&store, &clock, &gate));
        one.host_invite("jane@example.com", false).await.unwrap();
        let first = accounts(&one, &MASTER, &HttpOptions::default()).unwrap();
        let second = accounts(&two, &MASTER, &HttpOptions::default()).unwrap();
        let sending = tokio::spawn(async move { deliver(first.as_ref()).await.unwrap() });
        gate.entered.notified().await;
        assert_eq!(deliver(second.as_ref()).await.unwrap(), 0, "the first worker holds the lease");
        gate.release.notify_one();
        assert_eq!(sending.await.unwrap(), 1);
        assert_eq!(deliver(second.as_ref()).await.unwrap(), 0);
        assert_eq!(gate.sent.sent().len(), 1);
    }

    #[tokio::test]
    async fn the_mail_worker_needs_a_separate_worker() {
        let run = |c: Config| async move { run_mail_worker(MemStore::default(), &c, std::future::ready(())).await };
        assert!(matches!(run(config("")).await, Err(StartError::MailOff)));
        assert!(matches!(run(config(MAIL)).await, Err(StartError::WorkerInProcess)));
        assert!(matches!(
            run(config(&format!("{MAIL}\nworker = \"in-process\""))).await,
            Err(StartError::WorkerInProcess)
        ));
        run(config(&format!("{MAIL}\nworker = \"separate\""))).await.unwrap();
    }

    #[test]
    fn only_a_process_that_sends_reads_the_smtp_credentials() {
        let login = "username_file = \"/nonexistent/smtp-username\"\npassword_file = \"/nonexistent/smtp-password\"";
        let separate = config(&format!("{MAIL}\nworker = \"separate\"\n{login}"));
        assert!(separate_worker(&separate));
        assert!(app(MemStore::default(), &separate, &MASTER, false).is_ok());
        assert!(matches!(app(MemStore::default(), &separate, &MASTER, true), Err(StartError::Read(_))));
        assert!(!separate_worker(&config(MAIL)) && !separate_worker(&config("")));
        assert_eq!(
            [mail_mode(&config("")), mail_mode(&config(MAIL)), mail_mode(&separate)],
            ["off", "in-process", "separate"]
        );
    }
}
