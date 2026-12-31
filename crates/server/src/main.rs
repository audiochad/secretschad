mod admin;
mod agent;
mod config;
mod setup;
mod smtp;
mod wiring;

use std::io::Write;
use std::process::ExitCode;

use crate::admin::Admin;
use crate::wiring::StartError;

const USAGE: &str = "usage: secrets-server [--config PATH] | agent | --version
       secrets-server [--config PATH] mail-worker
       secrets-server [--config PATH] admin invite EMAIL [--admin]
       secrets-server [--config PATH] admin users [--json]
       secrets-server [--config PATH] admin disable|enable EMAIL [--dry-run] [--revoke-machines]
       secrets-server [--config PATH] admin set-email EMAIL|HANDLE NEW_EMAIL
       secrets-server [--config PATH] admin mail-test EMAIL
       secrets-server [--config PATH] admin mail-status [--json]
       secrets-server [--config PATH] admin suites [--json]
       secrets-server [--config PATH] admin forget-past-wraps [--dry-run]
       secrets-server [--config PATH] admin activity [--limit N] [--json]
       secrets-server setup --deployment separate|edge|server --domain NAME [--api-domain NAME] --out DIR [--database URL] [--listen ADDR]
         [--brand-name NAME] [--logo FILE] [--accent #RRGGBB] [--mail-worker in-process|separate] [--dry-run]";

const USAGE_ERROR: u8 = 2;

#[derive(Debug, PartialEq, Eq)]
struct Failure {
    code: u8,
    message: String,
}

impl Failure {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }

    fn usage(message: impl Into<String>) -> Self {
        Self::new(USAGE_ERROR, message)
    }
}

impl From<StartError> for Failure {
    fn from(e: StartError) -> Self {
        Self::new(e.exit_code(), e.to_string())
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            writeln!(std::io::stderr(), "secrets-server: {}", failure.message).ok();
            ExitCode::from(failure.code)
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Command<'a> {
    Version,
    Agent,
    Serve(&'a str),
    MailWorker(&'a str),
    Admin(&'a str, Admin<'a>),
    Setup(setup::Args<'a>),
}

fn command(args: &[String]) -> Result<Command<'_>, Failure> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["--version"] => Ok(Command::Version),
        ["agent"] => Ok(Command::Agent),
        [] => Ok(Command::Serve(config::DEFAULT_PATH)),
        ["--config", path] => Ok(Command::Serve(path)),
        ["mail-worker"] => Ok(Command::MailWorker(config::DEFAULT_PATH)),
        ["--config", path, "mail-worker"] => Ok(Command::MailWorker(path)),
        ["admin", rest @ ..] => admin(config::DEFAULT_PATH, rest),
        ["--config", path, "admin", rest @ ..] => admin(path, rest),
        ["setup", flags @ ..] => {
            setup::args(flags).map(Command::Setup).map_err(|e| Failure::usage(format!("{e}\n{USAGE}")))
        }
        _ => Err(Failure::usage(USAGE)),
    }
}

fn admin<'a>(path: &'a str, words: &[&'a str]) -> Result<Command<'a>, Failure> {
    admin::parse(words).map(|a| Command::Admin(path, a)).ok_or_else(|| Failure::usage(USAGE))
}

enum Mode<'a> {
    Serve,
    MailWorker,
    Admin(Admin<'a>),
}

fn run(args: &[String]) -> Result<(), Failure> {
    let (path, task) = match command(args)? {
        Command::Version => {
            writeln!(std::io::stdout(), "secrets-server {}", env!("CARGO_PKG_VERSION")).ok();
            return Ok(());
        }
        Command::Agent => {
            write!(std::io::stdout(), "{}", agent::GUIDE).ok();
            return Ok(());
        }
        Command::Serve(path) => (path, Mode::Serve),
        Command::MailWorker(path) => (path, Mode::MailWorker),
        Command::Admin(path, admin) => (path, Mode::Admin(admin)),
        Command::Setup(args) => {
            let out = setup::run(&setup::StdDisk, &args).map_err(|e| Failure::new(1, e))?;
            write!(std::io::stdout(), "{out}").ok();
            return Ok(());
        }
    };
    let text = std::fs::read_to_string(path).map_err(|_| StartError::Read(path.into()))?;
    let config = config::load(&text, |k| std::env::var(k).ok()).map_err(StartError::from)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| Failure::new(1, "cannot start the runtime"))?;
    let out = runtime.block_on(async {
        let task = match task {
            Mode::Admin(admin) => wiring::Task::Admin(admin),
            Mode::MailWorker => wiring::Task::MailWorker(Box::pin(wiring::shutdown_signal())),
            Mode::Serve => wiring::Task::Serve(wiring::bind(&config).await?, Box::pin(wiring::shutdown_signal())),
        };
        wiring::start(config, task).await
    })?;
    write!(std::io::stdout(), "{out}").ok();
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn arguments() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let admin = |path, a| Ok(Command::Admin(path, a));
        assert_eq!(command(&s(&[])), Ok(Command::Serve(config::DEFAULT_PATH)));
        assert_eq!(command(&s(&["--version"])), Ok(Command::Version));
        assert_eq!(command(&s(&["agent"])), Ok(Command::Agent));
        assert_eq!(command(&s(&["--config", "/x.toml"])), Ok(Command::Serve("/x.toml")));
        assert_eq!(command(&s(&["mail-worker"])), Ok(Command::MailWorker(config::DEFAULT_PATH)));
        assert_eq!(command(&s(&["--config", "/x.toml", "mail-worker"])), Ok(Command::MailWorker("/x.toml")));
        assert_eq!(
            command(&s(&["admin", "invite", "jane@example.com"])),
            admin(config::DEFAULT_PATH, Admin::Invite { email: "jane@example.com", admin: false })
        );
        assert_eq!(
            command(&s(&["--config", "/x.toml", "admin", "disable", "alice", "--dry-run"])),
            admin("/x.toml", Admin::Access { who: "alice", disable: true, dry_run: true, revoke_machines: false })
        );
        assert_eq!(
            command(&s(&["admin", "users", "--json"])),
            admin(config::DEFAULT_PATH, Admin::Users { json: true })
        );
        for bad in [
            &["agent", "--json"][..],
            &["admin", "invite"],
            &["admin", "invite", "--root"],
            &["admin", "invite", "--admin", "--admin"],
            &["admin"],
            &["--config"],
            &["serve"],
            &["mail-worker", "--config", "/x.toml"],
            &["mail-worker", "now"],
            &["setup", "--domain"],
        ] {
            assert_eq!(command(&s(bad)).map_err(|f| f.code), Err(USAGE_ERROR), "{bad:?}");
        }
    }

    #[test]
    fn exit_codes() {
        assert_eq!(Failure::from(StartError::NoAccount("x".into())).code, 5);
        assert_eq!(Failure::from(StartError::LastAdmin("x".into())).code, 1);
        assert_eq!(Failure::from(StartError::Database).code, 1);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn serves_health_and_discovery_from_sqlite() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = std::env::temp_dir().join(format!("secrets-server-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let text = format!(
            "public_listen = \"127.0.0.1:0\"\ndatabase = \"sqlite://{}\"\nissuer = \"http://localhost:8470\"\nweb_origins = [\"http://localhost:3000\"]",
            dir.join("s.db").display()
        );
        let config = config::load(&text, |_| None).unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let listener = wiring::bind(&config).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let shutdown = Box::pin(async move {
                stopped.await.ok();
            });
            let invite_config = config.clone();
            let server = tokio::spawn(wiring::start(config, wiring::Task::Serve(listener, shutdown)));
            for (path, expect) in
                [("/healthz", "ok"), ("/.well-known/secrets-server", "\"issuer\":\"http://localhost:8470\"")]
            {
                let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
                conn.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                let mut out = String::new();
                conn.read_to_string(&mut out).await.unwrap();
                assert!(out.starts_with("HTTP/1.1 200"), "{out}");
                assert!(out.contains(expect), "{out}");
                assert!(out.to_ascii_lowercase().contains("cache-control: no-store"));
            }
            let task = |a| wiring::start(invite_config.clone(), wiring::Task::Admin(a));
            let link = task(Admin::Invite { email: "root@example.com", admin: true }).await.unwrap();
            assert!(link.starts_with("http://localhost:3000/signup?invite="), "{link}");
            assert!(link.contains("\nfor root@example.com: send it over a channel you trust"), "{link}");
            assert_eq!(task(Admin::Users { json: false }).await.unwrap(), "");
            let activity = task(Admin::Activity { limit: 10, json: false }).await.unwrap();
            assert!(activity.contains("\t-\tinvite_create"), "{activity}");
            let missing =
                task(Admin::Access { who: "nobody", disable: true, dry_run: false, revoke_machines: false }).await;
            assert!(matches!(missing, Err(StartError::NoAccount(_))));
            stop.send(()).unwrap();
            assert_eq!(server.await.unwrap().unwrap(), "");
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
