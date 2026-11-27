mod agent;
mod config;
mod setup;
mod wiring;

use std::io::Write;
use std::process::ExitCode;

use crate::wiring::StartError;

const USAGE: &str = "usage: secrets-server [--config PATH] [admin invite [--admin]] | agent | --version\n       secrets-server setup --deployment separate|edge|server --domain NAME [--api-domain NAME] --out DIR [--database URL] [--listen ADDR] [--dry-run]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            writeln!(std::io::stderr(), "secrets-server: {message}").ok();
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Command<'a> {
    Version,
    Agent,
    Serve(&'a str),
    Invite { path: &'a str, admin: bool },
    Setup(setup::Args<'a>),
}

fn command(args: &[String]) -> Result<Command<'_>, String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["--version"] => Ok(Command::Version),
        ["agent"] => Ok(Command::Agent),
        [] => Ok(Command::Serve(config::DEFAULT_PATH)),
        ["--config", path] => Ok(Command::Serve(path)),
        ["admin", "invite", flags @ ..] => invite(config::DEFAULT_PATH, flags),
        ["--config", path, "admin", "invite", flags @ ..] => invite(path, flags),
        ["setup", flags @ ..] => setup::args(flags).map(Command::Setup).map_err(|e| format!("{e}\n{USAGE}")),
        _ => Err(USAGE.into()),
    }
}

fn invite<'a>(path: &'a str, flags: &[&str]) -> Result<Command<'a>, String> {
    match flags {
        [] => Ok(Command::Invite { path, admin: false }),
        ["--admin"] => Ok(Command::Invite { path, admin: true }),
        _ => Err(USAGE.into()),
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let (path, invite) = match command(args)? {
        Command::Version => {
            writeln!(std::io::stdout(), "secrets-server {}", env!("CARGO_PKG_VERSION")).ok();
            return Ok(());
        }
        Command::Agent => {
            write!(std::io::stdout(), "{}", agent::GUIDE).ok();
            return Ok(());
        }
        Command::Serve(path) => (path, None),
        Command::Invite { path, admin } => (path, Some(admin)),
        Command::Setup(args) => {
            write!(std::io::stdout(), "{}", setup::run(&setup::StdDisk, &args)?).ok();
            return Ok(());
        }
    };
    let text = std::fs::read_to_string(path).map_err(|_| StartError::Read(path.into()).to_string())?;
    let config = config::load(&text, |k| std::env::var(k).ok()).map_err(|e| e.to_string())?;
    let runtime =
        tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|_| "cannot start the runtime")?;
    runtime
        .block_on(async {
            let task = if let Some(admin) = invite {
                wiring::Task::Invite { admin }
            } else {
                wiring::Task::Serve(wiring::bind(&config).await?, Box::pin(wiring::shutdown_signal()))
            };
            wiring::start(config, task).await
        })
        .map_err(|e| e.to_string())
        .map(|link| {
            if let Some(link) = link {
                writeln!(std::io::stdout(), "{link}").ok();
            }
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn arguments() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(command(&s(&[])), Ok(Command::Serve(config::DEFAULT_PATH)));
        assert_eq!(command(&s(&["--version"])), Ok(Command::Version));
        assert_eq!(command(&s(&["agent"])), Ok(Command::Agent));
        assert!(command(&s(&["agent", "--json"])).is_err());
        assert_eq!(command(&s(&["--config", "/x.toml"])), Ok(Command::Serve("/x.toml")));
        assert_eq!(command(&s(&["admin", "invite"])), Ok(Command::Invite { path: config::DEFAULT_PATH, admin: false }));
        assert_eq!(
            command(&s(&["admin", "invite", "--admin"])),
            Ok(Command::Invite { path: config::DEFAULT_PATH, admin: true })
        );
        assert!(command(&s(&["admin", "invite", "--root"])).is_err());
        assert!(command(&s(&["admin", "invite", "--admin", "--admin"])).is_err());
        assert_eq!(
            command(&s(&["--config", "/x.toml", "admin", "invite"])),
            Ok(Command::Invite { path: "/x.toml", admin: false })
        );
        assert!(command(&s(&["--config"])).is_err());
        assert!(command(&s(&["serve"])).is_err());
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
            let link = wiring::start(invite_config, wiring::Task::Invite { admin: true }).await.unwrap().unwrap();
            assert!(link.starts_with("http://localhost:3000/signup?invite="));
            stop.send(()).unwrap();
            assert_eq!(server.await.unwrap().unwrap(), None);
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
