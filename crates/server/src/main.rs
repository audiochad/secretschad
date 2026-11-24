mod config;
mod wiring;

use std::io::Write;
use std::process::ExitCode;

use crate::wiring::StartError;

const USAGE: &str = "usage: secrets-server [--config PATH] | --version";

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

fn config_path(args: &[String]) -> Result<Option<&str>, String> {
    match args {
        [] => Ok(Some(config::DEFAULT_PATH)),
        [flag] if flag == "--version" => Ok(None),
        [flag, path] if flag == "--config" => Ok(Some(path)),
        _ => Err(USAGE.into()),
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(path) = config_path(args)? else {
        writeln!(std::io::stdout(), "secrets-server {}", env!("CARGO_PKG_VERSION")).ok();
        return Ok(());
    };
    let text = std::fs::read_to_string(path).map_err(|_| StartError::Read(path.into()).to_string())?;
    let config = config::load(&text, |k| std::env::var(k).ok()).map_err(|e| e.to_string())?;
    let runtime =
        tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|_| "cannot start the runtime")?;
    runtime
        .block_on(async {
            let listener = wiring::bind(&config).await?;
            wiring::start(config, listener, wiring::shutdown_signal()).await
        })
        .map_err(|e| e.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn arguments() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(config_path(&s(&[])), Ok(Some(config::DEFAULT_PATH)));
        assert_eq!(config_path(&s(&["--version"])), Ok(None));
        assert_eq!(config_path(&s(&["--config", "/x.toml"])), Ok(Some("/x.toml")));
        assert!(config_path(&s(&["--config"])).is_err());
        assert!(config_path(&s(&["serve"])).is_err());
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
            let server = tokio::spawn(wiring::start(config, listener, async move {
                stopped.await.ok();
            }));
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
            stop.send(()).unwrap();
            server.await.unwrap().unwrap();
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
