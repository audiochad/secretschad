use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

pub const DEFAULT_PATH: &str = "/etc/secrets/server.toml";
const ENV_PREFIX: &str = "SECRETS_SERVER_";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub public_listen: SocketAddr,
    #[serde(default = "default_database")]
    pub database: String,
    #[serde(default)]
    pub database_password_file: String,
    pub issuer: String,
    pub web_origins: Vec<String>,
    #[serde(default)]
    pub rp_id: String,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8470))
}

fn default_database() -> String {
    "sqlite:///var/lib/secrets/secrets.db".into()
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("config is not valid TOML or has an unknown or mistyped key: {0}")]
    Parse(String),
    #[error("issuer must be an https:// URL without a path (http:// is allowed for localhost only)")]
    Issuer,
    #[error("web_origins must list at least one https:// origin (http:// for localhost only)")]
    WebOrigins,
    #[error("rp_id must be the web origins' host or a parent domain of it")]
    RpId,
    #[error("database must start with sqlite:// or postgres://")]
    DatabaseScheme,
    #[error("this build has no {0} support")]
    NotBuilt(&'static str),
}

const KEYS: &[&str] = &["public_listen", "database", "database_password_file", "issuer", "web_origins", "rp_id"];

pub fn load(text: &str, env: impl Fn(&str) -> Option<String>) -> Result<Config, ConfigError> {
    let mut table: toml::Table = text.parse().map_err(|e: toml::de::Error| ConfigError::Parse(e.message().into()))?;
    for key in KEYS {
        let Some(value) = env(&format!("{ENV_PREFIX}{}", key.to_ascii_uppercase())) else { continue };
        let value = if *key == "web_origins" {
            toml::Value::Array(value.split(',').map(|v| toml::Value::String(v.trim().into())).collect())
        } else {
            toml::Value::String(value)
        };
        table.insert((*key).into(), value);
    }
    let mut config: Config =
        toml::Value::Table(table).try_into().map_err(|e: toml::de::Error| ConfigError::Parse(e.message().into()))?;
    config.issuer = config.issuer.trim_end_matches('/').into();
    if !origin_ok(&config.issuer) {
        return Err(ConfigError::Issuer);
    }
    for origin in &mut config.web_origins {
        *origin = origin.trim_end_matches('/').into();
    }
    if config.web_origins.is_empty() || !config.web_origins.iter().all(|o| origin_ok(o)) {
        return Err(ConfigError::WebOrigins);
    }
    if config.rp_id.is_empty() {
        config.rp_id = host(config.web_origins.first().map_or("", String::as_str)).into();
    }
    if !config.web_origins.iter().all(|o| host_matches(host(o), &config.rp_id)) {
        return Err(ConfigError::RpId);
    }
    Ok(config)
}

fn host(origin: &str) -> &str {
    let rest = origin.split_once("://").map_or(origin, |(_, r)| r);
    if rest.starts_with('[') {
        return rest.split_inclusive(']').next().unwrap_or(rest);
    }
    rest.split(':').next().unwrap_or(rest)
}

fn host_matches(host: &str, rp_id: &str) -> bool {
    host == rp_id || host.strip_suffix(rp_id).is_some_and(|p| p.ends_with('.'))
}

fn origin_ok(url: &str) -> bool {
    let host_port = |rest: &str| !rest.is_empty() && !rest.contains(['/', '?', '#', '@']);
    match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => host_port(rest),
        (_, Some(rest)) => {
            host_port(rest)
                && ["localhost", "127.0.0.1", "[::1]"]
                    .iter()
                    .any(|h| rest == *h || rest.strip_prefix(h).is_some_and(|p| p.starts_with(':')))
        }
        _ => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Database {
    Sqlite(PathBuf),
    Postgres(String),
}

impl Database {
    pub fn parse(url: &str) -> Result<Self, ConfigError> {
        if let Some(path) = url.strip_prefix("sqlite://") {
            if !cfg!(feature = "sqlite") {
                return Err(ConfigError::NotBuilt("SQLite"));
            }
            return Ok(Self::Sqlite(PathBuf::from(path)));
        }
        if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            if !cfg!(feature = "postgres") {
                return Err(ConfigError::NotBuilt("PostgreSQL"));
            }
            return Ok(Self::Postgres(url.into()));
        }
        Err(ConfigError::DatabaseScheme)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
        issuer = "https://secrets-api.example.com/"
        web_origins = ["https://secrets.example.com"]
    "#;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn defaults_and_normalization() {
        let c = load(MINIMAL, no_env).unwrap();
        assert_eq!(c.public_listen, default_listen());
        assert_eq!(c.database, "sqlite:///var/lib/secrets/secrets.db");
        assert_eq!(c.issuer, "https://secrets-api.example.com");
        assert_eq!(c.database_password_file, "");
        assert_eq!(c.rp_id, "secrets.example.com");
    }

    #[test]
    fn rp_id_rules() {
        let with = |rp: &str| load(&format!("{MINIMAL}\nrp_id = \"{rp}\""), no_env);
        assert!(with("example.com").is_ok());
        assert!(with("secrets.example.com").is_ok());
        assert_eq!(with("other.com").err(), Some(ConfigError::RpId));
        assert_eq!(with("ample.com").err(), Some(ConfigError::RpId));
        let local =
            load("issuer = \"http://localhost:8470\"\nweb_origins = [\"http://localhost:3000\"]", no_env).unwrap();
        assert_eq!(local.rp_id, "localhost");
    }

    #[test]
    fn environment_overrides_file() {
        let env = |k: &str| match k {
            "SECRETS_SERVER_DATABASE" => Some("postgres:///secrets?host=/run/postgresql".into()),
            "SECRETS_SERVER_PUBLIC_LISTEN" => Some("0.0.0.0:9000".into()),
            "SECRETS_SERVER_WEB_ORIGINS" => Some("https://secrets.example.com, https://alt.secrets.example.com".into()),
            _ => None,
        };
        let c = load(MINIMAL, env).unwrap();
        assert_eq!(c.database, "postgres:///secrets?host=/run/postgresql");
        assert_eq!(c.public_listen.port(), 9000);
        assert_eq!(c.web_origins, vec!["https://secrets.example.com", "https://alt.secrets.example.com"]);
    }

    #[test]
    fn rejects_bad_config() {
        assert!(matches!(load("issuer = 1", no_env), Err(ConfigError::Parse(_))));
        assert!(matches!(load(&format!("{MINIMAL}\ntypo = 1"), no_env), Err(ConfigError::Parse(_))));
        assert!(matches!(load(r#"web_origins = ["https://a.example.com"]"#, no_env), Err(ConfigError::Parse(_))));
        let with =
            |issuer: &str, origins: &str| load(&format!("issuer = \"{issuer}\"\nweb_origins = {origins}"), no_env);
        let ok_origins = r#"["https://secrets.example.com"]"#;
        for bad in [
            "http://secrets-api.example.com",
            "https://x.example.com/api",
            "ftp://x",
            "https://",
            "https://u@x.example.com",
        ] {
            assert_eq!(with(bad, ok_origins).err(), Some(ConfigError::Issuer), "{bad}");
        }
        for good in ["http://localhost:8470", "http://127.0.0.1", "http://[::1]:1"] {
            assert!(with(good, ok_origins).is_ok(), "{good}");
        }
        assert_eq!(with("http://localhost.evil.com", ok_origins).err(), Some(ConfigError::Issuer));
        assert_eq!(with("https://a.example.com", "[]").err(), Some(ConfigError::WebOrigins));
        assert_eq!(with("https://a.example.com", r#"["http://b.example.com"]"#).err(), Some(ConfigError::WebOrigins));
    }

    #[test]
    fn database_urls() {
        assert_eq!(Database::parse("sqlite:///var/lib/s.db"), Ok(Database::Sqlite("/var/lib/s.db".into())));
        assert_eq!(Database::parse("postgres://h/db"), Ok(Database::Postgres("postgres://h/db".into())));
        assert_eq!(Database::parse("postgresql://h/db"), Ok(Database::Postgres("postgresql://h/db".into())));
        assert_eq!(Database::parse("mysql://h/db"), Err(ConfigError::DatabaseScheme));
        assert_eq!(Database::parse("/var/lib/s.db"), Err(ConfigError::DatabaseScheme));
    }
}
