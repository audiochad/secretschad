use std::net::SocketAddr;
use std::path::PathBuf;

use secrets_server_app::{CreateProjects, Limits};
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
    /// Where the account API is, below the issuer.
    #[serde(default = "default_auth_path")]
    pub auth_path: String,
    #[serde(default)]
    pub client_ip_header: String,
    /// A web bundle directory to serve for the paths outside the API (server single origin).
    #[serde(default)]
    pub serve_web_bundle: String,
    #[serde(default)]
    pub request_log: RequestLog,
    #[serde(default)]
    pub rate_limits: RateLimits,
    #[serde(default)]
    pub audit: Audit,
    #[serde(default)]
    pub limits: LimitsConfig,
}

/// Who creates projects, and how many of each thing an account or a project has. 0 is no limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    #[serde(default)]
    pub create_projects: CreateProjectsConfig,
    #[serde(default)]
    pub projects_per_account: u32,
    #[serde(default)]
    pub envs_per_project: u32,
    #[serde(default)]
    pub members_per_project: u32,
    #[serde(default)]
    pub machines_per_project: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CreateProjectsConfig {
    #[default]
    Everyone,
    Admins,
}

impl LimitsConfig {
    pub const fn limits(&self) -> Limits {
        Limits {
            create_projects: match self.create_projects {
                CreateProjectsConfig::Everyone => CreateProjects::Everyone,
                CreateProjectsConfig::Admins => CreateProjects::Admins,
            },
            projects_per_account: self.projects_per_account,
            envs_per_project: self.envs_per_project,
            members_per_project: self.members_per_project,
            machines_per_project: self.machines_per_project,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    #[serde(default = "default_audit_days")]
    pub days: u32,
    #[serde(default = "default_ip_days")]
    pub ip_days: u32,
}

impl Default for Audit {
    fn default() -> Self {
        Self { days: default_audit_days(), ip_days: default_ip_days() }
    }
}

const fn default_audit_days() -> u32 {
    365
}

const fn default_ip_days() -> u32 {
    30
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestLog {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_format")]
    pub format: String,
    #[serde(default = "default_fields")]
    pub fields: Vec<String>,
}

impl Default for RequestLog {
    fn default() -> Self {
        Self { enabled: false, format: default_format(), fields: default_fields() }
    }
}

fn default_format() -> String {
    "json".into()
}

fn default_fields() -> Vec<String> {
    ["time", "method", "route", "status", "duration_ms", "actor"].into_iter().map(String::from).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimits {
    #[serde(default = "default_auth_limit")]
    pub auth_per_minute: u32,
    #[serde(default = "default_write_limit")]
    pub writes_per_minute: u32,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self { auth_per_minute: default_auth_limit(), writes_per_minute: default_write_limit() }
    }
}

const fn default_auth_limit() -> u32 {
    20
}

const fn default_write_limit() -> u32 {
    600
}

fn default_auth_path() -> String {
    "/v1/auth".into()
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
    #[error("request_log.format must be json or logfmt, and request_log.fields must come from the fixed set")]
    RequestLog,
    #[error("rate limits must be at least 1 per minute")]
    RateLimits,
    #[error("audit.days must be at least 1")]
    Audit,
    #[error("rp_id must be the web origins' host or a parent domain of it")]
    RpId,
    #[error("auth_path must be like /v1/auth: lower-case letters, digits, '-', '_' and '/', and not a path of the API")]
    AuthPath,
    #[error("serve_web_bundle must be empty or an absolute path")]
    WebBundle,
    #[error("database must start with sqlite:// or postgres://")]
    DatabaseScheme,
    #[error("this build has no {0} support")]
    NotBuilt(&'static str),
}

const KEYS: &[&str] = &[
    "public_listen",
    "database",
    "database_password_file",
    "issuer",
    "web_origins",
    "rp_id",
    "auth_path",
    "client_ip_header",
    "serve_web_bundle",
];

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
    if !auth_path_ok(&config.auth_path) {
        return Err(ConfigError::AuthPath);
    }
    let log = &config.request_log;
    let known = [
        "time",
        "method",
        "route",
        "status",
        "duration_ms",
        "actor",
        "client_ip",
        "request_id",
        "bytes_in",
        "bytes_out",
    ];
    if !["json", "logfmt"].contains(&log.format.as_str()) || !log.fields.iter().all(|f| known.contains(&f.as_str())) {
        return Err(ConfigError::RequestLog);
    }
    if config.rate_limits.auth_per_minute == 0 || config.rate_limits.writes_per_minute == 0 {
        return Err(ConfigError::RateLimits);
    }
    if config.audit.days == 0 {
        return Err(ConfigError::Audit);
    }
    if !config.serve_web_bundle.is_empty() && !config.serve_web_bundle.starts_with('/') {
        return Err(ConfigError::WebBundle);
    }
    Ok(config)
}

/// A path of its own: not the root, and not a path of this application's routes.
fn auth_path_ok(path: &str) -> bool {
    let taken = ["/v1/me", "/v1/users", "/v1/projects", "/oauth", "/.well-known", "/healthz"];
    let under = |p: &str, of: &str| p == of || p.strip_prefix(of).is_some_and(|r| r.starts_with('/'));
    let chars = path.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_/".contains(&b));
    path.len() > 1
        && path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains("//")
        && chars
        && !taken.iter().any(|t| under(path, t) || under(t, path))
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
        assert_eq!(c.auth_path, "/v1/auth");
        assert_eq!(c.serve_web_bundle, "");
        let with = |dir: &str| load(&format!("{MINIMAL}\nserve_web_bundle = \"{dir}\""), no_env);
        assert_eq!(with("/srv/secrets-web").unwrap().serve_web_bundle, "/srv/secrets-web");
        assert_eq!(with("web").err(), Some(ConfigError::WebBundle));
    }

    #[test]
    fn auth_paths() {
        let with = |path: &str| load(&format!("{MINIMAL}\nauth_path = \"{path}\""), no_env).map(|c| c.auth_path);
        assert_eq!(with("/accounts").unwrap(), "/accounts");
        assert_eq!(with("/v2/auth").unwrap(), "/v2/auth");
        for bad in ["", "/", "auth", "/auth/", "/A", "/a//b", "/oauth", "/v1/projects/x", "/v1", "/v1/me"] {
            assert_eq!(with(bad).err(), Some(ConfigError::AuthPath), "{bad}");
        }
    }

    #[test]
    fn request_log_and_limits() {
        let c = load(MINIMAL, no_env).unwrap();
        assert!(!c.request_log.enabled);
        assert_eq!(c.rate_limits, RateLimits { auth_per_minute: 20, writes_per_minute: 600 });
        let on = load(
            &format!("{MINIMAL}\n[request_log]\nenabled = true\nformat = \"logfmt\"\nfields = [\"route\", \"status\"]"),
            no_env,
        )
        .unwrap();
        assert_eq!((on.request_log.enabled, on.request_log.fields.len()), (true, 2));
        let bad = load(&format!("{MINIMAL}\n[request_log]\nfields = [\"query\"]"), no_env);
        assert_eq!(bad.err(), Some(ConfigError::RequestLog));
        let bad = load(&format!("{MINIMAL}\n[request_log]\nformat = \"xml\""), no_env);
        assert_eq!(bad.err(), Some(ConfigError::RequestLog));
        assert_eq!(c.audit, Audit { days: 365, ip_days: 30 });
        assert_eq!(load(&format!("{MINIMAL}\n[audit]\ndays = 0"), no_env), Err(ConfigError::Audit));
        let bad = load(&format!("{MINIMAL}\n[rate_limits]\nauth_per_minute = 0"), no_env);
        assert_eq!(bad.err(), Some(ConfigError::RateLimits));
        assert!(matches!(load(&format!("{MINIMAL}\n[request_log]\nlevel = 1"), no_env), Err(ConfigError::Parse(_))));
    }

    #[test]
    fn limits() {
        assert_eq!(load(MINIMAL, no_env).unwrap().limits.limits(), Limits::default());
        let text = "[limits]\ncreate_projects = \"admins\"\nprojects_per_account = 2\nenvs_per_project = 3\n\
                    members_per_project = 4\nmachines_per_project = 5";
        let c = load(&format!("{MINIMAL}\n{text}"), no_env).unwrap();
        let want = Limits {
            create_projects: CreateProjects::Admins,
            projects_per_account: 2,
            envs_per_project: 3,
            members_per_project: 4,
            machines_per_project: 5,
        };
        assert_eq!(c.limits.limits(), want);
        let everyone = load(&format!("{MINIMAL}\n[limits]\ncreate_projects = \"everyone\""), no_env).unwrap();
        assert_eq!(everyone.limits.limits(), Limits::default());
        for bad in
            ["create_projects = \"owners\"", "projects_per_account = -1", "projects = 1", "envs_per_project = \"2\""]
        {
            assert!(
                matches!(load(&format!("{MINIMAL}\n[limits]\n{bad}"), no_env), Err(ConfigError::Parse(_))),
                "{bad}"
            );
        }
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
