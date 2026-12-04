use std::borrow::Cow;
use std::net::SocketAddr;
use std::path::PathBuf;

use secrets_core::brand::{self, Color};
use secrets_server_app::{Brand, Colors, CreateProjects, Limits, SignupMode, SignupSettings};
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
    /// Without it, the server never sends mail.
    #[serde(default)]
    pub mail: Option<Mail>,
    #[serde(default)]
    pub limits: LimitsConfig,
    /// The product name and the colors of the mails. Without it, the mails are secretschad's.
    #[serde(default)]
    pub brand: BrandConfig,
    /// Who may create an account. Without it, only server invites.
    #[serde(default)]
    pub signup: SignupConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
}

/// `[signup]`: invite only by default. `mode = "open"` needs `[mail]`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignupConfig {
    #[serde(default)]
    pub mode: SignupModeConfig,
    #[serde(default = "default_per_ip_per_hour")]
    pub per_ip_per_hour: u32,
    #[serde(default = "default_signups_per_hour")]
    pub per_hour: u32,
    #[serde(default = "default_per_domain_per_hour")]
    pub per_domain_per_hour: u32,
    #[serde(default = "default_lookups_per_day")]
    pub lookups_per_day: u32,
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

impl Default for SignupConfig {
    fn default() -> Self {
        Self {
            mode: SignupModeConfig::Invite,
            per_ip_per_hour: default_per_ip_per_hour(),
            per_hour: default_signups_per_hour(),
            per_domain_per_hour: default_per_domain_per_hour(),
            lookups_per_day: default_lookups_per_day(),
            blocked_domains: Vec::new(),
            allowed_domains: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignupModeConfig {
    #[default]
    Invite,
    Open,
}

const fn default_per_ip_per_hour() -> u32 {
    5
}

const fn default_signups_per_hour() -> u32 {
    100
}

const fn default_per_domain_per_hour() -> u32 {
    20
}

const fn default_lookups_per_day() -> u32 {
    50
}

/// `[policy]`: requirements of authchad for every login and signup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(default)]
    pub device_bound_passkeys: bool,
    #[serde(default = "default_true")]
    pub recovery_key_required: bool,
    #[serde(default)]
    pub max_proof_age_seconds: Option<u64>,
    /// authchad: from then on, a device request with an `x25519` encryption key is refused.
    #[serde(default)]
    pub x25519_requests_until: Option<EndDate>,
    /// authchad: from then on, a token answer leaves out an `x25519` device envelope.
    #[serde(default)]
    pub x25519_envelopes_until: Option<EndDate>,
    /// authchad: from then on, a recovery key verifier of Ed25519 only is refused.
    #[serde(default)]
    pub ed25519_verifier_until: Option<EndDate>,
    /// From then on, a new `x25519` wrap to a key set with an X-Wing key is refused.
    #[serde(default)]
    pub x25519_wraps_until: Option<EndDate>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            device_bound_passkeys: false,
            recovery_key_required: true,
            max_proof_age_seconds: None,
            x25519_requests_until: None,
            x25519_envelopes_until: None,
            ed25519_verifier_until: None,
            x25519_wraps_until: None,
        }
    }
}

/// An end date of the configuration: a time in UTC, written `2027-07-01T00:00:00Z`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndDate(pub u64);

impl EndDate {
    /// `YYYY-MM-DDTHH:MM:SSZ`, from 1970 to 9999. Any other form, or a date that does not exist, is `None`.
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let shape = bytes.len() == 20
            && bytes.iter().enumerate().all(|(i, c)| match i {
                4 | 7 => *c == b'-',
                10 => *c == b'T',
                13 | 16 => *c == b':',
                19 => *c == b'Z',
                _ => c.is_ascii_digit(),
            });
        if !shape {
            return None;
        }
        let number = |from: usize, to: usize| text.get(from..to)?.parse::<u64>().ok();
        let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
        let (hour, min, sec) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
        let date_ok = year >= 1970 && (1..=12).contains(&month) && (1..=31).contains(&day);
        if !date_ok || hour > 23 || min > 59 || sec > 59 {
            return None;
        }
        let secs = days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec;
        (utc_text(secs) == text).then_some(Self(secs))
    }

    const fn auth(self) -> auth_chad_core::UnixTime {
        auth_chad_core::UnixTime(self.0)
    }
}

fn utc_text(secs: u64) -> String {
    secrets_core::time::rfc3339(secrets_core::ports::UnixTime(secs)).as_str().into()
}

/// Days since 1970-01-01 of a date in the proleptic Gregorian calendar, for a year from 1970.
const fn days_from_civil(y: u64, m: u64, d: u64) -> u64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

impl<'de> Deserialize<'de> for EndDate {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).ok_or_else(|| serde::de::Error::custom("an end date is like \"2027-07-01T00:00:00Z\" (UTC)"))
    }
}

const fn default_true() -> bool {
    true
}

/// The shortest and the longest `max_proof_age_seconds`: a minute, and 90 days.
const PROOF_AGE: core::ops::RangeInclusive<u64> = 60..=90 * 24 * 60 * 60;

impl PolicyConfig {
    pub fn settings(&self) -> secrets_server_app::PolicySettings {
        secrets_server_app::PolicySettings {
            device_bound_passkeys: self.device_bound_passkeys,
            recovery_key_required: self.recovery_key_required,
            max_proof_age: self.max_proof_age_seconds,
            x25519_requests_until: self.x25519_requests_until.map(EndDate::auth),
            x25519_envelopes_until: self.x25519_envelopes_until.map(EndDate::auth),
            ed25519_verifier_until: self.ed25519_verifier_until.map(EndDate::auth),
            x25519_wraps_until: self.x25519_wraps_until.map(|e| secrets_core::ports::UnixTime(e.0)),
        }
    }

    fn check(&self) -> Result<(), ConfigError> {
        match self.max_proof_age_seconds {
            Some(age) if !PROOF_AGE.contains(&age) => Err(ConfigError::Policy),
            _ => Ok(()),
        }
    }
}

impl SignupConfig {
    pub fn settings(&self) -> SignupSettings {
        SignupSettings {
            mode: match self.mode {
                SignupModeConfig::Invite => SignupMode::Invite,
                SignupModeConfig::Open => SignupMode::Open,
            },
            per_ip_per_hour: self.per_ip_per_hour,
            per_hour: self.per_hour,
            per_domain_per_hour: self.per_domain_per_hour,
            lookups_per_day: self.lookups_per_day,
            blocked_domains: self.blocked_domains.clone(),
            allowed_domains: self.allowed_domains.clone(),
        }
    }

    fn check(&self, mail: bool) -> Result<(), ConfigError> {
        if self.mode == SignupModeConfig::Open && !mail {
            return Err(ConfigError::SignupMail);
        }
        let limit_ok = |n: u32| (1..=secrets_server_app::MAX_PER_HOUR).contains(&n);
        let limits = [self.per_ip_per_hour, self.per_hour, self.per_domain_per_hour, self.lookups_per_day];
        if !limits.into_iter().all(limit_ok) {
            return Err(ConfigError::SignupLimits);
        }
        let list_ok = |list: &[String]| {
            let mut sorted: Vec<&str> = list.iter().map(String::as_str).collect();
            sorted.sort_unstable();
            sorted.dedup();
            list.len() <= secrets_server_app::MAX_DOMAINS
                && sorted.len() == list.len()
                && list.iter().all(|d| secrets_server_app::valid_domain(d))
        };
        let both = self.blocked_domains.iter().any(|d| self.allowed_domains.contains(d));
        if !list_ok(&self.blocked_domains) || !list_ok(&self.allowed_domains) || both {
            return Err(ConfigError::SignupDomains);
        }
        Ok(())
    }
}

/// `[brand]`: every key is optional, and replaces the value of secretschad's brand.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandConfig {
    pub name: Option<String>,
    pub dot: Option<bool>,
    pub ink: Option<String>,
    pub cream: Option<String>,
    pub page: Option<String>,
    pub soft: Option<String>,
    pub dash: Option<String>,
    pub lime: Option<String>,
    pub coral: Option<String>,
    pub blue: Option<String>,
}

impl BrandConfig {
    /// The brand of the mails, or why it is not valid.
    pub fn brand(&self) -> Result<Brand, ConfigError> {
        let base = Brand::SECRETSCHAD;
        let name = match &self.name {
            Some(name) if brand::name_ok(name) => Cow::Owned(name.clone()),
            Some(_) => return Err(ConfigError::BrandName),
            None => base.name,
        };
        let color = |value: &Option<String>, default: Color| match value {
            Some(text) => Color::parse(text).ok_or(ConfigError::BrandColor),
            None => Ok(default),
        };
        let d = base.colors;
        let colors = Colors {
            ink: color(&self.ink, d.ink)?,
            cream: color(&self.cream, d.cream)?,
            page: color(&self.page, d.page)?,
            soft: color(&self.soft, d.soft)?,
            dash: color(&self.dash, d.dash)?,
            lime: color(&self.lime, d.lime)?,
            coral: color(&self.coral, d.coral)?,
            blue: color(&self.blue, d.blue)?,
        };
        Ok(Brand { name, dot: self.dot.unwrap_or(base.dot), colors })
    }
}

/// How the connection to the SMTP server is encrypted. Plaintext is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tls {
    /// TLS from the first byte, usually port 465.
    Implicit,
    /// A plain connection that must switch to TLS before anything else, usually port 587.
    Starttls,
}

/// Which process sends the queued mails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Worker {
    /// The server process.
    #[default]
    InProcess,
    /// `secrets-server mail-worker`, in a process of its own. The server only queues.
    Separate,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mail {
    #[serde(default)]
    pub worker: Worker,
    pub host: String,
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    #[serde(default = "default_tls")]
    pub tls: Tls,
    /// A file with the SMTP user name: the user name is a credential too, so it stays out of this file.
    #[serde(default)]
    pub username_file: String,
    /// A file with the SMTP password: never the password in this file.
    #[serde(default)]
    pub password_file: String,
    /// `secretschad <secrets@example.com>` or `secrets@example.com`.
    pub from: String,
    #[serde(default)]
    pub reply_to: String,
    #[serde(default = "default_notices")]
    pub notices: Vec<String>,
}

/// A mailbox from the configuration: an optional display name and an address.
pub use auth_chad_mail::Mailbox;

const fn default_smtp_port() -> u16 {
    587
}

const fn default_tls() -> Tls {
    Tls::Starttls
}

fn default_notices() -> Vec<String> {
    secrets_server_app::Notice::ALL.iter().map(|n| n.name().into()).collect()
}

impl Mail {
    pub fn notices(&self) -> secrets_server_app::Notices {
        self.notices
            .iter()
            .filter_map(|n| secrets_server_app::Notice::parse(n))
            .fold(secrets_server_app::Notices::NONE, secrets_server_app::Notices::with)
    }

    fn check(&self) -> Result<(), ConfigError> {
        let host_ok = !self.host.is_empty() && !self.host.contains(['/', ':', ' ', '@']);
        let known = self.notices.iter().all(|n| secrets_server_app::Notice::parse(n).is_some());
        let login_ok = self.username_file.is_empty() == self.password_file.is_empty()
            && (self.password_file.is_empty()
                || (self.password_file.starts_with('/') && self.username_file.starts_with('/')));
        let reply_ok = self.reply_to.is_empty() || Mailbox::parse(&self.reply_to).is_some();
        if host_ok && self.port != 0 && known && login_ok && Mailbox::parse(&self.from).is_some() && reply_ok {
            Ok(())
        } else {
            Err(ConfigError::Mail)
        }
    }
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
    #[error(
        "[mail] needs host, from (\"name <address>\" or an address), absolute username_file and password_file or neither, a valid reply_to, tls = \"implicit\" or \"starttls\", and notices from device, recovery, disabled, member, passkey"
    )]
    Mail,
    #[error(
        "brand.name must be 1 to 40 characters, without control characters, '<' or '>', and without spaces at either end"
    )]
    BrandName,
    #[error("the colors of [brand] must be #rrggbb, such as #d5f33d")]
    BrandColor,
    #[error("[signup] mode = \"open\" needs [mail]: the server mails a code to each new address")]
    SignupMail,
    #[error("signup.per_ip_per_hour, per_hour, per_domain_per_hour and lookups_per_day must be 1 to 10000")]
    SignupLimits,
    #[error(
        "signup.blocked_domains and signup.allowed_domains must hold lower-case domains such as example.com, each once, at most 1000, and no domain in both"
    )]
    SignupDomains,
    #[error("policy.max_proof_age_seconds must be 60 to 7776000 (90 days)")]
    Policy,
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
    if let Some(mail) = &config.mail {
        mail.check()?;
    }
    config.brand.brand()?;
    config.signup.check(config.mail.is_some())?;
    config.policy.check()?;
    Ok(config)
}

/// A path of its own: not the root, and not a path of this application's routes.
fn auth_path_ok(path: &str) -> bool {
    let taken =
        ["/v1/me", "/v1/users", "/v1/invites", "/v1/projects", "/v1/signup", "/oauth", "/.well-known", "/healthz"];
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
    fn mail_is_optional_and_strict() {
        assert_eq!(load(MINIMAL, no_env).unwrap().mail, None);
        let base = "[mail]\nhost = \"smtp.example.com\"\nfrom = \"secretschad <secrets@example.com>\"";
        let with = |extra: &str| load(&format!("{MINIMAL}\n{base}\n{extra}"), no_env);
        let m = with("").unwrap().mail.unwrap();
        assert_eq!((m.port, m.tls, m.notices()), (587, Tls::Starttls, secrets_server_app::Notices::ALL));
        let m = with(
            "port = 465\ntls = \"implicit\"\nnotices = [\"device\"]\nusername_file = \"/etc/u\"\npassword_file = \"/etc/p\"",
        )
        .unwrap()
        .mail
        .unwrap();
        let device = secrets_server_app::Notices::NONE.with(secrets_server_app::Notice::Device);
        assert_eq!((m.port, m.tls, m.notices()), (465, Tls::Implicit, device));
        assert_eq!(with("").unwrap().mail.unwrap().worker, Worker::InProcess);
        assert_eq!(with("worker = \"in-process\"").unwrap().mail.unwrap().worker, Worker::InProcess);
        assert_eq!(with("worker = \"separate\"").unwrap().mail.unwrap().worker, Worker::Separate);
        assert_eq!(with("notices = []").unwrap().mail.unwrap().notices(), secrets_server_app::Notices::NONE);
        for bad in [
            "tls = \"none\"",
            "password = \"x\"",
            "username = \"u\"",
            "username_file = \"/etc/u\"",
            "password_file = \"/etc/p\"",
            "username_file = \"u\"\npassword_file = \"/etc/p\"",
            "username_file = \"/etc/u\"\npassword_file = \"p\"",
            "notices = [\"devices\"]",
            "reply_to = \"not an address\"",
            "port = 0",
            "worker = \"sidecar\"",
            "worker = \"in_process\"",
            "worker = \"Separate\"",
            "worker = true",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
        let bad_from = load(&format!("{MINIMAL}\n[mail]\nhost = \"smtp.example.com\"\nfrom = \"x\""), no_env);
        assert_eq!(bad_from.err(), Some(ConfigError::Mail));
        assert_eq!(
            Mailbox::parse("\"secrets chad\" <S@Example.com>"),
            Some(Mailbox { name: Some("secrets chad".into()), address: "S@example.com".into() })
        );
        assert_eq!(Mailbox::parse("s@example.com").map(|m| m.name), Some(None));
    }

    #[test]
    fn the_policy_is_strict_by_default_and_parses_strictly() {
        let p = load(MINIMAL, no_env).unwrap().policy;
        assert_eq!(p, PolicyConfig::default());
        assert_eq!(p.settings(), secrets_server_app::PolicySettings::default());
        assert!(p.recovery_key_required && !p.device_bound_passkeys && p.max_proof_age_seconds.is_none());
        let with = |policy: &str| load(&format!("{MINIMAL}\n[policy]\n{policy}"), no_env);
        let set = with("device_bound_passkeys = true\nrecovery_key_required = false\nmax_proof_age_seconds = 3600");
        let settings = set.unwrap().policy.settings();
        assert_eq!((settings.device_bound_passkeys, settings.recovery_key_required), (true, false));
        assert_eq!(settings.max_proof_age, Some(3600));
        let policy = secrets_server_app::policy(settings);
        assert!(policy.key_bound && policy.device_bound_passkeys && !policy.recovery_key_required);
        assert_eq!((policy.max_proof_age, policy.signup.as_slice()), (3600, &[auth_chad_core::SignupMode::Invite][..]));
        assert_eq!(with("max_proof_age_seconds = 59").err(), Some(ConfigError::Policy));
        assert_eq!(with("max_proof_age_seconds = 7776001").err(), Some(ConfigError::Policy));
        for bad in ["recovery_key = true", "device_bound_passkeys = \"yes\"", "max_proof_age_seconds = -1"] {
            assert!(matches!(with(bad), Err(ConfigError::Parse(_))), "{bad}");
        }
    }

    #[test]
    fn end_dates_are_unset_by_default_and_reach_authchad() {
        let p = load(MINIMAL, no_env).unwrap().policy.settings();
        assert_eq!(
            (p.x25519_requests_until, p.x25519_envelopes_until, p.ed25519_verifier_until, p.x25519_wraps_until),
            (None, None, None, None)
        );
        let text = "x25519_requests_until = \"2027-01-01T00:00:00Z\"\nx25519_envelopes_until = \"2027-07-01T00:00:00Z\"\n\
                    ed25519_verifier_until = \"2028-02-29T12:30:00Z\"\nx25519_wraps_until = \"2027-03-01T00:00:00Z\"";
        let p = load(&format!("{MINIMAL}\n[policy]\n{text}"), no_env).unwrap().policy.settings();
        assert_eq!(p.x25519_requests_until, Some(auth_chad_core::UnixTime(1_798_761_600)));
        assert_eq!(p.x25519_envelopes_until, Some(auth_chad_core::UnixTime(1_814_400_000)));
        assert_eq!(p.ed25519_verifier_until, Some(auth_chad_core::UnixTime(1_835_440_200)));
        assert_eq!(p.x25519_wraps_until, Some(secrets_core::ports::UnixTime(1_803_859_200)));
        let bare = load(&format!("{MINIMAL}\n[policy]\nx25519_wraps_until = 2027-03-01T00:00:00Z"), no_env).unwrap();
        assert_eq!(bare.policy.x25519_wraps_until, Some(EndDate(1_803_859_200)), "a TOML date-time in UTC works too");
        let policy = secrets_server_app::policy(p);
        assert_eq!(policy.x25519_requests_until, p.x25519_requests_until);
        assert_eq!(policy.x25519_envelopes_until, p.x25519_envelopes_until);
        for bad in [
            "x25519_wraps_until = 1798761600",
            "x25519_wraps_until = 2027-01-01T00:00:00+01:00",
            "x25519_wraps_until = \"2027-01-01\"",
            "x25519_wraps_until = \"2027-01-01T00:00:00+01:00\"",
            "x25519_wraps_until = \"2027-02-29T00:00:00Z\"",
            "x25519_wraps_until = \"2027-13-01T00:00:00Z\"",
            "x25519_wraps_until = \"2027-01-01T24:00:00Z\"",
            "x25519_wraps_until = \"1969-12-31T23:59:59Z\"",
            "ed25519_only_until = \"2027-01-01T00:00:00Z\"",
        ] {
            assert!(
                matches!(load(&format!("{MINIMAL}\n[policy]\n{bad}"), no_env), Err(ConfigError::Parse(_))),
                "{bad}"
            );
        }
    }

    proptest::proptest! {
        #[test]
        fn end_dates_round_trip(secs in 0u64..=253_402_300_799) {
            let text = utc_text(secs);
            proptest::prop_assert_eq!(EndDate::parse(&text), Some(EndDate(secs)));
        }

        #[test]
        fn end_dates_refuse_other_text(text in "\\PC{0,24}") {
            if let Some(EndDate(secs)) = EndDate::parse(&text) {
                proptest::prop_assert_eq!(utc_text(secs), text);
            }
        }
    }

    #[test]
    fn signup_is_invite_only_by_default_and_open_needs_mail() {
        let s = load(MINIMAL, no_env).unwrap().signup.settings();
        assert_eq!(s, SignupSettings::default());
        let mail = "[mail]\nhost = \"smtp.example.com\"\nfrom = \"secrets@example.com\"";
        let with = |signup: &str, mail: &str| load(&format!("{MINIMAL}\n{mail}\n[signup]\n{signup}"), no_env);
        assert_eq!(with("mode = \"open\"", "").err(), Some(ConfigError::SignupMail));
        let open = with(
            "mode = \"open\"\nper_ip_per_hour = 3\nper_hour = 50\nblocked_domains = [\"example.org\"]\nallowed_domains = [\"example.com\"]",
            mail,
        )
        .unwrap()
        .signup
        .settings();
        assert_eq!((open.mode, open.per_ip_per_hour, open.per_hour), (SignupMode::Open, 3, 50));
        assert_eq!(
            (open.blocked_domains, open.allowed_domains),
            (vec!["example.org".into()], vec!["example.com".into()])
        );
        assert_eq!(
            with("mode = \"invite\"\nblocked_domains = [\"example.org\"]", "").unwrap().signup.mode,
            SignupModeConfig::Invite
        );
        for (bad, error) in [
            ("mode = \"closed\"", None),
            ("modes = \"open\"", None),
            ("per_ip_per_hour = 0", Some(ConfigError::SignupLimits)),
            ("per_hour = 10001", Some(ConfigError::SignupLimits)),
            ("blocked_domains = [\"Example.com\"]", Some(ConfigError::SignupDomains)),
            ("blocked_domains = [\"example\"]", Some(ConfigError::SignupDomains)),
            ("blocked_domains = [\"@example.com\"]", Some(ConfigError::SignupDomains)),
            ("allowed_domains = [\"example.com\", \"example.com\"]", Some(ConfigError::SignupDomains)),
            (
                "allowed_domains = [\"example.com\"]\nblocked_domains = [\"example.com\"]",
                Some(ConfigError::SignupDomains),
            ),
        ] {
            let got = with(bad, mail);
            assert!(got.is_err(), "{bad}");
            if let Some(e) = error {
                assert_eq!(got.err(), Some(e), "{bad}");
            }
        }
        assert!(load(&format!("{MINIMAL}\nsignup = \"open\""), no_env).is_err(), "the mode is in [signup]");
    }

    #[test]
    fn brand_is_optional_and_strict() {
        assert_eq!(load(MINIMAL, no_env).unwrap().brand.brand(), Ok(Brand::SECRETSCHAD));
        let with = |text: &str| load(&format!("{MINIMAL}\n[brand]\n{text}"), no_env).map(|c| c.brand.brand());
        let b = with("name = \"Example Vault\"\ndot = false\nlime = \"#FFCC00\"\nblue = \"#123456\"").unwrap().unwrap();
        assert_eq!((b.name.as_ref(), b.dot), ("Example Vault", false));
        assert_eq!((b.colors.lime, b.colors.blue), (Color([0xff, 0xcc, 0x00]), Color([0x12, 0x34, 0x56])));
        assert_eq!(b.colors.ink, Colors::SECRETSCHAD.ink);
        for bad in [
            "name = \"\"",
            "name = \"<b>x</b>\"",
            "name = \"a\\nb\"",
            "name = \" x\"",
            &format!("name = \"{}\"", "x".repeat(41)),
        ] {
            assert_eq!(with(bad).err(), Some(ConfigError::BrandName), "{bad}");
        }
        for bad in
            ["lime = \"red\"", "ink = \"#fff\"", "page = \"#1234567\"", "coral = \"1a1917\"", "soft = \"#12345g\""]
        {
            assert_eq!(with(bad).err(), Some(ConfigError::BrandColor), "{bad}");
        }
        for bad in ["logo = \"/brand/logo.svg\"", "font = \"serif\"", "dot = \"yes\""] {
            assert!(matches!(with(bad), Err(ConfigError::Parse(_))), "{bad}");
        }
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
