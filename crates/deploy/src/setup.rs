use std::net::SocketAddr;

use crate::brand::{self, BrandError, BrandOptions};
use crate::{AUTH_PATH, Site, web_files};

pub const WORKER: &str = include_str!("../assets/worker.js");
pub const DEFAULT_DATABASE: &str = "sqlite:///var/lib/secrets/secrets.db";
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8470";
pub const CONFIG_PATH: &str = "/etc/secrets/server.toml";
pub const BINARY_PATH: &str = "/usr/local/bin/secrets-server";
const STATE_DIR: &str = "/var/lib/secrets";
const WEB_ROOT: &str = "/srv/secrets-web";
const COMPATIBILITY_DATE: &str = "2026-11-01";
const WORKER_FIRST: &str = r#"["/v1/*", "/oauth/*", "/.well-known/*"]"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deployment {
    Separate,
    Edge,
    Server,
}

impl Deployment {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "separate" => Some(Self::Separate),
            "edge" => Some(Self::Edge),
            "server" => Some(Self::Server),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Separate => "separate web host",
            Self::Edge => "edge single origin",
            Self::Server => "server single origin",
        }
    }
}

/// Which process sends the mails: `[mail] worker` of `server.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailWorker {
    /// The server process: its unit may connect out.
    InProcess,
    /// `secrets-server mail-worker` in `secrets-mail.service`, the only unit that may connect out.
    Separate,
}

impl MailWorker {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "in-process" => Some(Self::InProcess),
            "separate" => Some(Self::Separate),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::InProcess => "in-process",
            Self::Separate => "separate",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options<'a> {
    pub deployment: Deployment,
    pub domain: &'a str,
    pub api_domain: Option<&'a str>,
    pub database: &'a str,
    pub listen: &'a str,
    pub brand: BrandOptions<'a>,
    /// With it, `server.toml` has a commented `[mail]` block and the units let the sending process connect out.
    pub mail_worker: Option<MailWorker>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setup {
    pub files: Vec<(&'static str, Vec<u8>)>,
    pub next: String,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum SetupError {
    #[error("--domain must be a lower-case DNS name with at least two labels, such as secrets.example.com")]
    Domain,
    #[error("--api-domain must be a lower-case DNS name with at least two labels, such as secrets-api.example.com")]
    ApiDomain,
    #[error("the separate deployment needs --api-domain")]
    ApiDomainMissing,
    #[error("--api-domain is only for the separate deployment")]
    ApiDomainNotAllowed,
    #[error("--api-domain must differ from --domain")]
    SameDomain,
    #[error(
        "--database must be sqlite:// with an absolute path of letters, digits, '.', '_', '-' and '/', or postgres:// without a password"
    )]
    Database,
    #[error("--listen must be a loopback address with a port, such as 127.0.0.1:8470")]
    Listen,
    #[error(transparent)]
    Brand(#[from] BrandError),
}

/// Every file of a deployment, as paths below the output directory, and the commands that install them.
pub fn setup(o: &Options<'_>, out: &str) -> Result<Setup, SetupError> {
    if !domain_ok(o.domain) {
        return Err(SetupError::Domain);
    }
    let api = match (o.deployment, o.api_domain) {
        (Deployment::Separate, None) => return Err(SetupError::ApiDomainMissing),
        (Deployment::Separate, Some(api)) if !domain_ok(api) => return Err(SetupError::ApiDomain),
        (Deployment::Separate, Some(api)) if api == o.domain => return Err(SetupError::SameDomain),
        (Deployment::Separate, Some(api)) => api,
        (_, Some(_)) => return Err(SetupError::ApiDomainNotAllowed),
        (_, None) => o.domain,
    };
    let store = store(o.database).ok_or(SetupError::Database)?;
    let listen: SocketAddr = o.listen.parse().map_err(|_| SetupError::Listen)?;
    if !listen.ip().is_loopback() {
        return Err(SetupError::Listen);
    }
    let checked = brand::check(&o.brand)?;
    let issuer = format!("https://{api}");
    let web = format!("https://{}", o.domain);
    let site = Site { issuer: &issuer, web: &web, auth_path: AUTH_PATH };
    let toml = server_toml(o, &issuer, &web, &brand::toml_section(&checked));
    let server_out = o.mail_worker == Some(MailWorker::InProcess);
    let mut files = vec![
        ("server.toml", toml.into_bytes()),
        ("secrets-server.service", unit(store, Unit::Server { connects_out: server_out }).into_bytes()),
    ];
    if o.mail_worker == Some(MailWorker::Separate) {
        files.push(("secrets-mail.service", unit(store, Unit::Mail).into_bytes()));
    }
    for (name, text) in web_files(&site, &brand::web_brand(&checked)) {
        files.push((web_path(name), text.into_bytes()));
    }
    if let Some(accent) = checked.accent {
        files.push(("web/brand.css", brand::brand_css(accent).into_bytes()));
    }
    if let Some((path, bytes)) = checked.logo {
        let web_path = if path == "brand/logo.svg" { "web/brand/logo.svg" } else { "web/brand/logo.png" };
        files.push((web_path, bytes.to_vec()));
    }
    match o.deployment {
        Deployment::Separate => {}
        Deployment::Edge => {
            files.push(("worker/worker.js", WORKER.into()));
            files.push(("worker/wrangler.jsonc", wrangler(o.domain).into_bytes()));
        }
        Deployment::Server => files.push(("Caddyfile", caddyfile(o.domain, listen).into_bytes())),
    }
    Ok(Setup { files, next: next_steps(o, out, api) })
}

fn web_path(name: &str) -> &'static str {
    match name {
        "config.json" => "web/config.json",
        "_headers" => "web/_headers",
        _ => "web/.well-known/secrets-server",
    }
}

fn client_ip_header(deployment: Deployment) -> &'static str {
    match deployment {
        Deployment::Edge => "CF-Connecting-IP",
        Deployment::Separate | Deployment::Server => "X-Real-IP",
    }
}

fn server_toml(o: &Options<'_>, issuer: &str, web: &str, brand: &str) -> String {
    let header_note = match o.deployment {
        Deployment::Separate => {
            "# The header in which your proxy or tunnel puts the client address: X-Real-IP for Caddy or nginx,\n# CF-Connecting-IP for a Cloudflare Tunnel. The proxy must replace a value the client sent.\n"
        }
        Deployment::Edge => "# Set by the edge from the client address.\n",
        Deployment::Server => "# Set by the Caddyfile from the client address.\n",
    };
    format!(
        "# Written by secrets-server setup for the {name} deployment. The keys are in spec section 14.1.\npublic_listen = \"{listen}\"\ndatabase = \"{database}\"\nissuer = \"{issuer}\"\nweb_origins = [\"{web}\"]\nrp_id = \"{domain}\"\nauth_path = \"{AUTH_PATH}\"\n{header_note}client_ip_header = \"{header}\"\n{bundle}\n[rate_limits]\nauth_per_minute = 20\nwrites_per_minute = 600\n\n[audit]\ndays = 365\nip_days = 30\n\n[request_log]\nenabled = false\n\n{brand}\n{mail}# Who creates projects, and how many of each an account or a project has (0: no limit). See spec section 14.3.\n# [limits]\n# create_projects = \"everyone\"   # or \"admins\"\n# projects_per_account = 0\n# envs_per_project = 0\n# members_per_project = 0\n# machines_per_project = 0\n",
        name = o.deployment.name(),
        mail = o.mail_worker.map_or_else(String::new, mail_block),
        listen = o.listen,
        database = o.database,
        domain = o.domain,
        header = client_ip_header(o.deployment),
        bundle = match o.deployment {
            Deployment::Server => format!("serve_web_bundle = \"{WEB_ROOT}\"\n"),
            Deployment::Separate | Deployment::Edge => String::new(),
        },
    )
}

/// A commented `[mail]` block with the mail worker of the units.
fn mail_block(worker: MailWorker) -> String {
    let note = match worker {
        MailWorker::InProcess => "the server sends the mails; secrets-server.service may connect out",
        MailWorker::Separate => "secrets-mail.service sends the mails; secrets-server.service stays on localhost",
    };
    format!(
        "# Mail, see spec section 14.8. Uncomment and fill in. The user name and password files are mode 0600, owner secrets.\n# [mail]\n# worker = \"{name}\"   # {note}\n# host = \"smtp.example.com\"\n# port = 587\n# tls = \"starttls\"   # or \"implicit\", usually port 465\n# username_file = \"/etc/secrets/smtp-username\"\n# password_file = \"/etc/secrets/smtp-password\"\n# from = \"secretschad <secrets@example.com>\"\n\n",
        name = worker.name(),
    )
}

/// The systemd units of a deployment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unit {
    /// The server. `connects_out`: it sends mail, so it may connect to hosts other than localhost.
    Server { connects_out: bool },
    /// The mail worker: no listener, connects out.
    Mail,
}

fn unit(store: Store<'_>, unit: Unit) -> String {
    let (description, after, command) = match unit {
        Unit::Server { .. } => ("secretschad server", "network-online.target", String::new()),
        Unit::Mail => {
            ("secretschad mail worker", "network-online.target secrets-server.service", " mail-worker".into())
        }
    };
    let network = match unit {
        Unit::Server { connects_out: false } => "IPAddressAllow=localhost\nIPAddressDeny=any\n",
        Unit::Server { connects_out: true } => "",
        Unit::Mail => "PrivateNetwork=no\n",
    };
    let state = match store {
        Store::Sqlite(STATE_DIR) => {
            format!("StateDirectory=secrets\nStateDirectoryMode=0700\nReadWritePaths={STATE_DIR}\n")
        }
        Store::Sqlite(dir) => format!("ReadWritePaths={dir}\n"),
        Store::Postgres => String::new(),
    };
    format!(
        "[Unit]\nDescription={description}\nAfter={after}\nWants=network-online.target\n\n[Service]\nUser=secrets\nGroup=secrets\nExecStart={BINARY_PATH} --config {CONFIG_PATH}{command}\nRestart=on-failure\n{state}NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n{network}MemoryDenyWriteExecute=yes\nLockPersonality=yes\nSystemCallFilter=@system-service\nLimitCORE=0\nMemoryMax=256M\n\n[Install]\nWantedBy=multi-user.target\n"
    )
}

fn wrangler(domain: &str) -> String {
    let name: String = domain.replace('.', "-").chars().take(63).collect();
    let name = name.trim_end_matches('-');
    format!(
        "{{\n  \"name\": \"{name}\",\n  \"main\": \"worker.js\",\n  \"compatibility_date\": \"{COMPATIBILITY_DATE}\",\n  \"workers_dev\": false,\n  \"preview_urls\": false,\n  \"routes\": [\"{domain}/*\"],\n  \"assets\": {{\n    \"directory\": \"../web\",\n    \"run_worker_first\": {WORKER_FIRST}\n  }}\n}}\n"
    )
}

fn caddyfile(domain: &str, listen: SocketAddr) -> String {
    format!("{domain} {{\n\treverse_proxy {listen} {{\n\t\theader_up X-Real-IP {{remote_host}}\n\t}}\n}}\n")
}

fn next_steps(o: &Options<'_>, out: &str, api: &str) -> String {
    let user = match store(o.database) {
        Some(Store::Sqlite(dir)) => format!("sudo useradd --system --home-dir {dir} --shell /usr/sbin/nologin secrets"),
        _ => String::from("sudo useradd --system --no-create-home --shell /usr/sbin/nologin secrets"),
    };
    let front = match o.deployment {
        Deployment::Separate => format!(
            "Publish the web app and the API:\n  - Upload {out}/web to the static host of https://{domain}, with the headers of {out}/web/_headers.\n  - Publish {listen} at https://{api} through a reverse proxy or a tunnel that sets client_ip_header.\n",
            domain = o.domain,
            listen = o.listen,
        ),
        Deployment::Edge => format!(
            "Publish the web app and the API:\n  - Publish {listen} to the edge with a tunnel for https://{domain} that accepts only the API paths.\n  - cd {out}/worker && npx wrangler deploy\n",
            domain = o.domain,
            listen = o.listen,
        ),
        Deployment::Server => format!(
            "Publish the web app and the API: add {out}/Caddyfile to the Caddy configuration and reload Caddy.\n"
        ),
    };
    let bundle = match o.deployment {
        Deployment::Server => {
            format!("  sudo install -d -m 0755 {WEB_ROOT}\n  sudo cp -R {out}/web/. {WEB_ROOT}/\n")
        }
        Deployment::Separate | Deployment::Edge => String::new(),
    };
    let mail_unit = match o.mail_worker {
        Some(MailWorker::Separate) => {
            format!("  sudo install -m 0644 {out}/secrets-mail.service /etc/systemd/system/secrets-mail.service\n")
        }
        Some(MailWorker::InProcess) | None => String::new(),
    };
    let mail = o.mail_worker.map_or_else(String::new, |worker| {
        let start = match worker {
            MailWorker::Separate => "  sudo systemctl enable --now secrets-mail\n",
            MailWorker::InProcess => "",
        };
        format!(
            "\n5. Mail: uncomment [mail] in {CONFIG_PATH} and write its user name and password files (mode 0600, owner secrets). Then:\n  sudo systemctl restart secrets-server\n{start}  sudo -u secrets {BINARY_PATH} --config {CONFIG_PATH} admin mail-test you@example.com\n  sudo -u secrets {BINARY_PATH} --config {CONFIG_PATH} admin mail-status\n"
        )
    });
    format!(
        "Wrote {out}. Next:\n\n1. Add the generic web bundle of the release:\n  tar -xzf secrets-web.tar.gz -C {out}/web\n\n2. Install and start the server:\n  {user}\n  sudo install -m 0755 secrets-server {BINARY_PATH}\n{bundle}  sudo install -d -m 0755 /etc/secrets\n  sudo install -m 0644 {out}/server.toml {CONFIG_PATH}\n  sudo install -m 0644 {out}/secrets-server.service /etc/systemd/system/secrets-server.service\n{mail_unit}  sudo systemctl daemon-reload\n  sudo systemctl enable --now secrets-server\n\n3. {front}\n4. Create the first account with your email address, then open the printed link:\n  sudo -u secrets {BINARY_PATH} --config {CONFIG_PATH} admin invite you@example.com --admin\n{mail}"
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Store<'a> {
    /// The directory of the database file, which the server writes.
    Sqlite(&'a str),
    Postgres,
}

fn store(url: &str) -> Option<Store<'_>> {
    if let Some(path) = url.strip_prefix("sqlite://") {
        let safe = path.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b));
        let segments_ok = path.split('/').skip(1).all(|s| !s.is_empty() && s != "." && s != "..");
        let (dir, _) = path.rsplit_once('/')?;
        return (path.starts_with('/') && !dir.is_empty() && safe && segments_ok).then_some(Store::Sqlite(dir));
    }
    let rest = url.strip_prefix("postgres://").or_else(|| url.strip_prefix("postgresql://"))?;
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let password = authority.rsplit_once('@').is_some_and(|(user, _)| user.contains(':'));
    let printable = url.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\');
    (printable && !password).then_some(Store::Postgres)
}

fn domain_ok(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    let label_ok = |l: &&str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let top_ok = labels.last().is_some_and(|t| t.bytes().any(|b| b.is_ascii_lowercase()));
    name.len() <= 253 && labels.len() >= 2 && labels.iter().all(label_ok) && top_ok
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::Logo;

    const OUT: &str = "/tmp/out";

    fn options(deployment: Deployment, api_domain: Option<&'static str>) -> Options<'static> {
        Options {
            deployment,
            domain: "secrets.example.com",
            api_domain,
            database: DEFAULT_DATABASE,
            listen: DEFAULT_LISTEN,
            brand: BrandOptions::default(),
            mail_worker: None,
        }
    }

    fn files(o: &Options<'_>) -> Vec<(&'static str, Vec<u8>)> {
        setup(o, OUT).unwrap().files
    }

    fn file<'a>(files: &'a [(&'static str, Vec<u8>)], name: &str) -> &'a str {
        files.iter().find(|(n, _)| *n == name).and_then(|(_, t)| std::str::from_utf8(t).ok()).unwrap()
    }

    fn names(files: &[(&'static str, Vec<u8>)]) -> Vec<&'static str> {
        files.iter().map(|(n, _)| *n).collect()
    }

    const COMMON: [&str; 5] =
        ["server.toml", "secrets-server.service", "web/config.json", "web/_headers", "web/.well-known/secrets-server"];

    #[test]
    fn separate_uses_two_names() {
        let f = files(&options(Deployment::Separate, Some("secrets-api.example.com")));
        assert_eq!(names(&f), COMMON);
        assert!(!file(&f, "server.toml").contains("serve_web_bundle"));
        let toml = file(&f, "server.toml");
        assert!(toml.contains("issuer = \"https://secrets-api.example.com\"\n"));
        assert!(toml.contains("web_origins = [\"https://secrets.example.com\"]\n"));
        assert!(toml.contains("rp_id = \"secrets.example.com\"\n"));
        assert!(toml.contains("client_ip_header = \"X-Real-IP\"\n"));
        assert!(file(&f, "web/config.json").contains("\"issuer\":\"https://secrets-api.example.com\""));
        assert!(file(&f, "web/_headers").contains("connect-src 'self' https://secrets-api.example.com;"));
        let discovery = file(&f, "web/.well-known/secrets-server");
        assert!(discovery.contains("\"web_app\":\"https://secrets.example.com\""));
    }

    #[test]
    fn edge_writes_the_worker() {
        let f = files(&options(Deployment::Edge, None));
        let mut expect = COMMON.to_vec();
        expect.extend(["worker/worker.js", "worker/wrangler.jsonc"]);
        assert_eq!(names(&f), expect);
        assert!(file(&f, "server.toml").contains("issuer = \"https://secrets.example.com\"\n"));
        assert!(file(&f, "server.toml").contains("client_ip_header = \"CF-Connecting-IP\"\n"));
        assert_eq!(file(&f, "worker/worker.js"), WORKER);
        let wrangler = file(&f, "worker/wrangler.jsonc");
        assert!(wrangler.contains("\"name\": \"secrets-example-com\""));
        assert!(wrangler.contains("\"routes\": [\"secrets.example.com/*\"]"));
        assert!(wrangler.contains("\"run_worker_first\": [\"/v1/*\", \"/oauth/*\", \"/.well-known/*\"]"));
        assert!(wrangler.contains("\"workers_dev\": false"));
        assert!(file(&f, "web/_headers").contains("connect-src 'self' https://secrets.example.com;"));
    }

    #[test]
    fn server_writes_a_caddyfile() {
        let f = files(&options(Deployment::Server, None));
        let mut expect = COMMON.to_vec();
        expect.push("Caddyfile");
        assert_eq!(names(&f), expect);
        assert!(file(&f, "server.toml").contains("issuer = \"https://secrets.example.com\"\n"));
        let caddy = file(&f, "Caddyfile");
        assert!(caddy.starts_with("secrets.example.com {\n"));
        assert!(caddy.contains("reverse_proxy 127.0.0.1:8470 {"));
        assert!(caddy.contains("header_up X-Real-IP {remote_host}"));
        assert!(file(&f, "server.toml").contains("serve_web_bundle = \"/srv/secrets-web\"\n"));
        let next = setup(&options(Deployment::Server, None), OUT).unwrap().next;
        assert!(next.contains("sudo cp -R /tmp/out/web/. /srv/secrets-web/"));
    }

    /// The settings of every unit, besides the network.
    const HARDENED: [&str; 18] = [
        "User=secrets",
        "StateDirectory=secrets",
        "ReadWritePaths=/var/lib/secrets",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        "MemoryDenyWriteExecute=yes",
        "LockPersonality=yes",
        "SystemCallFilter=@system-service",
        "LimitCORE=0",
        "MemoryMax=256M",
        "Restart=on-failure",
    ];
    const LOCALHOST: [&str; 2] = ["IPAddressAllow=localhost", "IPAddressDeny=any"];

    fn has(unit: &str, line: &str) -> bool {
        unit.lines().any(|l| l == line)
    }

    fn with_mail(worker: Option<MailWorker>) -> Setup {
        setup(&Options { mail_worker: worker, ..options(Deployment::Separate, Some("secrets-api.example.com")) }, OUT)
            .unwrap()
    }

    #[test]
    fn without_mail_the_server_stays_on_localhost() {
        let s = with_mail(None);
        assert_eq!(names(&s.files), COMMON);
        let unit = file(&s.files, "secrets-server.service");
        assert!(HARDENED.iter().chain(&LOCALHOST).all(|l| has(unit, l)), "{unit}");
        assert!(!file(&s.files, "server.toml").contains("[mail]"));
        assert!(!s.next.contains("5. Mail") && !s.next.contains("secrets-mail"));
    }

    #[test]
    fn an_in_process_mail_worker_lets_the_server_connect_out() {
        let s = with_mail(Some(MailWorker::InProcess));
        assert_eq!(names(&s.files), COMMON);
        let unit = file(&s.files, "secrets-server.service");
        assert!(HARDENED.iter().all(|l| has(unit, l)), "{unit}");
        assert!(!unit.contains("IPAddress"), "{unit}");
        assert!(file(&s.files, "server.toml").contains("\n# [mail]\n# worker = \"in-process\"   # the server sends"));
        assert!(s.next.contains("5. Mail: uncomment [mail] in /etc/secrets/server.toml"));
        assert!(s.next.contains("admin mail-test you@example.com\n") && s.next.contains("admin mail-status\n"));
        assert!(!s.next.contains("secrets-mail"));
    }

    #[test]
    fn a_separate_mail_worker_has_its_own_unit() {
        let s = with_mail(Some(MailWorker::Separate));
        let mut expect = COMMON.to_vec();
        expect.insert(2, "secrets-mail.service");
        assert_eq!(names(&s.files), expect);
        let server = file(&s.files, "secrets-server.service");
        assert!(HARDENED.iter().chain(&LOCALHOST).all(|l| has(server, l)), "{server}");
        let mail = file(&s.files, "secrets-mail.service");
        assert!(HARDENED.iter().all(|l| has(mail, l)), "{mail}");
        assert!(has(mail, "ExecStart=/usr/local/bin/secrets-server --config /etc/secrets/server.toml mail-worker"));
        assert!(has(mail, "PrivateNetwork=no") && !mail.contains("IPAddress"), "{mail}");
        assert!(has(mail, "After=network-online.target secrets-server.service"));
        assert!(file(&s.files, "server.toml").contains("\n# [mail]\n# worker = \"separate\"   # secrets-mail.service"));
        assert!(
            s.next.contains(
                "sudo install -m 0644 /tmp/out/secrets-mail.service /etc/systemd/system/secrets-mail.service\n"
            )
        );
        assert!(s.next.contains("sudo systemctl enable --now secrets-mail\n"));
    }

    #[test]
    fn unit_is_hardened() {
        let f = files(&options(Deployment::Edge, None));
        let unit = file(&f, "secrets-server.service");
        for line in [
            "User=secrets",
            "ExecStart=/usr/local/bin/secrets-server --config /etc/secrets/server.toml",
            "StateDirectory=secrets",
            "ReadWritePaths=/var/lib/secrets",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectControlGroups=yes",
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
            "IPAddressAllow=localhost",
            "IPAddressDeny=any",
            "MemoryDenyWriteExecute=yes",
            "LockPersonality=yes",
            "SystemCallFilter=@system-service",
            "LimitCORE=0",
            "MemoryMax=256M",
        ] {
            assert!(unit.lines().any(|l| l == line), "{line}");
        }
        let other = Options { database: "sqlite:///srv/db/s.db", ..options(Deployment::Edge, None) };
        let unit = file(&files(&other), "secrets-server.service").to_owned();
        assert!(unit.contains("ReadWritePaths=/srv/db\n") && !unit.contains("StateDirectory"));
        let pg = Options { database: "postgres:///secrets?host=/run/postgresql", ..options(Deployment::Edge, None) };
        assert!(!file(&files(&pg), "secrets-server.service").contains("ReadWritePaths"));
    }

    #[test]
    fn next_steps_name_the_output() {
        let next = setup(&options(Deployment::Edge, None), OUT).unwrap().next;
        assert!(next.contains("tar -xzf secrets-web.tar.gz -C /tmp/out/web"));
        assert!(next.contains("cd /tmp/out/worker && npx wrangler deploy"));
        assert!(next.contains("admin invite you@example.com --admin"));
        let next = setup(&options(Deployment::Server, None), OUT).unwrap().next;
        assert!(next.contains("/tmp/out/Caddyfile"));
        let next = setup(&options(Deployment::Separate, Some("secrets-api.example.com")), OUT).unwrap().next;
        assert!(next.contains("at https://secrets-api.example.com"));
    }

    #[test]
    fn api_domain_rules() {
        let err = |d, api| setup(&options(d, api), OUT).err();
        assert_eq!(err(Deployment::Separate, None), Some(SetupError::ApiDomainMissing));
        assert_eq!(err(Deployment::Separate, Some("secrets.example.com")), Some(SetupError::SameDomain));
        assert_eq!(err(Deployment::Separate, Some("api")), Some(SetupError::ApiDomain));
        assert_eq!(err(Deployment::Edge, Some("secrets-api.example.com")), Some(SetupError::ApiDomainNotAllowed));
        assert_eq!(err(Deployment::Server, Some("secrets-api.example.com")), Some(SetupError::ApiDomainNotAllowed));
    }

    #[test]
    fn refuses_bad_domains() {
        for bad in [
            "",
            "localhost",
            "Secrets.example.com",
            "secrets.example.com.",
            ".example.com",
            "-a.example.com",
            "a-.example.com",
            "a..example.com",
            "https://secrets.example.com",
            "secrets.example.com/x",
            "secrets.example.com:443",
            "127.0.0.1",
            "a b.example.com",
            "secrets.example.com\"",
            "secrets_x.example.com",
        ] {
            let o = Options { domain: bad, ..options(Deployment::Edge, None) };
            assert_eq!(setup(&o, OUT).err(), Some(SetupError::Domain), "{bad:?}");
        }
        let long = format!("{}.example.com", "a".repeat(64));
        assert_eq!(
            setup(&Options { domain: &long, ..options(Deployment::Edge, None) }, OUT).err(),
            Some(SetupError::Domain)
        );
        for good in ["secrets.example.com", "s1.example.co", "xn--bcher-kva.example"] {
            assert!(setup(&Options { domain: good, ..options(Deployment::Edge, None) }, OUT).is_ok(), "{good}");
        }
    }

    #[test]
    fn refuses_bad_databases_and_listeners() {
        for bad in [
            "sqlite://secrets.db",
            "sqlite:///secrets.db",
            "sqlite:///var/lib/../etc/x.db",
            "sqlite:///var/lib/secrets/",
            "sqlite:///var/lib/se crets/x.db",
            "sqlite:///var/lib/\"x.db",
            "postgres://user:pw@db.example.com/secrets",
            "postgres:///secrets?x=\"",
            "mysql://db/secrets",
            "/var/lib/secrets/secrets.db",
        ] {
            let o = Options { database: bad, ..options(Deployment::Edge, None) };
            assert_eq!(setup(&o, OUT).err(), Some(SetupError::Database), "{bad}");
        }
        for good in ["postgres:///secrets?host=/run/postgresql", "postgresql://secrets@db.example.com/secrets"] {
            assert!(setup(&Options { database: good, ..options(Deployment::Edge, None) }, OUT).is_ok(), "{good}");
        }
        for bad in ["0.0.0.0:8470", "192.0.2.1:8470", "127.0.0.1", "localhost:8470", "[::]:1"] {
            let o = Options { listen: bad, ..options(Deployment::Edge, None) };
            assert_eq!(setup(&o, OUT).err(), Some(SetupError::Listen), "{bad}");
        }
        let o = Options { listen: "[::1]:9000", ..options(Deployment::Server, None) };
        assert!(file(&files(&o), "Caddyfile").contains("reverse_proxy [::1]:9000 {"));
    }

    const SVG: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1 1\"><path d=\"M0 0h1v1H0z\"/></svg>";

    fn branded(brand: BrandOptions<'_>) -> Result<Setup, SetupError> {
        setup(&Options { brand, ..options(Deployment::Edge, None) }, OUT)
    }

    #[test]
    fn no_brand_writes_no_brand_file() {
        let f = files(&options(Deployment::Edge, None));
        assert!(!file(&f, "web/config.json").contains("brand"));
        assert!(file(&f, "server.toml").contains("\n# [brand]\n# name = \"secretschad\"\n"));
        assert!(!names(&f).iter().any(|n| n.contains("brand")));
    }

    #[test]
    fn brand_name_goes_to_config_and_server_toml() {
        let f = branded(BrandOptions { name: Some("Example Vault"), ..BrandOptions::default() }).unwrap().files;
        assert!(file(&f, "web/config.json").contains("\"brand\":{\"name\":\"Example Vault\"}"));
        assert!(file(&f, "server.toml").contains("\n[brand]\nname = \"Example Vault\"\n"));
        assert_eq!(names(&f).len(), COMMON.len() + 2);
    }

    #[test]
    fn accent_writes_brand_css_and_the_mail_color() {
        let f = branded(BrandOptions { accent: Some("#FFCC00"), ..BrandOptions::default() }).unwrap().files;
        assert!(file(&f, "web/config.json").contains("\"brand\":{\"css\":true}"));
        assert!(file(&f, "web/brand.css").contains(":root {\n  --lime: #ffcc00;\n}"));
        assert!(file(&f, "server.toml").contains("\n[brand]\nlime = \"#ffcc00\"\n"));
    }

    #[test]
    fn logo_is_copied_and_named_in_config() {
        let f = branded(BrandOptions {
            logo: Some(Logo { file_name: "acme.svg", bytes: SVG.as_bytes() }),
            ..BrandOptions::default()
        })
        .unwrap()
        .files;
        assert_eq!(file(&f, "web/brand/logo.svg"), SVG);
        assert!(file(&f, "web/config.json").contains("\"brand\":{\"logo\":\"/brand/logo.svg\"}"));
        assert!(file(&f, "server.toml").contains("# [brand]\n"));
        let png = b"\x89PNG\r\n\x1a\nrest";
        let f =
            branded(BrandOptions { logo: Some(Logo { file_name: "acme.PNG", bytes: png }), ..BrandOptions::default() })
                .unwrap()
                .files;
        assert_eq!(f.iter().find(|(n, _)| *n == "web/brand/logo.png").map(|(_, b)| b.as_slice()), Some(&png[..]));
    }

    #[test]
    fn refuses_a_bad_brand() {
        let err = |brand| branded(brand).err();
        let logo = |file_name, bytes| BrandOptions { logo: Some(Logo { file_name, bytes }), ..BrandOptions::default() };
        assert_eq!(
            err(BrandOptions { name: Some("a<b"), ..BrandOptions::default() }),
            Some(SetupError::Brand(BrandError::Name))
        );
        assert_eq!(
            err(BrandOptions { accent: Some("red"), ..BrandOptions::default() }),
            Some(SetupError::Brand(BrandError::Accent))
        );
        assert_eq!(err(logo("logo.gif", b"GIF89a")), Some(SetupError::Brand(BrandError::LogoKind)));
        assert_eq!(err(logo("logo.png", b"<svg/>")), Some(SetupError::Brand(BrandError::Png)));
        assert_eq!(err(logo("logo.svg", b"<svg><script/></svg>")), Some(SetupError::Brand(BrandError::Svg)));
        let big = vec![b' '; crate::LOGO_MAX + 1];
        assert_eq!(
            err(BrandOptions { logo: Some(Logo { file_name: "logo.svg", bytes: &big }), ..BrandOptions::default() }),
            Some(SetupError::Brand(BrandError::LogoSize))
        );
    }

    fn fenced(lang: &str) -> String {
        let recipe = include_str!("../../../docs/recipes/self-host.md");
        let (head, rest) = recipe.split_once(&format!("```{lang}\n")).unwrap();
        let indent = head.len() - head.trim_end_matches(' ').len();
        let (block, _) = rest.split_once("```").unwrap();
        block.lines().flat_map(|l| [l.get(indent..).unwrap_or_default(), "\n"]).collect()
    }

    #[test]
    fn worker_matches_the_recipe() {
        assert_eq!(fenced("js").trim_end(), WORKER.trim_end());
    }

    #[test]
    fn dockerfile_matches_the_recipe() {
        assert_eq!(fenced("dockerfile").trim_end(), include_str!("../assets/Dockerfile").trim_end());
    }
}
