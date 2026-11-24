use std::collections::{BTreeSet, HashMap};
use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::time::Duration;

use secrets_api::{AuditEventDto, EnvRefDto};
use secrets_client::plan::Trigger;
use secrets_client::{Api, DeviceCredential, DeviceParams, Identity, Pins, Poll, Secret, Session, Workspace};
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Device, Env, Id, Project as ProjectKind};
use secrets_core::log::{EnvStatus, Role};
use secrets_core::ports::{Clock, UnixTime};
use secrets_core::record::{Writer, validate_name};
use secrets_core::time::rfc3339;
use zeroize::Zeroizing;

use crate::adapters::{Net, OsEntropy, SystemClock};
use crate::agent;
use crate::args::{AccessArg, Cli, Command, DeviceCommand, EnvCommand, Kind, ProjectCommand, RoleArg, Select};
use crate::dotenv;
use crate::error::Failure;
use crate::export::{self, Format};
use crate::files::{self, HostConfig, PROJECT_FILE, ProjectFile, Store};

type Result<T> = std::result::Result<T, Failure>;
type CliApi = Api<Net, SystemClock, OsEntropy>;

fn say(text: &str) {
    writeln!(std::io::stderr(), "{text}").ok();
}

fn print(text: &str) -> Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes()).and_then(|()| out.flush()).map_err(|_| Failure::new(1, "cannot write to stdout"))
}

struct Ctx<'a, F> {
    cli: &'a Cli,
    env: &'a F,
    store: Store,
    file: ProjectFile,
}

impl<F: Fn(&str) -> Option<String>> Ctx<'_, F> {
    fn var(&self, name: &str) -> Option<String> {
        (self.env)(name).filter(|v| !v.is_empty())
    }

    fn host(&self) -> Result<String> {
        let file = Some(self.file.host.clone()).filter(|h| !h.is_empty());
        let default = self.store.config()?.default_host;
        self.cli
            .host
            .clone()
            .or_else(|| self.var("SECRETS_HOST"))
            .or(file)
            .or_else(|| Some(default).filter(|h| !h.is_empty()))
            .ok_or_else(|| {
                Failure::new(2, format!("no host: use --host, SECRETS_HOST, host in {PROJECT_FILE}, or log in once"))
            })
    }

    fn pick(&self, flag: Option<&String>, var: &str, file: &str) -> Option<String> {
        flag.cloned().or_else(|| self.var(var)).or_else(|| Some(file.to_owned()).filter(|v| !v.is_empty()))
    }

    fn project_name(&self) -> Result<String> {
        self.pick(self.cli.project.as_ref(), "SECRETS_PROJECT", &self.file.project)
            .ok_or_else(|| Failure::new(2, "no project: use --project, SECRETS_PROJECT, or `secrets-chad init`"))
    }

    fn env_name(&self) -> Result<String> {
        self.pick(self.cli.env.as_ref(), "SECRETS_ENV", &self.file.env)
            .ok_or_else(|| Failure::new(2, "no environment: use --env, SECRETS_ENV, or `secrets-chad init`"))
    }

    fn credential(&self) -> Result<DeviceCredential> {
        if let Some(text) = self.var("SECRETS_DEVICE") {
            return Ok(DeviceCredential::decode(&Zeroizing::new(text))?);
        }
        let host = self.host()?;
        let missing = || Failure::new(3, format!("not logged in to {host}: run `secrets-chad login --host {host}`"));
        let entry = self.store.config()?.hosts.get(&host).cloned().ok_or_else(missing)?;
        let text = self.store.device(&entry.device)?.ok_or_else(missing)?;
        let credential = DeviceCredential::decode(&text)?;
        if credential.issuer != entry.issuer {
            return Err(Failure::new(6, "the stored device belongs to another server"));
        }
        Ok(credential)
    }

    async fn connect(&self) -> Result<Client<'_>> {
        let credential = self.credential()?;
        let mut api =
            Api::new(Net::new(), SystemClock, OsEntropy, credential.issuer.clone(), credential.copy_signing_key());
        let session = api.open_session(&credential).await?;
        let pins = self.store.pins(&credential.issuer)?;
        Ok(Client { api, session, pins, store: &self.store })
    }

    /// A coding agent reads what this command prints.
    fn agent(&self) -> bool {
        agent::detect(self.env)
    }

    fn confirm(&self, question: &str) -> Result<()> {
        if self.cli.yes {
            return Ok(());
        }
        if !std::io::stdin().is_terminal() {
            return Err(Failure::new(2, "this needs a confirmation: use --yes"));
        }
        write!(std::io::stderr(), "{question} [y/N] ").ok();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map_err(|_| Failure::new(1, "cannot read the answer"))?;
        if matches!(line.trim(), "y" | "Y" | "yes") { Ok(()) } else { Err(Failure::new(1, "cancelled")) }
    }
}

struct Client<'a> {
    api: CliApi,
    session: Session,
    pins: Pins,
    store: &'a Store,
}

type Open = Workspace;

fn find_env(open: &Open, name: &str) -> Result<Id<Env>> {
    open.project.env_by_name(name).ok_or_else(|| Failure::new(5, format!("no environment {name}")))
}

impl Client<'_> {
    fn save(&self) -> Result<()> {
        self.store.save_pins(self.api.issuer(), &self.pins)
    }

    async fn load(&mut self, id: &Id<ProjectKind>) -> Result<Open> {
        let project = self.api.project(id, &mut self.pins).await?;
        for r in &project.rekeyed {
            if self.session.identity.writer() != Writer::User(r.user) {
                say(&format!("WARNING: member {} of project {id} replaced their identity key.", r.user));
                say(&format!("Compare the new fingerprint with them over another channel: {}", r.fpr));
            }
        }
        let keys = self.api.env_keys(&project, &self.session.identity).await?;
        self.save()?;
        Ok(Open { project, keys })
    }

    async fn open(&mut self, name: &str) -> Result<Open> {
        if let Ok(id) = Id::<ProjectKind>::parse(name) {
            return self.load(&id).await;
        }
        let mut found = None;
        for id in self.api.project_ids().await? {
            let open = self.load(&id).await?;
            if open.project.state.name() == name {
                if found.is_some() {
                    return Err(Failure::new(1, format!("two projects are named {name}: use the project ID")));
                }
                found = Some(open);
            }
        }
        found.ok_or_else(|| Failure::new(5, format!("no project {name}")))
    }

    async fn secrets(&mut self, open: &Open, env: &Id<Env>) -> Result<Vec<Secret>> {
        let list = self.api.secrets(&open.project, env, &open.keys, &mut self.pins).await?;
        self.save()?;
        Ok(list)
    }

    async fn write(
        &mut self,
        open: &Open,
        env: &Id<Env>,
        existing: &[Secret],
        changes: &[(&str, Option<&str>)],
    ) -> Result<()> {
        Ok(self.api.set(open, &self.session.identity, env, existing, changes).await?)
    }

    async fn rotate(&mut self, open: &Open, trigger: Trigger<'_>) -> Result<()> {
        let latest = self.api.rotate(open, &self.session.identity, trigger, &mut self.pins).await?;
        self.save()?;
        let names: Vec<&str> = latest.iter().filter(|s| s.value.is_some()).map(|s| s.name.as_str()).collect();
        say("Keys rotated. Rotating keys does not change secret values: someone who could read them may have copies.");
        if !names.is_empty() {
            say(&format!("Change these at their source if needed: {}", names.join(", ")));
        }
        Ok(())
    }
}

fn selected<'a>(list: &'a [Secret], select: &Select) -> Result<Vec<(String, &'a str)>> {
    let live: Vec<(&str, &str)> =
        list.iter().filter_map(|s| s.value.as_ref().map(|v| (s.name.as_str(), v.as_str()))).collect();
    if let Some(missing) = select.only.iter().find(|n| !live.iter().any(|(k, _)| k == n)) {
        return Err(Failure::new(5, format!("no secret {missing}")));
    }
    let out: Vec<(String, &str)> = live
        .into_iter()
        .filter(|(k, _)| select.only.is_empty() || select.only.iter().any(|n| n == k))
        .map(|(k, v)| (format!("{}{k}", select.prefix), v))
        .collect();
    if out.iter().any(|(k, _)| validate_name(k).is_err()) {
        return Err(Failure::new(2, "--prefix gives an invalid variable name"));
    }
    Ok(out)
}

fn read_value(name: &str) -> Result<Zeroizing<String>> {
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(format!("Value for {name}: "))
            .map(Zeroizing::new)
            .map_err(|_| Failure::new(1, "cannot read the value"));
    }
    let mut text = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut text).map_err(|_| Failure::new(1, "stdin is not UTF-8 text"))?;
    let len = text.strip_suffix('\n').map_or(text.len(), |t| t.strip_suffix('\r').unwrap_or(t).len());
    text.truncate(len);
    Ok(text)
}

async fn wait(api: &mut CliApi, pending: &secrets_client::PendingLogin) -> Result<Id<Device>> {
    let mut interval = pending.authorization.interval.max(1);
    loop {
        std::thread::sleep(Duration::from_secs(interval));
        match api.poll_login(pending).await? {
            Poll::Done(device) => return Ok(device),
            Poll::Wait { slow_down } => interval += if slow_down { 5 } else { 0 },
        }
    }
}

fn announce(pending: &secrets_client::PendingLogin) {
    let a = &pending.authorization;
    say(&format!("Open {} and enter the code {}", a.verification_uri, a.user_code));
    say(&format!("Device fingerprint: {}", pending.fingerprint()));
    say("Approve only if the browser shows the same fingerprint. Waiting...");
}

fn client_info() -> String {
    format!("secrets-chad/{} {}-{}", env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH)
}

async fn begin(host: &str, scope: &str, name: &str) -> Result<(CliApi, secrets_client::PendingLogin)> {
    let net = Net::new();
    let doc = secrets_client::discover(&net, host).await?;
    let info = client_info();
    let params = DeviceParams { scope, name, client_info: &info };
    Ok(Api::begin_login(net, SystemClock, OsEntropy, doc.issuer.into_owned(), params).await?)
}

fn check_identity(received: &Fingerprint) -> Result<()> {
    say("This device received an identity key. To be sure that it is yours and not one the server made,");
    say("copy the identity fingerprint that the browser shows.");
    for _ in 0..3 {
        write!(std::io::stderr(), "Identity fingerprint from the browser: ").ok();
        let mut line = String::new();
        let read = std::io::stdin().read_line(&mut line).map_err(|_| Failure::new(1, "cannot read the answer"))?;
        if received.matches_text(&line) {
            return Ok(());
        }
        if read == 0 {
            break;
        }
        say("It does not match.");
    }
    Err(Failure::new(
        6,
        "the identity fingerprint does not match. Nothing was stored. Do not use this device until you know why.",
    ))
}

async fn login<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, name: Option<&str>) -> Result<()> {
    let host = ctx.host()?;
    let fallback = ctx.var("HOSTNAME").unwrap_or_else(|| "device".into());
    let (mut api, pending) = begin(&host, "user", name.unwrap_or(&fallback)).await?;
    announce(&pending);
    let device = wait(&mut api, &pending).await?;
    let credential = api.credential(pending, device);
    let session = api.open_session(&credential).await?;
    let Identity::User { .. } = &session.identity else {
        return Err(Failure::new(6, "the server did not log in a user"));
    };
    check_identity(&session.identity.keys().public().fingerprint())?;
    ctx.store.save_device(&device.to_string(), &credential.encode()?)?;
    let mut config = ctx.store.config()?;
    config.hosts.insert(host.clone(), HostConfig { issuer: credential.issuer.clone(), device: device.to_string() });
    if config.default_host.is_empty() {
        config.default_host.clone_from(&host);
    }
    ctx.store.save_config(&config)?;
    say(&format!("Logged in to {host} as device {device}."));
    Ok(())
}

async fn enroll<F: Fn(&str) -> Option<String>>(
    ctx: &Ctx<'_, F>,
    name: &str,
    access: AccessArg,
    out: Option<&Path>,
) -> Result<()> {
    let need = |what| Failure::new(2, format!("device enroll needs the {what} ID (a machine cannot look up names)"));
    let project = Id::<ProjectKind>::parse(&ctx.project_name()?).map_err(|_| need("project"))?;
    let access = match access {
        AccessArg::Read => "read",
        AccessArg::ReadWrite => "read-write",
    };
    let mut scope = Vec::new();
    for e in ctx.env_name()?.split(',') {
        let env = Id::<Env>::parse(e).map_err(|_| need("environment"))?;
        scope.push(format!("env:{project}/{env}:{access}"));
    }
    if out.is_none() && ctx.agent() {
        return Err(agent::refuse("printing a device credential", "Use --out FILE."));
    }
    if out.is_none() && std::io::stdout().is_terminal() && !ctx.cli.yes {
        return Err(Failure::new(2, "this prints a credential: use --out FILE, a pipe, or --yes"));
    }
    let (mut api, pending) = begin(&ctx.host()?, &scope.join(" "), name).await?;
    announce(&pending);
    let device = wait(&mut api, &pending).await?;
    let text = api.credential(pending, device).encode()?;
    match out {
        Some(path) => files::write_private(path, text.as_bytes())?,
        None => print(&format!("{}\n", *text))?,
    }
    say(&format!("Enrolled device {device}."));
    Ok(())
}

async fn web_app<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>) -> Result<String> {
    let host = match ctx.host() {
        Ok(host) => host,
        Err(e) => ctx.credential().map(|c| c.issuer).map_err(|_| e)?,
    };
    Ok(secrets_client::api::discover(&Net::new(), &host).await?.web_app.into_owned())
}

/// A device has no passkey, so it cannot approve another one. A person does it in the browser.
async fn approve<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, code: &str) -> Result<()> {
    let code: String = code.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    let web = web_app(ctx).await?;
    say("Approve devices in the browser, with your passkey. Compare the fingerprint there.");
    print(&format!("{web}/device?user_code={code}\n"))
}

fn random_value(kind: Kind, length: u16) -> Result<Zeroizing<String>> {
    let alphabet: &[u8] = match kind {
        Kind::Alnum => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        Kind::Hex => b"0123456789abcdef",
        Kind::Base64url => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
    };
    let limit = 256 - 256 % alphabet.len();
    let mut out = Zeroizing::new(String::with_capacity(length.into()));
    while out.len() < usize::from(length) {
        let mut bytes = Zeroizing::new([0u8; 64]);
        getrandom::fill(bytes.as_mut()).map_err(|_| Failure::new(1, "no randomness"))?;
        for b in bytes.iter().map(|b| usize::from(*b)).filter(|b| *b < limit) {
            if out.len() < usize::from(length) {
                out.extend(alphabet.get(b % alphabet.len()).map(|c| char::from(*c)));
            }
        }
    }
    Ok(out)
}

async fn generate<F: Fn(&str) -> Option<String>>(
    ctx: &Ctx<'_, F>,
    name: &str,
    kind: Kind,
    length: u16,
    overwrite: bool,
) -> Result<()> {
    validate_name(name).map_err(|_| Failure::new(2, "not a valid name"))?;
    let mut c = ctx.connect().await?;
    let open = c.open(&ctx.project_name()?).await?;
    let env = find_env(&open, &ctx.env_name()?)?;
    let list = c.secrets(&open, &env).await?;
    if !overwrite && list.iter().any(|s| s.name.as_str() == name && s.value.is_some()) {
        return Err(Failure::new(2, format!("{name} exists: use --overwrite to replace it")));
    }
    let value = random_value(kind, length)?;
    c.write(&open, &env, &list, &[(name, Some(&value))]).await?;
    say(&format!("Stored a random {name}."));
    Ok(())
}

fn missing_names<'a>(list: &[Secret], names: &'a [String]) -> Vec<&'a str> {
    let there = |n: &str| list.iter().any(|s| s.name.as_str() == n && s.value.is_some());
    names.iter().map(String::as_str).filter(|n| !there(n)).collect()
}

async fn check<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, names: &[String]) -> Result<u8> {
    let names = if names.is_empty() { &ctx.file.required[..] } else { names };
    if names.is_empty() {
        return Err(Failure::new(2, format!("no names: give some, or add required = [...] to {PROJECT_FILE}")));
    }
    let mut c = ctx.connect().await?;
    let open = c.open(&ctx.project_name()?).await?;
    let env = find_env(&open, &ctx.env_name()?)?;
    let list = c.secrets(&open, &env).await?;
    let missing = missing_names(&list, names);
    if ctx.cli.json {
        let body = serde_json::json!({ "ok": missing.is_empty(), "missing": missing });
        print(&format!("{body}\n"))?;
    } else {
        for n in names {
            print(&format!("{}\t{n}\n", if missing.contains(&n.as_str()) { "missing" } else { "ok" }))?;
        }
    }
    Ok(u8::from(!missing.is_empty()))
}

async fn request<F: Fn(&str) -> Option<String>>(
    ctx: &Ctx<'_, F>,
    names: &[String],
    no_wait: bool,
    timeout: u64,
) -> Result<()> {
    for n in names {
        validate_name(n).map_err(|_| Failure::new(2, format!("{n} is not a valid name")))?;
    }
    let mut c = ctx.connect().await?;
    let open = c.open(&ctx.project_name()?).await?;
    let env = find_env(&open, &ctx.env_name()?)?;
    let list = c.secrets(&open, &env).await?;
    let missing = missing_names(&list, names);
    if missing.is_empty() {
        say("All of them are set.");
        return Ok(());
    }
    let (web, project) = (web_app(ctx).await?, *open.project.state.project());
    say("A person opens this link, logs in and enters the values:");
    print(&format!("{web}/#/p/{project}/secrets?env={env}&add={}\n", missing.join(",")))?;
    if no_wait {
        return Ok(());
    }
    say(&format!("Waiting for {}...", missing.join(", ")));
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(timeout) {
        std::thread::sleep(Duration::from_secs(5));
        let list = c.secrets(&open, &env).await?;
        if missing_names(&list, names).is_empty() {
            say("All of them are set.");
            return Ok(());
        }
    }
    Err(Failure::new(1, "nobody entered the values in time: run this again"))
}

async fn share<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, handle: &str, role: RoleArg) -> Result<()> {
    if ctx.agent() {
        return Err(Failure::new(2, "a person must compare the fingerprint: ask them to share in the web app"));
    }
    let handle = handle.trim_start_matches('@');
    let mut c = ctx.connect().await?;
    let open = c.open(&ctx.project_name()?).await?;
    let (user, keys) = c.api.user(handle).await?;
    let fpr = keys.fingerprint();
    if c.pins.user(&user.user.user_id).is_some_and(|p| p != fpr) {
        say(&format!("WARNING: the identity key of @{handle} CHANGED since you last saw it."));
    }
    say(&format!("@{handle} fingerprint: {fpr}"));
    ctx.confirm("Compare it with them over another channel. Share?")?;
    let role = match role {
        RoleArg::Owner => Role::Owner,
        RoleArg::Writer => Role::Writer,
        RoleArg::Reader => Role::Reader,
    };
    c.api.share(&open, &c.session.identity, &user.user.user_id, &keys, role).await?;
    c.pins.set_user(&user.user.user_id, fpr);
    c.save()
}

fn clean(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

async fn events(c: &mut Client<'_>, project: &Id<ProjectKind>, limit: usize) -> Result<Vec<AuditEventDto>> {
    let mut events = Vec::new();
    let mut cursor = None;
    while events.len() < limit {
        let page = c.api.audit(project, cursor).await?;
        events.extend(page.events);
        match page.next {
            Some(next) if cursor.is_none_or(|last| next < last) => cursor = Some(next),
            _ => break,
        }
    }
    events.truncate(limit);
    Ok(events)
}

async fn activity<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, limit: usize) -> Result<()> {
    let mut c = ctx.connect().await?;
    let mut events = Vec::new();
    let mut next: Option<String> = None;
    while events.len() < limit {
        let page = c.api.account_events(next.as_deref()).await?;
        events.extend(page.events);
        if page.next.is_none() || page.next == next {
            break;
        }
        next = page.next;
    }
    events.truncate(limit);
    for e in events {
        let device = e.device_id.map_or_else(|| "browser".into(), |d| d.to_string());
        let ip = e.ip.as_deref().map_or_else(|| "-".into(), clean);
        let target = e.target_device_id.map_or_else(|| "-".into(), |d| d.to_string());
        let (time, action) = (rfc3339(UnixTime(e.time)), clean(&e.action));
        print(&format!("{}\n", [time.as_str(), &device, &ip, &action, &target].join("\t")))?;
    }
    Ok(())
}

async fn audit(c: &mut Client<'_>, open: &Open, limit: usize) -> Result<()> {
    let events = events(c, open.project.state.project(), limit).await?;
    let mut names = HashMap::new();
    let envs: BTreeSet<Id<Env>> = events.iter().filter(|e| e.secret_id.is_some()).filter_map(|e| e.env_id).collect();
    for env in envs {
        let live = open.project.state.env(&env).is_some_and(|e| e.status != EnvStatus::Deleted);
        if live {
            for s in c.secrets(open, &env).await? {
                names.insert(s.record.body.secret_id, s.name);
            }
        }
    }
    for e in &events {
        let actor = match e.actor {
            Some(Writer::User(u)) => u.to_string(),
            Some(Writer::Device(d)) => d.to_string(),
            None => "-".into(),
        };
        let device = e.device_id.map_or_else(|| "browser".into(), |d| d.to_string());
        let ip = e.ip.as_deref().map_or_else(|| "-".into(), clean);
        let env = e.env_id.map_or_else(
            || "-".into(),
            |id| open.project.state.env(&id).map_or_else(|| id.to_string(), |env| env.name.clone()),
        );
        let secret = e
            .secret_id
            .map_or_else(|| "-".into(), |id| names.get(&id).map_or_else(|| id.to_string(), |n| n.to_string()));
        let number = e.number.map_or_else(|| "-".into(), |n| n.to_string());
        let (time, action) = (rfc3339(UnixTime(e.time)), clean(&e.action));
        let line = [time.as_str(), &actor, &device, &ip, &action, &env, &secret, &number].join("\t");
        print(&format!("{line}\n"))?;
    }
    Ok(())
}

fn exec(command: &[String], pairs: &[(String, &str)], no_override: bool, mask: bool) -> Result<u8> {
    let (program, rest) = command.split_first().ok_or_else(|| Failure::new(2, "no command"))?;
    let mut cmd = std::process::Command::new(program);
    cmd.args(rest).env_remove("SECRETS_DEVICE");
    for (k, v) in pairs {
        if !no_override || std::env::var_os(k).is_none() {
            cmd.env(k, v);
        }
    }
    let failed = |_| Failure::new(1, format!("cannot run {program}"));
    if mask {
        return agent::run_masked(cmd, pairs).map_err(failed);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(failed(cmd.exec()))
    }
    #[cfg(not(unix))]
    {
        let status = cmd.status().map_err(failed)?;
        Ok(status.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(1))
    }
}

async fn import<F: Fn(&str) -> Option<String>>(
    ctx: &Ctx<'_, F>,
    file: &Path,
    format: Format,
    overwrite: bool,
) -> Result<()> {
    let text = files::read_optional(file)?.ok_or_else(|| Failure::new(5, format!("no file {}", file.display())))?;
    let text = Zeroizing::new(text);
    let pairs: Vec<(String, Zeroizing<String>)> = match format {
        Format::Env => dotenv::parse(&text)
            .map_err(|n| Failure::new(1, format!("line {n} is not a valid .env line")))?
            .into_iter()
            .map(|l| (l.key, Zeroizing::new(l.value)))
            .collect(),
        Format::Json => serde_json::from_str::<std::collections::BTreeMap<String, String>>(&text)
            .map_err(|_| Failure::new(1, "the file is not a JSON object of strings"))?
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect(),
        Format::Docker => return Err(Failure::new(2, "import supports env and json")),
    };
    let mut c = ctx.connect().await?;
    let open = c.open(&ctx.project_name()?).await?;
    let env = find_env(&open, &ctx.env_name()?)?;
    let existing = c.secrets(&open, &env).await?;
    let mut changes = Vec::new();
    let mut skipped = Vec::new();
    for (k, v) in &pairs {
        let old = existing.iter().find(|s| s.name.as_str() == k).and_then(|s| s.value.as_ref());
        if old.is_some() && !overwrite {
            skipped.push(k.as_str());
        } else if old.map(|o| o.as_str()) != Some(v.as_str()) {
            changes.push((k.as_str(), Some(v.as_str())));
        }
    }
    if !changes.is_empty() {
        c.write(&open, &env, &existing, &changes).await?;
    }
    say(&format!("Imported {}.", changes.len()));
    if !skipped.is_empty() {
        say(&format!("Skipped (already set, use --overwrite): {}", skipped.join(", ")));
    }
    Ok(())
}

async fn init<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>) -> Result<()> {
    let mut c = ctx.connect().await?;
    let open = c.open(&ctx.project_name()?).await?;
    let env = find_env(&open, &ctx.env_name()?)?;
    let file = ProjectFile {
        host: ctx.host()?,
        project: open.project.state.project().to_string(),
        env: env.to_string(),
        required: ctx.file.required.clone(),
    };
    let path = Path::new(PROJECT_FILE);
    if path.exists() {
        ctx.confirm(&format!("Replace {PROJECT_FILE}?"))?;
    }
    let text = toml::to_string(&file).map_err(|_| Failure::new(1, "cannot write the project file"))?;
    std::fs::write(path, text).map_err(|_| Failure::new(1, format!("cannot write {PROJECT_FILE}")))
}

async fn secret_command<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>) -> Result<u8> {
    let mut c = ctx.connect().await?;
    let open = c.open(&ctx.project_name()?).await?;
    let env = find_env(&open, &ctx.env_name()?)?;
    let list = c.secrets(&open, &env).await?;
    let find = |name: &str| list.iter().find(|s| s.name.as_str() == name && s.value.is_some());
    let missing = |name: &str| Failure::new(5, format!("no secret {name}"));
    match &ctx.cli.command {
        Command::Ls => {
            let mut out = String::new();
            let live = || list.iter().filter(|s| s.value.is_some());
            if ctx.cli.json {
                let row = |s: &Secret| serde_json::json!({ "name": s.name.as_str(), "version": s.record.body.version, "changed": s.record.body.created_at });
                return print(&format!("{}\n", live().map(row).collect::<serde_json::Value>())).map(|()| 0);
            }
            for s in live() {
                use std::fmt::Write as _;
                writeln!(out, "{}\tv{}\t{}", s.name.as_str(), s.record.body.version, s.record.body.created_at).ok();
            }
            print(&out)?;
        }
        Command::Get { .. } if ctx.agent() => {
            return Err(agent::refuse("get", "Use `secrets-chad run -- COMMAND`."));
        }
        Command::Export { out: None, .. } if ctx.agent() => {
            return Err(agent::refuse("export to the terminal", "Use `secrets-chad run -- COMMAND`."));
        }
        Command::Get { name } => {
            let value = find(name).and_then(|s| s.value.as_ref()).ok_or_else(|| missing(name))?;
            let end = if std::io::stdout().is_terminal() { "\n" } else { "" };
            print(&format!("{}{end}", value.as_str()))?;
        }
        Command::Set { name } => {
            validate_name(name).map_err(|_| {
                Failure::new(2, "not a valid name (NAME=VALUE is not accepted: pass the value on stdin)")
            })?;
            let value = read_value(name)?;
            c.write(&open, &env, &list, &[(name, Some(&value))]).await?;
        }
        Command::Rm { name } => {
            find(name).ok_or_else(|| missing(name))?;
            c.write(&open, &env, &list, &[(name, None)]).await?;
        }
        Command::Export { format, out, merge, select } => {
            let chosen = selected(&list, select)?;
            let pairs: Vec<(&str, &str)> = chosen.iter().map(|(k, v)| (k.as_str(), *v)).collect();
            let existing = match out {
                Some(p) if *merge => files::read_optional(p)?.map(Zeroizing::new),
                _ => None,
            };
            let time = rfc3339(SystemClock.now());
            let text =
                Zeroizing::new(export::render(*format, &pairs, existing.as_ref().map(|t| t.as_str()), time.as_str())?);
            match out {
                Some(path) => files::write_private(path, text.as_bytes())?,
                None => print(&text)?,
            }
        }
        Command::Run { select, no_override, mask, command } => {
            return exec(command, &selected(&list, select)?, *no_override, *mask || ctx.agent());
        }
        _ => return Err(Failure::new(2, "not a secret command")),
    }
    Ok(0)
}

async fn owner_command<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>) -> Result<()> {
    let mut c = ctx.connect().await?;
    let open = c.open(&ctx.project_name()?).await?;
    match &ctx.cli.command {
        Command::Unshare { handle } => {
            let (user, _) = c.api.user(handle.trim_start_matches('@')).await?;
            ctx.confirm(&format!("Remove {handle} and rotate every environment?"))?;
            c.rotate(&open, Trigger::RemoveMember(&user.user.user_id)).await
        }
        Command::Rotate { all } => {
            let envs: Vec<Id<Env>> = if *all {
                open.project.state.envs().iter().filter(|e| e.status != EnvStatus::Deleted).map(|e| e.id).collect()
            } else {
                vec![find_env(&open, &ctx.env_name()?)?]
            };
            for env in envs {
                let open = c.load(open.project.state.project()).await?;
                c.rotate(&open, Trigger::Manual(&env)).await?;
            }
            Ok(())
        }
        Command::Device(DeviceCommand::Revoke { device }) => {
            let device = Id::<Device>::parse(device).map_err(|_| Failure::new(2, "not a device ID"))?;
            let env = find_env(&open, &ctx.env_name()?)?;
            ctx.confirm("Remove this device's grant and rotate the environment?")?;
            c.rotate(&open, Trigger::RevokeGrant(&device, &env)).await
        }
        Command::Env(EnvCommand::Create { name }) => {
            let env = c.api.create_env(&open, &c.session.identity, name).await?;
            print(&format!("{env}\n"))
        }
        Command::Env(EnvCommand::Ls) => {
            let pending = c.api.pending_rotations(open.project.state.project()).await?;
            let envs = || open.project.state.envs().iter().filter(|e| e.status != EnvStatus::Deleted);
            if ctx.cli.json {
                let row = |e: &secrets_core::log::Environment| serde_json::json!({ "name": e.name, "id": e.id });
                return print(&format!("{}\n", envs().map(row).collect::<serde_json::Value>()));
            }
            for e in envs() {
                let due = e.status == EnvStatus::RotationRequired || pending.contains(&e.id);
                let note = if due { "\trotation required" } else { "" };
                print(&format!("{}\t{}{note}\n", e.name, e.id))?;
            }
            Ok(())
        }
        Command::Audit { limit } => audit(&mut c, &open, *limit).await,
        Command::Verify => {
            let mut count = 0;
            for e in open.project.state.envs().iter().filter(|e| e.status != EnvStatus::Deleted) {
                if open.keys.get(&e.id, e.epoch).is_some() {
                    count += c.secrets(&open, &e.id).await?.len();
                }
            }
            print(&format!("OK: {} log entries, {count} secrets\n", open.project.state.head().seq))
        }
        _ => Err(Failure::new(2, "not an owner command")),
    }
}

fn report_flagged(flagged: &[EnvRefDto]) {
    if !flagged.is_empty() {
        say("Device revoked. Writes are blocked until an owner rotates these environments:");
        for f in flagged {
            say(&format!("  secrets-chad rotate -p {} -e {}", f.project_id, f.env_id));
        }
    }
}

async fn own_device<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, device: &str) -> Result<bool> {
    let mut c = ctx.connect().await?;
    if !matches!(c.session.identity, Identity::User { .. }) {
        return Ok(false);
    }
    Ok(c.api.my_devices().await?.iter().any(|d| d.device_id.to_string() == device))
}

async fn revoke_own<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, device: &str) -> Result<()> {
    let device = Id::<Device>::parse(device).map_err(|_| Failure::new(2, "not a device ID"))?;
    let mut c = ctx.connect().await?;
    if device == c.session.device {
        return Err(Failure::new(2, "this is the device you are using: use `secrets-chad logout`"));
    }
    ctx.confirm("Revoke this device and rotate every environment you own?")?;
    let mut left = c.api.revoke_my_device(&device).await?;
    let mut done = Vec::new();
    for f in &left {
        let open = c.load(&f.project_id).await?;
        let Identity::User { id: me, .. } = &c.session.identity else { continue };
        if open.project.state.member(me).is_some_and(|m| m.role == Role::Owner) {
            c.rotate(&open, Trigger::Manual(&f.env_id)).await?;
            done.push(*f);
        }
    }
    left.retain(|f| !done.contains(f));
    say(&format!("Device revoked, {} environments rotated.", done.len()));
    say("The device keeps a copy of your identity key. If you lost control of it, replace the key in the web app.");
    report_flagged(&left);
    Ok(())
}

async fn whoami<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>) -> Result<()> {
    let c = ctx.connect().await?;
    let who = match &c.session.identity {
        Identity::User { id, .. } => format!("user {id}"),
        Identity::Machine { .. } => "machine device".into(),
    };
    let fpr = c.session.identity.keys().public().fingerprint();
    print(&format!(
        "server {}\n{who}\ndevice {} ({})\nfingerprint {fpr}\n",
        c.api.issuer(),
        c.session.device,
        c.session.device_name
    ))
}

pub async fn run<F: Fn(&str) -> Option<String>>(cli: Cli, env: &F) -> Result<u8> {
    let cwd = std::env::current_dir().map_err(|_| Failure::new(1, "cannot read the current directory"))?;
    let ctx = Ctx { store: Store::new(env)?, file: files::project_file(&cwd)?, cli: &cli, env };
    match &cli.command {
        Command::Login { name } => login(&ctx, name.as_deref()).await?,
        Command::Logout { local } => {
            if !*local {
                let mut c = ctx.connect().await?;
                if !matches!(c.session.identity, Identity::User { .. }) {
                    return Err(Failure::new(2, "a machine device is revoked by an owner: use --local here"));
                }
                ctx.confirm("Revoke this device? Writes stop in your projects until an owner rotates their keys.")?;
                let flagged = c.api.revoke_my_device(&c.session.device).await?;
                report_flagged(&flagged);
            }
            let host = ctx.host()?;
            let mut config = ctx.store.config()?;
            if let Some(entry) = config.hosts.remove(&host) {
                ctx.store.remove_device(&entry.device)?;
                ctx.store.save_config(&config)?;
            }
            if *local {
                say("Local keys deleted. The server still trusts this device until it is revoked.");
            }
        }
        Command::Whoami => whoami(&ctx).await?,
        Command::Activity { limit } => activity(&ctx, *limit).await?,
        Command::Init => init(&ctx).await?,
        Command::Project(ProjectCommand::Create { name }) => {
            let mut c = ctx.connect().await?;
            let env_name = ctx.cli.env.clone().unwrap_or_else(|| "default".into());
            let new = c.api.create_project(&c.session.identity, name, &env_name).await?;
            print(&format!("{}\t{}\n", new.id, new.env))?;
        }
        Command::Project(ProjectCommand::Ls) => {
            let mut c = ctx.connect().await?;
            let mut rows = Vec::new();
            for id in c.api.project_ids().await? {
                let open = c.load(&id).await?;
                rows.push((open.project.state.name().to_owned(), id));
            }
            if cli.json {
                let row = |(name, id): &(String, Id<ProjectKind>)| serde_json::json!({ "name": name, "id": id });
                print(&format!("{}\n", rows.iter().map(row).collect::<serde_json::Value>()))?;
            } else {
                for (name, id) in rows {
                    print(&format!("{name}\t{id}\n"))?;
                }
            }
        }
        Command::Share { handle, role } => share(&ctx, handle, *role).await?,
        Command::Approve { user_code } => approve(&ctx, user_code).await?,
        Command::Agent => print(include_str!("../../../skills/secrets-chad/SKILL.md"))?,
        Command::Generate { name, length, kind, overwrite } => {
            generate(&ctx, name, *kind, *length, *overwrite).await?;
        }
        Command::Request { names, no_wait, timeout } => request(&ctx, names, *no_wait, *timeout).await?,
        Command::Check { names } => return check(&ctx, names).await,
        Command::Device(DeviceCommand::Ls) => {
            let mut c = ctx.connect().await?;
            let here = c.session.device;
            for d in c.api.my_devices().await? {
                let name: String = d.device_name.chars().filter(|ch| !ch.is_control()).collect();
                let note = if d.revoked {
                    "\trevoked"
                } else if d.device_id == here {
                    "\tthis device"
                } else {
                    ""
                };
                print(&format!("{}\t{name}\t{}{note}\n", d.device_id, d.fingerprint))?;
            }
        }
        Command::Device(DeviceCommand::Revoke { device }) if own_device(&ctx, device).await? => {
            revoke_own(&ctx, device).await?;
        }
        Command::Device(DeviceCommand::Enroll { name, access, out }) => {
            enroll(&ctx, name, *access, out.as_deref()).await?;
        }
        Command::Import { file, format, overwrite } => import(&ctx, file, *format, *overwrite).await?,
        Command::Ls
        | Command::Get { .. }
        | Command::Set { .. }
        | Command::Rm { .. }
        | Command::Export { .. }
        | Command::Run { .. } => {
            return secret_command(&ctx).await;
        }
        Command::Unshare { .. }
        | Command::Rotate { .. }
        | Command::Device(_)
        | Command::Env(_)
        | Command::Audit { .. }
        | Command::Verify => {
            owner_command(&ctx).await?;
        }
    }
    Ok(0)
}
