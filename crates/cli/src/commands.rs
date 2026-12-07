use std::collections::{BTreeSet, HashMap};
use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::time::Duration;

use secrets_api::{AuditEventDto, EnvRefDto};
use secrets_client::plan::Trigger;
use secrets_client::ports::Rng;
use secrets_client::{Api, DeviceCredential, DeviceParams, DeviceSuite, Identity, Machine, Pins, Poll, Secret};
use secrets_core::fingerprint::Fingerprint;
use secrets_core::generate::{Kind, Options};
use secrets_core::id::{Device, Env, Id, Project as ProjectKind, User};
use secrets_core::log::{Access, EnvStatus, Role};
use secrets_core::ports::UnixTime;
use secrets_core::record::{Writer, validate_name};
use secrets_core::time::rfc3339;
use secrets_core::value::{SecretType, TypedValue, push_json_string, validate_value};
use zeroize::Zeroizing;

use crate::adapters::{Net, OsEntropy, SystemAws, SystemBrowser, SystemClock, SystemGh};
use crate::agent;
use crate::args::{
    AccessArg, AccountCommand, Cli, Command, DeviceCommand, EnvCommand, MachineCommand, ProjectCommand, RoleArg, Select,
};
use crate::client::{CliApi, Client, Open, find_env};
use crate::doctor;
use crate::dotenv;
use crate::effects::{self, Change, DryRun, Effects};
use crate::error::Failure;
use crate::export::{self, Format};
use crate::files::{self, HostConfig, PROJECT_FILE, ProjectFile, Store};
use crate::github;
use crate::machines;
use crate::show::{self, Screen};
use crate::target::{self, Conflict, Level};
use crate::unpack::{self, Item, Rules, Unpacked};

type Result<T> = std::result::Result<T, Failure>;

pub const HOSTED: &str = "secretschad.com";
const SELF_HOST: &str = "https://github.com/audiochad/secretschad/blob/main/docs/recipes/self-host.md";

/// What a person or an agent does when no host is known.
pub fn first_use() -> String {
    format!(
        "no host. Choose where your secrets live:\n  \
         the hosted service:  secrets-chad login --host {HOSTED}\n  \
         your team's server:  secrets-chad login --host <host>\n  \
         your own server:     run `secrets-server setup`, see {SELF_HOST}\n\
         After a login, --host, SECRETS_HOST, host in {PROJECT_FILE} or `secrets-chad default-host HOST` choose the host."
    )
}

/// The key of a host on this computer, so that every spelling of one host finds the same login.
fn canonical(host: &str) -> Result<String> {
    secrets_client::api::host_key(host).map_err(|e| Failure::new(2, format!("{}: {e}", host.trim())))
}

/// The answer to the host question: Enter takes the hosted service.
pub fn answered_host(line: &str) -> &str {
    match line.trim() {
        "" => HOSTED,
        host => host,
    }
}

pub fn say(text: &str) {
    writeln!(std::io::stderr(), "{text}").ok();
}

fn print(text: &str) -> Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes()).and_then(|()| out.flush()).map_err(|_| Failure::new(1, "cannot write to stdout"))
}

struct Ctx<'a, F> {
    cli: &'a Cli,
    env: &'a F,
    store: Store<'a>,
    file: ProjectFile,
    effects: &'a Effects,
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
            .ok_or_else(|| Failure::new(3, first_use()))
            .and_then(|h| canonical(&h))
    }

    fn pick(
        &self,
        which: for<'a> fn(&[Level<'a>]) -> std::result::Result<Option<&'a str>, Conflict>,
    ) -> Result<Option<String>> {
        let vars = (self.var("SECRETS_PROJECT"), self.var("SECRETS_ENV"));
        let file = |text: &'_ String| Some(text.clone()).filter(|v| !v.is_empty());
        let files = (file(&self.file.project), file(&self.file.env));
        let levels = [
            Level { project: self.cli.project.as_deref(), env: self.cli.env.as_deref() },
            Level { project: vars.0.as_deref(), env: vars.1.as_deref() },
            Level { project: files.0.as_deref(), env: files.1.as_deref() },
        ];
        let twice = |Conflict| Failure::new(2, "two projects: give --project, or a project in --env, not both");
        Ok(which(&levels).map_err(twice)?.map(Into::into))
    }

    fn project_name(&self) -> Result<String> {
        self.pick(target::project)?.ok_or_else(|| {
            Failure::new(2, "no project: use --env PROJECT/ENV, --project, SECRETS_PROJECT, or `secrets-chad init`")
        })
    }

    fn env_name(&self) -> Result<String> {
        self.pick(target::env)?.ok_or_else(|| {
            Failure::new(2, "no environment: use --env PROJECT/ENV, SECRETS_ENV, or `secrets-chad init`")
        })
    }

    fn screen(&self, no_browser: bool) -> Screen {
        show::screen(self.env, std::io::stderr().is_terminal(), self.agent(), no_browser)
    }

    fn credential(&self) -> Result<DeviceCredential> {
        match (self.var("SECRETS_DEVICE"), self.var("SECRETS_DEVICE_FILE")) {
            (Some(_), Some(_)) => {
                return Err(Failure::new(2, "SECRETS_DEVICE and SECRETS_DEVICE_FILE are both set: keep one"));
            }
            (Some(text), None) => return Ok(DeviceCredential::decode(&Zeroizing::new(text))?),
            (None, Some(path)) => return Ok(DeviceCredential::decode(&files::read_device_file(Path::new(&path))?)?),
            (None, None) => {}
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
            Api::new(Net::new(), SystemClock, OsEntropy, credential.issuer.clone(), &credential.copy_signing_key());
        let session = api.open_session(&credential).await?;
        let pins = self.store.pins(&credential.issuer)?;
        self.pin_identity(credential, &session)?;
        Ok(Client::new(api, session, pins, &self.store, self.effects))
    }

    /// A stored user device credential from before the identity pin gets the identity of this session (trust on first
    /// use); later sessions refuse another. A credential from `SECRETS_DEVICE` or a file is not written.
    fn pin_identity(&self, mut credential: DeviceCredential, session: &secrets_client::Session) -> Result<()> {
        let from_store = self.var("SECRETS_DEVICE").is_none() && self.var("SECRETS_DEVICE_FILE").is_none();
        if credential.identity.is_some() || !from_store || !matches!(session.identity, Identity::User { .. }) {
            return Ok(());
        }
        credential.pin(session.identity.keys().public().fingerprint());
        self.store.save_device(&credential.device.to_string(), &credential.encode()?)
    }

    /// A coding agent reads what this command prints.
    fn agent(&self) -> bool {
        agent::detect(self.env)
    }

    /// A dry run asks nothing: a person decides on the real run.
    fn confirm(&self, question: &str) -> Result<()> {
        if self.cli.yes || self.effects.dry() {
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

impl<F: Fn(&str) -> Option<String>> Ctx<'_, F> {
    /// A person chooses the machines that lose access with this member.
    fn choose_machines(&self, open: &Open, all: &[Machine], user: &Id<User>, email: &str) -> Result<Vec<Id<Device>>> {
        let theirs = machines::approved(all, user);
        if self.cli.yes || self.effects.dry() || self.agent() || !std::io::stdin().is_terminal() {
            if theirs.is_empty() {
                return Ok(Vec::new());
            }
            let list = theirs.join(", ");
            return Err(Failure::new(
                2,
                format!(
                    "{email} approved machines that keep working: {list}. Use --revoke MACHINE, or --keep-machines"
                ),
            ));
        }
        if all.is_empty() {
            return Ok(Vec::new());
        }
        say("Machines of this project:");
        let state = &open.project.state;
        for (n, m) in (1..).zip(all) {
            let envs: Vec<&str> = m.grants.iter().filter_map(|(e, _)| state.env(e)).map(|e| e.name.as_str()).collect();
            let note = if m.approved_by(user) { format!(", approved by {email}") } else { String::new() };
            say(&format!("  {n}. {} ({}{note}) {}", m.name, envs.join(", "), m.fpr));
        }
        let usual = if theirs.is_empty() { "none" } else { &format!("those that {email} approved") };
        loop {
            write!(std::io::stderr(), "Revoke which? Numbers, all or none [{usual}]: ").ok();
            let mut line = String::new();
            let read = std::io::stdin().read_line(&mut line);
            if read.map_err(|_| Failure::new(1, "cannot read the answer"))? == 0 {
                return Err(Failure::new(1, "cancelled"));
            }
            if let Some(chosen) = machines::pick(&line, all, |m| m.approved_by(user)) {
                return Ok(chosen);
            }
        }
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

/// One list item per line. An empty line is refused: the error is its line number.
fn list_of_lines(text: &str) -> std::result::Result<Zeroizing<String>, usize> {
    if text.is_empty() {
        return Ok(secrets_core::value::list_text([]));
    }
    let items: Vec<&str> = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)).collect();
    if let Some(n) = items.iter().position(|l| l.is_empty()) {
        return Err(n + 1);
    }
    Ok(secrets_core::value::list_text(items.into_iter().map(|l| (l, true))))
}

/// `{"name":…,"type":…,"value":…}`: a `list` or a `json` value is its JSON text, a `string` is a JSON string.
fn get_json(name: &str, value: TypedValue<'_>) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(value.text.len() + name.len() + 40));
    out.push_str("{\"name\":");
    push_json_string(&mut out, name);
    out.push_str(",\"type\":\"");
    out.push_str(value.kind.id());
    out.push_str("\",\"value\":");
    match value.kind {
        SecretType::String => push_json_string(&mut out, value.text),
        SecretType::List | SecretType::Json => out.push_str(value.text),
    }
    out.push_str("}\n");
    out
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

fn announce(started: &Started, screen: Screen) {
    let Started { pending, web, .. } = started;
    let fingerprint = pending.fingerprint();
    let mut out = std::io::stderr();
    show::announce(&mut out, &SystemBrowser, &pending.authorization, &fingerprint, web, screen).ok();
}

fn client_info() -> String {
    format!("secrets-chad/{} {}-{}", env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH)
}

struct Started {
    api: CliApi,
    pending: secrets_client::PendingLogin,
    web: String,
}

async fn begin(host: &str, scope: &str, name: &str) -> Result<Started> {
    let net = Net::new();
    let doc = secrets_client::discover(&net, host).await?;
    let info = client_info();
    let params = DeviceParams { scope, name, client_info: &info };
    let web = doc.web_app.into_owned();
    let (api, pending) = Api::begin_login(net, SystemClock, OsEntropy, doc.issuer.into_owned(), params).await?;
    Ok(Started { api: api.with_mount(&doc.auth_path), pending, web })
}

fn check_identity(received: &Fingerprint) -> Result<()> {
    say("Approved. This device received an identity key. To be sure that it is yours and not one the server made,");
    say("type the account identity fingerprint that the browser shows now. It differs from the device fingerprint.");
    for _ in 0..3 {
        write!(std::io::stderr(), "Account identity fingerprint from the browser: ").ok();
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
        "the account identity fingerprint does not match. Nothing was stored. Do not use this device until you know why.",
    ))
}

/// The host to log in to. Without one, a person at a terminal is asked; an agent must give `--host`.
fn login_host<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>) -> Result<String> {
    match ctx.host() {
        Err(e) if e.code == 3 => {}
        other => return other,
    }
    if ctx.agent() || !std::io::stdin().is_terminal() {
        return Err(Failure::new(
            2,
            format!("login needs a host: use --host HOST, for example --host {HOSTED} or the server of your team"),
        ));
    }
    say(&format!(
        "Which server keeps your secrets? {HOSTED} is the hosted service. For your own server, see {SELF_HOST}"
    ));
    write!(std::io::stderr(), "Host [{HOSTED}]: ").ok();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|_| Failure::new(1, "cannot read the answer"))?;
    canonical(answered_host(&line))
}

async fn login<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, name: Option<&str>, no_browser: bool) -> Result<()> {
    let host = login_host(ctx)?;
    let fallback = ctx.var("HOSTNAME").unwrap_or_else(|| "device".into());
    let started = begin(&host, "user", name.unwrap_or(&fallback)).await?;
    announce(&started, ctx.screen(no_browser));
    let Started { mut api, pending, .. } = started;
    let device = wait(&mut api, &pending).await?;
    let mut credential = api.credential(pending, device);
    let session = api.first_user_session(&credential).await?;
    let identity = session.identity.keys().public().fingerprint();
    check_identity(&identity)?;
    credential.pin(identity);
    ctx.store.save_device(&device.to_string(), &credential.encode()?)?;
    let mut config = ctx.store.config()?;
    config.hosts.insert(host.clone(), HostConfig { issuer: credential.issuer.clone(), device: device.to_string() });
    let first = config.default_host.is_empty();
    if first {
        config.default_host.clone_from(&host);
    }
    ctx.store.save_config(&config)?;
    say(&format!("Logged in to {host} as device {device}."));
    if first {
        say(&format!("{host} is the default host now."));
    } else if config.default_host != host {
        say(&format!("The default host stays {}: `secrets-chad default-host {host}` changes it.", config.default_host));
    }
    recovery_hint(&mut api).await;
    Ok(())
}

/// IDs need no login. Names need one, to look them up.
async fn wanted<F: Fn(&str) -> Option<String>>(
    ctx: &Ctx<'_, F>,
    project: &str,
    envs: &str,
) -> Result<(Id<ProjectKind>, Vec<Id<Env>>)> {
    let ids: std::result::Result<Vec<_>, _> = envs.split(',').map(Id::<Env>::parse).collect();
    if let (Ok(project), Ok(envs)) = (Id::parse(project), ids) {
        return Ok((project, envs));
    }
    let mut c = ctx.connect().await.map_err(|e| match e.code {
        3 => Failure::new(
            3,
            "not logged in, so names cannot be looked up: leave out the project and choose it when you approve, \
             or use IDs",
        ),
        _ => e,
    })?;
    let open = c.open(project).await?;
    let envs = envs.split(',').map(|e| find_env(&open, e)).collect::<Result<_>>()?;
    Ok((*open.project.state.project(), envs))
}

async fn machine_scope<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, access: Option<AccessArg>) -> Result<String> {
    let half = || Failure::new(2, "give a project and an environment (--env PROJECT/ENV), or neither");
    let (project, envs) = match (ctx.pick(target::project)?, ctx.pick(target::env)?) {
        (Some(project), Some(envs)) => wanted(ctx, &project, &envs).await?,
        (None, None) if access.is_none() => return Ok("machine".into()),
        (None, None) => {
            return Err(Failure::new(
                2,
                "--access needs --env PROJECT/ENV: without it, the approver chooses the access",
            ));
        }
        _ => return Err(half()),
    };
    let access = match access.unwrap_or(AccessArg::Read) {
        AccessArg::Read => "read",
        AccessArg::ReadWrite => "read-write",
    };
    let items: Vec<String> = envs.iter().map(|env| format!("env:{project}/{env}:{access}")).collect();
    Ok(items.join(" "))
}

/// What the approver gave to this machine: `project/environment` and the access. The project log is verified.
async fn given(api: &mut CliApi, device: &Id<Device>) -> Result<Vec<(String, &'static str)>> {
    let mut pins = Pins::default();
    let mut out = Vec::new();
    for id in api.project_ids().await? {
        let project = api.project(&id, &mut pins).await?;
        for grant in project.state.grants().iter().filter(|g| g.device == *device) {
            let env = project.state.env(&grant.env).map_or("", |e| e.name.as_str());
            let access = if grant.access == Access::Read { "read" } else { "read and write" };
            out.push((format!("{}/{env}", project.state.name()), access));
        }
    }
    Ok(out)
}

/// Where the key of a new machine goes.
enum Keep<'a> {
    File(&'a Path),
    GitHub(github::Place),
    Stdout,
}

fn keep<'a, F: Fn(&str) -> Option<String>>(
    ctx: &Ctx<'_, F>,
    out: Option<&'a Path>,
    github: Option<&str>,
    env: Option<&str>,
) -> Result<Keep<'a>> {
    if github.is_none() && env.is_some() {
        return Err(Failure::new(2, "--github-env needs --github"));
    }
    if let Some(repo) = github {
        let place = github::find(&SystemGh, repo, env)?;
        let secret = github::SECRET;
        ctx.confirm(&if place.taken {
            format!("Replace {secret} in {place}? The machine of the old key keeps its access until you revoke it.")
        } else {
            format!("Store the key as {secret} in {place}?")
        })?;
        return Ok(Keep::GitHub(place));
    }
    match out {
        Some(path) => Ok(Keep::File(path)),
        None if ctx.agent() => Err(agent::refuse("printing a machine key", "Use --github or --out FILE.")),
        None if std::io::stdout().is_terminal() && !ctx.cli.yes => {
            Err(Failure::new(2, "this prints a key: use --github, --out FILE, a pipe, or --yes"))
        }
        None => Ok(Keep::Stdout),
    }
}

async fn create_machine<F: Fn(&str) -> Option<String>>(
    ctx: &Ctx<'_, F>,
    name: &str,
    access: Option<AccessArg>,
    no_browser: bool,
    keep: Keep<'_>,
) -> Result<()> {
    let scope = machine_scope(ctx, access).await?;
    let started = begin(&ctx.host()?, &scope, name).await?;
    announce(&started, ctx.screen(no_browser));
    let Started { mut api, pending, .. } = started;
    let device = wait(&mut api, &pending).await?;
    let text = api.credential(pending, device).encode()?;
    match &keep {
        Keep::File(path) => ctx.effects.write(path, text.as_bytes(), true)?,
        Keep::Stdout => print(&format!("{}\n", *text))?,
        Keep::GitHub(place) if github::store(&SystemGh, place, &text) => {
            say(&format!("Stored as {} in {place}.", github::SECRET));
        }
        Keep::GitHub(place) => {
            return Err(Failure::new(
                1,
                format!(
                    "gh did not store the key in {place}. The machine has access, and its key is gone: revoke it with \
                     `secrets-chad machine revoke {device}`"
                ),
            ));
        }
    }
    say(&format!("Machine {name} is {device}."));
    match given(&mut api, &device).await {
        Ok(list) => {
            let text: Vec<String> = list.iter().map(|(path, access)| format!("{path} ({access})")).collect();
            say(&format!("It can use: {}", text.join(", ")));
            if let (Keep::GitHub(place), Some((path, _))) = (&keep, list.first()) {
                say("In the job of the workflow:\n");
                print(&github::workflow(place, path, env!("CARGO_PKG_VERSION")))?;
            }
        }
        Err(e) => say(&format!("The key is stored, but it did not work yet: {e}")),
    }
    Ok(())
}

async fn doctor<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>) -> Result<u8> {
    use doctor::Level::{Bad, Good, Note};
    use doctor::line;
    let mut lines = vec![line(Good, "version", env!("CARGO_PKG_VERSION"))];
    let host = match ctx.host() {
        Err(e) if e.code == 3 => ctx.credential().map(|c| c.issuer).map_err(|_| e),
        other => other,
    };
    let found = match &host {
        Ok(host) => secrets_client::discover(&Net::new(), host).await.map_err(Failure::from),
        Err(e) => Err(Failure::new(e.code, e.message.clone())),
    };
    let client = match found {
        Ok(doc) => {
            lines.push(line(Good, "server", format!("{} answers", doc.issuer)));
            match ctx.connect().await {
                Ok(c) => {
                    let who =
                        if matches!(c.session.identity, Identity::User { .. }) { "a person" } else { "a machine" };
                    let name = clean(&c.session.device_name);
                    lines.push(line(Good, "login", format!("{who}, on {name} ({})", c.session.device)));
                    Some(c)
                }
                Err(e) => {
                    lines.push(line(Bad, "login", e.message));
                    None
                }
            }
        }
        Err(e) => {
            lines.push(line(Bad, "server", e.message));
            None
        }
    };
    lines.extend(match (client, ctx.pick(target::project), ctx.pick(target::env)) {
        (_, Err(e), _) | (_, _, Err(e)) => Some(line(Bad, "project", e.message)),
        (_, Ok(None), _) => Some(line(Note, "project", "none chosen: --env PROJECT/ENV, or `secrets-chad init`")),
        (None, ..) => None,
        (Some(mut c), Ok(Some(project)), Ok(env)) => Some(match c.open(&project).await {
            Err(e) => line(Bad, "project", e.message),
            Ok(open) => match env.map(|e| find_env(&open, &e)).transpose() {
                Err(e) => line(Bad, "project", e.message),
                Ok(_) => line(Good, "project", format!("{}, the log is valid", open.project.state.name())),
            },
        }),
    });
    lines.push(doctor::gh(&github::state(&SystemGh)));
    print(&doctor::render(&lines))?;
    Ok(doctor::code(&lines))
}

async fn web_app<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>) -> Result<String> {
    let host = match ctx.host() {
        Err(e) if e.code == 3 => ctx.credential().map(|c| c.issuer).map_err(|_| e)?,
        other => other?,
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

async fn account_export<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, out: &Path) -> Result<()> {
    let mut c = ctx.connect().await?;
    let export = c.account_export().await?;
    c.save()?;
    let mut json = serde_json::to_vec_pretty(&export).map_err(|_| Failure::new(1, "cannot write the export"))?;
    json.push(b'\n');
    ctx.effects.write(out, &json, true)?;
    if !ctx.effects.dry() {
        say(&format!("Wrote the data of your account to {}. Secret values are not in it.", out.display()));
    }
    Ok(())
}

/// Reads a line that a person types at a terminal.
fn typed(question: &str, why: &str) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        return Err(Failure::new(2, why.to_owned()));
    }
    write!(std::io::stderr(), "{question}").ok();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|_| Failure::new(1, "cannot read the answer"))?;
    Ok(line.trim().to_owned())
}

/// A device has no passkey, and a deletion needs one: the CLI checks, and the person confirms in the browser.
async fn project_delete<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, name: &str) -> Result<()> {
    if ctx.agent() {
        return Err(Failure::new(
            agent::REFUSED,
            "refused: project delete deletes a project for every member. A person runs it in their own terminal.",
        ));
    }
    let mut c = ctx.connect().await?;
    let mut found = None;
    for id in c.project_ids().await? {
        let open = c.load(&id).await?;
        if open.project.state.name() == name {
            found = Some(open);
            break;
        }
    }
    let open = found.ok_or_else(|| Failure::new(5, format!("no project {name}")))?;
    crate::client::may_own(&open, &c.session.identity)?;
    c.save()?;
    say(&format!(
        "Deleting {name} deletes its environments, secrets, history and machine grants for every member. Copies and exports that members made stay theirs. This cannot be undone."
    ));
    if !ctx.cli.dry_run {
        let line =
            typed("Type the project name to go on: ", "project delete needs a person at a terminal to type the name")?;
        if line != name {
            return Err(Failure::new(1, "cancelled: that is not the name of the project"));
        }
    }
    let (web, project) = (web_app(ctx).await?, *open.project.state.project());
    say("A deletion needs your passkey. Open the project's settings, choose Delete project, and confirm there.");
    print(&format!("{web}/#/p/{project}/settings\n"))
}

async fn account_delete<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>) -> Result<()> {
    if ctx.agent() {
        return Err(Failure::new(
            agent::REFUSED,
            "refused: account delete deletes a person's account. A person runs it in their own terminal.",
        ));
    }
    let mut c = ctx.connect().await?;
    let plan = c.delete_plan().await?;
    if !plan.sole_owner.is_empty() {
        let names: Vec<&str> = plan.sole_owner.iter().map(|p| p.name.as_str()).collect();
        return Err(Failure::new(
            1,
            format!(
                "you are the only owner of these projects: {}. Delete each one (secrets-chad project delete NAME), or make another member an owner of it, first.",
                names.join(", ")
            ),
        ));
    }
    let email = c.me().await?.user.email.unwrap_or_default();
    say(&format!(
        "Deleting your account leaves {} project(s): the other members must rotate their keys. It deletes your devices, passkeys and recovery key. This cannot be undone.",
        plan.projects.len()
    ));
    if !ctx.cli.dry_run {
        let why = "account delete needs a person at a terminal to type the address";
        let line = typed("Type your email address to go on: ", why)?;
        if email.is_empty() || !line.eq_ignore_ascii_case(&email) {
            return Err(Failure::new(1, "cancelled: that is not the address of this account"));
        }
    }
    let web = web_app(ctx).await?;
    say("A deletion needs your passkey. Open the account page, choose Delete account, and confirm there.");
    print(&format!("{web}/#/account\n"))
}

async fn generate<F: Fn(&str) -> Option<String>>(
    ctx: &Ctx<'_, F>,
    name: &str,
    kind: Kind,
    options: &Options<'_>,
    overwrite: bool,
) -> Result<()> {
    validate_name(name).map_err(|_| Failure::new(2, "not a valid name"))?;
    let public_name = kind.pair().then(|| format!("{name}_PUBLIC"));
    if let Some(p) = &public_name {
        validate_name(p).map_err(|_| Failure::new(2, format!("{p} is not a valid name")))?;
    }
    let made = secrets_core::generate::generate(kind, options, &mut Rng(OsEntropy))
        .map_err(|e| Failure::new(2, e.to_string()))?;
    let mut c = ctx.connect().await?;
    let open = c.open(&ctx.project_name()?).await?;
    let env = find_env(&open, &ctx.env_name()?)?;
    let list = c.secrets(&open, &env).await?;
    let names = core::iter::once(name).chain(public_name.as_deref());
    if !overwrite
        && let Some(taken) = names.clone().find(|n| list.iter().any(|s| s.name.as_str() == *n && s.value.is_some()))
    {
        return Err(Failure::new(2, format!("{taken} exists: use --overwrite to replace it")));
    }
    let values = core::iter::once(made.value.as_str()).chain(made.public.as_deref());
    let changes: Vec<(&str, Option<TypedValue<'_>>)> = names.zip(values.map(|v| Some(TypedValue::string(v)))).collect();
    c.write(&open, &env, &list, &changes).await?;
    if ctx.effects.dry() {
        return Ok(());
    }
    match &public_name {
        Some(p) => say(&format!("Stored a new {} in {name}, and its public key in {p}.", kind.label())),
        None => say(&format!("Stored a new {} in {name}.", kind.label())),
    }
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

async fn share<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, email: &str, role: RoleArg) -> Result<()> {
    if ctx.agent() {
        return Err(Failure::new(
            2,
            "a person must compare the fingerprint: ask them to add the member in the web app",
        ));
    }
    let email = email.trim();
    let mut c = ctx.connect().await?;
    let open = c.open(&ctx.project_name()?).await?;
    let (user, keys) = c.user(email).await.map_err(|e| crate::error::no_account(email, e))?;
    let fpr = keys.fingerprint();
    let name = format!("{} ({email})", clean(&user.user.display_name));
    if c.pins.user(&user.user.user_id).is_some_and(|p| p != fpr) {
        say(&format!("WARNING: the identity key of {name} CHANGED since you last saw it."));
    }
    say(&format!("{name} fingerprint: {fpr}"));
    ctx.confirm(&format!("Compare it with them over another channel. Add {email} as a member?"))?;
    let role = match role {
        RoleArg::Owner => Role::Owner,
        RoleArg::Writer => Role::Writer,
        RoleArg::Reader => Role::Reader,
    };
    c.share(&open, email, &user.user.user_id, &keys, role).await?;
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
        let page = c.audit(project, cursor).await?;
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
        let page = c.account_events(next.as_deref()).await?;
        events.extend(page.events);
        if page.next.is_none() || page.next == next {
            break;
        }
        next = page.next;
    }
    events.truncate(limit);
    for e in events {
        let device = e.device.map_or_else(|| "browser".into(), |d| Id::<Device>::from_bytes(d.0).to_string());
        let ip = e.ip.as_deref().map_or_else(|| "-".into(), clean);
        let target = e.target.as_deref().and_then(auth_chad_core::DeviceId::parse);
        let target = target.map_or_else(|| "-".into(), |d| Id::<Device>::from_bytes(d.0).to_string());
        let (time, action) = (rfc3339(UnixTime(e.time.0)), clean(&e.action));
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
    cmd.args(rest).env_remove("SECRETS_DEVICE").env_remove("SECRETS_DEVICE_FILE");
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

fn file_items(file: &Path, format: Format, rules: &Rules<'_>) -> Result<Vec<Item>> {
    let text = files::read_optional(file)?.ok_or_else(|| Failure::new(5, format!("no file {}", file.display())))?;
    let text = Zeroizing::new(text);
    match format {
        Format::Env => Ok(dotenv::parse(&text)
            .map_err(|n| Failure::new(1, format!("line {n} is not a valid .env line")))?
            .into_iter()
            .map(|l| Item::string(String::new(), l.key, Zeroizing::new(l.value)))
            .collect()),
        Format::Json => {
            let mut unpacked = Unpacked::new(rules);
            unpacked.file(&file.display().to_string(), &text)?;
            unpacked.finish()
        }
        Format::Docker => Err(Failure::new(2, "import supports env and json")),
    }
}

/// What an import does with one name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Outcome {
    /// It exists, and the import does not overwrite.
    Skipped,
    Unchanged(u64),
    Written(u64),
}

fn outcome(existing: &[Secret], item: &Item, overwrite: bool) -> Outcome {
    let prev = existing.iter().find(|s| s.name.as_str() == item.name);
    match prev.map(|s| (s.record.body.version, s.value.as_ref(), s.kind)) {
        Some((_, Some(_), _)) if !overwrite => Outcome::Skipped,
        Some((version, Some(old), kind)) if old.as_str() == item.value.as_str() && kind == item.kind => {
            Outcome::Unchanged(version)
        }
        Some((version, _, _)) => Outcome::Written(version + 1),
        None => Outcome::Written(1),
    }
}

/// A line of the mapping. A `list` or a `json` value shows its type.
fn mapping(item: &Item, outcome: Outcome) -> String {
    let (source, name) = (&item.source, &item.name);
    let kind = if item.kind == SecretType::String { String::new() } else { format!(" ({})", item.kind.id()) };
    match outcome {
        Outcome::Skipped => format!("{source} -> {name}{kind} skipped: it exists, use --overwrite\n"),
        Outcome::Unchanged(v) => format!("{source} -> {name} v{v}{kind} unchanged\n"),
        Outcome::Written(v) => format!("{source} -> {name} v{v}{kind}\n"),
    }
}

async fn import<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, aws: &impl crate::aws::Aws) -> Result<()> {
    let Command::Import { file, format, from, overwrite, rename, separator, whole, region, profile } = &ctx.cli.command
    else {
        return Err(Failure::new(2, "not an import"));
    };
    let options = crate::aws::Options { region: region.as_deref(), profile: profile.as_deref() };
    let rules = Rules { separator: separator.as_deref().unwrap_or(unpack::SEPARATOR), whole };
    let source = from.as_deref().map(crate::aws::source).transpose()?;
    let mapped = source.is_some() || *format == Format::Json;
    if source.is_none() && (region.is_some() || profile.is_some()) {
        return Err(Failure::new(2, "--region and --profile need --from"));
    }
    if !mapped && (!rename.is_empty() || separator.is_some() || !whole.is_empty()) {
        return Err(Failure::new(2, "--rename, --separator and --whole need --from or --format json"));
    }
    let renames = unpack::renames(rename)?;
    options.check()?;
    rules.check()?;
    let mut items = match file {
        Some(file) if source.is_none() => file_items(file, *format, &rules)?,
        _ => Vec::new(),
    };
    let mut c = ctx.connect().await?;
    let open = c.open(&ctx.project_name()?).await?;
    let env = find_env(&open, &ctx.env_name()?)?;
    let existing = c.secrets(&open, &env).await?;
    if let Some(source) = source {
        items = crate::aws::read(aws, source, &options, &rules)?;
    }
    if mapped {
        unpack::rename(&mut items, &renames)?;
    }
    let outcomes: Vec<Outcome> = items.iter().map(|i| outcome(&existing, i, *overwrite)).collect();
    let changes: Vec<(&str, Option<TypedValue<'_>>)> = items
        .iter()
        .zip(&outcomes)
        .filter(|(_, o)| matches!(o, Outcome::Written(_)))
        .map(|(i, _)| (i.name.as_str(), Some(TypedValue::new(i.kind, &i.value))))
        .collect();
    if !changes.is_empty() {
        c.write(&open, &env, &existing, &changes).await?;
    }
    if mapped {
        let lines: String = items.iter().zip(&outcomes).map(|(i, o)| mapping(i, *o)).collect();
        if ctx.cli.json && !ctx.effects.dry() {
            let row = |(i, o): (&Item, &Outcome)| {
                let (version, status) = match o {
                    Outcome::Skipped => (None, "skipped"),
                    Outcome::Unchanged(v) => (Some(*v), "unchanged"),
                    Outcome::Written(v) => (Some(*v), "written"),
                };
                serde_json::json!({ "source": i.source, "name": i.name, "type": i.kind, "version": version, "status": status })
            };
            return print(&format!("{}\n", items.iter().zip(&outcomes).map(row).collect::<serde_json::Value>()));
        }
        if ctx.cli.json {
            say(lines.trim_end());
            return Ok(());
        }
        return print(&lines);
    }
    if ctx.effects.dry() {
        return Ok(());
    }
    let skipped: Vec<&str> =
        items.iter().zip(&outcomes).filter(|(_, o)| **o == Outcome::Skipped).map(|(i, _)| i.name.as_str()).collect();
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
    ctx.effects.write(path, text.as_bytes(), false)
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
                let row = |s: &Secret| serde_json::json!({ "name": s.name.as_str(), "type": s.kind, "version": s.record.body.version, "changed": s.record.body.created_at });
                return print(&format!("{}\n", live().map(row).collect::<serde_json::Value>())).map(|()| 0);
            }
            for s in live() {
                use std::fmt::Write as _;
                let b = &s.record.body;
                writeln!(out, "{}\tv{}\t{}\t{}", s.name.as_str(), b.version, b.created_at, s.kind.id()).ok();
            }
            print(&out)?;
        }
        Command::Get { .. } if ctx.agent() => {
            return Err(agent::refuse("get", "Use `secrets-chad run -- COMMAND`."));
        }
        Command::Export { out: None, .. } if ctx.agent() => {
            return Err(agent::refuse("export to the terminal", "Use `secrets-chad run -- COMMAND`."));
        }
        Command::Get { name } if ctx.cli.json => {
            let secret = find(name).ok_or_else(|| missing(name))?;
            let value = secret.typed().ok_or_else(|| missing(name))?;
            print(&get_json(name, value))?;
        }
        Command::Get { name } => {
            let value = find(name).and_then(|s| s.value.as_ref()).ok_or_else(|| missing(name))?;
            let end = if std::io::stdout().is_terminal() { "\n" } else { "" };
            print(&format!("{}{end}", value.as_str()))?;
        }
        Command::Set { name, kind } => {
            validate_name(name).map_err(|_| {
                Failure::new(2, "not a valid name (NAME=VALUE is not accepted: pass the value on stdin)")
            })?;
            let kind = kind.0;
            if kind != SecretType::String && std::io::stdin().is_terminal() {
                return Err(Failure::new(2, format!("pass the {} value on stdin", kind.id())));
            }
            let read = read_value(name)?;
            let value = if kind == SecretType::List {
                list_of_lines(&read).map_err(|n| Failure::new(2, format!("line {n} of the list is empty")))?
            } else {
                read
            };
            let typed = TypedValue::new(kind, &value);
            validate_value(typed).map_err(|e| Failure::new(2, e.to_string()))?;
            c.write(&open, &env, &list, &[(name, Some(typed))]).await?;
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
            let time = rfc3339(secrets_core::ports::Clock::now(&SystemClock));
            let text =
                Zeroizing::new(export::render(*format, &pairs, existing.as_ref().map(|t| t.as_str()), time.as_str())?);
            match out {
                Some(path) => ctx.effects.write(path, text.as_bytes(), true)?,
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

/// The live secrets of a fetch, moved out without a copy.
#[cfg(unix)]
fn entries(list: Vec<Secret>) -> Vec<crate::serve::Entry> {
    let mut out: Vec<crate::serve::Entry> = list
        .into_iter()
        .filter_map(|s| {
            let version = s.record.body.version;
            s.value.map(|value| crate::serve::Entry { name: s.name, kind: s.kind, version, value })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

#[cfg(unix)]
fn serve<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, socket: &Path, ttl: u64, group: Option<&str>) -> Result<u8> {
    use crate::sidecar;
    if ctx.agent() {
        return Err(agent::refuse(
            "serve",
            "Use `secrets-chad run -- COMMAND`. `secrets-chad docs runtime` shows a person how to set up the sidecar.",
        ));
    }
    let (project, env) = (ctx.project_name()?, ctx.env_name()?);
    ctx.credential()?;
    let group = group.map(sidecar::group).transpose()?;
    let (listener, uid) = sidecar::bind(socket, group.as_ref().map(|g| g.gid))?;
    let peers = crate::serve::Peers { uid, group };
    let mut ids: Option<(String, String)> = None;
    let mut fetch = || {
        crate::adapters::block_on(async {
            let mut c = ctx.connect().await?;
            let (p, e) = ids.as_ref().map_or((project.as_str(), env.as_str()), |(p, e)| (p.as_str(), e.as_str()));
            let open = c.open(p).await?;
            let found = find_env(&open, e)?;
            let list = c.secrets(&open, &found).await?;
            ids = Some((open.project.state.project().to_string(), found.to_string()));
            Ok(entries(list))
        })
    };
    sidecar::run(listener, socket, peers, ttl, sidecar::Since::now(), &mut fetch)
}

#[cfg(not(unix))]
fn serve<F: Fn(&str) -> Option<String>>(_: &Ctx<'_, F>, _: &Path, _: u64, _: Option<&str>) -> Result<u8> {
    Err(Failure::new(2, "serve needs Unix domain sockets, which this system does not have"))
}

async fn list_machines(c: &mut Client<'_>, open: &Open) -> Result<()> {
    let state = &open.project.state;
    for m in secrets_client::machines(state, &c.machines(state.project()).await?) {
        let envs = m.grants.iter().map(|(e, access)| {
            let name = state.env(e).map_or("", |e| e.name.as_str());
            format!("{name} ({})", if *access == Access::Read { "read" } else { "read and write" })
        });
        let envs: Vec<String> = envs.collect();
        print(&format!("{}\t{}\t{}\t{}\n", clean(&m.name), envs.join(", "), m.device, m.fpr))?;
    }
    Ok(())
}

async fn revoke_machine<F: Fn(&str) -> Option<String>>(
    ctx: &Ctx<'_, F>,
    c: &mut Client<'_>,
    open: &Open,
    machine: &String,
) -> Result<()> {
    let id = *open.project.state.project();
    let all = secrets_client::machines(&open.project.state, &c.machines(&id).await?);
    let wanted = std::slice::from_ref(machine);
    let found = machines::find(wanted, &all)
        .map_err(|m| Failure::new(5, format!("no machine {m}, or several have this name: use the ID")))?;
    let m = found.first().and_then(|d| all.iter().find(|m| m.device == *d));
    let m = m.ok_or_else(|| Failure::new(5, "no such machine"))?;
    let only = ctx.cli.env.is_some().then(|| ctx.env_name().and_then(|e| find_env(open, &e))).transpose()?;
    let envs: Vec<Id<Env>> = m.grants.iter().map(|g| g.0).filter(|e| only.is_none_or(|o| o == *e)).collect();
    let names: Vec<&str> = envs.iter().filter_map(|e| open.project.state.env(e)).map(|e| e.name.as_str()).collect();
    if envs.is_empty() {
        return Err(Failure::new(5, "this machine has no access there"));
    }
    ctx.confirm(&format!("Revoke {} in {}, and rotate?", clean(&m.name), names.join(", ")))?;
    for env in &envs {
        let open = c.load(&id).await?;
        let cause = vec![Change::RevokeMachine(format!("{} {}", clean(&m.name), crate::client::env_path(&open, env)))];
        c.rotate(&open, Trigger::RevokeGrant(&m.device, env), cause).await?;
    }
    Ok(())
}

async fn rename_machine(c: &mut Client<'_>, open: &Open, machine: &String, name: &str) -> Result<()> {
    let id = *open.project.state.project();
    let all = secrets_client::machines(&open.project.state, &c.machines(&id).await?);
    let found = machines::find(std::slice::from_ref(machine), &all)
        .map_err(|m| Failure::new(5, format!("no machine {m}, or several have this name: use the ID")))?;
    let m = found.first().and_then(|d| all.iter().find(|m| m.device == *d));
    let m = m.ok_or_else(|| Failure::new(5, "no such machine"))?;
    let to = name.trim();
    c.rename_machine(&id, &m.device, &clean(&m.name), to).await?;
    say(&format!("Machine {} is now {}.", m.device, clean(to)));
    Ok(())
}

async fn owner_command<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>) -> Result<()> {
    let mut c = ctx.connect().await?;
    let open = c.open(&ctx.project_name()?).await?;
    match &ctx.cli.command {
        Command::Unshare { email, revoke, keep_machines } => {
            let email = email.trim();
            let (user, _) = c.user(email).await.map_err(|e| crate::error::no_account(email, e))?;
            let state = &open.project.state;
            let named = if state.grants().is_empty() { Vec::new() } else { c.machines(state.project()).await? };
            let all = secrets_client::machines(state, &named);
            let ended = if *keep_machines {
                Vec::new()
            } else if revoke.is_empty() {
                ctx.choose_machines(&open, &all, &user.user.user_id, email)?
            } else {
                machines::find(revoke, &all)
                    .map_err(|m| Failure::new(5, format!("no machine {m}, or several have this name: use the ID")))?
            };
            let too = match ended.len() {
                0 => String::new(),
                1 => ", revoke 1 machine".into(),
                n => format!(", revoke {n} machines"),
            };
            ctx.confirm(&format!("Remove {email}{too} and rotate every environment?"))?;
            let revoked =
                all.iter().filter(|m| ended.contains(&m.device)).map(|m| Change::RevokeMachine(clean(&m.name)));
            let cause = core::iter::once(Change::Unshare(email.into())).chain(revoked).collect();
            c.rotate(&open, Trigger::RemoveMember(&user.user.user_id, &ended), cause).await
        }
        Command::Rotate { all } => {
            let envs: Vec<Id<Env>> = if *all {
                open.project.state.envs().iter().filter(|e| e.status != EnvStatus::Deleted).map(|e| e.id).collect()
            } else {
                vec![find_env(&open, &ctx.env_name()?)?]
            };
            for env in envs {
                let open = c.load(open.project.state.project()).await?;
                c.rotate(&open, Trigger::Manual(&env), Vec::new()).await?;
            }
            Ok(())
        }
        Command::Rewrap => c.rewrap(&open).await,
        Command::Machine(MachineCommand::Ls) => list_machines(&mut c, &open).await,
        Command::Machine(MachineCommand::Revoke { machine }) => revoke_machine(ctx, &mut c, &open, machine).await,
        Command::Machine(MachineCommand::Rename { machine, name }) => {
            rename_machine(&mut c, &open, machine, name).await
        }
        Command::Env(EnvCommand::Create { name }) => match c.create_env(&open, name).await? {
            Some(env) => print(&format!("{env}\n")),
            None => Ok(()),
        },
        Command::Env(EnvCommand::Ls) => {
            let pending = c.pending_rotations(open.project.state.project()).await?;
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
    Ok(c.my_devices().await?.iter().any(|d| d.device_id.to_string() == device))
}

/// The live device with this ID, or the only live device with this name. Names compare without the spaces around them.
fn find_own<'a>(wanted: &str, devices: &'a [secrets_api::DeviceDto]) -> Option<&'a secrets_api::DeviceDto> {
    let wanted = wanted.trim();
    let live = || devices.iter().filter(|d| !d.revoked);
    let mut named = live().filter(|d| d.device_name.trim() == wanted);
    match (live().find(|d| d.device_id.to_string() == wanted), named.next(), named.next()) {
        (Some(d), ..) | (None, Some(d), None) => Some(d),
        _ => None,
    }
}

async fn rename_own<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, device: &str, name: &str) -> Result<()> {
    let mut c = ctx.connect().await?;
    if !matches!(c.session.identity, Identity::User { .. }) {
        return Err(Failure::new(
            4,
            "a machine has no devices of its own. For a machine: `secrets-chad machine rename`",
        ));
    }
    let mine = c.my_devices().await?;
    let found = find_own(device, &mine).ok_or_else(|| {
        Failure::new(5, "not one of your devices, or several have this name: use the ID (`secrets-chad device ls`)")
    })?;
    let to = name.trim();
    c.rename_device(&found.device_id, &clean(&found.device_name), to).await?;
    say(&format!("Device {} is now {}.", found.device_id, clean(to)));
    Ok(())
}

async fn revoke_own<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, device: &str) -> Result<()> {
    let id = Id::<Device>::parse(device).map_err(|_| Failure::new(2, "not a device ID"))?;
    if !own_device(ctx, device).await? {
        return Err(Failure::new(5, "not one of your devices. For a machine: `secrets-chad machine revoke`"));
    }
    let device = id;
    let mut c = ctx.connect().await?;
    if device == c.session.device {
        return Err(Failure::new(2, "this is the device you are using: use `secrets-chad logout`"));
    }
    ctx.confirm("Revoke this device and rotate every environment you own?")?;
    let mut left = c.revoke_device(&device).await?;
    let mut done = Vec::new();
    for f in &left {
        let open = c.load(&f.project_id).await?;
        let Identity::User { id: me, .. } = &c.session.identity else { continue };
        if open.project.state.member(me).is_some_and(|m| m.role == Role::Owner) {
            c.rotate(&open, Trigger::Manual(&f.env_id), Vec::new()).await?;
            done.push(*f);
        }
    }
    left.retain(|f| !done.contains(f));
    if ctx.effects.dry() {
        return Ok(());
    }
    say(&format!("Device revoked, {} environments rotated.", done.len()));
    say("The device keeps a copy of your identity key. If you lost control of it, replace the key in the web app.");
    report_flagged(&left);
    Ok(())
}

/// An account from before the recovery keys of the account API has none: the person makes a new one in the web app.
/// A recovery puts the account on hold for a while: the person sees it.
pub async fn recovery_hint(api: &mut CliApi) {
    let Ok(status) = api.recovery_status().await else { return };
    if !status.has_key {
        say(
            "Your account has no recovery key. Make a new one in the web app (Account, Recovery key), and keep it safe.",
        );
    }
    if let Some(until) = status.hold_until {
        say(&format!(
            "Your account was recovered. Until {}, an older passkey can undo it.",
            rfc3339(UnixTime(until.0)).as_str()
        ));
    }
}

/// What a user device whose identity key is in an `x25519` envelope says: a copy of that envelope opens with a future
/// quantum computer.
pub const MOVE_HINT: &str = "This device keeps your identity key in an X25519 envelope, which a future quantum computer can open. Run `secrets-chad device upgrade` to move it to X-Wing.";

/// Moves this user device to an `xwing` envelope: the person approves it again in the browser, and compares authchad's
/// fingerprint over the device key and its X-Wing key. The device keeps its ID, keys and credential.
async fn device_upgrade<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, no_browser: bool) -> Result<()> {
    let credential = ctx.credential()?;
    let net = Net::new();
    let doc = secrets_client::discover(&net, &credential.issuer).await?;
    let key = credential.copy_signing_key();
    let mut api = Api::new(net, SystemClock, OsEntropy, credential.issuer.clone(), &key).with_mount(&doc.auth_path);
    let session = api.open_session(&credential).await?;
    if !matches!(session.identity, Identity::User { .. }) {
        return Err(Failure::new(2, "a machine holds its own key and has no envelope to move"));
    }
    ctx.pin_identity(ctx.credential()?, &session)?;
    if session.envelope == Some(DeviceSuite::XWing) {
        say("This device keeps your identity key in an X-Wing envelope already.");
        return Ok(());
    }
    let before = session.identity.keys().public().fingerprint();
    let pending = api.begin_move(&credential, &session.device_name, &client_info()).await?;
    let mut out = std::io::stderr();
    let screen = ctx.screen(no_browser);
    show::announce(&mut out, &SystemBrowser, &pending.authorization, &pending.fingerprint(), &doc.web_app, screen).ok();
    wait(&mut api, &pending).await?;
    let session = api.open_session(&credential).await?;
    if session.identity.keys().public().fingerprint() != before {
        return Err(Failure::new(
            6,
            "the new envelope holds another identity key. Do not use this device until you know why.",
        ));
    }
    if session.envelope != Some(DeviceSuite::XWing) {
        return Err(Failure::new(6, "the server sent no X-Wing envelope. Run `secrets-chad device upgrade` again."));
    }
    say("This device keeps your identity key in an X-Wing envelope now.");
    Ok(())
}

async fn whoami<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>) -> Result<()> {
    let mut c = ctx.connect().await?;
    if matches!(c.session.identity, Identity::User { .. }) {
        c.recovery_hint().await;
    }
    if c.session.envelope == Some(DeviceSuite::X25519) {
        say(MOVE_HINT);
    }
    let user = match &c.session.identity {
        Identity::User { id, .. } => Some(*id),
        Identity::Machine { .. } => None,
    };
    let who = match user {
        Some(id) => {
            let email = c.me().await?.user.email;
            let email = email.map_or_else(|| "none: add one on the account page".into(), |e| clean(&e));
            format!("user {id}\nemail {email}")
        }
        None => "machine device".into(),
    };
    let fpr = c.session.identity.keys().public().fingerprint();
    print(&format!(
        "server {}\n{who}\ndevice {} ({})\nfingerprint {fpr}\n",
        c.issuer(),
        c.session.device,
        c.session.device_name
    ))
}

async fn create_project<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, name: &str) -> Result<()> {
    let (name, env) = match (name.split_once('/'), ctx.cli.env.as_deref()) {
        (Some(_), Some(_)) => return Err(Failure::new(2, "two environments: give NAME/ENVIRONMENT or --env")),
        (Some((name, env)), None) => (name, env),
        (None, env) => (name, env.unwrap_or("default")),
    };
    let mut c = ctx.connect().await?;
    match c.create_project(name, env).await? {
        Some(new) => print(&format!("{}\t{}\n", new.id, new.env)),
        None => Ok(()),
    }
}

async fn logout<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, local: bool) -> Result<()> {
    if !local {
        let mut c = ctx.connect().await?;
        if !matches!(c.session.identity, Identity::User { .. }) {
            return Err(Failure::new(2, "a machine device is revoked by an owner: use --local here"));
        }
        ctx.confirm("Revoke this device? Writes stop in your projects until an owner rotates their keys.")?;
        let mut flagged = Vec::new();
        for project_id in c.project_ids().await? {
            let open = c.load(&project_id).await?;
            let live = open.project.state.envs().iter().filter(|e| e.status != EnvStatus::Deleted);
            flagged.extend(live.map(|e| EnvRefDto { project_id, env_id: e.id }));
        }
        let device = c.session.device;
        c.revoke_device(&device).await?;
        if !ctx.effects.dry() {
            report_flagged(&flagged);
        }
    }
    let host = ctx.host()?;
    let mut config = ctx.store.config()?;
    if let Some(entry) = config.hosts.remove(&host) {
        if config.default_host == host {
            config.default_host.clear();
        }
        ctx.store.remove_device(&entry.device)?;
        ctx.store.save_config(&config)?;
    }
    if local && !ctx.effects.dry() {
        say("Local keys deleted. The server still trusts this device until it is revoked.");
    }
    Ok(())
}

fn default_host<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>, host: Option<&str>) -> Result<()> {
    let mut config = ctx.store.config()?;
    let Some(host) = host else {
        if config.default_host.is_empty() {
            return Err(Failure::new(3, "no default host: `secrets-chad default-host HOST` sets one"));
        }
        return print(&format!("{}\n", config.default_host));
    };
    let host = canonical(host)?;
    if !config.hosts.contains_key(&host) {
        return Err(Failure::new(
            3,
            format!("this computer is not logged in to {host}: run `secrets-chad login --host {host}` first"),
        ));
    }
    if ctx.effects.allow([Change::DefaultHost(host.clone())]) {
        config.default_host = host;
        ctx.store.save_config(&config)?;
    }
    Ok(())
}

pub async fn run<F: Fn(&str) -> Option<String>>(cli: Cli, env: &F) -> Result<u8> {
    let mode = if cli.dry_run { effects::dry_run(&cli.command) } else { DryRun::Reads };
    if let DryRun::Refuses(why) = mode {
        return Err(Failure::new(2, format!("--dry-run cannot simulate this command: {why}")));
    }
    let effects = Effects::new(mode == DryRun::Plans);
    let cwd = std::env::current_dir().map_err(|_| Failure::new(1, "cannot read the current directory"))?;
    let ctx =
        Ctx { store: Store::new(env, &effects)?, file: files::project_file(&cwd)?, cli: &cli, env, effects: &effects };
    let code = execute(&ctx).await?;
    if effects.dry() {
        print(&effects::render(&effects.planned(), cli.json))?;
    }
    Ok(code)
}

async fn execute<F: Fn(&str) -> Option<String>>(ctx: &Ctx<'_, F>) -> Result<u8> {
    let cli = ctx.cli;
    match &cli.command {
        Command::Login { name, no_browser } => login(ctx, name.as_deref(), *no_browser).await?,
        Command::Logout { local } => logout(ctx, *local).await?,
        Command::Whoami => whoami(ctx).await?,
        Command::DefaultHost { host } => default_host(ctx, host.as_deref())?,
        Command::Activity { limit } => activity(ctx, *limit).await?,
        Command::Init => init(ctx).await?,
        Command::Project(ProjectCommand::Create { name }) => create_project(ctx, name).await?,
        Command::Project(ProjectCommand::Ls) => {
            let mut c = ctx.connect().await?;
            let mut rows = Vec::new();
            for id in c.project_ids().await? {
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
        Command::Share { email, role } => share(ctx, email, *role).await?,
        Command::Approve { user_code } => approve(ctx, user_code).await?,
        Command::Account(AccountCommand::Export { out }) => account_export(ctx, out).await?,
        Command::Account(AccountCommand::Delete) => account_delete(ctx).await?,
        Command::Project(ProjectCommand::Delete { name }) => project_delete(ctx, name).await?,
        Command::Agent | Command::Docs { .. } => print(&crate::docs::reference(&cli.command)?)?,
        Command::Generate { name, kind, options, overwrite } => {
            generate(ctx, name, kind.0, &options.get(), *overwrite).await?;
        }
        Command::Request { names, no_wait, timeout } => request(ctx, names, *no_wait, *timeout).await?,
        Command::Check { names } => return check(ctx, names).await,
        Command::Device(DeviceCommand::Ls) => {
            let mut c = ctx.connect().await?;
            let here = c.session.device;
            for d in c.my_devices().await? {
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
        Command::Device(DeviceCommand::Revoke { device }) => revoke_own(ctx, device).await?,
        Command::Device(DeviceCommand::Rename { device, name }) => rename_own(ctx, device, name).await?,
        Command::Device(DeviceCommand::Upgrade { no_browser }) => device_upgrade(ctx, *no_browser).await?,
        Command::Machine(MachineCommand::Create { name, access, no_browser, out, github, github_env }) => {
            let keep = keep(ctx, out.as_deref(), github.as_deref(), github_env.as_deref())?;
            create_machine(ctx, name, *access, *no_browser, keep).await?;
        }
        Command::Doctor => return doctor(ctx).await,
        Command::Import { .. } => import(ctx, &SystemAws).await?,
        Command::Serve { socket, ttl, group } => return serve(ctx, socket, *ttl, group.as_deref()),
        Command::Ls
        | Command::Get { .. }
        | Command::Set { .. }
        | Command::Rm { .. }
        | Command::Export { .. }
        | Command::Run { .. } => {
            return secret_command(ctx).await;
        }
        Command::Unshare { .. }
        | Command::Rotate { .. }
        | Command::Rewrap
        | Command::Machine(_)
        | Command::Env(_)
        | Command::Audit { .. }
        | Command::Verify => {
            owner_command(ctx).await?;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_own_device_is_found_by_id_or_by_its_only_name() {
        let dto = |n: u8, name: &str, revoked| secrets_api::DeviceDto {
            device_id: Id::from_bytes([n; 16]),
            device_name: name.into(),
            fingerprint: String::new(),
            created: 1,
            revoked,
        };
        let list = [dto(1, "laptop", false), dto(2, " laptop", false), dto(3, "phone ", false), dto(4, "old", true)];
        let found = |w: &str| find_own(w, &list).map(|d| d.device_id.as_bytes()[0]);
        assert_eq!(found("phone"), Some(3), "names compare trimmed");
        assert_eq!(found(" phone"), Some(3));
        assert_eq!(found("laptop"), None, "two have it");
        assert_eq!(found(&Id::<Device>::from_bytes([2; 16]).to_string()), Some(2));
        assert_eq!(found("old"), None, "revoked");
    }

    #[test]
    fn enter_takes_the_hosted_service() {
        assert_eq!(answered_host("\n"), HOSTED);
        assert_eq!(answered_host("  secrets.example.com \n"), "secrets.example.com");
    }

    #[test]
    fn the_first_use_names_three_choices() {
        let text = first_use();
        for want in ["login --host secretschad.com", "login --host <host>", "secrets-server setup", SELF_HOST] {
            assert!(text.contains(want), "{want}");
        }
    }
}
