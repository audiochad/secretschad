#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use auth_chad_core::rows::DeviceRequest;
use secrets_client::DeviceCredential;
use secrets_core::id::{Device, Id};
use secrets_core::keys::{KeyPair, PublicKeys};
use secrets_core::log::EntryBody;
use secrets_core::ports::{Clock, UnixTime};
use secrets_core::testing::SeqRng;
use secrets_server_app::{
    App, Batch, Commit, CreateProjects, KeyStore, Limits, MemoryAuditBuffer, MemoryMail, Ports, ProjectStore, Random,
    Settings,
};
use secrets_server_http::{HttpOptions, NoLog, RateLimits, accounts, router_with};
use secrets_store_tests::MemStore;
use secrets_store_tests::fixtures::{Person, chain, seed_device, seed_machine, seed_user};

struct Real;

impl Clock for Real {
    fn now(&self) -> UnixTime {
        UnixTime(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs())
    }
}

impl Random for Real {
    fn fill(&self, buf: &mut [u8]) {
        getrandom::fill(buf).unwrap();
    }
}

struct TestPorts;

impl Ports for TestPorts {
    type Store = MemStore;
    type Clock = Real;
    type Random = Real;
    type Audit = MemoryAuditBuffer;
    type Mail = MemoryMail;
    type Entitlements = Limits;
}

struct World {
    _rt: tokio::runtime::Runtime,
    store: MemStore,
    issuer: String,
    dir: PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

fn world(name: &str) -> World {
    world_with(name, Limits::default())
}

fn world_with(name: &str, limits: Limits) -> World {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let store = MemStore::default();
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let settings = Settings {
        issuer: issuer.as_str().into(),
        web_app: issuer.as_str().into(),
        web_origins: vec![issuer.as_str().into()].into(),
        rp_id: "127.0.0.1".into(),
        auth_path: "/v1/auth".into(),
        server_version: "0",
        mail: None,
        brand: secrets_server_app::Brand::SECRETSCHAD,
        signup: secrets_server_app::SignupSettings::default(),
    };
    let master = [5; 32];
    let audit = MemoryAuditBuffer::default();
    let app = Arc::new(
        App::<TestPorts>::new(settings, &master, store.clone(), Real, Real, audit, limits, MemoryMail::default())
            .unwrap(),
    );
    let options = HttpOptions {
        rate_limits: RateLimits { auth_per_minute: 10_000, writes_per_minute: 10_000 },
        ..HttpOptions::default()
    };
    let accounts = accounts(&app, &master, &options).unwrap();
    let routes = router_with(app, &accounts, options, NoLog);
    let service = routes.into_make_service_with_connect_info::<std::net::SocketAddr>();
    rt.spawn(async move { axum::serve(listener, service).await.is_ok() });
    let dir = std::env::temp_dir().join(format!("secrets-cli-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    World { _rt: rt, store, issuer, dir }
}

impl World {
    fn device_for(&self, n: u8, handle: &str) -> String {
        let person = Person::new(n);
        secrets_store_tests::block_on(seed_user(&self.store, &person, handle, false));
        self.second_device(n, n)
    }

    fn second_device(&self, user: u8, n: u8) -> String {
        let person = Person::new(user);
        let keys = KeyPair::generate(&mut SeqRng(n.wrapping_mul(31))).unwrap();
        let id: Id<Device> = Id::from_bytes([n + 100; 16]);
        secrets_store_tests::block_on(seed_device(&self.store, &person, &id, &keys));
        DeviceCredential {
            issuer: self.issuer.clone(),
            device: id,
            keys,
            identity: Some(person.public().fingerprint()),
        }
        .encode()
        .unwrap()
        .to_string()
    }

    /// A user, and a device of theirs, whose identity key the server has without its X-Wing key.
    fn device_before_xwing(&self, n: u8, handle: &str) -> String {
        let person = Person::new(n);
        secrets_store_tests::block_on(secrets_store_tests::fixtures::seed_user_before_xwing(
            &self.store,
            &person,
            handle,
        ));
        self.second_device(n, n)
    }

    fn run(&self, device: &str, args: &[&str], stdin: &str) -> Output {
        self.run_with(device, args, stdin, &[])
    }

    fn command(&self, device: &str, args: &[&str], vars: &[(&str, &str)]) -> Command {
        let config = self.dir.join(format!(
            "config-{}",
            DeviceCredential::decode(device).map_or_else(|_| "none".into(), |d| d.device.to_string())
        ));
        let mut command = Command::new(env!("CARGO_BIN_EXE_secrets-chad"));
        command
            .args(args)
            .current_dir(&self.dir)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("XDG_CONFIG_HOME", config)
            .env("SECRETS_DEVICE", device)
            .env("SECRETS_HOST", &self.issuer)
            .envs(vars.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn run_with(&self, device: &str, args: &[&str], stdin: &str, vars: &[(&str, &str)]) -> Output {
        let mut child = self.command(device, args, vars).spawn().unwrap();
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).ok();
        child.wait_with_output().unwrap()
    }

    fn ok(&self, device: &str, args: &[&str], stdin: &str) -> String {
        let out = self.run(device, args, stdin);
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    fn code(&self, device: &str, args: &[&str], stdin: &str) -> i32 {
        self.run(device, args, stdin).status.code().unwrap()
    }
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
#[test]
fn everyday_use() {
    let w = world("everyday");
    let jane = w.device_for(1, "jane");
    let created = w.ok(&jane, &["project", "create", "shop", "--env", "production"], "");
    let (project, env) = created.trim().split_once('\t').unwrap();
    assert!(w.ok(&jane, &["project", "ls"], "").starts_with("shop\tprj_"));
    w.ok(&jane, &["init", "-p", "shop", "-e", "production"], "");
    let file = std::fs::read_to_string(w.dir.join(".secrets.toml")).unwrap();
    assert!(file.contains(project) && file.contains(env));

    w.ok(&jane, &["set", "DB_URL"], "postgres://u:p$@h/\"x\"\n");
    w.ok(&jane, &["set", "API_KEY"], "two\nlines");
    assert_eq!(w.ok(&jane, &["get", "DB_URL"], ""), "postgres://u:p$@h/\"x\"");
    assert_eq!(w.code(&jane, &["set", "A=b"], ""), 2);
    assert_eq!(w.code(&jane, &["get", "NOPE"], ""), 5);
    assert_eq!(w.code(&jane, &["get", "DB_URL", "-e", "nope"], ""), 5);
    assert_eq!(w.code(&jane, &["bogus"], ""), 2);
    let ls = w.ok(&jane, &["ls"], "");
    assert!(ls.contains("API_KEY\tv1") && !ls.contains("postgres"));

    let env_text = "API_KEY=\"two\\nlines\"\nDB_URL=\"postgres://u:p\\$@h/\\\"x\\\"\"\n";
    assert_eq!(w.ok(&jane, &["export", "--format", "env"], ""), env_text);
    let target = w.dir.join(".env");
    std::fs::write(&target, "# mine\nDB_URL=old # note\nKEEP=1\n").unwrap();
    w.ok(&jane, &["export", "--format", "env", "--out", ".env", "--merge"], "");
    let merged = std::fs::read_to_string(&target).unwrap();
    assert!(
        merged.starts_with("# mine\nDB_URL=\"postgres://u:p\\$@h/\\\"x\\\"\" # note\nKEEP=1\n# added by secrets-chad ")
    );
    assert_eq!(mode(&target), 0o600);
    std::fs::write(&target, "broken line\n").unwrap();
    assert_eq!(w.code(&jane, &["export", "--format", "env", "--out", ".env", "--merge"], ""), 1);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "broken line\n");
    assert_eq!(w.code(&jane, &["export", "--format", "docker"], ""), 1);
    assert_eq!(
        w.ok(&jane, &["export", "--format", "json", "--only", "API_KEY", "--prefix", "X_"], ""),
        "{\n  \"X_API_KEY\": \"two\\nlines\"\n}\n"
    );

    let script = "printf '%s|%s' \"$DB_URL\" \"${SECRETS_DEVICE-unset}\"";
    assert_eq!(w.ok(&jane, &["run", "--", "sh", "-c", script], ""), "postgres://u:p$@h/\"x\"|unset");
    assert_eq!(w.code(&jane, &["run", "--", "sh", "-c", "exit 42"], ""), 42);

    std::fs::write(w.dir.join("in.env"), "API_KEY=new\nNEW='v'\n").unwrap();
    w.ok(&jane, &["import", "in.env"], "");
    assert_eq!(w.ok(&jane, &["get", "API_KEY"], ""), "two\nlines");
    w.ok(&jane, &["import", "in.env", "--overwrite"], "");
    assert_eq!(w.ok(&jane, &["get", "API_KEY"], ""), "new");
    w.ok(&jane, &["rm", "NEW"], "");
    assert_eq!(w.code(&jane, &["get", "NEW"], ""), 5);
    w.ok(&jane, &["set", "NEW"], "again");
    w.ok(&jane, &["rotate"], "");
    w.ok(&jane, &["rewrap"], "");
    assert_eq!(w.ok(&jane, &["get", "NEW"], ""), "again");
    assert!(w.ok(&jane, &["verify"], "").starts_with("OK: 4 log entries, 3 secrets"));
}

#[cfg(unix)]
#[test]
fn sharing_and_roles() {
    let w = world("sharing");
    let (jane, bob) = (w.device_for(1, "jane"), w.device_for(2, "bob"));
    w.ok(&jane, &["project", "create", "shop", "--env", "production"], "");
    let at = ["-p", "shop", "-e", "production"];
    let with = |args: &[&'static str]| [args, &at[..]].concat();
    w.ok(&jane, &with(&["set", "A"]), "1");
    assert_eq!(w.code(&bob, &with(&["get", "A"]), ""), 5);
    assert_eq!(w.code(&jane, &with(&["share", "bob@example.com", "--role", "reader"]), ""), 2, "needs a confirmation");
    w.ok(&jane, &with(&["share", "bob@example.com", "--role", "reader", "--yes"]), "");
    assert_eq!(w.ok(&bob, &with(&["get", "A"]), ""), "1");
    assert_eq!(w.code(&bob, &with(&["set", "A"]), "2"), 4);
    assert_eq!(w.code(&bob, &with(&["env", "create", "x"]), ""), 4);
    w.ok(&jane, &with(&["unshare", "bob@example.com", "--yes"]), "");
    assert_eq!(w.code(&bob, &with(&["get", "A"]), ""), 5);
    assert_eq!(w.ok(&jane, &with(&["get", "A"]), ""), "1");
    assert_eq!(w.code("sdc1_bogus_credential_that_is_long_enough", &with(&["get", "A"]), ""), 1);
}

#[cfg(unix)]
#[test]
fn limits_of_the_server_are_explained() {
    let w = world_with(
        "limits",
        Limits { envs_per_project: 1, members_per_project: 1, projects_per_account: 1, ..Limits::default() },
    );
    let jane = w.device_for(1, "jane");
    w.device_for(2, "bob");
    w.ok(&jane, &["project", "create", "shop/production"], "");
    let refused = |args: &[&str]| {
        let out = w.run(&jane, args, "");
        (out.status.code().unwrap(), String::from_utf8(out.stderr).unwrap())
    };
    let (code, err) = refused(&["project", "create", "blog/dev"]);
    assert!(code == 4 && err.contains("projects_per_account"), "{code} {err}");
    let (code, err) = refused(&["env", "create", "staging", "-p", "shop"]);
    assert!(code == 4 && err.contains("envs_per_project"), "{code} {err}");
    let (code, err) = refused(&["share", "bob@example.com", "--role", "reader", "-p", "shop", "--yes"]);
    assert!(code == 4 && err.contains("members_per_project"), "{code} {err}");
    let dry = w.ok(&jane, &["--dry-run", "env", "create", "staging", "-p", "shop"], "");
    assert_eq!(dry, "create env shop/staging\n", "a dry run does not know the limits");

    let w = world_with("owners", Limits { projects_per_account: 1, ..Limits::default() });
    let (jane, bob) = (w.device_for(1, "jane"), w.device_for(2, "bob"));
    w.ok(&jane, &["project", "create", "shop/production"], "");
    w.ok(&bob, &["project", "create", "blog/dev"], "");
    let out = w.run(&jane, &["share", "bob@example.com", "--role", "owner", "-p", "shop", "--yes"], "");
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        out.status.code() == Some(4) && err.contains("bob@example.com already owns the maximum number of projects"),
        "{err}"
    );
    w.ok(&jane, &["share", "bob@example.com", "--role", "writer", "-p", "shop", "--yes"], "");

    let w = world_with("admins", Limits { create_projects: CreateProjects::Admins, ..Limits::default() });
    let bob = w.device_for(2, "bob");
    let out = w.run(&bob, &["project", "create", "shop/production"], "");
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.code() == Some(4) && err.contains("only admins"), "{err}");
}

#[cfg(unix)]
#[test]
fn revoking_devices() {
    let w = world("revoke");
    let jane = w.device_for(1, "jane");
    let phone = w.second_device(1, 60);
    w.ok(&jane, &["project", "create", "shop", "--env", "production"], "");
    let at = ["-p", "shop", "-e", "production"];
    let with = |args: &[&'static str]| [args, &at[..]].concat();
    w.ok(&jane, &with(&["set", "A"]), "1");
    assert_eq!(w.ok(&phone, &with(&["get", "A"]), ""), "1");
    let list = w.ok(&jane, &["device", "ls"], "");
    assert_eq!(list.lines().count(), 2);
    assert!(list.contains("this device"));
    let id = DeviceCredential::decode(&phone).unwrap().device.to_string();
    let mine = DeviceCredential::decode(&jane).unwrap().device.to_string();
    assert_eq!(w.code(&jane, &["device", "revoke", &mine, "--yes"], ""), 2);
    assert_eq!(w.code(&jane, &["device", "revoke", &id], ""), 2, "needs a confirmation");
    w.ok(&jane, &["device", "revoke", &id, "--yes"], "");
    assert_eq!(w.code(&phone, &with(&["get", "A"]), ""), 3);
    assert!(w.ok(&jane, &["device", "ls"], "").contains("revoked"));
    w.ok(&jane, &with(&["set", "A"]), "2");
    assert_eq!(w.ok(&jane, &with(&["get", "A"]), ""), "2");

    let tablet = w.second_device(1, 61);
    w.ok(&tablet, &["logout", "--yes"], "");
    assert_eq!(w.code(&tablet, &with(&["get", "A"]), ""), 3);
    assert!(w.ok(&jane, &["env", "ls", "-p", "shop"], "").contains("rotation required"));
    assert_eq!(w.code(&jane, &with(&["set", "A"]), "3"), 8);
    w.ok(&jane, &with(&["rotate"]), "");
    w.ok(&jane, &with(&["set", "A"]), "3");
    assert!(!w.ok(&jane, &["env", "ls", "-p", "shop"], "").contains("rotation required"));
}

#[cfg(unix)]
#[test]
fn a_replaced_identity_key_is_reported_once() {
    let w = world("rekeyed");
    let (jane, bob) = (w.device_for(1, "jane"), w.device_for(2, "bob"));
    w.ok(&jane, &["project", "create", "shop", "--env", "production"], "");
    w.ok(&jane, &["share", "bob@example.com", "--role", "reader", "--yes", "-p", "shop"], "");
    let list = ["env", "ls", "-p", "shop"];
    let warned = |device: &str| {
        let out = w.run(device, &list, "");
        String::from_utf8(out.stderr).unwrap()
    };
    assert!(!warned(&jane).contains("WARNING"));
    w.ok(&bob, &list, "");
    let old = Person::new(2);
    let new = KeyPair::generate(&mut SeqRng(77)).unwrap().public();
    secrets_store_tests::block_on(async {
        let project = w.store.projects_for(&old.principal()).await.unwrap()[0];
        let head = w.store.log_entries(&project).await.unwrap().last().unwrap().head().unwrap();
        let body = EntryBody::MemberRekey { user_id: old.id, identity_fpr: new.fingerprint(), rotations: vec![] };
        let entries = chain(&old, &project, Some(head), vec![body]);
        w.store.put_keys(&new).await.unwrap();
        let commit = Commit { entries: &entries, ..Commit::new(&project, head.seq) };
        w.store.commit(Batch { projects: &[commit], ..Batch::default() }).await.unwrap();
    });
    let text = warned(&jane);
    assert!(text.contains("replaced their identity key"), "{text}");
    assert!(text.contains(&old.id.to_string()) && text.contains(new.fingerprint().display().as_str()), "{text}");
    assert!(!warned(&jane).contains("WARNING"), "only once");
    assert!(!warned(&bob).contains("WARNING"), "not about yourself");
    assert!(!warned(&w.second_device(1, 60)).contains("WARNING"), "nothing to compare with");
}

#[cfg(unix)]
#[test]
fn the_audit_log_is_readable_for_owners() {
    let w = world("audit");
    let (jane, bob) = (w.device_for(1, "jane"), w.device_for(2, "bob"));
    w.ok(&jane, &["project", "create", "shop", "--env", "production"], "");
    let at = ["-p", "shop", "-e", "production"];
    let with = |args: &[&'static str]| [args, &at[..]].concat();
    w.ok(&jane, &with(&["set", "API_KEY"]), "hunter2");
    w.ok(&jane, &with(&["share", "bob@example.com", "--role", "reader", "--yes"]), "");
    w.ok(&bob, &with(&["get", "API_KEY"]), "");
    let log = w.ok(&jane, &["audit", "-p", "shop"], "");
    let write = log.lines().find(|l| l.contains("secret_write")).unwrap();
    let fields: Vec<&str> = write.split('\t').collect();
    assert_eq!(fields.len(), 8);
    assert_eq!(fields[1], Person::new(1).id.to_string());
    assert_eq!(fields[2], DeviceCredential::decode(&jane).unwrap().device.to_string());
    assert_eq!(fields[3], "127.0.0.1");
    assert_eq!(&fields[5..], ["production", "API_KEY", "1"]);
    assert!(!log.contains("hunter2"));
    assert_eq!(w.ok(&jane, &["audit", "-p", "shop", "--limit", "2"], "").lines().count(), 2);
    assert_eq!(w.code(&bob, &["audit", "-p", "shop"], ""), 4);
}

#[cfg(unix)]
#[test]
fn the_account_activity_is_readable_for_its_owner() {
    let w = world("activity");
    let (jane, other, bob) = (w.device_for(1, "jane"), w.second_device(1, 60), w.device_for(2, "bob"));
    let target = DeviceCredential::decode(&other).unwrap().device.to_string();
    assert_eq!(w.ok(&jane, &["activity"], ""), "");
    w.ok(&jane, &["device", "revoke", &target, "--yes"], "");
    let log = w.ok(&jane, &["activity"], "");
    let fields: Vec<&str> = log.trim_end().split('\t').collect();
    let device = DeviceCredential::decode(&jane).unwrap().device.to_string();
    assert_eq!(&fields[1..], [device.as_str(), "127.0.0.1", "device_revoke", &target]);
    assert_eq!(w.ok(&jane, &["activity", "--limit", "0"], ""), "");
    assert_eq!(w.ok(&bob, &["activity"], ""), "");
}

#[cfg(unix)]
#[test]
fn a_rolled_back_server_gives_exit_code_6() {
    let w = world("rollback");
    let jane = w.device_for(1, "jane");
    w.ok(&jane, &["project", "create", "shop", "--env", "production"], "");
    let get = ["get", "A", "-p", "shop", "-e", "production"];
    w.ok(&jane, &["set", "A", "-p", "shop", "-e", "production"], "1");
    w.ok(&jane, &get, "");
    let state: Vec<PathBuf> =
        walk(&w.dir).into_iter().filter(|p| p.to_string_lossy().ends_with(".pins.json")).collect();
    assert_eq!(state.len(), 1);
    assert_eq!(mode(&state[0]), 0o600);
    let pins = std::fs::read_to_string(&state[0]).unwrap();
    std::fs::write(&state[0], pins.replace("\"seq\":3", "\"seq\":9")).unwrap();
    assert_eq!(w.code(&jane, &get, ""), 6);
    std::fs::write(&state[0], pins.replace("\"version\":1", "\"version\":2")).unwrap();
    assert_eq!(w.code(&jane, &get, ""), 6);
    std::fs::write(&state[0], "damaged").unwrap();
    assert_eq!(w.code(&jane, &get, ""), 6);
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() { out.extend(walk(&p)) } else { out.push(p) }
    }
    out
}

impl World {
    fn agent(&self, device: &str, args: &[&str], stdin: &str) -> Output {
        self.run_with(device, args, stdin, &[("CLAUDECODE", "1")])
    }
}

#[cfg(unix)]
#[test]
fn generate_makes_key_pairs_and_connection_strings() {
    let w = world("generate");
    let jane = w.device_for(1, "jane");
    w.ok(&jane, &["project", "create", "shop", "--env", "dev"], "");
    w.ok(&jane, &["init", "-p", "shop", "-e", "dev"], "");
    let text = |o: &Output| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let pair = w.agent(&jane, &["generate", "SIGNER", "--kind", "ed25519"], "");
    assert!(pair.status.success(), "{}", text(&pair));
    assert!(w.ok(&jane, &["get", "SIGNER_PUBLIC"], "").starts_with("-----BEGIN PUBLIC KEY-----"));
    assert!(!text(&pair).contains("PRIVATE"));
    let url = ["generate", "DATABASE_URL", "--kind", "url", "--url", "postgres://app@db.example.com/shop"];
    assert!(w.agent(&jane, &url, "").status.success());
    let made_url = w.ok(&jane, &["get", "DATABASE_URL"], "");
    assert!(made_url.starts_with("postgres://app:") && made_url.ends_with("@db.example.com/shop"));
    let bad = w.agent(&jane, &["generate", "X", "--kind", "key", "--length", "16"], "");
    assert_eq!(bad.status.code(), Some(2), "{}", text(&bad));
    assert_eq!(w.agent(&jane, &["generate", "SIGNER", "--kind", "p256"], "").status.code(), Some(2), "the pair exists");
    assert!(w.agent(&jane, &["generate", "SIGNER", "--kind", "p256", "--overwrite"], "").status.success());
    assert!(w.ok(&jane, &["get", "SIGNER"], "").starts_with("-----BEGIN PRIVATE KEY-----"));
}

#[cfg(unix)]
#[test]
fn an_agent_uses_secrets_without_seeing_them() {
    let w = world("agent");
    let jane = w.device_for(1, "jane");
    w.ok(&jane, &["project", "create", "shop", "--env", "dev"], "");
    w.ok(&jane, &["init", "-p", "shop", "-e", "dev"], "");
    let text = |o: &Output| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let made = w.agent(&jane, &["generate", "TOKEN"], "");
    assert!(made.status.success(), "{}", text(&made));
    let value = w.ok(&jane, &["get", "TOKEN"], "");
    assert_eq!(value.len(), 32);
    assert!(!text(&made).contains(&value));
    assert_eq!(w.agent(&jane, &["generate", "TOKEN"], "").status.code(), Some(2), "it exists");
    assert!(
        w.agent(
            &jane,
            &["generate", "TOKEN", "--overwrite", "--kind", "token", "--encoding", "hex", "--length", "32"],
            ""
        )
        .status
        .success()
    );
    let next = w.ok(&jane, &["get", "TOKEN"], "");
    assert!(next != value && next.len() == 64 && next.bytes().all(|b| b.is_ascii_hexdigit()));

    for args in [&["get", "TOKEN"][..], &["export", "--format", "env"], &["export", "--format", "json"]] {
        let out = w.agent(&jane, args, "");
        assert_eq!(out.status.code(), Some(9), "{args:?}");
        assert!(!text(&out).contains(&next));
    }
    let script = "echo out $TOKEN; echo err $TOKEN >&2; printf %s \"$TOKEN\" | base64 -w0; exit 7";
    let ran = w.agent(&jane, &["run", "--", "sh", "-c", script], "");
    assert_eq!(ran.status.code(), Some(7), "the exit code of the program");
    let all = text(&ran);
    assert!(!all.contains(&next), "{all}");
    assert!(all.contains("out [TOKEN]") && all.contains("err [TOKEN]"), "{all}");
    assert_eq!(w.ok(&jane, &["run", "--mask", "--", "sh", "-c", "echo $TOKEN"], "").trim(), "[TOKEN]");
    assert_eq!(w.ok(&jane, &["run", "--", "sh", "-c", "echo $TOKEN"], "").trim(), next, "a person sees it");
    let listed = w.agent(&jane, &["ls", "--json"], "");
    let rows: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!((&rows[0]["name"], &rows[0]["version"]), (&"TOKEN".into(), &2.into()));
    assert_eq!(w.agent(&jane, &["share", "bob@example.com", "--role", "reader", "--yes"], "").status.code(), Some(2));
    let guide = w.ok(&jane, &["agent"], "");
    assert!(guide.contains("secrets-chad run --"));
}

/// Starts an enrollment and stops it when it waits. Returns what it asked for.
fn asked_scope(w: &World, device: &str, args: &[&str]) -> String {
    use std::io::{BufRead, BufReader};
    let name = format!("machine-{}", args.join("-").replace(['/', ','], "-"));
    let name = name.get(..name.len().min(64)).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_secrets-chad"))
        .args(["machine", "create", name, "--out", "m.key"])
        .args(args)
        .current_dir(&w.dir)
        .env_clear()
        .env("XDG_CONFIG_HOME", w.dir.join("enroll"))
        .env("SECRETS_DEVICE", device)
        .env("SECRETS_HOST", &w.issuer)
        .env("DISPLAY", ":0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = BufReader::new(child.stderr.take().unwrap()).lines().map_while(Result::ok);
    let text: Vec<String> = lines.take_while(|l| !l.contains("Waiting")).collect();
    child.kill().unwrap();
    child.wait().unwrap();
    let text = text.join("\n");
    assert!(text.contains("enter the code ") && !text.contains('\x1b'), "no picture without a terminal: {text}");
    secrets_store_tests::block_on(async {
        use auth_chad_core::{Reader, Value};
        let found = w.store.find_by::<DeviceRequest>("state", Value::Text("pending".into())).await.unwrap();
        found.into_iter().map(|r| r.row).find(|r| r.name == name).unwrap().scope
    })
}

#[cfg(unix)]
#[test]
fn one_argument_names_the_project_and_the_environment() {
    let w = world("target");
    let jane = w.device_for(1, "jane");
    let created = w.ok(&jane, &["project", "create", "shop/production"], "");
    let (project, env) = created.trim().split_once('\t').unwrap();
    assert_eq!(w.code(&jane, &["project", "create", "blog/dev", "-e", "dev"], ""), 2);
    w.ok(&jane, &["project", "create", "blog"], "");
    w.ok(&jane, &["set", "A", "-e", "shop/production"], "1");
    w.ok(&jane, &["set", "A", "-e", "blog/default"], "2");
    assert_eq!(w.ok(&jane, &["get", "A", "-e", "shop/production"], ""), "1");
    assert_eq!(w.ok(&jane, &["get", "A", "-e", &format!("{project}/{env}")], ""), "1");
    assert_eq!(w.code(&jane, &["get", "A", "-p", "blog", "-e", "shop/production"], ""), 2);
    assert_eq!(w.code(&jane, &["get", "A", "-e", "blog/production"], ""), 5);
    let vars = [("SECRETS_ENV", "shop/production")];
    assert_eq!(w.run_with(&jane, &["get", "A"], "", &vars).stdout, b"1");
    assert_eq!(w.run_with(&jane, &["get", "A", "-p", "blog"], "", &vars).status.code(), Some(2));
    w.ok(&jane, &["init", "-e", "shop/production"], "");
    assert_eq!(w.ok(&jane, &["get", "A"], ""), "1");
    assert_eq!(w.ok(&jane, &["get", "A", "-e", "blog/default"], ""), "2", "an argument counts more than the file");
    assert!(w.ok(&jane, &["env", "ls", "-p", "blog"], "").starts_with("default\t"));
}

#[cfg(unix)]
#[test]
fn a_machine_asks_for_names_ids_or_nothing() {
    let w = world("enroll");
    let jane = w.device_for(1, "jane");
    let created = w.ok(&jane, &["project", "create", "shop/production"], "");
    let (project, env) = created.trim().split_once('\t').unwrap();
    let second = w.ok(&jane, &["env", "create", "staging", "-p", "shop"], "");
    let one = format!("env:{project}/{env}:read");
    assert_eq!(asked_scope(&w, &jane, &["-e", "shop/production"]), one);
    assert_eq!(asked_scope(&w, "", &["-e", &format!("{project}/{env}")]), one, "IDs need no login");
    let both = format!("env:{project}/{env}:read-write env:{project}/{}:read-write", second.trim());
    assert_eq!(asked_scope(&w, &jane, &["-e", "shop/production,staging", "--access", "read-write"]), both);
    assert_eq!(asked_scope(&w, "", &[]), "machine");
    let enroll = |device: &str, args: &[&str]| {
        let all = [&["machine", "create", "m", "--out", "m.key"], args].concat();
        w.run(device, &all, "").status.code()
    };
    assert_eq!(enroll("", &["--access", "read"]), Some(2));
    assert_eq!(enroll("", &["-p", "shop"]), Some(2));
    assert_eq!(enroll("", &["-e", "production"]), Some(2));
    assert_eq!(enroll("", &["-e", "shop/production"]), Some(3), "a name needs a login");
    assert_eq!(enroll(&jane, &["-e", "shop/nope"]), Some(5));
    assert_eq!(enroll(&jane, &["-e", "nope/production"]), Some(5));
    assert!(!w.dir.join("m.key").exists());
}

#[cfg(unix)]
#[test]
fn check_and_request_name_what_is_missing() {
    let w = world("check");
    let jane = w.device_for(1, "jane");
    w.ok(&jane, &["project", "create", "shop", "--env", "dev"], "");
    w.ok(&jane, &["init", "-p", "shop", "-e", "dev"], "");
    assert_eq!(w.code(&jane, &["check"], ""), 2, "no names");
    let path = w.dir.join(".secrets.toml");
    let file = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("required = [\"A\", \"B\"]\n{file}")).unwrap();
    w.ok(&jane, &["set", "A"], "1");
    let out = w.run(&jane, &["check", "--json"], "");
    assert_eq!(out.status.code(), Some(1));
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body, serde_json::json!({ "ok": false, "missing": ["B"] }));
    let link = w.ok(&jane, &["request", "--no-wait", "A", "B"], "");
    assert!(
        link.starts_with(&w.issuer) && link.contains("/secrets?env=env_") && link.trim().ends_with("&add=B"),
        "{link}"
    );
    assert_eq!(w.code(&jane, &["request", "--no-wait", "not a name"], ""), 2);
    assert_eq!(w.code(&jane, &["request", "--timeout", "0", "B"], ""), 1, "nobody came");
    w.ok(&jane, &["set", "B"], "2");
    assert_eq!(w.ok(&jane, &["check"], ""), "ok\tA\nok\tB\n");
    assert_eq!(w.ok(&jane, &["request", "B"], ""), "");
    w.ok(&jane, &["init", "-p", "shop", "-e", "dev", "--yes"], "");
    assert!(std::fs::read_to_string(&path).unwrap().contains("required"), "init keeps them");
    let approve = w.ok(&jane, &["approve", "BCDF-GHJK"], "");
    assert_eq!(approve.trim(), format!("{}/device?user_code=BCDF-GHJK", w.issuer));
}

#[cfg(unix)]
fn fake_gh(w: &World, name: &str, script: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let dir = w.dir.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("gh");
    std::fs::write(&path, format!("#!/bin/sh\necho \"$*\" >> '{}'\n{script}\n", dir.join("log").display())).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir.to_str().unwrap().into()
}

#[cfg(unix)]
#[test]
fn doctor_names_what_is_wrong() {
    let w = world("doctor");
    let jane = w.device_for(1, "jane");
    w.ok(&jane, &["project", "create", "shop/production"], "");
    let (gh, out) = (fake_gh(&w, "in", "exit 0"), fake_gh(&w, "out", "exit 1"));
    let doctor = |device: &str, path: &str, args: &[&str]| {
        let out = w.run_with(device, &[&["doctor"], args].concat(), "", &[("PATH", path)]);
        (String::from_utf8(out.stdout).unwrap(), out.status.code().unwrap())
    };
    let (text, code) = doctor(&jane, &gh, &["-e", "shop/production"]);
    assert_eq!(code, 0, "{text}");
    for want in ["ok    server", "ok    login    a person", "ok    project  shop", "ok    gh"] {
        assert!(text.contains(want), "{want}: {text}");
    }
    let (text, code) = doctor(&jane, &out, &[]);
    assert!(code == 0 && text.contains("note  gh       not logged in") && text.contains("note  project"), "{text}");
    let (text, code) = doctor(&jane, "/nowhere", &["-e", "shop/nope"]);
    assert!(code == 1 && text.contains("note  gh       not installed") && text.contains("FAIL  project"), "{text}");
    let (text, code) = doctor("", &gh, &[]);
    assert!(code == 1 && text.contains("FAIL  login"), "{text}");
    let (text, code) = doctor("", &gh, &["--host", "http://127.0.0.1:1"]);
    assert!(code == 1 && text.contains("FAIL  server"), "{text}");
}

#[cfg(unix)]
#[test]
fn github_is_checked_before_anyone_is_asked() {
    let w = world("github");
    let jane = w.device_for(1, "jane");
    let create = ["machine", "create", "ci", "--github"];
    let run = |path: &str, args: &[&str]| {
        let out = w.run_with(&jane, &[&create[..], args].concat(), "", &[("PATH", path)]);
        (out.status.code().unwrap(), String::from_utf8(out.stderr).unwrap())
    };
    let (code, text) = run("/nowhere", &["--yes"]);
    assert!(code == 2 && text.contains("gh is not installed"), "{text}");
    assert_eq!(run(&fake_gh(&w, "no", "exit 1"), &["--yes"]).0, 3);
    let good = fake_gh(&w, "good", "[ \"$1\" = repo ] && echo jane/shop; exit 0");
    let (code, text) = run(&good, &[]);
    assert!(code == 2 && text.contains("confirmation"), "{text}");
    assert_eq!(run(&good, &["--out", "m.key"]).0, 2);
    assert_eq!(w.code(&jane, &["machine", "create", "ci", "--github-env", "prod", "--out", "m.key"], ""), 2);
    assert_eq!(w.code(&jane, &["machine", "create", "ci", "--github-env", "prod", "--yes"], ""), 2);
    assert_eq!(w.code(&jane, &["machine", "create", "ci", "--github=not-a-repo", "--yes"], ""), 2);
    let log = std::fs::read_to_string(Path::new(&good).join("log")).unwrap();
    assert!(log.contains("api --silent repos/jane/shop/actions/secrets/public-key") && !log.contains("secret set"));
    let pending = secrets_store_tests::block_on(async {
        use auth_chad_core::{Reader, Value};
        w.store.find_by::<DeviceRequest>("state", Value::Text("pending".into())).await.unwrap().len()
    });
    assert_eq!(pending, 0);
    assert_eq!(w.code(&jane, &["device", "revoke", "dev_00000000000000000000000000", "--yes"], ""), 5);
}

#[cfg(unix)]
#[test]
fn an_old_device_is_told_to_move_and_asks_to_be_approved_again_with_xwing() {
    use std::io::{BufRead, BufReader};
    let w = world("xwing-move");
    let jane = w.device_for(1, "jane");
    let out = w.run(&jane, &["whoami"], "");
    assert!(out.status.success());
    let told = String::from_utf8(out.stderr).unwrap();
    assert!(told.contains("X25519 envelope") && told.contains("secrets-chad device upgrade"), "{told}");
    assert_eq!(w.code(&jane, &["device", "upgrade", "--dry-run"], ""), 2);
    let mut child = w.command(&jane, &["device", "upgrade", "--no-browser"], &[]).stdin(Stdio::null()).spawn().unwrap();
    let lines = BufReader::new(child.stderr.take().unwrap()).lines().map_while(Result::ok);
    let text: Vec<String> = lines.take_while(|l| !l.contains("Waiting")).collect();
    child.kill().unwrap();
    child.wait().unwrap();
    let text = text.join("\n");
    assert!(text.contains("enter the code ") && text.contains("Device fingerprint: "), "{text}");
    let device = DeviceCredential::decode(&jane).unwrap().device;
    let asked = secrets_store_tests::block_on(async {
        use auth_chad_core::{Reader, Value};
        let found = w.store.find_by::<DeviceRequest>("state", Value::Text("pending".into())).await.unwrap();
        found.into_iter().map(|r| r.row).find(|r| r.device.0 == *device.as_bytes()).unwrap()
    });
    let suite = asked.enc_suite.map(auth_chad_core::rows::DeviceSuite::as_str);
    assert_eq!((suite, asked.enc_key.map(|k| k.len())), (Some("xwing"), Some(1216)), "the same device, again");
}

#[cfg(unix)]
#[test]
fn a_device_refuses_an_identity_key_other_than_the_one_it_checked() {
    let w = world("identity-pin");
    let jane = w.device_for(1, "jane");
    let mut forged = DeviceCredential::decode(&jane).unwrap();
    forged.pin(Person::new(9).public().fingerprint());
    let forged = forged.encode().unwrap().to_string();
    let out = w.run(&forged, &["whoami"], "");
    assert!(!out.status.success());
    let told = String::from_utf8(out.stderr).unwrap();
    assert!(told.contains("another identity key than the one checked at login"), "{told}");
    assert!(w.run(&jane, &["whoami"], "").status.success());
}

#[cfg(unix)]
#[test]
fn a_user_without_a_recovery_key_is_told_to_make_one() {
    let w = world("recovery-hint");
    let jane = w.device_for(1, "jane");
    let out = w.run(&jane, &["whoami"], "");
    assert!(out.status.success());
    let told = String::from_utf8(out.stderr).unwrap();
    assert!(told.contains("no recovery key") && told.contains("web app"), "{told}");
    assert!(String::from_utf8(out.stdout).unwrap().contains("fingerprint"));
}

struct TestNet(ureq::Agent);

impl secrets_client::Http for TestNet {
    fn send(
        &self,
        r: secrets_client::Request,
    ) -> impl std::future::Future<Output = Result<secrets_client::Response, auth_chad_client::Error>> {
        let mut builder = ureq::http::Request::builder().method(r.method).uri(&r.url);
        for (k, v) in &r.headers {
            builder = builder.header(*k, v);
        }
        let mut res = self.0.run(builder.body(r.body).unwrap()).unwrap();
        let status = res.status().as_u16();
        let dpop_nonce = res.headers().get("dpop-nonce").map(|v| v.to_str().unwrap().to_owned());
        let body = res.body_mut().read_to_vec().unwrap();
        std::future::ready(Ok(secrets_client::Response { status, dpop_nonce, body }))
    }
}

impl secrets_client::Clock for Real {
    fn now(&self) -> auth_chad_core::UnixTime {
        auth_chad_core::UnixTime(Clock::now(self).0)
    }
}

#[derive(Clone)]
struct TestDraws;

impl secrets_client::Draws for TestDraws {
    fn fill(&mut self, _: &'static str, buf: &mut [u8]) {
        getrandom::fill(buf).unwrap();
    }
}

const MACHINE: u8 = 201;

/// The credential of the machine of `granted_machine`.
fn machine_key(w: &World) -> String {
    let keys = KeyPair::generate(&mut SeqRng(MACHINE)).unwrap();
    DeviceCredential { issuer: w.issuer.clone(), device: Id::from_bytes([MACHINE; 16]), keys, identity: None }
        .encode()
        .unwrap()
        .to_string()
}

/// A machine with read access to `project/env`, granted by `owner`. The server has no name for it: its name is its ID.
fn granted_machine(w: &World, owner: &str, project: &str, env: &str) -> String {
    granted_machine_with(w, owner, project, env, &KeyPair::generate(&mut SeqRng(MACHINE)).unwrap().public())
}

/// As `granted_machine`, with the key set that the owner's client sees for the machine.
fn granted_machine_with(w: &World, owner: &str, project: &str, env: &str, keys: &PublicKeys) -> String {
    use secrets_client::plan::{Owner, grant_device};
    use secrets_server_app::AccessChange;
    let credential = DeviceCredential::decode(owner).unwrap();
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let key = credential.copy_signing_key();
    let mut api = secrets_client::Api::new(TestNet(agent), Real, TestDraws, credential.issuer.clone(), &key);
    let device: Id<Device> = Id::from_bytes([MACHINE; 16]);
    let project = Id::parse(project).unwrap();
    secrets_store_tests::block_on(async {
        let session = api.open_session(&credential).await.unwrap();
        let ws = api.open(&project, &session.identity, &mut secrets_client::Pins::default()).await.unwrap();
        let envs = [(Id::parse(env).unwrap(), secrets_core::log::Access::Read)];
        let owner = Owner::of(&session.identity).unwrap();
        let req = grant_device(&mut api.rng(), &api.clock(), owner, ws.parts(), &device, keys, &envs);
        let req = req.unwrap();
        let wraps: Vec<secrets_server_app::Wrap> = req
            .wraps
            .iter()
            .map(|w| secrets_server_app::Wrap {
                env: w.env_id,
                epoch: w.epoch,
                recipient: secrets_server_app::Principal::Device(device),
                sealed: w.sealed.clone(),
            })
            .collect();
        w.store.put_keys(keys).await.unwrap();
        let access = [AccessChange { principal: secrets_server_app::Principal::Device(device), visible: true }];
        let at = ws.project.state.head().seq;
        let commit = Commit { entries: &req.entries, wraps: &wraps, access: &access, ..Commit::new(&project, at) };
        w.store.commit(Batch { projects: &[commit], ..Batch::default() }).await.unwrap();
    });
    device.to_string()
}

impl World {
    /// What the server holds for `device`, and the files in the folder.
    fn snapshot(&self, device: &str) -> String {
        let mut text = String::new();
        for args in [
            &["project", "ls", "--json"][..],
            &["env", "ls", "-p", "shop"],
            &["ls", "--json", "-e", "shop/production"],
            &["verify", "-p", "shop"],
            &["device", "ls"],
            &["machine", "ls", "-p", "shop"],
        ] {
            text += &self.ok(device, args, "");
        }
        let mut names: Vec<String> = std::fs::read_dir(&self.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| !n.starts_with("config-") && n != "enroll")
            .collect();
        names.sort();
        text += &names.join("\n");
        text + &std::fs::read_to_string(self.dir.join(".secrets.toml")).unwrap_or_default()
    }
}

#[cfg(unix)]
#[test]
fn a_dry_run_checks_everything_and_changes_nothing() {
    let w = world("dry-run");
    let (jane, bob) = (w.device_for(1, "jane"), w.device_for(2, "bob"));
    w.device_for(3, "carol");
    let phone = w.second_device(1, 60);
    let created = w.ok(&jane, &["project", "create", "shop/production"], "");
    let (project, env) = created.trim().split_once('\t').unwrap();
    w.ok(&jane, &["init", "-e", "shop/production"], "");
    w.ok(&jane, &["set", "A"], "value-1");
    w.ok(&jane, &["set", "B"], "value-2");
    w.ok(&jane, &["share", "bob@example.com", "--role", "reader", "--yes"], "");
    let machine = granted_machine(&w, &jane, project, env);
    std::fs::write(w.dir.join("in.env"), "A=value-3\nC=value-4\n").unwrap();
    let before = w.snapshot(&jane);
    let jane_id = DeviceCredential::decode(&jane).unwrap().device.to_string();
    let phone_id = DeviceCredential::decode(&phone).unwrap().device.to_string();
    let values = ["value-1", "value-2", "value-3", "value-4", "value-5"];
    let dry = |device: &str, args: &[&str], stdin: &str| {
        let out = w.run(device, &[&["--dry-run"], args].concat(), stdin);
        let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success(), "{args:?}: {all}");
        assert!(!values.iter().any(|v| all.contains(v)), "{args:?}: {all}");
        String::from_utf8(out.stdout).unwrap()
    };
    let rotate = "rotate shop/production\n";
    for (args, stdin, want) in [
        (&["set", "A"][..], "value-5", "replace A v1 -> v2\n".to_owned()),
        (&["set", "NEW"], "value-5", "create NEW\n".into()),
        (&["set", "NEW", "--type", "list"], "value-5", "create NEW (list)\n".into()),
        (&["set", "A", "--type", "list"], "value-5", "replace A v1 -> v2 (list)\n".into()),
        (&["rm", "B"], "", "delete B\n".into()),
        (&["generate", "TOKEN"], "", "create TOKEN\n".into()),
        (&["generate", "SIGNER", "--kind", "ed25519"], "", "create SIGNER\ncreate SIGNER_PUBLIC\n".into()),
        (&["generate", "A", "--overwrite"], "", "replace A v1 -> v2\n".into()),
        (&["import", "in.env"], "", "create C\n".into()),
        (&["import", "in.env", "--overwrite"], "", "replace A v1 -> v2\ncreate C\n".into()),
        (&["export", "--format", "env", "--out", "out.env"], "", "write out.env\n".into()),
        (&["init", "-e", "shop/production"], "", "write .secrets.toml\n".into()),
        (&["project", "create", "blog/dev"], "", "create project blog\ncreate env blog/dev\n".into()),
        (&["env", "create", "staging"], "", "create env shop/staging\n".into()),
        (&["share", "carol@example.com", "--role", "writer"], "", "share carol@example.com writer\n".into()),
        (&["unshare", "bob@example.com"], "", format!("unshare bob@example.com\n{rotate}")),
        (&["rotate"], "", rotate.into()),
        (&["rotate", "--all"], "", rotate.into()),
        (&["rewrap"], "", "nothing to change\n".into()),
        (&["machine", "revoke", &machine], "", format!("revoke machine {machine} shop/production\n{rotate}")),
        (&["device", "revoke", &phone_id], "", format!("revoke device {phone_id}\n{rotate}")),
        (&["device", "rename", &phone_id, "phone"], "", "rename device laptop -> phone\n".into()),
        (&["machine", "rename", &machine, "deploy"], "", format!("rename machine {machine} -> deploy\n")),
        (&["logout"], "", format!("revoke device {jane_id}\n")),
        (&["logout", "--local"], "", "nothing to change\n".into()),
    ] {
        assert_eq!(dry(&jane, args, stdin), want, "{args:?}");
    }
    let json: serde_json::Value = serde_json::from_str(&dry(&jane, &["--json", "set", "A"], "value-5")).unwrap();
    let change = serde_json::json!({ "action": "replace", "target": "A", "from": 1, "to": 2 });
    assert_eq!(json, serde_json::json!({ "dry_run": true, "changes": [change] }));
    let json: serde_json::Value =
        serde_json::from_str(&dry(&jane, &["--json", "set", "A", "--type", "list"], "value-5")).unwrap();
    let change = serde_json::json!({ "action": "replace", "target": "A", "from": 1, "to": 2, "type": "list" });
    assert_eq!(json, serde_json::json!({ "dry_run": true, "changes": [change] }));
    let json: serde_json::Value = serde_json::from_str(&dry(&jane, &["--json", "rotate"], "")).unwrap();
    assert_eq!(json["changes"][0], serde_json::json!({ "action": "rotate", "target": "shop/production" }));
    assert_eq!(dry(&jane, &["ls", "--json"], ""), w.ok(&jane, &["ls", "--json"], ""), "a read runs as usual");
    assert_eq!(dry(&jane, &["check", "A", "B"], ""), "ok\tA\nok\tB\n");
    assert_eq!(w.snapshot(&jane), before, "nothing changed");
    assert!(!w.dir.join("out.env").exists());

    let failing = |device: &str, args: &[&str]| w.code(device, &[&["--dry-run"], args].concat(), "value-5");
    assert_eq!(failing(&jane, &["generate", "A"]), 2, "it exists");
    assert_eq!(failing(&jane, &["generate", "X", "--kind", "key", "--length", "16"]), 2);
    assert_eq!(failing(&jane, &["rm", "NOPE"]), 5);
    assert_eq!(failing(&jane, &["set", "A", "-e", "shop/nope"]), 5);
    assert_eq!(failing(&jane, &["share", "nobody@example.com", "--role", "reader"]), 5);
    let missing = w.run(&jane, &["share", "nobody@example.com", "--role", "reader"], "");
    assert!(
        String::from_utf8_lossy(&missing.stderr)
            .contains("No account with the email address nobody@example.com on this server.")
    );
    assert_eq!(failing(&jane, &["machine", "revoke", "nope"]), 5);
    assert_eq!(failing(&bob, &["set", "A"]), 4);
    assert_eq!(failing(&bob, &["rotate"]), 4);
    assert_eq!(failing(&bob, &["env", "create", "x"]), 4);
    assert_eq!(failing("", &["set", "A"]), 3);
    for args in [
        &["login"][..],
        &["machine", "create", "m", "--out", "m.key"],
        &["request", "A"],
        &["run", "--", "true"],
        &["docs", "--open"],
    ] {
        let out = w.run(&jane, &[&["--dry-run"], args].concat(), "");
        let text = String::from_utf8(out.stderr).unwrap();
        assert!(out.status.code() == Some(2) && text.contains("--dry-run cannot simulate"), "{args:?}: {text}");
    }
    assert_eq!(w.snapshot(&jane), before, "nothing changed");
}

impl World {
    /// A computer that logged in to this server, as `login` leaves it: the config and the device key.
    fn logged_in(&self, device: &str) {
        self.logged_in_as(device, &self.issuer);
    }

    /// As `logged_in`, with the host saved under the spelling `host`.
    fn logged_in_as(&self, device: &str, host: &str) {
        use std::os::unix::fs::PermissionsExt;
        let id = DeviceCredential::decode(device).unwrap().device.to_string();
        let root = self.dir.join("config-none/secrets-chad");
        std::fs::create_dir_all(root.join("devices")).unwrap();
        let config = format!("[hosts.\"{host}\"]\nissuer = \"{}\"\ndevice = \"{id}\"\n", self.issuer);
        std::fs::write(root.join("config.toml"), config).unwrap();
        let key = root.join("devices").join(format!("{id}.key"));
        std::fs::write(&key, device).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// Without a device in the environment and without `SECRETS_HOST`.
    fn local(&self, args: &[&str]) -> Output {
        self.run_with("", args, "", &[("SECRETS_HOST", "")])
    }
}

#[cfg(unix)]
#[test]
fn every_spelling_of_a_host_finds_its_login() {
    let w = world("host-spelling");
    let jane = w.device_for(1, "jane");
    let text = |o: &Output| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let shouted = format!("{}/", w.issuer.to_uppercase());
    w.logged_in_as(&jane, &shouted);
    for host in [w.issuer.clone(), format!("{}/", w.issuer), shouted.clone()] {
        let who = w.local(&["--host", &host, "whoami"]);
        assert!(who.status.success() && text(&who).contains(&w.issuer), "{host}: {}", text(&who));
        let who = w.run_with("", &["whoami"], "", &[("SECRETS_HOST", &host)]);
        assert!(who.status.success(), "SECRETS_HOST={host}: {}", text(&who));
    }
    assert!(w.local(&["default-host", &shouted]).status.success());
    assert_eq!(String::from_utf8_lossy(&w.local(&["default-host"]).stdout), format!("{}\n", w.issuer));
    let https = w.issuer.replace("http://", "https://");
    let other = w.local(&["--host", &https, "whoami"]);
    assert_eq!(other.status.code(), Some(3), "https is another server: {}", text(&other));
    let path = w.local(&["--host", &format!("{}/v1", w.issuer), "whoami"]);
    assert_eq!(path.status.code(), Some(2), "{}", text(&path));
    assert!(text(&path).contains("without a path"), "{}", text(&path));
}

#[cfg(unix)]
#[test]
fn the_default_host_is_set_on_purpose() {
    let w = world("default-host");
    let jane = w.device_for(1, "jane");
    w.logged_in(&jane);
    let text = |o: &Output| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert_eq!(w.local(&["default-host"]).status.code(), Some(3));
    let none = w.local(&["whoami"]);
    assert_eq!(none.status.code(), Some(3), "no host");
    for want in ["secrets-chad login --host secretschad.com", "secrets-server setup", "docs/recipes/self-host.md"] {
        assert!(text(&none).contains(want), "{want}: {}", text(&none));
    }
    for vars in [&[("SECRETS_HOST", "")][..], &[("SECRETS_HOST", ""), ("CLAUDECODE", "1")]] {
        let login = w.run_with("", &["login"], "", vars);
        assert_eq!(login.status.code(), Some(2), "{}", text(&login));
        assert!(text(&login).contains("--host"), "{}", text(&login));
    }
    let other = w.local(&["default-host", "https://other.example.com"]);
    assert_eq!(other.status.code(), Some(3));
    assert!(text(&other).contains("secrets-chad login --host other.example.com"), "{}", text(&other));
    let planned = w.local(&["--dry-run", "default-host", &w.issuer]);
    assert_eq!(String::from_utf8_lossy(&planned.stdout), format!("set default-host {}\n", w.issuer));
    assert_eq!(w.local(&["default-host"]).status.code(), Some(3), "a dry run sets nothing");
    assert!(w.local(&["default-host", &w.issuer]).status.success());
    assert_eq!(String::from_utf8_lossy(&w.local(&["default-host"]).stdout), format!("{}\n", w.issuer));
    let who = w.local(&["whoami"]);
    assert!(who.status.success() && text(&who).contains(&w.issuer), "{}", text(&who));
    assert!(w.local(&["logout", "--local"]).status.success());
    assert_eq!(w.local(&["default-host"]).status.code(), Some(3), "logging out of it ends it");
}

#[cfg(unix)]
const FAKE_AWS: &str = r#"case "$*" in
  *list-secrets*) echo '{"SecretList":[{"Name":"prod/db"},{"Name":"prod/stripe-key"}]}' ;;
  *--secret-id=prod/db\ *) echo '{"Name":"prod/db","SecretString":"{\"username\":\"example\",\"password\":\"secret-1\"}"}' ;;
  *--secret-id=prod/stripe-key\ *) echo '{"Name":"prod/stripe-key","SecretString":"secret-2"}' ;;
  *--secret-id=prod/app\ *) echo '{"Name":"prod/app","SecretString":"{\"db\":{\"port\":5432},\"sa\":{\"type\":\"t\",\"n\":1.50}}"}' ;;
  *--secret-id=prod/blob\ *) echo '{"Name":"prod/blob","SecretBinary":"AAEC"}' ;;
  *) echo 'An error occurred (ResourceNotFoundException) when calling the GetSecretValue operation' >&2; exit 254 ;;
esac"#;

#[cfg(unix)]
#[test]
fn import_from_aws_maps_every_value_to_a_name() {
    use std::os::unix::fs::PermissionsExt;
    let w = world("aws");
    let jane = w.device_for(1, "jane");
    w.ok(&jane, &["project", "create", "shop/production"], "");
    w.ok(&jane, &["init", "-e", "shop/production"], "");
    w.ok(&jane, &["set", "PASSWORD"], "old-value");
    let dir = w.dir.join("aws-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("log");
    std::fs::write(dir.join("aws"), format!("#!/bin/sh\necho \"$*\" >> '{}'\n{FAKE_AWS}\n", log.display())).unwrap();
    std::fs::set_permissions(dir.join("aws"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = dir.to_str().unwrap();
    let values = ["secret-1", "secret-2", "example"];
    let import = |args: &[&str], path: &str| {
        let out = w.run_with(&jane, &[&["import"], args].concat(), "", &[("PATH", path), ("CLAUDECODE", "1")]);
        let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(!values.iter().any(|v| all.contains(v)), "{all}");
        (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap(), all)
    };
    let before = w.ok(&jane, &["ls", "--json"], "");
    let (code, out, all) = import(&["--from", "aws:prod/*", "--dry-run"], path);
    assert_eq!(code, 0, "{all}");
    assert_eq!(
        out,
        "aws:prod/db.password -> PASSWORD skipped: it exists, use --overwrite\naws:prod/db.username -> USERNAME v1\n\
         aws:prod/stripe-key -> STRIPE_KEY v1\ncreate USERNAME\ncreate STRIPE_KEY\n"
    );
    assert_eq!(w.ok(&jane, &["ls", "--json"], ""), before, "a dry run writes nothing");
    let args = ["--from", "aws:prod/*", "--rename", "USERNAME=DB_USER", "--overwrite", "--region", "eu-west-1"];
    let (code, out, all) = import(&args, path);
    assert_eq!(code, 0, "{all}");
    assert_eq!(
        out,
        "aws:prod/db.password -> PASSWORD v2\naws:prod/db.username -> DB_USER v1\naws:prod/stripe-key -> STRIPE_KEY v1\n"
    );
    assert_eq!(w.ok(&jane, &["get", "DB_USER"], ""), "example");
    assert_eq!(w.ok(&jane, &["get", "PASSWORD"], ""), "secret-1");
    assert_eq!(w.ok(&jane, &["get", "STRIPE_KEY"], ""), "secret-2");
    let (code, out, _) = import(&["--from", "aws:prod/stripe-key", "--json"], path);
    let rows: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(code, 0);
    assert_eq!(
        rows[0],
        serde_json::json!({ "source": "aws:prod/stripe-key", "name": "STRIPE_KEY", "type": "string", "version": null, "status": "skipped" })
    );
    let (code, _, all) = import(&["--from", "aws:prod/blob"], path);
    assert!(code == 2 && all.contains("aws:prod/blob") && all.contains("Nothing was written"), "{all}");
    let (code, _, all) = import(&["--from", "aws:prod/nope"], path);
    assert!(code == 5 && all.contains("ResourceNotFoundException"), "{all}");
    let (code, _, all) = import(&["--from", "aws:prod/*", "--rename", "NOPE=X"], path);
    assert!(code == 2 && all.contains("NOPE"), "{all}");
    let args = ["--from", "aws:prod/app", "--whole", "aws:prod/app.sa", "--rename", "aws:prod/app.db.port=DB_PORT"];
    let (code, out, all) = import(&args, path);
    assert_eq!(code, 0, "{all}");
    assert_eq!(out, "aws:prod/app.db.port -> DB_PORT v1\naws:prod/app.sa -> SA v1 (json)\n");
    assert_eq!(w.ok(&jane, &["get", "DB_PORT"], ""), "5432");
    assert_eq!(w.ok(&jane, &["get", "SA"], ""), r#"{"type":"t","n":1.50}"#);
    assert_eq!(import(&["--from", "aws:prod/app", "--whole", "aws:prod/app.nope"], path).0, 2);
    assert_eq!(import(&["--from", "aws:prod/app", "--separator", "-"], path).0, 2);
    assert_eq!(import(&["--from", "aws:prod/db"], "/nowhere").0, 2, "no aws CLI");
    assert_eq!(import(&["--from", "prod/db"], path).0, 2);
    assert_eq!(import(&["in.env", "--region", "eu-west-1"], path).0, 2, "--region is for aws");
    let calls = std::fs::read_to_string(&log).unwrap();
    assert!(calls.contains("secretsmanager list-secrets --filters=Key=name,Values=prod/ --output=json"), "{calls}");
    assert!(calls.contains("--secret-id=prod/db --output=json --region=eu-west-1"), "{calls}");
}

#[cfg(unix)]
#[test]
fn typed_secrets_are_validated_and_read_back() {
    let w = world("types");
    let jane = w.device_for(1, "jane");
    w.ok(&jane, &["project", "create", "shop/production"], "");
    w.ok(&jane, &["init", "-e", "shop/production"], "");
    w.ok(&jane, &["set", "HOSTS", "--type", "list"], "a.example.com\nb \"x\"\r\n");
    w.ok(&jane, &["set", "CONF", "--type", "json"], "{ \"retries\": [1, 2] }\n");
    w.ok(&jane, &["set", "PLAIN"], "[not json");
    assert_eq!(w.ok(&jane, &["get", "HOSTS"], ""), r#"["a.example.com","b \"x\""]"#);
    assert_eq!(w.ok(&jane, &["get", "CONF"], ""), r#"{ "retries": [1, 2] }"#);
    let got: serde_json::Value = serde_json::from_str(&w.ok(&jane, &["get", "HOSTS", "--json"], "")).unwrap();
    assert_eq!(got, serde_json::json!({ "name": "HOSTS", "type": "list", "value": ["a.example.com", "b \"x\""] }));
    let got: serde_json::Value = serde_json::from_str(&w.ok(&jane, &["get", "CONF", "--json"], "")).unwrap();
    assert_eq!(got, serde_json::json!({ "name": "CONF", "type": "json", "value": { "retries": [1, 2] } }));
    let got: serde_json::Value = serde_json::from_str(&w.ok(&jane, &["get", "PLAIN", "--json"], "")).unwrap();
    assert_eq!(got, serde_json::json!({ "name": "PLAIN", "type": "string", "value": "[not json" }));
    let ls = w.ok(&jane, &["ls"], "");
    assert!(ls.contains("CONF\tv1\t") && ls.lines().all(|l| l.starts_with("CONF") == l.ends_with("\tjson")), "{ls}");
    let rows: serde_json::Value = serde_json::from_str(&w.ok(&jane, &["ls", "--json"], "")).unwrap();
    let types: Vec<&str> = rows.as_array().unwrap().iter().map(|r| r["type"].as_str().unwrap()).collect();
    assert_eq!(types, ["json", "list", "string"]);
    let script = "printf '%s|%s' \"$HOSTS\" \"$CONF\"";
    assert_eq!(
        w.ok(&jane, &["run", "--", "sh", "-c", script], ""),
        r#"["a.example.com","b \"x\""]|{ "retries": [1, 2] }"#
    );
    let exported: serde_json::Value = serde_json::from_str(&w.ok(&jane, &["export", "--format", "json"], "")).unwrap();
    assert_eq!(exported["HOSTS"], r#"["a.example.com","b \"x\""]"#, "export keeps strings");
    for (args, stdin, why) in [
        (&["set", "X", "--type", "json"][..], "{\"secret-value\"", "the value is not valid JSON"),
        (&["set", "X", "--type", "json"], &format!("{}{}", "[".repeat(33), "]".repeat(33)), "deeper than 32"),
        (&["set", "X", "--type", "list"], "a\n\nb", "line 2 of the list is empty"),
        (&["set", "X", "--type", "yaml"], "a", "invalid value 'yaml'"),
    ] {
        let out = w.run(&jane, args, stdin);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.code() == Some(2) && err.contains(why) && !err.contains("secret-value"), "{args:?}: {err}");
    }
    assert_eq!(w.ok(&jane, &["set", "EMPTY", "--type", "list"], ""), "");
    assert_eq!(w.ok(&jane, &["get", "EMPTY"], ""), "[]");
    w.ok(&jane, &["set", "HOSTS"], "now a string");
    assert!(w.ok(&jane, &["get", "HOSTS", "--json"], "").contains(r#""type":"string""#));
    w.ok(&jane, &["rotate"], "");
    let got: serde_json::Value = serde_json::from_str(&w.ok(&jane, &["get", "CONF", "--json"], "")).unwrap();
    assert_eq!(got["type"], "json", "a rotation keeps the type");
}

#[test]
fn import_json_unpacks_nested_objects() {
    let w = world("json");
    let jane = w.device_for(1, "jane");
    w.ok(&jane, &["project", "create", "shop/production"], "");
    w.ok(&jane, &["init", "-e", "shop/production"], "");
    let text = r#"{"db": {"host": "db.example.com", "port": 5432}, "sa": {"key": "k-1"}, "hosts": ["a", "b"]}"#;
    std::fs::write(w.dir.join("in.json"), text).unwrap();
    let import = |args: &[&str]| w.run(&jane, &[&["import", "in.json", "--format", "json"], args].concat(), "");
    let out = import(&["--dry-run", "--separator", "_"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let printed = String::from_utf8(out.stdout).unwrap();
    assert!(printed.starts_with("in.json:db.host -> db_host v1\nin.json:db.port -> db_port v1\n"), "{printed}");
    assert!(!printed.contains("db.example.com") && !printed.contains("k-1"), "{printed}");
    let out = import(&["--whole", "in.json:sa", "--rename", "in.json:hosts=HOST_LIST"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let printed = String::from_utf8(out.stdout).unwrap();
    assert!(printed.contains("in.json:hosts -> HOST_LIST v1 (list)\nin.json:sa -> sa v1 (json)\n"), "{printed}");
    let got: serde_json::Value = serde_json::from_str(&w.ok(&jane, &["get", "HOST_LIST", "--json"], "")).unwrap();
    assert_eq!(got["type"], "list");
    assert_eq!(w.ok(&jane, &["get", "db__host"], ""), "db.example.com");
    assert_eq!(w.ok(&jane, &["get", "db__port"], ""), "5432");
    assert_eq!(w.ok(&jane, &["get", "sa"], ""), r#"{"key":"k-1"}"#);
    assert_eq!(w.ok(&jane, &["get", "HOST_LIST"], ""), r#"["a","b"]"#);
    let before = w.ok(&jane, &["ls", "--json"], "");
    std::fs::write(w.dir.join("in.json"), r#"{"new": "v", "gone": null}"#).unwrap();
    let out = import(&[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.code() == Some(2) && err.contains("in.json:gone (null)"), "{err}");
    assert_eq!(w.ok(&jane, &["ls", "--json"], ""), before, "a refusal writes nothing");
    std::fs::write(w.dir.join("in.env"), "A=1\n").unwrap();
    assert_eq!(w.code(&jane, &["import", "in.env", "--whole", "in.env:a"], ""), 2);
}

/// The guide of `secrets-chad agent`.
const GUIDE: &str = include_str!("../../../skills/secrets-chad/SKILL.md");

/// The setup path, in order: each is the first command in the guide's `sh` blocks with this subcommand.
const STEPS: [&str; 6] = ["whoami", "project create", "init", "generate", "check", "run"];

/// What the test changes in the guide's text, and why.
const SUBSTITUTIONS: [(&str, &str); 2] = [
    // The other required names come from a person or a URL template; this path generates one.
    (r#"required = ["DATABASE_URL", "STRIPE_KEY", "SESSION_KEY"]"#, r#"required = ["SESSION_KEY"]"#),
    // A program that prints the secret: the agent must see its name only.
    ("-- npm test", "-- sh -c 'echo \"$SESSION_KEY\"'"),
];

fn substituted(text: &str) -> String {
    SUBSTITUTIONS.iter().fold(text.to_owned(), |t, (from, to)| t.replace(from, to))
}

/// The lines of the code blocks in this language, without comments.
fn blocks(text: &str, language: &str) -> Vec<String> {
    let fence = format!("```{language}");
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        match line.trim() {
            l if l == fence => inside = true,
            "```" => inside = false,
            l if inside && !l.is_empty() => out.push(l.split("  #").next().unwrap().trim().to_owned()),
            _ => {}
        }
    }
    out
}

/// Words as a shell splits them, with single and double quotes.
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut word, mut quote, mut started) = (String::new(), None, false);
    for c in line.chars() {
        match (quote, c) {
            (None, '\'' | '"') => (quote, started) = (Some(c), true),
            (Some(q), c) if c == q => quote = None,
            (None, c) if c.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut word));
                }
                started = false;
            }
            (_, c) => (word, started) = (word + &c.to_string(), true),
        }
    }
    if started {
        out.push(word);
    }
    out
}

/// The subcommand of a command line, after the global options.
fn subcommand(args: &[String]) -> String {
    let mut rest = args.iter().skip(1);
    let mut words = Vec::new();
    while let Some(a) = rest.next() {
        if ["-e", "-p", "--env", "--project", "--host"].contains(&a.as_str()) {
            rest.next();
        } else if a.starts_with('-') {
            break;
        } else {
            words.push(a.as_str());
        }
    }
    words.join(" ")
}

fn starts(words: &str, step: &str) -> bool {
    words == step || words.starts_with(&format!("{step} "))
}

#[cfg(unix)]
#[test]
fn a_new_agent_follows_the_guide_from_login_to_a_running_program() {
    let w = world("guide");
    let jane = w.device_for(1, "jane");
    let guide = substituted(GUIDE);
    let lines: Vec<Vec<String>> = blocks(&guide, "sh").iter().map(|l| words(l)).collect();
    let text = |o: &Output| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let before = w.run_with("", &["whoami"], "", &[("SECRETS_HOST", ""), ("CLAUDECODE", "1")]);
    assert_eq!(before.status.code(), Some(3), "without a login");
    assert!(text(&before).contains("secrets-chad login --host"));
    let mut outputs = String::new();
    for step in STEPS {
        let line = lines
            .iter()
            .find(|l| l.first().is_some_and(|w| w == "secrets-chad") && starts(&subcommand(l), step))
            .unwrap_or_else(|| panic!("the guide has no `secrets-chad {step}` in a sh block"));
        let args: Vec<&str> = line[1..].iter().map(String::as_str).collect();
        let out = w.agent(&jane, &args, "");
        assert!(out.status.success(), "{line:?}: {}", text(&out));
        outputs += &text(&out);
        if step == "init" {
            let path = w.dir.join(".secrets.toml");
            let file = std::fs::read_to_string(&path).unwrap();
            std::fs::write(&path, format!("{}\n{file}", blocks(&guide, "toml").join("\n"))).unwrap();
        }
        if step == "run" {
            assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "[SESSION_KEY]");
        }
    }
    let value = w.ok(&jane, &["get", "SESSION_KEY"], "");
    assert_eq!(value.len(), 32, "a person reads the generated value");
    assert!(!outputs.contains(&value), "{outputs}");
}

#[test]
fn guide_lines_split_like_a_shell() {
    assert_eq!(words("a 'b c' \"d\" e''"), ["a", "b c", "d", "e"]);
    assert_eq!(subcommand(&words("secrets-chad -e app/dev init")), "init");
    assert!(starts(&subcommand(&words("secrets-chad project create x --yes")), "project create"));
    assert!(!starts("projects", "project"));
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

fn http(socket: &Path, request: &str) -> std::io::Result<Reply> {
    use std::io::Read;
    let mut stream = std::os::unix::net::UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    stream.write_all(request.as_bytes())?;
    let mut text = String::new();
    stream.read_to_string(&mut text)?;
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    Ok(Reply { status, head: head.to_owned(), body: body.to_owned() })
}

fn get(socket: &Path, path: &str, accept: &str) -> Reply {
    http(socket, &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: {accept}\r\n\r\n")).unwrap()
}

/// Waits until the sidecar answers its first request.
fn ready(socket: &Path, child: &mut std::process::Child) -> std::time::Instant {
    let start = std::time::Instant::now();
    loop {
        if let Ok(reply) = http(socket, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            && reply.status == 200
        {
            return std::time::Instant::now();
        }
        if let Some(status) = child.try_wait().unwrap() {
            let mut err = String::new();
            std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut err).ok();
            assert!(status.success(), "serve stopped with {status}: {err}");
        }
        assert!(start.elapsed().as_secs() < 20, "serve did not start");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn signal(child: &std::process::Child, name: &str) {
    assert!(Command::new("kill").args([name, &child.id().to_string()]).status().unwrap().success());
}

/// The clock of the sidecar runs this many times faster than real time.
const FAST: (&str, &str) = ("SECRETS_TEST_CLOCK_SPEED", "20");

fn wait_until(since: std::time::Instant, seconds: u64) {
    let left = std::time::Duration::from_millis(seconds * 1000 / 20 + 50).saturating_sub(since.elapsed());
    std::thread::sleep(left);
}

impl World {
    /// A project `shop/production` with a string, a list and a json secret, and a machine that reads it.
    fn sidecar_world(&self) -> (String, String, String) {
        let jane = self.device_for(1, "jane");
        let created = self.ok(&jane, &["project", "create", "shop/production"], "");
        let (project, env) = created.trim().split_once('\t').unwrap();
        self.ok(&jane, &["init", "-e", "shop/production"], "");
        self.ok(&jane, &["set", "API_KEY"], "first \"key\"\nline 2");
        self.ok(&jane, &["set", "HOSTS", "--type", "list"], "a.example.com\nb.example.com\n");
        self.ok(&jane, &["set", "CONF", "--type", "json"], "{\"retries\": [1, 2]}");
        let machine = granted_machine(self, &jane, project, env);
        let keys = KeyPair::generate(&mut SeqRng(MACHINE)).unwrap();
        secrets_store_tests::block_on(seed_machine(
            &self.store,
            &Person::new(1),
            &Id::from_bytes([MACHINE; 16]),
            &keys,
            "machine",
        ));
        (jane, machine, machine_key(self))
    }
}

#[cfg(unix)]
#[test]
fn renaming_devices_and_machines() {
    let w = world("rename");
    let (jane, machine, key) = w.sidecar_world();
    let phone = w.second_device(1, 60);
    let phone_id = DeviceCredential::decode(&phone).unwrap().device.to_string();
    assert_eq!(w.code(&jane, &["device", "rename", "laptop", "phone"], ""), 5, "two devices have this name");
    assert_eq!(w.code(&jane, &["device", "rename", &phone_id, "  "], ""), 2, "a blank name");
    assert_eq!(w.code(&jane, &["device", "rename", &phone_id, "a\u{7}b"], ""), 2, "a control character");
    assert_eq!(w.code(&jane, &["device", "rename", &phone_id, &"x".repeat(65)], ""), 2, "too long");
    w.ok(&jane, &["device", "rename", &phone_id, "phone"], "");
    let list = w.ok(&jane, &["device", "ls"], "");
    assert!(list.lines().any(|l| l.starts_with(&format!("{phone_id}\tphone\t"))), "{list}");
    w.ok(&phone, &["device", "rename", "laptop", "jane's laptop"], "");
    assert!(w.ok(&jane, &["device", "ls"], "").contains("jane's laptop\t"), "by its name, from another device");
    assert_eq!(w.code(&jane, &["device", "rename", "machine", "x"], ""), 5, "a machine is no own device");
    assert_eq!(w.code(&key, &["device", "rename", &machine, "x"], ""), 4, "a machine has no devices");

    assert!(w.ok(&jane, &["machine", "ls", "-p", "shop"], "").starts_with("machine\t"));
    assert_eq!(w.code(&jane, &["machine", "rename", "nope", "x", "-p", "shop"], ""), 5);
    assert_eq!(w.code(&jane, &["machine", "rename", "machine", "", "-p", "shop"], ""), 2);
    w.ok(&jane, &["machine", "rename", "machine", "deploy", "-p", "shop"], "");
    assert!(w.ok(&jane, &["machine", "ls", "-p", "shop"], "").starts_with("deploy\t"));
    w.ok(&jane, &["machine", "rename", &machine, "web1", "-p", "shop"], "");
    assert!(w.ok(&jane, &["machine", "ls", "-p", "shop"], "").starts_with("web1\t"), "by its ID");
}

#[cfg(unix)]
#[test]
fn the_sidecar_serves_one_environment() {
    use std::os::unix::fs::PermissionsExt;
    let w = world("serve");
    let (jane, _, key) = w.sidecar_world();
    let socket = w.dir.join("s.sock");
    std::fs::write(w.dir.join("machine.key"), &key).unwrap();
    std::fs::set_permissions(w.dir.join("machine.key"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let vars = [("SECRETS_DEVICE_FILE", "machine.key"), FAST];
    let mut child = w.command("", &["serve", "--socket", "s.sock", "--ttl", "5"], &vars).spawn().unwrap();
    let started = ready(&socket, &mut child);
    assert_eq!(mode(&socket), 0o600);

    let list = get(&socket, "/v1/secrets", "*/*");
    assert_eq!((list.status, list.header("content-type")), (200, Some("application/json")));
    assert_eq!(
        list.json(),
        serde_json::json!([
            { "name": "API_KEY", "type": "string", "version": 1 },
            { "name": "CONF", "type": "json", "version": 1 },
            { "name": "HOSTS", "type": "list", "version": 1 },
        ])
    );
    let plain = get(&socket, "/v1/secrets/API_KEY", "*/*");
    assert_eq!((plain.status, plain.body.as_str()), (200, "first \"key\"\nline 2"));
    assert_eq!(plain.header("content-type"), Some("text/plain; charset=utf-8"));
    assert_eq!(plain.header("cache-control"), Some("no-store"));
    assert_eq!((plain.header("x-secret-version"), plain.header("x-secret-type")), (Some("1"), Some("string")));
    assert_eq!(get(&socket, "/v1/secrets/HOSTS", "*/*").body, r#"["a.example.com","b.example.com"]"#);
    let hosts = get(&socket, "/v1/secrets/HOSTS", "application/json").json();
    assert_eq!(
        hosts,
        serde_json::json!({ "name": "HOSTS", "type": "list", "version": 1, "value": ["a.example.com", "b.example.com"] })
    );
    let conf = get(&socket, "/v1/secrets/CONF?format=json", "*/*").json();
    assert_eq!(conf["value"], serde_json::json!({ "retries": [1, 2] }));
    assert_eq!(get(&socket, "/v1/secrets/API_KEY", "application/json").json()["value"], "first \"key\"\nline 2");

    assert_eq!(get(&socket, "/v1/secrets/NOPE", "*/*").status, 404);
    assert_eq!(get(&socket, "/nope", "*/*").status, 404);
    assert_eq!(get(&socket, "/v1/secrets?all=1", "*/*").status, 400);
    let post = http(&socket, "POST /v1/secrets HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}").unwrap();
    assert_eq!((post.status, post.header("allow")), (405, Some("GET")));
    let big = format!("GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n", "a".repeat(9000));
    assert_eq!(http(&socket, &big).map_or(431, |r| r.status), 431, "or the connection is reset");

    w.ok(&jane, &["set", "API_KEY"], "second");
    wait_until(started, 5);
    let fresh = get(&socket, "/v1/secrets/API_KEY", "*/*");
    assert_eq!((fresh.body.as_str(), fresh.header("x-secret-version")), ("second", Some("2")));

    signal(&child, "-TERM");
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert!(!socket.exists(), "the socket is removed");
}

#[cfg(unix)]
#[test]
fn the_sidecar_refuses_what_it_must_not_do() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let w = world("serve-refuses");
    let (_, _, key) = w.sidecar_world();
    let run = |args: &[&str], vars: &[(&str, &str)]| w.command(&key, args, vars).output().unwrap();
    std::fs::write(w.dir.join("file"), "keep").unwrap();
    let out = run(&["serve", "--socket", "file"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read_to_string(w.dir.join("file")).unwrap(), "keep");
    assert_eq!(run(&["serve", "--socket", "a.sock"], &[("CLAUDECODE", "1")]).status.code(), Some(9));
    assert_eq!(run(&["--dry-run", "serve", "--socket", "a.sock"], &[]).status.code(), Some(2));
    assert_eq!(run(&["serve", "--socket", "a.sock", "--ttl", "4"], &[]).status.code(), Some(2));
    assert_eq!(run(&["serve", "--socket", "none/a.sock"], &[]).status.code(), Some(2));
    std::fs::create_dir(w.dir.join("open")).unwrap();
    std::fs::set_permissions(w.dir.join("open"), std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(run(&["serve", "--socket", "open/a.sock"], &[]).status.code(), Some(2));
    std::fs::create_dir(w.dir.join("team")).unwrap();
    std::fs::set_permissions(w.dir.join("team"), std::fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(run(&["serve", "--socket", "team/a.sock"], &[]).status.code(), Some(2), "a group may write it");
    assert!(!w.dir.join("a.sock").exists() && !w.dir.join("open/a.sock").exists());
    assert!(!w.dir.join("team/a.sock").exists());
    std::os::unix::fs::symlink("file", w.dir.join("link.sock")).unwrap();
    std::fs::set_permissions(w.dir.join("file"), std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(run(&["serve", "--socket", "link.sock"], &[]).status.code(), Some(2));
    assert!(std::fs::symlink_metadata(w.dir.join("link.sock")).unwrap().file_type().is_symlink());
    assert_eq!(mode(&w.dir.join("file")), 0o600);
    assert!(Command::new("mkfifo").arg(w.dir.join("fifo.key")).status().unwrap().success());
    let fifo =
        w.command("", &["serve", "--socket", "a.sock"], &[("SECRETS_DEVICE_FILE", "fifo.key")]).output().unwrap();
    let err = String::from_utf8_lossy(&fifo.stderr);
    assert!(fifo.status.code() == Some(2) && err.contains("not a regular file"), "{err}");

    let socket = w.dir.join("g.sock");
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    let gid = std::fs::metadata(&w.dir).unwrap().gid().to_string();
    let mut child = w.command(&key, &["serve", "--socket", "g.sock", "--group", &gid], &[]).spawn().unwrap();
    ready(&socket, &mut child);
    assert_eq!(mode(&socket), 0o660, "a stale socket is replaced");
    assert_eq!(std::fs::metadata(&socket).unwrap().gid().to_string(), gid);
    let hidden = std::fs::read_dir(&w.dir)
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with(".g.sock"));
    assert_eq!(hidden.count(), 0, "the scratch directory is removed");
    let second = run(&["serve", "--socket", "g.sock"], &[]);
    assert_eq!(second.status.code(), Some(2), "one server per socket");
    signal(&child, "-INT");
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert!(!socket.exists());
}

/// Starts `serve` with `device`, ends access with `end`, and returns the reply after the TTL and the exit code.
fn ended(w: &World, device: &str, end: impl FnOnce()) -> (Reply, Option<i32>) {
    let socket = w.dir.join("s.sock");
    let mut child = w.command(device, &["serve", "--socket", "s.sock", "--ttl", "5"], &[FAST]).spawn().unwrap();
    let started = ready(&socket, &mut child);
    assert_eq!(get(&socket, "/v1/secrets/API_KEY", "*/*").status, 200);
    end();
    wait_until(started, 5);
    let reply = get(&socket, "/v1/secrets/API_KEY", "*/*");
    let code = child.wait().unwrap().code();
    assert!(!socket.exists());
    (reply, code)
}

#[cfg(unix)]
#[test]
fn a_revoked_device_stops_the_sidecar() {
    let w = world("serve-revoked");
    let (jane, _, _) = w.sidecar_world();
    let phone = w.second_device(1, 60);
    let id = DeviceCredential::decode(&phone).unwrap().device.to_string();
    let (reply, code) = ended(&w, &phone, || {
        w.ok(&jane, &["device", "revoke", &id, "--yes"], "");
    });
    assert_eq!((reply.status, reply.json(), code), (503, serde_json::json!({ "error": "revoked" }), Some(3)));
}

#[cfg(unix)]
#[test]
fn a_machine_without_access_stops_the_sidecar() {
    let w = world("serve-no-access");
    let (jane, machine, key) = w.sidecar_world();
    let (reply, code) = ended(&w, &key, || {
        w.ok(&jane, &["machine", "revoke", &machine, "--yes"], "");
    });
    assert_eq!((reply.status, reply.json(), code), (503, serde_json::json!({ "error": "no_access" }), Some(5)));
}

#[cfg(unix)]
#[test]
fn a_device_file_holds_the_credential() {
    use std::os::unix::fs::PermissionsExt;
    let w = world("device-file");
    let jane = w.device_for(1, "jane");
    w.ok(&jane, &["project", "create", "shop/production"], "");
    w.ok(&jane, &["init", "-e", "shop/production"], "");
    w.ok(&jane, &["set", "A"], "value-1");
    let path = w.dir.join("jane.key");
    std::fs::write(&path, format!("{jane}\n")).unwrap();
    let file = path.to_str().unwrap();
    let with_file = |mode: u32, device: &str, args: &[&str]| {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        w.run_with(device, args, "", &[("SECRETS_DEVICE_FILE", file)])
    };
    for mode in [0o600, 0o400, 0o640] {
        assert_eq!(with_file(mode, "", &["get", "A"]).stdout, b"value-1", "{mode:o}");
    }
    for mode in [0o644, 0o620, 0o606] {
        let out = with_file(mode, "", &["get", "A"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.code() == Some(2) && err.contains("chmod 600"), "{mode:o}: {err}");
    }
    let both = with_file(0o600, &jane, &["get", "A"]);
    assert_eq!(both.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&both.stderr).contains("both set"));
    let script = "printf '%s|%s' \"${SECRETS_DEVICE_FILE-unset}\" \"${SECRETS_DEVICE-unset}\"";
    assert_eq!(with_file(0o600, "", &["run", "--", "sh", "-c", script]).stdout, b"unset|unset");
    assert_eq!(w.run_with("", &["get", "A"], "", &[("SECRETS_DEVICE_FILE", "missing.key")]).status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn account_export_writes_the_account_without_keys_or_values() {
    let w = world("account-export");
    let jane = w.device_for(1, "jane");
    w.ok(&jane, &["project", "create", "shop", "--env", "dev"], "");
    w.ok(&jane, &["set", "DB_PASSWORD", "-e", "shop/dev"], "hunter2-value");
    let out = w.dir.join("me.json");
    let path = out.to_str().unwrap();
    let dry = w.run(&jane, &["account", "export", "--out", path, "--dry-run"], "");
    assert!(dry.status.success() && !out.exists(), "{}", String::from_utf8_lossy(&dry.stderr));
    let written = w.agent(&jane, &["account", "export", "--out", path], "");
    assert!(written.status.success(), "{}", String::from_utf8_lossy(&written.stderr));
    assert_eq!(mode(&out), 0o600);
    let text = std::fs::read_to_string(&out).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["format"], "secretschad-account-export/2");
    assert_eq!(json["profile"]["email"], "jane@example.com");
    assert_eq!(json["projects"][0]["name"], "shop");
    assert_eq!(json["projects"][0]["role"], "owner");
    assert_eq!(json["devices"][0]["name"], "laptop");
    for absent in ["DB_PASSWORD", "hunter2-value", "public_key", "sealed", "fingerprint", "enc_key"] {
        assert!(!text.contains(absent), "{absent}");
    }
}

#[cfg(unix)]
#[test]
fn account_delete_is_for_a_person_and_checks_the_projects_first() {
    let w = world("account-delete");
    let jane = w.device_for(1, "jane");
    let refused = w.agent(&jane, &["account", "delete"], "jane@example.com\n");
    assert_eq!(refused.status.code(), Some(9));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("A person runs it in their own terminal"));
    let no_terminal = w.run(&jane, &["account", "delete"], "jane@example.com\n");
    assert_eq!(no_terminal.status.code(), Some(2), "the address is typed at a terminal");
    let dry = w.run(&jane, &["account", "delete", "--dry-run"], "");
    assert!(dry.status.success(), "{}", String::from_utf8_lossy(&dry.stderr));
    assert!(String::from_utf8_lossy(&dry.stdout).ends_with("/#/account\n"));
    w.ok(&jane, &["project", "create", "shop", "--env", "dev"], "");
    let owner = w.run(&jane, &["account", "delete"], "jane@example.com\n");
    assert_eq!(owner.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&owner.stderr).contains("only owner of these projects: shop"));
}

#[cfg(unix)]
#[test]
fn project_delete_is_for_an_owner_at_a_terminal_and_finishes_in_the_browser() {
    let w = world("project-delete");
    let jane = w.device_for(1, "jane");
    w.ok(&jane, &["project", "create", "shop", "--env", "dev"], "");
    let refused = w.agent(&jane, &["project", "delete", "shop"], "shop\n");
    assert_eq!(refused.status.code(), Some(9));
    assert_eq!(w.code(&jane, &["project", "delete", "nothing"], ""), 5);
    assert_eq!(w.code(&jane, &["project", "delete", "shop"], "shop\n"), 2, "the name is typed at a terminal");
    let dry = w.run(&jane, &["project", "delete", "shop", "--dry-run"], "");
    assert!(dry.status.success(), "{}", String::from_utf8_lossy(&dry.stderr));
    let out = String::from_utf8_lossy(&dry.stdout).into_owned();
    assert!(out.contains("/#/p/prj_") && out.ends_with("/settings\n"), "{out}");
    let owner = w.run(&jane, &["account", "delete"], "jane@example.com\n");
    assert!(String::from_utf8_lossy(&owner.stderr).contains("Delete each one"));
    assert!(w.ok(&jane, &["project", "ls"], "").starts_with("shop\t"), "nothing is deleted");
}

#[cfg(unix)]
#[test]
fn keys_from_before_xwing_publish_their_xwing_key_from_the_cli() {
    use secrets_core::wrap::Suite;
    use secrets_server_app::Principal;
    let w = world("xwing");
    let jane = w.device_for(1, "jane");
    let (bob, carol) = (w.device_before_xwing(2, "bob"), w.device_before_xwing(3, "carol"));
    let created = w.ok(&jane, &["project", "create", "shop/production"], "");
    let (project, env) = created.trim().split_once('\t').unwrap();
    w.ok(&jane, &["init", "-e", "shop/production"], "");
    w.ok(&jane, &["set", "A"], "1");
    w.ok(&jane, &["share", "bob@example.com", "--role", "reader", "--yes"], "");
    let machine_keys = KeyPair::generate(&mut SeqRng(MACHINE)).unwrap();
    let old_machine = PublicKeys { xwing: None, ..machine_keys.public() };
    granted_machine_with(&w, &jane, project, env, &old_machine);
    let device: Id<Device> = Id::from_bytes([MACHINE; 16]);
    secrets_store_tests::block_on(secrets_store_tests::fixtures::seed_machine_before_xwing(
        &w.store,
        &Person::new(1),
        &device,
        &machine_keys,
    ));

    let id = Id::parse(project).unwrap();
    let suites = |who: Principal| {
        let wraps = secrets_store_tests::block_on(w.store.wraps(&id, &who, None)).unwrap();
        wraps.iter().map(|w| w.sealed.suite()).collect::<Vec<_>>()
    };
    let (bob_p, machine_p) = (Principal::User(Person::new(2).id), Principal::Device(device));
    assert_eq!(suites(bob_p), vec![Suite::X25519]);
    assert_eq!(suites(machine_p), vec![Suite::X25519]);
    let has_xwing = |keys: &PublicKeys| {
        let stored = secrets_store_tests::block_on(w.store.keys(&[keys.fingerprint()])).unwrap();
        stored.iter().any(|k| k.xwing.is_some())
    };
    assert!(!has_xwing(&Person::new(3).public()));

    w.ok(&carol, &["project", "ls"], "");
    assert!(has_xwing(&Person::new(3).public()), "a user in no project publishes on any command");
    assert_eq!(w.ok(&bob, &["get", "A", "-p", project, "-e", env], ""), "1");
    assert_eq!(w.ok(&machine_key(&w), &["get", "A", "-p", project, "-e", env], ""), "1");
    assert!(has_xwing(&Person::new(2).public()) && has_xwing(&old_machine));

    w.ok(&jane, &["rotate", "--yes"], "");
    assert_eq!(suites(bob_p), vec![Suite::X25519, Suite::XWing]);
    assert_eq!(suites(machine_p), vec![Suite::X25519, Suite::XWing]);
    assert_eq!(w.ok(&bob, &["get", "A", "-p", project, "-e", env], ""), "1");
    assert_eq!(w.ok(&machine_key(&w), &["get", "A", "-p", project, "-e", env], ""), "1");
}
