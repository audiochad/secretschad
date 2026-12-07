use std::cell::RefCell;
use std::path::Path;

use secrets_core::value::SecretType;
use serde_json::{Value, json};

use crate::args::{AccountCommand, Command, DeviceCommand, EnvCommand, MachineCommand, ProjectCommand};
use crate::error::Failure;
use crate::files;

/// One change to the server or to a local file. It never holds a value. `kind` is the type of a value when a plan
/// shows it: a new secret that is not a `string`, or a replace that changes the type.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Change {
    Create { name: String, kind: Option<SecretType> },
    Replace { name: String, from: u64, kind: Option<SecretType> },
    Delete(String),
    Write(String),
    Remove(String),
    Rotate(String),
    Rewrap(String),
    Share { email: String, role: &'static str },
    Unshare(String),
    CreateProject(String),
    CreateEnv(String),
    RevokeDevice(String),
    RevokeMachine(String),
    RenameDevice { from: String, to: String },
    RenameMachine { from: String, to: String },
    DefaultHost(String),
}

impl Change {
    pub fn line(&self) -> String {
        match self {
            Self::Create { name, kind } => format!("create {name}{}", suffix(*kind)),
            Self::Replace { name, from, kind } => format!("replace {name} v{from} -> v{}{}", from + 1, suffix(*kind)),
            Self::Delete(name) => format!("delete {name}"),
            Self::Write(path) => format!("write {path}"),
            Self::Remove(path) => format!("remove {path}"),
            Self::Rotate(env) => format!("rotate {env}"),
            Self::Rewrap(project) => format!("rewrap {project}"),
            Self::Share { email, role } => format!("share {email} {role}"),
            Self::Unshare(email) => format!("unshare {email}"),
            Self::CreateProject(name) => format!("create project {name}"),
            Self::CreateEnv(path) => format!("create env {path}"),
            Self::RevokeDevice(id) => format!("revoke device {id}"),
            Self::RevokeMachine(name) => format!("revoke machine {name}"),
            Self::RenameDevice { from, to } => format!("rename device {from} -> {to}"),
            Self::RenameMachine { from, to } => format!("rename machine {from} -> {to}"),
            Self::DefaultHost(host) => format!("set default-host {host}"),
        }
    }

    pub fn json(&self) -> Value {
        let (action, target) = match self {
            Self::Replace { name, from, kind } => {
                let mut out = json!({ "action": "replace", "target": name, "from": from, "to": from + 1 });
                if let (Some(k), Some(map)) = (kind, out.as_object_mut()) {
                    map.insert("type".into(), json!(k));
                }
                return out;
            }
            Self::Create { name, kind: Some(k) } => return json!({ "action": "create", "target": name, "type": k }),
            Self::Create { name, kind: None } => ("create", name),
            Self::Share { email, role } => return json!({ "action": "share", "target": email, "role": role }),
            Self::RenameDevice { from, to } => return json!({ "action": "rename-device", "target": from, "name": to }),
            Self::RenameMachine { from, to } => {
                return json!({ "action": "rename-machine", "target": from, "name": to });
            }
            Self::Delete(t) => ("delete", t),
            Self::Write(t) => ("write", t),
            Self::Remove(t) => ("remove", t),
            Self::Rotate(t) => ("rotate", t),
            Self::Rewrap(t) => ("rewrap", t),
            Self::Unshare(t) => ("unshare", t),
            Self::CreateProject(t) => ("create-project", t),
            Self::CreateEnv(t) => ("create-env", t),
            Self::RevokeDevice(t) => ("revoke-device", t),
            Self::RevokeMachine(t) => ("revoke-machine", t),
            Self::DefaultHost(t) => ("default-host", t),
        };
        json!({ "action": action, "target": target })
    }
}

fn suffix(kind: Option<SecretType>) -> String {
    kind.map_or_else(String::new, |k| format!(" ({})", k.id()))
}

pub fn render(changes: &[Change], as_json: bool) -> String {
    if as_json {
        let list: Vec<Value> = changes.iter().map(Change::json).collect();
        return format!("{}\n", json!({ "dry_run": true, "changes": list }));
    }
    if changes.is_empty() {
        return "nothing to change\n".into();
    }
    let mut out = String::new();
    for c in changes {
        out.push_str(&c.line());
        out.push('\n');
    }
    out
}

/// What `--dry-run` does with a command.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DryRun {
    /// It changes nothing: it runs as usual.
    Reads,
    /// It changes the server or local files: it checks everything, and prints the plan.
    Plans,
    /// Its effect cannot be simulated without one on the server, or outside secrets-chad.
    Refuses(&'static str),
}

pub fn dry_run(command: &Command) -> DryRun {
    match command {
        Command::Login { .. } => DryRun::Refuses("login registers a device on the server"),
        Command::Machine(MachineCommand::Create { .. }) => {
            DryRun::Refuses("machine create registers a device on the server")
        }
        Command::Device(DeviceCommand::Upgrade { .. }) => {
            DryRun::Refuses("device upgrade asks the server for a new approval of this device")
        }
        Command::Request { .. } => DryRun::Refuses("request waits for a person to enter values"),
        Command::Run { .. } => DryRun::Refuses("run starts a program, and secrets-chad cannot know what it changes"),
        Command::Serve { .. } => DryRun::Refuses("serve runs until it is stopped, and gives values to other programs"),
        Command::Docs { open: true, .. } => {
            DryRun::Refuses("docs --open writes the wiki to a folder and opens a browser")
        }
        Command::Whoami
        | Command::DefaultHost { host: None }
        | Command::Activity { .. }
        | Command::Project(ProjectCommand::Ls | ProjectCommand::Delete { .. })
        | Command::Env(EnvCommand::Ls)
        | Command::Ls
        | Command::Get { .. }
        | Command::Check { .. }
        | Command::Agent
        | Command::Docs { .. }
        | Command::Export { out: None, .. }
        | Command::Approve { .. }
        | Command::Account(AccountCommand::Delete)
        | Command::Machine(MachineCommand::Ls)
        | Command::Device(DeviceCommand::Ls)
        | Command::Doctor
        | Command::Audit { .. }
        | Command::Verify => DryRun::Reads,
        Command::Logout { .. }
        | Command::DefaultHost { host: Some(_) }
        | Command::Init
        | Command::Project(ProjectCommand::Create { .. })
        | Command::Env(EnvCommand::Create { .. })
        | Command::Set { .. }
        | Command::Generate { .. }
        | Command::Rm { .. }
        | Command::Import { .. }
        | Command::Export { out: Some(_), .. }
        | Command::Account(AccountCommand::Export { .. })
        | Command::Share { .. }
        | Command::Unshare { .. }
        | Command::Rotate { .. }
        | Command::Rewrap
        | Command::Machine(MachineCommand::Revoke { .. } | MachineCommand::Rename { .. })
        | Command::Device(DeviceCommand::Revoke { .. } | DeviceCommand::Rename { .. }) => DryRun::Plans,
    }
}

/// The one way to change the server or a local file. With `--dry-run`, it records each change and makes none.
pub struct Effects {
    dry: bool,
    planned: RefCell<Vec<Change>>,
}

impl Effects {
    pub const fn new(dry: bool) -> Self {
        Self { dry, planned: RefCell::new(Vec::new()) }
    }

    pub const fn dry(&self) -> bool {
        self.dry
    }

    /// Records these changes. True when they must be made.
    pub fn allow(&self, changes: impl IntoIterator<Item = Change>) -> bool {
        if self.dry {
            self.planned.borrow_mut().extend(changes);
        }
        !self.dry
    }

    pub fn planned(&self) -> Vec<Change> {
        self.planned.borrow().clone()
    }

    /// Writes a file: readable only by its owner when `private`.
    pub fn write(&self, path: &Path, text: &[u8], private: bool) -> Result<(), Failure> {
        if !self.allow([Change::Write(path.display().to_string())]) {
            return Ok(());
        }
        if private {
            files::write_private(path, text)
        } else {
            std::fs::write(path, text).map_err(|_| Failure::new(1, format!("cannot write {}", path.display())))
        }
    }

    pub fn remove(&self, path: &Path) -> Result<(), Failure> {
        if !self.allow([Change::Remove(path.display().to_string())]) {
            return Ok(());
        }
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(Failure::new(1, format!("cannot delete {}", path.display())))
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn lines_name_every_change() {
        let changes = [
            Change::Create { name: "DATABASE_URL".into(), kind: None },
            Change::Replace { name: "SESSION_KEY".into(), from: 3, kind: None },
            Change::Create { name: "HOSTS".into(), kind: Some(SecretType::List) },
            Change::Replace { name: "CONF".into(), from: 2, kind: Some(SecretType::Json) },
            Change::Delete("OLD_NAME".into()),
            Change::Write(".secrets.toml".into()),
            Change::Rotate("shop/prod".into()),
            Change::Share { email: "bob@example.com".into(), role: "writer" },
        ];
        assert_eq!(
            render(&changes, false),
            "create DATABASE_URL\nreplace SESSION_KEY v3 -> v4\ncreate HOSTS (list)\nreplace CONF v2 -> v3 (json)\n\
             delete OLD_NAME\nwrite .secrets.toml\nrotate shop/prod\n\
             share bob@example.com writer\n"
        );
        assert_eq!(render(&[], false), "nothing to change\n");
        let body: Value = serde_json::from_str(&render(&changes[1..2], true)).unwrap();
        assert_eq!(
            body,
            json!({ "dry_run": true, "changes": [{ "action": "replace", "target": "SESSION_KEY", "from": 3, "to": 4 }] })
        );
        let body: Value = serde_json::from_str(&render(&changes[2..4], true)).unwrap();
        assert_eq!(
            body["changes"],
            json!([
                { "action": "create", "target": "HOSTS", "type": "list" },
                { "action": "replace", "target": "CONF", "from": 2, "to": 3, "type": "json" },
            ])
        );
    }

    #[test]
    fn a_dry_run_makes_nothing() {
        let dir = std::env::temp_dir().join(format!("secrets-cli-effects-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("f");
        let dry = Effects::new(true);
        dry.write(&path, b"x", true).unwrap();
        dry.remove(&path).unwrap();
        assert!(!path.exists());
        let shown = path.display().to_string();
        assert_eq!(dry.planned(), [Change::Write(shown.clone()), Change::Remove(shown)]);
        let real = Effects::new(false);
        real.write(&path, b"x", false).unwrap();
        assert!(path.exists() && real.planned().is_empty());
        real.remove(&path).unwrap();
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}
