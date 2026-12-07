use secrets_api::{AuditResponse, DeviceDto, EnvRefDto, UserKeysResponse};
use secrets_client::plan::{self, NewProject, Owner, Trigger};
use secrets_client::{Api, Identity, Pins, Secret, Session, Workspace};
use secrets_core::id::{Device, Env, Id, Project as ProjectKind, User};
use secrets_core::keys::PublicKeys;
use secrets_core::log::{Access, EnvStatus, Role};
use secrets_core::record::Writer;
use secrets_core::value::{SecretType, TypedValue};

use crate::adapters::{Net, OsEntropy, SystemClock};
use crate::commands::say;
use crate::effects::{Change, Effects};
use crate::error::{Failure, bad_name, limited, refused_as};
use crate::files::Store;

type Result<T> = std::result::Result<T, Failure>;
pub type CliApi = Api<Net, SystemClock, OsEntropy>;
pub type Open = Workspace;

/// A session with the server. Every change goes through `Effects`: `api` stays private, so no command sends one past it.
pub struct Client<'a> {
    api: CliApi,
    pub session: Session,
    pub pins: Pins,
    store: &'a Store<'a>,
    effects: &'a Effects,
}

pub fn find_env(open: &Open, name: &str) -> Result<Id<Env>> {
    open.project.env_by_name(name).ok_or_else(|| Failure::new(5, format!("no environment {name}")))
}

/// `project/environment`, by name.
pub fn env_path(open: &Open, env: &Id<Env>) -> String {
    let name = open.project.state.env(env).map_or_else(|| env.to_string(), |e| e.name.clone());
    format!("{}/{name}", open.project.state.name())
}

pub fn role_name(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Writer => "writer",
        Role::Reader => "reader",
    }
}

/// The checks of the server, made before anything is sent.
pub fn may_write(open: &Open, identity: &Identity, env: &Id<Env>) -> Result<()> {
    let state = &open.project.state;
    let allowed = match identity {
        Identity::User { id, .. } => state.member(id).is_some_and(|m| m.role.can_write()),
        Identity::Machine { id, .. } => {
            state.grants().iter().any(|g| g.device == *id && g.env == *env && g.access == Access::ReadWrite)
        }
    };
    if allowed {
        Ok(())
    } else {
        Err(Failure::new(4, format!("you cannot write to {}: ask an owner", env_path(open, env))))
    }
}

pub fn may_own(open: &Open, identity: &Identity) -> Result<()> {
    let owner = match identity {
        Identity::User { id, .. } => open.project.state.member(id).is_some_and(|m| m.role == Role::Owner),
        Identity::Machine { .. } => false,
    };
    if owner {
        Ok(())
    } else {
        Err(Failure::new(4, format!("only an owner of {} can do this", open.project.state.name())))
    }
}

/// The changes of a write, by name and version, with the type when it is new or changes.
pub fn write_changes(existing: &[Secret], changes: &[(&str, Option<TypedValue<'_>>)]) -> Vec<Change> {
    let live = |name: &str| existing.iter().find(|s| s.name.as_str() == name && s.value.is_some());
    changes
        .iter()
        .map(|(name, value)| match (live(name), value) {
            (Some(s), Some(v)) => Change::Replace {
                name: (*name).into(),
                from: s.record.body.version,
                kind: (v.kind != s.kind).then_some(v.kind),
            },
            (None, Some(v)) => {
                Change::Create { name: (*name).into(), kind: (v.kind != SecretType::String).then_some(v.kind) }
            }
            (_, None) => Change::Delete((*name).into()),
        })
        .collect()
}

impl<'a> Client<'a> {
    pub const fn new(api: CliApi, session: Session, pins: Pins, store: &'a Store<'a>, effects: &'a Effects) -> Self {
        Self { api, session, pins, store, effects }
    }

    pub fn issuer(&self) -> &str {
        self.api.issuer()
    }

    pub fn save(&self) -> Result<()> {
        self.store.save_pins(self.api.issuer(), &self.pins)
    }

    pub async fn load(&mut self, id: &Id<ProjectKind>) -> Result<Open> {
        let mut project = self.api.project(id, &mut self.pins).await?;
        self.api.own_keys(&mut project, &self.session.identity).await?;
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

    pub async fn open(&mut self, name: &str) -> Result<Open> {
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

    pub async fn secrets(&mut self, open: &Open, env: &Id<Env>) -> Result<Vec<Secret>> {
        let list = self.api.secrets(&open.project, env, &open.keys, &mut self.pins).await?;
        self.save()?;
        Ok(list)
    }

    pub async fn project_ids(&mut self) -> Result<Vec<Id<ProjectKind>>> {
        Ok(self.api.project_ids().await?)
    }

    pub async fn user(&mut self, email: &str) -> Result<(UserKeysResponse, PublicKeys)> {
        Ok(self.api.user(email, &mut self.pins).await?)
    }

    pub async fn me(&mut self) -> Result<secrets_api::MeResponse> {
        Ok(self.api.me().await?)
    }

    pub async fn machines(&mut self, project: &Id<ProjectKind>) -> Result<Vec<DeviceDto>> {
        Ok(self.api.machines(project).await?)
    }

    pub async fn my_devices(&mut self) -> Result<Vec<DeviceDto>> {
        Ok(self.api.my_devices().await?)
    }

    pub async fn pending_rotations(&mut self, project: &Id<ProjectKind>) -> Result<Vec<Id<Env>>> {
        Ok(self.api.pending_rotations(project).await?)
    }

    pub async fn audit(&mut self, project: &Id<ProjectKind>, cursor: Option<u64>) -> Result<AuditResponse> {
        Ok(self.api.audit(project, cursor).await?)
    }

    pub async fn account_export(&mut self) -> Result<secrets_client::accounts::AccountExport> {
        Ok(self.api.account_export(&self.session.identity, &mut self.pins).await?)
    }

    pub async fn delete_plan(&mut self) -> Result<secrets_api::DeletePlanResponse> {
        Ok(self.api.delete_plan().await?)
    }

    pub async fn account_events(&mut self, before: Option<&str>) -> Result<secrets_client::accounts::Events> {
        Ok(self.api.account_events(before).await?)
    }

    pub async fn recovery_hint(&mut self) {
        crate::commands::recovery_hint(&mut self.api).await;
    }

    pub async fn write(
        &mut self,
        open: &Open,
        env: &Id<Env>,
        existing: &[Secret],
        changes: &[(&str, Option<TypedValue<'_>>)],
    ) -> Result<()> {
        let identity = &self.session.identity;
        may_write(open, identity, env)?;
        let req = plan::write(&mut self.api.rng(), &self.api.clock(), identity, open.parts(), env, existing, changes)?;
        if self.effects.allow(write_changes(existing, changes)) {
            self.api.write(&open.project, env, &req).await?;
        }
        Ok(())
    }

    /// Rotates the environments of a trigger. `cause` names what else the rotation does.
    pub async fn rotate(&mut self, open: &Open, trigger: Trigger<'_>, cause: Vec<Change>) -> Result<()> {
        may_own(open, &self.session.identity)?;
        let envs = plan::affected(&open.project, trigger);
        let mut latest = Vec::new();
        for env in &envs {
            latest.extend(self.secrets(open, env).await?);
        }
        let owner = Owner::of(&self.session.identity)?;
        let req = plan::rotate(&mut self.api.rng(), &self.api.clock(), owner, &open.project, trigger, &latest)?;
        let rotations = envs.iter().map(|e| Change::Rotate(env_path(open, e)));
        if !self.effects.allow(cause.into_iter().chain(rotations)) {
            return Ok(());
        }
        self.api.append(&open.project, &req).await?;
        let names: Vec<&str> = latest.iter().filter(|s| s.value.is_some()).map(|s| s.name.as_str()).collect();
        say("Keys rotated. Rotating keys does not change secret values: someone who could read them may have copies.");
        if !names.is_empty() {
            say(&format!("Change these at their source if needed: {}", names.join(", ")));
        }
        Ok(())
    }

    /// Seals the `x25519` wraps of earlier epochs again with `xwing`, for recipients that have an X-Wing key.
    pub async fn rewrap(&mut self, open: &Open) -> Result<()> {
        may_own(open, &self.session.identity)?;
        let plan = self.api.plan_rewrap(open, &self.session.identity).await?;
        let n = plan.request.wraps.len();
        let mut left = plan.left;
        if n == 0 {
            say("No key wrap to move to X-Wing.");
        } else if self.effects.allow([Change::Rewrap(format!("{} ({n} key wraps)", open.project.state.name()))]) {
            let done = self.api.rewrap_retrying(open, &self.session.identity, &mut self.pins, plan, |_, _| ()).await?;
            say(&format!(
                "{} key wraps of earlier epochs now use X-Wing. The server replaced the x25519 wraps.",
                done.sent
            ));
            left = done.left;
        }
        if left > 0 {
            say(&format!(
                "{left} key wraps stay x25519: the recipient has no X-Wing key yet (a current client publishes it), or you do not hold the key of that epoch."
            ));
        }
        Ok(())
    }

    pub async fn share(
        &mut self,
        open: &Open,
        email: &str,
        user: &Id<User>,
        keys: &PublicKeys,
        role: Role,
    ) -> Result<()> {
        may_own(open, &self.session.identity)?;
        let owner = Owner::of(&self.session.identity)?;
        let req = plan::add_member(&mut self.api.rng(), &self.api.clock(), owner, open.parts(), user, keys, role)?;
        if self.effects.allow([Change::Share { email: email.into(), role: role_name(role) }]) {
            let reached = if role == Role::Owner {
                refused_as(format!(
                    "the limit members_per_project of this server is reached, or {email} already owns the maximum number of projects"
                ))
            } else {
                refused_as("the limit members_per_project of this server is reached: ask its operator".into())
            };
            self.api.append(&open.project, &req).await.map_err(reached)?;
        }
        Ok(())
    }

    /// The new environment, or `None` in a dry run.
    pub async fn create_env(&mut self, open: &Open, name: &str) -> Result<Option<Id<Env>>> {
        may_own(open, &self.session.identity)?;
        let owner = Owner::of(&self.session.identity)?;
        let (env, req) = plan::create_env(&mut self.api.rng(), &self.api.clock(), owner, &open.project, name)?;
        let path = format!("{}/{name}", open.project.state.name());
        if !self.effects.allow([Change::CreateEnv(path)]) {
            return Ok(None);
        }
        self.api.append(&open.project, &req).await.map_err(limited("envs_per_project"))?;
        Ok(Some(env))
    }

    /// The new project, or `None` in a dry run.
    pub async fn create_project(&mut self, name: &str, env: &str) -> Result<Option<NewProject>> {
        let owner = Owner::of(&self.session.identity)?;
        let new = plan::create_project(&mut self.api.rng(), &self.api.clock(), owner, name, env)?;
        let changes = [Change::CreateProject(name.into()), Change::CreateEnv(format!("{name}/{env}"))];
        if !self.effects.allow(changes) {
            return Ok(None);
        }
        let call = secrets_client::api::Call::post("/v1/projects");
        self.api.submit(call, &new.request).await.map_err(limited("projects_per_account"))?;
        Ok(Some(new))
    }

    /// Gives one of this account's user devices a new name. `from` is its name now, for the plan of a dry run.
    pub async fn rename_device(&mut self, device: &Id<Device>, from: &str, to: &str) -> Result<()> {
        if self.effects.allow([Change::RenameDevice { from: from.into(), to: to.into() }]) {
            self.api.rename_my_device(device, to).await.map_err(bad_name)?;
        }
        Ok(())
    }

    /// Gives a machine of the project a new name, for an owner.
    pub async fn rename_machine(
        &mut self,
        project: &Id<ProjectKind>,
        device: &Id<Device>,
        from: &str,
        to: &str,
    ) -> Result<()> {
        if self.effects.allow([Change::RenameMachine { from: from.into(), to: to.into() }]) {
            self.api.rename_machine(project, device, to).await.map_err(bad_name)?;
        }
        Ok(())
    }

    /// Revokes one of this account's devices. The answer lists the environments that wait for a rotation: in a dry
    /// run, every live environment of the account's projects, which is what the server flags.
    pub async fn revoke_device(&mut self, device: &Id<Device>) -> Result<Vec<EnvRefDto>> {
        if self.effects.allow([Change::RevokeDevice(device.to_string())]) {
            return Ok(self.api.revoke_my_device(device).await?);
        }
        let mut flagged = Vec::new();
        for project_id in self.api.project_ids().await? {
            let open = self.load(&project_id).await?;
            let live = open.project.state.envs().iter().filter(|e| e.status != EnvStatus::Deleted);
            flagged.extend(live.map(|e| EnvRefDto { project_id, env_id: e.id }));
        }
        Ok(flagged)
    }
}
