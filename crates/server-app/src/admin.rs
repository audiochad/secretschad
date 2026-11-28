use std::collections::BTreeMap;

use auth_chad_core::row::{Field, Row};
use auth_chad_core::rows::{Device, DeviceKind, Event, Invite, Outbox, User as Account};
use auth_chad_core::store::{Query, Stored};
use auth_chad_core::{Reader, Tenant, UserId, Write, Writes};
use secrets_core::id::{Env, Id, Project, User};
use secrets_core::ports::{Clock as _, UnixTime};

use crate::app::App;
use crate::auth::{from_device, from_user, user_id};
use crate::error::AppError;
use crate::mail::{Mail, Notice};
use crate::ports::{Batch, Ports, Principal, ProfileStore, ProjectStore};

const PAGE: u32 = 500;
/// Account events that the host's admin commands write: a disable revokes devices too.
const ADMIN_ACTIONS: [&str; 3] = ["disable", "enable", "device_revoke"];
/// The most send attempts of the outbox of `auth-chad`. An entry keeps this count from its last claim to its removal.
const OUTBOX_ATTEMPTS: u32 = 5;

/// An account as the host's admin commands show it. It names no project.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UserSummary {
    pub email: Option<String>,
    /// The handle of an account from before addresses, until it has an address.
    pub handle: Option<String>,
    pub display_name: String,
    pub created: UnixTime,
    /// The time of the newest account event of the user.
    pub last_seen: Option<UnixTime>,
    pub admin: bool,
    pub disabled: bool,
    pub projects: usize,
    /// User devices that are not revoked.
    pub devices: usize,
}

/// What `disable` or `enable` does, or did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AccessPlan {
    /// The address of the account, or its old handle while it has none.
    pub name: String,
    pub disable: bool,
    /// False when the account is in that state already: nothing changes.
    pub changed: bool,
    pub devices: usize,
    pub projects: usize,
    pub environments: usize,
    /// Open server invites that the user created.
    pub invites: usize,
    /// The projects that the user stays a member of.
    pub member_of: usize,
    /// The machine devices that the user approved and that are not revoked.
    pub machines: Vec<MachinePlan>,
    /// Whether the machines are revoked too.
    pub revoke_machines: bool,
}

/// A machine device that a user approved, with its grants.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MachinePlan {
    pub name: String,
    pub projects: Vec<MachineProject>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MachineProject {
    pub name: String,
    pub environments: Vec<String>,
}

/// What `set_access` does.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccessOptions {
    pub disable: bool,
    /// Revoke the machine devices that the user approved too. Only with `disable`.
    pub revoke_machines: bool,
    /// False for a dry run.
    pub apply: bool,
}

/// One account event of the instance.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Activity {
    pub time: UnixTime,
    /// The address of the account, or its old handle while it has none.
    pub who: Option<String>,
    pub action: String,
    pub ip: Option<String>,
}

/// The outbox as `admin mail-status` shows it: counts and an age, no address and no content.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct MailStatus {
    /// Mails that wait to be sent.
    pub waiting: usize,
    /// Seconds since the oldest waiting mail was queued.
    pub oldest_age: Option<u64>,
    /// Waiting mails that failed at least once.
    pub retried: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum AdminError {
    #[error("no account with this address")]
    NotFound,
    #[error("not a valid email address: use ASCII only, and write an internationalized domain in its xn-- form")]
    Address,
    #[error("another account has this address")]
    Taken,
    #[error("this is the last enabled admin: give another account the admin flag first")]
    LastAdmin,
    #[error("{0}")]
    App(#[from] AppError),
}

impl From<crate::ports::StoreError> for AdminError {
    fn from(e: crate::ports::StoreError) -> Self {
        Self::App(e.into())
    }
}

impl From<auth_chad_core::StoreError> for AdminError {
    fn from(_: auth_chad_core::StoreError) -> Self {
        Self::App(AppError::Backend)
    }
}

fn distinct_projects(flags: &[(Id<Project>, Id<Env>)]) -> usize {
    let mut projects: Vec<Id<Project>> = flags.iter().map(|(p, _)| *p).collect();
    projects.dedup();
    projects.len()
}

impl<P: Ports> App<P> {
    async fn all_accounts(&self) -> Result<Vec<Stored<Account>>, AppError> {
        let mut out = Vec::new();
        for disabled in [false, true] {
            let mut after = None;
            loop {
                let query = Query {
                    table: Account::TABLE,
                    column: "disabled",
                    value: disabled.store(),
                    descending: false,
                    after: after.take(),
                    limit: PAGE,
                };
                let page = self.store.find::<Account>(query).await?;
                let full = page.len() == PAGE as usize;
                after = page.last().map(|a| a.row.id.store());
                out.extend(page);
                if !full {
                    break;
                }
            }
        }
        out.sort_by(|a, b| a.row.identifier.cmp(&b.row.identifier));
        Ok(out)
    }

    async fn live_user_devices(&self, user: UserId) -> Result<Vec<Stored<Device>>, AppError> {
        let all = self.store.find_by::<Device>("user", user.store()).await?;
        Ok(all.into_iter().filter(|d| d.row.kind == DeviceKind::User && !d.row.revoked).collect())
    }

    /// The time of the newest event of the user, without the events of the host's admin commands.
    async fn last_seen(&self, user: UserId) -> Result<Option<UnixTime>, AppError> {
        let mut after = None;
        loop {
            let query = Query {
                table: Event::TABLE,
                column: "user",
                value: user.store(),
                descending: true,
                after: after.take(),
                limit: PAGE,
            };
            let page = self.store.find::<Event>(query).await?;
            if let Some(e) = page.iter().find(|e| !ADMIN_ACTIONS.contains(&e.row.action.as_str())) {
                return Ok(Some(UnixTime(e.row.time.0)));
            }
            if page.len() < PAGE as usize {
                return Ok(None);
            }
            after = page.last().map(|e| e.row.id.store());
        }
    }

    /// The address of an account, or its old handle while it has none.
    async fn name_of(&self, account: &Account) -> Result<Option<String>, AppError> {
        let email = self.store.profile(&from_user(account.id)).await?.and_then(|p| p.email);
        Ok(email.or_else(|| account.identifier.as_ref().map(|h| format!("@{h}"))))
    }

    /// The mails in the outbox.
    pub async fn mail_status(&self) -> Result<MailStatus, AppError> {
        let now = self.clock.now().0;
        let mut status = MailStatus::default();
        for attempts in 0..=OUTBOX_ATTEMPTS {
            let mut after = None;
            loop {
                let query = Query {
                    table: Outbox::TABLE,
                    column: "attempts",
                    value: attempts.store(),
                    descending: false,
                    after: after.take(),
                    limit: PAGE,
                };
                let page = self.store.find::<Outbox>(query).await?;
                status.waiting += page.len();
                if attempts > 0 {
                    status.retried += page.len();
                }
                for entry in &page {
                    let age = now.saturating_sub(entry.row.created.0);
                    status.oldest_age = Some(status.oldest_age.map_or(age, |a| a.max(age)));
                }
                if page.len() < PAGE as usize {
                    break;
                }
                after = page.last().map(|e| e.row.id.store());
            }
        }
        Ok(status)
    }

    /// Every account, by address.
    pub async fn users(&self) -> Result<Vec<UserSummary>, AppError> {
        let mut out = Vec::new();
        for stored in self.all_accounts().await? {
            let account = stored.row;
            let id = from_user(account.id);
            let profile = self.store.profile(&id).await?;
            let email = profile.as_ref().and_then(|p| p.email.clone());
            out.push(UserSummary {
                handle: if email.is_none() { account.identifier.clone() } else { None },
                email,
                display_name: profile.as_ref().map_or_else(String::new, |p| p.display_name.clone()),
                created: UnixTime(account.created.0),
                last_seen: self.last_seen(account.id).await?,
                admin: profile.is_some_and(|p| p.admin),
                disabled: account.disabled,
                projects: self.store.projects_for(&Principal::User(id)).await?.len(),
                devices: self.live_user_devices(account.id).await?.len(),
            });
        }
        Ok(out)
    }

    /// The newest account events of the instance, newest first.
    pub async fn activity(&self, limit: u32) -> Result<Vec<Activity>, AppError> {
        let query = Query {
            table: Event::TABLE,
            column: "tenant",
            value: Tenant::ROOT.store(),
            descending: true,
            after: None,
            limit,
        };
        let mut names: BTreeMap<UserId, Option<String>> = BTreeMap::new();
        let mut out = Vec::new();
        for event in self.store.find::<Event>(query).await? {
            let event = event.row;
            let who = match event.user {
                Some(user) if !names.contains_key(&user) => {
                    let name = match self.store.get::<Account>(&[user.store()]).await? {
                        Some(a) => self.name_of(&a.row).await?,
                        None => None,
                    };
                    names.insert(user, name.clone());
                    name
                }
                Some(user) => names.get(&user).cloned().flatten(),
                None => None,
            };
            out.push(Activity { time: UnixTime(event.time.0), who, action: event.action, ip: event.ip });
        }
        Ok(out)
    }

    /// A stored enabled admin other than `user`, if there is one.
    pub(crate) async fn other_admin(&self, user: UserId) -> Result<Option<Stored<Account>>, AppError> {
        for stored in self.all_accounts().await? {
            if stored.row.disabled || stored.row.id == user {
                continue;
            }
            if self.store.profile(&from_user(stored.row.id)).await?.is_some_and(|p| p.admin) {
                return Ok(Some(stored));
            }
        }
        Ok(None)
    }

    /// The live machine devices that `user` approved, with their grants, and the environments they have grants on.
    async fn approved_machines(
        &self,
        user: UserId,
    ) -> Result<(Vec<(Stored<Device>, MachinePlan)>, Vec<(Id<Project>, Id<Env>)>), AppError> {
        let all = self.store.find_by::<Device>("user", user.store()).await?;
        let mut out = Vec::new();
        let mut flags = Vec::new();
        for device in all.into_iter().filter(|d| d.row.kind == DeviceKind::Machine && !d.row.revoked) {
            let id = from_device(device.row.id);
            let who = Principal::Device(id);
            let mut projects = Vec::new();
            for project in self.store.projects_for(&who).await? {
                let state = self.load(&project, &who).await?.state;
                let envs: Vec<Id<Env>> = state.grants().iter().filter(|g| g.device == id).map(|g| g.env).collect();
                let name = |env: &Id<Env>| state.envs().iter().find(|e| e.id == *env).map(|e| e.name.clone());
                let environments = envs.iter().filter_map(name).collect();
                flags.extend(envs.iter().map(|env| (project, *env)));
                projects.push(MachineProject { name: state.name().into(), environments });
            }
            let plan = MachinePlan { name: device.row.name.clone(), projects };
            out.push((device, plan));
        }
        Ok((out, flags))
    }

    /// Disables or enables an account, from the host. Disabling ends its sessions and tokens, revokes its user devices
    /// and marks every environment of its projects `rotation_required`, in one transaction. With `revoke_machines`, it
    /// also revokes the machine devices that the user approved and marks the environments of their grants. Enabling
    /// revokes nothing back. With `apply` false, nothing changes. `who` is the address of the account, or its old handle
    /// while it has none. A disable mails a notice to the account's address.
    pub async fn set_access(&self, who: &str, options: AccessOptions) -> Result<AccessPlan, AdminError> {
        let AccessOptions { disable, revoke_machines, apply } = options;
        let account = self.by_name(who).await?.map(|s| s.row).ok_or(AdminError::NotFound)?;
        let name = self.name_of(&account).await?.unwrap_or_default();
        let user: Id<User> = from_user(account.id);
        let changed = account.disabled != disable;
        let cuts = disable && changed;
        let devices = if cuts { self.live_user_devices(account.id).await? } else { Vec::new() };
        let mut flags = if cuts { self.rotation_flags(user).await? } else { Vec::new() };
        let creator = Some(account.id).store();
        let now = self.ctx(None).now;
        let invites = if cuts {
            let all = self.store.find_by::<Invite>("creator", creator.clone()).await?;
            all.iter().filter(|i| i.row.expires > now).count()
        } else {
            0
        };
        let member_of = if cuts { self.store.projects_for(&Principal::User(user)).await?.len() } else { 0 };
        let (machines, machine_flags) =
            if cuts { self.approved_machines(account.id).await? } else { (Vec::new(), Vec::new()) };
        let revoke_machines = revoke_machines && disable;
        if revoke_machines {
            flags.extend(machine_flags);
        }
        flags.sort_unstable();
        flags.dedup();
        let plan = AccessPlan {
            name,
            disable,
            changed,
            devices: devices.len(),
            projects: distinct_projects(&flags),
            environments: flags.len(),
            invites,
            member_of,
            machines: machines.iter().map(|(_, m)| m.clone()).collect(),
            revoke_machines,
        };
        let admin = self.store.profile(&user).await?.is_some_and(|p| p.admin);
        let guard = if cuts && admin {
            Some(self.other_admin(account.id).await?.ok_or(AdminError::LastAdmin)?.require())
        } else {
            None
        };
        if !apply || !changed {
            return Ok(plan);
        }
        let ctx = self.ctx(None);
        let mut dice = self.dice();
        let mut writes: Writes = auth_chad_session::set_disabled(&ctx, &self.store, &mut dice, user_id(&user), disable)
            .await
            .map_err(AppError::from)?
            .writes;
        let ended = machines.iter().filter(|_| revoke_machines).map(|(d, _)| d);
        for device in devices.iter().chain(ended) {
            let revoked = auth_chad_device::revoke(&ctx, &self.store, &mut dice, account.id, device.row.id).await;
            writes.extend(revoked.map_err(AppError::from)?.writes);
        }
        writes.extend(guard);
        if cuts {
            writes.push(Write::delete_where::<Invite>("creator", creator));
            writes.extend(self.notice(&ctx, &mut dice, &user, Notice::Disabled, Mail::Disabled).await?);
        }
        let envelopes: Vec<_> = devices.iter().map(|d| from_device(d.row.id)).collect();
        let batch = Batch { rotation_flags: &flags, drop_device_envelopes: &envelopes, ..Batch::auth(writes) };
        self.store.commit(batch).await?;
        if cuts {
            self.cut_leftovers(user, revoke_machines, &flags).await?;
        }
        Ok(plan)
    }

    /// The second pass of a disable: revokes the live user devices of the disabled user (and, with `revoke_machines`,
    /// the machines that the user approved) and marks the environments that are not in `marked`.
    pub async fn cut_leftovers(
        &self,
        user: Id<User>,
        revoke_machines: bool,
        marked: &[(Id<Project>, Id<Env>)],
    ) -> Result<(), AppError> {
        // An approval that commits between the reads of a disable and its commit escapes the first pass. After that
        // commit, every approval by the user fails its check of `disabled`, so one more pass finds every such device.
        let users = self.live_user_devices(user_id(&user)).await?;
        let mut flags = self.rotation_flags(user).await?;
        let machines = if revoke_machines {
            let (machines, machine_flags) = self.approved_machines(user_id(&user)).await?;
            flags.extend(machine_flags);
            machines.into_iter().map(|(d, _)| d).collect()
        } else {
            Vec::new()
        };
        flags.sort_unstable();
        flags.dedup();
        flags.retain(|f| !marked.contains(f));
        let devices: Vec<_> = users.iter().chain(&machines).collect();
        if devices.is_empty() && flags.is_empty() {
            return Ok(());
        }
        let ctx = self.ctx(None);
        let mut dice = self.dice();
        let mut writes = Vec::new();
        for device in &devices {
            writes.extend(
                auth_chad_device::revoke(&ctx, &self.store, &mut dice, user_id(&user), device.row.id).await?.writes,
            );
        }
        let envelopes: Vec<_> = users.iter().map(|d| from_device(d.row.id)).collect();
        let batch = Batch { rotation_flags: &flags, drop_device_envelopes: &envelopes, ..Batch::auth(writes) };
        Ok(self.store.commit(batch).await?)
    }
}
