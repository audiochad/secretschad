use std::collections::BTreeMap;

use auth_chad_core::row::{Field, Row};
use auth_chad_core::rows::{Device, DeviceKind, Event, User as Account};
use auth_chad_core::store::{Query, Stored};
use auth_chad_core::{Reader, Tenant, UserId, Writes};
use secrets_core::id::{Env, Id, Project, User};
use secrets_core::ports::UnixTime;

use crate::app::App;
use crate::auth::{from_device, from_user, user_id};
use crate::error::AppError;
use crate::ports::{Batch, Ports, Principal, ProfileStore, ProjectStore};

const PAGE: u32 = 500;

/// An account as the host's admin commands show it. It names no project.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UserSummary {
    pub handle: String,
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
    pub handle: String,
    pub disable: bool,
    /// False when the account is in that state already: nothing changes.
    pub changed: bool,
    pub devices: usize,
    pub projects: usize,
    pub environments: usize,
}

/// One account event of the instance.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Activity {
    pub time: UnixTime,
    pub handle: Option<String>,
    pub action: String,
    pub ip: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum AdminError {
    #[error("no account with this handle")]
    NotFound,
    #[error("this is the last enabled admin: give another account the admin flag first")]
    LastAdmin,
    #[error("{0}")]
    App(#[from] AppError),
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

    async fn last_seen(&self, user: UserId) -> Result<Option<UnixTime>, AppError> {
        let query =
            Query { table: Event::TABLE, column: "user", value: user.store(), descending: true, after: None, limit: 1 };
        Ok(self.store.find::<Event>(query).await?.first().map(|e| UnixTime(e.row.time.0)))
    }

    /// Every account, by handle.
    pub async fn users(&self) -> Result<Vec<UserSummary>, AppError> {
        let mut out = Vec::new();
        for stored in self.all_accounts().await? {
            let account = stored.row;
            let id = from_user(account.id);
            let profile = self.store.profile(&id).await?;
            out.push(UserSummary {
                handle: account.identifier.unwrap_or_default(),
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
        let mut handles: BTreeMap<UserId, Option<String>> = BTreeMap::new();
        let mut out = Vec::new();
        for event in self.store.find::<Event>(query).await? {
            let event = event.row;
            let handle = match event.user {
                Some(user) if !handles.contains_key(&user) => {
                    let found = self.store.get::<Account>(&[user.store()]).await?;
                    let handle = found.and_then(|a| a.row.identifier);
                    handles.insert(user, handle.clone());
                    handle
                }
                Some(user) => handles.get(&user).cloned().flatten(),
                None => None,
            };
            out.push(Activity { time: UnixTime(event.time.0), handle, action: event.action, ip: event.ip });
        }
        Ok(out)
    }

    /// A stored enabled admin other than `user`, if there is one.
    async fn other_admin(&self, user: UserId) -> Result<Option<Stored<Account>>, AppError> {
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

    /// Disables or enables an account, from the host. Disabling ends its sessions and tokens, revokes its user devices
    /// and marks every environment of its projects `rotation_required`, in one transaction. Enabling revokes nothing
    /// back. With `apply` false, nothing changes.
    pub async fn set_access(&self, handle: &str, disable: bool, apply: bool) -> Result<AccessPlan, AdminError> {
        let found = self.store.find_by::<Account>("identifier", String::from(handle).store()).await?;
        let account = found.into_iter().next().map(|s| s.row).ok_or(AdminError::NotFound)?;
        let user: Id<User> = from_user(account.id);
        let changed = account.disabled != disable;
        let cuts = disable && changed;
        let devices = if cuts { self.live_user_devices(account.id).await? } else { Vec::new() };
        let flags = if cuts { self.rotation_flags(user).await? } else { Vec::new() };
        let plan = AccessPlan {
            handle: handle.into(),
            disable,
            changed,
            devices: devices.len(),
            projects: distinct_projects(&flags),
            environments: flags.len(),
        };
        let admin = self.store.profile(&user).await.map_err(AppError::from)?.is_some_and(|p| p.admin);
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
        for device in &devices {
            let revoked = auth_chad_device::revoke(&ctx, &self.store, &mut dice, account.id, device.row.id).await;
            writes.extend(revoked.map_err(AppError::from)?.writes);
        }
        writes.extend(guard);
        let envelopes: Vec<_> = devices.iter().map(|d| from_device(d.row.id)).collect();
        let batch = Batch { rotation_flags: &flags, drop_device_envelopes: &envelopes, ..Batch::auth(writes) };
        self.store.commit(batch).await.map_err(AppError::from)?;
        Ok(plan)
    }
}
