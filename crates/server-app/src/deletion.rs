//! A person deletes their own account: after a fresh passkey check, with the typed address, and with a signed leave
//! of every project. The only owner of a project must give it another owner first.

use auth_chad_core::row::Field;
use auth_chad_core::rows::{
    ApiKey, AuthCode, Device, DeviceKind, DeviceRequest, Envelope, Event, ExternalIdentity, Grant, Invite, Passkey,
    Recovery, RecoveryKey, RequestState, Session, Token, User as Account,
};
use auth_chad_core::{Code, Reader, Stored, Write};
use secrets_core::id::{Device as DeviceKindId, Id, Project};
use secrets_core::log::{EntryBody, Role, SignedEntry};

use crate::app::{App, Change};
use crate::auth::{Caller, from_device, from_user};
use crate::devices::parse_scope;
use crate::error::AppError;
use crate::ports::{Batch, Commit, Conflict, Ports, Principal, ProfileStore, ProjectStore, Scope};

/// How recent the passkey check of a deletion must be, in seconds.
pub const DELETE_FRESH: u64 = 900;

/// The projects of an account, for its deletion.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct DeletePlan {
    /// The projects where the account is the only owner, with their names: they block the deletion.
    pub sole_owner: Vec<(Id<Project>, String)>,
    /// Every project of the account: the deletion leaves each one.
    pub projects: Vec<Id<Project>>,
}

/// The signed entry that leaves one project.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProjectLeave {
    pub project: Id<Project>,
    pub entries: Vec<SignedEntry>,
}

/// Is `confirm` the account's identifier, as the person typed it?
pub fn confirmed(identifier: Option<&str>, confirm: &str) -> bool {
    identifier.is_some_and(|i| i == confirm.trim().trim_start_matches('@').to_ascii_lowercase())
}

/// Is this change exactly a leave of `user`: one `member_remove` of the user, without rotations or devices?
fn is_leave(entries: &[SignedEntry], user: &Id<secrets_core::id::User>) -> bool {
    matches!(entries, [e] if matches!(&e.entry.body, EntryBody::MemberRemove { user_id, devices, rotations }
        if user_id == user && devices.is_empty() && rotations.is_empty()))
}

impl<P: Ports> App<P> {
    /// Deletes a project: its log, wraps, records, access rows, rotation marks, audit rows and the machine grants of its
    /// log, and the pending device requests that name it, in one transaction. Owners only, with a passkey used in the
    /// last 15 minutes and the project's name typed. An entry appended since the read refuses the commit.
    pub async fn delete_project(&self, caller: &Caller, project: &Id<Project>, confirm: &str) -> Result<(), AppError> {
        let id = caller.who.in_person()?;
        let user = from_user(id);
        let now = self.ctx(None).now;
        caller.who.fresh::<DELETE_FRESH>(now).map_err(|_| AppError::Auth(Code::StepUp))?;
        let state = self.load(project, &Principal::User(user)).await?.state;
        if !crate::entitlements::is_owner(&state, &user) {
            return Err(AppError::Forbidden);
        }
        if confirm.trim() != state.name() {
            return Err(AppError::Unconfirmed);
        }
        let pending = self.store.find_by::<DeviceRequest>("state", RequestState::Pending.store()).await?;
        let names = |r: &DeviceRequest| matches!(parse_scope(&r.scope), Some(Scope::Machine { project: p, .. }) if p == *project);
        let mut writes: Vec<Write> = pending.into_iter().filter(|r| names(&r.row)).map(|r| r.delete()).collect();
        let target = project.encode().as_str().to_owned();
        let mut event = self.ctx(None).event(&mut self.dice(), Some(id), "project_delete");
        event.target = Some(target);
        writes.push(Write::insert(event));
        let batch = Batch { delete_project: Some((project, state.head().seq)), ..Batch::auth(writes) };
        Ok(self.store.commit(batch).await?)
    }

    /// The projects of the caller, and those where the caller is the only owner.
    pub async fn delete_plan(&self, caller: &Caller) -> Result<DeletePlan, AppError> {
        let user = from_user(caller.who.in_person()?);
        let who = Principal::User(user);
        let mut plan = DeletePlan { projects: self.store.projects_for(&who).await?, ..DeletePlan::default() };
        plan.projects.sort_unstable();
        for project in &plan.projects {
            let state = self.load(project, &who).await?.state;
            let owners = state.members().iter().filter(|m| m.role == Role::Owner).count();
            if owners == 1 && crate::entitlements::is_owner(&state, &user) {
                plan.sole_owner.push((*project, state.name().into()));
            }
        }
        Ok(plan)
    }

    /// Deletes the caller's account: its sessions, tokens, user devices, passkeys, recovery key, envelopes, events,
    /// open invites and profile, and leaves every project in the same transaction. The address is free afterwards.
    pub async fn delete_account(
        &self,
        caller: &Caller,
        confirm: &str,
        leaves: &[ProjectLeave],
    ) -> Result<(), AppError> {
        let id = caller.who.in_person()?;
        let user = from_user(id);
        caller.who.fresh::<DELETE_FRESH>(self.ctx(None).now).map_err(|_| AppError::Auth(Code::StepUp))?;
        let stored = self.store.get::<Account>(&[id.store()]).await?.ok_or(AppError::NotFound)?;
        if !confirmed(stored.row.identifier.as_deref(), confirm) {
            return Err(AppError::Unconfirmed);
        }
        let admin = self.store.profile(&user).await?.is_some_and(|p| p.admin);
        let other_admin =
            if admin { Some(self.other_admin(id).await?.ok_or(AppError::LastAdmin)?.require()) } else { None };
        let plan = self.delete_plan(caller).await?;
        if !plan.sole_owner.is_empty() {
            return Err(AppError::SoleOwner);
        }
        let mut given: Vec<Id<Project>> = leaves.iter().map(|l| l.project).collect();
        given.sort_unstable();
        if given != plan.projects {
            return Err(AppError::Conflict(Conflict::Projects));
        }
        let actor = caller.into();
        let mut prepared = Vec::with_capacity(leaves.len());
        for leave in leaves {
            if !is_leave(&leave.entries, &user) {
                return Err(AppError::Invalid(secrets_core::Error::Integrity));
            }
            let change = Change { project: &leave.project, entries: &leave.entries, wraps: &[], records: &[] };
            prepared.push((self.prepare(&actor, None, change, &[]).await?, change));
        }
        let commits: Vec<Commit<'_>> = prepared.iter().map(|(p, change)| p.commit(*change)).collect();
        let devices = self.store.find_by::<Device>("user", id.store()).await?;
        let (mine, machines): (Vec<_>, Vec<_>) = devices.into_iter().partition(|d| d.row.kind == DeviceKind::User);
        let envelopes: Vec<Id<DeviceKindId>> = mine.iter().map(|d| from_device(d.row.id)).collect();
        let mut writes: Vec<Write> = machines.iter().map(Stored::require).chain(other_admin).collect();
        for d in mine {
            writes.push(Write::delete_where::<Token>("device", d.row.id.store()));
            writes.push(d.delete());
        }
        writes.push(Write::delete_where::<Token>("user", Some(id).store()));
        writes.push(Write::delete_where::<Session>("user", id.store()));
        writes.push(Write::delete_where::<Passkey>("user", id.store()));
        writes.push(Write::delete_where::<Envelope>("user", id.store()));
        writes.push(Write::delete_where::<Recovery>("user", id.store()));
        writes.push(Write::delete_where::<Grant>("user", id.store()));
        writes.push(Write::delete_where::<ApiKey>("user", id.store()));
        writes.push(Write::delete_where::<AuthCode>("user", Some(id).store()));
        writes.push(Write::delete_where::<ExternalIdentity>("user", id.store()));
        writes.push(Write::delete_where::<Invite>("creator", Some(id).store()));
        writes.push(Write::delete_where::<Event>("user", Some(id).store()));
        if let Some(key) = self.store.get::<RecoveryKey>(&[id.store()]).await? {
            writes.push(key.delete());
        }
        writes.push(stored.delete());
        let ctx = self.ctx(None);
        writes.push(Write::insert(ctx.event(&mut self.dice(), Some(id), "account_delete")));
        let batch = Batch {
            projects: &commits,
            delete_profile: Some(&user),
            drop_device_envelopes: &envelopes,
            ..Batch::auth(writes)
        };
        Ok(self.store.commit(batch).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_typed_address_ignores_case_and_spaces() {
        assert!(confirmed(Some("alice@example.com"), " Alice@Example.COM "));
        assert!(confirmed(Some("alice"), "@alice"), "an account from before addresses types its handle");
        assert!(!confirmed(Some("alice@example.com"), "bob@example.com"));
        assert!(!confirmed(None, ""));
    }
}
