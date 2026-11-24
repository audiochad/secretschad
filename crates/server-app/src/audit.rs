use std::net::IpAddr;
use std::sync::Mutex;

use secrets_core::id::{Device, Env, Id, Project, Secret, User};
use secrets_core::log::{EntryBody, SignedEntry};
use secrets_core::ports::{Clock, UnixTime};
use secrets_core::record::Record;

use crate::app::App;
use crate::auth::Caller;
use crate::error::AppError;
use crate::ports::{AuditStore, Ports, Principal};

pub const AUDIT_PAGE: u32 = 100;
pub const AUDIT_BUFFER: usize = 16_384;
const DAY_SECS: u64 = 86_400;

macro_rules! actions {
    ($($name:ident => $text:literal),* $(,)?) => {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum AuditAction { $($name),* }

        impl AuditAction {
            pub const ALL: &'static [Self] = &[$(Self::$name),*];

            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$name => $text),* }
            }
        }
    };
}

actions! {
    Genesis => "genesis",
    MemberAdd => "member_add",
    MemberRole => "member_role",
    MemberRemove => "member_remove",
    MemberRekey => "member_rekey",
    EnvCreate => "env_create",
    EnvRename => "env_rename",
    EnvDelete => "env_delete",
    DeviceGrant => "device_grant",
    DeviceUngrant => "device_ungrant",
    Rotate => "rotate",
    ProjectRename => "project_rename",
    SecretWrite => "secret_write",
    SecretRead => "secret_read",
    Signup => "signup",
    Login => "login",
    Recovery => "recovery",
    RecoveryKeySet => "recovery_key_set",
    PasskeyAdd => "passkey_add",
    PasskeyRemove => "passkey_remove",
    IdentityReplace => "identity_replace",
    DeviceApprove => "device_approve",
    DeviceDeny => "device_deny",
    DeviceLogin => "device_login",
    DeviceRevoke => "device_revoke",
    InviteCreate => "invite_create",
    InviteCancel => "invite_cancel",
}

impl AuditAction {
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.as_str() == text)
    }

    const fn of(body: &EntryBody) -> (Self, Option<Id<Env>>) {
        match body {
            EntryBody::Genesis { .. } => (Self::Genesis, None),
            EntryBody::MemberAdd { .. } => (Self::MemberAdd, None),
            EntryBody::MemberRole { .. } => (Self::MemberRole, None),
            EntryBody::MemberRemove { .. } => (Self::MemberRemove, None),
            EntryBody::MemberRekey { .. } => (Self::MemberRekey, None),
            EntryBody::EnvCreate { env_id, .. } => (Self::EnvCreate, Some(*env_id)),
            EntryBody::EnvRename { env_id, .. } => (Self::EnvRename, Some(*env_id)),
            EntryBody::EnvDelete { env_id } => (Self::EnvDelete, Some(*env_id)),
            EntryBody::DeviceGrant { env_id, .. } => (Self::DeviceGrant, Some(*env_id)),
            EntryBody::DeviceUngrant { env_id, .. } => (Self::DeviceUngrant, Some(*env_id)),
            EntryBody::Rotate { env_id, .. } => (Self::Rotate, Some(*env_id)),
            EntryBody::ProjectRename { .. } => (Self::ProjectRename, None),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Actor {
    pub principal: Principal,
    pub device: Option<Id<Device>>,
    pub ip: Option<IpAddr>,
}

impl From<&Principal> for Actor {
    fn from(p: &Principal) -> Self {
        let device = match p {
            Principal::User(_) => None,
            Principal::Device(d) => Some(*d),
        };
        Self { principal: *p, device, ip: None }
    }
}

impl From<&Caller> for Actor {
    fn from(c: &Caller) -> Self {
        Self { principal: c.principal, device: c.device, ip: c.ip }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuditEvent {
    pub time: UnixTime,
    pub actor: Option<Principal>,
    pub device: Option<Id<Device>>,
    pub ip: Option<IpAddr>,
    pub action: AuditAction,
    pub project: Option<Id<Project>>,
    pub env: Option<Id<Env>>,
    pub secret: Option<Id<Secret>>,
    pub number: Option<u64>,
    pub target: Option<Id<Device>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuditScope {
    Project(Id<Project>),
    Account(Id<User>),
}

impl Actor {
    pub(crate) const fn user(user: Id<User>, ip: Option<IpAddr>) -> Self {
        Self { principal: Principal::User(user), device: None, ip }
    }

    pub(crate) const fn account(&self, time: UnixTime, action: AuditAction) -> AuditEvent {
        AuditEvent {
            time,
            actor: Some(self.principal),
            device: self.device,
            ip: self.ip,
            action,
            project: None,
            env: None,
            secret: None,
            number: None,
            target: None,
        }
    }

    const fn event(&self, time: UnixTime, action: AuditAction, project: &Id<Project>) -> AuditEvent {
        AuditEvent { project: Some(*project), ..self.account(time, action) }
    }

    pub(crate) fn changed(&self, time: UnixTime, project: &Id<Project>, entries: &[SignedEntry]) -> Vec<AuditEvent> {
        let row = |e: &SignedEntry| {
            let (action, env) = AuditAction::of(&e.entry.body);
            AuditEvent { env, number: Some(e.entry.seq), ..self.event(time, action, project) }
        };
        entries.iter().map(row).collect()
    }

    pub(crate) fn wrote(&self, time: UnixTime, project: &Id<Project>, records: &[Record]) -> Vec<AuditEvent> {
        let row = |r: &Record| AuditEvent {
            env: Some(r.body.env_id),
            secret: Some(r.body.secret_id),
            number: Some(r.body.version),
            ..self.event(time, AuditAction::SecretWrite, project)
        };
        records.iter().map(row).collect()
    }

    pub(crate) const fn read(
        &self,
        time: UnixTime,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: Option<&Id<Secret>>,
    ) -> AuditEvent {
        AuditEvent { env: Some(*env), secret: secret.copied(), ..self.event(time, AuditAction::SecretRead, project) }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuditFull;

pub trait AuditBuffer: Send + Sync {
    fn push(&self, event: AuditEvent) -> Result<(), AuditFull>;

    fn take(&self) -> Vec<AuditEvent>;

    fn restore(&self, events: Vec<AuditEvent>);
}

#[derive(Debug)]
pub struct MemoryAuditBuffer {
    capacity: usize,
    events: Mutex<Vec<AuditEvent>>,
}

impl MemoryAuditBuffer {
    pub const fn new(capacity: usize) -> Self {
        Self { capacity, events: Mutex::new(Vec::new()) }
    }
}

impl Default for MemoryAuditBuffer {
    fn default() -> Self {
        Self::new(AUDIT_BUFFER)
    }
}

impl AuditBuffer for MemoryAuditBuffer {
    fn push(&self, event: AuditEvent) -> Result<(), AuditFull> {
        let mut events = self.events.lock().map_err(|_| AuditFull)?;
        if events.len() >= self.capacity {
            return Err(AuditFull);
        }
        events.push(event);
        Ok(())
    }

    fn take(&self) -> Vec<AuditEvent> {
        self.events.lock().map_or_else(|_| Vec::new(), |mut e| core::mem::take(&mut *e))
    }

    fn restore(&self, mut events: Vec<AuditEvent>) {
        if let Ok(mut now) = self.events.lock() {
            events.append(&mut now);
            *now = events;
        }
    }
}

impl<P: Ports> App<P> {
    pub(crate) fn record_read(
        &self,
        actor: &Actor,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: Option<&Id<Secret>>,
    ) -> Result<(), AppError> {
        self.audit.push(actor.read(self.clock.now(), project, env, secret)).map_err(|AuditFull| AppError::Backend)
    }

    pub async fn flush_audit(&self) -> Result<(), AppError> {
        let events = self.audit.take();
        if events.is_empty() {
            return Ok(());
        }
        let stored = self.store.append_audit(&events).await;
        if stored.is_err() {
            self.audit.restore(events);
        }
        Ok(stored?)
    }

    pub async fn prune_audit(&self, days: u32, ip_days: u32) -> Result<(), AppError> {
        let before = |days: u32| UnixTime(self.clock.now().0.saturating_sub(u64::from(days) * DAY_SECS));
        Ok(self.store.prune_audit(before(days), before(ip_days)).await?)
    }

    pub async fn audit_page(
        &self,
        caller: &Caller,
        project: &Id<Project>,
        before: Option<u64>,
    ) -> Result<Vec<(u64, AuditEvent)>, AppError> {
        self.require_owner(caller, project).await?;
        Ok(self.store.audit(AuditScope::Project(*project), before, AUDIT_PAGE).await?)
    }

    pub async fn account_audit_page(
        &self,
        caller: &Caller,
        before: Option<u64>,
    ) -> Result<Vec<(u64, AuditEvent)>, AppError> {
        let user = Self::caller_user(caller)?;
        Ok(self.store.audit(AuditScope::Account(user), before, AUDIT_PAGE).await?)
    }

    pub(crate) fn account_event(&self, actor: &Actor, action: AuditAction) -> AuditEvent {
        actor.account(self.clock.now(), action)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn event(n: u64) -> AuditEvent {
        let actor = Actor::from(&Principal::Device(Id::from_bytes([1; 16])));
        actor.read(UnixTime(n), &Id::from_bytes([2; 16]), &Id::from_bytes([3; 16]), None)
    }

    #[test]
    fn action_names_are_unique_and_round_trip() {
        for (i, a) in AuditAction::ALL.iter().enumerate() {
            assert_eq!(AuditAction::parse(a.as_str()), Some(*a));
            assert!(AuditAction::ALL.iter().skip(i + 1).all(|b| b.as_str() != a.as_str()));
        }
        assert_eq!(AuditAction::parse("logout"), None);
    }

    #[test]
    fn the_buffer_is_bounded_and_keeps_order_after_a_failed_flush() {
        let b = MemoryAuditBuffer::new(2);
        b.push(event(1)).unwrap();
        b.push(event(2)).unwrap();
        assert_eq!(b.push(event(3)), Err(AuditFull));
        let taken = b.take();
        assert_eq!(b.take(), vec![]);
        b.push(event(3)).unwrap();
        b.restore(taken);
        assert_eq!(b.push(event(4)), Err(AuditFull));
        assert_eq!(b.take(), vec![event(1), event(2), event(3)]);
    }
}
