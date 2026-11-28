mod accounts;
mod admin;
mod app;
mod audit;
mod auth;
mod devices;
pub mod email;
mod entitlements;
mod error;
mod identity;
pub mod mail;
pub mod policy;
pub mod ports;

pub use accounts::{NewIdentity, ProjectRekey, UserRecord, valid_handle, valid_names};
pub use admin::{
    AccessOptions, AccessPlan, Activity, AdminError, MachinePlan, MachineProject, MailStatus, UserSummary,
};
pub use app::{App, LIMITS, NAMESPACE, Settings, SettingsError};
pub use audit::{AUDIT_BUFFER, AUDIT_PAGE, Actor, AuditAction, AuditBuffer, AuditEvent, AuditFull, MemoryAuditBuffer};
pub use auth::Caller;
pub use devices::{Approval, DeviceData, MAX_SCOPE_ENVS, MeKeys, device_keys, device_kind, parse_scope, valid_request};
pub use entitlements::{
    Ask, CreateProjects, Entitlements, Limit, Limits, Refusal, check, first_owner, grown, is_owner, new_owners, usage,
};
pub use error::AppError;
pub use identity::{
    CODE_MINUTES, CODES_PER_DAY, EmailChange, LOOKUPS_PER_MINUTE, NewInvite, WRONG_CODES_PER_DAY, makes_admin,
};
pub use mail::{Brand, Colors, Mail, MailSettings, MemoryMail, Message, Notice, Notices};
pub use ports::{
    AccessChange, AuditStore, AuthStore, Batch, Commit, Conflict, DeviceOwner, DeviceRecord, EnvAccess, Health,
    KeyStore, MailError, MailTransport, Ports, Principal, Profile, ProfileStore, ProjectStore, Random, Scope, Store,
    StoreError, Wrap,
};

#[cfg(doctest)]
#[doc = include_str!("../../../docs/wiki/concepts.md")]
pub mod wiki_concepts {}
#[cfg(doctest)]
#[doc = include_str!("../../../docs/wiki/flows.md")]
pub mod wiki_flows {}
#[cfg(doctest)]
#[doc = include_str!("../../../docs/wiki/interfaces.md")]
pub mod wiki_interfaces {}
