mod accounts;
mod admin;
mod app;
mod audit;
mod auth;
mod deletion;
mod devices;
mod entitlements;
mod error;
mod identity;
pub mod mail;
pub mod policy;
pub mod ports;
mod signup;
mod suites;

pub use accounts::{NewIdentity, ProjectRekey, UserRecord, valid_handle, valid_names};
pub use admin::{
    AccessOptions, AccessPlan, Activity, AdminError, MachinePlan, MachineProject, MailStatus, UserSummary,
};
pub use app::{App, LIMITS, NAMESPACE, PolicySettings, Settings, SettingsError, policy};
pub use audit::{AUDIT_BUFFER, AUDIT_PAGE, Actor, AuditAction, AuditBuffer, AuditEvent, AuditFull, MemoryAuditBuffer};
pub use auth::Caller;
pub use auth_chad_core::email;
pub use auth_chad_core::shared::{address_bucket, ip_bucket};
pub use auth_chad_email::{ADDRESS_CODES_PER_DAY, CODE_MINUTES, CODES_PER_DAY, WRONG_CODES_PER_DAY};
pub use deletion::{DELETE_FRESH, DeletePlan, Deleted, ProjectLeave};
pub use devices::{Approval, DeviceData, MAX_SCOPE_ENVS, MeKeys, device_keys, device_kind, parse_scope, valid_request};
pub use entitlements::{
    Ask, CreateProjects, Denial, DenyStatus, Entitlements, Limit, Limits, Refusal, check, first_owner, grown, is_owner,
    new_owners, usage,
};
pub use error::AppError;
pub use identity::{EmailChange, LOOKUPS_PER_MINUTE, NewInvite, is_open_invite, makes_admin, open_invite_data};
pub use mail::{Brand, Colors, Mail, MailSettings, MemoryMail, Message, Notice, Notices};
pub use ports::{
    AccessChange, AuditStore, AuthStore, Batch, Commit, Conflict, DeviceOwner, DeviceRecord, EnvAccess, Health,
    KeyStore, MailError, MailTransport, Ports, Principal, Profile, ProfileStore, ProjectStore, Random, Scope, Store,
    StoreError, Wrap, WrapSlot,
};
pub use signup::{
    MAX_DOMAINS, MAX_PER_HOUR, SIGNUP_INVITE_MINUTES, SignupMode, SignupSettings, domain_allowed, valid_domain,
};
pub use suites::{Forgotten, SuiteStatus};

#[cfg(doctest)]
#[doc = include_str!("../../../docs/wiki/concepts.md")]
pub mod wiki_concepts {}
#[cfg(doctest)]
#[doc = include_str!("../../../docs/wiki/flows.md")]
pub mod wiki_flows {}
#[cfg(doctest)]
#[doc = include_str!("../../../docs/wiki/interfaces.md")]
pub mod wiki_interfaces {}
