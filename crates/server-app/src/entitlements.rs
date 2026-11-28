use core::future::Future;
use std::borrow::Cow;

use secrets_core::id::{Id, Project, User};
use secrets_core::log::{EntryBody, EnvStatus, ProjectState, Role, SignedEntry};
use secrets_core::refusal;

/// A number that the server counts and an operator can limit.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Limit {
    /// The projects that the account owns.
    ProjectsPerAccount,
    /// The environments of a project that are not deleted.
    EnvsPerProject,
    MembersPerProject,
    /// The machine devices with a grant in a project.
    MachinesPerProject,
}

impl Limit {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProjectsPerAccount => "projects_per_account",
            Self::EnvsPerProject => "envs_per_project",
            Self::MembersPerProject => "members_per_project",
            Self::MachinesPerProject => "machines_per_project",
        }
    }
}

/// Who may create projects.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum CreateProjects {
    #[default]
    Everyone,
    Admins,
}

/// The limits of one account. A maximum of 0 is no limit. The default limits nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Limits {
    pub create_projects: CreateProjects,
    pub projects_per_account: u32,
    pub envs_per_project: u32,
    pub members_per_project: u32,
    pub machines_per_project: u32,
}

impl Limits {
    pub const fn max(&self, limit: Limit) -> u32 {
        match limit {
            Limit::ProjectsPerAccount => self.projects_per_account,
            Limit::EnvsPerProject => self.envs_per_project,
            Limit::MembersPerProject => self.members_per_project,
            Limit::MachinesPerProject => self.machines_per_project,
        }
    }

    pub const fn may_create_projects(&self, admin: bool) -> bool {
        admin || matches!(self.create_projects, CreateProjects::Everyone)
    }
}

/// A change that makes a counted number grow: `before` is the count now, `after` the count with the change.
///
/// For [`Limit::ProjectsPerAccount`], `account` is the account that owns one more project: the creator of a new
/// project (`creates`), or a user who becomes an owner of an existing one. For the limits of a project, `account` is
/// the project's first current owner (of the current owners, the one who became an owner first in the log). `admin`
/// is the admin flag of `account`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ask<'a> {
    pub account: &'a Id<User>,
    pub admin: bool,
    pub project: &'a Id<Project>,
    pub limit: Limit,
    pub before: u32,
    pub after: u32,
    /// The change creates the project.
    pub creates: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// Only admins create projects.
    AdminsOnly,
    Limit {
        limit: Limit,
        max: u32,
    },
    /// A refusal of an operator's own rules. The default never answers this.
    Denied(Denial),
}

/// The HTTP status of a [`Denial`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DenyStatus {
    /// 403.
    Forbidden,
    /// 402.
    PaymentRequired,
    /// 429.
    TooManyRequests,
}

impl DenyStatus {
    pub const fn code(self) -> u16 {
        match self {
            Self::Forbidden => 403,
            Self::PaymentRequired => 402,
            Self::TooManyRequests => 429,
        }
    }
}

/// A refusal with a status, a code and an optional message for the person. Only valid values construct one. The code
/// is a name in the operator's code, so the account API can answer it too.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Denial {
    status: DenyStatus,
    code: &'static str,
    message: Option<Cow<'static, str>>,
    limit: Option<Limit>,
}

impl Denial {
    /// `None` unless `code` passes [`refusal::code_ok`] and `message`, if given, passes [`refusal::message_ok`].
    pub fn new(
        status: DenyStatus,
        code: &'static str,
        message: Option<Cow<'static, str>>,
        limit: Option<Limit>,
    ) -> Option<Self> {
        let valid = refusal::code_ok(code) && message.as_deref().is_none_or(refusal::message_ok);
        valid.then_some(Self { status, code, message, limit })
    }

    pub const fn status(&self) -> DenyStatus {
        self.status
    }

    pub const fn code(&self) -> &'static str {
        self.code
    }

    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    pub const fn limit(&self) -> Option<Limit> {
        self.limit
    }
}

/// The answer of the default limits.
pub fn check(limits: &Limits, ask: &Ask<'_>) -> Result<(), Refusal> {
    if ask.creates && !limits.may_create_projects(ask.admin) {
        return Err(Refusal::AdminsOnly);
    }
    let max = limits.max(ask.limit);
    if max != 0 && ask.after > max { Err(Refusal::Limit { limit: ask.limit, max }) } else { Ok(()) }
}

/// What an account may create. The server asks before every change that makes a counted number grow, and commits the
/// change only if the count is still the same.
pub trait Entitlements: Send + Sync {
    fn limits(&self, account: &Id<User>, admin: bool) -> impl Future<Output = Limits> + Send;

    fn check(&self, ask: &Ask<'_>) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { check(&self.limits(ask.account, ask.admin).await, ask) }
    }
}

/// The same limits for every account: the `[limits]` of the configuration.
impl Entitlements for Limits {
    fn limits(&self, _: &Id<User>, _: bool) -> impl Future<Output = Limits> + Send {
        core::future::ready(*self)
    }
}

/// Of the current owners in `state`, the one who became an owner first in the log.
pub fn first_owner<'a>(log: impl IntoIterator<Item = &'a SignedEntry>, state: &ProjectState) -> Option<Id<User>> {
    let mut since: Vec<Id<User>> = Vec::new();
    for e in log {
        let made = match &e.entry.body {
            EntryBody::Genesis { user_id, .. }
            | EntryBody::MemberAdd { user_id, role: Role::Owner, .. }
            | EntryBody::MemberRole { user_id, role: Role::Owner } => Some(*user_id),
            _ => None,
        };
        if let Some(user) = made {
            since.retain(|u| *u != user);
            since.push(user);
        }
    }
    since.into_iter().find(|u| is_owner(state, u))
}

pub fn is_owner(state: &ProjectState, user: &Id<User>) -> bool {
    state.member(user).is_some_and(|m| m.role == Role::Owner)
}

/// The users who are owners in `after` and were not in `before`.
pub fn new_owners(before: &ProjectState, after: &ProjectState) -> Vec<Id<User>> {
    after.members().iter().map(|m| m.user).filter(|u| is_owner(after, u) && !is_owner(before, u)).collect()
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The counted numbers of a project.
pub fn usage(state: &ProjectState) -> [(Limit, u32); 3] {
    let envs = state.envs().iter().filter(|e| e.status != EnvStatus::Deleted).count();
    let mut machines: Vec<_> = state.grants().iter().map(|g| g.device).collect();
    machines.sort_unstable();
    machines.dedup();
    [
        (Limit::EnvsPerProject, count(envs)),
        (Limit::MembersPerProject, count(state.members().len())),
        (Limit::MachinesPerProject, count(machines.len())),
    ]
}

/// The numbers that grow from `before` to `after`, with both counts.
pub fn grown(before: Option<&ProjectState>, after: &ProjectState) -> Vec<(Limit, u32, u32)> {
    let old = before.map_or([0; 3], |b| usage(b).map(|(_, n)| n));
    usage(after).into_iter().zip(old).map(|((limit, now), was)| (limit, was, now)).filter(|c| c.2 > c.1).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: Id<User> = Id::from_bytes([1; 16]);
    const PROJECT: Id<Project> = Id::from_bytes([2; 16]);

    fn ask(limit: Limit, admin: bool, after: u32) -> Ask<'static> {
        let creates = limit == Limit::ProjectsPerAccount;
        Ask { account: &ACCOUNT, admin, project: &PROJECT, limit, before: after.saturating_sub(1), after, creates }
    }

    #[test]
    fn default_allows_everything() {
        let limits = Limits::default();
        for limit in
            [Limit::ProjectsPerAccount, Limit::EnvsPerProject, Limit::MembersPerProject, Limit::MachinesPerProject]
        {
            assert_eq!(check(&limits, &ask(limit, false, u32::MAX)), Ok(()));
        }
    }

    #[test]
    fn each_limit_is_a_maximum() {
        let limits = Limits {
            projects_per_account: 1,
            envs_per_project: 2,
            members_per_project: 3,
            machines_per_project: 4,
            ..Limits::default()
        };
        for (limit, max) in [
            (Limit::ProjectsPerAccount, 1),
            (Limit::EnvsPerProject, 2),
            (Limit::MembersPerProject, 3),
            (Limit::MachinesPerProject, 4),
        ] {
            assert_eq!(check(&limits, &ask(limit, true, max)), Ok(()));
            assert_eq!(check(&limits, &ask(limit, true, max + 1)), Err(Refusal::Limit { limit, max }));
        }
    }

    #[test]
    fn admins_only_concerns_projects() {
        let limits = Limits { create_projects: CreateProjects::Admins, ..Limits::default() };
        assert_eq!(check(&limits, &ask(Limit::ProjectsPerAccount, false, 1)), Err(Refusal::AdminsOnly));
        assert_eq!(check(&limits, &ask(Limit::ProjectsPerAccount, true, 1)), Ok(()));
        assert_eq!(check(&limits, &ask(Limit::EnvsPerProject, false, 9)), Ok(()));
        let new_owner = Ask { creates: false, ..ask(Limit::ProjectsPerAccount, false, 1) };
        assert_eq!(check(&limits, &new_owner), Ok(()), "a new owner creates nothing");
        assert!(!limits.may_create_projects(false) && limits.may_create_projects(true));
    }

    #[test]
    fn a_denial_needs_a_valid_code_and_message() {
        let told = Denial::new(DenyStatus::Forbidden, "frozen", Some("Changes resume at noon.".into()), None);
        let d = told.unwrap();
        assert_eq!(
            (d.status(), d.code(), d.message(), d.limit()),
            (DenyStatus::Forbidden, "frozen", Some("Changes resume at noon."), None)
        );
        let d = Denial::new(DenyStatus::PaymentRequired, "new_account", None, Some(Limit::ProjectsPerAccount)).unwrap();
        assert_eq!((d.status().code(), d.message(), d.limit()), (402, None, Some(Limit::ProjectsPerAccount)));
        assert_eq!(DenyStatus::Forbidden.code(), 403);
        assert_eq!(DenyStatus::TooManyRequests.code(), 429);
        for code in ["", "Frozen", "a-b", "a b", "x\n"] {
            assert_eq!(Denial::new(DenyStatus::Forbidden, code, None, None), None, "{code:?}");
        }
        let long = "a".repeat(49);
        assert_eq!(Denial::new(DenyStatus::Forbidden, long.leak(), None, None), None);
        for message in ["", " lead", "line\nbreak", "\u{1b}[2J", &"x".repeat(201)] {
            let message = Some(Cow::Owned(message.to_owned()));
            assert_eq!(Denial::new(DenyStatus::TooManyRequests, "frozen", message, None), None);
        }
    }

    proptest::proptest! {
        #[test]
        fn the_default_never_denies(
            admins in proptest::bool::ANY,
            admin in proptest::bool::ANY,
            maxes in proptest::array::uniform4(0u32..4),
            limit in 0usize..4,
            after in 0u32..6,
        ) {
            let limits = Limits {
                create_projects: if admins { CreateProjects::Admins } else { CreateProjects::Everyone },
                projects_per_account: maxes[0],
                envs_per_project: maxes[1],
                members_per_project: maxes[2],
                machines_per_project: maxes[3],
            };
            let all = [Limit::ProjectsPerAccount, Limit::EnvsPerProject, Limit::MembersPerProject, Limit::MachinesPerProject];
            let answer = check(&limits, &ask(all[limit % 4], admin, after));
            proptest::prop_assert!(!matches!(answer, Err(Refusal::Denied(_))));
        }
    }

    #[test]
    fn names() {
        assert_eq!(Limit::ProjectsPerAccount.as_str(), "projects_per_account");
        assert_eq!(Limit::MachinesPerProject.as_str(), "machines_per_project");
    }
}
