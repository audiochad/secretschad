use core::future::Future;

use secrets_core::id::{Id, Project, User};
use secrets_core::log::{EntryBody, EnvStatus, ProjectState, Role, SignedEntry};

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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// Only admins create projects.
    AdminsOnly,
    Limit {
        limit: Limit,
        max: u32,
    },
    /// The account must pay first. The default never answers this.
    PaymentRequired {
        limit: Limit,
    },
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
    fn names() {
        assert_eq!(Limit::ProjectsPerAccount.as_str(), "projects_per_account");
        assert_eq!(Limit::MachinesPerProject.as_str(), "machines_per_project");
    }
}
