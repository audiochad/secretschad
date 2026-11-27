use secrets_core::id::{Env, Id, Project};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Secrets,
    People,
    Machines,
    Audit,
    Log,
    Settings,
}

impl Tab {
    pub const ALL: [Self; 6] = [Self::Secrets, Self::People, Self::Machines, Self::Audit, Self::Log, Self::Settings];

    pub const fn path(self) -> &'static str {
        match self {
            Self::Secrets => "secrets",
            Self::People => "people",
            Self::Machines => "machines",
            Self::Audit => "audit",
            Self::Log => "log",
            Self::Settings => "settings",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::Secrets => "Secrets",
            Self::People => "People",
            Self::Machines => "Machines",
            Self::Audit => "Audit",
            Self::Log => "Log",
            Self::Settings => "Settings",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Projects,
    Project(Id<Project>),
    Account,
}

impl Route {
    pub const fn screen(self) -> Screen {
        match self {
            Self::Projects => Screen::Projects,
            Self::Project(id, _) => Screen::Project(id),
            Self::Account => Screen::Account,
        }
    }

    pub const fn tab(self) -> Tab {
        match self {
            Self::Project(_, tab) => tab,
            Self::Projects | Self::Account => Tab::Secrets,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Projects,
    Project(Id<Project>, Tab),
    Account,
}

pub fn parse(hash: &str) -> Route {
    let hash = hash.split('?').next().unwrap_or_default();
    let mut parts = hash.trim_start_matches('#').split('/').filter(|p| !p.is_empty());
    match (parts.next(), parts.next(), parts.next()) {
        (Some("account"), _, _) => Route::Account,
        (Some("p"), Some(id), tab) => Id::parse(id).map_or(Route::Projects, |id| {
            let tab = Tab::ALL.into_iter().find(|t| Some(t.path()) == tab).unwrap_or(Tab::Secrets);
            Route::Project(id, tab)
        }),
        _ => Route::Projects,
    }
}

pub fn project(id: &Id<Project>, tab: Tab) -> String {
    format!("#/p/{id}/{}", tab.path())
}

/// A request from the command line: the environment, and the names to add.
pub fn requested(hash: &str) -> Option<(Id<Env>, Vec<String>)> {
    let (_, query) = hash.split_once('?')?;
    let get = |key: &str| query.split('&').filter_map(|p| p.split_once('=')).find(|(k, _)| *k == key).map(|(_, v)| v);
    let names: Vec<String> =
        get("add")?.split(',').filter(|n| secrets_core::record::validate_name(n).is_ok()).map(Into::into).collect();
    Some((Id::parse(get("env")?).ok()?, names)).filter(|(_, n)| !n.is_empty())
}
