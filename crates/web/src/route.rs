use secrets_core::id::{Id, Project};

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
pub enum Route {
    Projects,
    Project(Id<Project>, Tab),
    Account,
}

pub fn parse(hash: &str) -> Route {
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
