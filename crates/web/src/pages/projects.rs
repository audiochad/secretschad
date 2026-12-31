use leptos::prelude::*;
use secrets_client::Error;
use secrets_core::id::{Id, Project};

use crate::browser;
use crate::ctx::{Ctx, Place};
use crate::login::Login;
use crate::route::{self, Tab};
use crate::ui::{Act, Field, Refused};

#[derive(Clone)]
struct Summary {
    id: Id<Project>,
    name: String,
    detail: String,
}

const FULL: &str = "You own as many projects as this server allows.";

/// The projects, and whether this account may create one.
async fn list(login: &mut Login) -> Result<(Vec<Summary>, bool), Error> {
    let may_create = login.api.me().await?.limits.create_projects;
    let mut out = Vec::new();
    for id in login.api.project_ids().await? {
        let found = login.api.project(&id, &mut login.pins).await;
        let (name, detail) = match found {
            Ok(p) => {
                let envs = p.state.envs().iter().filter(|e| e.status != secrets_core::log::EnvStatus::Deleted).count();
                let role = p.state.member(login.user()).map_or("", |m| super::project::role_name(m.role));
                let people = p.state.members().len();
                let plural = |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
                let detail = format!(
                    "{role} · {} · {}",
                    plural(envs, "environment", "environments"),
                    plural(people, "member", "members")
                );
                (p.state.name().to_owned(), detail)
            }
            Err(e @ Error::Integrity(_)) => (id.to_string(), e.to_string()),
            Err(e) => return Err(e),
        };
        out.push(Summary { id, name, detail });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((out, may_create))
}

#[component]
pub fn Projects() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let projects = RwSignal::new(None::<Vec<Summary>>);
    let (name, env) = (RwSignal::new(String::new()), RwSignal::new("production".to_owned()));
    let creating = RwSignal::new(false);
    let may_create = RwSignal::new(false);
    let refused = Place::new(FULL);
    ctx.run(list, move |(found, may)| {
        may_create.try_set(may);
        creating.try_set(may && found.is_empty());
        projects.try_set(Some(found));
    });
    let create = move || {
        let (name, env) = (name.get_untracked(), env.get_untracked());
        ctx.run_at(
            refused,
            async move |login: &mut Login| {
                login.api.create_project(&login.identity, name.trim(), env.trim()).await.map(|new| new.id)
            },
            move |id| browser::go(&route::project(&id, Tab::Secrets)),
        );
    };
    view! {
        <section class="card wide">
            <div class="head">
                <div>
                    <p class="eyebrow">"Projects"</p>
                    <h1>"Your projects."</h1>
                </div>
                <Show when=move || may_create.get()>
                    <button type="button" id="new-project" class="lime" on:click=move |_| creating.update(|c| *c = !*c)>
                        "New project"
                    </button>
                </Show>
            </div>
            <Show when=move || creating.get()>
                <div class="panel">
                    <Field label="Project name" id="project-name" value=name hint="shop" />
                    <Field label="First environment" id="project-env" value=env />
                    <Act id="create-project" label="Create the project" on=create />
                    <Refused place=refused id="project-refused" />
                </div>
            </Show>
            <Show when=move || projects.get().is_none()>
                <p class="soft">"Loading and checking your projects…"</p>
            </Show>
            <Show when=move || projects.get().is_some_and(|p| p.is_empty())>
                <p class="soft">
                    "You have no projects yet. "
                    {move || if may_create.get() { "Create one, or ask an owner to add you as a member." } else { "Ask an owner to add you as a member." }}
                </p>
            </Show>
            <div class="tiles">
                <For each=move || projects.get().unwrap_or_default() key=|p| p.id let:p>
                    <a class="tile" href=route::project(&p.id, Tab::Secrets)>
                        <strong>{p.name}</strong>
                        <span class="soft">{p.detail}</span>
                    </a>
                </For>
            </div>
        </section>
    }
}
