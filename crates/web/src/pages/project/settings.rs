use leptos::prelude::*;
use secrets_core::id::{Env, Id};
use secrets_core::log::EntryBody;

use super::{Due, Loaded, Page};
use crate::ctx::Place;
use crate::login::Login;
use crate::ui::{Act, Confirm, Copyable, Field, Refused};

#[derive(Clone, PartialEq, Eq)]
struct Row {
    id: Id<Env>,
    name: String,
    epoch: u32,
}

fn rows(d: &Loaded) -> Vec<Row> {
    d.envs().map(|e| Row { id: e.id, name: e.name.clone(), epoch: e.epoch }).collect()
}

#[component]
pub fn Settings(page: Page) -> impl IntoView {
    let (env_name, project_name) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let sign = move |body: EntryBody| {
        page.change(async move |l: &mut Login, d: &Loaded| l.api.change(&d.ws, &l.identity, body).await, || ());
    };
    let refused = Place::new("This project has as many environments as this server allows.");
    let create = move || {
        let name = env_name.get_untracked();
        page.change_at(
            refused,
            async move |l: &mut Login, d: &Loaded| l.api.create_env(&d.ws, &l.identity, name.trim()).await.map(|_| ()),
            move || env_name.set(String::new()),
        );
    };
    let rename = move || {
        sign(EntryBody::ProjectRename { project_name: project_name.get_untracked().trim().to_owned() });
        project_name.set(String::new());
    };
    let ctx = expect_context::<crate::ctx::Ctx>();
    let typed = RwSignal::new(String::new());
    let delete = move || {
        let (id, confirm) = (page.id, typed.get_untracked());
        ctx.run(
            async move |l: &mut Login| l.delete_project(ctx, &id, &confirm).await,
            move |()| crate::browser::go("#/"),
        );
    };
    view! {
        <dl class="facts">
            <dt>"Project ID"</dt>
            <dd><Copyable text=page.id.to_string() /></dd>
        </dl>
        <ul class="rows" id="environments">
            <For each=move || page.with(rows).unwrap_or_default() key=|r| (r.id, r.name.clone(), r.epoch) let:row>
                <li>
                    <span><strong>{row.name.clone()}</strong> <span class="soft">" key " {row.epoch}</span></span>
                    <Copyable text=row.id.to_string() />
                    <span class="actions">
                        <Show when=move || page.owner()>
                            <Confirm class="small plain rotate" label="Rotate" sure="Really rotate?" on=move || page.rotate(row.id) />
                            <Confirm
                                class="small coral delete-env"
                                label="Delete"
                                sure="Really delete?"
                                on=move || sign(EntryBody::EnvDelete { env_id: row.id })
                            />
                        </Show>
                    </span>
                </li>
                <Due page env=row.id />
            </For>
        </ul>
        <Show when=move || page.owner()>
            <div class="panel">
                <h3>"New environment"</h3>
                <Field label="Name" id="env-name" value=env_name hint="staging" />
                <Act id="create-env" label="Create the environment" on=create />
                <Refused place=refused id="env-refused" />
            </div>
            <div class="panel">
                <h3>"Rename the project"</h3>
                <p class="soft">"The server sees project and environment names."</p>
                <Field label="New name" id="rename-project" value=project_name />
                <Act id="rename" label="Rename" on=rename />
            </div>
            <div class="panel" id="delete-project-panel">
                <h3>"Delete the project"</h3>
                <p class="soft">"This deletes every environment, secret, version and machine grant of this project, for every member. Members lose access at once; copies and exports that they made stay theirs. This cannot be undone."</p>
                <Field label="Type the project name" id="delete-project-name" value=typed />
                <Confirm class="coral" label="Delete project" sure="Really delete?" on=delete />
            </div>
        </Show>
    }
}
