use leptos::prelude::*;
use secrets_client::plan::Trigger;
use secrets_core::id::{Device, Env, Id};
use secrets_core::log::{Access, Role};

use super::{Loaded, Page};
use crate::login::Login;
use crate::ui::{Confirm, Copyable};

#[derive(Clone, PartialEq, Eq)]
struct Row {
    device: Id<Device>,
    env: Id<Env>,
    env_name: String,
    access: &'static str,
    fpr: String,
    name: String,
    by: String,
    orphan: bool,
}

fn rows(d: &Loaded) -> Vec<Row> {
    let grants = d.ws.project.state.grants().iter();
    grants
        .map(|g| Row {
            device: g.device,
            env: g.env,
            env_name: d.env_name(&g.env),
            access: if g.access == Access::Read { "read" } else { "read and write" },
            fpr: g.fpr.to_string(),
            name: d.machine(&g.device),
            by: d.person(&g.by),
            orphan: d.ws.project.state.member(&g.by).is_none_or(|m| m.role != Role::Owner),
        })
        .collect()
}

#[component]
pub fn Machines(page: Page) -> impl IntoView {
    let revoke = move |device: Id<Device>, env: Id<Env>| {
        page.change(
            async move |l: &mut Login, d: &Loaded| {
                l.api.rotate(&d.ws, &l.identity, Trigger::RevokeGrant(&device, &env), &mut l.pins).await.map(|_| ())
            },
            || (),
        );
    };
    let host = crate::browser::location().map_or_default(|l| l.0);
    let command = format!("secrets-chad device enroll --host {host} --name my-server --out machine.key");
    view! {
        <Show when=move || page.with(|d| d.ws.project.state.grants().is_empty()).unwrap_or(false)>
            <p class="soft">"No machine can read this project."</p>
        </Show>
        <ul class="rows" id="machines">
            <For each=move || page.with(rows).unwrap_or_default() key=|r| (r.device, r.env, r.access, r.orphan) let:row>
                <li>
                    <span>
                        <strong>{row.name.clone()}</strong> " " {row.env_name.clone()} " (" {row.access} ")"
                        <br />
                        <span class="soft">"Approved by " {row.by.clone()}</span>
                        {row.orphan.then(|| view! { " " <span class="badge orphan">"no longer an owner"</span> })}
                    </span>
                    <code>{row.device.to_string()} <br /> {row.fpr.clone()}</code>
                    <Show when=move || page.owner()>
                        <Confirm
                            class="small coral revoke-machine"
                            label="Revoke"
                            sure="Revoke and rotate?"
                            on=move || revoke(row.device, row.env)
                        />
                    </Show>
                </li>
            </For>
        </ul>
        <div class="panel">
            <h3>"Enroll a machine"</h3>
            <p class="soft">
                "Run the command on the machine. It shows a link and a code. An owner opens the link, chooses the project and its environments, and approves."
            </p>
            <Copyable text=command />
        </div>
    }
}
