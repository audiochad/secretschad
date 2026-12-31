use leptos::prelude::*;
use secrets_api::AuditEventDto;

use super::{Loaded, Page};
use crate::browser::local_time;
use crate::login::Login;
use crate::ui::Act;

#[derive(Clone)]
struct Row {
    what: String,
    who: String,
    when: String,
}

fn action(text: &str) -> &str {
    match text {
        "genesis" => "Created the project",
        "member_add" => "Added a member",
        "member_role" => "Changed a role",
        "member_remove" => "Removed a member",
        "member_rekey" => "Replaced an identity key",
        "env_create" => "Created an environment",
        "env_rename" => "Renamed an environment",
        "env_delete" => "Deleted an environment",
        "device_grant" => "Gave a machine access",
        "device_ungrant" => "Revoked a machine",
        "rotate" => "Rotated keys",
        "project_rename" => "Renamed the project",
        "secret_write" => "Wrote",
        "secret_read" => "Read",
        other => other,
    }
}

fn row(d: &Loaded, e: &AuditEventDto) -> Row {
    let env = e.env_id.map(|id| d.env_name(&id));
    let secret = e.secret_id.map(|id| d.secret(&id).map_or_else(|| id.to_string(), |s| s.name.to_string()));
    let parts: Vec<String> =
        [Some(action(&e.action).to_owned()), secret, env.map(|e| format!("in {e}"))].into_iter().flatten().collect();
    let actor = e.actor.as_ref().map_or_else(|| "-".into(), |w| d.writer(w));
    let via = e.device_id.map_or_else(|| "browser".into(), |id| id.to_string());
    Row {
        what: parts.join(" "),
        who: format!("{actor} · {via}"),
        when: format!("{} {}", e.ip.as_deref().unwrap_or_default(), local_time(e.time)),
    }
}

#[component]
pub fn Audit(page: Page) -> impl IntoView {
    let events = RwSignal::new(Vec::<AuditEventDto>::new());
    let next = RwSignal::new(None::<u64>);
    let load = move |cursor: Option<u64>| {
        let id = page.id;
        page.ctx.run(
            async move |l: &mut Login| l.api.audit(&id, cursor).await,
            move |found| {
                events.update(|e| e.extend(found.events));
                next.set(found.next);
            },
        );
    };
    if page.now().is_some_and(|d| d.owner()) {
        load(None);
    }
    let rows = move || {
        let events = events.get();
        page.with(|d| events.iter().map(|e| row(d, e)).collect::<Vec<_>>()).unwrap_or_default()
    };
    view! {
        <Show when=move || page.owner() fallback=|| view! { <p class="soft">"Only owners see the audit log."</p> }>
            <p class="soft">"Who read and changed this project. The server writes this log, so a dishonest server can leave things out."</p>
            <div class="rows" id="audit">
                {move || {
                    rows()
                        .into_iter()
                        .map(|r| {
                            view! {
                                <div class="row">
                                    <span>{r.what}</span>
                                    <code>{r.who}</code>
                                    <span class="soft">{r.when}</span>
                                </div>
                            }
                        })
                        .collect_view()
                }}
            </div>
            <Show when=move || next.get().is_some()>
                <Act class="plain" label="Show more" on=move || load(next.get_untracked()) />
            </Show>
        </Show>
    }
}
