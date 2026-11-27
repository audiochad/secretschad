use leptos::prelude::*;
use secrets_core::encoding::b64_encode;
use secrets_core::log::{Access, EntryBody, RotateReason, SignedEntry};

use super::{Loaded, Page, role_name};
use crate::browser::local_time_of;
use crate::login::Login;

#[derive(Clone)]
struct Row {
    seq: u64,
    what: String,
    who: String,
    when: String,
}

fn describe(d: &Loaded, body: &EntryBody) -> String {
    match body {
        EntryBody::Genesis { project_name, identity_fpr, .. } => {
            format!("Created the project {project_name} with identity {identity_fpr}")
        }
        EntryBody::MemberAdd { user_id, identity_fpr, role } => {
            format!("Added {} as {} with identity {identity_fpr}", d.person(user_id), role_name(*role))
        }
        EntryBody::MemberRole { user_id, role } => format!("Made {} {}", d.person(user_id), role_name(*role)),
        EntryBody::MemberRemove { user_id, devices, .. } => {
            let machines: Vec<String> = devices.iter().map(|m| format!(", and the machine {m}")).collect();
            format!("Removed {}{}", d.person(user_id), machines.concat())
        }
        EntryBody::MemberRekey { user_id, identity_fpr, .. } => {
            format!("{} replaced their identity key with {identity_fpr}", d.person(user_id))
        }
        EntryBody::EnvCreate { env_name, .. } => format!("Created the environment {env_name}"),
        EntryBody::EnvRename { env_name, .. } => format!("Renamed an environment to {env_name}"),
        EntryBody::EnvDelete { env_id } => format!("Deleted the environment {}", d.env_name(env_id)),
        EntryBody::DeviceGrant { device_id, device_fpr, env_id, access } => {
            let access = if *access == Access::Read { "read" } else { "read and write" };
            format!("Gave the machine {device_id} {access} access to {} with key {device_fpr}", d.env_name(env_id))
        }
        EntryBody::DeviceUngrant { device_id, env_id, .. } => {
            format!("Revoked the machine {device_id} in {}", d.env_name(env_id))
        }
        EntryBody::Rotate { env_id, epoch, reason, .. } => {
            let why = match reason {
                RotateReason::Create => "first key",
                RotateReason::Manual => "rotation",
                RotateReason::Removal => "rotation after a removal",
            };
            format!("Key {epoch} for {} ({why})", d.env_name(env_id))
        }
        EntryBody::ProjectRename { project_name } => format!("Renamed the project to {project_name}"),
    }
}

fn rows(d: &Loaded, entries: &[SignedEntry]) -> Vec<Row> {
    let row = |e: &SignedEntry| Row {
        seq: e.entry.seq,
        what: describe(d, &e.entry.body),
        who: d.person(&e.entry.author),
        when: local_time_of(&e.entry.created_at),
    };
    entries.iter().rev().map(row).collect()
}

#[component]
pub fn Log(page: Page) -> impl IntoView {
    let list = RwSignal::new(Vec::<Row>::new());
    if let Some(d) = page.now() {
        page.ctx.run(
            async move |l: &mut Login| {
                let entries = l.api.log(&d.ws.project).await?;
                Ok(rows(&d, &entries))
            },
            move |found| {
                list.try_set(found);
            },
        );
    }
    let head = move || {
        page.with(|d| {
            let head = d.ws.project.state.head();
            format!("{} · {}", head.seq, b64_encode(&head.hash))
        })
    };
    view! {
        <p class="soft">"Owners sign every entry. Your browser checked the whole chain. If two members see a different head for the same number, the server lies to one of them."</p>
        <dl class="facts">
            <dt>"Head"</dt>
            <dd><code id="head">{head}</code></dd>
        </dl>
        <div class="rows" id="log">
            {move || {
                list.get()
                    .into_iter()
                    .map(|r| {
                        view! {
                            <div class="row">
                                <span>{r.seq} " · " {r.who}</span>
                                <span>{r.what}</span>
                                <span class="soft">{r.when}</span>
                            </div>
                        }
                    })
                    .collect_view()
            }}
        </div>
    }
}
