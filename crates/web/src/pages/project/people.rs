use leptos::prelude::*;
use secrets_client::plan::Trigger;
use secrets_client::{Error, Machine};
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Device, Id, User};
use secrets_core::keys::PublicKeys;
use secrets_core::log::{Access, EntryBody, Role};

use super::{Loaded, Page, parse_role, role_name};
use crate::ctx::Place;
use crate::login::Login;
use crate::ui::{Act, Confirm, Field, Refused};

#[derive(Clone, PartialEq, Eq)]
struct Row {
    user: Id<User>,
    name: String,
    role: Role,
    fpr: String,
    me: bool,
}

#[derive(Clone)]
struct Missing {
    email: String,
    admin: bool,
}

#[derive(Clone)]
struct Found {
    user: Id<User>,
    email: String,
    display: String,
    keys: PublicKeys,
    fpr: Fingerprint,
    changed: bool,
}

fn rows(d: &Loaded) -> Vec<Row> {
    let members = d.ws.project.state.members().iter();
    members
        .map(|m| Row {
            user: m.user,
            name: d.person(&m.user),
            role: m.role,
            fpr: m.fpr.to_string(),
            me: m.user == d.me,
        })
        .collect()
}

#[component]
pub fn People(page: Page) -> impl IntoView {
    let ctx = page.ctx;
    let role_refused = Place::new("");
    let set_role = move |user: Id<User>, role: Role, handle: String| {
        let full = format!("{handle} already owns the maximum number of projects.");
        page.change_at(
            role_refused.meaning(full),
            async move |l: &mut Login, d: &Loaded| {
                l.api.change(&d.ws, &l.identity, EntryBody::MemberRole { user_id: user, role }).await
            },
            || (),
        );
    };
    let removing = RwSignal::new(None::<Id<User>>);
    view! {
        <ul class="rows" id="people">
            <For each=move || page.with(rows).unwrap_or_default() key=|r| (r.user, role_name(r.role), r.fpr.clone()) let:row>
                <li>
                    <span><strong>{row.name.clone()}</strong> {row.me.then_some(" (you)")}</span>
                    <code>{row.fpr.clone()}</code>
                    <span class="actions">
                        <Show
                            when=move || page.owner() && !row.me
                            fallback=move || view! { <span class="badge">{role_name(row.role)}</span> }
                        >
                            <select
                                class="small"
                                aria-label="Role"
                                disabled=move || ctx.is_busy()
                                on:change={
                                    let name = row.name.clone();
                                    move |e| set_role(row.user, parse_role(&event_target_value(&e)), name.clone())
                                }
                            >
                                {[Role::Owner, Role::Writer, Role::Reader]
                                    .into_iter()
                                    .map(|r| view! { <option selected={r == row.role}>{role_name(r)}</option> })
                                    .collect_view()}
                            </select>
                            <Act
                                class="small coral remove-member"
                                label="Remove"
                                on=move || removing.set(Some(row.user))
                            />
                        </Show>
                    </span>
                </li>
            </For>
        </ul>
        <Refused place=role_refused id="role-refused" />
        {move || removing.get().map(|user| view! { <Removal page user removing /> })}
        <Show when=move || page.owner()>
            <Share page />
        </Show>
    }
}

#[derive(Clone, PartialEq, Eq)]
struct MachineRow {
    device: Id<Device>,
    name: String,
    access: String,
    by: String,
    fpr: String,
}

fn machine_rows(d: &Loaded) -> Vec<MachineRow> {
    let row = |m: &Machine| MachineRow {
        device: m.device,
        name: m.name.clone(),
        access: m
            .grants
            .iter()
            .map(|(env, access)| {
                format!("{} ({})", d.env_name(env), if *access == Access::Read { "read" } else { "read and write" })
            })
            .collect::<Vec<_>>()
            .join(", "),
        by: d.people_of(&m.by),
        fpr: m.fpr.to_string(),
    };
    d.machines.iter().map(row).collect()
}

#[component]
fn Removal(page: Page, user: Id<User>, removing: RwSignal<Option<Id<User>>>) -> impl IntoView {
    let theirs = |d: &Loaded| d.machines.iter().filter(|m| m.approved_by(&user)).map(|m| m.device).collect::<Vec<_>>();
    let ended = RwSignal::new(page.with(theirs).unwrap_or_default());
    let who = page.with(|d| d.person(&user)).unwrap_or_default();
    let rows = page.with(machine_rows).unwrap_or_default();
    let all: Vec<Id<Device>> = rows.iter().map(|r| r.device).collect();
    let some = !all.is_empty();
    let toggle = move |device: Id<Device>, on: bool| {
        ended.update(|list| {
            list.retain(|d| *d != device);
            if on {
                list.push(device);
            }
        });
    };
    let remove = move || {
        let devices = ended.get_untracked();
        page.change(
            async move |l: &mut Login, d: &Loaded| {
                let trigger = Trigger::RemoveMember(&user, &devices);
                l.api.rotate(&d.ws, &l.identity, trigger, &mut l.pins).await.map(|_| ())
            },
            move || {
                removing.try_set(None);
            },
        );
    };
    view! {
        <div class="panel" id="removal">
            <h3>"Remove " {who}</h3>
            <p class="soft">"They lose the project on all their browsers and laptops, and every environment gets a new key."</p>
            {some
                .then(|| {
                    view! {
                        <p class="soft">"Machines do not follow the person. Checked machines lose access too. The others keep it and get the new keys."</p>
                        <ul class="rows" id="removal-machines">
                            {rows
                                .into_iter()
                                .map(|m| {
                                    view! {
                                        <li>
                                            <label class="check">
                                                <input
                                                    type="checkbox"
                                                    prop:checked=move || ended.with(|list| list.contains(&m.device))
                                                    on:change=move |e| toggle(m.device, event_target_checked(&e))
                                                />
                                                <span>
                                                    <strong>{m.name}</strong> " " {m.access} <br />
                                                    <span class="soft">"Approved by " {m.by}</span>
                                                </span>
                                            </label>
                                            <code>{m.fpr}</code>
                                        </li>
                                    }
                                })
                                .collect_view()}
                        </ul>
                        <div class="actions">
                            <button type="button" id="check-all" class="small plain" on:click=move |_| ended.set(all.clone())>
                                "Check all"
                            </button>
                            <button type="button" id="check-none" class="small plain" on:click=move |_| ended.set(Vec::new())>
                                "Check none"
                            </button>
                        </div>
                    }
                })}
            <div class="actions">
                <Confirm class="coral" label="Remove" sure="Remove and rotate?" on=remove />
                <button type="button" id="keep-member" class="plain" on:click=move |_| removing.set(None)>"Cancel"</button>
            </div>
        </div>
    }
}

#[component]
fn Share(page: Page) -> impl IntoView {
    let ctx = page.ctx;
    let email = RwSignal::new(String::new());
    let role = RwSignal::new("writer".to_owned());
    let found = RwSignal::new(None::<Found>);
    let missing = RwSignal::new(None::<Missing>);
    let look = move || {
        let email = email.get_untracked().trim().to_owned();
        found.set(None);
        missing.set(None);
        ctx.run(
            async move |l: &mut Login| {
                let (user, keys) = match l.api.user(&email, &mut l.pins).await {
                    Err(Error::Status { status: 404, .. } | Error::Invalid(_)) => {
                        return Ok(Err(Missing { email, admin: l.api.me().await?.admin }));
                    }
                    other => other?,
                };
                let (fpr, user) = (keys.fingerprint(), user.user);
                let changed = l.pins.user(&user.user_id).is_some_and(|p| p != fpr);
                Ok(Ok(Found {
                    user: user.user_id,
                    email: user.email.unwrap_or(email),
                    display: user.display_name,
                    keys,
                    fpr,
                    changed,
                }))
            },
            move |result| match result {
                Ok(f) => found.set(Some(f)),
                Err(m) => missing.set(Some(m)),
            },
        );
    };
    let members_full = "This project has as many members as this server allows";
    let refused = Place::new(members_full);
    let share = move || {
        let Some(f) = found.get_untracked() else { return };
        let role = parse_role(&role.get_untracked());
        let full = if role == Role::Owner {
            format!("{members_full}, or {} already owns the maximum number of projects.", f.email)
        } else {
            format!("{members_full}.")
        };
        page.change_at(
            refused.meaning(full),
            async move |l: &mut Login, d: &Loaded| {
                l.api.share(&d.ws, &l.identity, &f.user, &f.keys, role).await?;
                l.pins.set_user(&f.user, f.fpr);
                Ok(())
            },
            move || {
                found.set(None);
                missing.set(None);
                email.set(String::new());
            },
        );
    };
    view! {
            <div class="panel">
                <h3>"Add member"</h3>
                <p class="soft">"Enter the exact email address of their account on this server. A member gets every environment."</p>
                <Field label="Email address" id="share-email" value=email hint="jane@example.com" />
                <label>
                    "Role"
                    <select id="share-role" on:change=move |e| role.set(event_target_value(&e))>
                        <option>"owner"</option>
                        <option selected=true>"writer"</option>
                        <option>"reader"</option>
                    </select>
                </label>
                <Act id="share-look" label="Find this person" on=look />
                {move || {
                    missing
                        .get()
                        .map(|m| {
                            view! {
                                <p class="warn" id="share-missing">
                                    "No account with the address " {m.email} " on this server. Check the address: it must match exactly. Without an account, they need an invite for this address."
                                </p>
                                {m.admin
                                    .then(|| {
                                        view! {
                                            <p class="soft">
                                                <a href="/#/account" id="share-invite">"Create an invite"</a>
                                                " under Account → Invite people to this server."
                                            </p>
                                        }
                                    })}
                            }
                        })
                }}
                {move || {
                    found
                        .get()
                        .map(|f| {
                            view! {
                                <dl class="facts">
                                    <dt>"Person"</dt>
                                    <dd id="share-person">{f.display} " (" {f.email} ")"</dd>
                                    <dt>"Fingerprint"</dt>
                                    <dd><code id="share-fingerprint">{f.fpr.to_string()}</code></dd>
                                </dl>
                                {f.changed
                                    .then(|| {
                                        view! { <p class="warn">"The identity key of this person CHANGED since you last saw it."</p> }
                                    })}
                                <p class="soft">"Compare the fingerprint with them over another channel. If it differs, do not add them."</p>
                                <div class="actions">
                                    <Act id="share" class="lime" label="It matches. Add member" on=share />
                                    <button type="button" class="plain" on:click=move |_| found.set(None)>"Cancel"</button>
                                </div>
                                <Refused place=refused id="share-refused" />
                            }
                        })
                }}
            </div>
    }
}
