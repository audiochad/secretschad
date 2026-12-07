use auth_chad_client::browser::WebDraws;
use leptos::prelude::*;
use secrets_api::DeviceDto;
use secrets_api::auth::{Event, Invite, Passkey, RecoveryStatus, Session};
use secrets_client::accounts::NewIdentity;
use secrets_core::id::{Device, Id};

use crate::browser::local_time;
use crate::ctx::Ctx;
use crate::login::Login;
use crate::pages::entry::SaveKey;
use crate::ui::{Act, Confirm, Copyable, Field};

#[component]
pub fn Account() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    view! {
        <section class="card wide">
            <div class="head">
                <div>
                    <p class="eyebrow">"Account"</p>
                    <h1 id="name">{move || ctx.who.get().map(|w| w.name)}</h1>
                </div>
                <Act id="logout" class="plain" label="Log out" on=move || ctx.log_out() />
            </div>
            <dl class="facts">
                <dt>"Email address"</dt>
                <dd id="email">{move || ctx.who.get().and_then(|w| w.email).unwrap_or_else(|| "none yet".into())}</dd>
                <dt>"Identity fingerprint"</dt>
                <dd><code id="fingerprint">{move || ctx.who.get().map(|w| w.fingerprint)}</code></dd>
            </dl>
            <p class="soft">"Members of your projects compare this fingerprint with you over another channel."</p>
        </section>
        <EmailCard />
        <Passkeys />
        <RecoveryCard />
        <Sessions />
        <Devices />
        <Invites />
        <Activity />
        <ReplaceKey />
        <DataCard />
        <DeleteCard />
    }
}

const DATA_FILE: &str = "secretschad-account.json";

#[component]
fn DataCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let file = RwSignal::new(None::<String>);
    let make = move || {
        ctx.run(
            async |l: &mut Login| l.export().await,
            move |json| {
                let encoded = String::from(js_sys::encode_uri_component(&json));
                file.set(Some(format!("data:application/json;charset=utf-8,{encoded}")));
            },
        );
    };
    view! {
        <section class="card wide" id="data-card">
            <p class="eyebrow">"Your data"</p>
            <h2>"Download my data"</h2>
            <p class="soft">"A JSON file with your profile, your devices and passkeys (names and times, no keys), your projects with your role, and your account activity. Secret values are not in it: export the values of an environment with "<code>"secrets-chad export"</code>"."</p>
            <Act id="export" label="Download my data" on=make />
            {move || file.get().map(|href| view! {
                <p><a class="button" id="download-data" download=DATA_FILE href=href>"Save " {DATA_FILE}</a></p>
            })}
        </section>
    }
}

#[component]
fn DeleteCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let blocking = RwSignal::new(Vec::<String>::new());
    let projects = RwSignal::new(0_usize);
    let typed = RwSignal::new(String::new());
    let check = move || {
        ctx.run(
            async |l: &mut Login| l.api.delete_plan().await,
            move |plan| {
                blocking.set(plan.sole_owner.into_iter().map(|p| p.name).collect());
                projects.set(plan.projects.len());
            },
        );
    };
    check();
    let delete = move || {
        let confirm = typed.get_untracked();
        ctx.run(
            async move |l: &mut Login| l.delete_account(ctx, &confirm).await,
            move |()| {
                ctx.gone();
                ctx.message.set("Your account is deleted.".into());
            },
        );
    };
    view! {
        <section class="card wide" id="delete-card">
            <p class="eyebrow">"Delete account"</p>
            <h2>"Delete your account"</h2>
            <p class="soft">"This deletes your account, your sessions, devices, passkeys and recovery key, and frees your email address. You leave every project: its other members must rotate the keys, and should change the values that you could read. This cannot be undone."</p>
            <Show
                when=move || blocking.get().is_empty()
                fallback=move || view! {
                    <p class="warn" id="delete-blocked">"You are the only owner of: " {move || blocking.get().join(", ")} ". Delete each one in its settings, or make another member an owner of it, first."</p>
                    <Act class="plain" label="Check again" on=check />
                }
            >
                <p class="soft">"You leave " <span id="delete-projects">{move || projects.get()}</span> " project(s). Type your email address, then confirm with your passkey."</p>
                <Field label="Your email address" id="delete-confirm" value=typed hint="you@example.com" />
                <Confirm class="coral" label="Delete my account" sure="Really delete?" on=delete />
            </Show>
        </section>
    }
}

#[component]
fn EmailCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let mail = RwSignal::new(false);
    let (email, code) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let state = RwSignal::new(None::<(String, u64)>);
    ctx.run(
        async |l: &mut Login| Ok(l.api.me().await?.mail),
        move |on| {
            mail.try_set(on);
        },
    );
    let missing = move || ctx.who.get().is_some_and(|w| w.email.is_none());
    let send = move || {
        ctx.run(
            async move |l: &mut Login| l.email_start(ctx, &email.get_untracked()).await,
            move |started| {
                code.set(String::new());
                state.set(Some((started.state, started.minutes)));
            },
        );
    };
    let confirm = move || {
        let Some((s, _)) = state.get_untracked() else { return };
        ctx.run(
            async move |l: &mut Login| l.email_finish(ctx, &s, &code.get_untracked()).await,
            move |()| {
                state.set(None);
                email.set(String::new());
                code.set(String::new());
                ctx.refresh_who();
            },
        );
    };
    let wrong = move || {
        state.set(None);
        code.set(String::new());
    };
    view! {
        <section class="card wide" id="email-card">
            <p class="eyebrow">"Email address"</p>
            <h2>{move || if missing() { "Add your email address." } else { "Change your email address." }}</h2>
            <Show when=missing>
                <p class="soft" id="email-missing">"Your account has no email address yet. Owners add people to projects by their exact address, so others cannot add you until you have one."</p>
            </Show>
            <p class="soft">"Your address is how owners add you to projects, and where this server sends security notices. It never logs you in and never recovers your account. Members of your projects see it."</p>
            <Show
                when=move || mail.get()
                fallback=|| view! {
                    <p class="soft" id="email-admin">"This server sends no mail, so it cannot check a new address. Ask an admin of this server to set it: "<code>"secrets-server admin set-email"</code>"."</p>
                }
            >
                <Show
                    when=move || state.get().is_some()
                    fallback=move || view! {
                        <Field label="New email address" id="new-email" value=email hint="you@example.com" />
                        <Act id="send-code" label="Send a code" on=send />
                    }
                >
                    <p class="soft">"We sent a code to " {move || email.get()} ". It works once, for " {move || state.get().map(|(_, m)| m)} " minutes. A wrong code needs a new one."</p>
                    <Field label="Code" id="email-code" value=code hint="123456" />
                    <div class="actions">
                        <Act id="confirm-email" label="Use this address" on=confirm />
                        <button type="button" class="plain" on:click=move |_| wrong()>"Send a new code"</button>
                    </div>
                </Show>
            </Show>
        </section>
    }
}

#[component]
fn Passkeys() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let list = RwSignal::new(Vec::<Passkey>::new());
    let current = RwSignal::new(None::<String>);
    let load = move || {
        ctx.run(
            async |l: &mut Login| {
                let mine = l.api.sessions().await?.into_iter().find(|s| s.current).and_then(|s| s.passkey);
                Ok((l.api.passkeys().await?, mine))
            },
            move |(found, mine)| {
                current.try_set(mine);
                list.try_set(found);
            },
        );
    };
    load();
    let add = move || ctx.run(async move |l: &mut Login| l.add_passkey(ctx).await, move |()| load());
    let remove = move |id: String| {
        ctx.run(async move |l: &mut Login| l.remove_passkey(ctx, &id).await, move |()| load());
    };
    view! {
        <section class="card wide">
            <p class="eyebrow">"Passkeys"</p>
            <h2>"How you log in."</h2>
            <p class="soft">"Add a passkey on another device or in another password manager, so that you do not depend on one."</p>
            <ul class="rows" id="passkeys">
                <For each=move || list.get() key=|p| p.id.clone() let:p>
                    <li>
                        <span>"Created " {local_time(p.created.0)}</span>
                        <code>{p.id.chars().take(12).collect::<String>()}</code>
                        {p.syncs.then(|| view! { <span class="badge">"synced"</span> })}
                        {
                            let id = p.id;
                            move || {
                                if current.get().as_deref() == Some(id.as_str()) {
                                    view! { <span class="badge">"this login"</span> }.into_any()
                                } else {
                                    let id = id.clone();
                                    view! { <Confirm class="small plain" label="Remove" sure="Really remove?" on=move || remove(id.clone()) /> }
                                        .into_any()
                                }
                            }
                        }
                    </li>
                </For>
            </ul>
            <Act id="add-passkey" label="Add a passkey" on=add />
        </section>
    }
}

#[component]
fn RecoveryCard() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let recovery = RwSignal::new(None::<String>);
    let changed = RwSignal::new(false);
    let status = RwSignal::new(None::<RecoveryStatus>);
    let pending = StoredValue::new_local(None::<secrets_client::accounts::RecoveryKey>);
    let load =
        move || ctx.run(async |l: &mut Login| l.api.recovery_status().await, move |found| status.set(Some(found)));
    load();
    let begin = move || {
        ctx.run(
            async |l: &mut Login| Ok(l.api.new_recovery_key()),
            move |key| {
                changed.set(false);
                recovery.set(Some(key.display().as_str().to_owned()));
                pending.set_value(Some(key));
            },
        );
    };
    let saved = move || {
        recovery.set(None);
        let Some(key) = pending.try_update_value(Option::take).flatten() else { return };
        ctx.run(
            async move |l: &mut Login| l.set_recovery(ctx, &key).await,
            move |()| {
                changed.set(true);
                load();
            },
        );
    };
    let typed = RwSignal::new(String::new());
    let upgraded = RwSignal::new(false);
    let upgrade = move || {
        let text = typed.get_untracked();
        ctx.run(
            async move |l: &mut Login| l.upgrade_recovery(ctx, &text).await,
            move |()| {
                typed.set(String::new());
                upgraded.set(true);
                load();
            },
        );
    };
    let missing = move || status.get().is_some_and(|s| !s.has_key);
    let old = move || status.get().is_some_and(|s| s.has_key && !s.key_composite);
    let hold = move || status.get().and_then(|s| s.hold_until).map(|t| local_time(t.0));
    view! {
        <section class="card wide" id="recovery-card">
            <p class="eyebrow">"Recovery key"</p>
            <h2>"Your way back in."</h2>
            <Show when=missing>
                <p class="warn" id="no-recovery">"Your account has no recovery key. Make one now, and keep it safe."</p>
            </Show>
            {move || hold().map(|until| view! {
                <p class="warn" id="recovery-hold">"Your account was recovered. Until " {until} ", an older passkey can undo the recovery, and the recovery key cannot change."</p>
            })}
            <Show when=old>
                <div id="recovery-upgrade">
                    <p class="warn">"Your recovery key needs post-quantum protection: a future quantum computer could forge a recovery with it as it is stored now. Type your recovery key once to add it. The key stays the same."</p>
                    <Field label="Recovery key" id="recovery-upgrade-key" value=typed />
                    <Act id="recovery-upgrade-go" label="Add post-quantum protection" on=upgrade />
                </div>
            </Show>
            <Show when=move || upgraded.get()><p id="recovery-upgraded" class="key">"Your recovery key has post-quantum protection now."</p></Show>
            <p class="soft">"A new recovery key replaces the old one. The old one stops working."</p>
            <Act id="new-recovery" label="Make a new recovery key" on=begin />
            <SaveKey recovery saved />
            <Show when=move || changed.get()><p id="recovery-changed" class="key">"Your recovery key is new."</p></Show>
        </section>
    }
}

#[component]
fn Sessions() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let list = RwSignal::new(Vec::<Session>::new());
    let run = move |end: Option<Session>| {
        ctx.run(
            async move |l: &mut Login| {
                if let Some(s) = end {
                    l.api.end_session(&s.id).await?;
                }
                l.api.sessions().await
            },
            move |found| {
                list.try_set(found);
            },
        );
    };
    run(None);
    view! {
        <section class="card wide">
            <p class="eyebrow">"Sessions"</p>
            <h2>"Where you are logged in with a passkey."</h2>
            <p class="soft">"End a session that you do not know. Devices are below."</p>
            <ul class="rows" id="sessions">
                <For each=move || list.get() key=|s| s.id let:s>
                    <li>
                        <span>{s.kind.clone()} ", since " {local_time(s.created.0)}</span>
                        <span class="soft">"last used " {local_time(s.renewed.0)}</span>
                        {if s.current {
                            view! { <span class="badge">"this browser"</span> }.into_any()
                        } else {
                            let target = s;
                            view! { <Confirm class="small plain" label="End" sure="Really end it?" on=move || run(Some(target.clone())) /> }
                                .into_any()
                        }}
                    </li>
                </For>
            </ul>
        </section>
    }
}

#[component]
fn ReplaceKey() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let recovery = RwSignal::new(None::<String>);
    let replaced = RwSignal::new(false);
    let pending = StoredValue::new_local(None::<NewIdentity>);
    let begin = move || {
        let Ok(new) = NewIdentity::generate(WebDraws) else {
            ctx.notices.update(|n| n.push("A new key could not be made. Nothing changed.".into()));
            return;
        };
        recovery.set(Some(new.recovery.display().as_str().to_owned()));
        pending.set_value(Some(new));
        replaced.set(false);
    };
    let saved = move || {
        recovery.set(None);
        let Some(new) = pending.try_update_value(Option::take).flatten() else { return };
        ctx.run(
            async move |l: &mut Login| {
                let result = l.replace_identity(ctx, new).await;
                if result.is_err() {
                    ctx.notices.update(|n| n.push("The key replacement did not finish. If the server refused it, the key did not change: keep your old recovery key, and discard the new one only after you log in again and see the old fingerprint.".into()));
                }
                result
            },
            move |()| {
                replaced.set(true);
                ctx.refresh_who();
            },
        );
    };
    view! {
        <section class="card wide">
            <p class="eyebrow">"Identity key"</p>
            <h2>"Lost a device?"</h2>
            <p class="soft">"Replace your key if someone took one of your devices. This logs out all your devices, removes your other passkeys, and changes your recovery key and your fingerprint. Your secrets stay. In projects that others own, writes stop until an owner rotates."</p>
            <Act id="rekey" class="coral" label="Replace my identity key" on=begin />
            <SaveKey recovery saved />
            <Show when=move || replaced.get()>
                <p id="replaced" class="key">"Your identity key is new. Log in again on your devices."</p>
            </Show>
        </section>
    }
}

/// A change of the device list.
#[derive(Clone)]
enum DeviceChange {
    Revoke(Id<Device>),
    Rename(Id<Device>, String),
}

/// A name that the server takes: not blank, at most 64 characters, no control characters.
fn device_name_ok(name: &str) -> bool {
    let name = name.trim();
    !name.is_empty() && name.chars().count() <= 64 && !name.chars().any(char::is_control)
}

#[component]
fn Devices() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let list = RwSignal::new(Vec::<DeviceDto>::new());
    let editing = RwSignal::new(None::<Id<Device>>);
    let draft = RwSignal::new(String::new());
    let run = move |change: Option<DeviceChange>| {
        ctx.run(
            async move |l: &mut Login| {
                match &change {
                    Some(DeviceChange::Revoke(d)) => {
                        l.api.revoke_my_device(d).await?;
                    }
                    Some(DeviceChange::Rename(d, name)) => l.api.rename_my_device(d, name).await?,
                    None => {}
                }
                l.api.my_devices().await
            },
            move |found| {
                editing.try_set(None);
                list.try_set(found);
            },
        );
    };
    run(None);
    let save = move || {
        if ctx.is_busy() {
            return;
        }
        let (Some(d), name) = (editing.get_untracked(), draft.get_untracked()) else { return };
        if device_name_ok(&name) {
            run(Some(DeviceChange::Rename(d, name)));
        }
    };
    view! {
        <section class="card wide">
            <p class="eyebrow">"Devices"</p>
            <h2>"Where you are logged in."</h2>
            <p class="soft">"A revoked device keeps a copy of your identity key. If you lost control of it, replace your identity key below. Otherwise rotate your projects. Writes stop until then."</p>
            <ul class="rows" id="devices">
                <For each=move || list.get() key=|d| (d.device_id, d.revoked, d.device_name.clone()) let:d>
                    {
                        let id = d.device_id;
                        let name = d.device_name.clone();
                        let label = format!("New name for {name}");
                        let renaming = move || editing.get() == Some(id);
                        view! {
                            <li>
                                <Show
                                    when=renaming
                                    fallback={
                                        let name = name.clone();
                                        move || view! { <span class="device-name">{name.clone()}</span> }
                                    }
                                >
                                    <input
                                        class="rename-field"
                                        autocomplete="off"
                                        spellcheck="false"
                                        aria-label=label.clone()
                                        prop:value=draft
                                        on:input=move |e| draft.set(event_target_value(&e))
                                        on:keydown=move |e| match e.key().as_str() {
                                            "Enter" => save(),
                                            "Escape" => editing.set(None),
                                            _ => {}
                                        }
                                    />
                                </Show>
                                <code>{d.fingerprint.clone()}</code>
                                {if d.revoked {
                                    view! { <span class="revoked">"revoked"</span> }.into_any()
                                } else {
                                    view! {
                                        <div class="actions device-actions">
                                            <Show
                                                when=renaming
                                                fallback=move || {
                                                    let name = name.clone();
                                                    view! {
                                                        <button
                                                            type="button"
                                                            class="rename small plain"
                                                            disabled=move || ctx.is_busy()
                                                            on:click=move |_| {
                                                                draft.set(name.clone());
                                                                editing.set(Some(id));
                                                            }
                                                        >
                                                            "Rename"
                                                        </button>
                                                        <Confirm
                                                            class="revoke small plain"
                                                            label="Revoke"
                                                            sure="Really revoke?"
                                                            on=move || run(Some(DeviceChange::Revoke(id)))
                                                        />
                                                    }
                                                }
                                            >
                                                <button
                                                    type="button"
                                                    class="save-name small lime"
                                                    disabled=move || ctx.is_busy() || !device_name_ok(&draft.get())
                                                    on:click=move |_| save()
                                                >
                                                    "Save"
                                                </button>
                                                <button
                                                    type="button"
                                                    class="cancel-name small plain"
                                                    on:click=move |_| editing.set(None)
                                                >
                                                    "Cancel"
                                                </button>
                                            </Show>
                                        </div>
                                    }
                                        .into_any()
                                }}
                            </li>
                        }
                    }
                </For>
            </ul>
            <Show when=move || list.get().is_empty()>
                <p class="soft">"No devices. On a computer, run "<code>"secrets-chad login"</code>"."</p>
            </Show>
        </section>
    }
}

#[component]
fn Invites() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let admin = RwSignal::new(false);
    let list = RwSignal::new(Vec::<Invite>::new());
    let link = RwSignal::new(None::<(String, bool)>);
    let email = RwSignal::new(String::new());
    let load = move || {
        ctx.run(
            async |l: &mut Login| {
                let admin = l.api.me().await?.admin;
                Ok((admin, if admin { l.api.invites().await? } else { Vec::new() }))
            },
            move |(is_admin, found): (bool, Vec<Invite>)| {
                admin.try_set(is_admin);
                list.try_set(found.into_iter().filter(|i| !invite_is_open(&i.data)).collect());
            },
        );
    };
    load();
    let create = move || {
        ctx.run(
            async move |l: &mut Login| l.api.create_invite(&email.get_untracked()).await,
            move |invite| {
                email.set(String::new());
                link.set(Some((invite.link, invite.mailed)));
                load();
            },
        );
    };
    let cancel = move |id: String| {
        link.set(None);
        ctx.run(async move |l: &mut Login| l.api.cancel_invite(&id).await, move |()| load());
    };
    view! {
        <Show when=move || admin.get()>
            <section class="card wide" id="invites-card">
                <p class="eyebrow">"Server invites"</p>
                <h2>"Invite people to this server"</h2>
                <p class="soft">"An invite creates one account, with the email address that you enter: you vouch for it. It works once, for 7 days, and gives no access to your projects. If this server sends mail, it mails the link to that address."</p>
                <Field label="Email address" id="invite-email" value=email hint="jane@example.com" />
                <Act id="invite" label="Create an invite" on=create />
                {move || link.get().map(|(text, mailed)| view! {
                    <p id="invite-link"><Copyable text /></p>
                    <p class="soft" id="invite-sent">
                        {if mailed { "The server mailed this link. This page shows it once." } else { "This server sends no mail: send the link to that person, over a channel you trust. This page shows it once." }}
                    </p>
                })}
                <ul class="rows" id="invites">
                    <For each=move || list.get() key=|i| i.id.clone() let:i>
                        <li>
                            <span>{i.identifier.clone().unwrap_or_default()} " · open until " {local_time(i.expires.0)}</span>
                            {invite_is_admin(&i.data).then(|| view! { <span class="badge">"admin"</span> })}
                            {
                                let id = i.id;
                                view! { <Confirm class="small plain" label="Cancel invite" sure="Really cancel?" on=move || cancel(id.clone()) /> }
                            }
                        </li>
                    </For>
                </ul>
            </section>
        </Show>
    }
}

/// Is this the invite of an open signup? The server makes it for an address that a mailed code proved.
fn invite_is_open(data: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(data)
        .ok()
        .and_then(|v| v.get("open").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
}

/// Does this server invite give the admin flag? Only the host makes such an invite.
fn invite_is_admin(data: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(data)
        .ok()
        .and_then(|v| v.get("admin").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
}

fn describe(e: &Event) -> String {
    let text = match e.action.as_str() {
        "signup" => "You created the account",
        "login" => "Login with a passkey",
        "recovered" => "Login with the recovery key",
        "logout" => "Log out",
        "session_end" => "Session ended",
        "step_up" => "Passkey used again",
        "recovery_key_set" => "New recovery key",
        "recovery_key_upgrade" => "Recovery key given post-quantum protection",
        "passkey_add" => "Passkey added",
        "passkey_remove" => "Passkey removed",
        "identity_replace" => "Identity key replaced",
        "device_approve" => "Device approved",
        "device_deny" => "Device denied",
        "device_login" => "Device logged in",
        "device_revoke" => "Device revoked",
        "device_rename" => "Device renamed",
        "invite_create" => "Invite created",
        "project_delete" => "Project deleted",
        "invite_cancel" => "Invite cancelled",
        "email_code" => "Code sent to a new email address",
        "email_change" => "Email address changed",
        "email_set" => "Email address set by an admin",
        other => other,
    };
    text.into()
}

/// The device of an event, in this application's form: the one it names, or the one that caused it.
fn device(e: &Event) -> String {
    let named = e.target.as_deref().and_then(auth_chad_core::DeviceId::parse).or(e.device);
    named.map_or_else(
        || "browser".into(),
        |d| secrets_core::id::Id::<secrets_core::id::Device>::from_bytes(d.0).to_string(),
    )
}

#[component]
fn Activity() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let list = RwSignal::new(Vec::<Event>::new());
    let next = RwSignal::new(None::<String>);
    let load = move |cursor: Option<String>| {
        let first = cursor.is_none();
        ctx.run(
            async move |l: &mut Login| l.api.account_events(cursor.as_deref()).await,
            move |page| {
                if first {
                    list.set(Vec::new());
                }
                list.update(|rows| rows.extend(page.events));
                next.set(page.next);
            },
        );
    };
    let rows = move || {
        list.get()
            .into_iter()
            .map(|e| {
                view! {
                    <div class="row">
                        <span>{describe(&e)}</span>
                        <code>{device(&e)}</code>
                        <span class="soft">{e.ip.clone().unwrap_or_default()} " " {local_time(e.time.0)}</span>
                    </div>
                }
            })
            .collect_view()
    };
    view! {
        <section class="card wide">
            <p class="eyebrow">"Activity"</p>
            <h2>"Was it you?"</h2>
            <p class="soft">"Logins, and changes to your passkeys and devices. If you see one that was not you, replace your identity key below."</p>
            <Act id="activity" label="Show my activity" on=move || load(None) />
            <div class="rows" id="events">{rows}</div>
            <Show when=move || next.get().is_some()>
                <Act class="plain" label="Show more" on=move || load(next.get_untracked()) />
            </Show>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_name_follows_the_rules_of_the_server() {
        assert!(device_name_ok(" work laptop "));
        assert!(device_name_ok(&"é".repeat(64)));
        for bad in ["", "   ", "a\nb", "a\u{7}b"] {
            assert!(!device_name_ok(bad), "{bad:?}");
        }
        assert!(!device_name_ok(&"x".repeat(65)));
    }
}
