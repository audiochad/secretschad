use leptos::prelude::*;
use secrets_api::{AuditEventDto, DeviceDto, PasskeyDto};
use secrets_client::accounts::NewIdentity;
use secrets_core::encoding::b64_encode;

use crate::browser::local_time;
use crate::ctx::Ctx;
use crate::login::Login;
use crate::net::BrowserEntropy;
use crate::pages::entry::SaveKey;
use crate::ui::{Act, Confirm};

#[component]
pub fn Account() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    view! {
        <section class="card wide">
            <div class="head">
                <div>
                    <p class="eyebrow">"Account"</p>
                    <h1>"@" <span id="handle">{move || ctx.who.get().map(|w| w.handle)}</span></h1>
                </div>
                <Act id="logout" class="plain" label="Log out" on=move || ctx.log_out() />
            </div>
            <dl class="facts">
                <dt>"Identity fingerprint"</dt>
                <dd><code id="fingerprint">{move || ctx.who.get().map(|w| w.fingerprint)}</code></dd>
            </dl>
            <p class="soft">"People who share a project with you compare this fingerprint with you over another channel."</p>
        </section>
        <Passkeys />
        <RecoveryCard />
        <Devices />
        <Activity />
        <ReplaceKey />
    }
}

#[component]
fn Passkeys() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let list = RwSignal::new(Vec::<PasskeyDto>::new());
    let current = RwSignal::new(Vec::<u8>::new());
    let load = move || {
        ctx.run(
            async |l: &mut Login| Ok((l.api.passkeys().await?, l.credential_id().to_vec())),
            move |(found, mine)| {
                current.try_set(mine);
                list.try_set(found);
            },
        );
    };
    load();
    let add = move || ctx.run(async move |l: &mut Login| l.add_passkey(ctx).await, move |()| load());
    let remove = move |id: Vec<u8>| {
        ctx.run(async move |l: &mut Login| l.api.remove_passkey(&id).await, move |()| load());
    };
    view! {
        <section class="card wide">
            <p class="eyebrow">"Passkeys"</p>
            <h2>"How you log in."</h2>
            <p class="soft">"Add a passkey on another device or in another password manager, so that you do not depend on one."</p>
            <ul class="rows" id="passkeys">
                <For each=move || list.get() key=|p| p.credential_id.clone() let:p>
                    <li>
                        <span>"Created " {local_time(p.created)}</span>
                        <code>{b64_encode(&p.credential_id).chars().take(12).collect::<String>()}</code>
                        {
                            let id = p.credential_id.clone();
                            let mine = p.credential_id;
                            move || {
                                if current.get() == mine {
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
    let pending = StoredValue::new_local(None::<secrets_core::recovery::RecoveryKey>);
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
        ctx.run(async move |l: &mut Login| l.api.set_recovery(&l.identity, &key).await, move |()| changed.set(true));
    };
    view! {
        <section class="card wide" id="recovery-card">
            <p class="eyebrow">"Recovery key"</p>
            <h2>"Your way back in."</h2>
            <p class="soft">"A new recovery key replaces the old one. The old one stops working."</p>
            <Act id="new-recovery" label="Make a new recovery key" on=begin />
            <SaveKey recovery saved />
            <Show when=move || changed.get()><p id="recovery-changed" class="key">"Your recovery key is new."</p></Show>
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
        let new = NewIdentity::generate(&BrowserEntropy);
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

#[component]
fn Devices() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let list = RwSignal::new(Vec::<DeviceDto>::new());
    let run = move |revoke: Option<DeviceDto>| {
        ctx.run(
            async move |l: &mut Login| {
                if let Some(d) = revoke {
                    l.api.revoke_my_device(&d.device_id).await?;
                }
                l.api.my_devices().await
            },
            move |found| {
                list.try_set(found);
            },
        );
    };
    run(None);
    view! {
        <section class="card wide">
            <p class="eyebrow">"Devices"</p>
            <h2>"Where you are logged in."</h2>
            <p class="soft">"A revoked device keeps a copy of your identity key. If you lost control of it, replace your identity key below. Otherwise rotate your projects. Writes stop until then."</p>
            <ul class="rows" id="devices">
                <For each=move || list.get() key=|d| (d.device_id, d.revoked) let:d>
                    <li>
                        <span>{d.device_name.clone()}</span>
                        <code>{d.fingerprint.clone()}</code>
                        {if d.revoked {
                            view! { <span class="revoked">"revoked"</span> }.into_any()
                        } else {
                            let target = d;
                            view! {
                                <Confirm
                                    class="revoke small plain"
                                    label="Revoke"
                                    sure="Really revoke?"
                                    on=move || run(Some(target.clone()))
                                />
                            }
                                .into_any()
                        }}
                    </li>
                </For>
            </ul>
            <Show when=move || list.get().is_empty()>
                <p class="soft">"No devices. On a computer, run "<code>"secrets-chad login"</code>"."</p>
            </Show>
        </section>
    }
}

fn describe(e: &AuditEventDto) -> String {
    let text = match e.action.as_str() {
        "signup" => "You created the account",
        "login" => "Login with a passkey",
        "recovery" => "Login with the recovery key",
        "recovery_key_set" => "New recovery key",
        "passkey_add" => "Passkey added",
        "passkey_remove" => "Passkey removed",
        "identity_replace" => "Identity key replaced",
        "device_approve" => "Device approved",
        "device_deny" => "Device denied",
        "device_login" => "Device logged in",
        "device_revoke" => "Device revoked",
        other => other,
    };
    text.into()
}

#[component]
fn Activity() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let list = RwSignal::new(Vec::<AuditEventDto>::new());
    let next = RwSignal::new(None::<u64>);
    let load = move |cursor: Option<u64>| {
        ctx.run(
            async move |l: &mut Login| l.api.account_audit(cursor).await,
            move |page| {
                if cursor.is_none() {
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
                        <code>{e.target_device_id.or(e.device_id).map_or_else(|| "browser".into(), |d| d.to_string())}</code>
                        <span class="soft">{e.ip.clone().unwrap_or_default()} " " {local_time(e.time)}</span>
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
