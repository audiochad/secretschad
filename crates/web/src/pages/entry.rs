use leptos::attr::custom::custom_attribute;
use leptos::prelude::*;
use secrets_client::Error;
use secrets_client::accounts::{RecoveryKey, Unconfirmed, confirm_recovery_key};

use crate::browser;
use crate::ctx::Ctx;
use crate::login;
use crate::ui::{Act, Field};

#[component]
pub fn Poster() -> impl IntoView {
    view! {
        <aside class="poster" aria-hidden="true">
            <p>"Your secrets."</p>
            <div><img src="/lock.svg" alt="" /></div>
            <p>"Your keys, and nobody else’s."</p>
        </aside>
    }
}

#[component]
pub fn LogIn(on_device: bool) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let open = RwSignal::new(false);
    leptos::task::spawn_local(async move {
        open.try_set(login::signup_open().await);
    });
    let log_in = move || {
        ctx.task(async move {
            let login = login::sign_in(ctx).await?;
            ctx.enter(login).await;
            Ok(())
        });
    };
    view! {
        <section class="card">
            <p class="eyebrow">{if on_device { "Device login" } else { "Member access" }}</p>
            <h1>"Welcome back."</h1>
            <p class="soft">
                {if on_device { "Log in to see which device asks for access." } else { "Log in to open your account." }}
            </p>
            <Act id="login" label="Log in with a passkey" on=log_in />
            <p class="foot"><a href="/recover/">"Lost your passkey?"</a></p>
            <Show when=move || open.get()>
                <p class="foot"><a href="/signup" id="signup-link">"No account yet? Create one."</a></p>
            </Show>
        </section>
    }
}

/// What a refusal of an open signup means for the person.
fn signup_refusal(e: Error) -> Error {
    let Error::Status { code, .. } = &e else { return e };
    Error::Invalid(match code.as_str() {
        "wrong_code" => "That code is wrong. Ask for a new code.",
        "ceremony" => "That code is used up or too old. Ask for a new code.",
        "too_many_codes" => "Too many codes for this address today. Try again tomorrow.",
        "rate_limited" => "Too many signups right now. Try again later.",
        "domain_refused" => "This server does not take signups from the domain of this address.",
        "signup_closed" => "This server creates accounts by invite only. Ask an admin for an invite.",
        "invalid_request" => "This is not a valid email address. Use ASCII only.",
        _ => return e,
    })
}

#[component]
pub fn Signup(invite: String) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let name = RwSignal::new(String::new());
    let recovery = RwSignal::new(None::<String>);
    let confirmed = RwSignal::new(false);
    let opened = invite.is_empty();
    let invite = RwSignal::new(invite);
    let submit = move || {
        ctx.task(async move {
            let typed = name.get_untracked();
            let name_ok =
                !typed.trim().is_empty() && typed.chars().count() <= 64 && !typed.chars().any(char::is_control);
            if !name_ok {
                return Err(Error::Invalid("Choose a display name of at most 64 characters."));
            }
            let (login, key) = match login::sign_up(ctx, &invite.get_untracked(), &typed).await {
                Err(Error::Status { code, .. }) if code == "invalid_request" => {
                    return Err(Error::Invalid(
                        "This invite is from before email addresses. Ask an admin for a new invite.",
                    ));
                }
                other => other?,
            };
            recovery.set(Some(key));
            ctx.enter(login).await;
            Ok(())
        });
    };
    let saved = move || {
        recovery.set(None);
        confirmed.set(true);
        ctx.message.set(String::new());
    };
    view! {
        {opened.then(|| view! { <ProveAddress invite /> })}
        <Show when=move || ctx.who.get().is_none() && !invite.get().is_empty()>
            <section class="card">
                <p class="eyebrow">{if opened { "Sign up" } else { "Invitation" }}</p>
                <h1>"Join in."</h1>
                <p class="soft">"Your account uses the email address that the invite was made for, or that your code proved. Choose the name that others see, then create a passkey."</p>
                <p class="soft">"After the passkey, you get a recovery key. It is the only way back into your account if you lose your passkeys."</p>
                <Field label="Display name" id="new-name" value=name />
                <Act id="signup" label="Create a passkey" on=submit />
            </section>
        </Show>
        <section class="card wide" hidden=move || recovery.get().is_none()>
            <p class="eyebrow">"Recovery key"</p>
            <h2>"Save your recovery key."</h2>
            <SaveKey recovery saved />
        </section>
        <Show when=move || confirmed.get()>
            <section class="card wide">
                <h2 id="done">"Your account is ready."</h2>
                <p><a class="button" href="/">"Open my projects"</a></p>
            </section>
        </Show>
    }
}

/// Open signup: the person proves an address with a mailed code, and gets the invite for it.
#[component]
fn ProveAddress(invite: RwSignal<String>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let open = RwSignal::new(None::<bool>);
    let (email, code) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let state = RwSignal::new(None::<(String, u64)>);
    leptos::task::spawn_local(async move {
        open.try_set(Some(login::signup_open().await));
    });
    let send = move || {
        ctx.task(async move {
            let started = login::signup_code(&email.get_untracked()).await.map_err(signup_refusal)?;
            code.set(String::new());
            state.set(Some((started.state, started.minutes)));
            Ok(())
        });
    };
    let check = move || {
        let Some((s, _)) = state.get_untracked() else { return };
        ctx.task(async move {
            let found = login::signup_invite(&s, &code.get_untracked()).await;
            state.set(None);
            invite.set(found.map_err(signup_refusal)?);
            Ok(())
        });
    };
    let asking = move || ctx.who.get().is_none() && invite.get().is_empty();
    view! {
        <Show when=move || asking() && open.get() == Some(false)>
            <section class="card" id="signup-closed">
                <p class="eyebrow">"Sign up"</p>
                <h1>"By invite only."</h1>
                <p class="soft">"This server creates accounts by invite only. Ask an admin of this server for an invite to your email address."</p>
            </section>
        </Show>
        <Show when=move || asking() && open.get() == Some(true)>
            <section class="card" id="signup-open">
                <p class="eyebrow">"Sign up"</p>
                <h1>"Create an account."</h1>
                <Show
                    when=move || state.get().is_some()
                    fallback=move || view! {
                        <p class="soft">"Enter your email address. The server mails a code to it, to prove that it is yours. The address never logs you in."</p>
                        <Field label="Email address" id="signup-email" value=email hint="you@example.com" />
                        <Act id="signup-send" label="Send a code" on=send />
                    }
                >
                    <p class="soft">"If this address can sign up, we sent a code to " {move || email.get()} ". It works once, for " {move || state.get().map(|(_, m)| m)} " minutes. If the address has an account already, the mail says so instead."</p>
                    <Field label="Code" id="signup-code" value=code hint="123456" />
                    <div class="actions">
                        <Act id="signup-check" label="Confirm the address" on=check />
                        <button type="button" class="plain" on:click=move |_| state.set(None)>"Send a new code"</button>
                    </div>
                </Show>
            </section>
        </Show>
    }
}

const KEY_FILE: &str = "secrets-recovery-key.txt";

fn unconfirmed(why: Unconfirmed) -> &'static str {
    match why {
        Unconfirmed::Length => "That key is too short or too long. A recovery key has 14 groups of 4 characters.",
        Unconfirmed::Character => {
            "That key has a character that a recovery key never has. Check it against your saved copy."
        }
        Unconfirmed::Typo => "That key has a typo. Check each group against your saved copy.",
        Unconfirmed::Other => "That is a recovery key, but a different one. Use the key shown above.",
    }
}

fn key_file(key: &str, email: Option<String>) -> String {
    let origin = browser::location().map_or_default(|(origin, _, _)| origin);
    let account = email.map_or_default(|e| format!("Account: {e}\n"));
    let text = format!("secrets recovery key\n{account}Web app: {origin}\n\n{key}\n");
    format!("data:text/plain;charset=utf-8,{}", String::from(js_sys::encode_uri_component(&text)))
}

#[component]
pub fn SaveKey<F: Fn() + Copy + Send + Sync + 'static>(recovery: RwSignal<Option<String>>, saved: F) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let typed = RwSignal::new(String::new());
    let copied = RwSignal::new(false);
    let shown = move || recovery.get().unwrap_or_default();
    let confirm = move || {
        let Ok(key) = RecoveryKey::parse(&recovery.get_untracked().unwrap_or_default()) else { return };
        match confirm_recovery_key(&key, &typed.get_untracked()) {
            Ok(()) => {
                typed.set(String::new());
                copied.set(false);
                saved();
            }
            Err(why) => ctx.message.set(unconfirmed(why).into()),
        }
    };
    let copy = move |_| {
        let text = recovery.get_untracked().unwrap_or_default();
        leptos::task::spawn_local(async move { copied.set(browser::copy(&text).await) });
    };
    let print = move |_| {
        if let Some(w) = web_sys::window() {
            w.print().ok();
        }
    };
    let file = move || key_file(&shown(), ctx.who.get().and_then(|w| w.email));
    view! {
        <Show when=move || recovery.get().is_some()>
            <div class="key-sheet">
                <p>"Save this recovery key now. It is shown only once, and it is the only way back if you lose your passkeys."</p>
                <ol id="recovery" class="key-grid" data-key=shown>
                    {move || shown().split('-').map(|group| view! { <li><code>{group.to_owned()}</code></li> }).collect_view()}
                </ol>
                <div class="actions key-actions">
                    <button type="button" id="copy-key" on:click=copy>
                        {move || if copied.get() { "Copied" } else { "Copy" }}
                    </button>
                    <a class="button" id="download-key" download=KEY_FILE href=file>"Download .txt"</a>
                    <button type="button" id="print-key" on:click=print>"Print"</button>
                </div>
                <p class="soft">"A password manager or a printed copy in a safe place works best."</p>
            </div>
            <label>
                <span>"Paste or type your recovery key. Case, spaces and dashes do not matter."</span>
                <input
                    id="confirm-key"
                    autocomplete="off"
                    autocapitalize="characters"
                    {..custom_attribute("autocorrect", "off")}
                    spellcheck="false"
                    prop:value=typed
                    on:input=move |e| typed.set(event_target_value(&e))
                />
            </label>
            <Act id="saved" label="Check and continue" on=confirm />
        </Show>
    }
}

#[component]
pub fn Recover() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let (email, key) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let submit = move || {
        ctx.task(async move {
            let login = login::recover(ctx, &email.get_untracked(), &key.get_untracked()).await?;
            key.set(String::new());
            ctx.enter(login).await;
            Ok(())
        });
    };
    view! {
        <Show when=move || ctx.who.get().is_none()>
            <section class="card">
                <p class="eyebrow">"Recovery"</p>
                <h1>"Get back in."</h1>
                <p class="soft">"The recovery key opens your account and creates a new passkey."</p>
                <Field label="Email address" id="recover-email" value=email hint="you@example.com" />
                <Field label="Recovery key" id="recover-key" value=key />
                <Act id="recover" label="Recover" on=submit />
                <p class="foot"><a href="/">"Back to login"</a></p>
            </section>
        </Show>
    }
}
