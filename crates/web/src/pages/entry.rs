use auth_chad_client::browser::WebDraws;
use leptos::attr::custom::custom_attribute;
use leptos::prelude::*;
use secrets_client::Draws as _;

use crate::ctx::Ctx;
use crate::login;
use crate::ui::{Act, Field};

fn pick_groups() -> [usize; 4] {
    let mut left: Vec<usize> = (1..=14).collect();
    let mut out = [0; 4];
    for slot in &mut out {
        let mut b = [0; 8];
        WebDraws.fill("group", &mut b);
        *slot = left.remove(usize::try_from(u64::from_le_bytes(b) % left.len() as u64).unwrap_or(0));
    }
    out.sort_unstable();
    out
}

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
        </section>
    }
}

#[component]
pub fn Signup(invite: String) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let (handle, name) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let recovery = RwSignal::new(None::<String>);
    let confirmed = RwSignal::new(false);
    let invite = StoredValue::new(invite);
    let submit = move || {
        ctx.task(async move {
            let (login, key) =
                login::sign_up(ctx, &invite.get_value(), &handle.get_untracked(), &name.get_untracked()).await?;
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
        <Show when=move || ctx.who.get().is_none()>
            <section class="card">
                <p class="eyebrow">"Invitation"</p>
                <h1>"Join in."</h1>
                <p class="soft">"Choose a handle, then create a passkey."</p>
                <Field label="Handle" id="new-handle" value=handle />
                <Field label="Display name" id="new-name" value=name />
                <Act id="signup" label="Create a passkey" on=submit />
            </section>
        </Show>
        <section class="card wide" hidden=move || recovery.get().is_none()>
            <p class="eyebrow">"Recovery key"</p>
            <h2>"Write this down."</h2>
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

#[component]
pub fn SaveKey<F: Fn() + Copy + Send + Sync + 'static>(recovery: RwSignal<Option<String>>, saved: F) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let typed = RwSignal::new(String::new());
    let wanted = pick_groups();
    let confirm = move || {
        let key = recovery.get_untracked().unwrap_or_default();
        let groups: Vec<&str> = key.split('-').collect();
        let want: Vec<&str> = wanted.iter().filter_map(|i| groups.get(i - 1).copied()).collect();
        let text = typed.get_untracked().to_uppercase();
        let got: Vec<&str> = text.split([' ', '-']).filter(|s| !s.is_empty()).collect();
        if got == want {
            typed.set(String::new());
            saved();
        } else {
            ctx.message.set("Those groups do not match.".into());
        }
    };
    view! {
        <Show when=move || recovery.get().is_some()>
            <p>"Save this recovery key now. It is shown only once, and it is the only way back if you lose your passkeys."</p>
            <code id="recovery" class="key">{move || recovery.get()}</code>
            <label>
                <span>"Type groups " <span id="wanted">{wanted.map(|i| i.to_string()).join(", ")}</span></span>
                <input
                    id="groups"
                    autocomplete="off"
                    {..custom_attribute("autocorrect", "off")}
                    spellcheck="false"
                    on:input=move |e| typed.set(event_target_value(&e))
                />
            </label>
            <Act id="saved" label="I saved it" on=confirm />
        </Show>
    }
}

#[component]
pub fn Recover() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let (handle, key) = (RwSignal::new(String::new()), RwSignal::new(String::new()));
    let submit = move || {
        ctx.task(async move {
            let login = login::recover(ctx, &handle.get_untracked(), &key.get_untracked()).await?;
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
                <Field label="Handle" id="recover-handle" value=handle />
                <Field label="Recovery key" id="recover-key" value=key />
                <Act id="recover" label="Recover" on=submit />
                <p class="foot"><a href="/">"Back to login"</a></p>
            </section>
        </Show>
    }
}
