use leptos::attr::custom::custom_attribute;
use std::time::Duration;

use leptos::prelude::*;

use crate::ctx::{Ctx, Place};

const ARMED: Duration = Duration::from_secs(6);

#[component]
pub fn Act<F: Fn() + Send + Sync + 'static>(
    #[prop(into)] label: Signal<String>,
    #[prop(optional, into)] id: Option<String>,
    #[prop(optional, into)] class: String,
    on: F,
) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    view! {
        <button type="button" id=id class=class disabled=move || ctx.is_busy() on:click=move |_| on()>
            {move || label.get()}
        </button>
    }
}

#[component]
pub fn Confirm<F: Fn() + Send + Sync + 'static>(
    label: &'static str,
    sure: &'static str,
    #[prop(optional, into)] class: String,
    on: F,
) -> impl IntoView {
    let armed = RwSignal::new(false);
    let press = move || {
        if armed.get_untracked() {
            armed.set(false);
            on();
        } else {
            armed.set(true);
            set_timeout(
                move || {
                    armed.try_set(false);
                },
                ARMED,
            );
        }
    };
    let text = Signal::derive(move || String::from(if armed.get() { sure } else { label }));
    view! { <Act label=text class=class on=press /> }
}

#[component]
pub fn Field(
    label: &'static str,
    id: &'static str,
    value: RwSignal<String>,
    #[prop(optional)] hint: &'static str,
) -> impl IntoView {
    view! {
        <label>
            {label}
            <input
                id=id
                autocomplete="off"
                autocapitalize="none"
                {..custom_attribute("autocorrect", "off")}
                spellcheck="false"
                placeholder=hint
                prop:value=value
                on:input=move |e| value.set(event_target_value(&e))
            />
        </label>
    }
}

/// The label of a copy button: what the last copy did.
pub fn copy_label(copied: Option<bool>) -> &'static str {
    match copied {
        None => "Copy",
        Some(true) => "Copied",
        Some(false) => "Failed",
    }
}

/// Copies `text` and shows the result in `copied` for two seconds. Call it in the click handler: the copy must
/// start there (see `browser::copy`).
pub fn copy(text: &str, copied: RwSignal<Option<bool>>, done: impl FnOnce(bool) + 'static) {
    let copying = crate::browser::copy(text);
    leptos::task::spawn_local(async move {
        let ok = copying.await;
        copied.try_set(Some(ok));
        set_timeout(
            move || {
                copied.try_set(None);
            },
            Duration::from_secs(2),
        );
        done(ok);
    });
}

#[component]
pub fn Copyable(text: String) -> impl IntoView {
    let copied = RwSignal::new(None);
    let shown = text.clone();
    let click = move |_| copy(&text, copied, |_| {});
    view! {
        <span class="copyable">
            <code>{shown}</code>
            <button type="button" class="small plain swap" on:click=click>{move || copy_label(copied.get())}</button>
        </span>
    }
}

/// The refusal of an action, next to it.
#[component]
pub fn Refused(place: Place, id: &'static str) -> impl IntoView {
    view! {
        <Show when=move || !place.text().is_empty()>
            <p class="warn" role="alert" id=id>{move || place.text()}</p>
        </Show>
    }
}
