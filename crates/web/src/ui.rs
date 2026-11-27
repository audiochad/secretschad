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

#[component]
pub fn Copyable(text: String) -> impl IntoView {
    let copied = RwSignal::new(false);
    let shown = text.clone();
    let copy = move |_| {
        let text = text.clone();
        leptos::task::spawn_local(async move {
            if crate::browser::copy(&text).await {
                copied.try_set(true);
                set_timeout(
                    move || {
                        copied.try_set(false);
                    },
                    Duration::from_secs(2),
                );
            }
        });
    };
    view! {
        <span class="copyable">
            <code>{shown}</code>
            <button type="button" class="small plain" on:click=copy>{move || if copied.get() { "Copied" } else { "Copy" }}</button>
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
