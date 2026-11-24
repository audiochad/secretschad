use leptos::prelude::*;
use secrets_api::{DeviceRequestView, ScopeDto};
use secrets_client::Error;
use secrets_core::keys::PublicKeys;
use secrets_core::log::Access;

use crate::ctx::Ctx;
use crate::login::Login;
use crate::ui::{Act, Field};

#[derive(Clone)]
struct Request {
    view: DeviceRequestView,
    keys: PublicKeys,
    asks: String,
}

async fn describe(login: &mut Login, view: &DeviceRequestView) -> Result<String, Error> {
    match &view.scope {
        ScopeDto::User => Ok("your full account".into()),
        ScopeDto::Machine { project_id, envs } => {
            let ws = login.open(project_id).await?;
            let mut list = Vec::with_capacity(envs.len());
            for e in envs {
                let env = ws.project.state.env(&e.env_id).ok_or(Error::NotFound("environment"))?;
                let access = if e.access == Access::Read { "read" } else { "read and write" };
                list.push(format!("{} ({access})", env.name));
            }
            Ok(format!("project {}: {}", ws.project.state.name(), list.join(", ")))
        }
    }
}

#[component]
pub fn Device(code: String) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let code = RwSignal::new(code);
    let request = RwSignal::new(None::<Request>);
    let done = RwSignal::new(None::<bool>);
    let show = move || {
        let code = code.get_untracked().trim().to_uppercase();
        ctx.run(
            async move |login: &mut Login| {
                let (view, keys) = login.api.device_request(&code).await?;
                let asks = describe(login, &view).await?;
                Ok(Request { view, keys, asks })
            },
            move |found| request.set(Some(found)),
        );
    };
    let accept = move || {
        let code = code.get_untracked().trim().to_uppercase();
        let Some(r) = request.get_untracked() else { return };
        ctx.run(
            async move |login: &mut Login| login.approve(ctx, &code, &r.view, &r.keys).await,
            move |()| {
                request.set(None);
                done.set(Some(true));
            },
        );
    };
    let deny = move || {
        let code = code.get_untracked().trim().to_uppercase();
        ctx.run(
            async move |login: &mut Login| login.api.deny_device(&code).await,
            move |()| {
                request.set(None);
                done.set(Some(false));
            },
        );
    };
    view! {
        <Show when=move || done.get().is_none() && request.get().is_none()>
            <section class="card wide">
                <p class="eyebrow">"Device login"</p>
                <h2>"Which device?"</h2>
                <Field label="Code" id="code" value=code />
                <Act id="show" label="Show the request" on=show />
            </section>
        </Show>
        <Show when=move || request.get().is_some()>
            <section class="card wide">
                <p class="eyebrow">"Request"</p>
                <h2 id="device-name">{move || request.get().map(|r| r.view.device_name)}</h2>
                <p class="warn">"Approve only if you started this on a device you control, just now."</p>
                <dl class="facts">
                    <dt>"Device fingerprint"</dt>
                    <dd><code id="device-fingerprint">{move || request.get().map(|r| r.view.fingerprint)}</code></dd>
                    <dt>"It asks for"</dt>
                    <dd id="device-scope">{move || request.get().map(|r| r.asks)}</dd>
                </dl>
                <div class="actions">
                    <Act id="approve" class="lime" label="Approve" on=accept />
                    <Act id="deny" class="plain" label="Deny" on=deny />
                </div>
            </section>
        </Show>
        <Show when=move || done.get() == Some(true)>
            <section class="card wide">
                <h2>"Approved."</h2>
                <p id="approved">"Compare the identity fingerprint below with your terminal."</p>
                <code class="key">{move || ctx.who.get().map(|w| w.fingerprint)}</code>
            </section>
        </Show>
        <Show when=move || done.get() == Some(false)>
            <section class="card wide">
                <h2 id="denied">"Denied."</h2>
                <p>"That device gets nothing."</p>
            </section>
        </Show>
    }
}
