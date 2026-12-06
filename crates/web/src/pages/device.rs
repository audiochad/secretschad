use leptos::prelude::*;
use secrets_api::ScopeDto;
use secrets_client::{DeviceRequest, Error};
use secrets_core::id::{Env, Id, Project};
use secrets_core::keys::PublicKeys;
use secrets_core::log::{Access, EnvStatus, Role};

use crate::ctx::{Ctx, Place};
use crate::login::{Chosen, Login};
use crate::ui::{Act, Copyable, Field, Refused};

#[derive(Clone)]
struct Request {
    view: DeviceRequest,
    keys: PublicKeys,
    asks: String,
    /// What the approver can give, if the machine asks for no project.
    choices: Vec<Choice>,
}

#[derive(Clone, PartialEq, Eq)]
struct Choice {
    project: Id<Project>,
    name: String,
    envs: Vec<(Id<Env>, String)>,
}

/// The projects that this person owns.
async fn choices(login: &mut Login) -> Result<Vec<Choice>, Error> {
    let mut out = Vec::new();
    for id in login.api.project_ids().await? {
        let found = login.api.project(&id, &mut login.pins).await;
        let state = match found {
            Ok(p) => p.state,
            Err(Error::Integrity(_)) => continue,
            Err(e) => return Err(e),
        };
        let live = state.envs().iter().filter(|e| e.status != EnvStatus::Deleted);
        let envs: Vec<_> = live.map(|e| (e.id, e.name.clone())).collect();
        if !envs.is_empty() && state.member(login.user()).is_some_and(|m| m.role == Role::Owner) {
            out.push(Choice { project: id, name: state.name().to_owned(), envs });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

async fn describe(login: &mut Login, view: &DeviceRequest) -> Result<String, Error> {
    match &view.scope {
        ScopeDto::User => Ok("your full account".into()),
        ScopeDto::Unassigned => Ok("environments that you choose".into()),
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
fn Choose(
    choices: Signal<Vec<Choice>>,
    project: RwSignal<Option<Id<Project>>>,
    envs: RwSignal<Vec<Id<Env>>>,
    write: RwSignal<bool>,
) -> impl IntoView {
    let pick = move |text: String| {
        envs.set(Vec::new());
        project.set(Id::parse(&text).ok());
    };
    let rows = move || {
        let chosen = project.get();
        choices.with(|all| all.iter().find(|c| Some(c.project) == chosen).map(|c| c.envs.clone())).unwrap_or_default()
    };
    let toggle = move |env: Id<Env>, on: bool| {
        envs.update(|list| {
            list.retain(|e| *e != env);
            if on {
                list.push(env);
            }
        });
    };
    view! {
        <div class="panel" id="choose">
            <Show when=move || choices.with(Vec::is_empty)>
                <p class="warn">"You own no project. Create one first, or ask an owner to approve."</p>
            </Show>
            <label>
                "Project"
                <select id="device-project" on:change=move |e| pick(event_target_value(&e))>
                    <option value="" selected=move || project.get().is_none()>"Choose a project"</option>
                    <For each=move || choices.get() key=|c| c.project let:c>
                        <option value=c.project.to_string() selected=move || project.get() == Some(c.project)>
                            {c.name.clone()}
                        </option>
                    </For>
                </select>
            </label>
            <ul class="rows" id="device-envs">
                <For each=rows key=|(id, _)| *id let:env>
                    <li>
                        <label class="check">
                            <input
                                type="checkbox"
                                prop:checked=move || envs.with(|list| list.contains(&env.0))
                                on:change=move |e| toggle(env.0, event_target_checked(&e))
                            />
                            <span>{env.1}</span>
                        </label>
                    </li>
                </For>
            </ul>
            <label>
                "Access"
                <select id="device-access" on:change=move |e| write.set(event_target_value(&e) == "read-write")>
                    <option value="read" selected=move || !write.get()>"read"</option>
                    <option value="read-write" selected=move || write.get()>"read and write"</option>
                </select>
            </label>
        </div>
    }
}

#[component]
pub fn Device(code: String) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let code = RwSignal::new(code);
    let request = RwSignal::new(None::<Request>);
    let done = RwSignal::new(None::<Done>);
    let project = RwSignal::new(None::<Id<Project>>);
    let envs = RwSignal::new(Vec::<Id<Env>>::new());
    let write = RwSignal::new(false);
    let show = move || {
        let code = code.get_untracked().trim().to_uppercase();
        ctx.run(
            async move |login: &mut Login| {
                let (view, keys) = login.api.device_request(&code).await?;
                let asks = describe(login, &view).await?;
                let choices = if view.scope == ScopeDto::Unassigned { choices(login).await? } else { Vec::new() };
                Ok(Request { view, keys, asks, choices })
            },
            move |found| {
                let only = Some(&found.choices).filter(|c| c.len() == 1).and_then(|c| c.first());
                project.set(only.map(|c| c.project));
                envs.set(Vec::new());
                write.set(false);
                request.set(Some(found));
            },
        );
    };
    let refused = Place::new("This project has as many machines as this server allows.");
    let accept = move || {
        let code = code.get_untracked().trim().to_uppercase();
        let Some(r) = request.get_untracked() else { return };
        let next = if r.view.scope == ScopeDto::User && !r.view.again { Done::AsksIdentity } else { Done::Approved };
        let access = if write.get_untracked() { Access::ReadWrite } else { Access::Read };
        let chosen = project
            .get_untracked()
            .map(|project| Chosen { project, envs: envs.get_untracked().into_iter().map(|e| (e, access)).collect() });
        ctx.run_at(
            refused,
            async move |login: &mut Login| login.approve(ctx, &code, &r.view, &r.keys, chosen).await,
            move |()| {
                request.set(None);
                done.set(Some(next));
            },
        );
    };
    let deny = move || {
        let code = code.get_untracked().trim().to_uppercase();
        ctx.run(
            async move |login: &mut Login| login.api.deny_device(&code).await,
            move |()| {
                request.set(None);
                done.set(Some(Done::Denied));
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
                <h2>"Approve this device?"</h2>
                <p class="warn">"Approve only if you started this on a device you control, just now."</p>
                <Show when=move || request.with(|r| r.as_ref().is_some_and(|r| r.view.again))>
                    <p id="device-again">"This device is yours already. It asks again to keep your identity key in a post-quantum (X-Wing) envelope. Compare the fingerprint that `secrets-chad device upgrade` shows: it covers the new key."</p>
                </Show>
                <dl class="facts">
                    <dt>"Device name"</dt>
                    <dd id="device-name">{move || request.get().map(|r| r.view.device_name)}</dd>
                    <dt>"Device fingerprint"</dt>
                    <dd><code id="device-fingerprint">{move || request.get().map(|r| r.view.fingerprint)}</code></dd>
                    <dt>"It asks for"</dt>
                    <dd id="device-scope">{move || request.get().map(|r| r.asks)}</dd>
                    <dt>"From the address"</dt>
                    <dd><code id="device-ip">{move || request.get().map(|r| r.view.ip.unwrap_or_else(|| "unknown".into()))}</code></dd>
                    <dt>"Program"</dt>
                    <dd id="device-client">{move || request.get().map(|r| r.view.client_info)}</dd>
                    <dt>"Asked at"</dt>
                    <dd>{move || request.get().map(|r| crate::browser::local_time(r.view.created))}</dd>
                </dl>
                <Show when=move || request.with(|r| r.as_ref().is_some_and(|r| r.view.scope == ScopeDto::Unassigned))>
                    <Choose choices=Signal::derive(move || request.get().map_or_default(|r| r.choices)) project envs write />
                </Show>
                <div class="actions">
                    <Act id="approve" class="lime" label="Approve" on=accept />
                    <Act id="deny" class="plain" label="Deny" on=deny />
                </div>
                <Refused place=refused id="approve-refused" />
            </section>
        </Show>
        <Outcome done />
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Done {
    /// A new user device: its terminal asks for the account identity fingerprint, to check the identity key that it
    /// received (spec §7.5).
    AsksIdentity,
    /// A machine, or a user device that moved its envelope: the terminal finishes without a question.
    Approved,
    Denied,
}

/// The answer after an approval or a denial.
#[component]
fn Outcome(done: RwSignal<Option<Done>>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    view! {
        <Show when=move || done.get() == Some(Done::AsksIdentity)>
            <section class="card wide">
                <h2>"Approved."</h2>
                <p id="approved">"Your terminal now asks for the account identity fingerprint. Type it there. It differs from the device fingerprint that you compared before. It proves that the device received your identity key."</p>
                <dl class="facts">
                    <dt>"Account identity fingerprint"</dt>
                    <dd id="identity-fingerprint">{move || ctx.who.get().map(|w| view! { <Copyable text=w.fingerprint /> })}</dd>
                </dl>
            </section>
        </Show>
        <Show when=move || done.get() == Some(Done::Approved)>
            <section class="card wide">
                <h2>"Approved."</h2>
                <p id="approved">"Go back to your terminal. It finishes on its own."</p>
            </section>
        </Show>
        <Show when=move || done.get() == Some(Done::Denied)>
            <section class="card wide">
                <h2 id="denied">"Denied."</h2>
                <p>"That device gets nothing."</p>
            </section>
        </Show>
    }
}
