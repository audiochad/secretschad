use std::collections::BTreeMap;
use std::rc::Rc;

use leptos::prelude::*;
use secrets_client::plan::{self, Trigger};
use secrets_client::{Error, Machine, Secret, Workspace, machines};
use secrets_core::id::{Device, Env, Id, Project as ProjectKind, User};
use secrets_core::log::{EnvStatus, Environment, Role};
use secrets_core::record::Writer;

use crate::ctx::{Ctx, Place};
use crate::login::Login;
use crate::route::{self, Tab};
use crate::ui::Act;

mod audit;
mod log;
mod machines;
mod people;
mod rewrap;
mod secrets;
mod settings;

pub const fn role_name(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Writer => "writer",
        Role::Reader => "reader",
    }
}

pub fn parse_role(text: &str) -> Role {
    match text {
        "owner" => Role::Owner,
        "writer" => Role::Writer,
        _ => Role::Reader,
    }
}

pub struct Loaded {
    ws: Workspace,
    people: BTreeMap<Id<User>, String>,
    pending: Vec<Id<Env>>,
    machines: Vec<Machine>,
    me: Id<User>,
    env: Option<Id<Env>>,
    secrets: Vec<Secret>,
    /// The `x25519` wraps that the server lists for an owner and that the owner can seal again now; 0 for others.
    rewraps: usize,
}

impl Loaded {
    fn role(&self) -> Option<Role> {
        self.ws.project.state.member(&self.me).map(|m| m.role)
    }

    fn owner(&self) -> bool {
        self.role() == Some(Role::Owner)
    }

    fn can_write(&self) -> bool {
        self.role().is_some_and(Role::can_write)
    }

    fn envs(&self) -> impl Iterator<Item = &Environment> {
        self.ws.project.state.envs().iter().filter(|e| e.status != EnvStatus::Deleted)
    }

    fn due(&self, env: &Id<Env>) -> bool {
        self.pending.contains(env)
            || self.ws.project.state.env(env).is_some_and(|e| e.status == EnvStatus::RotationRequired)
    }

    fn person(&self, id: &Id<User>) -> String {
        self.people.get(id).cloned().unwrap_or_else(|| id.to_string())
    }

    fn people_of(&self, ids: &[Id<User>]) -> String {
        ids.iter().map(|u| self.person(u)).collect::<Vec<_>>().join(", ")
    }

    fn machine(&self, id: &Id<Device>) -> String {
        self.machines.iter().find(|m| m.device == *id).map_or_else(|| id.to_string(), |m| m.name.clone())
    }

    fn writer(&self, w: &Writer) -> String {
        match w {
            Writer::User(u) => self.person(u),
            Writer::Device(d) => d.to_string(),
        }
    }

    fn env_name(&self, id: &Id<Env>) -> String {
        self.ws.project.state.env(id).map_or_else(|| id.to_string(), |e| e.name.clone())
    }

    fn secret(&self, id: &Id<secrets_core::id::Secret>) -> Option<&Secret> {
        self.secrets.iter().find(|s| s.record.body.secret_id == *id)
    }
}

async fn load(login: &mut Login, ctx: Ctx, id: &Id<ProjectKind>, env: Option<Id<Env>>) -> Result<Loaded, Error> {
    let ws = login.open(id).await?;
    let label = |p: secrets_api::UserDto| match p.email {
        Some(email) => (p.user_id, format!("{} ({email})", p.display_name)),
        None => (p.user_id, p.display_name),
    };
    let people: BTreeMap<_, _> = login.api.people(id).await?.into_iter().map(label).collect();
    let pending = login.api.pending_rotations(id).await?;
    let me = *login.user();
    let state = &ws.project.state;
    let owner = state.member(&me).is_some_and(|m| m.role == Role::Owner);
    let named = if owner && !state.grants().is_empty() { login.api.machines(id).await? } else { Vec::new() };
    let machines = machines(state, &named);
    let rewraps = if owner {
        match login.api.rewraps(&ws.project).await {
            Ok(slots) => plan::rewrap_ready(ws.parts(), &slots),
            // A server from before re-wraps does not know the route.
            Err(Error::Status { status: 404 | 405, .. }) => 0,
            Err(e) => return Err(e),
        }
    } else {
        0
    };
    for r in ws.project.rekeyed.iter().filter(|r| r.user != me) {
        let who = people.get(&r.user).cloned().unwrap_or_else(|| r.user.to_string());
        ctx.notices.update(|n| {
            n.push(format!(
                "{who} replaced their identity key. Compare the new fingerprint with them over another channel: {}",
                r.fpr
            ));
        });
    }
    let live = |e: &Id<Env>| state.env(e).is_some_and(|e| e.status != EnvStatus::Deleted);
    let first = state.envs().iter().find(|e| e.status != EnvStatus::Deleted).map(|e| e.id);
    let env = env.filter(live).or(first);
    let secrets = match &env {
        Some(env) => login.api.secrets(&ws.project, env, &ws.keys, &mut login.pins).await?,
        None => Vec::new(),
    };
    Ok(Loaded { ws, people, pending, machines, me, env, secrets, rewraps })
}

#[derive(Clone, Copy)]
pub struct Page {
    ctx: Ctx,
    id: Id<ProjectKind>,
    data: RwSignal<Option<Rc<Loaded>>, LocalStorage>,
}

impl Page {
    fn now(self) -> Option<Rc<Loaded>> {
        self.data.get_untracked()
    }

    fn with<T>(self, f: impl FnOnce(&Loaded) -> T) -> Option<T> {
        self.data.with(|d| d.as_deref().map(f))
    }

    fn owner(self) -> bool {
        self.with(Loaded::owner).unwrap_or(false)
    }

    fn can_write(self) -> bool {
        self.with(Loaded::can_write).unwrap_or(false)
    }

    fn show(self, env: Option<Id<Env>>) {
        let (ctx, id) = (self.ctx, self.id);
        ctx.run(
            async move |login: &mut Login| load(login, ctx, &id, env).await,
            move |d| {
                self.data.try_set(Some(Rc::new(d)));
            },
        );
    }

    fn change(
        self,
        op: impl AsyncFnOnce(&mut Login, &Loaded) -> Result<(), Error> + 'static,
        done: impl FnOnce() + 'static,
    ) {
        self.change_at(Place::default(), op, done);
    }

    fn change_at(
        self,
        place: Place,
        op: impl AsyncFnOnce(&mut Login, &Loaded) -> Result<(), Error> + 'static,
        done: impl FnOnce() + 'static,
    ) {
        let Some(d) = self.now() else { return };
        let (ctx, id) = (self.ctx, self.id);
        ctx.run_at(
            place,
            async move |login: &mut Login| {
                op(login, &d).await?;
                load(login, ctx, &id, d.env).await
            },
            move |d| {
                self.data.try_set(Some(Rc::new(d)));
                done();
            },
        );
    }

    fn rotate(self, env: Id<Env>) {
        self.change(
            async move |login: &mut Login, d: &Loaded| {
                login.api.rotate(&d.ws, &login.identity, Trigger::Manual(&env), &mut login.pins).await.map(|_| ())
            },
            || (),
        );
    }
}

#[component]
pub fn Project(id: Id<ProjectKind>, tab: Memo<Tab>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let page = Page { ctx, id, data: RwSignal::new_local(None) };
    page.show(None);
    Effect::new(move |opened: Option<()>| {
        tab.track();
        if opened.is_some() {
            page.show(untrack(move || page.with(|d| d.env).flatten()));
        }
    });
    let name = move || page.with(|d| d.ws.project.state.name().to_owned());
    let role = move || page.with(|d| d.role().map_or("", role_name));
    view! {
        <section class="card wide">
            <p class="eyebrow"><a href="#/">"Projects"</a></p>
            <div class="head">
                <h1 id="project-title">{name}</h1>
                <span class="badge" id="role">{role}</span>
            </div>
            <nav class="tabs">
                {Tab::ALL
                    .into_iter()
                    .map(|t| {
                        view! {
                            <a href=route::project(&id, t) aria-current=move || (t == tab.get()).then_some("page") class="tab">
                                {t.title()}
                            </a>
                        }
                    })
                    .collect_view()}
            </nav>
            <Show when=move || page.data.with(Option::is_none)>
                <p class="soft">"Loading, checking signatures, decrypting…"</p>
            </Show>
            <Show when=move || page.data.with(Option::is_some)>
                <rewrap::Rewrap page />
                {move || match tab.get() {
                    Tab::Secrets => view! { <secrets::Secrets page /> }.into_any(),
                    Tab::People => view! { <people::People page /> }.into_any(),
                    Tab::Machines => view! { <machines::Machines page /> }.into_any(),
                    Tab::Audit => view! { <audit::Audit page /> }.into_any(),
                    Tab::Log => view! { <log::Log page /> }.into_any(),
                    Tab::Settings => view! { <settings::Settings page /> }.into_any(),
                }}
            </Show>
        </section>
    }
}

#[component]
fn Due(page: Page, env: Id<Env>) -> impl IntoView {
    let due = move || page.with(|d| d.due(&env)).unwrap_or(false);
    view! {
        <Show when=due>
            <div class="warn">
                <p>"The keys of this environment must rotate before anyone can write to it. Someone lost access, or a key changed."</p>
                <Show when=move || page.owner()>
                    <p><Act class="small plain" id="rotate-due" label="Rotate the keys now" on=move || page.rotate(env) /></p>
                </Show>
            </div>
        </Show>
    }
}
