mod js;
mod net;
mod passkey;

use std::rc::Rc;
use std::time::Duration;

use leptos::prelude::*;
use leptos::task::spawn_local;
use secrets_api::{AuditEventDto, DeviceDto, DeviceRequestView, ScopeDto, SessionResponse};
use secrets_client::accounts::{NewAccount, NewIdentity, Recovery, unlock};
use secrets_client::plan::{self, Opened, Owner};
use secrets_client::{Api, Entropy, Error, Http, Identity, Pins, Request};
use secrets_core::keys::{PublicKeys, SigningKey};
use secrets_core::log::Access;
use serde::Deserialize;

use crate::net::{BrowserClock, BrowserEntropy, Fetch};

type WebApi = Api<Fetch, BrowserClock, BrowserEntropy>;

#[derive(Deserialize)]
struct Config {
    issuer: String,
}

struct Login {
    api: WebApi,
    identity: Identity,
    handle: String,
    credential_id: Vec<u8>,
    prf_salt: [u8; 32],
}

impl Login {
    fn new(api: WebApi, identity: Identity, session: SessionResponse) -> Self {
        Self {
            api,
            identity,
            handle: session.user.handle,
            credential_id: session.credential_id,
            prf_salt: session.prf_salt,
        }
    }
}

type Shared = Rc<std::cell::RefCell<Option<Login>>>;

fn main() {
    leptos::mount::mount_to_body(App);
}

fn location() -> Option<(String, String, String)> {
    let l = web_sys::window()?.location();
    Some((l.origin().ok()?, l.pathname().ok()?, l.search().ok()?))
}

fn query(search: &str, key: &str) -> String {
    let pairs = search.trim_start_matches('?').split('&').filter_map(|p| p.split_once('='));
    pairs.filter(|(k, _)| *k == key).map(|(_, v)| v.to_owned()).next().unwrap_or_default()
}

async fn connect() -> Result<WebApi, Error> {
    let (origin, _, _) = location().ok_or(Error::Network)?;
    let url = format!("{origin}/config.json");
    let res = Fetch.send(Request { method: "GET", url, headers: Vec::new(), body: Vec::new() }).await?;
    let config: Config = serde_json::from_slice(&res.body).map_err(|_| Error::Response)?;
    let mut rng = secrets_client::EntropyRng(&BrowserEntropy);
    let key = SigningKey::generate(&mut rng);
    Ok(Api::new(Fetch, BrowserClock, BrowserEntropy, config.issuer, key))
}

fn rp_id() -> String {
    web_sys::window().and_then(|w| w.location().hostname().ok()).unwrap_or_default()
}

fn pick_groups() -> [usize; 4] {
    let mut left: Vec<usize> = (1..=14).collect();
    let mut out = [0; 4];
    for slot in &mut out {
        let mut b = [0; 8];
        BrowserEntropy.fill(&mut b);
        *slot = left.remove(usize::try_from(u64::from_le_bytes(b) % left.len() as u64).unwrap_or(0));
    }
    out.sort_unstable();
    out
}

const PASSKEY: Error = Error::Invalid("the passkey was cancelled, or it does not support PRF");

async fn sign_in() -> Result<Login, Error> {
    let mut api = connect().await?;
    let ceremony = api.login_start().await?;
    let signed = passkey::sign(&ceremony.challenge).await.ok_or(PASSKEY)?;
    let session = api.login_finish(&ceremony.ceremony, signed).await?;
    let prf = passkey::evaluate(&rp_id(), &session.credential_id, &session.prf_salt).await.ok_or(PASSKEY)?;
    let identity = unlock(&session, &prf)?;
    Ok(Login::new(api, identity, session))
}

async fn sign_up(invite: &str, handle: &str, name: &str) -> Result<(Login, String), Error> {
    let mut api = connect().await?;
    let options = api.signup_start(invite, handle, name).await?;
    let mut salt = [0; 32];
    BrowserEntropy.fill(&mut salt);
    let created = passkey::create(&options, &salt).await.ok_or(PASSKEY)?;
    let account = NewAccount::build(&BrowserEntropy, &options, &created, salt)?;
    let session = api.signup_finish(&account).await?;
    let identity = unlock(&session, &created.prf)?;
    let recovery = account.recovery.display().as_str().to_owned();
    Ok((Login::new(api, identity, session), recovery))
}

async fn recover(handle: &str, key: &str) -> Result<Login, Error> {
    let mut api = connect().await?;
    let start = api.recovery_start(handle).await?;
    let recovery = Recovery::open(&start, key)?;
    let mut salt = [0; 32];
    BrowserEntropy.fill(&mut salt);
    let created = passkey::create(&start.registration, &salt).await.ok_or(PASSKEY)?;
    let request = recovery.finish(&BrowserEntropy, &start, &created, salt)?;
    let session = api.recovery_finish(&request).await?;
    let identity = unlock(&session, &created.prf)?;
    Ok(Login::new(api, identity, session))
}

async fn replace_identity(login: &mut Login, new: NewIdentity) -> Result<(), Error> {
    let Identity::User { id, .. } = login.identity else { return Err(Error::Forbidden("not a user")) };
    let prf = passkey::evaluate(&rp_id(), &login.credential_id, &login.prf_salt).await.ok_or(PASSKEY)?;
    let projects = login.api.rekey_projects(&login.identity, &new, &mut Pins::default()).await?;
    let ceremony = login.api.replace_identity_start().await?;
    let signed = passkey::sign(&ceremony.challenge).await.ok_or(PASSKEY)?;
    if signed.id != login.credential_id {
        return Err(Error::Invalid("use the passkey you logged in with"));
    }
    login.api.replace_identity(&login.identity, &new, &ceremony, signed, &prf, projects).await?;
    login.identity = new.into_identity(id);
    Ok(())
}

async fn approve(login: &mut Login, code: &str, view: &DeviceRequestView, keys: &PublicKeys) -> Result<(), Error> {
    match &view.scope {
        ScopeDto::User => login.api.approve_user_device(code, &login.identity, view, keys).await,
        ScopeDto::Machine { project_id, envs } => {
            let project = login.api.project(project_id, &mut Pins::default()).await?;
            let env_keys = login.api.env_keys(&project, &login.identity).await?;
            let list: Vec<_> = envs.iter().map(|e| (e.env_id, e.access)).collect();
            let opened = Opened { project: &project, env_keys: &env_keys };
            let owner = Owner::of(&login.identity)?;
            let req =
                plan::grant_device(&mut login.api.rng(), &BrowserClock, owner, opened, &view.device_id, keys, &list)?;
            login.api.approve_machine_device(code, req).await
        }
    }
}

fn describe(view: &DeviceRequestView) -> String {
    match &view.scope {
        ScopeDto::User => "your full account".into(),
        ScopeDto::Machine { project_id, envs } => {
            let list: Vec<String> = envs
                .iter()
                .map(|e| format!("{} ({})", e.env_id, if e.access == Access::Read { "read" } else { "read and write" }))
                .collect();
            format!("project {project_id}: {}", list.join(", "))
        }
    }
}

#[component]
fn App() -> impl IntoView {
    let (_, path, search) = location().unwrap_or_default();
    let shared = StoredValue::new_local(Shared::default());
    let (who, set_who) = signal(None::<(String, String)>);
    let (message, set_message) = signal(String::new());
    let entered = move |login: Login| {
        let fpr = login.identity.keys().public().fingerprint().display().as_str().to_owned();
        set_who.set(Some((login.handle.clone(), fpr)));
        shared.with_value(|s| *s.borrow_mut() = Some(login));
        set_message.set(String::new());
    };
    let log_in = move |_| {
        spawn_local(async move {
            match sign_in().await {
                Ok(login) => entered(login),
                Err(e) => set_message.set(e.to_string()),
            }
        });
    };
    let invite = query(&search, "invite");
    let code = query(&search, "user_code");
    let path = path.trim_end_matches('/');
    let on_signup = path == "/signup";
    let on_device = path == "/device";
    let on_recover = path == "/recover";
    view! {
        <header>
            <a class="brand" href="/"><span>"secrets"<b>"."</b></span></a>
            <button id="theme" aria-label="Switch between light and dark"></button>
        </header>
        <main>
            <p id="message" role="alert">{message}</p>
            <div class=move || if who.get().is_some() { "stack" } else { "split" }>
                <Show when=move || who.get().is_none()><Poster /></Show>
                {on_signup.then(|| view! { <Signup invite=invite who set_message entered /> })}
                <Show when=move || who.get().is_none() && !on_signup && !on_recover>
                    <section class="card">
                        <p class="eyebrow">{if on_device { "Device login" } else { "Member access" }}</p>
                        <h1>"Welcome back."</h1>
                        <p class="soft">
                            {if on_device { "Log in to see which device asks for access." } else { "Log in to open your account." }}
                        </p>
                        <button id="login" on:click=log_in>"Log in with a passkey"</button>
                        <p class="foot"><a href="/recover/">"Lost your passkey?"</a></p>
                    </section>
                </Show>
                {on_recover.then(|| view! { <Recover who set_message entered /> })}
                <Show when=move || who.get().is_some()>
                    <section class="card wide">
                        <p class="eyebrow">"Account"</p>
                        <h1>"@" <span id="handle">{move || who.get().map(|w| w.0)}</span></h1>
                        <dl class="facts">
                            <dt>"Identity fingerprint"</dt>
                            <dd><code id="fingerprint">{move || who.get().map(|w| w.1)}</code></dd>
                        </dl>
                    </section>
                </Show>
                {(!on_device && !on_signup).then(|| view! { <Devices who set_message shared /> })}
                {(!on_device && !on_signup).then(|| view! { <Activity who set_message shared /> })}
                {(!on_device && !on_signup).then(|| view! { <ReplaceKey who set_who set_message shared /> })}
                {on_device.then(|| view! { <Device code=code who set_message shared /> })}
            </div>
        </main>
    }
}

#[component]
fn Poster() -> impl IntoView {
    view! {
        <aside class="poster" aria-hidden="true">
            <p>"Your secrets."</p>
            <div><img src="/lock.svg" alt="" /></div>
            <p>"Your keys, and nobody else’s."</p>
        </aside>
    }
}

#[component]
fn Signup<F: Fn(Login) + Copy + Send + Sync + 'static>(
    invite: String,
    who: ReadSignal<Option<(String, String)>>,
    set_message: WriteSignal<String>,
    entered: F,
) -> impl IntoView {
    let (handle, set_handle) = signal(String::new());
    let (name, set_name) = signal(String::new());
    let (recovery, set_recovery) = signal(None::<String>);
    let (confirmed, set_confirmed) = signal(false);
    let invite = StoredValue::new(invite);
    let submit = move |_| {
        spawn_local(async move {
            match sign_up(&invite.get_value(), &handle.get_untracked(), &name.get_untracked()).await {
                Ok((login, key)) => {
                    set_recovery.set(Some(key));
                    entered(login);
                }
                Err(e) => set_message.set(e.to_string()),
            }
        });
    };
    let saved = move || {
        set_recovery.set(None);
        set_confirmed.set(true);
        set_message.set(String::new());
    };
    view! {
        <Show when=move || who.get().is_none()>
            <section class="card">
                <p class="eyebrow">"Invitation"</p>
                <h1>"Join in."</h1>
                <p class="soft">"Choose a handle, then create a passkey."</p>
                <label>
                    "Handle"
                    <input id="new-handle" autocomplete="off" on:input=move |e| set_handle.set(event_target_value(&e)) />
                </label>
                <label>
                    "Display name"
                    <input id="new-name" autocomplete="off" on:input=move |e| set_name.set(event_target_value(&e)) />
                </label>
                <button id="signup" on:click=submit>"Create a passkey"</button>
            </section>
        </Show>
        <section class="card wide" hidden=move || recovery.get().is_none()>
            <p class="eyebrow">"Recovery key"</p>
            <h2>"Write this down."</h2>
            <SaveKey recovery set_message saved />
        </section>
        <Show when=move || confirmed.get()>
            <section class="card wide">
                <h2 id="done">"Your account is ready."</h2>
            </section>
        </Show>
    }
}

#[component]
fn SaveKey<F: Fn() + Copy + Send + Sync + 'static>(
    recovery: ReadSignal<Option<String>>,
    set_message: WriteSignal<String>,
    saved: F,
) -> impl IntoView {
    let (typed, set_typed) = signal(String::new());
    let wanted = pick_groups();
    let confirm = move |_| {
        let key = recovery.get_untracked().unwrap_or_default();
        let groups: Vec<&str> = key.split('-').collect();
        let want: Vec<&str> = wanted.iter().filter_map(|i| groups.get(i - 1).copied()).collect();
        let text = typed.get_untracked().to_uppercase();
        let got: Vec<&str> = text.split([' ', '-']).filter(|s| !s.is_empty()).collect();
        if got == want {
            set_typed.set(String::new());
            saved();
        } else {
            set_message.set("Those groups do not match.".into());
        }
    };
    view! {
        <Show when=move || recovery.get().is_some()>
            <p>"Save this recovery key now. It is shown only once, and it is the only way back if you lose your passkeys."</p>
            <code id="recovery" class="key">{move || recovery.get()}</code>
            <label>
                <span>"Type groups " <span id="wanted">{wanted.map(|i| i.to_string()).join(", ")}</span></span>
                <input id="groups" autocomplete="off" on:input=move |e| set_typed.set(event_target_value(&e)) />
            </label>
            <button id="saved" on:click=confirm>"I saved it"</button>
        </Show>
    }
}

#[component]
fn ReplaceKey(
    who: ReadSignal<Option<(String, String)>>,
    set_who: WriteSignal<Option<(String, String)>>,
    set_message: WriteSignal<String>,
    shared: StoredValue<Shared, LocalStorage>,
) -> impl IntoView {
    let (recovery, set_recovery) = signal(None::<String>);
    let (replaced, set_replaced) = signal(false);
    let pending = StoredValue::new_local(Rc::new(std::cell::RefCell::new(None::<NewIdentity>)));
    let begin = move |_| {
        let new = NewIdentity::generate(&BrowserEntropy);
        set_recovery.set(Some(new.recovery.display().as_str().to_owned()));
        pending.with_value(|p| *p.borrow_mut() = Some(new));
        set_replaced.set(false);
    };
    let saved = move || {
        set_recovery.set(None);
        spawn_local(async move {
            let Some(new) = pending.with_value(|p| p.borrow_mut().take()) else { return };
            let Some(mut login) = shared.with_value(|s| s.borrow_mut().take()) else { return };
            let fpr = new.fingerprint().display().as_str().to_owned();
            match replace_identity(&mut login, new).await {
                Ok(()) => {
                    set_who.set(Some((login.handle.clone(), fpr)));
                    set_replaced.set(true);
                    set_message.set(String::new());
                }
                Err(e) => set_message.set(format!(
                    "{e}. If the server refused this, the key did not change: keep your old recovery key, and discard the new one only after you log in again and see the old fingerprint."
                )),
            }
            shared.with_value(|s| *s.borrow_mut() = Some(login));
        });
    };
    view! {
        <Show when=move || who.get().is_some()>
            <section class="card wide">
                <p class="eyebrow">"Identity key"</p>
                <h2>"Lost a device?"</h2>
                <p class="soft">"Replace your key if someone took one of your devices. This logs out all your devices, removes your other passkeys, and changes your recovery key and your fingerprint. Your secrets stay. In projects that others own, writes stop until an owner rotates."</p>
                <button id="rekey" class="coral" on:click=begin>"Replace my identity key"</button>
                <SaveKey recovery set_message saved />
                <Show when=move || replaced.get()><p id="replaced" class="key">"Your identity key is new. Log in again on your devices."</p></Show>
            </section>
        </Show>
    }
}

#[component]
fn Recover<F: Fn(Login) + Copy + Send + Sync + 'static>(
    who: ReadSignal<Option<(String, String)>>,
    set_message: WriteSignal<String>,
    entered: F,
) -> impl IntoView {
    let (handle, set_handle) = signal(String::new());
    let (key, set_key) = signal(String::new());
    let submit = move |_| {
        spawn_local(async move {
            match recover(&handle.get_untracked(), &key.get_untracked()).await {
                Ok(login) => {
                    set_key.set(String::new());
                    entered(login);
                }
                Err(e) => set_message.set(e.to_string()),
            }
        });
    };
    view! {
        <Show when=move || who.get().is_none()>
            <section class="card">
                <p class="eyebrow">"Recovery"</p>
                <h1>"Get back in."</h1>
                <p class="soft">"The recovery key opens your account and creates a new passkey."</p>
                <label>
                    "Handle"
                    <input id="recover-handle" autocomplete="off" on:input=move |e| set_handle.set(event_target_value(&e)) />
                </label>
                <label>
                    "Recovery key"
                    <input
                        id="recover-key"
                        autocomplete="off"
                        prop:value=key
                        on:input=move |e| set_key.set(event_target_value(&e))
                    />
                </label>
                <button id="recover" on:click=submit>"Recover"</button>
                <p class="foot"><a href="/">"Back to login"</a></p>
            </section>
        </Show>
    }
}

#[component]
fn Devices(
    who: ReadSignal<Option<(String, String)>>,
    set_message: WriteSignal<String>,
    shared: StoredValue<Shared, LocalStorage>,
) -> impl IntoView {
    let (list, set_list) = signal(None::<Vec<DeviceDto>>);
    let run = move |revoke: Option<DeviceDto>| {
        spawn_local(async move {
            let Some(mut login) = shared.with_value(|s| s.borrow_mut().take()) else { return };
            let result = async {
                if let Some(d) = revoke {
                    login.api.revoke_my_device(&d.device_id).await?;
                }
                login.api.my_devices().await
            }
            .await;
            match result {
                Ok(devices) => set_list.set(Some(devices)),
                Err(e) => set_message.set(e.to_string()),
            }
            shared.with_value(|s| *s.borrow_mut() = Some(login));
        });
    };
    view! {
        <Show when=move || who.get().is_some()>
            <section class="card wide">
                <p class="eyebrow">"Devices"</p>
                <h2>"Where you are logged in."</h2>
                <p class="soft">"A revoked device keeps a copy of your identity key. If you lost control of it, replace your identity key below. Otherwise rotate your projects with secrets-chad. Writes stop until then."</p>
                <button id="devices" on:click=move |_| run(None)>"Show my devices"</button>
                <ul class="rows">
                    <For each=move || list.get().unwrap_or_default() key=|d| (d.device_id, d.revoked) let:d>
                        <li>
                            <span>{d.device_name.clone()}</span>
                            <code>{d.fingerprint.clone()}</code>
                            {if d.revoked {
                                view! { <span class="revoked">"revoked"</span> }.into_any()
                            } else {
                                let target = d;
                                view! {
                                    <button class="revoke small plain" on:click=move |_| run(Some(target.clone()))>
                                        "Revoke"
                                    </button>
                                }
                                    .into_any()
                            }}
                        </li>
                    </For>
                </ul>
            </section>
        </Show>
    }
}

fn describe_event(e: &AuditEventDto) -> String {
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

fn local_time(seconds: u64) -> String {
    let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(Duration::from_secs(seconds).as_secs_f64() * 1000.0));
    date.to_locale_string("default", &wasm_bindgen::JsValue::UNDEFINED).into()
}

#[component]
fn Activity(
    who: ReadSignal<Option<(String, String)>>,
    set_message: WriteSignal<String>,
    shared: StoredValue<Shared, LocalStorage>,
) -> impl IntoView {
    let (list, set_list) = signal(Vec::<AuditEventDto>::new());
    let show = move |_| {
        spawn_local(async move {
            let Some(mut login) = shared.with_value(|s| s.borrow_mut().take()) else { return };
            match login.api.account_audit(None).await {
                Ok(page) => set_list.set(page.events),
                Err(e) => set_message.set(e.to_string()),
            }
            shared.with_value(|s| *s.borrow_mut() = Some(login));
        });
    };
    let rows = move || {
        list.get()
            .into_iter()
            .map(|e| {
                view! {
                    <div class="row">
                        <span>{describe_event(&e)}</span>
                        <code>{e.target_device_id.or(e.device_id).map_or_else(|| "browser".into(), |d| d.to_string())}</code>
                        <span class="soft">{e.ip.clone().unwrap_or_default()} " " {local_time(e.time)}</span>
                    </div>
                }
            })
            .collect_view()
    };
    view! {
        <Show when=move || who.get().is_some()>
            <section class="card wide">
                <p class="eyebrow">"Activity"</p>
                <h2>"Was it you?"</h2>
                <p class="soft">"Logins, and changes to your passkeys and devices. If you see one that was not you, replace your identity key below."</p>
                <button id="activity" on:click=show>"Show my activity"</button>
                <div class="rows">{rows}</div>
            </section>
        </Show>
    }
}

#[component]
fn Device(
    code: String,
    who: ReadSignal<Option<(String, String)>>,
    set_message: WriteSignal<String>,
    shared: StoredValue<Shared, LocalStorage>,
) -> impl IntoView {
    let (code, set_code) = signal(code);
    let (request, set_request) = signal(None::<(DeviceRequestView, PublicKeys)>);
    let (done, set_done) = signal(false);
    let show = move |_| {
        spawn_local(async move {
            let Some(mut login) = shared.with_value(|s| s.borrow_mut().take()) else { return };
            match login.api.device_request(&code.get_untracked()).await {
                Ok(found) => set_request.set(Some(found)),
                Err(e) => set_message.set(e.to_string()),
            }
            shared.with_value(|s| *s.borrow_mut() = Some(login));
        });
    };
    let accept = move |_| {
        spawn_local(async move {
            let Some((view, keys)) = request.get_untracked() else { return };
            let Some(mut login) = shared.with_value(|s| s.borrow_mut().take()) else { return };
            match approve(&mut login, &code.get_untracked(), &view, &keys).await {
                Ok(()) => {
                    set_request.set(None);
                    set_done.set(true);
                }
                Err(e) => set_message.set(e.to_string()),
            }
            shared.with_value(|s| *s.borrow_mut() = Some(login));
        });
    };
    view! {
        <Show when=move || who.get().is_some() && !done.get()>
            <section class="card wide">
                <p class="eyebrow">"Device login"</p>
                <h2>"Which device?"</h2>
                <label>
                    "Code"
                    <input id="code" autocomplete="off" prop:value=code on:input=move |e| set_code.set(event_target_value(&e)) />
                </label>
                <button id="show" on:click=show>"Show the request"</button>
            </section>
        </Show>
        <Show when=move || request.get().is_some()>
            <section class="card wide">
                <p class="eyebrow">"Request"</p>
                <h2 id="device-name">{move || request.get().map(|r| r.0.device_name)}</h2>
                <p class="warn">"Approve only if you started this on a device you control, just now."</p>
                <dl class="facts">
                    <dt>"Device fingerprint"</dt>
                    <dd><code id="device-fingerprint">{move || request.get().map(|r| r.0.fingerprint)}</code></dd>
                    <dt>"It asks for"</dt>
                    <dd id="device-scope">{move || request.get().map(|r| describe(&r.0))}</dd>
                </dl>
                <button id="approve" class="lime" on:click=accept>"Approve"</button>
            </section>
        </Show>
        <Show when=move || done.get()>
            <section class="card wide">
                <h2>"Approved."</h2>
                <p id="approved">"Compare the identity fingerprint above with your terminal."</p>
            </section>
        </Show>
    }
}
