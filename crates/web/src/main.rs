mod js;
mod net;
mod passkey;

use std::rc::Rc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use secrets_api::{DeviceDto, DeviceRequestView, ScopeDto};
use secrets_client::accounts::{NewAccount, Recovery, unlock};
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
    Ok(Login { api, identity, handle: session.user.handle })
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
    Ok((Login { api, identity, handle: session.user.handle }, recovery))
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
    Ok(Login { api, identity, handle: session.user.handle })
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
        <main>
            <h1>"secrets"</h1>
            <p id="message" role="alert">{message}</p>
            <Show when=move || who.get().is_some()>
                <p>"Logged in as @" <span id="handle">{move || who.get().map(|w| w.0)}</span></p>
                <p>"Identity fingerprint: " <code id="fingerprint">{move || who.get().map(|w| w.1)}</code></p>
            </Show>
            {on_signup.then(|| view! { <Signup invite=invite who set_message entered /> })}
            <Show when=move || who.get().is_none() && !on_signup && !on_recover>
                <button id="login" on:click=log_in>"Log in with a passkey"</button>
                <p><a href="/recover/">"Lost your passkey?"</a></p>
            </Show>
            {on_recover.then(|| view! { <Recover who set_message entered /> })}
            {(!on_device && !on_signup).then(|| view! { <Devices who set_message shared /> })}
            {on_device.then(|| view! { <Device code=code who set_message shared /> })}
        </main>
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
    let (typed, set_typed) = signal(String::new());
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
    let wanted = pick_groups();
    let confirm = move |_| {
        let key = recovery.get_untracked().unwrap_or_default();
        let groups: Vec<&str> = key.split('-').collect();
        let want: Vec<&str> = wanted.iter().filter_map(|i| groups.get(i - 1).copied()).collect();
        let text = typed.get_untracked().to_uppercase();
        let got: Vec<&str> = text.split([' ', '-']).filter(|s| !s.is_empty()).collect();
        if got == want {
            set_recovery.set(None);
            set_confirmed.set(true);
            set_message.set(String::new());
        } else {
            set_message.set("Those groups do not match.".into());
        }
    };
    view! {
        <Show when=move || who.get().is_none()>
            <label>"Handle " <input id="new-handle" on:input=move |e| set_handle.set(event_target_value(&e)) /></label>
            <label>"Display name " <input id="new-name" on:input=move |e| set_name.set(event_target_value(&e)) /></label>
            <button id="signup" on:click=submit>"Create a passkey"</button>
        </Show>
        <Show when=move || recovery.get().is_some()>
            <p>"Save this recovery key now. It is shown only once, and it is the only way back if you lose your passkeys."</p>
            <p><code id="recovery">{move || recovery.get()}</code></p>
            <label>
                "Type groups " <span id="wanted">{wanted.map(|i| i.to_string()).join(", ")}</span> ": "
                <input id="groups" autocomplete="off" on:input=move |e| set_typed.set(event_target_value(&e)) />
            </label>
            <button id="saved" on:click=confirm>"I saved it"</button>
        </Show>
        <Show when=move || confirmed.get()><p id="done">"Your account is ready."</p></Show>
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
            <p>"The recovery key opens your account and creates a new passkey."</p>
            <label>"Handle " <input id="recover-handle" on:input=move |e| set_handle.set(event_target_value(&e)) /></label>
            <label>
                "Recovery key "
                <input
                    id="recover-key"
                    autocomplete="off"
                    prop:value=key
                    on:input=move |e| set_key.set(event_target_value(&e))
                />
            </label>
            <button id="recover" on:click=submit>"Recover"</button>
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
            <h2>"Devices"</h2>
            <button id="devices" on:click=move |_| run(None)>"Show my devices"</button>
            <p>"After you revoke a device, rotate your projects with secrets-chad. Writes stop until then."</p>
            <ul>
                <For each=move || list.get().unwrap_or_default() key=|d| (d.device_id, d.revoked) let:d>
                    <li>
                        <span>{d.device_name.clone()}</span>
                        " "
                        <code>{d.fingerprint.clone()}</code>
                        " "
                        {if d.revoked {
                            view! { <span class="revoked">"revoked"</span> }.into_any()
                        } else {
                            let target = d;
                            view! {
                                <button class="revoke" on:click=move |_| run(Some(target.clone()))>
                                    "Revoke"
                                </button>
                            }
                                .into_any()
                        }}
                    </li>
                </For>
            </ul>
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
            <label>
                "Code "
                <input id="code" prop:value=code on:input=move |e| set_code.set(event_target_value(&e)) />
            </label>
            <button id="show" on:click=show>"Show the request"</button>
        </Show>
        <Show when=move || request.get().is_some()>
            <p>"Approve only if you started this on a device you control, just now."</p>
            <p>"Device: " <span id="device-name">{move || request.get().map(|r| r.0.device_name)}</span></p>
            <p>"Device fingerprint: " <code id="device-fingerprint">{move || request.get().map(|r| r.0.fingerprint)}</code></p>
            <p>"It asks for: " <span id="device-scope">{move || request.get().map(|r| describe(&r.0))}</span></p>
            <button id="approve" on:click=accept>"Approve"</button>
        </Show>
        <Show when=move || done.get()><p id="approved">"Approved. Compare the identity fingerprint above with your terminal."</p></Show>
    }
}
