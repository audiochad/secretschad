use auth_chad_client::browser::{Fetch, Passkey, WebClock, WebDraws};
use auth_chad_client::{Created, CreationOptions, Passkeys, Prf, RequestOptions, Used};
use secrets_api::{EmailStartResponse, ScopeDto};
use secrets_client::accounts::{NewIdentity, RecoveryKey, prf_input};
use secrets_client::plan::{self, Owner};
use secrets_client::{Api, Clock, DeviceRequest, Error, Http, Identity, Pins, Request, Workspace};
use secrets_core::id::{Env, Id, Project, User};
use secrets_core::keys::{KeyPair, PublicKeys, SigningKey};
use secrets_core::log::Access;
use secrets_core::ports::UnixTime;
use serde::Deserialize;

use crate::browser::{self, Stored};
use crate::ctx::Ctx;

pub type WebApi = Api<Fetch, WebClock, WebDraws>;

const SESSION_MAX_SECS: u64 = 12 * 60 * 60;
const RENEWABLE_SECS: u64 = 45 * 60;

#[derive(Deserialize)]
struct Config {
    issuer: String,
    /// Where the server has the account API.
    #[serde(default = "auth_path")]
    auth_path: String,
}

fn auth_path() -> String {
    secrets_api::AUTH_PATH.into()
}

/// The browser's passkeys. A second prompt, for an authenticator that gave no PRF output, waits for a click: some
/// browsers refuse a passkey prompt without one.
#[derive(Clone, Copy)]
pub struct Keys(pub Ctx);

impl Passkeys for Keys {
    async fn create(&self, o: &CreationOptions, prf: Option<&[u8]>) -> Result<Created, auth_chad_client::Error> {
        Passkey.create(o, prf).await
    }

    async fn get(&self, o: &RequestOptions, prf: Option<&[u8]>) -> Result<Used, auth_chad_client::Error> {
        Passkey.get(o, prf).await
    }

    async fn prf(&self, credential: &[u8], prf: &[u8]) -> Result<Prf, auth_chad_client::Error> {
        let asked = self.0.tap("One more step: use the passkey once more to unlock your key.").await;
        asked.map_err(|_| auth_chad_client::Error::Passkey("cancelled"))?;
        Passkey.prf(credential, prf).await
    }
}

pub struct Login {
    pub api: WebApi,
    pub identity: Identity,
    pub pins: Pins,
    /// The account's address, `None` for an account from before addresses.
    pub email: Option<String>,
    pub name: String,
    user: Id<User>,
    mount: String,
    started: u64,
    saved: Option<UnixTime>,
    kept: Pins,
}

fn pins_key(issuer: &str, user: &Id<User>) -> String {
    format!("pins {issuer} {user}")
}

fn now() -> u64 {
    WebClock.now().0
}

async fn config() -> Result<Config, Error> {
    let (origin, _, _) = browser::location().ok_or(Error::Network)?;
    let url = format!("{origin}/config.json");
    let res = Fetch.send(Request { method: "GET", url, headers: Vec::new(), body: Vec::new() }).await?;
    serde_json::from_slice(&res.body).map_err(|_| Error::Response)
}

/// A connection with a new key, to the server and the account API of this page's configuration.
async fn connect() -> Result<(WebApi, String), Error> {
    let Config { issuer, auth_path: mount } = config().await?;
    let key = SigningKey::generate(&mut secrets_client::Rng(WebDraws));
    Ok((Api::new(Fetch, WebClock, WebDraws, issuer, &key).with_mount(&mount), mount))
}

/// What the approver gives to a machine that asked for no project.
#[derive(Clone)]
pub struct Chosen {
    pub project: Id<Project>,
    pub envs: Vec<(Id<Env>, Access)>,
}

const NOTHING_CHOSEN: Error = Error::Invalid("Choose a project and at least one environment.");

impl Login {
    async fn new(mut api: WebApi, mount: String, identity: Identity) -> Result<Self, Error> {
        let me = api.me().await?;
        if !me.xwing {
            api.publish_xwing(&identity).await?;
        }
        let user = me.user.user_id;
        let pins: Pins = browser::read_local(&pins_key(api.issuer(), &user)).unwrap_or_default();
        Ok(Self {
            api,
            identity,
            kept: pins.clone(),
            pins,
            email: me.user.email,
            name: me.user.display_name,
            user,
            mount,
            started: now(),
            saved: None,
        })
    }

    pub const fn user(&self) -> &Id<User> {
        &self.user
    }

    pub fn fingerprint(&self) -> String {
        self.identity.keys().public().fingerprint().display().as_str().to_owned()
    }

    pub async fn keep(&mut self) {
        if self.pins != self.kept {
            browser::write_local(&pins_key(self.api.issuer(), &self.user), &self.pins);
            self.kept = self.pins.clone();
        }
        let Some((token, expires)) = self.api.session_token() else { return };
        if self.saved == Some(expires) {
            return;
        }
        let stored = Stored {
            issuer: self.api.issuer().to_owned(),
            mount: self.mount.clone(),
            token: token.to_owned(),
            expires: expires.0,
            started: self.started,
            email: self.email.clone(),
            name: self.name.clone(),
            user: self.user,
            identity: *self.identity.keys().secret_bytes(),
            key: *self.api.session_key(),
        };
        browser::save(&stored).await;
        self.saved = Some(expires);
    }

    pub async fn resume() -> Option<Self> {
        let stored = browser::load().await?;
        let now = now();
        let alive = now < stored.started + SESSION_MAX_SECS && now < stored.expires + RENEWABLE_SECS;
        if !alive || config().await.ok()?.issuer != stored.issuer {
            browser::clear().await;
            return None;
        }
        let key = SigningKey::from_seed(&stored.key);
        let mut api = Api::new(Fetch, WebClock, WebDraws, stored.issuer.clone(), &key).with_mount(&stored.mount);
        api.resume(stored.token.clone(), UnixTime(stored.expires));
        let pins: Pins = browser::read_local(&pins_key(&stored.issuer, &stored.user)).unwrap_or_default();
        let keys = KeyPair::from_secret_bytes(&stored.identity).ok()?;
        Some(Self {
            api,
            identity: Identity::User { id: stored.user, keys },
            kept: pins.clone(),
            pins,
            email: stored.email.clone(),
            name: stored.name.clone(),
            user: stored.user,
            mount: stored.mount.clone(),
            started: stored.started,
            saved: Some(UnixTime(stored.expires)),
        })
    }

    pub async fn open(&mut self, id: &Id<Project>) -> Result<Workspace, Error> {
        self.api.open(id, &self.identity, &mut self.pins).await
    }

    /// Changes of the account need a recent passkey: when the server asks for it, the person uses it, and the change
    /// runs again.
    async fn step_up(&mut self, ctx: Ctx, action: &str) -> Result<(), Error> {
        ctx.tap("Confirm this with your passkey.").await?;
        self.api.step_up(&Keys(ctx), action).await
    }

    pub async fn remove_passkey(&mut self, ctx: Ctx, id: &str) -> Result<(), Error> {
        match self.api.remove_passkey(id).await {
            Err(Error::StepUp) => {
                self.step_up(ctx, "remove passkey").await?;
                self.api.remove_passkey(id).await
            }
            other => other,
        }
    }

    pub async fn set_recovery(&mut self, ctx: Ctx, key: &RecoveryKey) -> Result<(), Error> {
        match self.api.set_recovery_key(&self.identity, key).await {
            Err(Error::StepUp) => {
                self.step_up(ctx, "recovery key").await?;
                self.api.set_recovery_key(&self.identity, key).await
            }
            other => other,
        }
    }

    /// Adds the ML-DSA-65 part to the recovery key's verifier: the person typed the key once.
    pub async fn upgrade_recovery(&mut self, ctx: Ctx, typed: &str) -> Result<(), Error> {
        match self.api.upgrade_recovery_key(typed).await {
            Err(Error::StepUp) => {
                self.step_up(ctx, "recovery key").await?;
                self.api.upgrade_recovery_key(typed).await
            }
            other => other,
        }
    }

    /// The passkey manager shows the account's address, so an account adds an address first.
    pub async fn add_passkey(&mut self, ctx: Ctx) -> Result<(), Error> {
        let me = self.api.me().await?.user;
        let email = me.email.ok_or(Error::Invalid("Add an email address to your account first."))?;
        let keys = Keys(ctx);
        match self.api.add_passkey(&keys, &self.identity, &email, &me.display_name).await {
            Err(Error::StepUp) => {
                self.step_up(ctx, "add passkey").await?;
                ctx.tap("Create the new passkey.").await?;
                self.api.add_passkey(&keys, &self.identity, &email, &me.display_name).await
            }
            other => other,
        }
    }

    /// Mails a code to a new address, with a fresh passkey check.
    pub async fn email_start(&mut self, ctx: Ctx, email: &str) -> Result<EmailStartResponse, Error> {
        match self.api.email_start(email).await {
            Err(Error::StepUp) => {
                self.step_up(ctx, "change address").await?;
                self.api.email_start(email).await
            }
            other => other,
        }
    }

    /// Gives the account the new address, with a fresh passkey check.
    pub async fn email_finish(&mut self, ctx: Ctx, state: &str, code: &str) -> Result<(), Error> {
        match self.api.email_finish(state, code).await {
            Err(Error::StepUp) => {
                self.step_up(ctx, "change address").await?;
                self.api.email_finish(state, code).await
            }
            other => other,
        }
    }

    /// Deletes the account, with a fresh passkey check.
    pub async fn delete_account(&mut self, ctx: Ctx, confirm: &str) -> Result<(), Error> {
        match self.api.delete_account(&self.identity, confirm, &mut self.pins).await {
            Err(Error::StepUp) => {
                self.step_up(ctx, "delete account").await?;
                self.api.delete_account(&self.identity, confirm, &mut self.pins).await
            }
            other => other,
        }
    }

    /// Deletes a project, with a fresh passkey check.
    pub async fn delete_project(&mut self, ctx: Ctx, project: &Id<Project>, confirm: &str) -> Result<(), Error> {
        match self.api.delete_project(project, confirm).await {
            Err(Error::StepUp) => {
                self.step_up(ctx, "delete project").await?;
                self.api.delete_project(project, confirm).await
            }
            other => other,
        }
    }

    /// The account's data as JSON, as `secrets-chad account export` writes it.
    pub async fn export(&mut self) -> Result<String, Error> {
        let export = self.api.account_export(&self.identity, &mut self.pins).await?;
        serde_json::to_string_pretty(&export).map_err(|_| Error::Response)
    }

    /// Takes a fresh copy of the account's address and name.
    pub async fn reload_me(&mut self) -> Result<(), Error> {
        let me = self.api.me().await?.user;
        self.email = me.email;
        self.name = me.display_name;
        self.saved = None;
        Ok(())
    }

    pub async fn replace_identity(&mut self, ctx: Ctx, new: NewIdentity) -> Result<(), Error> {
        let projects = self.api.rekey_projects(&self.identity, &new, &mut self.pins).await?;
        let options = self.api.replace_identity_start().await?;
        ctx.tap("Confirm the new key with your passkey.").await?;
        let mut used = Passkey.get(&options, Some(&prf_input())).await?;
        if used.prf.is_none() {
            used.prf = Some(Keys(ctx).prf(&used.credential.id, &prf_input()).await?);
        }
        self.api.replace_identity(&self.identity, &new, &options, used, projects).await?;
        self.identity = new.into_identity(self.user);
        self.saved = None;
        Ok(())
    }

    async fn approve_once(
        &mut self,
        code: &str,
        view: &DeviceRequest,
        keys: &PublicKeys,
        chosen: Option<&Chosen>,
    ) -> Result<(), Error> {
        let (project, envs) = match (&view.scope, chosen) {
            (ScopeDto::User, _) => return self.api.approve_user_device(code, &self.identity, view).await,
            (ScopeDto::Machine { project_id, envs }, _) => {
                (*project_id, envs.iter().map(|e| (e.env_id, e.access)).collect())
            }
            (ScopeDto::Unassigned, Some(c)) if !c.envs.is_empty() => (c.project, c.envs.clone()),
            (ScopeDto::Unassigned, _) => return Err(NOTHING_CHOSEN),
        };
        let ws = self.open(&project).await?;
        let owner = Owner::of(&self.identity)?;
        let rng = &mut self.api.rng();
        let req = plan::grant_device(rng, &self.api.clock(), owner, ws.parts(), &view.device_id, keys, &envs)?;
        self.api.approve_machine_device(code, req).await
    }

    pub async fn approve(
        &mut self,
        ctx: Ctx,
        code: &str,
        view: &DeviceRequest,
        keys: &PublicKeys,
        chosen: Option<Chosen>,
    ) -> Result<(), Error> {
        if view.scope == ScopeDto::Unassigned && chosen.as_ref().is_none_or(|c| c.envs.is_empty()) {
            return Err(NOTHING_CHOSEN);
        }
        match self.approve_once(code, view, keys, chosen.as_ref()).await {
            Err(Error::StepUp) => {
                self.step_up(ctx, "approve device").await?;
                self.approve_once(code, view, keys, chosen.as_ref()).await
            }
            other => other,
        }
    }
}

pub async fn sign_in(ctx: Ctx) -> Result<Login, Error> {
    let (mut api, mount) = connect().await?;
    let identity = api.login(&Keys(ctx)).await?;
    Login::new(api, mount, identity).await
}

pub async fn sign_up(ctx: Ctx, invite: &str, name: &str) -> Result<(Login, String), Error> {
    let (mut api, mount) = connect().await?;
    let (identity, recovery) = api.signup(&Keys(ctx), invite, name).await?;
    let recovery = recovery.display().as_str().to_owned();
    Ok((Login::new(api, mount, identity).await?, recovery))
}

/// Whether anyone may sign up on this page's server.
pub async fn signup_open() -> bool {
    match config().await {
        Ok(c) => secrets_client::signup::signup_info(&Fetch, &c.issuer).await.is_ok_and(|i| i.open),
        Err(_) => false,
    }
}

/// Asks the server to mail a signup code to the address.
pub async fn signup_code(email: &str) -> Result<secrets_api::EmailStartResponse, Error> {
    let c = config().await?;
    secrets_client::signup::signup_code(&Fetch, &c.issuer, &c.auth_path, email).await
}

/// The mailed code gives the token of an invite for the address.
pub async fn signup_invite(state: &str, code: &str) -> Result<String, Error> {
    let c = config().await?;
    Ok(secrets_client::signup::signup_invite(&Fetch, &c.issuer, &c.auth_path, state, code).await?.invite)
}

pub async fn recover(ctx: Ctx, email: &str, key: &str) -> Result<Login, Error> {
    let (mut api, mount) = connect().await?;
    let identity = api.recover(&Keys(ctx), email, email, key).await?;
    Login::new(api, mount, identity).await
}
