use secrets_api::{DeviceRequestView, ScopeDto, SessionResponse};
use secrets_client::accounts::{NewAccount, NewIdentity, Recovery, RecoveryKey, unlock};
use secrets_client::plan::{self, Owner};
use secrets_client::{Api, Error, Http, Identity, Pins, Request, Workspace};
use secrets_core::id::{Env, Id, Project, User};
use secrets_core::keys::{KeyPair, PublicKeys, SigningKey};
use secrets_core::log::Access;
use secrets_core::ports::{Clock, UnixTime};
use serde::Deserialize;

use crate::browser::{self, Stored};
use crate::ctx::Ctx;
use crate::net::{BrowserClock, BrowserEntropy, Fetch};
use crate::passkey::{self, Made, Prf};

pub type WebApi = Api<Fetch, BrowserClock, BrowserEntropy>;

const SESSION_MAX_SECS: u64 = 12 * 60 * 60;
const RENEWABLE_SECS: u64 = 45 * 60;
/// A little less than the server's 15 minutes.
const FRESH_SECS: u64 = 14 * 60;

#[derive(Deserialize)]
struct Config {
    issuer: String,
}

pub struct Login {
    pub api: WebApi,
    pub identity: Identity,
    pub pins: Pins,
    pub handle: String,
    user: Id<User>,
    credential_id: Vec<u8>,
    started: u64,
    proved: u64,
    saved: Option<UnixTime>,
    kept: Pins,
}

fn pins_key(issuer: &str, user: &Id<User>) -> String {
    format!("pins {issuer} {user}")
}

async fn config() -> Result<Config, Error> {
    let (origin, _, _) = browser::location().ok_or(Error::Network)?;
    let url = format!("{origin}/config.json");
    let res = Fetch.send(Request { method: "GET", url, headers: Vec::new(), body: Vec::new() }).await?;
    serde_json::from_slice(&res.body).map_err(|_| Error::Response)
}

async fn connect() -> Result<WebApi, Error> {
    let mut rng = secrets_client::EntropyRng(&BrowserEntropy);
    let key = SigningKey::generate(&mut rng);
    Ok(Api::new(Fetch, BrowserClock, BrowserEntropy, config().await?.issuer, key))
}

/// What the approver gives to a machine that asked for no project.
#[derive(Clone)]
pub struct Chosen {
    pub project: Id<Project>,
    pub envs: Vec<(Id<Env>, Access)>,
}

const NOTHING_CHOSEN: Error = Error::Invalid("Choose a project and at least one environment.");

impl Login {
    fn new(api: WebApi, keys: Identity, session: &SessionResponse) -> Self {
        let user = session.user.user_id;
        let pins: Pins = browser::read_local(&pins_key(api.issuer(), &user)).unwrap_or_default();
        Self {
            api,
            identity: keys,
            kept: pins.clone(),
            pins,
            handle: session.user.handle.clone(),
            user,
            credential_id: session.credential_id.clone(),
            started: BrowserClock.now().0,
            proved: BrowserClock.now().0,
            saved: None,
        }
    }

    pub const fn user(&self) -> &Id<User> {
        &self.user
    }

    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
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
            token: token.to_owned(),
            expires: expires.0,
            started: self.started,
            proved: self.proved,
            handle: self.handle.clone(),
            user: self.user,
            credential_id: self.credential_id.clone(),
            identity: *self.identity.keys().secret_bytes(),
            key: *self.api.session_key(),
        };
        browser::save(&stored).await;
        self.saved = Some(expires);
    }

    pub async fn resume() -> Option<Self> {
        let stored = browser::load().await?;
        let now = BrowserClock.now().0;
        let alive = now < stored.started + SESSION_MAX_SECS && now < stored.expires + RENEWABLE_SECS;
        if !alive || config().await.ok()?.issuer != stored.issuer {
            browser::clear().await;
            return None;
        }
        let key = SigningKey::from_seed(&stored.key);
        let mut api = Api::new(Fetch, BrowserClock, BrowserEntropy, stored.issuer.clone(), key);
        api.resume(stored.token.clone(), UnixTime(stored.expires));
        let pins: Pins = browser::read_local(&pins_key(&stored.issuer, &stored.user)).unwrap_or_default();
        Some(Self {
            api,
            identity: Identity::User { id: stored.user, keys: KeyPair::from_secret_bytes(&stored.identity) },
            kept: pins.clone(),
            pins,
            handle: stored.handle.clone(),
            user: stored.user,
            credential_id: stored.credential_id.clone(),
            started: stored.started,
            proved: stored.proved,
            saved: Some(UnixTime(stored.expires)),
        })
    }

    pub async fn open(&mut self, id: &Id<Project>) -> Result<Workspace, Error> {
        self.api.open(id, &self.identity, &mut self.pins).await
    }

    /// The server wants a recent passkey for changes of the account.
    async fn fresh(&mut self, ctx: Ctx, action: &str) -> Result<(), Error> {
        let now = BrowserClock.now().0;
        if now < self.proved + FRESH_SECS {
            return Ok(());
        }
        let ceremony = self.api.step_up_start(action).await?;
        ctx.tap("Confirm this with your passkey.").await?;
        let (signed, _) = passkey::sign(&ceremony.challenge, Some(&self.credential_id)).await?;
        self.api.step_up_finish(action, &ceremony.ceremony, signed).await?;
        self.proved = now;
        self.saved = None;
        Ok(())
    }

    pub async fn remove_passkey(&mut self, ctx: Ctx, id: &[u8]) -> Result<(), Error> {
        self.fresh(ctx, "remove passkey").await?;
        self.api.remove_passkey(id).await
    }

    pub async fn set_recovery(&mut self, ctx: Ctx, key: &RecoveryKey) -> Result<(), Error> {
        self.fresh(ctx, "recovery key").await?;
        self.api.set_recovery(&self.identity, key).await
    }

    pub async fn add_passkey(&mut self, ctx: Ctx) -> Result<(), Error> {
        self.fresh(ctx, "add passkey").await?;
        let known: Vec<Vec<u8>> = self.api.passkeys().await?.into_iter().map(|p| p.credential_id).collect();
        let options = self.api.add_passkey_start().await?;
        ctx.tap("Create the new passkey.").await?;
        let mut made = passkey::create(&options, &known).await?;
        let prf = finish(ctx, &mut made).await?;
        self.api.add_passkey(&self.identity, &options, &made.finish(prf)).await
    }

    pub async fn replace_identity(&mut self, ctx: Ctx, new: NewIdentity) -> Result<(), Error> {
        let projects = self.api.rekey_projects(&self.identity, &new, &mut self.pins).await?;
        let ceremony = self.api.replace_identity_start().await?;
        ctx.tap("Confirm the new key with your passkey.").await?;
        let (signed, prf) = passkey::sign(&ceremony.challenge, Some(&self.credential_id)).await?;
        let prf = prf.ok_or(passkey::NO_PRF)?;
        self.api.replace_identity(&self.identity, &new, &ceremony, signed, &prf, projects).await?;
        self.identity = new.into_identity(self.user);
        self.saved = None;
        Ok(())
    }

    pub async fn approve(
        &mut self,
        ctx: Ctx,
        code: &str,
        view: &DeviceRequestView,
        keys: &PublicKeys,
        chosen: Option<Chosen>,
    ) -> Result<(), Error> {
        if view.scope == ScopeDto::Unassigned && chosen.as_ref().is_none_or(|c| c.envs.is_empty()) {
            return Err(NOTHING_CHOSEN);
        }
        self.fresh(ctx, "approve device").await?;
        let (project, envs) = match (&view.scope, chosen) {
            (ScopeDto::User, _) => return self.api.approve_user_device(code, &self.identity, view, keys).await,
            (ScopeDto::Machine { project_id, envs }, _) => {
                (*project_id, envs.iter().map(|e| (e.env_id, e.access)).collect())
            }
            (ScopeDto::Unassigned, Some(c)) if !c.envs.is_empty() => (c.project, c.envs),
            (ScopeDto::Unassigned, _) => return Err(NOTHING_CHOSEN),
        };
        let ws = self.open(&project).await?;
        let owner = Owner::of(&self.identity)?;
        let rng = &mut self.api.rng();
        let req = plan::grant_device(rng, &BrowserClock, owner, ws.parts(), &view.device_id, keys, &envs)?;
        self.api.approve_machine_device(code, req).await
    }
}

async fn finish(ctx: Ctx, made: &mut Made) -> Result<Prf, Error> {
    if let Some(prf) = made.prf.take() {
        return Ok(prf);
    }
    ctx.tap("One more step: use the new passkey once to protect your key.").await?;
    passkey::evaluate(made.id()).await
}

pub async fn sign_in() -> Result<Login, Error> {
    let mut api = connect().await?;
    let ceremony = api.login_start().await?;
    let (signed, prf) = passkey::sign(&ceremony.challenge, None).await?;
    let prf = prf.ok_or(passkey::NO_PRF)?;
    let session = api.login_finish(&ceremony.ceremony, signed).await?;
    let identity = unlock(&session, &prf)?;
    Ok(Login::new(api, identity, &session))
}

pub async fn sign_up(ctx: Ctx, invite: &str, handle: &str, name: &str) -> Result<(Login, String), Error> {
    let mut api = connect().await?;
    let options = api.signup_start(invite, handle, name).await?;
    let mut made = passkey::create(&options, &[]).await?;
    let prf = finish(ctx, &mut made).await?;
    let created = made.finish(prf);
    let account = NewAccount::build(&BrowserEntropy, &options, &created)?;
    let session = api.signup_finish(&account).await?;
    let identity = unlock(&session, &created.prf)?;
    let recovery = account.recovery.display().as_str().to_owned();
    Ok((Login::new(api, identity, &session), recovery))
}

pub async fn recover(ctx: Ctx, handle: &str, key: &str) -> Result<Login, Error> {
    let mut api = connect().await?;
    let start = api.recovery_start(handle).await?;
    let recovery = Recovery::open(&start, key)?;
    let mut made = passkey::create(&start.registration, &[]).await?;
    let prf = finish(ctx, &mut made).await?;
    let created = made.finish(prf);
    let request = recovery.finish(&BrowserEntropy, &start, &created)?;
    let session = api.recovery_finish(&request).await?;
    let identity = unlock(&session, &created.prf)?;
    Ok(Login::new(api, identity, &session))
}
