use secrets_api::{DeviceRequestView, ScopeDto, SessionResponse};
use secrets_client::accounts::{NewAccount, NewIdentity, Recovery, unlock};
use secrets_client::plan::{self, Owner};
use secrets_client::{Api, Entropy, Error, Http, Identity, Pins, Request, Workspace};
use secrets_core::id::{Id, Project, User};
use secrets_core::keys::{KeyPair, PublicKeys, SigningKey};
use secrets_core::ports::{Clock, UnixTime};
use serde::Deserialize;

use crate::browser::{self, Stored};
use crate::ctx::Ctx;
use crate::net::{BrowserClock, BrowserEntropy, Fetch};
use crate::passkey::{self, Made, Prf};

pub type WebApi = Api<Fetch, BrowserClock, BrowserEntropy>;

const SESSION_MAX_SECS: u64 = 12 * 60 * 60;
const RENEWABLE_SECS: u64 = 45 * 60;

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
    prf_salt: [u8; 32],
    started: u64,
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

fn new_salt() -> [u8; 32] {
    let mut salt = [0; 32];
    BrowserEntropy.fill(&mut salt);
    salt
}

impl Login {
    fn new(api: WebApi, keys: Identity, session: &SessionResponse) -> Self {
        let user = session.user.user_id;
        let pins: Pins = browser::read_local(&pins_key(api.issuer(), &user)).unwrap_or_default();
        browser::remember_salt(&session.prf_salt);
        Self {
            api,
            identity: keys,
            kept: pins.clone(),
            pins,
            handle: session.user.handle.clone(),
            user,
            credential_id: session.credential_id.clone(),
            prf_salt: session.prf_salt,
            started: BrowserClock.now().0,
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
            handle: self.handle.clone(),
            user: self.user,
            credential_id: self.credential_id.clone(),
            prf_salt: self.prf_salt,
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
            prf_salt: stored.prf_salt,
            started: stored.started,
            saved: Some(UnixTime(stored.expires)),
        })
    }

    pub async fn open(&mut self, id: &Id<Project>) -> Result<Workspace, Error> {
        self.api.open(id, &self.identity, &mut self.pins).await
    }

    pub async fn add_passkey(&mut self, ctx: Ctx) -> Result<(), Error> {
        let known: Vec<Vec<u8>> = self.api.passkeys().await?.into_iter().map(|p| p.credential_id).collect();
        let options = self.api.add_passkey_start().await?;
        ctx.tap("Create the new passkey.").await?;
        let salt = new_salt();
        let mut made = passkey::create(&options, &salt, &known).await?;
        let prf = finish(ctx, &mut made, &salt).await?;
        self.api.add_passkey(&self.identity, &options, &made.finish(prf), salt).await
    }

    pub async fn replace_identity(&mut self, ctx: Ctx, new: NewIdentity) -> Result<(), Error> {
        let projects = self.api.rekey_projects(&self.identity, &new, &mut self.pins).await?;
        let ceremony = self.api.replace_identity_start().await?;
        ctx.tap("Confirm the new key with your passkey.").await?;
        let (signed, prf) = passkey::sign(&ceremony.challenge, Some(&self.prf_salt), Some(&self.credential_id)).await?;
        let prf = prf.ok_or(passkey::NO_PRF)?;
        self.api.replace_identity(&self.identity, &new, &ceremony, signed, &prf, projects).await?;
        self.identity = new.into_identity(self.user);
        self.saved = None;
        Ok(())
    }

    pub async fn approve(&mut self, code: &str, view: &DeviceRequestView, keys: &PublicKeys) -> Result<(), Error> {
        match &view.scope {
            ScopeDto::User => self.api.approve_user_device(code, &self.identity, view, keys).await,
            ScopeDto::Machine { project_id, envs } => {
                let ws = self.open(project_id).await?;
                let list: Vec<_> = envs.iter().map(|e| (e.env_id, e.access)).collect();
                let owner = Owner::of(&self.identity)?;
                let req = plan::grant_device(
                    &mut self.api.rng(),
                    &BrowserClock,
                    owner,
                    ws.parts(),
                    &view.device_id,
                    keys,
                    &list,
                )?;
                self.api.approve_machine_device(code, req).await
            }
        }
    }
}

async fn finish(ctx: Ctx, made: &mut Made, salt: &[u8; 32]) -> Result<Prf, Error> {
    if let Some(prf) = made.prf.take() {
        return Ok(prf);
    }
    ctx.tap("One more step: use the new passkey once to protect your key.").await?;
    passkey::evaluate(made.id(), salt).await
}

pub async fn sign_in(ctx: Ctx) -> Result<Login, Error> {
    let mut api = connect().await?;
    let ceremony = api.login_start().await?;
    let known = browser::known_salt();
    let (signed, prf) = passkey::sign(&ceremony.challenge, known.as_ref(), None).await?;
    let session = api.login_finish(&ceremony.ceremony, signed).await?;
    let prf = if let Some(prf) = prf.filter(|_| known == Some(session.prf_salt)) {
        prf
    } else {
        ctx.tap("You are logged in. Use your passkey once more to unlock your key.").await?;
        passkey::evaluate(&session.credential_id, &session.prf_salt).await?
    };
    let identity = unlock(&session, &prf)?;
    Ok(Login::new(api, identity, &session))
}

pub async fn sign_up(ctx: Ctx, invite: &str, handle: &str, name: &str) -> Result<(Login, String), Error> {
    let mut api = connect().await?;
    let options = api.signup_start(invite, handle, name).await?;
    let salt = new_salt();
    let mut made = passkey::create(&options, &salt, &[]).await?;
    let prf = finish(ctx, &mut made, &salt).await?;
    let created = made.finish(prf);
    let account = NewAccount::build(&BrowserEntropy, &options, &created, salt)?;
    let session = api.signup_finish(&account).await?;
    let identity = unlock(&session, &created.prf)?;
    let recovery = account.recovery.display().as_str().to_owned();
    Ok((Login::new(api, identity, &session), recovery))
}

pub async fn recover(ctx: Ctx, handle: &str, key: &str) -> Result<Login, Error> {
    let mut api = connect().await?;
    let start = api.recovery_start(handle).await?;
    let recovery = Recovery::open(&start, key)?;
    let salt = new_salt();
    let mut made = passkey::create(&start.registration, &salt, &[]).await?;
    let prf = finish(ctx, &mut made, &salt).await?;
    let created = made.finish(prf);
    let request = recovery.finish(&BrowserEntropy, &start, &created, salt)?;
    let session = api.recovery_finish(&request).await?;
    let identity = unlock(&session, &created.prf)?;
    Ok(Login::new(api, identity, &session))
}
