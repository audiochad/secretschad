use auth_chad_client::{DeviceCode, DeviceKey, WaitingDevice};
use auth_chad_core::encoding::{b64, unb64_array};
use secrets_api::auth::Device as AuthDevice;
use secrets_api::{
    AppendLogRequest, ApproveRequest, AuditResponse, DeviceAuthorizationResponse, DeviceData, DeviceDto,
    DeviceRequestRow, DevicesResponse, EnvAccessDto, EnvRefDto, MeKeysResponse, PeopleResponse, ProjectsResponse,
    RotationsResponse, ScopeDto, UserDto, UserKeysResponse, WriteRecordsRequest, XWingKeyDto,
};
use secrets_core::encoding::{b64_decode, b64_encode};
use secrets_core::id::{Device, Env, Id, Project as ProjectKind};
use secrets_core::keys::{EncryptionPublic, EncryptionSecret, KeyPair, PublicKeys, SigningKey, VerifyingKey};
use secrets_core::log::Access;
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::accounts::{address_segment, segment};
use crate::api::{Api, Call};
use crate::plan::{self, NewProject, Owner};
use crate::ports::{Clock, Draws, Http, Rng};
use crate::{Error, Identity, Pins, Project};

/// What a user device without an envelope of the identity key says: it was approved before the envelopes were
/// authchad's, or without its encryption key.
pub const NOT_SEALED: &str = "this device has no identity key from its approval: log in again";

/// The most environments that one machine request asks for.
const MAX_SCOPE_ENVS: usize = 20;

#[derive(Clone, Copy, Debug)]
pub struct DeviceParams<'a> {
    pub scope: &'a str,
    pub name: &'a str,
    pub client_info: &'a str,
}

pub struct PendingLogin {
    pub authorization: DeviceAuthorizationResponse,
    code: DeviceCode,
    keys: KeyPair,
}

impl PendingLogin {
    pub fn fingerprint(&self) -> secrets_core::fingerprint::Fingerprint {
        self.keys.public().fingerprint()
    }
}

pub enum Poll {
    Wait { slow_down: bool },
    Done(Id<Device>),
}

pub struct Session {
    pub device: Id<Device>,
    pub device_name: String,
    pub identity: Identity,
}

/// A device request, as the person who may approve it sees it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceRequest {
    pub device_id: Id<Device>,
    pub device_name: String,
    pub scope: ScopeDto,
    pub fingerprint: String,
    pub client_info: String,
    /// The address that the request came from.
    pub ip: Option<String>,
    pub created: u64,
}

#[derive(Serialize, Deserialize)]
struct CredentialJson {
    device_id: Id<Device>,
    #[serde(with = "secrets_core::serde_b64::array")]
    enc_priv: [u8; 32],
    issuer: String,
    #[serde(with = "secrets_core::serde_b64::array")]
    sig_priv: [u8; 32],
}

impl Drop for CredentialJson {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.enc_priv);
        zeroize::Zeroize::zeroize(&mut self.sig_priv);
    }
}

pub struct DeviceCredential {
    pub issuer: String,
    pub device: Id<Device>,
    pub keys: KeyPair,
}

impl DeviceCredential {
    pub fn encode(&self) -> Result<Zeroizing<String>, Error> {
        let json = CredentialJson {
            device_id: self.device,
            enc_priv: *self.keys.enc.as_bytes(),
            issuer: self.issuer.clone(),
            sig_priv: *self.keys.sig.seed(),
        };
        let bytes = Zeroizing::new(secrets_core::jcs::to_vec(&json)?);
        Ok(Zeroizing::new(format!("sdc1_{}", b64_encode(&bytes))))
    }

    pub fn decode(text: &str) -> Result<Self, Error> {
        let invalid = Error::Invalid("not a device credential");
        let body = text.trim().strip_prefix("sdc1_").ok_or(invalid.clone())?;
        let bytes = Zeroizing::new(b64_decode(body).map_err(|_| invalid.clone())?);
        let json: CredentialJson = serde_json::from_slice(&bytes).map_err(|_| invalid)?;
        let keys = KeyPair::new(SigningKey::from_seed(&json.sig_priv), EncryptionSecret::from_bytes(json.enc_priv))?;
        Ok(Self { issuer: json.issuer.clone(), device: json.device_id, keys })
    }

    pub fn copy_signing_key(&self) -> SigningKey {
        SigningKey::from_seed(&self.keys.sig.seed())
    }
}

/// The scope that a device asks for: the same grammar as the server's.
pub fn parse_scope(scope: &str) -> Option<ScopeDto> {
    match scope {
        "user" => return Some(ScopeDto::User),
        "machine" => return Some(ScopeDto::Unassigned),
        _ => {}
    }
    let mut project: Option<Id<ProjectKind>> = None;
    let mut envs: Vec<EnvAccessDto> = Vec::new();
    for item in scope.split(' ').filter(|s| !s.is_empty()) {
        let (path, access) = item.strip_prefix("env:")?.rsplit_once(':')?;
        let access = match access {
            "read" => Access::Read,
            "read-write" => Access::ReadWrite,
            _ => return None,
        };
        let (p, e) = path.split_once('/')?;
        let p: Id<ProjectKind> = Id::parse(p).ok()?;
        let env_id: Id<Env> = Id::parse(e).ok()?;
        if project.is_some_and(|x| x != p) || envs.iter().any(|x| x.env_id == env_id) {
            return None;
        }
        project = Some(p);
        envs.push(EnvAccessDto { env_id, access });
    }
    let project_id = project.filter(|_| envs.len() <= MAX_SCOPE_ENVS)?;
    Some(ScopeDto::Machine { project_id, envs })
}

/// The keys of a device: the key of its proofs, and the encryption key in its data.
fn device_keys(public_key: &str, data: &str) -> Option<(PublicKeys, DeviceData)> {
    let jwk = auth_chad_keys::from_canonical(public_key).ok()?.jwk();
    let sig = jwk.x.filter(|_| jwk.kty == "OKP" && jwk.crv.as_deref() == Some("Ed25519"))?;
    let data: DeviceData = serde_json::from_str(data).ok()?;
    let sig = VerifyingKey::from_bytes(&unb64_array(&sig).ok()?).ok()?;
    let xwing = match &data.xwing {
        Some(x) => Some(x.verified(&sig).ok()?),
        None => None,
    };
    let keys = PublicKeys { sig, enc: EncryptionPublic(data.enc_key), xwing };
    Some((keys, data))
}

fn device_dto(d: AuthDevice) -> DeviceDto {
    let fingerprint = device_keys(&d.public_key, &d.data)
        .map_or_else(|| "-".into(), |(k, _)| k.fingerprint().display().as_str().into());
    DeviceDto {
        device_id: Id::from_bytes(d.id.0),
        device_name: d.name,
        fingerprint,
        created: d.created.0,
        revoked: d.revoked,
    }
}

impl<H: Http, C: Clock, D: Draws + Clone> Api<H, C, D> {
    pub async fn begin_login(
        http: H,
        clock: C,
        draws: D,
        issuer: String,
        params: DeviceParams<'_>,
    ) -> Result<(Self, PendingLogin), Error> {
        let keys = KeyPair::generate(&mut Rng(draws.clone()))?;
        let mut api = Self::new(http, clock, draws, issuer, &keys.sig);
        let public = keys.public_ref();
        let data = DeviceData {
            enc_key: public.enc.0,
            client_info: params.client_info.into(),
            xwing: public.xwing.as_ref().map(XWingKeyDto::from),
        };
        let data = serde_json::to_string(&data).map_err(|_| Error::Response)?;
        let code = if params.scope == "user" {
            let enc = DeviceKey::from_bytes(*keys.enc.as_bytes());
            api.client.request_device_sealed(params.name, params.scope, &data, &enc).await
        } else {
            api.client.request_device(params.name, params.scope, &data).await
        };
        let code = code.map_err(oauth)?;
        let authorization = DeviceAuthorizationResponse {
            device_code: code.device_code.clone(),
            user_code: code.user_code.clone(),
            verification_uri: code.verification_uri.clone(),
            verification_uri_complete: code.verification_uri_complete.clone(),
            expires_in: code.expires_in,
            interval: code.interval,
        };
        Ok((api, PendingLogin { authorization, code, keys }))
    }

    /// A rate limit while polling means slow down (RFC 8628 §3.5): authchad's client answers it as `SlowDown`.
    pub async fn poll_login(&mut self, pending: &PendingLogin) -> Result<Poll, Error> {
        match self.client.poll(&pending.code).await {
            Ok(auth_chad_client::Poll::Pending) => Ok(Poll::Wait { slow_down: false }),
            Ok(auth_chad_client::Poll::SlowDown) => Ok(Poll::Wait { slow_down: true }),
            Ok(auth_chad_client::Poll::Approved) => Ok(Poll::Done(Id::from_bytes(pending.code.device_id.0))),
            Err(e) => Err(oauth(e)),
        }
    }

    pub fn credential(&self, pending: PendingLogin, device: Id<Device>) -> DeviceCredential {
        DeviceCredential { issuer: self.issuer().to_owned(), device, keys: pending.keys }
    }

    pub async fn open_session(&mut self, credential: &DeviceCredential) -> Result<Session, Error> {
        self.set_device(credential.device);
        let me: MeKeysResponse = self.fetch(Call::get("/v1/me/keys")).await?;
        if me.device_id != credential.device {
            return Err(Error::Integrity("the server answered for another device"));
        }
        let identity = match me.user_id {
            Some(user) => {
                let enc = DeviceKey::from_bytes(*credential.keys.enc.as_bytes());
                let secret = self.client.device_secret(&enc).await.map_err(|e| match e {
                    auth_chad_client::Error::Key => Error::Integrity("the identity key does not open"),
                    e => e.into(),
                })?;
                let secret = secret.ok_or(Error::Invalid(NOT_SEALED))?;
                Identity::User { id: user, keys: KeyPair::from_secret_bytes(&secret)? }
            }
            None => Identity::Machine {
                id: credential.device,
                keys: KeyPair::from_secret_bytes(&credential.keys.secret_bytes())?,
            },
        };
        if !me.xwing {
            self.publish_xwing(&identity).await?;
        }
        Ok(Session { device: me.device_id, device_name: me.device_name, identity })
    }

    /// The user devices of this account, with their fingerprints.
    pub async fn my_devices(&mut self) -> Result<Vec<DeviceDto>, Error> {
        let list: Vec<AuthDevice> = self.account_get("/devices?kind=user").await?;
        let mut out: Vec<DeviceDto> = list.into_iter().map(device_dto).collect();
        out.sort_unstable_by_key(|d| (d.created, d.device_id));
        Ok(out)
    }

    /// Revokes one of this account's user devices. It held the identity key, so every environment of the account's
    /// projects waits for a rotation: the answer lists those that wait. A device that revokes itself is logged out
    /// after it, and gets an empty list.
    pub async fn revoke_my_device(&mut self, device: &Id<Device>) -> Result<Vec<EnvRefDto>, Error> {
        let projects = self.project_ids().await?;
        self.account_send::<()>("DELETE", &format!("/devices/{}", b64(device.as_bytes())), None).await?;
        let mut flagged = Vec::new();
        for project_id in projects {
            let envs = match self.pending_rotations(&project_id).await {
                Err(Error::LoggedOut) => return Ok(Vec::new()),
                other => other?,
            };
            flagged.extend(envs.into_iter().map(|env_id| EnvRefDto { project_id, env_id }));
        }
        Ok(flagged)
    }

    pub async fn pending_rotations(&mut self, project: &Id<ProjectKind>) -> Result<Vec<Id<Env>>, Error> {
        let list: RotationsResponse = self.fetch(Call::get(&format!("/v1/projects/{project}/pending"))).await?;
        Ok(list.rotation_required.into_iter().filter(|e| e.project_id == *project).map(|e| e.env_id).collect())
    }

    pub async fn audit(&mut self, project: &Id<ProjectKind>, cursor: Option<u64>) -> Result<AuditResponse, Error> {
        let path = format!("/v1/projects/{project}/audit");
        let query = cursor.map_or_else(String::new, |c| format!("cursor={c}"));
        self.fetch(Call { query: &query, ..Call::get(&path) }).await
    }

    pub async fn project_ids(&mut self) -> Result<Vec<Id<ProjectKind>>, Error> {
        let list: ProjectsResponse<'static> = self.fetch(Call::get("/v1/projects")).await?;
        Ok(list.projects.into_owned())
    }

    pub async fn people(&mut self, project: &Id<ProjectKind>) -> Result<Vec<UserDto>, Error> {
        let list: PeopleResponse = self.fetch(Call::get(&format!("/v1/projects/{project}/people"))).await?;
        Ok(list.people)
    }

    /// The machines of a project, for an owner. The server gives the names: only the fingerprints are in the signed log.
    pub async fn machines(&mut self, project: &Id<ProjectKind>) -> Result<Vec<DeviceDto>, Error> {
        let list: DevicesResponse = self.fetch(Call::get(&format!("/v1/projects/{project}/devices"))).await?;
        Ok(list.devices)
    }

    /// The account with exactly this email address, and its identity key, checked against the X-Wing pins.
    pub async fn user(&mut self, email: &str, pins: &mut Pins) -> Result<(UserKeysResponse, PublicKeys), Error> {
        let email = email.trim();
        let user: UserKeysResponse = self.fetch(Call::get(&format!("/v1/users/{}", address_segment(email)?))).await?;
        let keys = PublicKeys::try_from(&user.keys)?;
        let same = user.user.email.as_deref().is_some_and(|e| e.to_lowercase() == email.to_lowercase());
        if !same || user.fingerprint != keys.fingerprint().display().as_str() {
            return Err(Error::Integrity("the server sent inconsistent user keys"));
        }
        pins.check_keys(core::slice::from_ref(&keys))?;
        Ok((user, keys))
    }

    pub async fn create_project(&mut self, identity: &Identity, name: &str, env: &str) -> Result<NewProject, Error> {
        let new = plan::create_project(&mut self.rng(), &self.clock(), Owner::of(identity)?, name, env)?;
        self.submit(Call::post("/v1/projects"), &new.request).await?;
        Ok(new)
    }

    pub async fn append(&mut self, project: &Project, request: &AppendLogRequest) -> Result<(), Error> {
        let path = format!("/v1/projects/{}/log", project.state.project());
        let call = Call { if_match: Some(project.state.head().seq), ..Call::post(&path) };
        self.submit(call, request).await
    }

    pub async fn write(
        &mut self,
        project: &Project,
        env: &Id<Env>,
        request: &WriteRecordsRequest,
    ) -> Result<(), Error> {
        let path = format!("/v1/projects/{}/envs/{env}/secrets", project.state.project());
        self.submit(Call::put(&path), request).await
    }

    /// A device request, with the device's keys. The fingerprint comes from the keys.
    pub async fn device_request(&mut self, user_code: &str) -> Result<(DeviceRequest, PublicKeys), Error> {
        let row: DeviceRequestRow = self.account_get(&format!("/device/{}", segment(user_code)?)).await?;
        let (keys, data) =
            device_keys(&row.public_key, &row.data).ok_or(Error::Integrity("the device sent no keys"))?;
        let scope = parse_scope(&row.scope).ok_or(Error::Response)?;
        if scope != ScopeDto::User && keys.xwing.is_none() {
            return Err(Error::Integrity("the machine sent no X-Wing key; update its secrets-chad"));
        }
        if scope == ScopeDto::User {
            match row.enc_key {
                None => return Err(Error::Integrity("the device sent no encryption key")),
                Some(k) if k != keys.enc.0 => return Err(Error::Integrity("the device sent two encryption keys")),
                Some(_) => {}
            }
        }
        let view = DeviceRequest {
            device_id: Id::from_bytes(row.device.0),
            device_name: row.name,
            scope,
            fingerprint: keys.fingerprint().display().as_str().into(),
            client_info: data.client_info,
            ip: row.ip,
            created: row.created.0,
        };
        Ok((view, keys))
    }

    async fn approve(&mut self, user_code: &str, app: &ApproveRequest) -> Result<(), Error> {
        let path = format!("/device/{}/approve", segment(user_code)?);
        self.account_send("POST", &path, Some(&json!({ "app": app }))).await.map(|_| ())
    }

    pub async fn approve_user_device(
        &mut self,
        user_code: &str,
        identity: &Identity,
        view: &DeviceRequest,
        keys: &PublicKeys,
    ) -> Result<(), Error> {
        let Identity::User { id, keys: mine } = identity else {
            return Err(Error::Forbidden("a machine device cannot approve devices"));
        };
        let waiting = WaitingDevice {
            device: auth_chad_core::DeviceId(*view.device_id.as_bytes()),
            name: view.device_name.clone(),
            public_key: String::new(),
            enc_key: Some(keys.enc.0),
            scope: String::new(),
            data: String::new(),
            ip: None,
            created: auth_chad_core::UnixTime(view.created),
            fingerprint: view.fingerprint.clone(),
        };
        let user = auth_chad_core::UserId(*id.as_bytes());
        let app = serde_json::to_value(ApproveRequest::User).map_err(|_| Error::Response)?;
        let code = segment(user_code)?;
        let secret = mine.secret_bytes();
        self.client.approve_user_device(code, &waiting, user, &secret, &app).await.map_err(Into::into)
    }

    pub async fn deny_device(&mut self, user_code: &str) -> Result<(), Error> {
        let path = format!("/device/{}/deny", segment(user_code)?);
        self.account_send::<()>("POST", &path, None).await.map(|_| ())
    }

    pub async fn approve_machine_device(&mut self, user_code: &str, request: AppendLogRequest) -> Result<(), Error> {
        self.approve(user_code, &ApproveRequest::Machine { entries: request.entries, wraps: request.wraps }).await
    }
}

/// The errors of the device endpoints: their codes, as RFC 8628 names them.
fn oauth(e: auth_chad_client::Error) -> Error {
    match e {
        auth_chad_client::Error::Refused { code, .. } => Error::OAuth(code),
        e => e.into(),
    }
}
