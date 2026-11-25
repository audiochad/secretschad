use secrets_api::{
    AccountEventsResponse, AppendLogRequest, ApproveRequest, AuditResponse, DeviceAuthorizationResponse, DeviceDto,
    DeviceRequestView, DevicesResponse, EnvRefDto, MeKeysResponse, PeopleResponse, ProjectsResponse, RotationsResponse,
    TokenResponse, UserDto, UserKeysResponse, WriteRecordsRequest,
};
use secrets_core::encoding::{b64_decode, b64_encode};
use secrets_core::envelope::{open_identity_on_device, seal_identity_to_device};
use secrets_core::id::{Device, Env, Id, Project as ProjectKind};
use secrets_core::keys::{EncryptionSecret, KeyPair, PublicKeys, SigningKey};
use secrets_core::ports::Clock;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::api::{Api, Call};
use crate::plan::{self, NewProject, Owner};
use crate::ports::{Entropy, Http};
use crate::{Error, Identity, Project};

const DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const CLIENT_ID: &str = "secrets-cli";

fn segment(text: &str) -> Result<&str, Error> {
    let ok = !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok { Ok(text) } else { Err(Error::Invalid("not a valid code or handle")) }
}

#[derive(Clone, Copy, Debug)]
pub struct DeviceParams<'a> {
    pub scope: &'a str,
    pub name: &'a str,
    pub client_info: &'a str,
}

pub struct PendingLogin {
    pub authorization: DeviceAuthorizationResponse,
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
        let keys = KeyPair::new(SigningKey::from_seed(&json.sig_priv), EncryptionSecret::from_bytes(json.enc_priv));
        Ok(Self { issuer: json.issuer.clone(), device: json.device_id, keys })
    }

    pub fn copy_signing_key(&self) -> SigningKey {
        SigningKey::from_seed(&self.keys.sig.seed())
    }
}

impl<H: Http, C: Clock, E: Entropy> Api<H, C, E> {
    pub async fn begin_login(
        http: H,
        clock: C,
        entropy: E,
        issuer: String,
        params: DeviceParams<'_>,
    ) -> Result<(Self, PendingLogin), Error> {
        let keys = KeyPair::generate(&mut crate::EntropyRng(&entropy));
        let public = keys.public();
        let mut api = Self::new(http, clock, entropy, issuer, SigningKey::from_seed(&keys.sig.seed()));
        let (sig, enc) = (b64_encode(public.sig.as_bytes()), b64_encode(&public.enc.0));
        let form = [
            ("client_id", CLIENT_ID),
            ("scope", params.scope),
            ("device_name", params.name),
            ("device_sig_key", &sig),
            ("device_enc_key", &enc),
            ("client_info", params.client_info),
        ];
        let authorization = api.oauth("/oauth/device_authorization", &form).await?;
        Ok((api, PendingLogin { authorization, keys }))
    }

    pub async fn poll_login(&mut self, pending: &PendingLogin) -> Result<Poll, Error> {
        let form = [
            ("grant_type", DEVICE_CODE),
            ("device_code", &pending.authorization.device_code),
            ("client_id", CLIENT_ID),
        ];
        match self.oauth::<TokenResponse>("/oauth/token", &form).await {
            Ok(t) => {
                self.set_device(t.device_id);
                self.set_token(t.access_token, t.expires_in);
                Ok(Poll::Done(t.device_id))
            }
            Err(Error::OAuth(code)) if code == "authorization_pending" => Ok(Poll::Wait { slow_down: false }),
            Err(Error::OAuth(code)) if code == "slow_down" => Ok(Poll::Wait { slow_down: true }),
            Err(e) => Err(e),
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
        let identity = match (me.user_id, &me.envelope) {
            (Some(user), Some(sealed)) => {
                let keys = open_identity_on_device(&credential.keys.enc, &user, &credential.device, sealed)
                    .map_err(|_| Error::Integrity("the identity key does not open"))?;
                Identity::User { id: user, keys }
            }
            (None, None) => Identity::Machine {
                id: credential.device,
                keys: KeyPair::from_secret_bytes(&credential.keys.secret_bytes()),
            },
            _ => return Err(Error::Response),
        };
        Ok(Session { device: me.device_id, device_name: me.device_name, identity })
    }

    pub async fn my_devices(&mut self) -> Result<Vec<DeviceDto>, Error> {
        let list: DevicesResponse = self.fetch(Call::get("/v1/me/devices")).await?;
        Ok(list.devices)
    }

    pub async fn revoke_my_device(&mut self, device: &Id<Device>) -> Result<Vec<EnvRefDto>, Error> {
        let list: RotationsResponse = self.fetch(Call::delete(&format!("/v1/me/devices/{device}"))).await?;
        Ok(list.rotation_required)
    }

    pub async fn pending_rotations(&mut self, project: &Id<ProjectKind>) -> Result<Vec<Id<Env>>, Error> {
        let list: RotationsResponse = self.fetch(Call::get(&format!("/v1/projects/{project}/pending"))).await?;
        Ok(list.rotation_required.into_iter().filter(|e| e.project_id == *project).map(|e| e.env_id).collect())
    }

    pub async fn account_events(&mut self, before: Option<&str>) -> Result<AccountEventsResponse, Error> {
        let query = before.map_or_else(String::new, |c| format!("before={c}"));
        self.fetch(Call { query: &query, ..Call::get("/v1/me/audit") }).await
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

    pub async fn user(&mut self, handle: &str) -> Result<(UserKeysResponse, PublicKeys), Error> {
        let user: UserKeysResponse = self.fetch(Call::get(&format!("/v1/users/{}", segment(handle)?))).await?;
        let keys = PublicKeys::try_from(&user.keys)?;
        if user.user.handle != handle || user.fingerprint != keys.fingerprint().display().as_str() {
            return Err(Error::Integrity("the server sent inconsistent user keys"));
        }
        Ok((user, keys))
    }

    pub async fn create_project(&mut self, identity: &Identity, name: &str, env: &str) -> Result<NewProject, Error> {
        let new = plan::create_project(&mut self.rng(), &self.clock, Owner::of(identity)?, name, env)?;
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

    pub async fn device_request(&mut self, user_code: &str) -> Result<(DeviceRequestView, PublicKeys), Error> {
        let view: DeviceRequestView =
            self.fetch(Call::get(&format!("/v1/device_requests/{}", segment(user_code)?))).await?;
        let keys = PublicKeys::try_from(&view.keys)?;
        if view.fingerprint != keys.fingerprint().display().as_str() {
            return Err(Error::Integrity("the device fingerprint does not match its keys"));
        }
        Ok((view, keys))
    }

    pub async fn approve_user_device(
        &mut self,
        user_code: &str,
        identity: &Identity,
        view: &DeviceRequestView,
        keys: &PublicKeys,
    ) -> Result<(), Error> {
        let Identity::User { id, keys: mine } = identity else {
            return Err(Error::Forbidden("a machine device cannot approve devices"));
        };
        let envelope = seal_identity_to_device(&mut self.rng(), &keys.enc, id, &view.device_id, mine)?;
        self.submit(
            Call::post(&format!("/v1/device_requests/{}/approve", segment(user_code)?)),
            &ApproveRequest::User { envelope },
        )
        .await
    }

    pub async fn deny_device(&mut self, user_code: &str) -> Result<(), Error> {
        self.discard(Call::post(&format!("/v1/device_requests/{}/deny", segment(user_code)?))).await
    }

    pub async fn approve_machine_device(&mut self, user_code: &str, request: AppendLogRequest) -> Result<(), Error> {
        let body = ApproveRequest::Machine { entries: request.entries, wraps: request.wraps };
        self.submit(Call::post(&format!("/v1/device_requests/{}/approve", segment(user_code)?)), &body).await
    }
}
