use std::net::IpAddr;

use secrets_core::encoding::{b64_decode_array, b64_encode};
use secrets_core::id::{Device, Env, Id, Project, User};
use secrets_core::jose::{DpopProof, assertion_issuer, jwk_thumbprint, verify_assertion};
use secrets_core::keys::{EncryptionPublic, PublicKeys, VerifyingKey};
use secrets_core::log::{Access, EntryBody, Head, Role, SignedEntry};
use secrets_core::ports::{Clock, UnixTime};
use secrets_core::wrap::Sealed;

use crate::app::App;
use crate::audit::{Actor, AuditAction, AuditEvent};
use crate::auth::{Caller, token_hash};
use crate::error::AppError;
use crate::ports::{
    AccessToken, Code, Conflict, DeviceOwner, DeviceRecord, DeviceRequest, DeviceStore, EnvAccess, KeyStore,
    MachineApproval, Ports, Principal, ReplayGuard, RequestStatus, Scope, StoreError, TokenStore, Wrap,
};

pub const CLIENT_ID: &str = "secrets-cli";
pub const DEVICE_CODE_TTL_SECS: u64 = 600;
pub const POLL_INTERVAL_SECS: u64 = 5;
pub const ACCESS_TOKEN_TTL_SECS: u64 = 900;
pub const MAX_SCOPE_ENVS: usize = 20;
const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
const USER_CODE_LEN: usize = 8;
const CREATE_ATTEMPTS: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum OAuthError {
    #[error("invalid_request")]
    InvalidRequest,
    #[error("invalid_client")]
    InvalidClient,
    #[error("invalid_grant")]
    InvalidGrant,
    #[error("invalid_scope")]
    InvalidScope,
    #[error("unsupported_grant_type")]
    UnsupportedGrantType,
    #[error("authorization_pending")]
    AuthorizationPending,
    #[error("slow_down")]
    SlowDown,
    #[error("access_denied")]
    AccessDenied,
    #[error("expired_token")]
    ExpiredToken,
    #[error("invalid_dpop_proof")]
    InvalidDpopProof,
    #[error("use_dpop_nonce")]
    UseDpopNonce,
    #[error("server_error")]
    ServerError,
}

impl From<StoreError> for OAuthError {
    fn from(_: StoreError) -> Self {
        Self::ServerError
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AuthorizationRequest<'a> {
    pub client_id: &'a str,
    pub scope: &'a str,
    pub device_name: &'a str,
    pub device_sig_key: &'a str,
    pub device_enc_key: &'a str,
    pub dpop_jkt: &'a str,
    pub client_info: &'a str,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Clone, Copy, Debug)]
pub enum Grant<'a> {
    DeviceCode { device_code: &'a str, client_id: &'a str },
    JwtBearer { assertion: &'a str },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IssuedToken {
    pub access_token: String,
    pub expires_in: u64,
    pub scope: &'static str,
    pub device_id: Id<Device>,
    pub user_id: Option<Id<User>>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PendingDevice {
    pub request: DeviceRequest,
    pub keys: PublicKeys,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MeKeys {
    pub device: DeviceRecord,
    pub envelope: Option<Sealed<64>>,
}

pub fn parse_scope(scope: &str) -> Result<Scope, OAuthError> {
    if scope == "user" {
        return Ok(Scope::User);
    }
    let mut project: Option<Id<Project>> = None;
    let mut envs: Vec<EnvAccess> = Vec::new();
    for item in scope.split(' ').filter(|s| !s.is_empty()) {
        let rest = item.strip_prefix("env:").ok_or(OAuthError::InvalidScope)?;
        let (path, access) = rest.rsplit_once(':').ok_or(OAuthError::InvalidScope)?;
        let access = match access {
            "read" => Access::Read,
            "read-write" => Access::ReadWrite,
            _ => return Err(OAuthError::InvalidScope),
        };
        let (p, e) = path.split_once('/').ok_or(OAuthError::InvalidScope)?;
        let p: Id<Project> = Id::parse(p).map_err(|_| OAuthError::InvalidScope)?;
        let env: Id<Env> = Id::parse(e).map_err(|_| OAuthError::InvalidScope)?;
        if project.is_some_and(|x| x != p) || envs.iter().any(|x| x.env == env) {
            return Err(OAuthError::InvalidScope);
        }
        project = Some(p);
        envs.push(EnvAccess { env, access });
    }
    match project {
        Some(project) if envs.len() <= MAX_SCOPE_ENVS => Ok(Scope::Machine { project, envs }),
        _ => Err(OAuthError::InvalidScope),
    }
}

pub fn normalize_user_code(input: &str) -> Option<[u8; USER_CODE_LEN]> {
    let mut out = [0u8; USER_CODE_LEN];
    let mut n = 0;
    for c in input.bytes().filter(|c| *c != b'-' && !c.is_ascii_whitespace()) {
        let c = c.to_ascii_uppercase();
        if !USER_CODE_ALPHABET.contains(&c) {
            return None;
        }
        *out.get_mut(n)? = c;
        n += 1;
    }
    (n == USER_CODE_LEN).then_some(out)
}

fn label_ok(text: &str, max: usize) -> bool {
    !text.is_empty() && text.chars().count() <= max && !text.chars().any(char::is_control)
}

fn decode_keys(sig: &str, enc: &str) -> Result<PublicKeys, OAuthError> {
    let sig = b64_decode_array::<32>(sig).map_err(|_| OAuthError::InvalidRequest)?;
    let enc = b64_decode_array::<32>(enc).map_err(|_| OAuthError::InvalidRequest)?;
    Ok(PublicKeys {
        sig: VerifyingKey::from_bytes(&sig).map_err(|_| OAuthError::InvalidRequest)?,
        enc: EncryptionPublic(enc),
    })
}

fn expected_grants(request: &DeviceRequest) -> Option<(Id<Project>, Vec<EntryBody>)> {
    let Scope::Machine { project, envs } = &request.scope else { return None };
    let bodies = envs
        .iter()
        .map(|e| EntryBody::DeviceGrant {
            device_id: request.device_id,
            device_fpr: request.fpr,
            env_id: e.env,
            access: e.access,
        })
        .collect();
    Some((*project, bodies))
}

impl<P: Ports> App<P> {
    fn user_code(&self) -> [u8; USER_CODE_LEN] {
        let mut out = [0u8; USER_CODE_LEN];
        let mut filled = 0;
        while filled < USER_CODE_LEN {
            for b in self.random_bytes::<16>() {
                if usize::from(b) < 240 && filled < USER_CODE_LEN {
                    if let (Some(slot), Some(c)) = (out.get_mut(filled), USER_CODE_ALPHABET.get(usize::from(b) % 20)) {
                        *slot = *c;
                    }
                    filled += 1;
                }
            }
        }
        out
    }

    fn token_url(&self) -> String {
        format!("{}/oauth/token", self.settings.issuer)
    }

    pub async fn authorize_device(
        &self,
        req: AuthorizationRequest<'_>,
        proof: &DpopProof,
    ) -> Result<DeviceAuthorization, OAuthError> {
        if req.client_id != CLIENT_ID {
            return Err(OAuthError::InvalidClient);
        }
        if !label_ok(req.device_name, 64)
            || req.client_info.len() > 128
            || req.client_info.chars().any(char::is_control)
        {
            return Err(OAuthError::InvalidRequest);
        }
        let scope = parse_scope(req.scope)?;
        let keys = decode_keys(req.device_sig_key, req.device_enc_key)?;
        let jkt = jwk_thumbprint(&keys.sig);
        if b64_decode_array::<32>(req.dpop_jkt).ok() != Some(jkt) || proof.jkt != jkt {
            return Err(OAuthError::InvalidDpopProof);
        }
        self.store.put_keys(&keys).await?;
        let now = self.clock.now().0;
        let request = DeviceRequest {
            device_id: Id::from_bytes(self.random_bytes()),
            scope,
            name: req.device_name.into(),
            fpr: keys.fingerprint(),
            client_info: req.client_info.into(),
            created: now,
            expires: now + DEVICE_CODE_TTL_SECS,
        };
        for _ in 0..CREATE_ATTEMPTS {
            let device_code = b64_encode(&self.random_bytes::<32>());
            let user_code = self.user_code();
            match self.store.create_device_request(&token_hash(&device_code), &code_hash(&user_code), &request).await {
                Ok(()) => {
                    let text = core::str::from_utf8(&user_code).map_err(|_| OAuthError::ServerError)?;
                    let user_code =
                        format!("{}-{}", text.get(..4).unwrap_or_default(), text.get(4..).unwrap_or_default());
                    return Ok(DeviceAuthorization {
                        device_code,
                        user_code,
                        expires_in: DEVICE_CODE_TTL_SECS,
                        interval: POLL_INTERVAL_SECS,
                    });
                }
                Err(StoreError::Conflict(Conflict::Duplicate)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(OAuthError::ServerError)
    }

    async fn pending(&self, user_code: &str) -> Result<(DeviceRequest, [u8; 32]), AppError> {
        let code = normalize_user_code(user_code).ok_or(AppError::NotFound)?;
        let hash = code_hash(&code);
        let stored = self.store.device_request(Code::User(&hash)).await?.ok_or(AppError::NotFound)?;
        if stored.status != RequestStatus::Pending || stored.request.expires <= self.clock.now().0 {
            return Err(AppError::NotFound);
        }
        Ok((stored.request, hash))
    }

    pub(crate) async fn require_owner(&self, caller: &Caller, project: &Id<Project>) -> Result<(), AppError> {
        let loaded = self.load(project, &caller.principal).await?;
        let Principal::User(u) = caller.principal else { return Err(AppError::Forbidden) };
        match loaded.state.member(&u) {
            Some(m) if m.role == Role::Owner => Ok(()),
            _ => Err(AppError::Forbidden),
        }
    }

    pub async fn pending_device(&self, caller: &Caller, user_code: &str) -> Result<PendingDevice, AppError> {
        let Principal::User(_) = caller.principal else { return Err(AppError::Forbidden) };
        let (request, _) = self.pending(user_code).await?;
        if let Scope::Machine { project, .. } = &request.scope {
            self.require_owner(caller, project).await?;
        }
        let keys = self.store.keys(&[request.fpr]).await?.into_iter().next().ok_or(AppError::NotFound)?;
        Ok(PendingDevice { request, keys })
    }

    pub async fn deny_device(&self, caller: &Caller, user_code: &str) -> Result<(), AppError> {
        let pending = self.pending_device(caller, user_code).await?;
        let code = normalize_user_code(user_code).ok_or(AppError::NotFound)?;
        let audit = [self.device_event(&caller.into(), AuditAction::DeviceDeny, pending.request.device_id)];
        Ok(self.store.deny_device_request(&code_hash(&code), &audit).await?)
    }

    pub async fn approve_user_device(
        &self,
        caller: &Caller,
        user_code: &str,
        envelope: &Sealed<64>,
    ) -> Result<(), AppError> {
        let Principal::User(user) = caller.principal else { return Err(AppError::Forbidden) };
        let (request, hash) = self.pending(user_code).await?;
        if request.scope != Scope::User {
            return Err(AppError::Forbidden);
        }
        let device = DeviceRecord {
            id: request.device_id,
            owner: DeviceOwner::User(user),
            name: request.name,
            fpr: request.fpr,
            created: self.clock.now(),
            revoked: false,
        };
        let audit = [self.device_event(&caller.into(), AuditAction::DeviceApprove, device.id)];
        Ok(self.store.approve_user_device(&hash, &device, envelope, &audit).await?)
    }

    pub async fn approve_machine_device(
        &self,
        caller: &Caller,
        user_code: &str,
        entries: &[SignedEntry],
        wraps: &[Wrap],
    ) -> Result<Head, AppError> {
        let Principal::User(user) = caller.principal else { return Err(AppError::Forbidden) };
        let (request, hash) = self.pending(user_code).await?;
        let (project, bodies) = expected_grants(&request).ok_or(AppError::Forbidden)?;
        if entries.len() != bodies.len() || entries.iter().zip(&bodies).any(|(e, b)| e.entry.body != *b) {
            return Err(AppError::Invalid(secrets_core::Error::Integrity));
        }
        let device = DeviceRecord {
            id: request.device_id,
            owner: DeviceOwner::Machine(user),
            name: request.name,
            fpr: request.fpr,
            created: self.clock.now(),
            revoked: false,
        };
        let approval = MachineApproval { user_code: &hash, device: &device };
        self.append(caller.into(), &project, None, entries, wraps, &[], Some(approval)).await
    }

    async fn issue(&self, device: &DeviceRecord, jkt: [u8; 32]) -> Result<IssuedToken, OAuthError> {
        let (principal, user_id, scope) = match device.owner {
            DeviceOwner::User(u) => (Principal::User(u), Some(u), "user"),
            DeviceOwner::Machine(_) => (Principal::Device(device.id), None, "machine"),
        };
        let expires = UnixTime(self.clock.now().0 + ACCESS_TOKEN_TTL_SECS);
        let record = AccessToken { principal, device: Some(device.id), session: None, jkt, expires };
        for _ in 0..CREATE_ATTEMPTS {
            let access_token = format!("sat_{}", b64_encode(&self.random_bytes::<32>()));
            match self.store.put_access_token(&token_hash(&access_token), &record).await {
                Ok(()) => {
                    return Ok(IssuedToken {
                        access_token,
                        expires_in: ACCESS_TOKEN_TTL_SECS,
                        scope,
                        device_id: device.id,
                        user_id,
                    });
                }
                Err(StoreError::Conflict(Conflict::Duplicate)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(OAuthError::ServerError)
    }

    async fn device_keys(&self, device: &DeviceRecord) -> Result<PublicKeys, OAuthError> {
        self.store.keys(&[device.fpr]).await?.into_iter().next().ok_or(OAuthError::ServerError)
    }

    fn device_event(&self, actor: &Actor, action: AuditAction, target: Id<Device>) -> AuditEvent {
        AuditEvent { target: Some(target), ..self.account_event(actor, action) }
    }

    pub async fn token(
        &self,
        grant: Grant<'_>,
        proof: &DpopProof,
        ip: Option<IpAddr>,
    ) -> Result<IssuedToken, OAuthError> {
        match grant {
            Grant::DeviceCode { device_code, client_id } => {
                self.device_code_grant(device_code, client_id, proof, ip).await
            }
            Grant::JwtBearer { assertion } => self.jwt_bearer_grant(assertion, proof).await,
        }
    }

    async fn device_code_grant(
        &self,
        code: &str,
        client_id: &str,
        proof: &DpopProof,
        ip: Option<IpAddr>,
    ) -> Result<IssuedToken, OAuthError> {
        if client_id != CLIENT_ID {
            return Err(OAuthError::InvalidClient);
        }
        let hash = token_hash(code);
        let stored = self.store.device_request(Code::Device(&hash)).await?.ok_or(OAuthError::InvalidGrant)?;
        let keys = self.store.keys(&[stored.request.fpr]).await?.into_iter().next().ok_or(OAuthError::ServerError)?;
        if jwk_thumbprint(&keys.sig) != proof.jkt {
            return Err(OAuthError::InvalidDpopProof);
        }
        let now = self.clock.now();
        match stored.status {
            RequestStatus::Redeemed => Err(OAuthError::InvalidGrant),
            _ if stored.request.expires <= now.0 => Err(OAuthError::ExpiredToken),
            RequestStatus::Denied => Err(OAuthError::AccessDenied),
            RequestStatus::Pending => {
                self.store.record_poll(&hash, now).await?;
                let too_fast = stored.last_poll.is_some_and(|t| now.0 < t.0 + POLL_INTERVAL_SECS);
                Err(if too_fast { OAuthError::SlowDown } else { OAuthError::AuthorizationPending })
            }
            RequestStatus::Approved(_) => {
                let device = self.store.device(&stored.request.device_id).await?.ok_or(OAuthError::ServerError)?;
                let login = match device.owner {
                    DeviceOwner::User(user) => {
                        let actor = Actor { device: Some(device.id), ..Actor::user(user, ip) };
                        Some(self.account_event(&actor, AuditAction::DeviceLogin))
                    }
                    DeviceOwner::Machine(_) => None,
                };
                if !self.store.redeem_device_request(&hash, login.as_slice()).await? {
                    return Err(OAuthError::InvalidGrant);
                }
                self.issue(&device, proof.jkt).await
            }
        }
    }

    async fn jwt_bearer_grant(&self, assertion: &str, proof: &DpopProof) -> Result<IssuedToken, OAuthError> {
        let device_id = assertion_issuer(assertion).map_err(|_| OAuthError::InvalidGrant)?;
        let device = self.store.device(&device_id).await?.filter(|d| !d.revoked).ok_or(OAuthError::InvalidGrant)?;
        let keys = self.device_keys(&device).await?;
        let checked = verify_assertion(&self.clock, assertion, &keys.sig, &device_id, &self.token_url())
            .map_err(|_| OAuthError::InvalidGrant)?;
        let jti = format!("assertion:{}", checked.jti);
        if !self.replay.first_use(&jti, self.clock.now(), checked.exp) {
            return Err(OAuthError::InvalidGrant);
        }
        if jwk_thumbprint(&keys.sig) != proof.jkt {
            return Err(OAuthError::InvalidDpopProof);
        }
        self.issue(&device, proof.jkt).await
    }

    pub async fn me_keys(&self, caller: &Caller) -> Result<MeKeys, AppError> {
        let id = caller.device.ok_or(AppError::NotFound)?;
        let device = self.store.device(&id).await?.filter(|d| !d.revoked).ok_or(AppError::NotFound)?;
        let envelope = match device.owner {
            DeviceOwner::User(_) => self.store.identity_envelope(&id).await?,
            DeviceOwner::Machine(_) => None,
        };
        Ok(MeKeys { device, envelope })
    }

    pub async fn my_devices(&self, caller: &Caller) -> Result<Vec<DeviceRecord>, AppError> {
        let Principal::User(user) = caller.principal else { return Err(AppError::Forbidden) };
        Ok(self.store.user_devices(&user).await?)
    }

    pub async fn revoke_my_device(
        &self,
        caller: &Caller,
        id: &Id<Device>,
    ) -> Result<Vec<(Id<Project>, Id<Env>)>, AppError> {
        let Principal::User(user) = caller.principal else { return Err(AppError::Forbidden) };
        let device = self.store.device(id).await?.ok_or(AppError::NotFound)?;
        if device.owner != DeviceOwner::User(user) || device.revoked {
            return Err(AppError::NotFound);
        }
        let mut flags = Vec::new();
        for project in self.store.projects_for(&caller.principal).await? {
            let loaded = self.load(&project, &caller.principal).await?;
            flags.extend(crate::policy::wrap_slots(&loaded.state).map(|(env, _)| (project, env)));
        }
        let audit = [self.device_event(&caller.into(), AuditAction::DeviceRevoke, *id)];
        self.store.revoke_device(id, &flags, &audit).await?;
        Ok(flags)
    }

    pub async fn pending_rotations(&self, caller: &Caller, project: &Id<Project>) -> Result<Vec<Id<Env>>, AppError> {
        self.load(project, &caller.principal).await?;
        Ok(self.store.rotation_required(project).await?)
    }

    pub async fn projects(&self, caller: &Caller) -> Result<Vec<Id<Project>>, AppError> {
        Ok(self.store.projects_for(&caller.principal).await?)
    }
}

pub fn code_hash(user_code: &[u8; USER_CODE_LEN]) -> [u8; 32] {
    token_hash(core::str::from_utf8(user_code).unwrap_or_default())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn scopes() {
        assert_eq!(parse_scope("user"), Ok(Scope::User));
        let p = "prj_00000000000000000000000001";
        let (e1, e2) = ("env_00000000000000000000000002", "env_00000000000000000000000003");
        let s = parse_scope(&format!("env:{p}/{e1}:read env:{p}/{e2}:read-write")).unwrap();
        let Scope::Machine { envs, .. } = s else { unreachable!() };
        assert_eq!(envs.iter().map(|e| e.access).collect::<Vec<_>>(), vec![Access::Read, Access::ReadWrite]);
        for bad in [
            String::new(),
            "admin".into(),
            format!("env:{p}/{e1}:write"),
            format!("env:{p}/{e1}:read env:{p}/{e1}:read-write"),
            format!("env:{p}/{e1}:read env:prj_00000000000000000000000009/{e2}:read"),
            format!("env:{p}:read"),
            format!("user env:{p}/{e1}:read"),
        ] {
            assert_eq!(parse_scope(&bad), Err(OAuthError::InvalidScope), "{bad}");
        }
        let many: Vec<String> = (0..21).map(|i| format!("env:{p}/env_000000000000000000000000{i:02}:read")).collect();
        assert_eq!(parse_scope(&many.join(" ")), Err(OAuthError::InvalidScope));
    }

    #[test]
    fn user_codes() {
        assert_eq!(normalize_user_code("wdjb-mjht"), Some(*b"WDJBMJHT"));
        assert_eq!(normalize_user_code(" WDJB MJHT "), Some(*b"WDJBMJHT"));
        assert_eq!(normalize_user_code("WDJB-MJH"), None);
        assert_eq!(normalize_user_code("WDJB-MJHTX"), None);
        assert_eq!(normalize_user_code("WDJB-MJHA"), None);
    }
}
