use std::collections::BTreeSet;
use std::net::IpAddr;

use auth_chad_core::encoding::unb64_array;
use auth_chad_core::rows::{Device as Row, DeviceKind};
use auth_chad_core::{Code, DeviceId};
use auth_chad_device::{self as device, Issued, Poll, Request, Requested, Waiting};
use auth_chad_dpop::Proof;
use auth_chad_keys::PublicKey;
use secrets_core::encoding::b64_encode;
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Device, Env, Id, Project, User};
use secrets_core::keys::{EncryptionPublic, PublicKeys, VerifyingKey};
use secrets_core::log::{Access, EntryBody, Head, ProjectState, Role, SignedEntry};
use secrets_core::ports::UnixTime;
use secrets_core::wrap::Sealed;
use serde::{Deserialize, Serialize};

use crate::app::App;
use crate::auth::{Caller, device_id, from_device, from_user, user_id};
use crate::error::AppError;
use crate::ports::{
    AuthStore, Batch, DeviceOwner, DeviceRecord, EnvAccess, KeyStore, Ports, Principal, ProfileStore, ProjectStore,
    Scope, Wrap,
};

pub const CLIENT_ID: &str = "secrets-cli";
pub const MAX_SCOPE_ENVS: usize = 20;

#[derive(Clone, Copy, Debug)]
pub struct AuthorizationRequest<'a> {
    pub client_id: &'a str,
    pub scope: &'a str,
    pub device_name: &'a str,
    pub device_sig_key: &'a str,
    pub device_enc_key: &'a str,
    pub client_info: &'a str,
}

#[derive(Clone, Copy, Debug)]
pub enum Grant<'a> {
    DeviceCode { device_code: &'a str, client_id: &'a str },
    JwtBearer { assertion: &'a str },
}

/// What this application keeps with a device.
#[derive(Serialize, Deserialize)]
struct Data {
    enc_key: String,
    client_info: String,
}

#[derive(Debug)]
pub struct PendingDevice {
    pub device_id: Id<Device>,
    pub name: String,
    pub scope: Scope,
    pub fpr: Fingerprint,
    pub client_info: String,
    pub created: u64,
    pub expires: u64,
    pub keys: PublicKeys,
    waiting: Waiting,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MeKeys {
    pub device: DeviceRecord,
    pub envelope: Option<Sealed<64>>,
}

pub fn parse_scope(scope: &str) -> Option<Scope> {
    match scope {
        "user" => return Some(Scope::User),
        "machine" => return Some(Scope::Unassigned),
        _ => {}
    }
    let mut project: Option<Id<Project>> = None;
    let mut envs: Vec<EnvAccess> = Vec::new();
    for item in scope.split(' ').filter(|s| !s.is_empty()) {
        let (path, access) = item.strip_prefix("env:")?.rsplit_once(':')?;
        let access = match access {
            "read" => Access::Read,
            "read-write" => Access::ReadWrite,
            _ => return None,
        };
        let (p, e) = path.split_once('/')?;
        let p: Id<Project> = Id::parse(p).ok()?;
        let env: Id<Env> = Id::parse(e).ok()?;
        if project.is_some_and(|x| x != p) || envs.iter().any(|x| x.env == env) {
            return None;
        }
        project = Some(p);
        envs.push(EnvAccess { env, access });
    }
    let project = project.filter(|_| envs.len() <= MAX_SCOPE_ENVS)?;
    Some(Scope::Machine { project, envs })
}

/// The signing key of a device is the key of its `DPoP` proofs.
fn device_keys(key: &PublicKey, data: &str) -> Option<PublicKeys> {
    let data: Data = serde_json::from_str(data).ok()?;
    let jwk = key.jwk();
    let sig = jwk.x.filter(|_| jwk.kty == "OKP")?;
    Some(PublicKeys {
        sig: VerifyingKey::from_bytes(&unb64_array(&sig).ok()?).ok()?,
        enc: EncryptionPublic(unb64_array(&data.enc_key).ok()?),
    })
}

fn row_keys(row: &Row) -> Option<PublicKeys> {
    device_keys(&auth_chad_keys::from_canonical(&row.public_key).ok()?, &row.data)
}

fn record(row: Row) -> Result<DeviceRecord, AppError> {
    let keys = row_keys(&row).ok_or(AppError::Backend)?;
    let user = from_user(row.user);
    Ok(DeviceRecord {
        id: from_device(row.id),
        owner: match row.kind {
            DeviceKind::User => DeviceOwner::User(user),
            DeviceKind::Machine => DeviceOwner::Machine(user),
        },
        name: row.name,
        fpr: keys.fingerprint(),
        created: UnixTime(row.created.0),
        revoked: row.revoked,
    })
}

/// The environments that these entries give to this device, if they give nothing else.
fn granted(pending: &PendingDevice, entries: &[SignedEntry]) -> Option<Vec<EnvAccess>> {
    let one = |e: &SignedEntry| match e.entry.body {
        EntryBody::DeviceGrant { device_id, device_fpr, env_id, access }
            if device_id == pending.device_id && device_fpr == pending.fpr =>
        {
            Some(EnvAccess { env: env_id, access })
        }
        _ => None,
    };
    entries.iter().map(one).collect()
}

/// The project that the entries give, if it is what the request allows.
fn chosen(pending: &PendingDevice, entries: &[SignedEntry]) -> Result<Id<Project>, AppError> {
    let given = granted(pending, entries);
    match &pending.scope {
        Scope::User => Err(AppError::Forbidden),
        Scope::Machine { project, envs } if given.as_ref() == Some(envs) => Ok(*project),
        Scope::Unassigned if given.is_some_and(|g| g.len() <= MAX_SCOPE_ENVS) => {
            entries.first().map(|e| e.entry.project_id).ok_or(AppError::Invalid(secrets_core::Error::Integrity))
        }
        Scope::Machine { .. } | Scope::Unassigned => Err(AppError::Invalid(secrets_core::Error::Integrity)),
    }
}

impl<P: Ports> App<P> {
    pub async fn authorize_device(&self, req: AuthorizationRequest<'_>, proof: &Proof) -> Result<Requested, AppError> {
        let refuse = |code| Err(AppError::Auth(code));
        if req.client_id != CLIENT_ID {
            return refuse(Code::InvalidClient);
        }
        if req.client_info.len() > 128 || req.client_info.chars().any(char::is_control) {
            return refuse(Code::InvalidRequest);
        }
        if parse_scope(req.scope).is_none() {
            return refuse(Code::InvalidScope);
        }
        let data = Data { enc_key: req.device_enc_key.into(), client_info: req.client_info.into() };
        let data = serde_json::to_string(&data).map_err(|_| AppError::Backend)?;
        let keys = device_keys(&proof.key, &data).ok_or(AppError::Auth(Code::InvalidRequest))?;
        if b64_encode(keys.sig.as_bytes()) != req.device_sig_key {
            return refuse(Code::DpopProof);
        }
        let ask = Request { name: req.device_name, scope: req.scope, data: &data };
        let made = device::request(&self.ctx(None), &mut self.dice(), proof, ask)?;
        self.store.put_keys(&keys).await?;
        self.store.commit(Batch::auth(made.writes)).await?;
        Ok(made.out)
    }

    async fn pending(&self, code: &str) -> Result<PendingDevice, AppError> {
        let waiting = device::find(&self.ctx(None), &self.store, code).await?;
        let r = waiting.request().clone();
        let key = auth_chad_keys::from_canonical(&r.public_key).map_err(|_| AppError::Backend)?;
        let keys = device_keys(&key, &r.data).ok_or(AppError::Backend)?;
        let data: Data = serde_json::from_str(&r.data).map_err(|_| AppError::Backend)?;
        Ok(PendingDevice {
            device_id: from_device(r.device),
            name: r.name,
            scope: parse_scope(&r.scope).ok_or(AppError::Backend)?,
            fpr: keys.fingerprint(),
            client_info: data.client_info,
            created: r.created.0,
            expires: r.expires.0,
            keys,
            waiting,
        })
    }

    pub(crate) async fn require_owner(&self, caller: &Caller, project: &Id<Project>) -> Result<ProjectState, AppError> {
        let loaded = self.load(project, &caller.principal()).await?;
        let Principal::User(u) = caller.principal() else { return Err(AppError::Forbidden) };
        match loaded.state.member(&u) {
            Some(m) if m.role == Role::Owner => Ok(loaded.state),
            _ => Err(AppError::Forbidden),
        }
    }

    pub async fn pending_device(&self, caller: &Caller, code: &str) -> Result<PendingDevice, AppError> {
        caller.user()?;
        let pending = self.pending(code).await?;
        if let Scope::Machine { project, .. } = &pending.scope {
            self.require_owner(caller, project).await?;
        }
        Ok(pending)
    }

    pub async fn deny_device(&self, caller: &Caller, code: &str) -> Result<(), AppError> {
        let ip = caller.address();
        let pending = self.pending_device(caller, code).await?;
        let user = user_id(&caller.user()?);
        let done = device::deny(&self.ctx_of(caller, ip.as_deref()), &mut self.dice(), user, &pending.waiting);
        Ok(self.store.commit(Batch::auth(done.writes)).await?)
    }

    pub async fn approve_user_device(
        &self,
        caller: &Caller,
        code: &str,
        envelope: &Sealed<64>,
    ) -> Result<(), AppError> {
        let ip = caller.address();
        let fresh = self.fresh(caller)?;
        let pending = self.pending(code).await?;
        if pending.scope != Scope::User {
            return Err(AppError::Forbidden);
        }
        let (ctx, mut dice) = (self.ctx_of(caller, ip.as_deref()), self.dice());
        let kind = DeviceKind::User;
        let done = device::approve(&ctx, &self.store, &mut dice, fresh, &pending.waiting, kind).await?;
        let user = caller.user()?;
        let envelope = Some((&pending.device_id, &user, envelope));
        Ok(self.store.commit(Batch { device_envelope: envelope, ..Batch::auth(done.writes) }).await?)
    }

    pub async fn approve_machine_device(
        &self,
        caller: &Caller,
        code: &str,
        entries: &[SignedEntry],
        wraps: &[Wrap],
    ) -> Result<Head, AppError> {
        let ip = caller.address();
        let fresh = self.fresh(caller)?;
        let pending = self.pending(code).await?;
        let project = chosen(&pending, entries)?;
        let (ctx, mut dice) = (self.ctx_of(caller, ip.as_deref()), self.dice());
        let kind = DeviceKind::Machine;
        let done = device::approve(&ctx, &self.store, &mut dice, fresh, &pending.waiting, kind).await?;
        self.append(caller.into(), &project, None, entries, wraps, &[], done.writes).await
    }

    /// The token endpoint.
    pub async fn token(&self, grant: Grant<'_>, proof: &Proof, ip: Option<IpAddr>) -> Result<Issued, AppError> {
        let ip = ip.map(|i| i.to_string());
        let (ctx, mut dice) = (self.ctx(ip.as_deref()), self.dice());
        match grant {
            Grant::DeviceCode { device_code, client_id } => {
                if client_id != CLIENT_ID {
                    return Err(AppError::Auth(Code::InvalidClient));
                }
                let done = device::poll(&ctx, &self.store, &mut dice, device_code, proof).await?;
                self.store.commit(Batch::auth(done.writes)).await?;
                match done.out {
                    Poll::Issued(issued) => Ok(issued),
                    Poll::Pending => Err(AppError::Auth(Code::Pending)),
                    Poll::SlowDown => Err(AppError::Auth(Code::SlowDown)),
                    Poll::Denied => Err(AppError::Auth(Code::AccessDenied)),
                }
            }
            Grant::JwtBearer { assertion } => {
                let url = format!("{}/oauth/token", self.settings.issuer);
                let done =
                    device::assertion_grant(&ctx, &AuthStore(&self.store), &mut dice, assertion, proof, &url).await?;
                self.store.commit(Batch::auth(done.writes)).await?;
                Ok(done.out)
            }
        }
    }

    pub async fn me_keys(&self, caller: &Caller) -> Result<MeKeys, AppError> {
        let id = caller.device().ok_or(AppError::NotFound)?;
        let row = self.device_row(&id).await?.filter(|d| !d.revoked).ok_or(AppError::NotFound)?;
        let device = record(row)?;
        let envelope = match device.owner {
            DeviceOwner::User(_) => self.store.device_envelope(&id).await?,
            DeviceOwner::Machine(_) => None,
        };
        Ok(MeKeys { device, envelope })
    }

    pub async fn my_devices(&self, caller: &Caller) -> Result<Vec<DeviceRecord>, AppError> {
        let rows = device::list(&self.store, user_id(&caller.user()?)).await?;
        let mut list: Vec<DeviceRecord> =
            rows.into_iter().filter(|d| d.kind == DeviceKind::User).map(record).collect::<Result<_, _>>()?;
        list.sort_unstable_by_key(|d| (d.created, d.id));
        Ok(list)
    }

    /// The machines with a grant in this project, for its owners.
    pub async fn project_devices(&self, caller: &Caller, project: &Id<Project>) -> Result<Vec<DeviceRecord>, AppError> {
        let state = self.require_owner(caller, project).await?;
        let ids: BTreeSet<Id<Device>> = state.grants().iter().map(|g| g.device).collect();
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(row) = self.device_row(&id).await? {
                out.push(record(row)?);
            }
        }
        Ok(out)
    }

    pub async fn revoke_my_device(
        &self,
        caller: &Caller,
        id: &Id<Device>,
    ) -> Result<Vec<(Id<Project>, Id<Env>)>, AppError> {
        let ip = caller.address();
        let user: Id<User> = caller.user()?;
        let row = self.device_row(id).await?.ok_or(AppError::NotFound)?;
        if row.kind != DeviceKind::User || row.user != user_id(&user) {
            return Err(AppError::NotFound);
        }
        let mut flags = Vec::new();
        for project in self.store.projects_for(&Principal::User(user)).await? {
            let loaded = self.load(&project, &Principal::User(user)).await?;
            flags.extend(crate::policy::wrap_slots(&loaded.state).map(|(env, _)| (project, env)));
        }
        let (ctx, mut dice) = (self.ctx_of(caller, ip.as_deref()), self.dice());
        let target: DeviceId = device_id(id);
        let done = device::revoke(&ctx, &self.store, &mut dice, user_id(&user), target).await?;
        let batch = Batch { rotation_flags: &flags, drop_device_envelope: Some(id), ..Batch::auth(done.writes) };
        self.store.commit(batch).await?;
        Ok(flags)
    }

    pub async fn pending_rotations(&self, caller: &Caller, project: &Id<Project>) -> Result<Vec<Id<Env>>, AppError> {
        self.load(project, &caller.principal()).await?;
        Ok(self.store.rotation_required(project).await?)
    }

    pub async fn projects(&self, caller: &Caller) -> Result<Vec<Id<Project>>, AppError> {
        Ok(self.store.projects_for(&caller.principal()).await?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn scopes() {
        assert_eq!(parse_scope("user"), Some(Scope::User));
        assert_eq!(parse_scope("machine"), Some(Scope::Unassigned));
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
            format!("machine env:{p}/{e1}:read"),
            "machine user".into(),
            "machine ".into(),
        ] {
            assert_eq!(parse_scope(&bad), None, "{bad}");
        }
        let many: Vec<String> = (0..21).map(|i| format!("env:{p}/env_000000000000000000000000{i:02}:read")).collect();
        assert_eq!(parse_scope(&many.join(" ")), None);
    }
}
