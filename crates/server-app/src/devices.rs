use std::collections::BTreeSet;

use auth_chad_core::encoding::unb64_array;
use auth_chad_core::rows::{Device as Row, DeviceKind, DeviceRequest, DeviceSuite};
use auth_chad_core::{Authenticated, Writes};
use auth_chad_keys::PublicKey;
use secrets_core::encoding::{b64_decode, b64_decode_array};
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Device, Env, Id, Project, User};
use secrets_core::keys::{EncryptionPublic, PublicKeys, Signature, VerifyingKey, XWingKey};
use secrets_core::log::{Access, EntryBody, Grant, Head, ProjectState, Role, SignedEntry};
use secrets_core::ports::UnixTime;
use secrets_core::wrap::XWING_PUBLIC_LEN;
use serde::{Deserialize, Serialize};

use crate::app::App;
use crate::audit::Actor;
use crate::auth::{Caller, from_device, from_user, user_id};
use crate::error::AppError;
use crate::mail::{Mail, Notice};
use crate::ports::{
    Batch, Commit, DeviceOwner, DeviceRecord, EnvAccess, KeyStore, Ports, Principal, ProjectStore, Scope, Wrap,
};

pub const MAX_SCOPE_ENVS: usize = 20;
const MAX_CLIENT_INFO: usize = 128;

/// What this application keeps with a device: the `data` of its request.
#[derive(Serialize, Deserialize)]
pub struct DeviceData {
    pub enc_key: String,
    #[serde(default)]
    pub client_info: String,
    /// The device's X-Wing key and its binding. Absent from a device made before X-Wing.
    #[serde(default)]
    pub xwing: Option<XWingData>,
}

#[derive(Serialize, Deserialize)]
pub struct XWingData {
    pub key: String,
    pub binding: String,
}

impl XWingData {
    fn shape_ok(&self) -> bool {
        b64_decode(&self.key).is_ok_and(|k| k.len() == XWING_PUBLIC_LEN)
            && b64_decode_array::<64>(&self.binding).is_ok()
    }

    fn verified(&self, sig: &VerifyingKey) -> Option<XWingKey> {
        let key = b64_decode(&self.key).ok()?;
        XWingKey::verified(sig, &key, &Signature(b64_decode_array(&self.binding).ok()?)).ok()
    }
}

/// What the person who approves a device adds to the approval. A user device's envelope of the identity key is
/// authchad's: its write is in the approval's writes.
#[derive(Clone, Copy, Debug)]
pub enum Approval<'a> {
    User,
    /// The grants of a machine, with the environment keys sealed to it.
    Machine {
        entries: &'a [SignedEntry],
        wraps: &'a [Wrap],
    },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MeKeys {
    pub device: DeviceRecord,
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

/// May a device ask for this scope, with this data? The data has its encryption key.
pub fn valid_request(scope: &str, data: &str) -> bool {
    let Ok(data) = serde_json::from_str::<DeviceData>(data) else { return false };
    let info_ok = data.client_info.len() <= MAX_CLIENT_INFO && !data.client_info.chars().any(char::is_control);
    let xwing_ok = data.xwing.as_ref().is_none_or(XWingData::shape_ok);
    parse_scope(scope).is_some() && info_ok && unb64_array::<32>(&data.enc_key).is_ok() && xwing_ok
}

/// The kind of device that a scope gives.
pub fn device_kind(scope: &str) -> Option<DeviceKind> {
    match parse_scope(scope)? {
        Scope::User => Some(DeviceKind::User),
        Scope::Machine { .. } | Scope::Unassigned => Some(DeviceKind::Machine),
    }
}

/// The keys of a device: its signing key is the key of its `DPoP` proofs, and must be Ed25519. An X-Wing key must be
/// signed by it.
pub fn device_keys(key: &str, data: &str) -> Option<PublicKeys> {
    let data: DeviceData = serde_json::from_str(data).ok()?;
    let jwk = auth_chad_keys::from_canonical(key).ok().map(|k: PublicKey| k.jwk())?;
    let sig = jwk.x.filter(|_| jwk.kty == "OKP" && jwk.crv.as_deref() == Some("Ed25519"))?;
    let sig = VerifyingKey::from_bytes(&unb64_array(&sig).ok()?).ok()?;
    let xwing = match &data.xwing {
        Some(x) => Some(x.verified(&sig)?),
        None => None,
    };
    Some(PublicKeys { sig, enc: EncryptionPublic(unb64_array(&data.enc_key).ok()?), xwing })
}

fn record(row: Row) -> Result<DeviceRecord, AppError> {
    let keys = device_keys(&row.public_key, &row.data).ok_or(AppError::Backend)?;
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
fn granted(device: Id<Device>, fpr: Fingerprint, entries: &[SignedEntry]) -> Option<Vec<EnvAccess>> {
    let one = |e: &SignedEntry| match e.entry.body {
        EntryBody::DeviceGrant { device_id, device_fpr, env_id, access }
            if device_id == device && device_fpr == fpr =>
        {
            Some(EnvAccess { env: env_id, access })
        }
        _ => None,
    };
    entries.iter().map(one).collect()
}

/// The project that the entries give, if it is what the request allows.
fn chosen(
    scope: &Scope,
    device: Id<Device>,
    fpr: Fingerprint,
    entries: &[SignedEntry],
) -> Result<Id<Project>, AppError> {
    let given = granted(device, fpr, entries);
    match scope {
        Scope::User => Err(AppError::Forbidden),
        Scope::Machine { project, envs } if given.as_ref() == Some(envs) => Ok(*project),
        Scope::Unassigned if given.is_some_and(|g| !g.is_empty() && g.len() <= MAX_SCOPE_ENVS) => {
            entries.first().map(|e| e.entry.project_id).ok_or(AppError::Invalid(secrets_core::Error::Integrity))
        }
        Scope::Machine { .. } | Scope::Unassigned => Err(AppError::Invalid(secrets_core::Error::Integrity)),
    }
}

/// May an owner of `project` rename this machine? Only from the project that approved it, so that an owner of another
/// project cannot sign a grant for a machine they saw and then rename it everywhere. A machine that asked for a project
/// was approved there, with a grant for its key. A machine that asked for none was approved where its approver signed
/// a grant for its key: the project still has that grant.
pub fn renamed_here(
    scope: &Scope,
    approver: Id<User>,
    fpr: &Fingerprint,
    project: &Id<Project>,
    device: &Id<Device>,
    grants: &[Grant],
) -> bool {
    let mut own = grants.iter().filter(|g| g.device == *device && g.fpr == *fpr);
    match scope {
        Scope::Machine { project: asked, .. } => asked == project && own.next().is_some(),
        Scope::Unassigned => own.any(|g| g.by == approver),
        Scope::User => false,
    }
}

/// The key that a user device sent to authchad, which the approval sealed to, is one of its data: the X25519 key of a
/// device without an X-Wing key, or for `xwing` the X-Wing key that its signing key signed. A device with an X-Wing
/// key never gets an `x25519` envelope: that would be a downgrade. A move to `xwing` keeps the data of the device's
/// first approval, which can be from before X-Wing keys: authchad checked the length, and the person compared
/// authchad's fingerprint over the key.
fn sealed_to_own_key(request: &DeviceRequest, keys: &PublicKeys, again: bool) -> bool {
    let Some(sent) = request.enc_key.as_deref() else { return false };
    match DeviceSuite::or_old(request.enc_suite) {
        DeviceSuite::X25519 => sent == keys.enc.0 && keys.xwing.is_none(),
        DeviceSuite::XWing => keys.xwing.as_ref().map_or(again, |x| sent == &x.key()[..]),
    }
}

impl<P: Ports> App<P> {
    pub(crate) async fn require_owner(&self, caller: &Caller, project: &Id<Project>) -> Result<ProjectState, AppError> {
        let loaded = self.load(project, &caller.principal()).await?;
        let Principal::User(u) = caller.principal() else { return Err(AppError::Forbidden) };
        match loaded.state.member(&u) {
            Some(m) if m.role == Role::Owner => Ok(loaded.state),
            _ => Err(AppError::Forbidden),
        }
    }

    /// Who may see, approve and deny a device request: the person for a user device, an owner of the project for a
    /// machine with a project, anyone who is logged in for a machine that asks for none.
    pub async fn may_approve(&self, who: &Authenticated, scope: &str) -> bool {
        if who.in_person().is_err() {
            return false;
        }
        match parse_scope(scope) {
            None => false,
            Some(Scope::User | Scope::Unassigned) => true,
            Some(Scope::Machine { project, .. }) => {
                let Ok(caller) = Caller::new(who.clone(), None) else { return false };
                self.require_owner(&caller, &project).await.is_ok()
            }
        }
    }

    /// Commits the approval of a device with what the approving client adds: the signed grants and the key wraps of a
    /// machine. A user device sent its encryption key twice, in its data and to authchad, which seals to the second:
    /// both are the same.
    pub async fn commit_approve(
        &self,
        caller: &Caller,
        request: &DeviceRequest,
        approval: Approval<'_>,
        writes: Writes,
    ) -> Result<Option<Head>, AppError> {
        let user = caller.user()?;
        let scope = parse_scope(&request.scope).ok_or(AppError::Forbidden)?;
        let keys = device_keys(&request.public_key, &request.data).ok_or(AppError::Forbidden)?;
        let device = from_device(request.device);
        self.store.put_keys(&keys).await?;
        let again = scope == Scope::User && self.device_row(&device).await?.is_some();
        let (ctx, mut dice) = (self.ctx(None), self.dice());
        let mail = if again {
            Mail::DeviceKey { name: request.name.clone() }
        } else {
            Mail::Device { name: request.name.clone(), machine: scope != Scope::User }
        };
        let mut writes = writes;
        writes.extend(self.notice(&ctx, &mut dice, &user, Notice::Device, mail).await?);
        match approval {
            Approval::User if scope == Scope::User => {
                if !sealed_to_own_key(request, &keys, again) {
                    return Err(AppError::Invalid(secrets_core::Error::InvalidKey));
                }
                self.store.commit(Batch::auth(writes)).await?;
                Ok(None)
            }
            Approval::User => Err(AppError::Forbidden),
            Approval::Machine { entries, wraps } => {
                let project = chosen(&scope, device, keys.fingerprint(), entries)?;
                let actor = Actor::from(caller);
                self.append(actor, &project, None, entries, wraps, &[], writes).await.map(Some)
            }
        }
    }

    /// Commits the revocation of one of the person's user devices. Its envelope goes (authchad's writes), and every
    /// environment of every project of the person waits for a rotation. Machines end through their projects.
    pub async fn commit_revoke(&self, caller: &Caller, device: &Row, writes: Writes) -> Result<(), AppError> {
        let user: Id<User> = caller.user()?;
        if device.kind != DeviceKind::User || from_user(device.user) != user {
            return Err(AppError::Forbidden);
        }
        self.commit_revoked(user, writes).await
    }

    /// Commits a new name of one of the person's user devices (authchad's `PATCH /devices/{id}`). A machine gets its
    /// name from an owner of its project ([`App::rename_machine`]).
    pub async fn commit_rename(&self, caller: &Caller, device: &Row, writes: Writes) -> Result<(), AppError> {
        let user: Id<User> = caller.user()?;
        if device.kind != DeviceKind::User || from_user(device.user) != user {
            return Err(AppError::Forbidden);
        }
        Ok(self.store.commit(Batch::auth(writes)).await?)
    }

    /// Renames a machine, for an owner of the project that approved it (see [`renamed_here`]). The name is only on the
    /// server: the signed log has the machine's fingerprint. The commit carries the project head that the owner check
    /// read, so a concurrent change of the log, such as a demotion, makes it fail.
    pub async fn rename_machine(
        &self,
        caller: &Caller,
        project: &Id<Project>,
        device: &Id<Device>,
        name: &str,
    ) -> Result<(), AppError> {
        let state = self.require_owner(caller, project).await?;
        let row = self.device_row(device).await?.filter(|d| d.kind == DeviceKind::Machine && !d.revoked);
        let row = row.ok_or(AppError::NotFound)?;
        let fpr = device_keys(&row.public_key, &row.data).ok_or(AppError::NotFound)?.fingerprint();
        let scope = parse_scope(&row.scope).ok_or(AppError::NotFound)?;
        if !renamed_here(&scope, from_user(row.user), &fpr, project, device, state.grants()) {
            return Err(AppError::NotFound);
        }
        let ip = caller.address();
        let ctx = self.ctx_of(caller, ip.as_deref());
        let store = crate::ports::AuthStore(self.store.clone());
        let by = user_id(&caller.user()?);
        let renamed = auth_chad_device::rename(&ctx, &store, &mut self.dice(), by, row.id, name).await?;
        let head = [Commit::new(project, state.head().seq)];
        Ok(self.store.commit(Batch { projects: &head, ..Batch::auth(renamed.writes) }).await?)
    }

    /// The undo of a recovery revoked these devices: every environment that the user sees needs a rotation, in the
    /// same commit. authchad's writes delete the envelopes sealed since the recovery.
    pub async fn commit_undo(&self, caller: &Caller, revoked: &[Row], writes: Writes) -> Result<(), AppError> {
        if revoked.is_empty() {
            return Ok(self.store.commit(Batch::auth(writes)).await?);
        }
        let user: Id<User> = caller.user()?;
        self.commit_revoked(user, writes).await
    }

    /// Every environment of every project of the user, by project.
    pub(crate) async fn rotation_flags(&self, user: Id<User>) -> Result<Vec<(Id<Project>, Id<Env>)>, AppError> {
        let mut flags = Vec::new();
        for project in self.store.projects_for(&Principal::User(user)).await? {
            let loaded = self.load(&project, &Principal::User(user)).await?;
            flags.extend(crate::policy::wrap_slots(&loaded.state).map(|(env, _)| (project, env)));
        }
        Ok(flags)
    }

    async fn commit_revoked(&self, user: Id<User>, writes: Writes) -> Result<(), AppError> {
        let flags = self.rotation_flags(user).await?;
        let batch = Batch { rotation_flags: &flags, ..Batch::auth(writes) };
        Ok(self.store.commit(batch).await?)
    }

    pub async fn me_keys(&self, caller: &Caller) -> Result<MeKeys, AppError> {
        let id = caller.device().ok_or(AppError::NotFound)?;
        let row = self.device_row(&id).await?.filter(|d| !d.revoked).ok_or(AppError::NotFound)?;
        Ok(MeKeys { device: record(row)? })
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
    fn a_machine_is_renamed_only_from_the_project_that_approved_it() {
        let (here, there): (Id<Project>, Id<Project>) = (Id::from_bytes([1; 16]), Id::from_bytes([2; 16]));
        let (device, other): (Id<Device>, Id<Device>) = (Id::from_bytes([3; 16]), Id::from_bytes([4; 16]));
        let (approver, forger): (Id<User>, Id<User>) = (Id::from_bytes([5; 16]), Id::from_bytes([6; 16]));
        let (fpr, wrong) = (Fingerprint::of(&[7; 32], &[8; 32]), Fingerprint::of(&[9; 32], &[8; 32]));
        let env: Id<Env> = Id::from_bytes([10; 16]);
        let grant = |device, fpr, by| Grant { device, fpr, env, access: Access::Read, by };
        let asked = |project| Scope::Machine { project, envs: vec![EnvAccess { env, access: Access::Read }] };
        let ok =
            |scope: &Scope, project, grants: &[Grant]| renamed_here(scope, approver, &fpr, project, &device, grants);
        assert!(ok(&asked(here), &here, &[grant(device, fpr, approver)]));
        assert!(ok(&asked(here), &here, &[grant(device, fpr, forger)]), "any owner of the approving project");
        assert!(!ok(&asked(here), &there, &[grant(device, fpr, forger)]), "a grant elsewhere");
        assert!(!ok(&asked(here), &here, &[grant(device, wrong, approver)]), "a grant for another key");
        assert!(!ok(&asked(here), &here, &[grant(other, fpr, approver)]), "a grant for another machine");
        assert!(!ok(&asked(here), &here, &[]), "no grant left");
        assert!(ok(&Scope::Unassigned, &there, &[grant(device, fpr, approver)]), "where the approver granted it");
        assert!(!ok(&Scope::Unassigned, &there, &[grant(device, fpr, forger)]), "a grant of someone else");
        assert!(!ok(&Scope::Unassigned, &there, &[grant(device, wrong, approver)]));
        assert!(!ok(&Scope::User, &here, &[grant(device, fpr, approver)]));
    }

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

    #[test]
    fn requests_and_kinds() {
        let key = "A".repeat(43);
        let data = |info: &str| format!(r#"{{"enc_key":"{key}","client_info":"{info}"}}"#);
        assert!(valid_request("user", &data("secrets-chad/0.1.0 linux-aarch64")));
        assert!(valid_request("machine", &data("")));
        assert!(!valid_request("admin", &data("")), "a scope of this application");
        assert!(!valid_request("user", &data(&"x".repeat(129))), "a short client_info");
        assert!(!valid_request("user", &data("a\\nb")), "no control characters");
        assert!(!valid_request("user", r#"{"enc_key":"AAAA"}"#), "a whole key");
        assert!(!valid_request("user", ""), "the key is needed");
        let xwing = |k: usize, b: usize| {
            let (k, b) = ("A".repeat(k), "A".repeat(b));
            format!(r#"{{"enc_key":"{key}","xwing":{{"key":"{k}","binding":"{b}"}}}}"#)
        };
        assert!(valid_request("machine", &xwing(1622, 86)));
        assert!(!valid_request("machine", &xwing(1620, 86)), "a whole X-Wing key");
        assert!(!valid_request("machine", &xwing(1622, 43)), "a whole binding");
        assert_eq!(device_kind("user"), Some(DeviceKind::User));
        assert_eq!(device_kind("machine"), Some(DeviceKind::Machine));
        let p = "prj_00000000000000000000000001";
        assert_eq!(device_kind(&format!("env:{p}/env_00000000000000000000000002:read")), Some(DeviceKind::Machine));
        assert_eq!(device_kind("other"), None);
    }

    #[test]
    fn only_ed25519_device_keys() {
        let ed = auth_chad_keys::SigningKey::ed25519(&[4; 32]).public();
        let p256 = auth_chad_keys::SigningKey::es256(&[4; 32]).unwrap().public();
        let data = format!(r#"{{"enc_key":"{}"}}"#, "A".repeat(43));
        assert!(device_keys(&auth_chad_keys::canonical(&ed), &data).is_some());
        assert!(device_keys(&auth_chad_keys::canonical(&p256), &data).is_none());
        assert!(device_keys(&auth_chad_keys::canonical(&ed), "{}").is_none());
    }

    #[test]
    fn a_device_xwing_key_must_be_signed_by_its_key() {
        use secrets_core::encoding::b64_encode;
        let pair = secrets_core::keys::KeyPair::from_secret_bytes(&[4; 64]).unwrap();
        let other = secrets_core::keys::KeyPair::from_secret_bytes(&[5; 64]).unwrap();
        let ed = auth_chad_keys::SigningKey::ed25519(&[4; 32]).public();
        let data = |x: &XWingKey| {
            format!(
                r#"{{"enc_key":"{}","xwing":{{"key":"{}","binding":"{}"}}}}"#,
                b64_encode(&pair.public().enc.0),
                b64_encode(x.key()),
                b64_encode(&x.binding().0)
            )
        };
        let own = pair.public().xwing.unwrap();
        let keys = device_keys(&auth_chad_keys::canonical(&ed), &data(&own)).unwrap();
        assert_eq!(keys, pair.public());
        let foreign = other.public().xwing.unwrap();
        assert!(device_keys(&auth_chad_keys::canonical(&ed), &data(&foreign)).is_none());
    }
}
