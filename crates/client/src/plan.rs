use rand_core::CryptoRng;
use secrets_api::{AppendLogRequest, CreateProjectRequest, RewrapRequest, WrapDto, WrapSlotDto, WriteRecordsRequest};
use secrets_core::envelope::{EnvKey, EnvKeyRef, wrap_env_key};
use secrets_core::id::{Device, Env, Id, Project as ProjectKind, Secret as SecretKind, User};
use secrets_core::keys::{KeyPair, PublicKeys};
use secrets_core::log::{
    Access, EntryBody, EnvStatus, Head, NONCE_LEN, ProjectState, Role, RotateReason, Rotation, SignedEntry, project_id,
    replay, sign_entry,
};
use secrets_core::ports::Clock;
use secrets_core::record::{EnvSubkeys, Record, RecordContext, Writer, seal_record};
use secrets_core::value::TypedValue;

use crate::Error;
use crate::project::{EnvKeys, Identity, Project, Secret};

#[derive(Clone, Copy)]
pub struct Owner<'a> {
    pub id: &'a Id<User>,
    pub keys: &'a KeyPair,
}

impl<'a> Owner<'a> {
    pub fn of(identity: &'a Identity) -> Result<Self, Error> {
        match identity {
            Identity::User { id, keys } => Ok(Self { id, keys }),
            Identity::Machine { .. } => Err(Error::Forbidden("a machine device cannot manage a project")),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Opened<'a> {
    pub project: &'a Project,
    pub env_keys: &'a EnvKeys,
}

struct Fresh {
    env: Id<Env>,
    epoch: u32,
    key: EnvKey,
}

fn fresh<R: CryptoRng>(rng: &mut R, env: &Id<Env>, epoch: u32) -> Fresh {
    Fresh { env: *env, epoch, key: EnvKey::generate(rng) }
}

fn rotate_body(project: &Id<ProjectKind>, f: &Fresh, reason: RotateReason) -> Result<EntryBody, Error> {
    let at = EnvKeyRef { project, env: &f.env, epoch: f.epoch };
    Ok(EntryBody::Rotate { env_id: f.env, epoch: f.epoch, reason, key_commitment: f.key.commitment(at)? })
}

fn chain<C: Clock>(
    clock: &C,
    owner: Owner<'_>,
    project: &Id<ProjectKind>,
    mut head: Option<Head>,
    bodies: Vec<EntryBody>,
) -> Result<Vec<SignedEntry>, Error> {
    let mut out = Vec::with_capacity(bodies.len());
    for body in bodies {
        let entry = sign_entry(clock, &owner.keys.sig, owner.id, project, head, body)?;
        head = Some(entry.head()?);
        out.push(entry);
    }
    Ok(out)
}

fn find_keys<'a>(
    keys: &'a [PublicKeys],
    fpr: &secrets_core::fingerprint::Fingerprint,
) -> Result<&'a PublicKeys, Error> {
    keys.iter().find(|k| k.fingerprint() == *fpr).ok_or(Error::Integrity("the server did not send a pinned key"))
}

fn wrap_for<R: CryptoRng>(
    rng: &mut R,
    at: EnvKeyRef<'_>,
    key: &EnvKey,
    recipient: Writer,
    keys: &PublicKeys,
) -> Result<WrapDto, Error> {
    let sealed = match &recipient {
        Writer::User(id) => wrap_env_key(rng, key, at, id, keys),
        Writer::Device(id) => wrap_env_key(rng, key, at, id, keys),
    }?;
    Ok(WrapDto { env_id: *at.env, epoch: at.epoch, recipient, sealed })
}

fn wrap_all<R: CryptoRng>(
    rng: &mut R,
    state: &ProjectState,
    keys: &[PublicKeys],
    f: &Fresh,
) -> Result<Vec<WrapDto>, Error> {
    let at = EnvKeyRef { project: state.project(), env: &f.env, epoch: f.epoch };
    let mut out = Vec::new();
    for m in state.members() {
        out.push(wrap_for(rng, at, &f.key, Writer::User(m.user), find_keys(keys, &m.fpr)?)?);
    }
    for g in state.grants().iter().filter(|g| g.env == f.env) {
        out.push(wrap_for(rng, at, &f.key, Writer::Device(g.device), find_keys(keys, &g.fpr)?)?);
    }
    Ok(out)
}

fn after(project: &Project, entries: &[SignedEntry]) -> Result<ProjectState, Error> {
    let mut state = project.state.clone();
    state.extend(entries, project.keys.as_slice())?;
    Ok(state)
}

pub struct NewProject {
    pub id: Id<ProjectKind>,
    pub env: Id<Env>,
    pub request: CreateProjectRequest,
}

pub fn create_project<R: CryptoRng, C: Clock>(
    rng: &mut R,
    clock: &C,
    owner: Owner<'_>,
    name: &str,
    env_name: &str,
) -> Result<NewProject, Error> {
    let mut nonce = [0; NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let public = owner.keys.public();
    let id = project_id(owner.id, &public.fingerprint(), &nonce)?;
    let env = Id::random(rng);
    let f = fresh(rng, &env, 1);
    let bodies = vec![
        EntryBody::Genesis { project_name: name.into(), user_id: *owner.id, identity_fpr: public.fingerprint(), nonce },
        EntryBody::EnvCreate { env_id: env, env_name: env_name.into() },
        rotate_body(&id, &f, RotateReason::Create)?,
    ];
    let entries = chain(clock, owner, &id, None, bodies)?;
    let keys = [public];
    let state = replay(&entries, &keys[..])?;
    let wraps = wrap_all(rng, &state, &keys, &f)?;
    Ok(NewProject { id, env, request: CreateProjectRequest { entries, wraps } })
}

pub fn create_env<R: CryptoRng, C: Clock>(
    rng: &mut R,
    clock: &C,
    owner: Owner<'_>,
    project: &Project,
    name: &str,
) -> Result<(Id<Env>, AppendLogRequest), Error> {
    let env = Id::random(rng);
    let f = fresh(rng, &env, 1);
    let id = project.state.project();
    let bodies =
        vec![EntryBody::EnvCreate { env_id: env, env_name: name.into() }, rotate_body(id, &f, RotateReason::Create)?];
    let entries = chain(clock, owner, id, Some(project.state.head()), bodies)?;
    let wraps = wrap_all(rng, &after(project, &entries)?, &project.keys, &f)?;
    Ok((env, AppendLogRequest { entries, wraps, records: Vec::new() }))
}

pub fn change<C: Clock>(
    clock: &C,
    owner: Owner<'_>,
    project: &Project,
    body: EntryBody,
) -> Result<AppendLogRequest, Error> {
    let entries = chain(clock, owner, project.state.project(), Some(project.state.head()), vec![body])?;
    after(project, &entries)?;
    Ok(AppendLogRequest { entries, wraps: Vec::new(), records: Vec::new() })
}

pub fn add_member<R: CryptoRng, C: Clock>(
    rng: &mut R,
    clock: &C,
    owner: Owner<'_>,
    opened: Opened<'_>,
    user: &Id<User>,
    keys: &PublicKeys,
    role: Role,
) -> Result<AppendLogRequest, Error> {
    let Opened { project, env_keys } = opened;
    let body = EntryBody::MemberAdd { user_id: *user, identity_fpr: keys.fingerprint(), role };
    let mut request = change(clock, owner, project, body)?;
    let live = project.state.envs().iter().filter(|e| e.status != EnvStatus::Deleted);
    for env in live {
        let key = env_keys.get(&env.id, env.epoch).ok_or(Error::NotFound("key for an environment"))?;
        let at = EnvKeyRef { project: project.state.project(), env: &env.id, epoch: env.epoch };
        request.wraps.push(wrap_for(rng, at, key, Writer::User(*user), keys)?);
    }
    Ok(request)
}

pub fn grant_device<R: CryptoRng, C: Clock>(
    rng: &mut R,
    clock: &C,
    owner: Owner<'_>,
    opened: Opened<'_>,
    device: &Id<Device>,
    keys: &PublicKeys,
    envs: &[(Id<Env>, Access)],
) -> Result<AppendLogRequest, Error> {
    let Opened { project, env_keys } = opened;
    let id = project.state.project();
    let bodies = envs
        .iter()
        .map(|(env_id, access)| EntryBody::DeviceGrant {
            device_id: *device,
            device_fpr: keys.fingerprint(),
            env_id: *env_id,
            access: *access,
        })
        .collect();
    let entries = chain(clock, owner, id, Some(project.state.head()), bodies)?;
    after(project, &entries)?;
    let mut wraps = Vec::with_capacity(envs.len());
    for (env, _) in envs {
        let epoch = project.state.env(env).map(|e| e.epoch).ok_or(Error::NotFound("environment"))?;
        let key = env_keys.get(env, epoch).ok_or(Error::NotFound("key for an environment"))?;
        wraps.push(wrap_for(rng, EnvKeyRef { project: id, env, epoch }, key, Writer::Device(*device), keys)?);
    }
    Ok(AppendLogRequest { entries, wraps, records: Vec::new() })
}

#[derive(Clone, Copy)]
pub enum Trigger<'a> {
    Manual(&'a Id<Env>),
    /// The member, and the machines that lose access with them.
    RemoveMember(&'a Id<User>, &'a [Id<Device>]),
    RevokeGrant(&'a Id<Device>, &'a Id<Env>),
}

pub fn affected(project: &Project, trigger: Trigger<'_>) -> Vec<Id<Env>> {
    match trigger {
        Trigger::Manual(env) | Trigger::RevokeGrant(_, env) => vec![*env],
        Trigger::RemoveMember(..) => {
            project.state.envs().iter().filter(|e| e.status != EnvStatus::Deleted).map(|e| e.id).collect()
        }
    }
}

pub fn rotate<R: CryptoRng, C: Clock>(
    rng: &mut R,
    clock: &C,
    owner: Owner<'_>,
    project: &Project,
    trigger: Trigger<'_>,
    latest: &[Secret],
) -> Result<AppendLogRequest, Error> {
    let id = project.state.project();
    let mut keys = Vec::new();
    for env in affected(project, trigger) {
        let epoch = project.state.env(&env).map(|e| e.epoch).ok_or(Error::NotFound("environment"))?;
        keys.push(fresh(rng, &env, epoch.checked_add(1).ok_or(Error::Invalid("too many rotations"))?));
    }
    let rotations: Vec<Rotation> = keys.iter().map(|f| Rotation { env_id: f.env, epoch: f.epoch }).collect();
    let (mut bodies, reason) = match trigger {
        Trigger::Manual(_) => (Vec::new(), RotateReason::Manual),
        Trigger::RemoveMember(user, devices) => {
            let devices = devices.to_vec();
            (vec![EntryBody::MemberRemove { user_id: *user, devices, rotations }], RotateReason::Removal)
        }
        Trigger::RevokeGrant(device, env) => {
            (vec![EntryBody::DeviceUngrant { device_id: *device, env_id: *env, rotations }], RotateReason::Removal)
        }
    };
    for f in &keys {
        bodies.push(rotate_body(id, f, reason)?);
    }
    let entries = chain(clock, owner, id, Some(project.state.head()), bodies)?;
    let state = after(project, &entries)?;
    let (wraps, records) = reseal(rng, clock, owner, &state, &project.keys, &keys, latest)?;
    Ok(AppendLogRequest { entries, wraps, records })
}

fn reseal<R: CryptoRng, C: Clock>(
    rng: &mut R,
    clock: &C,
    owner: Owner<'_>,
    state: &ProjectState,
    public: &[PublicKeys],
    keys: &[Fresh],
    latest: &[Secret],
) -> Result<(Vec<WrapDto>, Vec<Record>), Error> {
    let mut wraps = Vec::new();
    let mut records = Vec::with_capacity(latest.len());
    for f in keys {
        wraps.extend(wrap_all(rng, state, public, f)?);
        let subkeys = EnvSubkeys::derive(&f.key, &f.env, f.epoch)?;
        for secret in latest.iter().filter(|s| s.record.body.env_id == f.env) {
            let ctx = RecordContext {
                project: state.project(),
                env: &f.env,
                secret: &secret.record.body.secret_id,
                version: secret.record.body.version + 1,
                epoch: f.epoch,
                log_seq: state.head().seq,
                prev: Some(&secret.record),
                writer: Writer::User(*owner.id),
            };
            records.push(seal_record(rng, clock, &subkeys, &owner.keys.sig, ctx, &secret.name, secret.typed())?);
        }
    }
    Ok((wraps, records))
}

pub fn rekey_rotates(project: &Project, user: &Id<User>) -> Vec<Id<Env>> {
    match project.state.member(user) {
        Some(m) if m.role == Role::Owner => {
            project.state.envs().iter().filter(|e| e.status != EnvStatus::Deleted).map(|e| e.id).collect()
        }
        _ => Vec::new(),
    }
}

pub fn rekey<R: CryptoRng, C: Clock>(
    rng: &mut R,
    clock: &C,
    old: Owner<'_>,
    new: &KeyPair,
    opened: Opened<'_>,
    latest: &[Secret],
) -> Result<AppendLogRequest, Error> {
    let Opened { project, env_keys } = opened;
    let id = project.state.project();
    let public = new.public();
    let mut fresh_keys = Vec::new();
    for env in rekey_rotates(project, old.id) {
        let epoch = project.state.env(&env).map(|e| e.epoch).ok_or(Error::NotFound("environment"))?;
        fresh_keys.push(fresh(rng, &env, epoch.checked_add(1).ok_or(Error::Invalid("too many rotations"))?));
    }
    let rotations = fresh_keys.iter().map(|f| Rotation { env_id: f.env, epoch: f.epoch }).collect();
    let body = EntryBody::MemberRekey { user_id: *old.id, identity_fpr: public.fingerprint(), rotations };
    let mut entries = chain(clock, old, id, Some(project.state.head()), vec![body])?;
    let head = entries.last().map(SignedEntry::head).transpose()?;
    let owner = Owner { id: old.id, keys: new };
    let bodies = fresh_keys.iter().map(|f| rotate_body(id, f, RotateReason::Removal)).collect::<Result<Vec<_>, _>>()?;
    entries.extend(chain(clock, owner, id, head, bodies)?);
    let mut keys = project.keys.clone();
    keys.push(public.clone());
    let mut state = project.state.clone();
    state.extend(&entries, keys.as_slice())?;
    let (mut wraps, records) = reseal(rng, clock, owner, &state, &keys, &fresh_keys, latest)?;
    for (env, epoch, key) in env_keys.iter() {
        let at = EnvKeyRef { project: id, env, epoch };
        wraps.push(wrap_for(rng, at, key, Writer::User(*old.id), &public)?);
    }
    Ok(AppendLogRequest { entries, wraps, records })
}

pub fn write<R: CryptoRng, C: Clock>(
    rng: &mut R,
    clock: &C,
    identity: &Identity,
    opened: Opened<'_>,
    env: &Id<Env>,
    existing: &[Secret],
    changes: &[(&str, Option<TypedValue<'_>>)],
) -> Result<WriteRecordsRequest, Error> {
    let Opened { project, env_keys } = opened;
    let epoch = project.writable(env)?;
    let key = env_keys.get(env, epoch).ok_or(Error::NotFound("key for this environment"))?;
    let subkeys = EnvSubkeys::derive(key, env, epoch)?;
    let mut records = Vec::with_capacity(changes.len());
    for (name, value) in changes {
        let prev = existing.iter().find(|s| s.name.as_str() == *name).map(|s| &s.record);
        let secret: Id<SecretKind> = prev.map_or_else(|| Id::random(rng), |r| r.body.secret_id);
        let ctx = RecordContext {
            project: project.state.project(),
            env,
            secret: &secret,
            version: prev.map_or(1, |r| r.body.version + 1),
            epoch,
            log_seq: project.state.head().seq,
            prev,
            writer: identity.writer(),
        };
        records.push(seal_record(rng, clock, &subkeys, &identity.keys().sig, ctx, name, *value)?);
    }
    Ok(WriteRecordsRequest { records })
}

/// The slots that the log gives a key to: each member gets the current epoch of every environment when added, and
/// every epoch made while a member; each machine the same for the environments of its grants. A removal ends this: a
/// member removed and added again, or a machine whose grant ended and was given again, gets only the epochs of its
/// new membership or grant. History from before a recipient joined is not in it. The entries must be a verified log.
pub fn entitled_slots(entries: &[SignedEntry]) -> Vec<WrapSlotDto> {
    let mut members: Vec<Id<User>> = Vec::new();
    let mut grants: Vec<(Id<Device>, Id<Env>)> = Vec::new();
    let mut envs: Vec<(Id<Env>, u32)> = Vec::new();
    let mut out: Vec<WrapSlotDto> = Vec::new();
    let give = |out: &mut Vec<WrapSlotDto>, env: Id<Env>, epoch: u32, recipient: Writer| {
        let slot = WrapSlotDto { env_id: env, epoch, recipient };
        if epoch > 0 && !out.contains(&slot) {
            out.push(slot);
        }
    };
    for e in entries {
        match &e.entry.body {
            EntryBody::Genesis { user_id, .. } => members.push(*user_id),
            EntryBody::MemberAdd { user_id, .. } => {
                members.push(*user_id);
                for (env, epoch) in &envs {
                    give(&mut out, *env, *epoch, Writer::User(*user_id));
                }
            }
            EntryBody::MemberRemove { user_id, devices, .. } => {
                members.retain(|m| m != user_id);
                grants.retain(|(d, _)| !devices.contains(d));
                out.retain(|s| match s.recipient {
                    Writer::User(u) => u != *user_id,
                    Writer::Device(d) => !devices.contains(&d),
                });
            }
            EntryBody::EnvCreate { env_id, .. } => envs.push((*env_id, 0)),
            EntryBody::EnvDelete { env_id } => {
                envs.retain(|(env, _)| env != env_id);
                grants.retain(|(_, env)| env != env_id);
            }
            EntryBody::DeviceGrant { device_id, env_id, .. } => {
                grants.push((*device_id, *env_id));
                if let Some((_, epoch)) = envs.iter().find(|(env, _)| env == env_id) {
                    give(&mut out, *env_id, *epoch, Writer::Device(*device_id));
                }
            }
            EntryBody::DeviceUngrant { device_id, env_id, .. } => {
                grants.retain(|g| *g != (*device_id, *env_id));
                out.retain(|s| s.recipient != Writer::Device(*device_id) || s.env_id != *env_id);
            }
            EntryBody::Rotate { env_id, epoch, .. } => {
                if let Some((_, current)) = envs.iter_mut().find(|(env, _)| env == env_id) {
                    *current = *epoch;
                }
                for m in &members {
                    give(&mut out, *env_id, *epoch, Writer::User(*m));
                }
                for (d, _) in grants.iter().filter(|(_, env)| env == env_id) {
                    give(&mut out, *env_id, *epoch, Writer::Device(*d));
                }
            }
            EntryBody::MemberRole { .. }
            | EntryBody::MemberRekey { .. }
            | EntryBody::EnvRename { .. }
            | EntryBody::ProjectRename { .. } => {}
        }
    }
    out
}

/// `xwing` wraps for `x25519` slots that the server listed.
pub struct Rewrap {
    pub request: RewrapRequest,
    /// Slots left `x25519`: the recipient has no X-Wing key yet, or the caller does not hold the key of that epoch.
    pub left: usize,
}

/// How many listed slots `rewrap` can seal again now: the recipient is current and has an X-Wing key, and the caller
/// holds the key of that epoch. It does not check the slots against the log; `rewrap` does.
pub fn rewrap_ready(opened: Opened<'_>, slots: &[WrapSlotDto]) -> usize {
    let Opened { project, env_keys } = opened;
    let state = &project.state;
    let ready = |slot: &&WrapSlotDto| {
        let fpr = match slot.recipient {
            Writer::User(u) => state.member(&u).map(|m| m.fpr),
            Writer::Device(d) => state.grants().iter().find(|g| g.device == d && g.env == slot.env_id).map(|g| g.fpr),
        };
        let xwing = fpr.and_then(|f| find_keys(&project.keys, &f).ok()).is_some_and(|k| k.xwing.is_some());
        xwing && env_keys.get(&slot.env_id, slot.epoch).is_some()
    };
    slots.iter().filter(ready).count()
}

/// Seals the key of each listed slot again, with `xwing`, to the recipient's pinned key set. The server lists the
/// slots, so each must be one that the log gives a key to, of a current recipient: a server cannot make an owner give
/// a recipient a key from before it joined. A slot whose recipient has no X-Wing key, or whose key the caller does
/// not hold, stays as it is.
pub fn rewrap<R: CryptoRng>(
    rng: &mut R,
    opened: Opened<'_>,
    entries: &[SignedEntry],
    slots: &[WrapSlotDto],
) -> Result<Rewrap, Error> {
    let Opened { project, env_keys } = opened;
    let state = &project.state;
    let entitled = entitled_slots(entries);
    let mut wraps = Vec::new();
    let mut left = 0;
    for slot in slots {
        if !entitled.contains(slot) || state.env(&slot.env_id).is_none() {
            return Err(Error::Integrity("the server listed a key wrap that the log does not give"));
        }
        let fpr = match slot.recipient {
            Writer::User(u) => state.member(&u).map(|m| m.fpr),
            Writer::Device(d) => state.grants().iter().find(|g| g.device == d && g.env == slot.env_id).map(|g| g.fpr),
        }
        .ok_or(Error::Integrity("the server listed a key wrap of someone without access"))?;
        let keys = find_keys(&project.keys, &fpr)?;
        let Some(key) = env_keys.get(&slot.env_id, slot.epoch).filter(|_| keys.xwing.is_some()) else {
            left += 1;
            continue;
        };
        let at = EnvKeyRef { project: state.project(), env: &slot.env_id, epoch: slot.epoch };
        wraps.push(wrap_for(rng, at, key, slot.recipient, keys)?);
    }
    Ok(Rewrap { request: RewrapRequest { wraps }, left })
}
