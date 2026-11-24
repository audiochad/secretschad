#![allow(clippy::unused_async_trait_impl)]

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use secrets_core::envelope::IdentityEnvelope;
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Device, Env, Id, Project, Secret, User};
use secrets_core::keys::PublicKeys;
use secrets_core::log::SignedEntry;
use secrets_core::ports::UnixTime;
use secrets_core::record::{HASH_LEN, Record};
use secrets_core::wrap::Sealed;
use secrets_server_app::{
    AccessToken, AccountStore, AuditEvent, AuditScope, AuditStore, Code, Commit, Conflict, DeviceOwner, DeviceRecord,
    DeviceRequest, DeviceStore, Health, IdentityReplacement, InviteRecord, KeyStore, NewUser, PasskeyRecord, Principal,
    ProjectStore, RequestStatus, Session, StoreError, StoredRequest, TokenStore, UserRecord, Wrap,
};

type SecretKey = (Id<Project>, Id<Env>, Id<Secret>);
type NameKey = (Id<Project>, Id<Env>, [u8; HASH_LEN]);

#[derive(Clone, Default)]
struct Inner {
    logs: HashMap<Id<Project>, Vec<SignedEntry>>,
    keys: HashMap<Fingerprint, PublicKeys>,
    wraps: Vec<(Id<Project>, Wrap)>,
    records: HashMap<SecretKey, Vec<Record>>,
    names: HashMap<NameKey, Id<Secret>>,
    tokens: HashMap<[u8; 32], AccessToken>,
    requests: HashMap<[u8; 32], ([u8; 32], StoredRequest)>,
    devices: HashMap<Id<Device>, DeviceRecord>,
    envelopes: HashMap<Id<Device>, Sealed<64>>,
    access: HashSet<(Id<Project>, Principal)>,
    flags: HashSet<(Id<Project>, Id<Env>)>,
    invites: HashMap<[u8; 32], InviteRecord>,
    users: HashMap<Id<User>, UserRecord>,
    passkeys: Vec<PasskeyRecord>,
    recovery: HashMap<Id<User>, IdentityEnvelope>,
    sessions: HashMap<[u8; 16], Session>,
    audit: Vec<(u64, AuditEvent)>,
    audit_seq: u64,
}

impl Inner {
    fn append_audit(&mut self, events: &[AuditEvent]) {
        for e in events {
            self.audit_seq += 1;
            self.audit.push((self.audit_seq, *e));
        }
    }

    fn request_by_user_code(&mut self, user_code: &[u8; 32]) -> Option<&mut StoredRequest> {
        self.requests.values_mut().find(|(u, _)| u == user_code).map(|(_, r)| r)
    }

    fn approve(&mut self, user_code: &[u8; 32], device: &DeviceRecord) -> Result<(), StoreError> {
        let approver = match device.owner {
            DeviceOwner::User(u) | DeviceOwner::Machine(u) => u,
        };
        let pending = self.request_by_user_code(user_code).is_some_and(|r| r.status == RequestStatus::Pending);
        if !pending {
            return Err(StoreError::Conflict(Conflict::State));
        }
        if self.devices.contains_key(&device.id) {
            return Err(StoreError::Conflict(Conflict::Duplicate));
        }
        if let Some(request) = self.request_by_user_code(user_code) {
            request.status = RequestStatus::Approved(approver);
        }
        self.devices.insert(device.id, device.clone());
        Ok(())
    }
}

#[derive(Default)]
pub struct MemStore {
    inner: Mutex<Inner>,
    pub audit_down: AtomicBool,
}

impl MemStore {
    fn read<T>(&self, f: impl FnOnce(&Inner) -> T) -> Result<T, StoreError> {
        self.inner.lock().map(|g| f(&g)).map_err(|_| StoreError::Backend)
    }
}

fn apply(inner: &mut Inner, c: &Commit<'_>) -> Result<(), StoreError> {
    let conflict = |k| Err(StoreError::Conflict(k));
    let log = inner.logs.entry(*c.project).or_default();
    if log.len() as u64 != c.expected_seq {
        return conflict(Conflict::Head);
    }
    for (i, e) in c.entries.iter().enumerate() {
        if e.entry.project_id != *c.project || e.entry.seq != c.expected_seq + 1 + i as u64 {
            return conflict(Conflict::Head);
        }
    }
    log.extend_from_slice(c.entries);
    if c.entries.is_empty() && c.records.iter().any(|r| inner.flags.contains(&(*c.project, r.body.env_id))) {
        return conflict(Conflict::RotationRequired);
    }
    for env in c.rotated {
        inner.flags.remove(&(*c.project, *env));
    }
    if let Some(who) = c.rewrapped {
        inner.wraps.retain(|(p, w)| p != c.project || w.recipient != who);
    }
    for w in c.wraps {
        let dup = inner
            .wraps
            .iter()
            .any(|(p, x)| p == c.project && x.env == w.env && x.epoch == w.epoch && x.recipient == w.recipient);
        if dup {
            return conflict(Conflict::Duplicate);
        }
        inner.wraps.push((*c.project, *w));
    }
    for r in c.records {
        let b = &r.body;
        if b.project_id != *c.project {
            return conflict(Conflict::Version);
        }
        let versions = inner.records.entry((*c.project, b.env_id, b.secret_id)).or_default();
        let latest = versions.last().map_or(0, |v| v.body.version);
        if latest + 1 != b.version {
            return conflict(Conflict::Version);
        }
        if let Some(old) = versions.last() {
            inner.names.remove(&(*c.project, b.env_id, old.body.name_hmac));
        }
        versions.push(r.clone());
    }
    inner.append_audit(c.audit);
    for change in c.access {
        if change.visible {
            inner.access.insert((*c.project, change.principal));
        } else {
            inner.access.remove(&(*c.project, change.principal));
        }
    }
    if let Some(approval) = c.approval {
        inner.approve(approval.user_code, approval.device)?;
    }
    for r in c.records {
        let b = &r.body;
        match inner.names.insert((*c.project, b.env_id, b.name_hmac), b.secret_id) {
            Some(other) if other != b.secret_id => return conflict(Conflict::Name(other)),
            _ => {}
        }
    }
    Ok(())
}

impl KeyStore for MemStore {
    async fn keys(&self, fingerprints: &[Fingerprint]) -> Result<Vec<PublicKeys>, StoreError> {
        self.read(|i| fingerprints.iter().filter_map(|f| i.keys.get(f).copied()).collect())
    }

    async fn put_keys(&self, keys: &PublicKeys) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        g.keys.insert(keys.fingerprint(), *keys);
        Ok(())
    }
}

impl ProjectStore for MemStore {
    async fn log_entries(&self, project: &Id<Project>) -> Result<Vec<SignedEntry>, StoreError> {
        self.read(|i| i.logs.get(project).cloned().unwrap_or_default())
    }

    async fn wraps(
        &self,
        project: &Id<Project>,
        recipient: &Principal,
        env: Option<&Id<Env>>,
    ) -> Result<Vec<Wrap>, StoreError> {
        self.read(|i| {
            i.wraps
                .iter()
                .filter(|(p, w)| p == project && w.recipient == *recipient && env.is_none_or(|e| *e == w.env))
                .map(|(_, w)| *w)
                .collect()
        })
    }

    async fn wrap_recipients(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        epoch: u32,
    ) -> Result<Vec<Principal>, StoreError> {
        self.read(|i| {
            i.wraps
                .iter()
                .filter(|(p, w)| p == project && w.env == *env && w.epoch == epoch)
                .map(|(_, w)| w.recipient)
                .collect()
        })
    }

    async fn latest_records(&self, project: &Id<Project>, env: &Id<Env>) -> Result<Vec<Record>, StoreError> {
        self.read(|i| {
            let mut out: Vec<Record> = i
                .records
                .iter()
                .filter(|((p, e, _), _)| p == project && e == env)
                .filter_map(|(_, v)| v.last().cloned())
                .collect();
            out.sort_unstable_by_key(|r| r.body.secret_id);
            out
        })
    }

    async fn latest_record(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> Result<Option<Record>, StoreError> {
        self.read(|i| i.records.get(&(*project, *env, *secret)).and_then(|v| v.last().cloned()))
    }

    async fn record_by_name(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        name_hmac: &[u8; HASH_LEN],
    ) -> Result<Option<Record>, StoreError> {
        self.read(|i| {
            i.names
                .get(&(*project, *env, *name_hmac))
                .and_then(|s| i.records.get(&(*project, *env, *s)))
                .and_then(|v| v.last().cloned())
        })
    }

    async fn record_versions(
        &self,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> Result<Vec<Record>, StoreError> {
        self.read(|i| i.records.get(&(*project, *env, *secret)).cloned().unwrap_or_default())
    }

    async fn commit(&self, commit: Commit<'_>) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        let mut next = g.clone();
        apply(&mut next, &commit)?;
        if next.logs.get(commit.project).is_some_and(Vec::is_empty) {
            next.logs.remove(commit.project);
        }
        *g = next;
        Ok(())
    }
}

impl TokenStore for MemStore {
    async fn access_token(&self, hash: &[u8; 32]) -> Result<Option<AccessToken>, StoreError> {
        self.read(|i| i.tokens.get(hash).copied())
    }

    async fn put_access_token(&self, hash: &[u8; 32], token: &AccessToken) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        if g.tokens.contains_key(hash) {
            return Err(StoreError::Conflict(Conflict::Duplicate));
        }
        g.tokens.insert(*hash, *token);
        Ok(())
    }
}

impl Health for MemStore {
    async fn ping(&self) -> Result<(), StoreError> {
        self.read(|_| ())
    }
}

impl DeviceStore for MemStore {
    async fn create_device_request(
        &self,
        device_code: &[u8; 32],
        user_code: &[u8; 32],
        request: &DeviceRequest,
    ) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        if g.requests.contains_key(device_code) || g.requests.values().any(|(u, _)| u == user_code) {
            return Err(StoreError::Conflict(Conflict::Duplicate));
        }
        let stored = StoredRequest { request: request.clone(), status: RequestStatus::Pending, last_poll: None };
        g.requests.insert(*device_code, (*user_code, stored));
        Ok(())
    }

    async fn device_request(&self, code: Code<'_>) -> Result<Option<StoredRequest>, StoreError> {
        self.read(|i| match code {
            Code::Device(h) => i.requests.get(h).map(|(_, r)| r.clone()),
            Code::User(h) => i.requests.values().find(|(u, _)| u == h).map(|(_, r)| r.clone()),
        })
    }

    async fn record_poll(&self, device_code: &[u8; 32], now: UnixTime) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        if let Some((_, r)) = g.requests.get_mut(device_code) {
            r.last_poll = Some(now);
        }
        Ok(())
    }

    async fn deny_device_request(&self, user_code: &[u8; 32], audit: &[AuditEvent]) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        match g.request_by_user_code(user_code) {
            Some(r) if r.status == RequestStatus::Pending => {
                r.status = RequestStatus::Denied;
                g.append_audit(audit);
                Ok(())
            }
            _ => Err(StoreError::Conflict(Conflict::State)),
        }
    }

    async fn approve_user_device(
        &self,
        user_code: &[u8; 32],
        device: &DeviceRecord,
        envelope: &Sealed<64>,
        audit: &[AuditEvent],
    ) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        g.approve(user_code, device)?;
        g.envelopes.insert(device.id, *envelope);
        g.append_audit(audit);
        Ok(())
    }

    async fn redeem_device_request(&self, device_code: &[u8; 32], audit: &[AuditEvent]) -> Result<bool, StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        match g.requests.get_mut(device_code) {
            Some((_, r)) if matches!(r.status, RequestStatus::Approved(_)) => {
                r.status = RequestStatus::Redeemed;
                g.append_audit(audit);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn device(&self, id: &Id<Device>) -> Result<Option<DeviceRecord>, StoreError> {
        self.read(|i| i.devices.get(id).cloned())
    }

    async fn identity_envelope(&self, device: &Id<Device>) -> Result<Option<Sealed<64>>, StoreError> {
        self.read(|i| i.envelopes.get(device).copied())
    }

    async fn projects_for(&self, who: &Principal) -> Result<Vec<Id<Project>>, StoreError> {
        self.read(|i| {
            let mut out: Vec<Id<Project>> = i.access.iter().filter(|(_, p)| p == who).map(|(id, _)| *id).collect();
            out.sort_unstable();
            out
        })
    }

    async fn user_devices(&self, user: &Id<User>) -> Result<Vec<DeviceRecord>, StoreError> {
        self.read(|i| {
            let mut out: Vec<DeviceRecord> =
                i.devices.values().filter(|d| d.owner == DeviceOwner::User(*user)).cloned().collect();
            out.sort_unstable_by_key(|d| (d.created, d.id));
            out
        })
    }

    async fn revoke_device(
        &self,
        device: &Id<Device>,
        flags: &[(Id<Project>, Id<Env>)],
        audit: &[AuditEvent],
    ) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        match g.devices.get_mut(device) {
            Some(d) if !d.revoked => d.revoked = true,
            _ => return Err(StoreError::Conflict(Conflict::State)),
        }
        g.tokens.retain(|_, t| t.device != Some(*device));
        g.envelopes.remove(device);
        g.flags.extend(flags.iter().copied());
        g.append_audit(audit);
        Ok(())
    }

    async fn rotation_required(&self, project: &Id<Project>) -> Result<Vec<Id<Env>>, StoreError> {
        self.read(|i| {
            let mut out: Vec<Id<Env>> = i.flags.iter().filter(|(p, _)| p == project).map(|(_, e)| *e).collect();
            out.sort_unstable();
            out
        })
    }
}

impl AuditStore for MemStore {
    async fn append_audit(&self, events: &[AuditEvent]) -> Result<(), StoreError> {
        if self.audit_down.load(Ordering::Relaxed) {
            return Err(StoreError::Backend);
        }
        self.inner.lock().map_err(|_| StoreError::Backend)?.append_audit(events);
        Ok(())
    }

    async fn audit(
        &self,
        scope: AuditScope,
        before: Option<u64>,
        limit: u32,
    ) -> Result<Vec<(u64, AuditEvent)>, StoreError> {
        self.read(|i| {
            let mine = i.audit.iter().rev().filter(|(_, e)| match scope {
                AuditScope::Project(p) => e.project == Some(p),
                AuditScope::Account(u) => e.project.is_none() && e.actor == Some(Principal::User(u)),
            });
            let page = mine.filter(|(id, _)| before.is_none_or(|b| *id < b));
            page.take(usize::try_from(limit).unwrap_or(usize::MAX)).copied().collect()
        })
    }

    async fn prune_audit(&self, events: UnixTime, ips: UnixTime) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        g.audit.retain(|(_, e)| e.time >= events);
        for (_, e) in g.audit.iter_mut().filter(|(_, e)| e.time < ips) {
            e.ip = None;
        }
        Ok(())
    }
}

impl AccountStore for MemStore {
    async fn replace_identity(&self, commits: &[Commit<'_>], new: IdentityReplacement<'_>) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        let mut next = g.clone();
        for c in commits {
            apply(&mut next, c)?;
        }
        let projects = next.access.iter().filter(|(_, p)| *p == Principal::User(*new.user));
        if projects.count() != commits.len() {
            return Err(StoreError::Conflict(Conflict::Projects));
        }
        let passkey = next.passkeys.iter_mut().find(|p| p.user == *new.user && p.credential_id == new.credential_id);
        let passkey = passkey.ok_or(StoreError::Conflict(Conflict::State))?;
        passkey.envelope = *new.envelope;
        passkey.sign_count = new.sign_count;
        next.passkeys.retain(|p| p.user != *new.user || p.credential_id == new.credential_id);
        if let Some(u) = next.users.get_mut(new.user) {
            u.fpr = *new.fpr;
        }
        next.recovery.insert(*new.user, *new.recovery);
        next.append_audit(new.audit);
        let gone = |s: &Session| s.user == *new.user && s.id != *new.keep_session;
        let sessions: Vec<[u8; 16]> = next.sessions.values().filter(|s| gone(s)).map(|s| s.id).collect();
        next.sessions.retain(|_, s| !gone(s));
        let mut devices = Vec::new();
        for d in next.devices.values_mut().filter(|d| d.owner == DeviceOwner::User(*new.user)) {
            d.revoked = true;
            devices.push(d.id);
        }
        next.envelopes.retain(|d, _| !devices.contains(d));
        next.tokens.retain(|_, t| {
            t.session.is_none_or(|s| !sessions.contains(&s)) && t.device.is_none_or(|d| !devices.contains(&d))
        });
        *g = next;
        Ok(())
    }

    async fn create_invite(&self, invite: &InviteRecord, audit: &[AuditEvent]) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        if g.invites.contains_key(&invite.hash) {
            return Err(StoreError::Conflict(Conflict::Duplicate));
        }
        g.invites.insert(invite.hash, *invite);
        g.append_audit(audit);
        Ok(())
    }

    async fn invite(&self, hash: &[u8; 32]) -> Result<Option<InviteRecord>, StoreError> {
        self.read(|i| i.invites.get(hash).copied())
    }

    async fn invites(&self, now: UnixTime) -> Result<Vec<InviteRecord>, StoreError> {
        let mut open: Vec<_> = self.read(|i| i.invites.values().filter(|v| v.expires > now).copied().collect())?;
        open.sort_unstable_by_key(|v| (v.expires, v.hash));
        Ok(open)
    }

    async fn delete_invite(&self, hash: &[u8; 32], audit: &[AuditEvent]) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        if g.invites.remove(hash).is_none() {
            return Err(StoreError::Conflict(Conflict::State));
        }
        g.append_audit(audit);
        Ok(())
    }

    async fn create_user(&self, new: NewUser<'_>) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        if !g.invites.contains_key(new.invite) {
            return Err(StoreError::Conflict(Conflict::State));
        }
        let taken = g.users.contains_key(&new.user.id)
            || g.users.values().any(|u| u.handle == new.user.handle)
            || g.passkeys.iter().any(|p| p.credential_id == new.passkey.credential_id);
        if taken {
            return Err(StoreError::Conflict(Conflict::Duplicate));
        }
        g.invites.remove(new.invite);
        g.users.insert(new.user.id, new.user.clone());
        g.passkeys.push(new.passkey.clone());
        g.recovery.insert(new.user.id, *new.recovery);
        g.append_audit(new.audit);
        Ok(())
    }

    async fn user(&self, id: &Id<User>) -> Result<Option<UserRecord>, StoreError> {
        self.read(|i| i.users.get(id).cloned())
    }

    async fn user_by_handle(&self, handle: &str) -> Result<Option<UserRecord>, StoreError> {
        self.read(|i| i.users.values().find(|u| u.handle == handle).cloned())
    }

    async fn passkey(&self, credential_id: &[u8]) -> Result<Option<PasskeyRecord>, StoreError> {
        self.read(|i| i.passkeys.iter().find(|p| p.credential_id == credential_id).cloned())
    }

    async fn passkeys(&self, user: &Id<User>) -> Result<Vec<PasskeyRecord>, StoreError> {
        self.read(|i| i.passkeys.iter().filter(|p| p.user == *user).cloned().collect())
    }

    async fn set_sign_count(&self, credential_id: &[u8], count: u32) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        if let Some(p) = g.passkeys.iter_mut().find(|p| p.credential_id == credential_id) {
            p.sign_count = count;
        }
        Ok(())
    }

    async fn add_passkey(&self, passkey: &PasskeyRecord, audit: &[AuditEvent]) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        if g.passkeys.iter().any(|p| p.credential_id == passkey.credential_id) {
            return Err(StoreError::Conflict(Conflict::Duplicate));
        }
        g.passkeys.push(passkey.clone());
        g.append_audit(audit);
        Ok(())
    }

    async fn remove_passkey(
        &self,
        user: &Id<User>,
        credential_id: &[u8],
        audit: &[AuditEvent],
    ) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        let owned = g.passkeys.iter().filter(|p| p.user == *user).count();
        let found = g.passkeys.iter().position(|p| p.user == *user && p.credential_id == credential_id);
        match found {
            Some(i) if owned > 1 => {
                g.passkeys.remove(i);
                g.append_audit(audit);
                Ok(())
            }
            _ => Err(StoreError::Conflict(Conflict::State)),
        }
    }

    async fn recovery_envelope(&self, user: &Id<User>) -> Result<Option<IdentityEnvelope>, StoreError> {
        self.read(|i| i.recovery.get(user).copied())
    }

    async fn set_recovery_envelope(
        &self,
        user: &Id<User>,
        envelope: &IdentityEnvelope,
        audit: &[AuditEvent],
    ) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        g.recovery.insert(*user, *envelope);
        g.append_audit(audit);
        Ok(())
    }

    async fn create_session(&self, session: &Session, audit: &[AuditEvent]) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        g.sessions.insert(session.id, *session);
        g.append_audit(audit);
        Ok(())
    }

    async fn session(&self, id: &[u8; 16]) -> Result<Option<Session>, StoreError> {
        self.read(|i| i.sessions.get(id).copied())
    }

    async fn renew_session(&self, id: &[u8; 16], now: UnixTime) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        if let Some(s) = g.sessions.get_mut(id) {
            s.renewed = now;
        }
        Ok(())
    }

    async fn delete_session(&self, id: &[u8; 16]) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        g.sessions.remove(id);
        g.tokens.retain(|_, t| t.session != Some(*id));
        Ok(())
    }
}
