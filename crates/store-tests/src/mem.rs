#![allow(clippy::unused_async_trait_impl)]

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use auth_chad_core::row::Table;
use auth_chad_core::store::{Query, RawRow};
use auth_chad_core::{Reader, Store as _, Value};
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Env, Id, Project, Secret, User};
use secrets_core::keys::PublicKeys;
use secrets_core::log::SignedEntry;
use secrets_core::ports::UnixTime;
use secrets_core::record::{HASH_LEN, Record};
use secrets_core::wrap::Suite;
use secrets_server_app::{
    AuditEvent, AuditStore, Batch, Commit, Conflict, Health, KeyStore, Principal, Profile, ProfileStore, ProjectStore,
    StoreError, Wrap, WrapSlot,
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
    profiles: HashMap<Id<User>, Profile>,
    access: HashSet<(Id<Project>, Principal)>,
    flags: HashSet<(Id<Project>, Id<Env>)>,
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
}

#[derive(Clone, Default)]
pub struct MemStore {
    inner: Arc<Mutex<Inner>>,
    auth: auth_chad_testing::MemStore,
    pub audit_down: Arc<AtomicBool>,
}

impl MemStore {
    /// Another request makes this write just before the next commit that changes the same table of authchad.
    pub fn race(&self, write: auth_chad_core::Write) {
        self.auth.race(write);
    }

    fn read<T>(&self, f: impl FnOnce(&Inner) -> T) -> Result<T, StoreError> {
        self.inner.lock().map(|g| f(&g)).map_err(|_| StoreError::Backend)
    }
}

impl Reader for MemStore {
    async fn get_raw(
        &self,
        table: &'static Table,
        key: &[Value],
    ) -> Result<Option<RawRow>, auth_chad_core::StoreError> {
        self.auth.get_raw(table, key).await
    }

    async fn find_raw(&self, query: &Query) -> Result<Vec<RawRow>, auth_chad_core::StoreError> {
        self.auth.find_raw(query).await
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
    for slot in c.dropped {
        inner.wraps.retain(|(p, w)| p != c.project || w.slot() != *slot);
    }
    for w in c.replaced {
        let slot = w.slot();
        let old = inner.wraps.iter_mut().find(|(p, x)| p == c.project && x.slot() == slot);
        match old {
            Some((_, x)) if x.sealed.suite() == Suite::X25519 => x.clone_from(w),
            _ => return conflict(Conflict::State),
        }
    }
    for w in c.wraps {
        let dup = inner
            .wraps
            .iter()
            .any(|(p, x)| p == c.project && x.env == w.env && x.epoch == w.epoch && x.recipient == w.recipient);
        if dup {
            return conflict(Conflict::Duplicate);
        }
        inner.wraps.push((*c.project, w.clone()));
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
        self.read(|i| fingerprints.iter().filter_map(|f| i.keys.get(f).cloned()).collect())
    }

    async fn put_keys(&self, keys: &PublicKeys) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        let stored = g.keys.entry(keys.fingerprint()).or_insert_with(|| keys.clone());
        if stored.xwing.is_none() {
            stored.xwing.clone_from(&keys.xwing);
        }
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
                .map(|(_, w)| w.clone())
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

    async fn wrap_slots(&self, project: &Id<Project>, suite: Suite) -> Result<Vec<WrapSlot>, StoreError> {
        self.read(|i| {
            i.wraps.iter().filter(|(p, w)| p == project && w.sealed.suite() == suite).map(|(_, w)| w.slot()).collect()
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

    async fn commit(&self, batch: Batch<'_>) -> Result<(), StoreError> {
        let mut g = self.inner.lock().map_err(|_| StoreError::Backend)?;
        for (user, seen) in batch.projects_seen {
            let projects = g.access.iter().filter(|(_, p)| *p == Principal::User(*user)).count();
            if projects != *seen {
                return Err(StoreError::Conflict(Conflict::Projects));
            }
        }
        let mut next = g.clone();
        for c in batch.projects {
            apply(&mut next, c)?;
        }
        if let Some(profile) = batch.new_profile {
            next.profiles.insert(profile.user, profile.clone());
        }
        if let Some((user, fpr)) = batch.new_fingerprint {
            let projects = next.access.iter().filter(|(_, p)| *p == Principal::User(*user)).count();
            if projects != batch.projects.len() {
                return Err(StoreError::Conflict(Conflict::Projects));
            }
            let profile = next.profiles.get_mut(user).ok_or(StoreError::Conflict(Conflict::State))?;
            profile.fpr = *fpr;
        }
        if let Some((user, email)) = batch.new_email {
            let profile = next.profiles.get_mut(user).ok_or(StoreError::Conflict(Conflict::State))?;
            profile.email = Some(email.into());
        }
        next.flags.extend(batch.rotation_flags.iter().copied());
        if let Some((project, expected)) = batch.delete_project {
            let head = next.logs.get(project).map(|l| l.len() as u64);
            if head != Some(expected) {
                return Err(StoreError::Conflict(Conflict::Head));
            }
            next.logs.remove(project);
            next.wraps.retain(|(p, _)| p != project);
            next.records.retain(|(p, _, _), _| p != project);
            next.names.retain(|(p, _, _), _| p != project);
            next.access.retain(|(p, _)| p != project);
            next.flags.retain(|(p, _)| p != project);
            next.audit.retain(|(_, e)| e.project.as_ref() != Some(project));
        }
        if let Some(user) = batch.delete_profile {
            if next.access.iter().any(|(_, p)| *p == Principal::User(*user)) {
                return Err(StoreError::Conflict(Conflict::Projects));
            }
            next.profiles.remove(user).ok_or(StoreError::Conflict(Conflict::State))?;
        }
        crate::block_on(self.auth.commit(batch.auth))?;
        *g = next;
        Ok(())
    }

    async fn projects_for(&self, who: &Principal) -> Result<Vec<Id<Project>>, StoreError> {
        self.read(|i| {
            let mut out: Vec<Id<Project>> = i.access.iter().filter(|(_, p)| p == who).map(|(id, _)| *id).collect();
            out.sort_unstable();
            out
        })
    }

    async fn projects(&self) -> Result<Vec<Id<Project>>, StoreError> {
        self.read(|i| {
            let mut out: Vec<Id<Project>> = i.logs.iter().filter(|(_, l)| !l.is_empty()).map(|(p, _)| *p).collect();
            out.sort_unstable();
            out
        })
    }

    async fn rotation_required(&self, project: &Id<Project>) -> Result<Vec<Id<Env>>, StoreError> {
        self.read(|i| {
            let mut out: Vec<Id<Env>> = i.flags.iter().filter(|(p, _)| p == project).map(|(_, e)| *e).collect();
            out.sort_unstable();
            out
        })
    }
}

impl Health for MemStore {
    async fn ping(&self) -> Result<(), StoreError> {
        self.read(|_| ())
    }
}

impl ProfileStore for MemStore {
    async fn profile(&self, user: &Id<User>) -> Result<Option<Profile>, StoreError> {
        self.read(|i| i.profiles.get(user).cloned())
    }

    async fn prune_expired(&self, now: UnixTime) -> Result<u64, StoreError> {
        Ok(self.auth.prune(auth_chad_core::UnixTime(now.0)).await?)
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
        project: &Id<Project>,
        before: Option<u64>,
        limit: u32,
    ) -> Result<Vec<(u64, AuditEvent)>, StoreError> {
        self.read(|i| {
            let mine = i.audit.iter().rev().filter(|(_, e)| e.project == Some(*project));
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
