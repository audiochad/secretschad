use std::collections::BTreeSet;

use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Env, Id, Project, User};
use secrets_core::keys::{PublicKeys, Purpose, Signature};
use secrets_core::log::{Access, EntryBody, EnvStatus, ProjectState, SignedEntry};
use secrets_core::ports::UnixTime;
use secrets_core::record::{MAX_NAME_LEN, MAX_VALUE_LEN, Record, Writer, check_successor};
use secrets_core::wrap::Suite;

use crate::error::AppError;
use crate::ports::{AccessChange, Principal, Wrap, WrapSlot};

const TAG_LEN: usize = 16;

pub fn can_see_project(state: &ProjectState, who: &Principal) -> bool {
    match who {
        Principal::User(u) => state.member(u).is_some(),
        Principal::Device(d) => state.grants().iter().any(|g| g.device == *d),
    }
}

pub fn can_read(state: &ProjectState, who: &Principal, env: &Id<Env>) -> bool {
    state.env(env).is_some()
        && match who {
            Principal::User(u) => state.member(u).is_some(),
            Principal::Device(d) => state.grants().iter().any(|g| g.device == *d && g.env == *env),
        }
}

pub fn can_write(state: &ProjectState, who: &Principal, env: &Id<Env>) -> bool {
    state.env(env).is_some_and(|e| e.status == EnvStatus::Active)
        && match who {
            Principal::User(u) => state.member(u).is_some_and(|m| m.role.can_write()),
            Principal::Device(d) => {
                state.grants().iter().any(|g| g.device == *d && g.env == *env && g.access == Access::ReadWrite)
            }
        }
}

pub fn people(entries: &[SignedEntry]) -> BTreeSet<Id<User>> {
    let added = entries.iter().filter_map(|e| match &e.entry.body {
        EntryBody::MemberAdd { user_id, .. } => Some(*user_id),
        _ => None,
    });
    entries.iter().map(|e| e.entry.author).chain(added).collect()
}

pub fn pinned_fingerprints<'a>(entries: impl IntoIterator<Item = &'a SignedEntry>) -> Vec<Fingerprint> {
    let mut out: Vec<Fingerprint> = entries
        .into_iter()
        .filter_map(|e| match &e.entry.body {
            EntryBody::Genesis { identity_fpr, .. }
            | EntryBody::MemberAdd { identity_fpr, .. }
            | EntryBody::MemberRekey { identity_fpr, .. } => Some(*identity_fpr),
            EntryBody::DeviceGrant { device_fpr, .. } => Some(*device_fpr),
            EntryBody::MemberRole { .. }
            | EntryBody::MemberRemove { .. }
            | EntryBody::EnvCreate { .. }
            | EntryBody::EnvRename { .. }
            | EntryBody::EnvDelete { .. }
            | EntryBody::DeviceUngrant { .. }
            | EntryBody::Rotate { .. }
            | EntryBody::ProjectRename { .. } => None,
        })
        .collect();
    out.sort_unstable_by_key(|f| *f.as_bytes());
    out.dedup();
    out
}

pub fn current_fingerprint(state: &ProjectState, who: &Principal) -> Option<Fingerprint> {
    match who {
        Principal::User(u) => state.member(u).map(|m| m.fpr),
        Principal::Device(d) => state.grants().iter().find(|g| g.device == *d).map(|g| g.fpr),
    }
}

pub fn recipients<'a>(state: &'a ProjectState, env: &'a Id<Env>) -> impl Iterator<Item = Principal> + 'a {
    let users = state.members().iter().map(|m| Principal::User(m.user));
    let devices = state.grants().iter().filter(move |g| g.env == *env).map(|g| Principal::Device(g.device));
    users.chain(devices)
}

/// Whether one of these entries ends `who` as a recipient of `env`: a removal of the member, the end of the machine's
/// grants in a member removal, or the end of its grant on `env`.
fn ended_by(entries: &[SignedEntry], env: &Id<Env>, who: &Principal) -> bool {
    entries.iter().any(|e| match (&e.entry.body, who) {
        (EntryBody::MemberRemove { user_id, .. }, Principal::User(u)) => user_id == u,
        (EntryBody::MemberRemove { devices, .. }, Principal::Device(d)) => devices.contains(d),
        (EntryBody::DeviceUngrant { device_id, env_id, .. }, Principal::Device(d)) => device_id == d && env_id == env,
        _ => false,
    })
}

/// The recipients whose wraps go with a change: each `(environment, recipient)` of `before` that `after` no longer
/// has, or that an entry of the change ends (a member removed and added again in one change keeps no wrap of its old
/// membership). A removal ends the entitlement, so these wraps serve no one.
pub fn ended_recipients(
    before: &ProjectState,
    after: &ProjectState,
    entries: &[SignedEntry],
) -> Vec<(Id<Env>, Principal)> {
    let mut out = Vec::new();
    for env in before.envs() {
        for who in recipients(before, &env.id) {
            if !recipients(after, &env.id).any(|r| r == who) || ended_by(entries, &env.id, &who) {
                out.push((env.id, who));
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The `(environment, recipient)` of stored wraps whose recipient is no longer a recipient of that environment in the
/// verified state. A current recipient is never in it.
pub fn past_recipients(state: &ProjectState, stored: &[WrapSlot]) -> Vec<(Id<Env>, Principal)> {
    let mut out: Vec<(Id<Env>, Principal)> = stored
        .iter()
        .filter(|s| !recipients(state, &s.env).any(|r| r == s.recipient))
        .map(|s| (s.env, s.recipient))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Whether the current key set of `who` in the project has an X-Wing key, among `keys`.
pub fn has_xwing(state: &ProjectState, keys: &[PublicKeys], who: &Principal) -> bool {
    current_fingerprint(state, who).is_some_and(|f| keys.iter().any(|k| k.fingerprint() == f && k.xwing.is_some()))
}

/// From `until` on, a new `x25519` wrap to a recipient whose key set has an X-Wing key is refused (decision 005). A
/// key set without an X-Wing key still gets `x25519` wraps.
pub fn check_wrap_suites(
    state: &ProjectState,
    keys: &[PublicKeys],
    wraps: &[Wrap],
    now: UnixTime,
    until: Option<UnixTime>,
) -> Result<(), AppError> {
    if until.is_none_or(|end| now < end) {
        return Ok(());
    }
    let refused = |w: &Wrap| w.sealed.suite() == Suite::X25519 && has_xwing(state, keys, &w.recipient);
    if wraps.iter().any(refused) { Err(AppError::X25519Ended) } else { Ok(()) }
}

#[derive(Clone, Debug)]
pub struct StoredWraps {
    pub env: Id<Env>,
    pub epoch: u32,
    pub recipients: Vec<Principal>,
}

pub fn wrap_slots(state: &ProjectState) -> impl Iterator<Item = (Id<Env>, u32)> + '_ {
    state.envs().iter().filter(|e| e.status != EnvStatus::Deleted && e.epoch > 0).map(|e| (e.id, e.epoch))
}

pub fn check_wraps(state: &ProjectState, stored: &[StoredWraps], supplied: &[Wrap]) -> Result<(), AppError> {
    let mut needed: Vec<(Id<Env>, u32, Principal)> = Vec::new();
    for (env, epoch) in wrap_slots(state) {
        let have = stored.iter().find(|s| s.env == env && s.epoch == epoch).map_or(&[][..], |s| &s.recipients[..]);
        needed.extend(recipients(state, &env).filter(|r| !have.contains(r)).map(|r| (env, epoch, r)));
    }
    let mut given: Vec<(Id<Env>, u32, Principal)> = supplied.iter().map(|w| (w.env, w.epoch, w.recipient)).collect();
    needed.sort_unstable();
    given.sort_unstable();
    if needed == given { Ok(()) } else { Err(AppError::Wraps) }
}

fn ciphertext_sizes_ok(record: &Record) -> bool {
    let b = &record.body;
    b.name_ciphertext.len() <= MAX_NAME_LEN + TAG_LEN && b.ciphertext.len() <= MAX_VALUE_LEN + TAG_LEN
}

pub fn verify_record(
    state: &ProjectState,
    project: &Id<Project>,
    env: &Id<Env>,
    writer_keys: &PublicKeys,
    record: &Record,
) -> Result<(), AppError> {
    let b = &record.body;
    if b.project_id != *project || b.env_id != *env || !ciphertext_sizes_ok(record) {
        return Err(AppError::Invalid(secrets_core::Error::Integrity));
    }
    if state.env(env).map(|e| e.epoch) != Some(b.epoch) {
        return Err(AppError::Conflict(crate::ports::Conflict::Head));
    }
    writer_keys.sig.verify(Purpose::Record, b, &Signature(record.sig))?;
    state.authorize_record(b, writer_keys)?;
    Ok(())
}

pub fn check_successor_or_conflict(latest: Option<&Record>, record: &Record) -> Result<(), AppError> {
    match latest {
        None if record.body.version == 1 && record.body.prev_record_hash.is_none() => Ok(()),
        None => Err(AppError::Conflict(crate::ports::Conflict::Version)),
        Some(prev) if prev.body.version.checked_add(1) != Some(record.body.version) => {
            Err(AppError::Conflict(crate::ports::Conflict::Version))
        }
        Some(prev) => Ok(check_successor(prev, record)?),
    }
}

pub fn rotated_envs(before: &ProjectState, after: &ProjectState) -> Vec<Id<Env>> {
    after
        .envs()
        .iter()
        .filter(|e| e.status != EnvStatus::Deleted)
        .filter(|e| before.env(&e.id).is_some_and(|b| b.epoch > 0 && b.epoch < e.epoch))
        .map(|e| e.id)
        .collect()
}

#[derive(Clone, Debug)]
pub struct EnvRecords {
    pub env: Id<Env>,
    pub latest: Vec<Record>,
}

pub fn check_rotation_records(
    after: &ProjectState,
    author: &Id<User>,
    author_keys: &PublicKeys,
    latest: &[EnvRecords],
    records: &[Record],
) -> Result<(), AppError> {
    let expected: usize = latest.iter().map(|e| e.latest.len()).sum();
    if records.len() != expected {
        return Err(AppError::Records);
    }
    let head = after.head().seq;
    for (i, record) in records.iter().enumerate() {
        let b = &record.body;
        let env = latest.iter().find(|e| e.env == b.env_id).ok_or(AppError::Records)?;
        let prev = env.latest.iter().find(|r| r.body.secret_id == b.secret_id).ok_or(AppError::Records)?;
        let repeated = records
            .get(..i)
            .is_some_and(|before| before.iter().any(|r| r.body.env_id == b.env_id && r.body.secret_id == b.secret_id));
        if repeated || b.writer != Writer::User(*author) || b.log_seq != head {
            return Err(AppError::Records);
        }
        verify_record(after, after.project(), &env.env, author_keys, record)?;
        check_successor(prev, record)?;
    }
    Ok(())
}

fn visible(state: &ProjectState) -> Vec<Principal> {
    let mut out: Vec<Principal> = state
        .members()
        .iter()
        .map(|m| Principal::User(m.user))
        .chain(state.grants().iter().map(|g| Principal::Device(g.device)))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

pub fn access_changes(before: Option<&ProjectState>, after: &ProjectState) -> Vec<AccessChange> {
    let old = before.map_or_default(visible);
    let new = visible(after);
    let added = new.iter().filter(|p| !old.contains(p)).map(|p| AccessChange { principal: *p, visible: true });
    let removed = old.iter().filter(|p| !new.contains(p)).map(|p| AccessChange { principal: *p, visible: false });
    added.chain(removed).collect()
}

pub fn split_rewraps(who: &Principal, slots: &[(Id<Env>, u32)], wraps: &[Wrap]) -> Result<Vec<Wrap>, AppError> {
    let is_rewrap = |w: &Wrap| w.recipient == *who && slots.contains(&(w.env, w.epoch));
    let (mine, new): (Vec<Wrap>, Vec<Wrap>) = wraps.iter().cloned().partition(is_rewrap);
    let mut given: Vec<(Id<Env>, u32)> = mine.iter().map(|w| (w.env, w.epoch)).collect();
    let mut wanted = slots.to_vec();
    given.sort_unstable();
    wanted.sort_unstable();
    if given == wanted { Ok(new) } else { Err(AppError::Wraps) }
}

/// The `x25519` slots that an owner may seal again with `xwing`: those of a current recipient in a live environment.
pub fn rewrappable(state: &ProjectState, stored: &[WrapSlot]) -> Vec<WrapSlot> {
    let live = |s: &WrapSlot| {
        state.env(&s.env).is_some_and(|e| e.status != EnvStatus::Deleted && (1..=e.epoch).contains(&s.epoch))
    };
    let mut out: Vec<WrapSlot> =
        stored.iter().copied().filter(|s| live(s) && recipients(state, &s.env).any(|r| r == s.recipient)).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Checks `xwing` wraps that replace `x25519` wraps. Each must fill a slot of `rewrappable`, once, for a recipient
/// whose key set on the server has an X-Wing key (`has_xwing`), and the caller must hold the key of that epoch
/// (`held`: the caller's own slots). The server cannot check what a wrap holds: the recipient checks the key against
/// the commitment of the signed log.
pub fn check_rewraps(
    rewrappable: &[WrapSlot],
    held: &[WrapSlot],
    has_xwing: impl Fn(&Principal) -> bool,
    wraps: &[Wrap],
) -> Result<(), AppError> {
    if wraps.is_empty() {
        return Err(AppError::Wraps);
    }
    let mut slots: Vec<WrapSlot> = wraps.iter().map(Wrap::slot).collect();
    slots.sort_unstable();
    if slots.windows(2).any(|w| w.first() == w.last()) {
        return Err(AppError::Wraps);
    }
    for w in wraps {
        let slot = w.slot();
        if w.sealed.suite() != Suite::XWing || rewrappable.binary_search(&slot).is_err() || !has_xwing(&w.recipient) {
            return Err(AppError::Wraps);
        }
        if !held.iter().any(|h| h.env == w.env && h.epoch == w.epoch) {
            return Err(AppError::Forbidden);
        }
    }
    Ok(())
}
