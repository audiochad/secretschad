use std::sync::atomic::{AtomicU64, Ordering};

use auth_chad_core::config::ConfigError;
use auth_chad_core::policy::Policy;
use auth_chad_core::{Config, Keys, Limits as AuthLimits, UnixTime as AuthTime, Writes};
use secrets_core::id::{Env, Id, Project, Secret, User};
use secrets_core::keys::PublicKeys;
use secrets_core::log::{EntryBody, Head, ProjectState, Role, SignedEntry, replay};
use secrets_core::ports::{Clock as _, UnixTime};
use secrets_core::record::{HASH_LEN, Record};
use secrets_core::wrap::Suite;

use crate::audit::{Actor, AuditEvent};
use crate::entitlements::{self, Ask, Entitlements, Limit, Limits};
use crate::error::AppError;
use crate::mail::{Brand, Mail, MailSettings, Notice};
use crate::policy::{self, EnvRecords, StoredWraps};
use crate::ports::{
    AccessChange, Batch, Commit, Conflict, KeyStore, Ports, Principal, ProfileStore, ProjectStore, Random, StoreError,
    Wrap, WrapSlot,
};
use crate::signup::SignupSettings;

/// How often a new project is counted and committed again when the account's projects changed in between.
const PROJECT_TRIES: usize = 3;

#[derive(Clone, Debug)]
pub struct Settings {
    pub issuer: Box<str>,
    pub web_app: Box<str>,
    pub web_origins: Box<[Box<str>]>,
    pub rp_id: Box<str>,
    /// Where the account API is, for example `/v1/auth`.
    pub auth_path: Box<str>,
    pub server_version: &'static str,
    /// `None`: the server sends no mail.
    pub mail: Option<MailSettings>,
    /// How the mails look.
    pub brand: Brand,
    /// Who may create an account.
    pub signup: SignupSettings,
}

pub const NAMESPACE: &str = "secrets/v1";

/// `[policy]` of the configuration: requirements for every login and signup, on top of invite-only signup and
/// key-bound sessions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PolicySettings {
    /// Passkeys must not be able to sync.
    pub device_bound_passkeys: bool,
    /// A signup stores a recovery key (with its envelope of the identity key).
    pub recovery_key_required: bool,
    /// The oldest passkey use that a session may have, in seconds. `None`: no limit.
    pub max_proof_age: Option<u64>,
    /// authchad's end date of device requests with an `x25519` encryption key (`Policy::x25519_requests_until`).
    pub x25519_requests_until: Option<AuthTime>,
    /// authchad's end date of `x25519` device envelopes in token answers (`Policy::x25519_envelopes_until`).
    pub x25519_envelopes_until: Option<AuthTime>,
    /// authchad's end date of recovery key verifiers of Ed25519 only (`Config::ed25519_verifier_until`).
    pub ed25519_verifier_until: Option<AuthTime>,
    /// From then on, a new `x25519` wrap to a key set with an X-Wing key is refused (decision 005).
    pub x25519_wraps_until: Option<UnixTime>,
}

impl Default for PolicySettings {
    fn default() -> Self {
        Self {
            device_bound_passkeys: false,
            recovery_key_required: true,
            max_proof_age: None,
            x25519_requests_until: None,
            x25519_envelopes_until: None,
            ed25519_verifier_until: None,
            x25519_wraps_until: None,
        }
    }
}

/// authchad's policy for `[policy]`.
pub fn policy(settings: PolicySettings) -> Policy {
    Policy {
        key_bound: true,
        device_bound_passkeys: settings.device_bound_passkeys,
        recovery_key_required: settings.recovery_key_required,
        max_proof_age: settings.max_proof_age.unwrap_or(u64::MAX),
        x25519_requests_until: settings.x25519_requests_until,
        x25519_envelopes_until: settings.x25519_envelopes_until,
        ..Policy::invite_only()
    }
}

/// Shorter than the profile of authchad where this application wants it.
pub const LIMITS: AuthLimits =
    AuthLimits { browser_idle: 60 * 60, browser_absolute: 12 * 60 * 60, device_code: 10 * 60, ..AuthLimits::PROFILE };

#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
pub enum SettingsError {
    #[error("{0}")]
    Config(#[from] ConfigError),
    #[error("cannot derive keys")]
    Keys,
}

pub struct App<P: Ports> {
    pub(crate) store: P::Store,
    pub(crate) clock: P::Clock,
    pub(crate) random: P::Random,
    pub(crate) audit: P::Audit,
    pub(crate) mail: P::Mail,
    pub(crate) entitlements: P::Entitlements,
    pub(crate) settings: Settings,
    pub(crate) config: Config,
    pub(crate) keys: Keys,
    /// The end date of new `x25519` wraps to key sets with an X-Wing key.
    pub(crate) x25519_wraps_until: Option<UnixTime>,
    ticks: AtomicU64,
}

#[derive(Clone, Copy)]
pub(crate) struct Change<'a> {
    pub project: &'a Id<Project>,
    pub entries: &'a [SignedEntry],
    pub wraps: &'a [Wrap],
    pub records: &'a [Record],
}

pub(crate) struct Prepared {
    pub head: u64,
    pub after: ProjectState,
    pub access: Vec<AccessChange>,
    pub rotated: Vec<Id<Env>>,
    /// The wraps that serve no one after the change, deleted in the same commit.
    pub dropped: Vec<WrapSlot>,
    pub audit: Vec<AuditEvent>,
    /// For each user who becomes an owner, how many projects they saw when counted.
    pub seen: Vec<(Id<User>, usize)>,
}

impl Prepared {
    pub fn commit<'a>(&'a self, change: Change<'a>) -> Commit<'a> {
        Commit {
            entries: change.entries,
            wraps: change.wraps,
            records: change.records,
            access: &self.access,
            rotated: &self.rotated,
            dropped: &self.dropped,
            audit: &self.audit,
            ..Commit::new(change.project, self.head)
        }
    }
}

pub(crate) struct Loaded {
    pub(crate) entries: Vec<SignedEntry>,
    pub(crate) state: ProjectState,
}

impl<P: Ports> App<P> {
    /// `master` is the key of ceremonies, nonces and links. The account API must use the same one.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        settings: Settings,
        master: &[u8; 32],
        store: P::Store,
        clock: P::Clock,
        random: P::Random,
        audit: P::Audit,
        entitlements: P::Entitlements,
        mail: P::Mail,
    ) -> Result<Self, SettingsError> {
        let keys = Keys::new(master, NAMESPACE).map_err(|_| SettingsError::Keys)?;
        let origins: Vec<&str> = settings.web_origins.iter().map(AsRef::as_ref).collect();
        let config = Config::new(NAMESPACE, &settings.issuer, &settings.rp_id, &settings.rp_id, &origins)?
            .with_limits(LIMITS)
            .with_policy(policy(PolicySettings::default()));
        Ok(Self {
            store,
            clock,
            random,
            audit,
            entitlements,
            mail,
            settings,
            config,
            keys,
            x25519_wraps_until: None,
            ticks: AtomicU64::new(0),
        })
    }

    /// The requirements of `[policy]`, with the end dates of the `x25519` and Ed25519-only formats.
    #[must_use]
    pub fn with_policy(mut self, settings: PolicySettings) -> Self {
        self.config = self.config.with_policy(policy(settings));
        self.config.ed25519_verifier_until = settings.ed25519_verifier_until;
        self.x25519_wraps_until = settings.x25519_wraps_until;
        self
    }

    /// Orders the account events of one second.
    pub(crate) fn tick(&self) -> u16 {
        u16::try_from(self.ticks.fetch_add(1, Ordering::Relaxed) % 1000).unwrap_or(0)
    }

    pub const fn store(&self) -> &P::Store {
        &self.store
    }

    pub const fn audit_buffer(&self) -> &P::Audit {
        &self.audit
    }

    pub const fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The configuration of the accounts: namespace, origins, limits and policy.
    pub const fn auth_config(&self) -> &Config {
        &self.config
    }

    pub const fn clock(&self) -> &P::Clock {
        &self.clock
    }

    pub fn random_fill(&self, buf: &mut [u8]) {
        self.random.fill(buf);
    }

    pub(crate) async fn load(&self, project: &Id<Project>, who: &Principal) -> Result<Loaded, AppError> {
        let entries = self.store.log_entries(project).await?;
        if entries.is_empty() {
            return Err(AppError::NotFound);
        }
        let keys = self.store.keys(&policy::pinned_fingerprints(&entries)).await?;
        let state = replay(&entries, keys.as_slice())?;
        if !policy::can_see_project(&state, who) {
            return Err(AppError::NotFound);
        }
        Ok(Loaded { entries, state })
    }

    /// Every stored wrap slot of the project, of both suites.
    pub(crate) async fn stored_slots(&self, project: &Id<Project>) -> Result<Vec<WrapSlot>, AppError> {
        let mut slots = self.store.wrap_slots(project, Suite::X25519).await?;
        slots.extend(self.store.wrap_slots(project, Suite::XWing).await?);
        Ok(slots)
    }

    async fn stored_wraps(&self, project: &Id<Project>, state: &ProjectState) -> Result<Vec<StoredWraps>, AppError> {
        let mut out = Vec::new();
        for (env, epoch) in policy::wrap_slots(state) {
            let recipients = self.store.wrap_recipients(project, &env, epoch).await?;
            out.push(StoredWraps { env, epoch, recipients });
        }
        Ok(out)
    }

    pub async fn create_project(
        &self,
        who: impl Into<Actor>,
        entries: &[SignedEntry],
        wraps: &[Wrap],
    ) -> Result<Head, AppError> {
        let actor = who.into();
        let Principal::User(user) = &actor.principal else { return Err(AppError::Forbidden) };
        if entries.iter().any(|e| e.entry.author != *user) {
            return Err(AppError::Forbidden);
        }
        let keys = self.store.keys(&policy::pinned_fingerprints(entries)).await?;
        let state = replay(entries, keys.as_slice())?;
        policy::check_wraps(&state, &[], wraps)?;
        policy::check_wrap_suites(&state, &keys, wraps, self.clock.now(), self.x25519_wraps_until)?;
        let access = policy::access_changes(None, &state);
        let audit = actor.changed(self.clock.now(), state.project(), entries);
        let commit = Commit { entries, wraps, access: &access, audit: &audit, ..Commit::new(state.project(), 0) };
        let mut tries = 0;
        loop {
            tries += 1;
            let seen = [self.owns_one_more(user, state.project(), true).await?];
            self.entitled(user, state.project(), &entitlements::grown(None, &state)).await?;
            let batch = Batch { projects: &[commit], projects_seen: &seen, ..Batch::default() };
            match self.store.commit(batch).await {
                Err(StoreError::Conflict(Conflict::Projects)) if tries < PROJECT_TRIES => {}
                done => return done.map(|()| state.head()).map_err(Into::into),
            }
        }
    }

    /// How many of these projects the user owns.
    async fn owned(&self, user: &Id<User>, projects: &[Id<Project>]) -> Result<u32, AppError> {
        let who = Principal::User(*user);
        let mut owned: u32 = 0;
        for project in projects {
            let loaded = self.load(project, &who).await?;
            if entitlements::is_owner(&loaded.state, user) {
                owned = owned.saturating_add(1);
            }
        }
        Ok(owned)
    }

    async fn is_admin_user(&self, user: &Id<User>) -> Result<bool, AppError> {
        Ok(self.store.profile(user).await?.is_some_and(|p| p.admin))
    }

    /// Asks the entitlements whether `user` may own one more project: a new one (`creates`), or `project` as a new
    /// owner. Answers the number of projects that the user sees, for the guard of the commit.
    async fn owns_one_more(
        &self,
        user: &Id<User>,
        project: &Id<Project>,
        creates: bool,
    ) -> Result<(Id<User>, usize), AppError> {
        let seen = self.store.projects_for(&Principal::User(*user)).await?;
        let owned = self.owned(user, &seen).await?;
        let admin = self.is_admin_user(user).await?;
        let limit = Limit::ProjectsPerAccount;
        let ask = Ask { account: user, admin, project, limit, before: owned, after: owned.saturating_add(1), creates };
        let refused = |r| if creates { AppError::Refused(r) } else { AppError::RefusedFor(*user, r) };
        self.entitlements.check(&ask).await.map_err(refused)?;
        Ok((*user, seen.len()))
    }

    /// Asks the entitlements about each number of the project that grows, as `(limit, before, after)`, for the
    /// account of `owner`: the project's first current owner.
    pub(crate) async fn entitled(
        &self,
        owner: &Id<User>,
        project: &Id<Project>,
        grown: &[(Limit, u32, u32)],
    ) -> Result<(), AppError> {
        if grown.is_empty() {
            return Ok(());
        }
        let admin = self.is_admin_user(owner).await?;
        for &(limit, before, after) in grown {
            let ask = Ask { account: owner, admin, project, limit, before, after, creates: false };
            self.entitlements.check(&ask).await.map_err(AppError::Refused)?;
        }
        Ok(())
    }

    /// The limits of this account, and its admin flag.
    pub async fn limits(&self, user: &Id<User>) -> Result<(Limits, bool), AppError> {
        let admin = self.is_admin_user(user).await?;
        Ok((self.entitlements.limits(user, admin).await, admin))
    }

    pub async fn append_log(
        &self,
        who: impl Into<Actor>,
        project: &Id<Project>,
        expected_seq: u64,
        entries: &[SignedEntry],
        wraps: &[Wrap],
        records: &[Record],
    ) -> Result<Head, AppError> {
        self.append(who.into(), project, Some(expected_seq), entries, wraps, records, Vec::new()).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn append(
        &self,
        actor: Actor,
        project: &Id<Project>,
        expected_seq: Option<u64>,
        entries: &[SignedEntry],
        wraps: &[Wrap],
        records: &[Record],
        auth: Writes,
    ) -> Result<Head, AppError> {
        if entries.iter().any(|e| matches!(e.entry.body, EntryBody::MemberRekey { .. })) {
            return Err(AppError::Forbidden);
        }
        let change = Change { project, entries, wraps, records };
        let mut tries = 0;
        loop {
            tries += 1;
            let prepared = self.prepare(&actor, expected_seq, change, &[]).await?;
            let mut writes = auth.clone();
            writes.extend(self.member_notices(&actor, &prepared.after, entries).await?);
            let commit = prepared.commit(change);
            let batch = Batch { projects: &[commit], projects_seen: &prepared.seen, ..Batch::auth(writes) };
            match self.store.commit(batch).await {
                Err(StoreError::Conflict(Conflict::Projects)) if tries < PROJECT_TRIES && !prepared.seen.is_empty() => {
                }
                done => return done.map(|()| prepared.after.head()).map_err(Into::into),
            }
        }
    }

    /// A notice to each person that these entries add as a member.
    async fn member_notices(
        &self,
        actor: &Actor,
        after: &ProjectState,
        entries: &[SignedEntry],
    ) -> Result<Writes, AppError> {
        let added: Vec<(Id<User>, Role)> = entries
            .iter()
            .filter_map(|e| match &e.entry.body {
                EntryBody::MemberAdd { user_id, role, .. } => Some((*user_id, *role)),
                _ => None,
            })
            .collect();
        let Principal::User(by) = &actor.principal else { return Ok(Vec::new()) };
        if added.is_empty() {
            return Ok(Vec::new());
        }
        let by = self.store.profile(by).await?.map_or_default(|p| p.display_name);
        let (ctx, mut dice) = (self.ctx(None), self.dice());
        let mut writes = Vec::new();
        for (user, role) in added {
            let role = match role {
                Role::Owner => "owner",
                Role::Writer => "writer",
                Role::Reader => "reader",
            };
            let mail = Mail::Member { by: by.clone(), project: after.name().into(), role: role.into() };
            writes.extend(self.notice(&ctx, &mut dice, &user, Notice::Member, mail).await?);
        }
        Ok(writes)
    }

    pub(crate) async fn prepare(
        &self,
        actor: &Actor,
        expected_seq: Option<u64>,
        change: Change<'_>,
        rewrapped: &[(Id<Env>, u32)],
    ) -> Result<Prepared, AppError> {
        let who = &actor.principal;
        let Principal::User(user) = who else { return Err(AppError::Forbidden) };
        let Change { project, entries, wraps, records } = change;
        let loaded = self.load(project, who).await?;
        let head = loaded.state.head().seq;
        if expected_seq.is_some_and(|e| e != head) {
            return Err(AppError::Precondition(head));
        }
        if entries.is_empty() || entries.iter().any(|e| e.entry.author != *user) {
            return Err(AppError::Forbidden);
        }
        let keys = self.store.keys(&policy::pinned_fingerprints(loaded.entries.iter().chain(entries))).await?;
        let mut after = loaded.state.clone();
        after.extend(entries, keys.as_slice())?;
        let new_wraps = policy::split_rewraps(who, rewrapped, wraps)?;
        policy::check_wraps(&after, &self.stored_wraps(project, &after).await?, &new_wraps)?;
        policy::check_wrap_suites(&after, &keys, wraps, self.clock.now(), self.x25519_wraps_until)?;
        let mut latest = Vec::new();
        let rotated = policy::rotated_envs(&loaded.state, &after);
        for env in rotated.iter().copied() {
            latest.push(EnvRecords { env, latest: self.store.latest_records(project, &env).await? });
        }
        let author_fpr = policy::current_fingerprint(&after, who)
            .or_else(|| policy::current_fingerprint(&loaded.state, who))
            .ok_or(AppError::Forbidden)?;
        let author_keys = keys.iter().find(|k| k.fingerprint() == author_fpr).ok_or(AppError::Forbidden)?;
        policy::check_rotation_records(&after, user, author_keys, &latest, records)?;
        let mut seen = Vec::new();
        for owner in entitlements::new_owners(&loaded.state, &after) {
            seen.push(self.owns_one_more(&owner, project, false).await?);
        }
        seen.sort_unstable_by_key(|(u, _)| *u);
        let first = entitlements::first_owner(loaded.entries.iter().chain(entries), &after).unwrap_or(*user);
        self.entitled(&first, project, &entitlements::grown(Some(&loaded.state), &after)).await?;
        let access = policy::access_changes(Some(&loaded.state), &after);
        let dropped = if policy::ends_entitlement(entries) {
            let all: Vec<SignedEntry> = loaded.entries.iter().chain(entries).cloned().collect();
            policy::unentitled(&all, &after, &self.stored_slots(project).await?)
        } else {
            Vec::new()
        };
        let audit = actor.changed(self.clock.now(), project, entries);
        Ok(Prepared { head, after, access, rotated, dropped, audit, seen })
    }

    pub async fn write_records(
        &self,
        who: impl Into<Actor>,
        project: &Id<Project>,
        env: &Id<Env>,
        records: &[Record],
    ) -> Result<(), AppError> {
        let actor = who.into();
        let who = &actor.principal;
        let loaded = self.load(project, who).await?;
        if !policy::can_write(&loaded.state, who, env) {
            return Err(AppError::Forbidden);
        }
        let fpr = policy::current_fingerprint(&loaded.state, who).ok_or(AppError::Forbidden)?;
        let keys = self.store.keys(&[fpr]).await?;
        let writer_keys = keys.iter().find(|k| k.fingerprint() == fpr).ok_or(AppError::Forbidden)?;
        let writer = who.as_writer();
        for (i, record) in records.iter().enumerate() {
            let repeated =
                records.get(..i).is_some_and(|b| b.iter().any(|r| r.body.secret_id == record.body.secret_id));
            if repeated || record.body.writer != writer {
                return Err(AppError::Forbidden);
            }
            policy::verify_record(&loaded.state, project, env, writer_keys, record)?;
            let latest = self.store.latest_record(project, env, &record.body.secret_id).await?;
            policy::check_successor_or_conflict(latest.as_ref(), record)?;
        }
        if records.is_empty() {
            return Ok(());
        }
        let audit = actor.wrote(self.clock.now(), project, records);
        let commit = Commit { records, audit: &audit, ..Commit::new(project, loaded.state.head().seq) };
        Ok(self.store.commit(Batch { projects: &[commit], ..Batch::default() }).await?)
    }

    pub async fn project_keys(&self, who: &Principal, project: &Id<Project>) -> Result<Vec<PublicKeys>, AppError> {
        let loaded = self.load(project, who).await?;
        Ok(self.store.keys(&policy::pinned_fingerprints(&loaded.entries)).await?)
    }

    pub async fn log(
        &self,
        who: &Principal,
        project: &Id<Project>,
        after_seq: u64,
    ) -> Result<Vec<SignedEntry>, AppError> {
        let mut loaded = self.load(project, who).await?;
        loaded.entries.retain(|e| e.entry.seq > after_seq);
        Ok(loaded.entries)
    }

    pub async fn wraps(
        &self,
        who: &Principal,
        project: &Id<Project>,
        env: Option<&Id<Env>>,
    ) -> Result<Vec<Wrap>, AppError> {
        let loaded = self.load(project, who).await?;
        if env.is_some_and(|e| !policy::can_read(&loaded.state, who, e)) {
            return Err(AppError::NotFound);
        }
        Ok(self.store.wraps(project, who, env).await?)
    }

    /// The `x25519` wraps that an owner may seal again with `xwing`: of current recipients, in live environments.
    pub async fn rewrap_slots(&self, who: &Principal, project: &Id<Project>) -> Result<Vec<WrapSlot>, AppError> {
        let loaded = self.load(project, who).await?;
        if !is_owner(&loaded.state, who) {
            return Err(AppError::Forbidden);
        }
        Ok(policy::rewrappable(&loaded.state, &self.store.wrap_slots(project, Suite::X25519).await?))
    }

    /// Replaces `x25519` wraps with `xwing` wraps that an owner sealed again, for the same environment, epoch and
    /// recipient. The log does not change.
    pub async fn rewrap(
        &self,
        who: impl Into<Actor>,
        project: &Id<Project>,
        expected_seq: u64,
        wraps: &[Wrap],
    ) -> Result<(), AppError> {
        let actor = who.into();
        let who = &actor.principal;
        let loaded = self.load(project, who).await?;
        let head = loaded.state.head().seq;
        if expected_seq != head {
            return Err(AppError::Precondition(head));
        }
        if !is_owner(&loaded.state, who) {
            return Err(AppError::Forbidden);
        }
        let rewrappable = policy::rewrappable(&loaded.state, &self.store.wrap_slots(project, Suite::X25519).await?);
        let own: Vec<WrapSlot> = self.store.wraps(project, who, None).await?.iter().map(Wrap::slot).collect();
        let mut fprs = Vec::new();
        for w in wraps {
            fprs.extend(policy::current_fingerprint(&loaded.state, &w.recipient));
        }
        fprs.sort_unstable_by_key(|f| *f.as_bytes());
        fprs.dedup();
        let keys = self.store.keys(&fprs).await?;
        let has_xwing = |p: &Principal| {
            policy::current_fingerprint(&loaded.state, p)
                .is_some_and(|f| keys.iter().any(|k| k.fingerprint() == f && k.xwing.is_some()))
        };
        policy::check_rewraps(&rewrappable, &own, has_xwing, wraps)?;
        let audit = actor.rewrapped(self.clock.now(), project, wraps);
        let commit = Commit { replaced: wraps, audit: &audit, ..Commit::new(project, head) };
        Ok(self.store.commit(Batch { projects: &[commit], ..Batch::default() }).await?)
    }

    async fn readable(&self, who: &Principal, project: &Id<Project>, env: &Id<Env>) -> Result<(), AppError> {
        let loaded = self.load(project, who).await?;
        if policy::can_read(&loaded.state, who, env) { Ok(()) } else { Err(AppError::NotFound) }
    }

    pub async fn latest_records(
        &self,
        who: impl Into<Actor>,
        project: &Id<Project>,
        env: &Id<Env>,
    ) -> Result<Vec<Record>, AppError> {
        let actor = who.into();
        self.readable(&actor.principal, project, env).await?;
        self.record_read(&actor, project, env, None)?;
        Ok(self.store.latest_records(project, env).await?)
    }

    pub async fn latest_record(
        &self,
        who: impl Into<Actor>,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> Result<Record, AppError> {
        let actor = who.into();
        self.readable(&actor.principal, project, env).await?;
        let record = self.store.latest_record(project, env, secret).await?.ok_or(AppError::NotFound)?;
        self.record_read(&actor, project, env, Some(secret))?;
        Ok(record)
    }

    pub async fn record_by_name(
        &self,
        who: impl Into<Actor>,
        project: &Id<Project>,
        env: &Id<Env>,
        name_hmac: &[u8; HASH_LEN],
    ) -> Result<Record, AppError> {
        let actor = who.into();
        self.readable(&actor.principal, project, env).await?;
        let record = self.store.record_by_name(project, env, name_hmac).await?.ok_or(AppError::NotFound)?;
        self.record_read(&actor, project, env, Some(&record.body.secret_id))?;
        Ok(record)
    }

    pub async fn record_versions(
        &self,
        who: impl Into<Actor>,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> Result<Vec<Record>, AppError> {
        let actor = who.into();
        self.readable(&actor.principal, project, env).await?;
        let versions = self.store.record_versions(project, env, secret).await?;
        if versions.is_empty() {
            return Err(AppError::NotFound);
        }
        self.record_read(&actor, project, env, Some(secret))?;
        Ok(versions)
    }
}

fn is_owner(state: &ProjectState, who: &Principal) -> bool {
    matches!(who, Principal::User(u) if state.member(u).is_some_and(|m| m.role == Role::Owner))
}
