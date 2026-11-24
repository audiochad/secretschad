use secrets_core::id::{Env, Id, Project, Secret};
use secrets_core::keys::PublicKeys;
use secrets_core::log::{Head, ProjectState, SignedEntry, replay};
use secrets_core::record::{HASH_LEN, Record};

use crate::error::AppError;
use crate::policy::{self, EnvRecords, StoredWraps};
use crate::ports::{Commit, Principal, Store, Wrap};

pub struct App<S> {
    store: S,
}

struct Loaded {
    entries: Vec<SignedEntry>,
    state: ProjectState,
}

impl<S: Store> App<S> {
    pub const fn new(store: S) -> Self {
        Self { store }
    }

    pub const fn store(&self) -> &S {
        &self.store
    }

    async fn load(&self, project: &Id<Project>, who: &Principal) -> Result<Loaded, AppError> {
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
        who: &Principal,
        entries: &[SignedEntry],
        wraps: &[Wrap],
    ) -> Result<Head, AppError> {
        let Principal::User(user) = who else { return Err(AppError::Forbidden) };
        if entries.iter().any(|e| e.entry.author != *user) {
            return Err(AppError::Forbidden);
        }
        let keys = self.store.keys(&policy::pinned_fingerprints(entries)).await?;
        let state = replay(entries, keys.as_slice())?;
        policy::check_wraps(&state, &[], wraps)?;
        let commit = Commit { project: state.project(), expected_seq: 0, entries, wraps, records: &[] };
        self.store.commit(commit).await?;
        Ok(state.head())
    }

    pub async fn append_log(
        &self,
        who: &Principal,
        project: &Id<Project>,
        expected_seq: u64,
        entries: &[SignedEntry],
        wraps: &[Wrap],
        records: &[Record],
    ) -> Result<Head, AppError> {
        let Principal::User(user) = who else { return Err(AppError::Forbidden) };
        let loaded = self.load(project, who).await?;
        if loaded.state.head().seq != expected_seq {
            return Err(AppError::Precondition(loaded.state.head().seq));
        }
        if entries.is_empty() || entries.iter().any(|e| e.entry.author != *user) {
            return Err(AppError::Forbidden);
        }
        let keys = self.store.keys(&policy::pinned_fingerprints(loaded.entries.iter().chain(entries))).await?;
        let mut after = loaded.state.clone();
        after.extend(entries, keys.as_slice())?;
        policy::check_wraps(&after, &self.stored_wraps(project, &after).await?, wraps)?;
        let mut latest = Vec::new();
        for env in policy::rotated_envs(&loaded.state, &after) {
            latest.push(EnvRecords { env, latest: self.store.latest_records(project, &env).await? });
        }
        let author_fpr = policy::current_fingerprint(&loaded.state, who).ok_or(AppError::Forbidden)?;
        let author_keys = keys.iter().find(|k| k.fingerprint() == author_fpr).ok_or(AppError::Forbidden)?;
        policy::check_rotation_records(&after, user, author_keys, &latest, records)?;
        let commit = Commit { project, expected_seq: loaded.state.head().seq, entries, wraps, records };
        self.store.commit(commit).await?;
        Ok(after.head())
    }

    pub async fn write_records(
        &self,
        who: &Principal,
        project: &Id<Project>,
        env: &Id<Env>,
        records: &[Record],
    ) -> Result<(), AppError> {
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
        let commit = Commit { project, expected_seq: loaded.state.head().seq, entries: &[], wraps: &[], records };
        Ok(self.store.commit(commit).await?)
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

    async fn readable(&self, who: &Principal, project: &Id<Project>, env: &Id<Env>) -> Result<(), AppError> {
        let loaded = self.load(project, who).await?;
        if policy::can_read(&loaded.state, who, env) { Ok(()) } else { Err(AppError::NotFound) }
    }

    pub async fn latest_records(
        &self,
        who: &Principal,
        project: &Id<Project>,
        env: &Id<Env>,
    ) -> Result<Vec<Record>, AppError> {
        self.readable(who, project, env).await?;
        Ok(self.store.latest_records(project, env).await?)
    }

    pub async fn latest_record(
        &self,
        who: &Principal,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> Result<Record, AppError> {
        self.readable(who, project, env).await?;
        self.store.latest_record(project, env, secret).await?.ok_or(AppError::NotFound)
    }

    pub async fn record_by_name(
        &self,
        who: &Principal,
        project: &Id<Project>,
        env: &Id<Env>,
        name_hmac: &[u8; HASH_LEN],
    ) -> Result<Record, AppError> {
        self.readable(who, project, env).await?;
        self.store.record_by_name(project, env, name_hmac).await?.ok_or(AppError::NotFound)
    }

    pub async fn record_versions(
        &self,
        who: &Principal,
        project: &Id<Project>,
        env: &Id<Env>,
        secret: &Id<Secret>,
    ) -> Result<Vec<Record>, AppError> {
        self.readable(who, project, env).await?;
        let versions = self.store.record_versions(project, env, secret).await?;
        if versions.is_empty() { Err(AppError::NotFound) } else { Ok(versions) }
    }
}
