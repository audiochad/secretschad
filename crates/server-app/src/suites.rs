use auth_chad_core::Reader as _;
use auth_chad_core::row::Field as _;
use auth_chad_core::rows::{DeviceSuite, Envelope, RecoveryKey};
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Id, Project};
use secrets_core::keys::PublicKeys;
use secrets_core::log::{EnvStatus, ProjectState, replay};
use secrets_core::wrap::Suite;

use crate::app::App;
use crate::error::AppError;
use crate::policy;
use crate::ports::{Batch, Commit, KeyStore as _, Ports, ProjectStore as _, StoreError, WrapSlot};

/// How far the instance moved to the post-quantum formats: counts only, no name and no ID (`admin suites`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SuiteStatus {
    /// User devices that are not revoked, by the suite of their device envelope.
    pub envelopes_xwing: usize,
    pub envelopes_x25519: usize,
    /// User devices that are not revoked and have no device envelope.
    pub devices_without_envelope: usize,
    /// Recovery key verifiers of ML-DSA-65 and Ed25519.
    pub recovery_composite: usize,
    /// Recovery key verifiers of Ed25519 only.
    pub recovery_ed25519_only: usize,
    /// Wraps of current recipients, by suite.
    pub wraps_xwing: usize,
    pub wraps_x25519: usize,
    /// The `x25519` wraps that `secrets-chad rewrap` can replace now: in a live environment, for a recipient whose key
    /// set has an X-Wing key.
    pub wraps_x25519_rewrappable: usize,
    /// Key sets of current recipients (members and machines) without an X-Wing key.
    pub key_sets_without_xwing: usize,
    /// Projects whose log does not verify. Their wraps are not counted.
    pub projects_unverified: usize,
}

/// A project's state from its verified log, with the key sets that the log names.
struct Verified {
    state: ProjectState,
    keys: Vec<PublicKeys>,
    slots: Vec<(WrapSlot, Suite)>,
}

impl<P: Ports> App<P> {
    /// The verified state of a project and its stored wrap slots. `None`: the log is empty or does not verify.
    async fn verified(&self, project: &Id<Project>) -> Result<Option<Verified>, AppError> {
        let entries = self.store.log_entries(project).await?;
        if entries.is_empty() {
            return Ok(None);
        }
        let keys = self.store.keys(&policy::pinned_fingerprints(&entries)).await?;
        let Ok(state) = replay(&entries, keys.as_slice()) else { return Ok(None) };
        let mut slots = Vec::new();
        for suite in [Suite::X25519, Suite::XWing] {
            slots.extend(self.store.wrap_slots(project, suite).await?.into_iter().map(|s| (s, suite)));
        }
        Ok(Some(Verified { state, keys, slots }))
    }

    /// Deletes the wraps of past recipients: members who were removed and machines whose grant ended, before the
    /// server deleted them with the removal. Each project's set comes from its verified log, and the commit holds the
    /// log head that it read, so a wrap of a current recipient never goes. A project whose log changed in between,
    /// or does not verify, keeps its wraps until the next start. Returns how many wraps went.
    pub async fn forget_past_wraps(&self) -> Result<usize, AppError> {
        let mut forgotten = 0;
        for project in self.store.projects().await? {
            let Some(v) = self.verified(&project).await? else { continue };
            let slots: Vec<WrapSlot> = v.slots.iter().map(|(s, _)| *s).collect();
            let past = policy::past_recipients(&v.state, &slots);
            if past.is_empty() {
                continue;
            }
            let count = slots.iter().filter(|s| past.binary_search(&(s.env, s.recipient)).is_ok()).count();
            let commit = Commit { dropped: &past, ..Commit::new(&project, v.state.head().seq) };
            match self.store.commit(Batch { projects: &[commit], ..Batch::default() }).await {
                Ok(()) => forgotten += count,
                Err(StoreError::Conflict(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(forgotten)
    }

    /// The counts of `admin suites`.
    pub async fn suite_status(&self) -> Result<SuiteStatus, AppError> {
        let mut status = SuiteStatus::default();
        for account in self.all_accounts().await? {
            let user = account.row.id;
            for device in self.live_user_devices(user).await? {
                let key = [user.store(), Envelope::device_kid(device.row.id).store()];
                match self.store.get::<Envelope>(&key).await?.map(|e| DeviceSuite::or_old(e.row.suite)) {
                    Some(DeviceSuite::XWing) => status.envelopes_xwing += 1,
                    Some(DeviceSuite::X25519) => status.envelopes_x25519 += 1,
                    None => status.devices_without_envelope += 1,
                }
            }
            match self.store.get::<RecoveryKey>(&[user.store()]).await? {
                Some(k) if k.row.mldsa.is_some() => status.recovery_composite += 1,
                Some(_) => status.recovery_ed25519_only += 1,
                None => {}
            }
        }
        let mut without_xwing: Vec<Fingerprint> = Vec::new();
        for project in self.store.projects().await? {
            let Some(v) = self.verified(&project).await? else {
                status.projects_unverified += 1;
                continue;
            };
            let state = &v.state;
            for (slot, suite) in &v.slots {
                if !policy::recipients(state, &slot.env).any(|r| r == slot.recipient) {
                    continue;
                }
                let live = state.env(&slot.env).is_some_and(|e| e.status != EnvStatus::Deleted);
                match suite {
                    Suite::XWing => status.wraps_xwing += 1,
                    Suite::X25519 => {
                        status.wraps_x25519 += 1;
                        if live && policy::has_xwing(state, &v.keys, &slot.recipient) {
                            status.wraps_x25519_rewrappable += 1;
                        }
                    }
                }
            }
            let current = state.members().iter().map(|m| m.fpr).chain(state.grants().iter().map(|g| g.fpr));
            for fpr in current {
                if !v.keys.iter().any(|k| k.fingerprint() == fpr && k.xwing.is_some()) {
                    without_xwing.push(fpr);
                }
            }
        }
        without_xwing.sort_unstable_by_key(|f| *f.as_bytes());
        without_xwing.dedup();
        status.key_sets_without_xwing = without_xwing.len();
        Ok(status)
    }
}
