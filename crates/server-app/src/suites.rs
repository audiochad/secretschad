use auth_chad_core::Reader as _;
use auth_chad_core::row::Field as _;
use auth_chad_core::rows::{DeviceSuite, Envelope, RecoveryKey};
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Id, Project};
use secrets_core::keys::PublicKeys;
use secrets_core::log::{ProjectState, SignedEntry, replay};
use secrets_core::wrap::Suite;

use crate::app::App;
use crate::error::AppError;
use crate::policy;
use crate::ports::{Batch, Commit, KeyStore as _, Ports, ProjectStore as _, WrapSlot};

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
    /// Wraps that the verified log gives now (current recipients, live environments), by suite.
    pub wraps_xwing: usize,
    pub wraps_x25519: usize,
    /// Of those, the `x25519` wraps that `secrets-chad rewrap` can replace now: the recipient's key set has an X-Wing
    /// key.
    pub wraps_x25519_rewrappable: usize,
    /// Key sets of current recipients (members and machines) without an X-Wing key.
    pub key_sets_without_xwing: usize,
    /// Projects whose log does not verify. Their wraps are not counted.
    pub projects_unverified: usize,
}

/// What a cleanup of wraps that serve no one did, or would do: counts only.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Forgotten {
    /// Wraps deleted (or, in a dry run, to delete).
    pub wraps: usize,
    /// Projects that had such wraps.
    pub projects: usize,
    /// Projects left as they are: the log does not verify, it changed during the cleanup, or the store failed.
    pub skipped: usize,
}

/// A project's state from its verified log, with the key sets that the log names and its stored wrap slots.
struct Verified {
    entries: Vec<SignedEntry>,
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
        Ok(Some(Verified { entries, state, keys, slots }))
    }

    /// Deletes the wraps that serve no one: of slots that a removal ended (a past member or machine, or an earlier
    /// membership of a member added again) and of deleted environments, which an older server kept. Each project's
    /// set comes from its verified log, and the commit holds the log head that it read, so a wrap that the log gives
    /// now never goes. A project whose log changed in between, or does not verify, is skipped until the next run.
    /// `apply` false: a dry run that counts and deletes nothing.
    pub async fn forget_past_wraps(&self, apply: bool) -> Result<Forgotten, AppError> {
        let mut done = Forgotten::default();
        for project in self.store.projects().await? {
            match self.forget_in(&project, apply).await {
                Ok(0) => {}
                Ok(wraps) => {
                    done.wraps += wraps;
                    done.projects += 1;
                }
                Err(_) => done.skipped += 1,
            }
        }
        Ok(done)
    }

    /// The cleanup of one project: how many wraps went, or would go. An error (a log that does not verify, a log that
    /// changed in between, a failed read or write) leaves the project as it is.
    async fn forget_in(&self, project: &Id<Project>, apply: bool) -> Result<usize, AppError> {
        let v = self.verified(project).await?.ok_or(AppError::Invalid(secrets_core::Error::Integrity))?;
        let slots: Vec<WrapSlot> = v.slots.iter().map(|(s, _)| *s).collect();
        let dropped = policy::unentitled(&v.entries, &v.state, &slots);
        if apply && !dropped.is_empty() {
            let commit = Commit { dropped: &dropped, ..Commit::new(project, v.state.head().seq) };
            self.store.commit(Batch { projects: &[commit], ..Batch::default() }).await?;
        }
        Ok(dropped.len())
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
            let slots: Vec<WrapSlot> = v.slots.iter().map(|(s, _)| *s).collect();
            let unentitled = policy::unentitled(&v.entries, state, &slots);
            for (slot, suite) in &v.slots {
                if unentitled.binary_search(slot).is_ok() {
                    continue;
                }
                match suite {
                    Suite::XWing => status.wraps_xwing += 1,
                    Suite::X25519 => {
                        status.wraps_x25519 += 1;
                        if policy::has_xwing(state, &v.keys, &slot.recipient) {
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
