use auth_chad_core::encoding::b64;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Device, RecoveryKey, Session, Token, User as Account};
use auth_chad_core::{Authenticated, Code, Reader, SessionId, Stored, Write, Writes};
use auth_chad_e2ee::{self as e2ee, Envelope};
use auth_chad_passkey::{self as passkey, Assertion, RequestOptions};
use auth_chad_signup::Created;
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Id, Project, User};
use secrets_core::keys::{PublicKeys, Purpose, Signature};
use secrets_core::log::{EntryBody, SignedEntry};
use secrets_core::record::Record;
use serde::Serialize;

use crate::app::{App, Change};
use crate::auth::{Caller, from_user, user_id};
use crate::error::AppError;
use crate::identity::{makes_admin, signup_address};
use crate::policy;
use crate::ports::{Batch, Commit, Conflict, KeyStore, Ports, Principal, Profile, ProfileStore, ProjectStore, Wrap};

const REPLACE_IDENTITY: &str = "replace_identity";

#[derive(Serialize)]
struct IdentityProofBody<'a> {
    challenge: &'a str,
    user_id: Id<User>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UserRecord {
    pub id: Id<User>,
    pub profile: Profile,
    pub disabled: bool,
    /// When the account was created, in Unix seconds.
    pub created: u64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProjectRekey {
    pub project: Id<Project>,
    pub entries: Vec<SignedEntry>,
    pub wraps: Vec<Wrap>,
    pub records: Vec<Record>,
}

#[derive(Clone, Debug)]
pub struct NewIdentity<'a> {
    pub keys: PublicKeys,
    pub signature: [u8; 64],
    pub envelope: Envelope,
    pub recovery: Envelope,
    /// The new recovery key's verifier: the composite of ML-DSA-65 and Ed25519, or Ed25519 only from an older client.
    pub recovery_verifier: auth_chad_recovery::Verifier,
    pub projects: &'a [ProjectRekey],
}

/// A handle of an account from before addresses. It is accepted only to find such an account.
pub fn valid_handle(handle: &str) -> bool {
    (3..=32).contains(&handle.len())
        && handle.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn valid_display_name(name: &str) -> bool {
    !name.trim().is_empty() && name.chars().count() <= 64 && !name.chars().any(char::is_control)
}

/// The names of a signup, a passkey or a recovery. At a signup, the identifier is the address of the invite: an invite
/// from before addresses names none and is refused here, before the passkey step. A passkey and a recovery name the
/// account by its address, or by its old handle while it has none.
pub fn valid_names(identifier: Option<&str>, display_name: &str) -> bool {
    identifier.is_some_and(|i| crate::email::parse(i).is_some() || valid_handle(i)) && valid_display_name(display_name)
}

/// The new identity key signs the challenge of the replacement.
fn check_identity(
    keys: &PublicKeys,
    challenge: &[u8; 32],
    user: Id<User>,
    signature: [u8; 64],
) -> Result<(), AppError> {
    let challenge = b64(challenge);
    let body = IdentityProofBody { challenge: &challenge, user_id: user };
    Ok(keys.sig.verify(Purpose::IdentityProof, &body, &Signature(signature))?)
}

impl<P: Ports> App<P> {
    pub(crate) async fn record(&self, account: Account) -> Result<UserRecord, AppError> {
        let id = from_user(account.id);
        let profile = self.store.profile(&id).await?.ok_or(AppError::Backend)?;
        Ok(UserRecord { id, profile, disabled: account.disabled, created: account.created.0 })
    }

    async fn account(&self, id: &Id<User>) -> Result<Option<Account>, AppError> {
        Ok(self.store.get::<Account>(&[user_id(id).store()]).await?.map(|s| s.row))
    }

    pub(crate) async fn identity(&self, user: &UserRecord) -> Result<PublicKeys, AppError> {
        self.store.keys(&[user.profile.fpr]).await?.into_iter().next().ok_or(AppError::NotFound)
    }

    /// Admins create, list and cancel invites.
    pub async fn is_admin(&self, who: &Authenticated) -> bool {
        let Ok(user) = who.in_person() else { return false };
        matches!(self.store.profile(&from_user(user)).await, Ok(Some(p)) if p.admin)
    }

    /// Stores a new account's profile in the commit of its signup. The address and the admin flag come from the
    /// invite; an invite without an address creates nothing.
    pub async fn commit_signup(&self, created: &Created, keys: &PublicKeys, writes: Writes) -> Result<(), AppError> {
        let data = created.invite.as_ref().map(|i| i.data.as_str());
        let address =
            signup_address(created.user.identifier.as_deref(), data).ok_or(AppError::Auth(Code::InvalidRequest))?;
        let profile = Profile {
            user: from_user(created.user.id),
            display_name: created.display_name.clone(),
            fpr: keys.fingerprint(),
            admin: data.is_some_and(makes_admin),
            email: Some(address.display),
        };
        self.store.put_keys(keys).await?;
        Ok(self.store.commit(Batch { new_profile: Some(&profile), ..Batch::auth(writes) }).await?)
    }

    pub async fn project_people(&self, caller: &Caller, project: &Id<Project>) -> Result<Vec<UserRecord>, AppError> {
        caller.user()?;
        let loaded = self.load(project, &caller.principal()).await?;
        let mut out = Vec::new();
        for id in policy::people(&loaded.entries) {
            if let Some(account) = self.account(&id).await? {
                out.push(self.record(account).await?);
            }
        }
        Ok(out)
    }

    /// Adds the X-Wing key of the caller's own key set: the identity key of a user, or the key of a machine. The key
    /// set must have the caller's fingerprint and a valid binding (checked when it was parsed). A stored X-Wing key
    /// stays.
    pub async fn add_xwing_key(&self, caller: &Caller, keys: &PublicKeys) -> Result<(), AppError> {
        if keys.xwing.is_none() {
            return Err(AppError::Invalid(secrets_core::Error::InvalidKey));
        }
        if keys.fingerprint() != self.own_fingerprint(caller).await? {
            return Err(AppError::Forbidden);
        }
        Ok(self.store.put_keys(keys).await?)
    }

    /// Whether the server has the X-Wing key of the caller's own key set, so that a client knows when to send it.
    pub async fn has_xwing_key(&self, caller: &Caller) -> Result<bool, AppError> {
        let own = self.own_fingerprint(caller).await?;
        Ok(self.store.keys(&[own]).await?.iter().any(|k| k.xwing.is_some()))
    }

    /// The identity key of a user, or the device key of a machine.
    async fn own_fingerprint(&self, caller: &Caller) -> Result<Fingerprint, AppError> {
        Ok(match caller.principal() {
            Principal::User(_) => self.me(caller).await?.profile.fpr,
            Principal::Device(d) => {
                let row = self.device_row(&d).await?.ok_or(AppError::NotFound)?;
                crate::devices::device_keys(&row.public_key, &row.data).ok_or(AppError::Backend)?.fingerprint()
            }
        })
    }

    pub async fn me(&self, caller: &Caller) -> Result<UserRecord, AppError> {
        let account = self.account(&caller.user()?).await?.ok_or(AppError::NotFound)?;
        self.record(account).await
    }

    /// Refused while the account is on hold after a recovery: a thief would take the recovery key, and the owner could
    /// not undo the recovery.
    async fn not_on_hold(&self, user: &Id<User>) -> Result<Stored<Account>, AppError> {
        let owner = self.store.get::<Account>(&[user_id(user).store()]).await?.ok_or(AppError::NotFound)?;
        let now = self.ctx(None).now;
        if owner.row.hold_until.is_some_and(|until| now < until) {
            return Err(AppError::Auth(Code::OnHold));
        }
        Ok(owner)
    }

    pub async fn replace_identity_start(&self, caller: &Caller) -> Result<RequestOptions, AppError> {
        caller.who().session().ok_or(AppError::Forbidden)?;
        self.not_on_hold(&caller.user()?).await?;
        let ip = caller.address();
        let ctx = self.ctx_of(caller, ip.as_deref());
        Ok(passkey::step_up_start(&ctx, &mut self.dice(), caller.who(), REPLACE_IDENTITY)?)
    }

    /// Writes that leave one session, one passkey and no device.
    async fn only_this(
        &self,
        user: auth_chad_core::UserId,
        keep: SessionId,
        credential: &[u8],
    ) -> Result<Writes, AppError> {
        let mut writes = Vec::new();
        for s in self.store.find_by::<Session>("user", user.store()).await? {
            if s.row.id != keep {
                writes.push(Write::delete_where::<Token>("session", s.row.id.store()));
                writes.push(s.delete());
            }
        }
        for p in passkey::list(&self.store, user).await? {
            if p.row.id != credential {
                writes.push(p.delete());
            }
        }
        for d in self.store.find_by::<Device>("user", user.store()).await? {
            let mine = d.row.kind == auth_chad_core::rows::DeviceKind::User;
            if mine && !d.row.revoked {
                writes.push(Write::delete_where::<Token>("device", d.row.id.store()));
                writes.push(d.replace(Device { revoked: true, ..d.row.clone() }));
            }
        }
        Ok(writes)
    }

    /// The write of a new recovery key, in the commit that seals the identity key for it. authchad's rules: both keys
    /// valid, Ed25519 only until the end date of the configuration, and a composite verifier is never replaced by one
    /// of Ed25519 only.
    async fn new_recovery_key(
        &self,
        user: auth_chad_core::UserId,
        verifier: &auth_chad_recovery::Verifier,
    ) -> Result<Write, AppError> {
        let ctx = self.ctx(None);
        auth_chad_recovery::first_key(&ctx, user, verifier).map_err(|_| AppError::Auth(Code::InvalidRequest))?;
        let stored = self.store.get::<RecoveryKey>(&[user.store()]).await?;
        if verifier.mldsa.is_none() && stored.as_ref().is_some_and(|s| s.row.mldsa.is_some()) {
            return Err(AppError::Auth(Code::InvalidRequest));
        }
        let mldsa = verifier.mldsa.clone();
        let row = RecoveryKey { user, verifier: verifier.ed25519, created: ctx.now, mldsa, mldsa_added: None };
        Ok(stored.map_or_else(|| Write::insert(row.clone()), |s| s.replace(row.clone())))
    }

    pub async fn replace_identity(
        &self,
        caller: &Caller,
        ceremony: &str,
        assertion: &Assertion,
        new: NewIdentity<'_>,
    ) -> Result<(), AppError> {
        let ip = caller.address();
        let user = caller.user()?;
        let keep = caller.who().session().ok_or(AppError::Forbidden)?;
        let (ctx, who) = (self.ctx_of(caller, ip.as_deref()), caller.who());
        let owner = self.not_on_hold(&user).await?;
        let mut dice = self.dice();
        let challenge = passkey::step_up_challenge(&ctx, ceremony)?;
        let store = crate::ports::AuthStore(self.store.clone());
        let proved =
            passkey::step_up_finish(&ctx, &store, &mut dice, who, REPLACE_IDENTITY, ceremony, assertion).await?;
        let record = self.me(caller).await?;
        let fpr = new.keys.fingerprint();
        if record.profile.fpr == fpr {
            return Err(AppError::Invalid(secrets_core::Error::InvalidKey));
        }
        check_identity(&new.keys, &challenge, user, new.signature)?;
        let id = user_id(&user);
        let recovery = self.new_recovery_key(id, &new.recovery_verifier).await?;
        let principal = Principal::User(user);
        let mut expected = self.store.projects_for(&principal).await?;
        let mut given: Vec<Id<Project>> = new.projects.iter().map(|p| p.project).collect();
        expected.sort_unstable();
        given.sort_unstable();
        if expected != given {
            return Err(AppError::Conflict(Conflict::Projects));
        }
        self.store.put_keys(&new.keys).await?;
        let mut prepared = Vec::with_capacity(new.projects.len());
        for p in new.projects {
            let rekeys = matches!(p.entries.first().map(|e| &e.entry.body), Some(EntryBody::MemberRekey { user_id, identity_fpr, .. }) if *user_id == user && *identity_fpr == fpr);
            let rest = p.entries.iter().skip(1).all(|e| matches!(e.entry.body, EntryBody::Rotate { .. }));
            if !rekeys || !rest {
                return Err(AppError::Invalid(secrets_core::Error::Integrity));
            }
            let stored = self.store.wraps(&p.project, &principal, None).await?;
            let slots: Vec<_> = stored.iter().map(|w| (w.env, w.epoch)).collect();
            let change = Change { project: &p.project, entries: &p.entries, wraps: &p.wraps, records: &p.records };
            prepared.push((self.prepare(&caller.into(), None, change, &slots).await?, change));
        }
        let commits: Vec<Commit<'_>> =
            prepared.iter().map(|(p, change)| Commit { rewrapped: Some(principal), ..p.commit(*change) }).collect();
        let credential = proved.out.credential();
        let mut auth = proved.writes.clone();
        // `only_this` reads lists: a login or a new credential at the same moment needs this version of the user. The
        // step-up requires the same version, so this write comes after it.
        auth.push(owner.touch());
        auth.push(recovery);
        auth.extend(self.only_this(id, keep, credential).await?);
        auth.extend(e2ee::replace_identity(&ctx, id, credential, &new.envelope, &new.recovery));
        let after = self.ctx_of(caller, ip.as_deref());
        auth.push(Write::insert(after.event(&mut dice, Some(id), "identity_replace")));
        let batch = Batch { projects: &commits, new_fingerprint: Some((&user, &fpr)), ..Batch::auth(auth) };
        Ok(self.store.commit(batch).await?)
    }

    pub(crate) async fn device_row(&self, id: &Id<secrets_core::id::Device>) -> Result<Option<Device>, AppError> {
        let key = auth_chad_core::DeviceId(*id.as_bytes());
        Ok(self.store.get::<Device>(&[key.store()]).await?.map(|d| d.row))
    }
}
