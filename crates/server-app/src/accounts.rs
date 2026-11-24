use std::net::IpAddr;

use auth_chad_core::encoding::b64;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Device, Event, Invite, Passkey, Session, Token, User as Account};
use auth_chad_core::store::Query;
use auth_chad_core::{Code, Decision, Reader, Row, SessionId, Write, Writes, ceremony, token_hash};
use auth_chad_dpop::Proof;
use auth_chad_e2ee::{self as e2ee, Envelope};
use auth_chad_passkey::{self as passkey, Assertion, CreationOptions, Names, NewCredential, RequestOptions};
use auth_chad_session::{self as session, Bind, Opened};
use auth_chad_signup::{self as signup, NewInvite, Permission};
use secrets_core::id::{Id, Project, User};
use secrets_core::keys::{PublicKeys, Purpose, Signature};
use secrets_core::log::{EntryBody, SignedEntry};
use secrets_core::record::Record;
use serde::Serialize;

use crate::app::{App, Change};
use crate::auth::{Caller, device_id, from_user, user_id};
use crate::error::AppError;
use crate::policy;
use crate::ports::{Batch, Commit, Conflict, KeyStore, Ports, Principal, Profile, ProfileStore, ProjectStore, Wrap};

/// The data of an invite whose account gets the admin flag. Only the host makes one.
const ADMIN_INVITE: &str = "admin";
const REPLACE_IDENTITY: &str = "replace_identity";
const EVENTS_PAGE: u32 = 100;

#[derive(Serialize)]
struct IdentityProofBody<'a> {
    challenge: &'a str,
    user_id: Id<User>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UserRecord {
    pub id: Id<User>,
    pub handle: String,
    pub profile: Profile,
    pub disabled: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProjectRekey {
    pub project: Id<Project>,
    pub entries: Vec<SignedEntry>,
    pub wraps: Vec<Wrap>,
    pub records: Vec<Record>,
}

/// What a browser sends to finish a signup.
#[derive(Clone, Copy, Debug)]
pub struct NewAccount<'a> {
    pub credential: &'a NewCredential,
    pub envelope: &'a Envelope,
    pub keys: &'a PublicKeys,
    pub recovery: &'a Envelope,
}

#[derive(Clone, Copy, Debug)]
pub struct NewIdentity<'a> {
    pub keys: PublicKeys,
    pub signature: [u8; 64],
    pub envelope: Envelope,
    pub recovery: Envelope,
    pub projects: &'a [ProjectRekey],
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SessionGrant {
    pub opened: Opened,
    pub user: UserRecord,
    pub credential_id: Vec<u8>,
    pub envelope: Envelope,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RecoveryOptions {
    pub registration: CreationOptions,
    pub envelope: Envelope,
}

pub fn valid_handle(handle: &str) -> bool {
    (3..=32).contains(&handle.len())
        && handle.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn valid_display_name(name: &str) -> bool {
    !name.trim().is_empty() && name.chars().count() <= 64 && !name.chars().any(char::is_control)
}

const fn browser(proof: &Proof) -> Bind {
    Bind::Key { jkt: proof.jkt, native: false }
}

/// The identity key signs a challenge, to recover or to take its place.
fn check_identity(
    keys: &PublicKeys,
    purpose: Purpose,
    challenge: &[u8; 32],
    user: Id<User>,
    signature: [u8; 64],
) -> Result<(), AppError> {
    let challenge = b64(challenge);
    Ok(keys.sig.verify(purpose, &IdentityProofBody { challenge: &challenge, user_id: user }, &Signature(signature))?)
}

impl<P: Ports> App<P> {
    async fn settle<T>(&self, decision: Decision<T>) -> Result<T, AppError> {
        self.store.commit(Batch::auth(decision.writes)).await?;
        Ok(decision.out)
    }

    async fn record(&self, account: Account) -> Result<UserRecord, AppError> {
        let id = from_user(account.id);
        let profile = self.store.profile(&id).await?.ok_or(AppError::Backend)?;
        let handle = account.identifier.unwrap_or_default();
        Ok(UserRecord { id, handle, profile, disabled: account.disabled })
    }

    async fn account(&self, id: &Id<User>) -> Result<Option<Account>, AppError> {
        Ok(self.store.get::<Account>(&[user_id(id).store()]).await?.map(|s| s.row))
    }

    async fn find(&self, handle: &str) -> Result<UserRecord, AppError> {
        let found = self.store.find_by::<Account>("identifier", String::from(handle).store()).await?;
        let account = found.into_iter().next().map(|s| s.row).filter(|u| !u.disabled).ok_or(AppError::NotFound)?;
        self.record(account).await
    }

    async fn identity(&self, user: &UserRecord) -> Result<PublicKeys, AppError> {
        self.store.keys(&[user.profile.fpr]).await?.into_iter().next().ok_or(AppError::NotFound)
    }

    /// An invite from the host. Only this can make an admin.
    pub async fn host_invite(&self, admin: bool) -> Result<String, AppError> {
        let data = if admin { ADMIN_INVITE } else { "" };
        let made = signup::create_invite(&self.ctx(None), &mut self.dice(), None, None, data);
        Ok(self.settle(made).await?.token)
    }

    async fn check_admin(&self, caller: &Caller) -> Result<Id<User>, AppError> {
        let user = caller.user()?;
        let profile = self.store.profile(&user).await?.ok_or(AppError::Forbidden)?;
        if profile.admin { Ok(user) } else { Err(AppError::Forbidden) }
    }

    pub async fn create_invite(&self, caller: &Caller) -> Result<NewInvite, AppError> {
        let ip = caller.address();
        let user = self.check_admin(caller).await?;
        let made = signup::create_invite(
            &self.ctx_of(caller, ip.as_deref()),
            &mut self.dice(),
            Some(user_id(&user)),
            None,
            "",
        );
        self.settle(made).await
    }

    pub async fn invites(&self, caller: &Caller) -> Result<Vec<Invite>, AppError> {
        let ip = caller.address();
        self.check_admin(caller).await?;
        Ok(signup::invites(&self.ctx_of(caller, ip.as_deref()), &self.store).await?)
    }

    pub fn makes_admin(invite: &Invite) -> bool {
        invite.data == ADMIN_INVITE
    }

    pub async fn cancel_invite(&self, caller: &Caller, hash: &[u8; 32]) -> Result<(), AppError> {
        let ip = caller.address();
        let user = self.check_admin(caller).await?;
        let ctx = self.ctx_of(caller, ip.as_deref());
        let done = signup::cancel_invite(&ctx, &self.store, &mut self.dice(), user_id(&user), *hash).await?;
        self.settle(done).await
    }

    pub async fn check_invite(&self, token: &str) -> Result<(), AppError> {
        signup::invite(&self.ctx(None), &self.store, token_hash(token)).await?;
        Ok(())
    }

    pub async fn signup_start(
        &self,
        invite: &str,
        handle: &str,
        display_name: &str,
    ) -> Result<CreationOptions, AppError> {
        if !valid_handle(handle) || !valid_display_name(display_name) {
            return Err(AppError::Invalid(secrets_core::Error::InvalidName));
        }
        let names = Names { user_name: handle, display_name };
        let permission = Permission::Invite(invite);
        let ctx = self.ctx(None);
        Ok(signup::start(&ctx, &self.store, &mut self.dice(), permission, Some(handle), names).await?)
    }

    pub async fn signup_finish(
        &self,
        ceremony: &str,
        new: NewAccount<'_>,
        proof: &Proof,
        ip: Option<IpAddr>,
    ) -> Result<SessionGrant, AppError> {
        let NewAccount { credential, envelope, keys, recovery } = new;
        let ip = ip.map(|i| i.to_string());
        let ctx = self.ctx(ip.as_deref());
        let made = signup::finish(&ctx, &self.store, &mut self.dice(), ceremony, credential).await?;
        let created = made.out;
        let id = created.user.id;
        let opened = session::open(&ctx, &self.store, &mut self.dice(), &created.proved, browser(proof)).await?;
        let mut auth = made.writes;
        auth.extend(opened.writes);
        auth.push(e2ee::attach_passkey(&ctx, id, created.proved.credential(), envelope));
        auth.push(e2ee::attach_recovery(&ctx, id, recovery));
        let profile = Profile {
            user: from_user(id),
            display_name: created.display_name,
            fpr: keys.fingerprint(),
            admin: created.invite.as_ref().is_some_and(Self::makes_admin),
        };
        self.store.put_keys(keys).await?;
        self.store.commit(Batch { new_profile: Some(&profile), ..Batch::auth(auth) }).await?;
        let handle = created.user.identifier.unwrap_or_default();
        let user = UserRecord { id: from_user(id), handle, profile, disabled: false };
        let credential_id = created.proved.credential().to_vec();
        Ok(SessionGrant { opened: opened.out, user, credential_id, envelope: *envelope })
    }

    pub fn login_start(&self) -> Result<RequestOptions, AppError> {
        Ok(passkey::login_start(&self.ctx(None), &mut self.dice())?)
    }

    pub async fn login_finish(
        &self,
        ceremony: &str,
        assertion: &Assertion,
        proof: &Proof,
        ip: Option<IpAddr>,
    ) -> Result<SessionGrant, AppError> {
        let ip = ip.map(|i| i.to_string());
        let ctx = self.ctx(ip.as_deref());
        let proved = passkey::login_finish(&ctx, &self.store, &mut self.dice(), ceremony, assertion).await?;
        let opened = session::open(&ctx, &self.store, &mut self.dice(), &proved.out, browser(proof)).await?;
        let (id, credential_id) = (proved.out.user(), proved.out.credential().to_vec());
        let envelope = e2ee::envelope(&self.store, id, &e2ee::passkey_kid(&credential_id)).await?;
        let account = self.account(&from_user(id)).await?.ok_or(AppError::Forbidden)?;
        let user = self.record(account).await?;
        let opened = self.settle(opened.and(proved.writes)).await?;
        Ok(SessionGrant { opened, user, credential_id, envelope })
    }

    pub fn step_up_start(&self, caller: &Caller, action: &str) -> Result<RequestOptions, AppError> {
        let ip = caller.address();
        Ok(passkey::step_up_start(&self.ctx_of(caller, ip.as_deref()), &mut self.dice(), &caller.who, action)?)
    }

    pub async fn step_up_finish(
        &self,
        caller: &Caller,
        action: &str,
        ceremony: &str,
        assertion: &Assertion,
    ) -> Result<(), AppError> {
        let ip = caller.address();
        let (ctx, who) = (self.ctx_of(caller, ip.as_deref()), &caller.who);
        let mut dice = self.dice();
        let proved = passkey::step_up_finish(&ctx, &self.store, &mut dice, who, action, ceremony, assertion).await?;
        let up = session::step_up(&ctx, &self.store, &mut dice, who, &proved.out).await?;
        self.settle(up.and(proved.writes)).await.map(|_| ())
    }

    pub async fn renew_session(&self, token: &str, proof: &Proof) -> Result<Opened, AppError> {
        let next = session::renew(&self.ctx(None), &self.store, &mut self.dice(), token, proof).await?;
        self.settle(next).await
    }

    pub async fn logout(&self, caller: &Caller) -> Result<(), AppError> {
        let ip = caller.address();
        let id = caller.who.session().ok_or(AppError::Forbidden)?;
        let done = session::logout(&self.ctx_of(caller, ip.as_deref()), &self.store, &mut self.dice(), &caller.who, id)
            .await?;
        self.settle(done).await
    }

    pub async fn recovery_start(&self, handle: &str) -> Result<RecoveryOptions, AppError> {
        let user = self.find(handle).await?;
        let id = user_id(&user.id);
        let envelope = e2ee::envelope(&self.store, id, e2ee::RECOVERY_KID).await?;
        let started = ceremony::start(&self.ctx(None), &mut self.dice(), "identity_recovery", id)?;
        let names = Names { user_name: &user.handle, display_name: &user.profile.display_name };
        let registration = passkey::creation_options(&self.ctx(None), started, id, names, &[]);
        Ok(RecoveryOptions { registration, envelope })
    }

    pub async fn recovery_finish(
        &self,
        ceremony: &str,
        signature: &[u8; 64],
        credential: &NewCredential,
        envelope: &Envelope,
        proof: &Proof,
        ip: Option<IpAddr>,
    ) -> Result<SessionGrant, AppError> {
        let ip = ip.map(|i| i.to_string());
        let ctx = self.ctx(ip.as_deref());
        let state = ceremony::finish::<auth_chad_core::UserId>(&ctx, "identity_recovery", ceremony)?;
        let id = state.data;
        let account = self.account(&from_user(id)).await?.ok_or(AppError::Forbidden)?;
        let user = self.record(account).await?;
        let keys = self.identity(&user).await?;
        check_identity(&keys, Purpose::RecoveryProof, &state.challenge, user.id, *signature)?;
        let mut dice = self.dice();
        let done = auth_chad_recovery::complete(&ctx, &self.store, &mut dice, id, &state.challenge, credential).await?;
        let opened = session::open(&ctx, &self.store, &mut dice, &done.out, browser(proof)).await?;
        let mut auth = done.writes;
        auth.extend(opened.writes);
        auth.extend([state.used, e2ee::attach_passkey(&ctx, id, done.out.credential(), envelope)]);
        self.store.commit(Batch::auth(auth)).await?;
        let credential_id = done.out.credential().to_vec();
        Ok(SessionGrant { opened: opened.out, user, credential_id, envelope: *envelope })
    }

    pub async fn user_by_handle(&self, handle: &str) -> Result<(UserRecord, PublicKeys), AppError> {
        let user = self.find(handle).await?;
        let keys = self.identity(&user).await?;
        Ok((user, keys))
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

    pub async fn me(&self, caller: &Caller) -> Result<UserRecord, AppError> {
        let account = self.account(&caller.user()?).await?.ok_or(AppError::NotFound)?;
        self.record(account).await
    }

    pub async fn passkeys(&self, caller: &Caller) -> Result<Vec<Passkey>, AppError> {
        let list = passkey::list(&self.store, user_id(&caller.user()?)).await?;
        Ok(list.into_iter().map(|p| p.row).collect())
    }

    pub async fn add_passkey_start(&self, caller: &Caller) -> Result<CreationOptions, AppError> {
        let ip = caller.address();
        let fresh = self.fresh(caller)?;
        let user = self.me(caller).await?;
        let names = Names { user_name: &user.handle, display_name: &user.profile.display_name };
        Ok(passkey::add_start(&self.ctx_of(caller, ip.as_deref()), &self.store, &mut self.dice(), fresh, names).await?)
    }

    pub async fn add_passkey_finish(
        &self,
        caller: &Caller,
        ceremony: &str,
        credential: &NewCredential,
        envelope: &Envelope,
    ) -> Result<(), AppError> {
        let ip = caller.address();
        let (ctx, fresh) = (self.ctx_of(caller, ip.as_deref()), self.fresh(caller)?);
        let mut dice = self.dice();
        let done = passkey::add_finish(&ctx, &self.store, &mut dice, fresh, ceremony, credential).await?;
        self.settle(done.and([e2ee::attach_passkey(&ctx, fresh.user(), &credential.id, envelope)])).await
    }

    pub async fn remove_passkey(&self, caller: &Caller, credential: &[u8]) -> Result<(), AppError> {
        let ip = caller.address();
        let fresh = self.fresh(caller)?;
        let done =
            passkey::remove(&self.ctx_of(caller, ip.as_deref()), &self.store, &mut self.dice(), fresh, credential)
                .await?;
        let envelope = e2ee::detach(&self.store, fresh.user(), credential).await?;
        self.settle(done.and([envelope])).await
    }

    pub async fn set_recovery(&self, caller: &Caller, envelope: &Envelope) -> Result<(), AppError> {
        let ip = caller.address();
        let (ctx, fresh) = (self.ctx_of(caller, ip.as_deref()), self.fresh(caller)?);
        let id = fresh.user();
        let account = self.store.get::<Account>(&[id.store()]).await?.ok_or(AppError::Forbidden)?;
        if account.row.hold_until.is_some_and(|until| ctx.now < until) {
            return Err(AppError::Auth(Code::OnHold));
        }
        let change = e2ee::replace_recovery(&ctx, &self.store, id, envelope).await?;
        let event = ctx.event(&mut self.dice(), Some(id), "recovery_key_set");
        let writes = vec![account.require(), change, Write::insert(event)];
        Ok(self.store.commit(Batch::auth(writes)).await?)
    }

    /// Account events, newest first, after the one with this ID.
    pub async fn account_events(&self, caller: &Caller, before: Option<[u8; 16]>) -> Result<Vec<Event>, AppError> {
        let query = Query {
            table: Event::TABLE,
            column: "user",
            value: user_id(&caller.user()?).store(),
            descending: true,
            after: before.map(Field::store),
            limit: EVENTS_PAGE,
        };
        Ok(self.store.find::<Event>(query).await?.into_iter().map(|e| e.row).collect())
    }

    pub fn replace_identity_start(&self, caller: &Caller) -> Result<RequestOptions, AppError> {
        caller.who.session().ok_or(AppError::Forbidden)?;
        self.step_up_start(caller, REPLACE_IDENTITY)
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

    pub async fn replace_identity(
        &self,
        caller: &Caller,
        ceremony: &str,
        assertion: &Assertion,
        new: NewIdentity<'_>,
    ) -> Result<(), AppError> {
        let ip = caller.address();
        let user = caller.user()?;
        let keep = caller.who.session().ok_or(AppError::Forbidden)?;
        let (ctx, who) = (self.ctx_of(caller, ip.as_deref()), &caller.who);
        let mut dice = self.dice();
        let challenge = passkey::step_up_challenge(&ctx, ceremony)?;
        let proved =
            passkey::step_up_finish(&ctx, &self.store, &mut dice, who, REPLACE_IDENTITY, ceremony, assertion).await?;
        let record = self.me(caller).await?;
        let fpr = new.keys.fingerprint();
        if record.profile.fpr == fpr {
            return Err(AppError::Invalid(secrets_core::Error::InvalidKey));
        }
        check_identity(&new.keys, Purpose::IdentityProof, &challenge, user, new.signature)?;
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
        let (id, credential) = (user_id(&user), proved.out.credential());
        let mut auth = proved.writes.clone();
        auth.extend(self.only_this(id, keep, credential).await?);
        auth.extend(e2ee::replace_identity(&ctx, id, credential, &new.envelope, &new.recovery));
        let after = self.ctx_of(caller, ip.as_deref());
        auth.push(Write::insert(after.event(&mut dice, Some(id), "identity_replace")));
        let batch = Batch { projects: &commits, new_fingerprint: Some((&user, &fpr)), ..Batch::auth(auth) };
        Ok(self.store.commit(batch).await?)
    }

    pub(crate) async fn device_row(&self, id: &Id<secrets_core::id::Device>) -> Result<Option<Device>, AppError> {
        Ok(self.store.get::<Device>(&[device_id(id).store()]).await?.map(|d| d.row))
    }
}
