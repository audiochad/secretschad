use std::net::IpAddr;

use hmac::{KeyInit, Mac};
use secrets_core::aead::hkdf_sha256;
use secrets_core::encoding::{b64_decode, b64_encode};
use secrets_core::envelope::IdentityEnvelope;
use secrets_core::id::{Id, Project, User};
use secrets_core::jose::DpopProof;
use secrets_core::keys::{PublicKeys, Purpose, Signature};
use secrets_core::log::{EntryBody, SignedEntry};
use secrets_core::ports::{Clock, UnixTime};
use secrets_core::record::Record;
use secrets_webauthn::{AssertionInput, Registration, RelyingParty, verify_assertion, verify_registration};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::app::{App, Change};
use crate::audit::{Actor, AuditAction, AuditEvent};
use crate::auth::{Caller, token_hash};
use crate::error::AppError;
use crate::policy;
use crate::ports::{
    AccessToken, AccountStore, Commit, Conflict, DeviceStore, IdentityReplacement, KeyStore, NewUser, PasskeyRecord,
    Ports, Principal, ProjectStore, ReplayGuard, Session, StoreError, TokenStore, UserRecord, Wrap,
};

pub const CEREMONY_TTL_SECS: u64 = 300;
pub const SESSION_TOKEN_TTL_SECS: u64 = 900;
pub const SESSION_IDLE_SECS: u64 = 3600;
pub const SESSION_MAX_SECS: u64 = 43_200;
pub const INVITE_TTL_SECS: u64 = 7 * 24 * 3600;

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum CeremonyKind {
    Signup {
        #[serde(with = "secrets_core::serde_b64::array")]
        invite: [u8; 32],
        handle: String,
        display_name: String,
        user: Id<User>,
    },
    Login,
    Recovery {
        user: Id<User>,
    },
    AddPasskey {
        user: Id<User>,
    },
    ReplaceIdentity {
        user: Id<User>,
    },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct CeremonyState {
    #[serde(with = "secrets_core::serde_b64::array")]
    challenge: [u8; 32],
    expires: u64,
    #[serde(flatten)]
    kind: CeremonyKind,
}

#[derive(Serialize)]
struct RecoveryProofBody<'a> {
    challenge: &'a str,
    user_id: Id<User>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ceremony {
    pub token: String,
    pub challenge: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RegistrationOptions {
    pub ceremony: Ceremony,
    pub user_id: Id<User>,
    pub user_name: String,
    pub display_name: String,
    pub rp_id: String,
}

#[derive(Clone, Copy, Debug)]
pub struct NewCredential<'a> {
    pub credential_id: &'a [u8],
    pub client_data_json: &'a [u8],
    pub attestation_object: &'a [u8],
    pub prf_salt: [u8; 32],
    pub envelope: IdentityEnvelope,
}

#[derive(Clone, Copy, Debug)]
pub struct AssertionData<'a> {
    pub credential_id: &'a [u8],
    pub user_handle: &'a [u8],
    pub client_data_json: &'a [u8],
    pub authenticator_data: &'a [u8],
    pub signature: &'a [u8],
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProjectRekey {
    pub project: Id<Project>,
    pub entries: Vec<SignedEntry>,
    pub wraps: Vec<Wrap>,
    pub records: Vec<Record>,
}

#[derive(Clone, Copy, Debug)]
pub struct NewIdentity<'a> {
    pub keys: PublicKeys,
    pub signature: [u8; 64],
    pub envelope: IdentityEnvelope,
    pub recovery: IdentityEnvelope,
    pub projects: &'a [ProjectRekey],
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SessionGrant {
    pub access_token: String,
    pub expires_in: u64,
    pub user: UserRecord,
    pub credential_id: Vec<u8>,
    pub prf_salt: [u8; 32],
    pub envelope: IdentityEnvelope,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RecoveryOptions {
    pub registration: RegistrationOptions,
    pub envelope: IdentityEnvelope,
}

pub fn valid_handle(handle: &str) -> bool {
    (3..=32).contains(&handle.len())
        && handle.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn valid_display_name(name: &str) -> bool {
    !name.trim().is_empty() && name.chars().count() <= 64 && !name.chars().any(char::is_control)
}

pub const RECOVERY_KID: &str = "recovery";

type HmacSha256 = hmac::Hmac<Sha256>;

impl<P: Ports> App<P> {
    fn ceremony_mac(&self) -> Result<HmacSha256, AppError> {
        let key = hkdf_sha256(self.nonce_key.as_ref(), None, b"secrets/v1/ceremony-key")?;
        HmacSha256::new_from_slice(key.as_ref()).map_err(|_| AppError::Backend)
    }

    fn rp(&self) -> (Vec<&str>, &str) {
        (self.settings.web_origins.iter().map(AsRef::as_ref).collect(), &self.settings.rp_id)
    }

    fn start_ceremony(&self, kind: CeremonyKind) -> Result<Ceremony, AppError> {
        let state =
            CeremonyState { challenge: self.random_bytes(), expires: self.clock.now().0 + CEREMONY_TTL_SECS, kind };
        let json = serde_json::to_vec(&state).map_err(|_| AppError::Backend)?;
        let mut mac = self.ceremony_mac()?;
        mac.update(&json);
        let tag = mac.finalize().into_bytes();
        Ok(Ceremony { token: format!("{}.{}", b64_encode(&json), b64_encode(&tag)), challenge: state.challenge })
    }

    fn finish_ceremony(&self, token: &str) -> Result<CeremonyState, AppError> {
        let invalid = AppError::Invalid(secrets_core::Error::Integrity);
        let (body, tag) = token.split_once('.').ok_or(invalid)?;
        let json = b64_decode(body).map_err(|_| invalid)?;
        let tag = b64_decode(tag).map_err(|_| invalid)?;
        let mut mac = self.ceremony_mac()?;
        mac.update(&json);
        mac.verify_slice(&tag).map_err(|_| invalid)?;
        let state: CeremonyState = serde_json::from_slice(&json).map_err(|_| invalid)?;
        let now = self.clock.now();
        if state.expires <= now.0 {
            return Err(invalid);
        }
        let key = format!("ceremony:{}", b64_encode(&state.challenge));
        if !self.replay.first_use(&key, now, UnixTime(state.expires)) {
            return Err(invalid);
        }
        Ok(state)
    }

    fn check_credential(&self, challenge: &[u8; 32], credential: &NewCredential<'_>) -> Result<Registration, AppError> {
        let (origins, rp_id) = self.rp();
        let rp = RelyingParty { id: rp_id, origins: &origins, require_user_verification: true };
        let reg = verify_registration(&rp, challenge, credential.client_data_json, credential.attestation_object)
            .map_err(|_| AppError::Invalid(secrets_core::Error::Integrity))?;
        if reg.credential_id != credential.credential_id {
            return Err(AppError::Invalid(secrets_core::Error::Integrity));
        }
        Ok(reg)
    }

    fn passkey_record(&self, user: Id<User>, reg: Registration, credential: &NewCredential<'_>) -> PasskeyRecord {
        PasskeyRecord {
            credential_id: credential.credential_id.to_vec(),
            user,
            public_key: reg.public_key,
            sign_count: reg.sign_count,
            prf_salt: credential.prf_salt,
            envelope: credential.envelope,
            created: self.clock.now(),
        }
    }

    async fn open_session(
        &self,
        user: UserRecord,
        passkey: &PasskeyRecord,
        jkt: [u8; 32],
        audit: &[AuditEvent],
    ) -> Result<SessionGrant, AppError> {
        let now = self.clock.now();
        let session = Session { id: self.random_bytes(), user: user.id, jkt, created: now, renewed: now };
        self.store.create_session(&session, audit).await?;
        let access_token = self.session_token(&session).await?;
        Ok(SessionGrant {
            access_token,
            expires_in: SESSION_TOKEN_TTL_SECS,
            user,
            credential_id: passkey.credential_id.clone(),
            prf_salt: passkey.prf_salt,
            envelope: passkey.envelope,
        })
    }

    async fn session_token(&self, session: &Session) -> Result<String, AppError> {
        let expires = UnixTime(self.clock.now().0 + SESSION_TOKEN_TTL_SECS);
        let record = AccessToken {
            principal: Principal::User(session.user),
            device: None,
            session: Some(session.id),
            jkt: session.jkt,
            expires,
        };
        for _ in 0..3 {
            let token = format!("sat_{}", b64_encode(&self.random_bytes::<32>()));
            match self.store.put_access_token(&token_hash(&token), &record).await {
                Ok(()) => return Ok(token),
                Err(StoreError::Conflict(Conflict::Duplicate)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(AppError::Backend)
    }

    pub async fn create_invite(&self) -> Result<String, AppError> {
        let token = b64_encode(&self.random_bytes::<32>());
        let expires = UnixTime(self.clock.now().0 + INVITE_TTL_SECS);
        self.store.create_invite(&token_hash(&token), expires).await?;
        Ok(token)
    }

    pub async fn check_invite(&self, invite: &str) -> Result<(), AppError> {
        match self.store.invite_expiry(&token_hash(invite)).await? {
            Some(expires) if expires > self.clock.now() => Ok(()),
            _ => Err(AppError::NotFound),
        }
    }

    pub async fn signup_start(
        &self,
        invite: &str,
        handle: &str,
        display_name: &str,
    ) -> Result<RegistrationOptions, AppError> {
        if !valid_handle(handle) || !valid_display_name(display_name) {
            return Err(AppError::Invalid(secrets_core::Error::InvalidName));
        }
        self.check_invite(invite).await?;
        if self.store.user_by_handle(handle).await?.is_some() {
            return Err(AppError::Conflict(Conflict::Duplicate));
        }
        let user: Id<User> = Id::from_bytes(self.random_bytes());
        let kind = CeremonyKind::Signup {
            invite: token_hash(invite),
            handle: handle.into(),
            display_name: display_name.into(),
            user,
        };
        Ok(RegistrationOptions {
            ceremony: self.start_ceremony(kind)?,
            user_id: user,
            user_name: handle.into(),
            display_name: display_name.into(),
            rp_id: self.settings.rp_id.to_string(),
        })
    }

    pub async fn signup_finish(
        &self,
        ceremony: &str,
        credential: &NewCredential<'_>,
        keys: &PublicKeys,
        recovery: &IdentityEnvelope,
        proof: &DpopProof,
        ip: Option<IpAddr>,
    ) -> Result<SessionGrant, AppError> {
        let state = self.finish_ceremony(ceremony)?;
        let CeremonyKind::Signup { invite, handle, display_name, user } = state.kind else {
            return Err(AppError::Invalid(secrets_core::Error::Integrity));
        };
        let reg = self.check_credential(&state.challenge, credential)?;
        let record = UserRecord {
            id: user,
            handle,
            display_name,
            fpr: keys.fingerprint(),
            created: self.clock.now(),
            disabled: false,
        };
        let passkey = self.passkey_record(user, reg, credential);
        self.store.put_keys(keys).await?;
        let audit = [self.account_event(&Actor::user(user, ip), AuditAction::Signup)];
        let new = NewUser { user: &record, passkey: &passkey, recovery, invite: &invite, audit: &audit };
        self.store.create_user(new).await?;
        self.open_session(record, &passkey, proof.jkt, &[]).await
    }

    async fn check_assertion(
        &self,
        challenge: &[u8; 32],
        assertion: &AssertionData<'_>,
    ) -> Result<(PasskeyRecord, u32), AppError> {
        let passkey = self.store.passkey(assertion.credential_id).await?.ok_or(AppError::Forbidden)?;
        if assertion.user_handle != passkey.user.as_bytes() {
            return Err(AppError::Forbidden);
        }
        let (origins, rp_id) = self.rp();
        let rp = RelyingParty { id: rp_id, origins: &origins, require_user_verification: true };
        let input = AssertionInput {
            client_data_json: assertion.client_data_json,
            authenticator_data: assertion.authenticator_data,
            signature: assertion.signature,
        };
        let count = verify_assertion(&rp, challenge, &passkey.public_key, passkey.sign_count, input)
            .map_err(|_| AppError::Forbidden)?;
        Ok((passkey, count))
    }

    pub fn login_start(&self) -> Result<Ceremony, AppError> {
        self.start_ceremony(CeremonyKind::Login)
    }

    pub async fn login_finish(
        &self,
        ceremony: &str,
        assertion: &AssertionData<'_>,
        proof: &DpopProof,
        ip: Option<IpAddr>,
    ) -> Result<SessionGrant, AppError> {
        let state = self.finish_ceremony(ceremony)?;
        if state.kind != CeremonyKind::Login {
            return Err(AppError::Invalid(secrets_core::Error::Integrity));
        }
        let (passkey, count) = self.check_assertion(&state.challenge, assertion).await?;
        let user = self.store.user(&passkey.user).await?.filter(|u| !u.disabled).ok_or(AppError::Forbidden)?;
        self.store.set_sign_count(&passkey.credential_id, count).await?;
        let audit = [self.account_event(&Actor::user(user.id, ip), AuditAction::Login)];
        self.open_session(user, &passkey, proof.jkt, &audit).await
    }

    pub async fn renew_session(&self, token: &str, proof: &DpopProof) -> Result<String, AppError> {
        let record = self.store.access_token(&token_hash(token)).await?.ok_or(AppError::Forbidden)?;
        let id = record.session.ok_or(AppError::Forbidden)?;
        let session = self.store.session(&id).await?.ok_or(AppError::Forbidden)?;
        let now = self.clock.now().0;
        let alive = now < session.renewed.0 + SESSION_IDLE_SECS && now < session.created.0 + SESSION_MAX_SECS;
        if !alive || session.jkt != proof.jkt {
            return Err(AppError::Forbidden);
        }
        self.store.renew_session(&id, self.clock.now()).await?;
        self.session_token(&session).await
    }

    pub async fn logout(&self, caller: &Caller) -> Result<(), AppError> {
        let id = caller.session.ok_or(AppError::Forbidden)?;
        Ok(self.store.delete_session(&id).await?)
    }

    pub async fn recovery_start(&self, handle: &str) -> Result<RecoveryOptions, AppError> {
        let user = self.store.user_by_handle(handle).await?.filter(|u| !u.disabled).ok_or(AppError::NotFound)?;
        let envelope = self.store.recovery_envelope(&user.id).await?.ok_or(AppError::NotFound)?;
        Ok(RecoveryOptions {
            registration: RegistrationOptions {
                ceremony: self.start_ceremony(CeremonyKind::Recovery { user: user.id })?,
                user_id: user.id,
                user_name: user.handle,
                display_name: user.display_name,
                rp_id: self.settings.rp_id.to_string(),
            },
            envelope,
        })
    }

    pub async fn recovery_finish(
        &self,
        ceremony: &str,
        signature: &[u8; 64],
        credential: &NewCredential<'_>,
        proof: &DpopProof,
        ip: Option<IpAddr>,
    ) -> Result<SessionGrant, AppError> {
        let state = self.finish_ceremony(ceremony)?;
        let CeremonyKind::Recovery { user } = state.kind else {
            return Err(AppError::Invalid(secrets_core::Error::Integrity));
        };
        let record = self.store.user(&user).await?.filter(|u| !u.disabled).ok_or(AppError::Forbidden)?;
        let keys = self.store.keys(&[record.fpr]).await?.into_iter().next().ok_or(AppError::Forbidden)?;
        let challenge = b64_encode(&state.challenge);
        keys.sig.verify(
            Purpose::RecoveryProof,
            &RecoveryProofBody { challenge: &challenge, user_id: user },
            &Signature(*signature),
        )?;
        let reg = self.check_credential(&state.challenge, credential)?;
        let passkey = self.passkey_record(user, reg, credential);
        let audit = [self.account_event(&Actor::user(user, ip), AuditAction::Recovery)];
        self.store.add_passkey(&passkey, &audit).await?;
        self.open_session(record, &passkey, proof.jkt, &[]).await
    }

    pub async fn user_by_handle(&self, handle: &str) -> Result<(UserRecord, PublicKeys), AppError> {
        let user = self.store.user_by_handle(handle).await?.filter(|u| !u.disabled).ok_or(AppError::NotFound)?;
        let keys = self.store.keys(&[user.fpr]).await?.into_iter().next().ok_or(AppError::NotFound)?;
        Ok((user, keys))
    }

    pub(crate) fn caller_user(caller: &Caller) -> Result<Id<User>, AppError> {
        match caller.principal {
            Principal::User(u) => Ok(u),
            Principal::Device(_) => Err(AppError::Forbidden),
        }
    }

    pub async fn project_people(&self, caller: &Caller, project: &Id<Project>) -> Result<Vec<UserRecord>, AppError> {
        Self::caller_user(caller)?;
        let loaded = self.load(project, &caller.principal).await?;
        let mut out = Vec::new();
        for id in policy::people(&loaded.entries) {
            out.extend(self.store.user(&id).await?);
        }
        Ok(out)
    }

    pub async fn me(&self, caller: &Caller) -> Result<UserRecord, AppError> {
        self.store.user(&Self::caller_user(caller)?).await?.ok_or(AppError::NotFound)
    }

    pub async fn passkeys(&self, caller: &Caller) -> Result<Vec<PasskeyRecord>, AppError> {
        Ok(self.store.passkeys(&Self::caller_user(caller)?).await?)
    }

    pub async fn add_passkey_start(&self, caller: &Caller) -> Result<RegistrationOptions, AppError> {
        let user = self.me(caller).await?;
        Ok(RegistrationOptions {
            ceremony: self.start_ceremony(CeremonyKind::AddPasskey { user: user.id })?,
            user_id: user.id,
            user_name: user.handle,
            display_name: user.display_name,
            rp_id: self.settings.rp_id.to_string(),
        })
    }

    pub async fn add_passkey_finish(
        &self,
        caller: &Caller,
        ceremony: &str,
        credential: &NewCredential<'_>,
    ) -> Result<(), AppError> {
        let user = Self::caller_user(caller)?;
        let state = self.finish_ceremony(ceremony)?;
        if state.kind != (CeremonyKind::AddPasskey { user }) {
            return Err(AppError::Invalid(secrets_core::Error::Integrity));
        }
        let reg = self.check_credential(&state.challenge, credential)?;
        let audit = [self.account_event(&caller.into(), AuditAction::PasskeyAdd)];
        Ok(self.store.add_passkey(&self.passkey_record(user, reg, credential), &audit).await?)
    }

    pub async fn remove_passkey(&self, caller: &Caller, credential_id: &[u8]) -> Result<(), AppError> {
        let audit = [self.account_event(&caller.into(), AuditAction::PasskeyRemove)];
        Ok(self.store.remove_passkey(&Self::caller_user(caller)?, credential_id, &audit).await?)
    }

    pub fn replace_identity_start(&self, caller: &Caller) -> Result<Ceremony, AppError> {
        caller.session.ok_or(AppError::Forbidden)?;
        self.start_ceremony(CeremonyKind::ReplaceIdentity { user: Self::caller_user(caller)? })
    }

    pub async fn replace_identity(
        &self,
        caller: &Caller,
        ceremony: &str,
        assertion: &AssertionData<'_>,
        new: NewIdentity<'_>,
    ) -> Result<(), AppError> {
        let user = Self::caller_user(caller)?;
        let session = caller.session.ok_or(AppError::Forbidden)?;
        let state = self.finish_ceremony(ceremony)?;
        if state.kind != (CeremonyKind::ReplaceIdentity { user }) {
            return Err(AppError::Invalid(secrets_core::Error::Integrity));
        }
        let (passkey, sign_count) = self.check_assertion(&state.challenge, assertion).await?;
        if passkey.user != user {
            return Err(AppError::Forbidden);
        }
        let record = self.store.user(&user).await?.ok_or(AppError::Forbidden)?;
        let fpr = new.keys.fingerprint();
        if record.fpr == fpr {
            return Err(AppError::Invalid(secrets_core::Error::InvalidKey));
        }
        let challenge = b64_encode(&state.challenge);
        let proof = RecoveryProofBody { challenge: &challenge, user_id: user };
        new.keys.sig.verify(Purpose::IdentityProof, &proof, &Signature(new.signature))?;
        let mut expected = self.store.projects_for(&caller.principal).await?;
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
            let stored = self.store.wraps(&p.project, &caller.principal, None).await?;
            let slots: Vec<_> = stored.iter().map(|w| (w.env, w.epoch)).collect();
            let change = Change { project: &p.project, entries: &p.entries, wraps: &p.wraps, records: &p.records };
            prepared.push((self.prepare(&caller.into(), None, change, &slots).await?, change));
        }
        let commits: Vec<Commit<'_>> = prepared
            .iter()
            .map(|(p, change)| Commit { rewrapped: Some(caller.principal), ..p.commit(*change) })
            .collect();
        let replacement = IdentityReplacement {
            user: &user,
            fpr: &fpr,
            credential_id: assertion.credential_id,
            sign_count,
            envelope: &new.envelope,
            recovery: &new.recovery,
            keep_session: &session,
            audit: &[self.account_event(&caller.into(), AuditAction::IdentityReplace)],
        };
        Ok(self.store.replace_identity(&commits, replacement).await?)
    }

    pub async fn set_recovery(&self, caller: &Caller, envelope: &IdentityEnvelope) -> Result<(), AppError> {
        let audit = [self.account_event(&caller.into(), AuditAction::RecoveryKeySet)];
        Ok(self.store.set_recovery_envelope(&Self::caller_user(caller)?, envelope, &audit).await?)
    }
}
