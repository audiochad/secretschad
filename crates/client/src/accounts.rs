use auth_chad_core::Draws;
pub use auth_chad_e2ee::RecoveryKey;
use auth_chad_e2ee::{self as e2ee, Context, Envelope, Method, RECOVERY_KID};
use secrets_api::{
    AddPasskeyRequest, CeremonyDto, CredentialDto, InviteDto, InvitesResponse, LoginFinishRequest, MeResponse,
    NewInviteResponse, PasskeyDto, PasskeysResponse, ProjectRekeyDto, PublicKeysDto, RecoveryEnvelopeRequest,
    RecoveryFinishRequest, RecoveryStartRequest, RecoveryStartResponse, RegistrationOptionsDto, ReplaceIdentityRequest,
    SessionResponse, SignupFinishRequest, SignupStartRequest, StepUpFinishRequest, StepUpStartRequest,
};
use secrets_core::encoding::b64_encode;
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Id, User};
use secrets_core::keys::{KeyPair, Purpose};
use secrets_core::ports::Clock;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::api::{Api, Call};
use crate::plan::{self, Opened, Owner};
use crate::ports::{Entropy, Http};
use crate::{Error, Identity, Pins};

pub struct CreatedPasskey {
    pub id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub prf: Zeroizing<[u8; 32]>,
}

pub struct SignedPasskey {
    pub id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedPasskey {
    fn into_request(self, ceremony: &str) -> LoginFinishRequest {
        LoginFinishRequest {
            ceremony: ceremony.into(),
            credential_id: self.id,
            user_handle: self.user_handle,
            client_data_json: self.client_data_json,
            authenticator_data: self.authenticator_data,
            signature: self.signature,
        }
    }
}

const NAMESPACE: &str = "secrets/v1";

fn seal_identity(
    rng: &mut impl Draws,
    unlock: &[u8; 32],
    user: &Id<User>,
    kid: &str,
    method: Method,
    keys: &KeyPair,
) -> Result<Envelope, Error> {
    let user = user.encode();
    let context = Context { namespace: NAMESPACE, user: user.as_str(), kid, method };
    e2ee::seal(rng, unlock, context, &keys.secret_bytes()).map_err(|_| Error::Core(secrets_core::Error::Crypto))
}

fn open_identity(
    unlock: &[u8; 32],
    user: &Id<User>,
    kid: &str,
    method: Method,
    envelope: &Envelope,
) -> Result<KeyPair, e2ee::OpenError> {
    let user = user.encode();
    let context = Context { namespace: NAMESPACE, user: user.as_str(), kid, method };
    Ok(KeyPair::from_secret_bytes(&*e2ee::open(unlock, context, envelope)?))
}

fn credential(
    rng: &mut impl Draws,
    user: &Id<User>,
    keys: &KeyPair,
    passkey: &CreatedPasskey,
) -> Result<CredentialDto, Error> {
    let kid = b64_encode(&passkey.id);
    let envelope = seal_identity(rng, &passkey.prf, user, &kid, Method::Prf, keys)?;
    Ok(CredentialDto {
        id: passkey.id.clone(),
        client_data_json: passkey.client_data_json.clone(),
        attestation_object: passkey.attestation_object.clone(),
        envelope,
    })
}

/// The input of the passkey PRF.
pub fn prf_input() -> Vec<u8> {
    e2ee::prf_input(NAMESPACE)
}

pub struct NewAccount {
    pub keys: KeyPair,
    pub recovery: RecoveryKey,
    request: SignupFinishRequest,
}

impl NewAccount {
    pub fn build<E: Entropy>(
        entropy: &E,
        options: &RegistrationOptionsDto,
        passkey: &CreatedPasskey,
    ) -> Result<Self, Error> {
        let mut rng = crate::EntropyRng(entropy);
        let keys = KeyPair::generate(&mut rng);
        let recovery = RecoveryKey::generate(&mut rng);
        let user = &options.user_id;
        let credential = credential(&mut rng, user, &keys, passkey)?;
        let recovery_envelope =
            seal_identity(&mut rng, recovery.as_bytes(), user, RECOVERY_KID, Method::Recovery, &keys)?;
        let request = SignupFinishRequest {
            ceremony: options.ceremony.clone(),
            credential,
            identity: PublicKeysDto::from(&keys.public()),
            recovery_envelope,
        };
        Ok(Self { keys, recovery, request })
    }
}

#[derive(Serialize)]
struct RecoveryProof<'a> {
    challenge: &'a str,
    user_id: Id<User>,
}

pub struct Recovery {
    keys: KeyPair,
}

impl Recovery {
    pub fn open(start: &RecoveryStartResponse, typed: &str) -> Result<Self, Error> {
        let key = RecoveryKey::parse(typed).map_err(|_| Error::Invalid("that is not a valid recovery key"))?;
        let user = &start.registration.user_id;
        let keys = open_identity(key.as_bytes(), user, RECOVERY_KID, Method::Recovery, &start.envelope)
            .map_err(|_| Error::Invalid("this recovery key does not belong to this account"))?;
        Ok(Self { keys })
    }

    pub fn finish<E: Entropy>(
        &self,
        entropy: &E,
        start: &RecoveryStartResponse,
        passkey: &CreatedPasskey,
    ) -> Result<RecoveryFinishRequest, Error> {
        let options = &start.registration;
        let mut rng = crate::EntropyRng(entropy);
        let credential = credential(&mut rng, &options.user_id, &self.keys, passkey)?;
        let challenge = b64_encode(&options.challenge);
        let proof = RecoveryProof { challenge: &challenge, user_id: options.user_id };
        let signature = self.keys.sig.sign(Purpose::RecoveryProof, &proof)?.0;
        Ok(RecoveryFinishRequest { ceremony: options.ceremony.clone(), signature, credential })
    }
}

pub struct NewIdentity {
    pub recovery: RecoveryKey,
    keys: KeyPair,
}

impl NewIdentity {
    pub fn generate<E: Entropy>(entropy: &E) -> Self {
        let mut rng = crate::EntropyRng(entropy);
        Self { keys: KeyPair::generate(&mut rng), recovery: RecoveryKey::generate(&mut rng) }
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.keys.public().fingerprint()
    }

    pub fn into_identity(self, user: Id<User>) -> Identity {
        Identity::User { id: user, keys: self.keys }
    }
}

pub fn unlock(session: &SessionResponse, prf: &[u8; 32]) -> Result<Identity, Error> {
    let user: Id<User> = session.user.user_id;
    let kid = b64_encode(&session.credential_id);
    let keys = open_identity(prf, &user, &kid, Method::Prf, &session.envelope)
        .map_err(|_| Error::Integrity("the identity key does not open with this passkey"))?;
    Ok(Identity::User { id: user, keys })
}

impl<H: Http, C: Clock, E: Entropy> Api<H, C, E> {
    pub async fn signup_start(
        &mut self,
        invite: &str,
        handle: &str,
        display_name: &str,
    ) -> Result<RegistrationOptionsDto, Error> {
        let body =
            SignupStartRequest { invite: invite.into(), handle: handle.into(), display_name: display_name.into() };
        self.public("/v1/signup/start", &body).await
    }

    pub async fn signup_finish(&mut self, account: &NewAccount) -> Result<SessionResponse, Error> {
        let session: SessionResponse = self.public("/v1/signup/finish", &account.request).await?;
        self.set_token(session.access_token.clone(), session.expires_in);
        Ok(session)
    }

    pub async fn recovery_start(&mut self, handle: &str) -> Result<RecoveryStartResponse, Error> {
        self.public("/v1/recovery/start", &RecoveryStartRequest { handle: handle.into() }).await
    }

    pub async fn recovery_finish(&mut self, request: &RecoveryFinishRequest) -> Result<SessionResponse, Error> {
        let session: SessionResponse = self.public("/v1/recovery/finish", request).await?;
        self.set_token(session.access_token.clone(), session.expires_in);
        Ok(session)
    }

    pub async fn me(&mut self) -> Result<MeResponse, Error> {
        self.fetch(Call::get("/v1/me")).await
    }

    pub async fn create_invite(&mut self) -> Result<NewInviteResponse, Error> {
        self.fetch(Call::post("/v1/invites")).await
    }

    pub async fn invites(&mut self) -> Result<Vec<InviteDto>, Error> {
        let list: InvitesResponse = self.fetch(Call::get("/v1/invites")).await?;
        Ok(list.invites)
    }

    pub async fn cancel_invite(&mut self, id: &[u8; 32]) -> Result<(), Error> {
        self.discard(Call::delete(&format!("/v1/invites/{}", b64_encode(id)))).await
    }

    pub async fn step_up_start(&mut self, action: &str) -> Result<CeremonyDto, Error> {
        let body = StepUpStartRequest { action: action.into() };
        self.answer(Call::post("/v1/step-up/start"), &body).await
    }

    pub async fn step_up_finish(&mut self, action: &str, ceremony: &str, passkey: SignedPasskey) -> Result<(), Error> {
        let body = StepUpFinishRequest { action: action.into(), assertion: passkey.into_request(ceremony) };
        self.submit(Call::post("/v1/step-up/finish"), &body).await
    }

    pub async fn passkeys(&mut self) -> Result<Vec<PasskeyDto>, Error> {
        let list: PasskeysResponse = self.fetch(Call::get("/v1/me/passkeys")).await?;
        Ok(list.passkeys)
    }

    pub async fn add_passkey_start(&mut self) -> Result<RegistrationOptionsDto, Error> {
        self.fetch(Call::post("/v1/me/passkeys/start")).await
    }

    pub async fn add_passkey(
        &mut self,
        identity: &Identity,
        options: &RegistrationOptionsDto,
        passkey: &CreatedPasskey,
    ) -> Result<(), Error> {
        let owner = Owner::of(identity)?;
        if options.user_id != *owner.id {
            return Err(Error::Integrity("the server answered for another account"));
        }
        let credential = credential(&mut self.rng(), owner.id, owner.keys, passkey)?;
        let body = AddPasskeyRequest { ceremony: options.ceremony.clone(), credential };
        self.submit(Call::post("/v1/me/passkeys"), &body).await
    }

    pub async fn remove_passkey(&mut self, credential_id: &[u8]) -> Result<(), Error> {
        self.discard(Call::delete(&format!("/v1/me/passkeys/{}", b64_encode(credential_id)))).await
    }

    pub async fn set_recovery(&mut self, identity: &Identity, recovery: &RecoveryKey) -> Result<(), Error> {
        let owner = Owner::of(identity)?;
        let envelope =
            seal_identity(&mut self.rng(), recovery.as_bytes(), owner.id, RECOVERY_KID, Method::Recovery, owner.keys)?;
        self.submit(Call::put("/v1/me/recovery"), &RecoveryEnvelopeRequest { envelope }).await
    }

    pub fn new_recovery_key(&self) -> RecoveryKey {
        RecoveryKey::generate(&mut self.rng())
    }

    pub async fn logout(&mut self) -> Result<(), Error> {
        self.discard(Call::post("/v1/logout")).await
    }

    pub async fn replace_identity_start(&mut self) -> Result<CeremonyDto, Error> {
        self.fetch(Call::post("/v1/me/identity/start")).await
    }

    pub async fn rekey_projects(
        &mut self,
        identity: &Identity,
        new: &NewIdentity,
        pins: &mut Pins,
    ) -> Result<Vec<ProjectRekeyDto>, Error> {
        let old = Owner::of(identity)?;
        let mut out = Vec::new();
        for project_id in self.project_ids().await? {
            let project = self.project(&project_id, pins).await?;
            let env_keys = self.env_keys(&project, identity).await?;
            let mut latest = Vec::new();
            for env in plan::rekey_rotates(&project, old.id) {
                latest.extend(self.secrets(&project, &env, &env_keys, pins).await?);
            }
            let opened = Opened { project: &project, env_keys: &env_keys };
            let change = plan::rekey(&mut self.rng(), &self.clock, old, &new.keys, opened, &latest)?;
            out.push(ProjectRekeyDto { project_id, change });
        }
        Ok(out)
    }

    pub async fn replace_identity(
        &mut self,
        identity: &Identity,
        new: &NewIdentity,
        ceremony: &CeremonyDto,
        passkey: SignedPasskey,
        prf: &[u8; 32],
        projects: Vec<ProjectRekeyDto>,
    ) -> Result<(), Error> {
        let user = Owner::of(identity)?.id;
        let mut rng = self.rng();
        let kid = b64_encode(&passkey.id);
        let envelope = seal_identity(&mut rng, prf, user, &kid, Method::Prf, &new.keys)?;
        let recovery_envelope =
            seal_identity(&mut rng, new.recovery.as_bytes(), user, RECOVERY_KID, Method::Recovery, &new.keys)?;
        let challenge = b64_encode(&ceremony.challenge);
        let proof = RecoveryProof { challenge: &challenge, user_id: *user };
        let body = ReplaceIdentityRequest {
            assertion: passkey.into_request(&ceremony.ceremony),
            identity: PublicKeysDto::from(&new.keys.public()),
            signature: new.keys.sig.sign(Purpose::IdentityProof, &proof)?.0,
            envelope,
            recovery_envelope,
            projects,
        };
        self.submit(Call::post("/v1/me/identity"), &body).await
    }

    pub async fn login_start(&mut self) -> Result<CeremonyDto, Error> {
        self.public("/v1/login/start", &serde_json::json!({})).await
    }

    pub async fn login_finish(&mut self, ceremony: &str, passkey: SignedPasskey) -> Result<SessionResponse, Error> {
        let credential_id = passkey.id.clone();
        let body = passkey.into_request(ceremony);
        let session: SessionResponse = self.public("/v1/login/finish", &body).await?;
        if session.credential_id != credential_id {
            return Err(Error::Integrity("the server answered for another passkey"));
        }
        self.set_token(session.access_token.clone(), session.expires_in);
        Ok(session)
    }
}
