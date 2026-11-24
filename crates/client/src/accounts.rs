use secrets_api::{
    CeremonyDto, CredentialDto, LoginFinishRequest, PublicKeysDto, RecoveryFinishRequest, RecoveryStartRequest,
    RecoveryStartResponse, RegistrationOptionsDto, SessionResponse, SignupFinishRequest, SignupStartRequest,
};
use secrets_core::encoding::b64_encode;
use secrets_core::envelope::{UnlockMethod, open_identity, seal_identity};
use secrets_core::id::{Id, User};
use secrets_core::keys::{KeyPair, Purpose};
use secrets_core::ports::Clock;
use secrets_core::recovery::RecoveryKey;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::api::Api;
use crate::ports::{Entropy, Http};
use crate::{Error, Identity};

pub const RECOVERY_KID: &str = "recovery";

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
        prf_salt: [u8; 32],
    ) -> Result<Self, Error> {
        let mut rng = crate::EntropyRng(entropy);
        let keys = KeyPair::generate(&mut rng);
        let recovery = RecoveryKey::generate(&mut rng);
        let user = &options.user_id;
        let kid = b64_encode(&passkey.id);
        let envelope = seal_identity(&mut rng, &passkey.prf, user, &kid, UnlockMethod::Prf, &keys)?;
        let recovery_envelope =
            seal_identity(&mut rng, recovery.as_bytes(), user, RECOVERY_KID, UnlockMethod::Recovery, &keys)?;
        let request = SignupFinishRequest {
            ceremony: options.ceremony.clone(),
            credential: CredentialDto {
                id: passkey.id.clone(),
                client_data_json: passkey.client_data_json.clone(),
                attestation_object: passkey.attestation_object.clone(),
                prf_salt,
                envelope,
            },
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
        let keys = open_identity(key.as_bytes(), user, RECOVERY_KID, UnlockMethod::Recovery, &start.envelope)
            .map_err(|_| Error::Invalid("this recovery key does not belong to this account"))?;
        Ok(Self { keys })
    }

    pub fn finish<E: Entropy>(
        &self,
        entropy: &E,
        start: &RecoveryStartResponse,
        passkey: &CreatedPasskey,
        prf_salt: [u8; 32],
    ) -> Result<RecoveryFinishRequest, Error> {
        let options = &start.registration;
        let mut rng = crate::EntropyRng(entropy);
        let kid = b64_encode(&passkey.id);
        let envelope = seal_identity(&mut rng, &passkey.prf, &options.user_id, &kid, UnlockMethod::Prf, &self.keys)?;
        let challenge = b64_encode(&options.challenge);
        let proof = RecoveryProof { challenge: &challenge, user_id: options.user_id };
        let signature = self.keys.sig.sign(Purpose::RecoveryProof, &proof)?.0;
        Ok(RecoveryFinishRequest {
            ceremony: options.ceremony.clone(),
            signature,
            credential: CredentialDto {
                id: passkey.id.clone(),
                client_data_json: passkey.client_data_json.clone(),
                attestation_object: passkey.attestation_object.clone(),
                prf_salt,
                envelope,
            },
        })
    }
}

pub fn unlock(session: &SessionResponse, prf: &[u8; 32]) -> Result<Identity, Error> {
    let user: Id<User> = session.user.user_id;
    let kid = b64_encode(&session.credential_id);
    let keys = open_identity(prf, &user, &kid, UnlockMethod::Prf, &session.envelope)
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

    pub async fn login_start(&mut self) -> Result<CeremonyDto, Error> {
        self.public("/v1/login/start", &serde_json::json!({})).await
    }

    pub async fn login_finish(&mut self, ceremony: &str, passkey: SignedPasskey) -> Result<SessionResponse, Error> {
        let credential_id = passkey.id.clone();
        let body = LoginFinishRequest {
            ceremony: ceremony.into(),
            credential_id: passkey.id,
            user_handle: passkey.user_handle,
            client_data_json: passkey.client_data_json,
            authenticator_data: passkey.authenticator_data,
            signature: passkey.signature,
        };
        let session: SessionResponse = self.public("/v1/login/finish", &body).await?;
        if session.credential_id != credential_id {
            return Err(Error::Integrity("the server answered for another passkey"));
        }
        self.set_token(session.access_token.clone(), session.expires_in);
        Ok(session)
    }
}
