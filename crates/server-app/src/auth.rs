use std::net::IpAddr;

use secrets_core::aead::hkdf_sha256;
use secrets_core::encoding::{aad, b64_encode};
use secrets_core::jose::{DpopPolicy, verify_dpop};
use secrets_core::ports::{Clock, UnixTime};
use secrets_core::{Error, JwtError};
use sha2::{Digest, Sha256};

use secrets_core::id::{Device, Id};
use secrets_core::jose::DpopProof;

use crate::app::App;
use crate::ports::{AccountStore, DeviceStore, Ports, Principal, ReplayGuard, StoreError, TokenStore};

pub const NONCE_WINDOW_SECS: u64 = 300;
const NONCE_LEN: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum AuthError {
    #[error("missing credentials")]
    Missing,
    #[error("invalid token")]
    InvalidToken,
    #[error("invalid proof")]
    InvalidProof,
    #[error("nonce required")]
    UseNonce,
    #[error("storage backend failed")]
    Backend,
}

impl From<StoreError> for AuthError {
    fn from(_: StoreError) -> Self {
        Self::Backend
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AuthRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub authorization: Option<&'a str>,
    pub dpop: Option<&'a str>,
    pub ip: Option<IpAddr>,
}

pub fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Caller {
    pub principal: Principal,
    pub device: Option<Id<Device>>,
    pub session: Option<[u8; 16]>,
    pub ip: Option<IpAddr>,
}

impl<P: Ports> App<P> {
    fn nonce_at(&self, window: u64) -> String {
        let info = aad(b"secrets/v1/dpop-nonce", &[&window.to_be_bytes()]).unwrap_or_default();
        let prf = hkdf_sha256(self.nonce_key.as_ref(), None, &info).unwrap_or_default();
        b64_encode(prf.get(..NONCE_LEN).unwrap_or_default())
    }

    fn window(&self) -> u64 {
        self.clock.now().0 / NONCE_WINDOW_SECS
    }

    pub fn nonce(&self) -> String {
        self.nonce_at(self.window())
    }

    pub fn verify_proof(
        &self,
        method: &str,
        path: &str,
        access_token: Option<&str>,
        proof: &str,
    ) -> Result<DpopProof, AuthError> {
        let issuer = &self.settings.issuer;
        let mut htu = String::with_capacity(issuer.len() + path.len());
        htu.push_str(issuer);
        htu.push_str(path);
        let window = self.window();
        let (current, previous) = (self.nonce_at(window), self.nonce_at(window.saturating_sub(1)));
        let nonces = [current.as_str(), previous.as_str()];
        let policy = DpopPolicy { htm: method, htu: &htu, access_token, nonces: &nonces };
        let checked = verify_dpop(&self.clock, proof, policy).map_err(|e| match e {
            Error::Jwt(JwtError::Nonce) => AuthError::UseNonce,
            _ => AuthError::InvalidProof,
        })?;
        let now = self.clock.now();
        let until = UnixTime(now.0.saturating_add(2 * NONCE_WINDOW_SECS));
        if !self.replay.first_use(&checked.jti, now, until) {
            return Err(AuthError::InvalidProof);
        }
        Ok(checked)
    }

    pub async fn authenticate(&self, req: AuthRequest<'_>) -> Result<Caller, AuthError> {
        let token = req.authorization.and_then(|a| a.strip_prefix("DPoP ")).ok_or(AuthError::Missing)?;
        let proof = req.dpop.ok_or(AuthError::Missing)?;
        let checked = self.verify_proof(req.method, req.path, Some(token), proof)?;
        let record = self.store.access_token(&token_hash(token)).await?.ok_or(AuthError::InvalidToken)?;
        if record.expires <= self.clock.now() || record.jkt != checked.jkt {
            return Err(AuthError::InvalidToken);
        }
        if let Some(id) = record.device
            && self.store.device(&id).await?.is_none_or(|d| d.revoked)
        {
            return Err(AuthError::InvalidToken);
        }
        if let Principal::User(id) = record.principal
            && self.store.user(&id).await?.is_some_and(|u| u.disabled)
        {
            return Err(AuthError::InvalidToken);
        }
        Ok(Caller { principal: record.principal, device: record.device, session: record.session, ip: req.ip })
    }
}
