use secrets_core::aead::hkdf_sha256;
use secrets_core::encoding::{aad, b64_encode};
use secrets_core::jose::{DpopPolicy, verify_dpop};
use secrets_core::ports::{Clock, UnixTime};
use secrets_core::{Error, JwtError};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::ports::{Principal, ReplayGuard, StoreError, TokenStore};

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
}

pub fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub struct Auth<T, G, C> {
    tokens: T,
    replay: G,
    clock: C,
    nonce_key: Zeroizing<[u8; 32]>,
    issuer: Box<str>,
}

impl<T: TokenStore, G: ReplayGuard, C: Clock + Send + Sync> Auth<T, G, C> {
    pub fn new(tokens: T, replay: G, clock: C, nonce_key: [u8; 32], issuer: &str) -> Self {
        Self { tokens, replay, clock, nonce_key: Zeroizing::new(nonce_key), issuer: issuer.into() }
    }

    pub const fn clock(&self) -> &C {
        &self.clock
    }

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

    pub async fn authenticate(&self, req: AuthRequest<'_>) -> Result<Principal, AuthError> {
        let token = req.authorization.and_then(|a| a.strip_prefix("DPoP ")).ok_or(AuthError::Missing)?;
        let proof = req.dpop.ok_or(AuthError::Missing)?;
        let mut htu = String::with_capacity(self.issuer.len() + req.path.len());
        htu.push_str(&self.issuer);
        htu.push_str(req.path);
        let window = self.window();
        let (current, previous) = (self.nonce_at(window), self.nonce_at(window.saturating_sub(1)));
        let nonces = [current.as_str(), previous.as_str()];
        let policy = DpopPolicy { htm: req.method, htu: &htu, access_token: Some(token), nonces: &nonces };
        let checked = verify_dpop(&self.clock, proof, policy).map_err(|e| match e {
            Error::Jwt(JwtError::Nonce) => AuthError::UseNonce,
            _ => AuthError::InvalidProof,
        })?;
        let now = self.clock.now();
        let until = UnixTime(now.0.saturating_add(2 * NONCE_WINDOW_SECS));
        if !self.replay.first_use(&checked.jti, now, until) {
            return Err(AuthError::InvalidProof);
        }
        let record = self.tokens.access_token(&token_hash(token)).await?.ok_or(AuthError::InvalidToken)?;
        if record.expires <= now || record.jkt != checked.jkt {
            return Err(AuthError::InvalidToken);
        }
        Ok(record.principal)
    }
}
