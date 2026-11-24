#![allow(clippy::unwrap_used)]

use secrets_core::jose::{DpopRequest, dpop_proof, jwk_thumbprint};
use secrets_core::keys::SigningKey;
use secrets_core::ports::{FixedClock, UnixTime};
use secrets_core::testing::SeqRng;
use secrets_server_app::{
    AccessToken, Auth, AuthError, AuthRequest, MemoryReplayGuard, Principal, TokenStore, token_hash,
};
use secrets_store_tests::fixtures::DEVICE;
use secrets_store_tests::{MemStore, block_on};

const NOW: u64 = 1_795_464_840;
const ISSUER: &str = "https://secrets-api.example.com";
const PATH: &str = "/v1/projects";
const TOKEN: &str = "sat_test_token";

type TestAuth = Auth<MemStore, MemoryReplayGuard, FixedClock>;

fn key() -> SigningKey {
    SigningKey::from_seed(&[9; 32])
}

fn auth_at(now: u64, expires: u64) -> TestAuth {
    let store = MemStore::default();
    let token = AccessToken {
        principal: Principal::Device(DEVICE),
        jkt: jwk_thumbprint(&key().verifying_key()),
        expires: UnixTime(expires),
    };
    block_on(store.put_access_token(&token_hash(TOKEN), &token)).unwrap();
    Auth::new(store, MemoryReplayGuard::default(), FixedClock(UnixTime(now)), [1; 32], ISSUER)
}

fn proof(signer: &SigningKey, seed: u8, method: &str, path: &str, nonce: Option<&str>) -> String {
    let htu = format!("{ISSUER}{path}");
    let req = DpopRequest { htm: method, htu: &htu, access_token: Some(TOKEN), nonce };
    dpop_proof(&mut SeqRng(seed), &FixedClock(UnixTime(NOW)), signer, req).unwrap()
}

fn check(auth: &TestAuth, authorization: Option<&str>, dpop: Option<&str>) -> Result<Principal, AuthError> {
    block_on(auth.authenticate(AuthRequest { method: "GET", path: PATH, authorization, dpop }))
}

const AUTHZ: Option<&str> = Some("DPoP sat_test_token");

#[test]
fn valid_request_authenticates_once() {
    let auth = auth_at(NOW, NOW + 900);
    let p = proof(&key(), 1, "GET", PATH, Some(&auth.nonce()));
    assert_eq!(check(&auth, AUTHZ, Some(&p)), Ok(Principal::Device(DEVICE)));
    assert_eq!(check(&auth, AUTHZ, Some(&p)), Err(AuthError::InvalidProof));
}

#[test]
fn missing_or_wrong_scheme() {
    let auth = auth_at(NOW, NOW + 900);
    let p = proof(&key(), 1, "GET", PATH, Some(&auth.nonce()));
    assert_eq!(check(&auth, None, Some(&p)), Err(AuthError::Missing));
    assert_eq!(check(&auth, AUTHZ, None), Err(AuthError::Missing));
    assert_eq!(check(&auth, Some("Bearer sat_test_token"), Some(&p)), Err(AuthError::Missing));
}

#[test]
fn nonce_windows() {
    let auth = auth_at(NOW, NOW + 900);
    assert_eq!(check(&auth, AUTHZ, Some(&proof(&key(), 1, "GET", PATH, None))), Err(AuthError::UseNonce));
    assert_eq!(check(&auth, AUTHZ, Some(&proof(&key(), 2, "GET", PATH, Some("stale")))), Err(AuthError::UseNonce));
    let earlier = auth_at(NOW - 300, NOW + 900).nonce();
    assert_eq!(
        check(&auth, AUTHZ, Some(&proof(&key(), 3, "GET", PATH, Some(&earlier)))),
        Ok(Principal::Device(DEVICE))
    );
    let too_old = auth_at(NOW - 600, NOW + 900).nonce();
    assert_ne!(too_old, earlier);
    assert_eq!(check(&auth, AUTHZ, Some(&proof(&key(), 4, "GET", PATH, Some(&too_old)))), Err(AuthError::UseNonce));
}

#[test]
fn proof_must_match_request() {
    let auth = auth_at(NOW, NOW + 900);
    let n = auth.nonce();
    assert_eq!(check(&auth, AUTHZ, Some(&proof(&key(), 1, "POST", PATH, Some(&n)))), Err(AuthError::InvalidProof));
    assert_eq!(
        check(&auth, AUTHZ, Some(&proof(&key(), 2, "GET", "/v1/other", Some(&n)))),
        Err(AuthError::InvalidProof)
    );
    assert_eq!(
        check(&auth, Some("DPoP sat_other"), Some(&proof(&key(), 3, "GET", PATH, Some(&n)))),
        Err(AuthError::InvalidProof)
    );
}

#[test]
fn token_must_exist_be_fresh_and_bound_to_the_key() {
    let auth = auth_at(NOW, NOW + 900);
    let other = SigningKey::from_seed(&[8; 32]);
    let n = auth.nonce();
    assert_eq!(check(&auth, AUTHZ, Some(&proof(&other, 1, "GET", PATH, Some(&n)))), Err(AuthError::InvalidToken));
    let expired = auth_at(NOW, NOW);
    let n = expired.nonce();
    assert_eq!(check(&expired, AUTHZ, Some(&proof(&key(), 2, "GET", PATH, Some(&n)))), Err(AuthError::InvalidToken));
    let unknown =
        Auth::new(MemStore::default(), MemoryReplayGuard::default(), FixedClock(UnixTime(NOW)), [1; 32], ISSUER);
    let n = unknown.nonce();
    assert_eq!(check(&unknown, AUTHZ, Some(&proof(&key(), 3, "GET", PATH, Some(&n)))), Err(AuthError::InvalidToken));
}
