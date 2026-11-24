#![allow(clippy::unwrap_used)]

use secrets_core::jose::{DpopRequest, dpop_proof, jwk_thumbprint};
use secrets_core::keys::SigningKey;
use secrets_core::ports::{FixedClock, UnixTime};
use secrets_core::testing::SeqRng;
use secrets_core::wrap::Sealed;
use secrets_server_app::{
    AccessToken, AuthError, AuthRequest, Caller, DeviceOwner, DeviceRecord, DeviceRequest, DeviceStore, Principal,
    Scope, TokenStore, token_hash,
};
use secrets_store_tests::block_on;
use secrets_store_tests::fixtures::{DEVICE, ISSUER, MemApp, NOW, Person, device_keys, mem_app};

const PATH: &str = "/v1/projects";
const TOKEN: &str = "sat_test_token";
const AUTHZ: Option<&str> = Some("DPoP sat_test_token");
const CALLER: Caller = Caller { principal: Principal::Device(DEVICE), device: Some(DEVICE), session: None, ip: None };

fn key() -> SigningKey {
    SigningKey::from_seed(&[9; 32])
}

fn with_token(expires: u64) -> MemApp {
    let m = mem_app();
    block_on(async {
        let fpr = device_keys().public().fingerprint();
        let request = DeviceRequest {
            device_id: DEVICE,
            scope: Scope::User,
            name: "d".into(),
            fpr,
            client_info: String::new(),
            created: 0,
            expires: 1,
        };
        let device = DeviceRecord {
            id: DEVICE,
            owner: DeviceOwner::User(Person::new(1).id),
            name: "d".into(),
            fpr,
            created: UnixTime(0),
            revoked: false,
        };
        m.store.create_device_request(&[1; 32], &[2; 32], &request).await.unwrap();
        let sealed = Sealed { enc: [0; 32], ciphertext: [0; 64], tag: [0; 16] };
        m.store.approve_user_device(&[2; 32], &device, &sealed, &[]).await.unwrap();
    });
    let token = AccessToken {
        principal: Principal::Device(DEVICE),
        device: Some(DEVICE),
        session: None,
        jkt: jwk_thumbprint(&key().verifying_key()),
        expires: UnixTime(expires),
    };
    block_on(m.store.put_access_token(&token_hash(TOKEN), &token)).unwrap();
    m
}

fn proof(signer: &SigningKey, seed: u8, method: &str, path: &str, nonce: Option<&str>) -> String {
    let htu = format!("{ISSUER}{path}");
    let req = DpopRequest { htm: method, htu: &htu, access_token: Some(TOKEN), nonce };
    dpop_proof(&mut SeqRng(seed), &FixedClock(UnixTime(NOW)), signer, req).unwrap()
}

fn check(m: &MemApp, authorization: Option<&str>, dpop: Option<&str>) -> Result<Caller, AuthError> {
    block_on(m.app.authenticate(AuthRequest { method: "GET", path: PATH, authorization, dpop, ip: None }))
}

#[test]
fn valid_request_authenticates_once() {
    let m = with_token(NOW + 900);
    let p = proof(&key(), 1, "GET", PATH, Some(&m.app.nonce()));
    assert_eq!(check(&m, AUTHZ, Some(&p)), Ok(CALLER));
    assert_eq!(check(&m, AUTHZ, Some(&p)), Err(AuthError::InvalidProof));
}

#[test]
fn missing_or_wrong_scheme() {
    let m = with_token(NOW + 900);
    let p = proof(&key(), 1, "GET", PATH, Some(&m.app.nonce()));
    assert_eq!(check(&m, None, Some(&p)), Err(AuthError::Missing));
    assert_eq!(check(&m, AUTHZ, None), Err(AuthError::Missing));
    assert_eq!(check(&m, Some("Bearer sat_test_token"), Some(&p)), Err(AuthError::Missing));
}

#[test]
fn nonce_windows() {
    let m = with_token(NOW + 900);
    assert_eq!(check(&m, AUTHZ, Some(&proof(&key(), 1, "GET", PATH, None))), Err(AuthError::UseNonce));
    assert_eq!(check(&m, AUTHZ, Some(&proof(&key(), 2, "GET", PATH, Some("stale")))), Err(AuthError::UseNonce));
}

#[test]
fn previous_window_nonce_is_accepted_and_older_is_not() {
    let m = with_token(NOW + 900);
    let base = NOW - NOW % 300;
    m.clock.set(base);
    let window_0 = m.app.nonce();
    m.clock.set(base + 300);
    let window_1 = m.app.nonce();
    m.clock.set(base + 300 + 30);
    let at = |seed, nonce: &str| {
        let htu = format!("{ISSUER}{PATH}");
        let req = DpopRequest { htm: "GET", htu: &htu, access_token: Some(TOKEN), nonce: Some(nonce) };
        dpop_proof(&mut SeqRng(seed), &FixedClock(UnixTime(base + 330)), &key(), req).unwrap()
    };
    assert_eq!(check(&m, AUTHZ, Some(&at(1, &window_0))), Ok(CALLER));
    assert_eq!(check(&m, AUTHZ, Some(&at(2, &window_1))), Ok(CALLER));
    m.clock.set(base + 600 + 30);
    let late = |seed, nonce: &str| {
        let htu = format!("{ISSUER}{PATH}");
        let req = DpopRequest { htm: "GET", htu: &htu, access_token: Some(TOKEN), nonce: Some(nonce) };
        dpop_proof(&mut SeqRng(seed), &FixedClock(UnixTime(base + 630)), &key(), req).unwrap()
    };
    assert_eq!(check(&m, AUTHZ, Some(&late(3, &window_0))), Err(AuthError::UseNonce));
}

#[test]
fn proof_must_match_request() {
    let m = with_token(NOW + 900);
    let n = m.app.nonce();
    assert_eq!(check(&m, AUTHZ, Some(&proof(&key(), 1, "POST", PATH, Some(&n)))), Err(AuthError::InvalidProof));
    assert_eq!(check(&m, AUTHZ, Some(&proof(&key(), 2, "GET", "/v1/other", Some(&n)))), Err(AuthError::InvalidProof));
    let other_token = Some("DPoP sat_other");
    assert_eq!(check(&m, other_token, Some(&proof(&key(), 3, "GET", PATH, Some(&n)))), Err(AuthError::InvalidProof));
}

#[test]
fn token_must_exist_be_fresh_and_bound_to_the_key() {
    let m = with_token(NOW + 900);
    let n = m.app.nonce();
    let other = SigningKey::from_seed(&[8; 32]);
    assert_eq!(check(&m, AUTHZ, Some(&proof(&other, 1, "GET", PATH, Some(&n)))), Err(AuthError::InvalidToken));
    let expired = with_token(NOW);
    let n = expired.app.nonce();
    assert_eq!(check(&expired, AUTHZ, Some(&proof(&key(), 2, "GET", PATH, Some(&n)))), Err(AuthError::InvalidToken));
    let unknown = mem_app();
    let n = unknown.app.nonce();
    assert_eq!(check(&unknown, AUTHZ, Some(&proof(&key(), 3, "GET", PATH, Some(&n)))), Err(AuthError::InvalidToken));
}

#[test]
fn a_revoked_or_unknown_device_is_refused_even_with_a_stored_token() {
    let m = with_token(NOW + 900);
    let store = |hash: &str, device| {
        let token = AccessToken {
            principal: Principal::Device(DEVICE),
            device: Some(device),
            session: None,
            jkt: jwk_thumbprint(&key().verifying_key()),
            expires: UnixTime(NOW + 900),
        };
        block_on(m.store.put_access_token(&token_hash(hash), &token)).unwrap();
    };
    block_on(m.store.revoke_device(&DEVICE, &[], &[])).unwrap();
    let n = m.app.nonce();
    assert_eq!(check(&m, AUTHZ, Some(&proof(&key(), 1, "GET", PATH, Some(&n)))), Err(AuthError::InvalidToken));
    store(TOKEN, DEVICE);
    assert_eq!(check(&m, AUTHZ, Some(&proof(&key(), 2, "GET", PATH, Some(&n)))), Err(AuthError::InvalidToken));
    let other = with_token(NOW + 900);
    let unknown = secrets_core::id::Id::from_bytes([99; 16]);
    let token = AccessToken {
        principal: Principal::Device(unknown),
        device: Some(unknown),
        session: None,
        jkt: jwk_thumbprint(&key().verifying_key()),
        expires: UnixTime(NOW + 900),
    };
    block_on(other.store.put_access_token(&token_hash("sat_unknown"), &token)).unwrap();
    let htu = format!("{ISSUER}{PATH}");
    let nonce = other.app.nonce();
    let req = DpopRequest { htm: "GET", htu: &htu, access_token: Some("sat_unknown"), nonce: Some(&nonce) };
    let p = dpop_proof(&mut SeqRng(5), &FixedClock(UnixTime(NOW)), &key(), req).unwrap();
    assert_eq!(check(&other, Some("DPoP sat_unknown"), Some(&p)), Err(AuthError::InvalidToken));
}
