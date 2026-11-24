use super::*;
use crate::keys::tests::SeqRng;
use crate::ports::FixedClock;

const RFC8032_SEED: [u8; 32] = *b"\x9d\x61\xb1\x9d\xef\xfd\x5a\x60\xba\x84\x4a\xf4\x92\xec\x2c\xc4\x44\x49\xc5\x69\x7b\x32\x69\x19\x70\x3b\xac\x03\x1c\xae\x7f\x60";
const NOW: u64 = 1_795_464_840;
const HTU: &str = "https://secrets-api.example.com/v1/projects";
const TOKEN_URL: &str = "https://secrets-api.example.com/oauth/token";

fn key() -> SigningKey {
    SigningKey::from_seed(&RFC8032_SEED)
}

fn at(t: u64) -> FixedClock {
    FixedClock(UnixTime(t))
}

fn proof(token: Option<&str>, nonce: Option<&str>) -> String {
    let req = DpopRequest { htm: "GET", htu: HTU, access_token: token, nonce };
    dpop_proof(&mut SeqRng(1), &at(NOW), &key(), req).unwrap()
}

fn policy<'a>(token: Option<&'a str>, nonces: &'a [&'a str]) -> DpopPolicy<'a> {
    DpopPolicy { htm: "GET", htu: HTU, access_token: token, nonces }
}

fn forge(key: &SigningKey, header: &serde_json::Value, payload: &serde_json::Value) -> String {
    let mut out = b64_encode(&serde_json::to_vec(header).unwrap());
    out.push('.');
    out.push_str(&b64_encode(&serde_json::to_vec(payload).unwrap()));
    let sig = key.sign_raw(out.as_bytes());
    out.push('.');
    out.push_str(&b64_encode(&sig.0));
    out
}

fn dpop_header(key: &SigningKey) -> serde_json::Value {
    serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "EdDSA",
        "jwk": { "kty": "OKP", "crv": "Ed25519", "x": b64_encode(key.verifying_key().as_bytes()) },
    })
}

fn dpop_payload() -> serde_json::Value {
    serde_json::json!({ "jti": "abc", "htm": "GET", "htu": HTU, "iat": NOW })
}

#[allow(clippy::unnecessary_wraps)]
fn jwt(e: JwtError) -> Option<Error> {
    Some(Error::Jwt(e))
}

#[test]
fn rfc8037_thumbprint_and_signature() {
    assert_eq!(b64_encode(&jwk_thumbprint(&key().verifying_key())), "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
    let jws = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";
    let parts = split(jws).unwrap();
    assert_eq!(parts.payload, b"Example of Ed25519 signing");
    assert_eq!(key().verifying_key().verify_raw(parts.signing_input.as_bytes(), &parts.sig), Ok(()));
}

#[test]
fn rfc9449_access_token_hash() {
    assert_eq!(
        access_token_hash("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"),
        "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"
    );
}

#[test]
fn dpop_round_trip() {
    let p = proof(Some("sat_x"), Some("n1"));
    let out = verify_dpop(&at(NOW), &p, policy(Some("sat_x"), &["n0", "n1"])).unwrap();
    assert_eq!(out.jkt, jwk_thumbprint(&key().verifying_key()));
    assert_eq!(out.key, key().verifying_key());
    assert_eq!(out.iat, UnixTime(NOW));
    assert_eq!(out.jti.len(), 22);
}

#[test]
fn dpop_jti_comes_from_the_rng() {
    let req = DpopRequest { htm: "GET", htu: HTU, access_token: None, nonce: None };
    let a = dpop_proof(&mut SeqRng(1), &at(NOW), &key(), req).unwrap();
    let b = dpop_proof(&mut SeqRng(2), &at(NOW), &key(), req).unwrap();
    let jti = |p: &str| verify_dpop(&at(NOW), p, policy(None, &[])).unwrap().jti;
    assert_ne!(jti(&a), jti(&b));
}

#[test]
fn dpop_request_binding() {
    let p = proof(None, None);
    let check = |pol: DpopPolicy<'_>| verify_dpop(&at(NOW), &p, pol).err();
    assert_eq!(check(DpopPolicy { htm: "POST", ..policy(None, &[]) }), jwt(JwtError::Claims));
    assert_eq!(
        check(DpopPolicy { htu: "https://secrets-api.example.com/v1/project", ..policy(None, &[]) }),
        jwt(JwtError::Claims)
    );
    assert_eq!(check(policy(Some("sat_x"), &[])), jwt(JwtError::AccessTokenHash));
    let with_token = proof(Some("sat_x"), None);
    assert_eq!(verify_dpop(&at(NOW), &with_token, policy(Some("sat_y"), &[])).err(), jwt(JwtError::AccessTokenHash));
    assert_eq!(verify_dpop(&at(NOW), &with_token, policy(None, &[])).err(), jwt(JwtError::AccessTokenHash));
}

#[test]
fn dpop_time_window() {
    let p = proof(None, None);
    for t in [NOW - 60, NOW, NOW + 60] {
        assert!(verify_dpop(&at(t), &p, policy(None, &[])).is_ok(), "{t}");
    }
    for t in [NOW - 61, NOW + 61, 0, u64::MAX] {
        assert_eq!(verify_dpop(&at(t), &p, policy(None, &[])).err(), jwt(JwtError::Time), "{t}");
    }
}

#[test]
fn dpop_nonce() {
    assert_eq!(verify_dpop(&at(NOW), &proof(None, None), policy(None, &["n1"])).err(), jwt(JwtError::Nonce));
    assert_eq!(
        verify_dpop(&at(NOW), &proof(None, Some("n9")), policy(None, &["n1", "n2"])).err(),
        jwt(JwtError::Nonce)
    );
    assert!(verify_dpop(&at(NOW), &proof(None, Some("n2")), policy(None, &["n1", "n2"])).is_ok());
}

#[test]
fn dpop_rejects_bad_headers_and_tampering() {
    let k = key();
    let ok = forge(&k, &dpop_header(&k), &dpop_payload());
    assert!(verify_dpop(&at(NOW), &ok, policy(None, &[])).is_ok());
    let header_with = |field: &str, value: serde_json::Value| {
        let mut h = dpop_header(&k);
        h[field] = value;
        forge(&k, &h, &dpop_payload())
    };
    let bad = [
        header_with("typ", "JWT".into()),
        header_with("typ", serde_json::Value::Null),
        header_with("alg", "none".into()),
        header_with("alg", "ES256".into()),
        header_with(
            "jwk",
            serde_json::json!({ "kty": "EC", "crv": "Ed25519", "x": b64_encode(k.verifying_key().as_bytes()) }),
        ),
        header_with(
            "jwk",
            serde_json::json!({ "kty": "OKP", "crv": "X25519", "x": b64_encode(k.verifying_key().as_bytes()) }),
        ),
        header_with(
            "jwk",
            serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": b64_encode(k.verifying_key().as_bytes()), "d": "secret" }),
        ),
        header_with("jwk", serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": "AAAA" })),
    ];
    for p in &bad {
        assert_eq!(verify_dpop(&at(NOW), p, policy(None, &[])).err(), jwt(JwtError::UnsupportedHeader), "{p}");
    }
    let mut no_jwk = dpop_header(&k);
    no_jwk.as_object_mut().unwrap().remove("jwk");
    assert_eq!(
        verify_dpop(&at(NOW), &forge(&k, &no_jwk, &dpop_payload()), policy(None, &[])).err(),
        jwt(JwtError::UnsupportedHeader)
    );

    let other = SigningKey::from_seed(&[7; 32]);
    let wrong_signer = forge(&other, &dpop_header(&k), &dpop_payload());
    assert_eq!(verify_dpop(&at(NOW), &wrong_signer, policy(None, &[])).err(), Some(Error::BadSignature));
    let (head, sig) = ok.rsplit_once('.').unwrap();
    let (h, _) = head.split_once('.').unwrap();
    let mut changed = dpop_payload();
    changed["htm"] = "POST".into();
    let spliced = std::format!("{h}.{}.{sig}", b64_encode(&serde_json::to_vec(&changed).unwrap()));
    assert_eq!(verify_dpop(&at(NOW), &spliced, policy(None, &[])).err(), Some(Error::BadSignature));

    let mut empty_jti = dpop_payload();
    empty_jti["jti"] = "".into();
    assert_eq!(
        verify_dpop(&at(NOW), &forge(&k, &dpop_header(&k), &empty_jti), policy(None, &[])).err(),
        jwt(JwtError::Claims)
    );
    let mut no_iat = dpop_payload();
    no_iat.as_object_mut().unwrap().remove("iat");
    assert_eq!(
        verify_dpop(&at(NOW), &forge(&k, &dpop_header(&k), &no_iat), policy(None, &[])).err(),
        jwt(JwtError::Malformed)
    );
}

#[test]
fn malformed_compact_serialization() {
    let ok = proof(None, None);
    let cases = [
        String::new(),
        String::from("a.b"),
        std::format!("{ok}.x"),
        ok.replacen('.', "!", 1),
        std::format!("{ok}="),
        "a".repeat(MAX_JWT_LEN + 1),
    ];
    for c in &cases {
        assert_eq!(verify_dpop(&at(NOW), c, policy(None, &[])).err(), jwt(JwtError::Malformed), "{c}");
    }
}

fn device() -> Id<Device> {
    Id::from_bytes([5; 16])
}

fn assertion(t: u64) -> String {
    bearer_assertion(&mut SeqRng(3), &at(t), &key(), &device(), TOKEN_URL).unwrap()
}

#[test]
fn assertion_round_trip() {
    let a = assertion(NOW);
    assert_eq!(assertion_issuer(&a), Ok(device()));
    let out = verify_assertion(&at(NOW), &a, &key().verifying_key(), &device(), TOKEN_URL).unwrap();
    assert_eq!(out.device, device());
    assert_eq!(out.exp, UnixTime(NOW + 300));
    assert_eq!(out.jti.len(), 22);
}

#[test]
fn assertion_rules() {
    let vk = key().verifying_key();
    let a = assertion(NOW);
    let verify =
        |t: u64, jwt: &str, device: &Id<Device>, aud: &str| verify_assertion(&at(t), jwt, &vk, device, aud).err();
    assert_eq!(verify(NOW, &a, &Id::from_bytes([6; 16]), TOKEN_URL), jwt(JwtError::Claims));
    assert_eq!(verify(NOW, &a, &device(), "https://other.example.com/oauth/token"), jwt(JwtError::Claims));
    assert_eq!(verify(NOW + 299, &a, &device(), TOKEN_URL), None);
    assert_eq!(verify(NOW + 300, &a, &device(), TOKEN_URL), jwt(JwtError::Time));
    assert_eq!(verify(NOW - 60, &a, &device(), TOKEN_URL), None);
    assert_eq!(verify(NOW - 61, &a, &device(), TOKEN_URL), jwt(JwtError::Time));
    let other = SigningKey::from_seed(&[7; 32]);
    assert_eq!(
        verify_assertion(&at(NOW), &a, &other.verifying_key(), &device(), TOKEN_URL).err(),
        Some(Error::BadSignature)
    );
}

#[test]
fn assertion_claim_shapes() {
    let k = key();
    let id = device().encode();
    let header = serde_json::json!({ "alg": "EdDSA", "typ": "JWT" });
    let claims = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut c = serde_json::json!({ "iss": id.as_str(), "sub": id.as_str(), "aud": TOKEN_URL, "iat": NOW, "exp": NOW + 300, "jti": "j" });
        f(&mut c);
        c
    };
    let verify = |h: &serde_json::Value, c: &serde_json::Value| {
        verify_assertion(&at(NOW), &forge(&k, h, c), &k.verifying_key(), &device(), TOKEN_URL).err()
    };
    assert_eq!(verify(&header, &claims(&|_| {})), None);
    assert_eq!(verify(&serde_json::json!({ "alg": "EdDSA" }), &claims(&|_| {})), None);
    assert_eq!(verify(&header, &claims(&|c| c["aud"] = serde_json::json!(["x", TOKEN_URL]))), None);
    assert_eq!(verify(&header, &claims(&|c| c["aud"] = serde_json::json!(["x"]))), jwt(JwtError::Claims));
    assert_eq!(verify(&header, &claims(&|c| c["sub"] = "dev_other".into())), jwt(JwtError::Claims));
    assert_eq!(verify(&header, &claims(&|c| c["exp"] = (NOW + 301).into())), jwt(JwtError::Time));
    assert_eq!(verify(&header, &claims(&|c| c["exp"] = NOW.into())), jwt(JwtError::Time));
    assert_eq!(
        verify(
            &header,
            &claims(&|c| {
                c["iat"] = (NOW + 61).into();
                c["exp"] = (NOW + 200).into();
            })
        ),
        jwt(JwtError::Time)
    );
    assert_eq!(verify(&header, &claims(&|c| c["jti"] = "".into())), jwt(JwtError::Claims));
    assert_eq!(verify(&serde_json::json!({ "alg": "none" }), &claims(&|_| {})), jwt(JwtError::UnsupportedHeader));
    assert_eq!(
        verify(&serde_json::json!({ "alg": "EdDSA", "typ": "dpop+jwt" }), &claims(&|_| {})),
        jwt(JwtError::UnsupportedHeader)
    );
    assert_eq!(verify(&dpop_header(&k), &claims(&|_| {})), jwt(JwtError::UnsupportedHeader));
    assert_eq!(assertion_issuer("x.e30.x"), Err(Error::Jwt(JwtError::Malformed)));
}
