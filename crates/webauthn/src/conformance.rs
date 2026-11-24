#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use proptest::prelude::*;
use serde_json::Value as Json;

use super::*;
use crate::testing::SoftAuthenticator;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn field(v: &Json, key: &str) -> Vec<u8> {
    hex(v[key].as_str().unwrap())
}

fn cbor(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).unwrap();
    out
}

fn es256_cose(x: &[u8], y: &[u8]) -> Vec<(Value, Value)> {
    vec![
        (1.into(), 2.into()),
        (3.into(), (-7).into()),
        ((-1).into(), 1.into()),
        ((-2).into(), Value::Bytes(x.to_vec())),
        ((-3).into(), Value::Bytes(y.to_vec())),
    ]
}

fn eddsa_cose(x: &[u8]) -> Vec<(Value, Value)> {
    vec![
        (1.into(), 1.into()),
        (3.into(), (-8).into()),
        ((-1).into(), 6.into()),
        ((-2).into(), Value::Bytes(x.to_vec())),
    ]
}

fn auth_data_of(attestation_object: &[u8]) -> Vec<u8> {
    let v: Value = ciborium::de::from_reader(attestation_object).unwrap();
    text_key(v.as_map().unwrap(), "authData").unwrap().as_bytes().unwrap().clone()
}

fn none_attestation(auth_data: Vec<u8>) -> Vec<u8> {
    cbor(&Value::Map(vec![
        ("fmt".into(), "none".into()),
        ("attStmt".into(), Value::Map(vec![])),
        ("authData".into(), Value::Bytes(auth_data)),
    ]))
}

// W3C Web Authentication Level 3, section 16.

#[derive(PartialEq, Debug)]
enum Expect {
    Valid,
    Registration(WebauthnError),
}

fn expectation(name: &str) -> (Expect, Expect) {
    use Expect::{Registration, Valid};
    let attested = Registration(WebauthnError::Attestation);
    match name {
        "none-es256" | "none-es256-long-credential-id" => (Valid, Valid),
        "none-es256-crossOrigin" | "none-es256-topOrigin" => {
            (Registration(WebauthnError::Origin), Registration(WebauthnError::Origin))
        }
        "packed-self-es256" | "packed-es256" | "packed-eddsa" | "tpm-es256" | "android-key-es256" | "apple-es256"
        | "fido-u2f-es256" => (attested, Valid),
        "packed-es384" | "packed-es512" | "packed-rs256" | "packed-ed448" => {
            (attested, Registration(WebauthnError::PublicKey))
        }
        other => unreachable!("no expectation for {other}"),
    }
}

#[test]
fn every_w3c_vector_has_the_expected_result() {
    let file: Json = serde_json::from_str(include_str!("../tests/vectors/w3c.json")).unwrap();
    let vectors = file["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 15);
    let origins = [file["origin"].as_str().unwrap()];
    let rp = RelyingParty { id: file["rp_id"].as_str().unwrap(), origins: &origins, require_user_verification: false };
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let (as_published, as_none) = expectation(name);
        let (r, a) = (&v["registration"], &v["authentication"]);
        let (challenge, client_data) = (field(r, "challenge"), field(r, "clientDataJSON"));
        let object = field(r, "attestationObject");
        let published = verify_registration(&rp, &challenge, &client_data, &object);
        let published = published.map_or_else(Expect::Registration, |_| Expect::Valid);
        assert_eq!(published, as_published, "{name} as published");
        let none = none_attestation(auth_data_of(&object));
        let reg = match verify_registration(&rp, &challenge, &client_data, &none) {
            Ok(reg) => reg,
            Err(e) => {
                assert_eq!(Expect::Registration(e), as_none, "{name} as none");
                continue;
            }
        };
        assert_eq!(as_none, Expect::Valid, "{name} as none");
        assert_eq!(reg.credential_id, field(r, "credential_id"), "{name}");
        let (client_data, authenticator_data, signature) =
            (field(a, "clientDataJSON"), field(a, "authenticatorData"), field(a, "signature"));
        let input = AssertionInput {
            client_data_json: &client_data,
            authenticator_data: &authenticator_data,
            signature: &signature,
        };
        let challenge = field(a, "challenge");
        assert_eq!(verify_assertion(&rp, &challenge, &reg.public_key, reg.sign_count, input), Ok(0), "{name}");
    }
}

#[test]
fn w3c_cross_origin_assertions_are_rejected_on_the_client_data() {
    let file: Json = serde_json::from_str(include_str!("../tests/vectors/w3c.json")).unwrap();
    let rp = RelyingParty { id: "example.org", origins: &["https://example.org"], require_user_verification: false };
    for v in file["vectors"].as_array().unwrap() {
        if !["none-es256-crossOrigin", "none-es256-topOrigin"].contains(&v["name"].as_str().unwrap()) {
            continue;
        }
        let auth = auth_data_of(&field(&v["registration"], "attestationObject"));
        let key = auth[auth.len() - 77..].to_vec();
        let a = &v["authentication"];
        let (c, d, s) = (field(a, "clientDataJSON"), field(a, "authenticatorData"), field(a, "signature"));
        let input = AssertionInput { client_data_json: &c, authenticator_data: &d, signature: &s };
        let mut message = d.clone();
        message.extend_from_slice(&Sha256::digest(&c));
        assert_eq!(verify_signature(&parse_key(&key).unwrap(), &message, &s), Ok(()), "the signature itself is valid");
        assert_eq!(verify_assertion(&rp, &field(a, "challenge"), &key, 0, input), Err(WebauthnError::Origin));
    }
}

// Wycheproof.

#[test]
fn wycheproof_ecdsa_p256_sha256() {
    let file: Json = serde_json::from_str(include_str!("../tests/vectors/wycheproof_ecdsa.json")).unwrap();
    let tests = file["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 484);
    for t in tests {
        let point = field(t, "key");
        let key = parse_key(&cbor(&Value::Map(es256_cose(&point[1..33], &point[33..]))));
        let ok = key.is_ok_and(|k| verify_signature(&k, &field(t, "msg"), &field(t, "sig")).is_ok());
        assert_eq!(ok, t["result"] == "valid", "tcId {} {}", t["id"], t["flags"]);
    }
}

#[test]
fn wycheproof_ed25519() {
    let file: Json = serde_json::from_str(include_str!("../tests/vectors/wycheproof_ed25519.json")).unwrap();
    let tests = file["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 210);
    for t in tests {
        let key = parse_key(&cbor(&Value::Map(eddsa_cose(&field(t, "key")))));
        let ok = key.is_ok_and(|k| verify_signature(&k, &field(t, "msg"), &field(t, "sig")).is_ok());
        match t["result"].as_str().unwrap() {
            "valid" => assert!(ok, "tcId {} {}", t["id"], t["flags"]),
            "invalid" => assert!(!ok, "tcId {} {}", t["id"], t["flags"]),
            _ => {}
        }
    }
}

// Section 7.1 and 7.2, step by step.

const ORIGIN: &str = "https://secrets.example.com";
const RP: RelyingParty<'static> =
    RelyingParty { id: "secrets.example.com", origins: &[ORIGIN], require_user_verification: true };
const CHALLENGE: &[u8] = &[0x5a; 32];

fn soft() -> SoftAuthenticator {
    SoftAuthenticator::new(5, RP.id, ORIGIN).unwrap()
}

fn client_data(kind: &str, rest: &str) -> Vec<u8> {
    format!(r#"{{"type":"{kind}","challenge":"{}","origin":"{ORIGIN}"{rest}}}"#, b64_encode(CHALLENGE)).into_bytes()
}

fn create_with(client_data: &[u8]) -> Result<Registration, WebauthnError> {
    verify_registration(&RP, CHALLENGE, client_data, &soft().create(CHALLENGE).attestation_object)
}

fn get_with(client_data: &[u8]) -> Result<u32, WebauthnError> {
    let s = soft();
    let reg = create_with(&client_data_create()).unwrap();
    let a = s.sign_assertion(client_data, 0x05, 1, &[]);
    verify_assertion(&RP, CHALLENGE, &reg.public_key, 0, a.input())
}

fn client_data_create() -> Vec<u8> {
    client_data("webauthn.create", "")
}

fn client_data_get() -> Vec<u8> {
    client_data("webauthn.get", "")
}

#[test]
fn client_data_rules_apply_to_both_ceremonies() {
    let b64 = b64_encode(CHALLENGE);
    for (kind, run) in [
        ("webauthn.create", (|cd: &[u8]| create_with(cd).map(|_| ())) as fn(&[u8]) -> Result<(), WebauthnError>),
        ("webauthn.get", |cd: &[u8]| get_with(cd).map(|_| ())),
    ] {
        let ok = |rest: &str| run(&client_data(kind, rest));
        assert_eq!(ok(""), Ok(()));
        assert_eq!(ok(r#","crossOrigin":false"#), Ok(()));
        assert_eq!(ok(r#","extraData":"ignored","nested":{"a":[1,2]}"#), Ok(()));
        assert_eq!(ok(r#","crossOrigin":true"#), Err(WebauthnError::Origin));
        assert_eq!(ok(r#","topOrigin":"https://secrets.example.com""#), Err(WebauthnError::Origin));
        assert_eq!(ok(r#","crossOrigin":false,"topOrigin":"https://evil.example""#), Err(WebauthnError::Origin));
        assert_eq!(ok(r#","topOrigin":null"#), Err(WebauthnError::Origin));
        assert_eq!(ok(r#","crossOrigin":"false""#), Err(WebauthnError::ClientData));
        let raw =
            |t: &str, c: &str, o: &str| run(format!(r#"{{"type":"{t}","challenge":"{c}","origin":"{o}"}}"#).as_bytes());
        for t in ["", "webauthn.Create", "webauthn.Get", "webauthn.create ", "payment.get"] {
            assert_eq!(raw(t, &b64, ORIGIN), Err(WebauthnError::Type), "{t}");
        }
        for c in ["", &b64[1..], &format!("{b64}="), &format!("{b64}A"), &b64.to_lowercase()] {
            assert_eq!(raw(kind, c, ORIGIN), Err(WebauthnError::Challenge), "{c}");
        }
        for o in [
            "",
            "null",
            "http://secrets.example.com",
            "https://secrets.example.com/",
            "https://secrets.example.com:443",
            "https://SECRETS.example.com",
            "https://secrets.example.com.evil.example",
            "https://evil.example",
        ] {
            assert_eq!(raw(kind, &b64, o), Err(WebauthnError::Origin), "{o}");
        }
        let duplicate = client_data(kind, r#","origin":"https://secrets.example.com""#);
        assert_eq!(run(&duplicate), Err(WebauthnError::ClientData));
        for missing in ["type", "challenge", "origin"] {
            let mut v: Json = serde_json::from_slice(&client_data(kind, "")).unwrap();
            v.as_object_mut().unwrap().remove(missing);
            assert_eq!(run(v.to_string().as_bytes()), Err(WebauthnError::ClientData), "{missing}");
        }
        let mut trailing = client_data(kind, "");
        trailing.extend_from_slice(b"{}");
        assert_eq!(run(&trailing), Err(WebauthnError::ClientData));
        let mut bom = "\u{feff}".as_bytes().to_vec();
        bom.extend_from_slice(&client_data(kind, ""));
        assert_eq!(run(&bom), Ok(()));
        let mut two_boms = "\u{feff}".as_bytes().to_vec();
        two_boms.extend_from_slice(&bom);
        assert_eq!(run(&two_boms), Err(WebauthnError::ClientData));
        let mut not_utf8 = client_data(kind, r#","x":"?""#);
        let at = not_utf8.iter().rposition(|b| *b == b'?').unwrap();
        not_utf8[at] = 0xff;
        assert_eq!(run(&not_utf8), Err(WebauthnError::ClientData));
    }
    assert_eq!(create_with(&client_data_get()), Err(WebauthnError::Type));
    assert_eq!(get_with(&client_data_create()), Err(WebauthnError::Type));
}

const ALL_FLAGS: std::ops::RangeInclusive<u8> = 0..=255;

#[test]
fn every_flag_combination_in_registration() {
    let s = soft();
    let ext = cbor(&Value::Map(vec![]));
    for flags in ALL_FLAGS {
        let mut tail = s.attested_data();
        if flags & 0x80 != 0 {
            tail.extend_from_slice(&ext);
        }
        let object = none_attestation(s.auth_data(flags, 0, &tail));
        let got = verify_registration(&RP, CHALLENGE, &client_data_create(), &object);
        let backup_ok = flags & 0x08 != 0 || flags & 0x10 == 0;
        let want = flags & 0x45 == 0x45 && backup_ok;
        assert_eq!(got.is_ok(), want, "{flags:#04x} {got:?}");
    }
}

#[test]
fn every_flag_combination_in_assertion() {
    let s = soft();
    let reg = create_with(&client_data_create()).unwrap();
    let ext = cbor(&Value::Map(vec![]));
    for flags in ALL_FLAGS {
        let tail: &[u8] = if flags & 0x80 != 0 { &ext } else { &[] };
        let a = s.sign_assertion(&client_data_get(), flags, 1, tail);
        let got = verify_assertion(&RP, CHALLENGE, &reg.public_key, 0, a.input());
        let backup_ok = flags & 0x08 != 0 || flags & 0x10 == 0;
        let want = flags & 0x45 == 0x05 && backup_ok;
        assert_eq!(got.is_ok(), want, "{flags:#04x} {got:?}");
    }
}

#[test]
fn assertion_tail_must_be_exactly_the_extension_map() {
    let s = soft();
    let reg = create_with(&client_data_create()).unwrap();
    let run = |flags: u8, tail: &[u8]| {
        let a = s.sign_assertion(&client_data_get(), flags, 1, tail);
        verify_assertion(&RP, CHALLENGE, &reg.public_key, 0, a.input())
    };
    let map = cbor(&Value::Map(vec![("uvm".into(), 1.into())]));
    assert_eq!(run(0x85, &map), Ok(1));
    let mut extra = map.clone();
    extra.push(0);
    for (flags, tail) in [
        (0x05, &map[..]),
        (0x05, &[0][..]),
        (0x85, &[][..]),
        (0x85, &extra[..]),
        (0x85, &[0x01][..]),
        (0x85, &[0xff][..]),
        (0x45, &s.attested_data()[..]),
    ] {
        assert_eq!(run(flags, tail), Err(WebauthnError::AuthenticatorData), "{flags:#04x} {tail:02x?}");
    }
}

#[test]
fn signature_counter_table() {
    let s = soft();
    let reg = create_with(&client_data_create()).unwrap();
    for (stored, sent, want) in [
        (0, 0, Ok(0)),
        (0, 1, Ok(1)),
        (1, 2, Ok(2)),
        (7, u32::MAX, Ok(u32::MAX)),
        (1, 0, Err(WebauthnError::Counter)),
        (1, 1, Err(WebauthnError::Counter)),
        (2, 1, Err(WebauthnError::Counter)),
        (u32::MAX, u32::MAX, Err(WebauthnError::Counter)),
    ] {
        let a = s.sign_assertion(&client_data_get(), 0x05, sent, &[]);
        assert_eq!(verify_assertion(&RP, CHALLENGE, &reg.public_key, stored, a.input()), want, "{stored} {sent}");
    }
    let mut a = s.sign_assertion(&client_data_get(), 0x05, 1, &[]);
    a.signature[10] ^= 1;
    assert_eq!(verify_assertion(&RP, CHALLENGE, &reg.public_key, 5, a.input()), Err(WebauthnError::Signature));
}

#[test]
fn registration_reports_the_authenticator_values() {
    let s = soft();
    let object = none_attestation(s.auth_data(0x45, 0x0102_0304, &s.attested_data()));
    let reg = verify_registration(&RP, CHALLENGE, &client_data_create(), &object).unwrap();
    assert_eq!((reg.sign_count, reg.credential_id, reg.aaguid), (0x0102_0304, s.credential_id, [0; 16]));
}

#[test]
fn credential_id_length_limits() {
    let mut s = soft();
    for (len, ok) in [(0, false), (1, true), (1023, true), (1024, false)] {
        s.credential_id = vec![7; len];
        let object = none_attestation(s.auth_data(0x45, 0, &s.attested_data()));
        assert_eq!(verify_registration(&RP, CHALLENGE, &client_data_create(), &object).is_ok(), ok, "{len}");
    }
}

#[test]
fn attestation_object_shape() {
    let s = soft();
    let auth = Value::Bytes(s.auth_data(0x45, 0, &s.attested_data()));
    let run = |entries: Vec<(Value, Value)>| {
        verify_registration(&RP, CHALLENGE, &client_data_create(), &cbor(&Value::Map(entries))).map(|_| ())
    };
    let base = || -> Vec<(Value, Value)> {
        vec![("fmt".into(), "none".into()), ("attStmt".into(), Value::Map(vec![])), ("authData".into(), auth.clone())]
    };
    assert_eq!(run(base()), Ok(()));
    for i in 0..3 {
        let mut missing = base();
        missing.remove(i);
        assert!(run(missing).is_err(), "{i}");
        let mut duplicate = base();
        duplicate.push(base().swap_remove(i));
        assert_eq!(run(duplicate), Err(WebauthnError::Attestation), "{i}");
    }
    for fmt in ["None", "NONE", "none ", "packed", "fido-u2f", "tpm", "apple", "android-key", ""] {
        let mut v = base();
        v[0].1 = fmt.into();
        assert_eq!(run(v), Err(WebauthnError::Attestation), "{fmt}");
    }
    for stmt in [Value::Null, Value::Array(vec![]), Value::Bytes(vec![]), Value::Map(vec![("a".into(), 1.into())])] {
        let mut v = base();
        v[1].1 = stmt;
        assert_eq!(run(v), Err(WebauthnError::Attestation));
    }
    let mut trailing = cbor(&Value::Map(base()));
    trailing.push(0xf6);
    assert_eq!(verify_registration(&RP, CHALLENGE, &client_data_create(), &trailing), Err(WebauthnError::Attestation));
}

#[test]
fn cose_keys_have_exactly_the_required_parameters() {
    let s = soft();
    let Value::Map(good) = ciborium::de::from_reader(&s.cose()[..]).unwrap() else { unreachable!() };
    let parse = |m: &[(Value, Value)]| parse_key(&cbor(&Value::Map(m.to_vec()))).map(|_| ());
    let ed = eddsa_cose(&ed25519_dalek::SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes());
    for key in [&good, &ed] {
        assert_eq!(parse(key), Ok(()));
        for i in 0..key.len() {
            let mut missing = key.clone();
            missing.remove(i);
            assert_eq!(parse(&missing), Err(WebauthnError::PublicKey), "missing {i}");
            let mut duplicate = key.clone();
            duplicate.push(key[i].clone());
            assert_eq!(parse(&duplicate), Err(WebauthnError::PublicKey), "duplicate {i}");
            let mut wrong = key.clone();
            wrong[i].1 = Value::Text("x".into());
            assert_eq!(parse(&wrong), Err(WebauthnError::PublicKey), "type {i}");
        }
        for extra in [(2.into(), Value::Bytes(vec![1])), (4.into(), Value::Array(vec![])), ("x".into(), 1.into())] {
            let mut v = key.clone();
            v.push(extra);
            assert_eq!(parse(&v), Err(WebauthnError::PublicKey));
        }
        for alg in [-257, -35, -36, -19, -9, -7, -8, 0] {
            let mut v = key.clone();
            if v[1].1 != Value::from(alg) {
                v[1].1 = alg.into();
                assert_eq!(parse(&v), Err(WebauthnError::PublicKey), "{alg}");
            }
        }
        for len in [0, 31, 33] {
            let mut v = key.clone();
            v[3].1 = Value::Bytes(vec![1; len]);
            assert_eq!(parse(&v), Err(WebauthnError::PublicKey), "{len}");
        }
    }
    let mut compressed = good.clone();
    compressed[4].1 = Value::Bool(true);
    assert_eq!(parse(&compressed), Err(WebauthnError::PublicKey));
    let mut swapped = good.clone();
    swapped[3].1 = good[4].1.clone();
    swapped[4].1 = good[3].1.clone();
    assert_eq!(parse(&swapped), Err(WebauthnError::PublicKey));
    assert_eq!(parse(&es256_cose(&[0; 32], &[0; 32])), Err(WebauthnError::PublicKey));
    assert_eq!(parse(&es256_cose(&[0xff; 32], &[0xff; 32])), Err(WebauthnError::PublicKey));
    let mut identity = [0; 32];
    identity[0] = 1;
    assert_eq!(parse(&eddsa_cose(&identity)), Err(WebauthnError::PublicKey));
    assert_eq!(parse(&eddsa_cose(&[0; 32])), Err(WebauthnError::PublicKey));
}

// Tampering.

#[test]
fn every_bit_flip_and_truncation_of_an_assertion_is_rejected() {
    let s = soft();
    let reg = create_with(&client_data_create()).unwrap();
    let cd = client_data_get();
    let a = s.sign_assertion(&cd, 0x05, 1, &[]);
    assert_eq!(verify_assertion(&RP, CHALLENGE, &reg.public_key, 0, a.input()), Ok(1));
    let parts = [a.client_data_json, a.authenticator_data, a.signature, reg.public_key];
    let run = |p: &[Vec<u8>; 4]| {
        let input = AssertionInput { client_data_json: &p[0], authenticator_data: &p[1], signature: &p[2] };
        verify_assertion(&RP, CHALLENGE, &p[3], 0, input)
    };
    for part in 0..4 {
        for bit in 0..parts[part].len() * 8 {
            let mut p = parts.clone();
            p[part][bit / 8] ^= 1 << (bit % 8);
            assert!(run(&p).is_err(), "part {part} bit {bit}");
        }
        for len in 0..parts[part].len() {
            let mut p = parts.clone();
            p[part].truncate(len);
            assert!(run(&p).is_err(), "part {part} length {len}");
        }
        let mut p = parts.clone();
        p[part].push(0);
        assert!(run(&p).is_err(), "part {part} extended");
    }
}

#[test]
fn every_truncation_of_an_attestation_object_is_rejected() {
    let s = soft();
    let object = s.create(CHALLENGE).attestation_object;
    for len in 0..object.len() {
        assert!(verify_registration(&RP, CHALLENGE, &client_data_create(), &object[..len]).is_err(), "{len}");
    }
    let auth = s.auth_data(0x45, 0, &s.attested_data());
    for len in 0..auth.len() {
        let cut = none_attestation(auth[..len].to_vec());
        assert!(verify_registration(&RP, CHALLENGE, &client_data_create(), &cut).is_err(), "{len}");
    }
}

proptest! {
    #[test]
    fn random_bytes_never_verify_or_panic(a in any::<Vec<u8>>(), b in any::<Vec<u8>>(), c in any::<Vec<u8>>(), d in any::<Vec<u8>>()) {
        prop_assert!(verify_registration(&RP, CHALLENGE, &client_data_create(), &a).is_err());
        prop_assert!(verify_registration(&RP, CHALLENGE, &a, &b).is_err());
        prop_assert!(verify_registration(&RP, CHALLENGE, &client_data_create(), &none_attestation(a.clone())).is_err());
        let input = AssertionInput { client_data_json: &a, authenticator_data: &b, signature: &c };
        prop_assert!(verify_assertion(&RP, CHALLENGE, &d, 0, input).is_err());
        prop_assert!(parse_key(&d).is_err());
    }

    #[test]
    fn random_tails_after_valid_headers_never_panic(tail in any::<Vec<u8>>(), flags in any::<u8>()) {
        let s = soft();
        let object = none_attestation(s.auth_data(flags, 0, &tail));
        prop_assert!(verify_registration(&RP, CHALLENGE, &client_data_create(), &object).is_err());
    }
}
