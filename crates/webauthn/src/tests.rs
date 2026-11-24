#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use p256::ecdsa::signature::Signer;

use super::*;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

const VECTOR_RP: RelyingParty<'static> =
    RelyingParty { id: "example.org", origins: &["https://example.org"], require_user_verification: false };

const REG_CHALLENGE: &str = "00c30fb78531c464d2b6771dab8d7b603c01162f2fa486bea70f283ae556e130";
const REG_CLIENT_DATA: &str = "7b2274797065223a22776562617574686e2e637265617465222c226368616c6c656e6765223a22414d4d507434557878475453746e63647134313759447742466938767049612d7077386f4f755657345441222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73652c22657874726144617461223a22636c69656e74446174614a534f4e206d617920626520657874656e6465642077697468206164646974696f6e616c206669656c647320696e20746865206675747572652c207375636820617320746869733a20426b5165446a646354427258426941774a544c453551227d";
const REG_ATTESTATION: &str = "a363666d74646e6f6e656761747453746d74a068617574684461746158a4bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b559000000008446ccb9ab1db374750b2367ff6f3a1f0020f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4a5010203262001215820afefa16f97ca9b2d23eb86ccb64098d20db90856062eb249c33a9b672f26df61225820930a56b87a2fca66334b03458abf879717c12cc68ed73290af2e2664796b9220";
const AUTH_CHALLENGE: &str = "39c0e7521417ba54d43e8dc95174f423dee9bf3cd804ff6d65c857c9abf4d408";
const AUTH_DATA: &str = "bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b51900000000";
const AUTH_CLIENT_DATA: &str = "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a224f63446e55685158756c5455506f334a5558543049393770767a7a59425039745a63685879617630314167222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73657d";
const AUTH_SIGNATURE: &str = "3046022100f50a4e2e4409249c4a853ba361282f09841df4dd4547a13a87780218deffcd380221008480ac0f0b93538174f575bf11a1dd5d78c6e486013f937295ea13653e331e87";
const PACKED_ATTESTATION: &str = "a363666d74667061636b65646761747453746d74a263616c672663736967584630440220067a20754ab925005dbf378097c92120031581c73228d1fb4f5b881bcd7da98302207fc7b147558c7c0eba3af18bd9d121fa3d3a26d17fe3f220272178f473b6006d68617574684461746158a4bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b55d00000000df850e09db6afbdfab51697791506cfc0020455ef34e2043a87db3d4afeb39bbcb6cc32df9347c789a865ecdca129cbef58ca5010203262001215820eb151c8176b225cc651559fecf07af450fd85802046656b34c18f6cf193843c5225820927b8aa427a2be1b8834d233a2d34f61f13bfd44119c325d5896e183fee484f2";

#[test]
fn w3c_vector_none_es256() {
    let reg =
        verify_registration(&VECTOR_RP, &hex(REG_CHALLENGE), &hex(REG_CLIENT_DATA), &hex(REG_ATTESTATION)).unwrap();
    assert_eq!(reg.credential_id, hex("f91f391db4c9b2fde0ea70189cba3fb63f579ba6122b33ad94ff3ec330084be4"));
    assert_eq!(reg.aaguid.to_vec(), hex("8446ccb9ab1db374750b2367ff6f3a1f"));
    assert_eq!(reg.sign_count, 0);
    let input = AssertionInput {
        client_data_json: &hex(AUTH_CLIENT_DATA),
        authenticator_data: &hex(AUTH_DATA),
        signature: &hex(AUTH_SIGNATURE),
    };
    assert_eq!(verify_assertion(&VECTOR_RP, &hex(AUTH_CHALLENGE), &reg.public_key, 0, input), Ok(0));
    let strict = RelyingParty { require_user_verification: true, ..VECTOR_RP };
    assert_eq!(verify_assertion(&strict, &hex(AUTH_CHALLENGE), &reg.public_key, 0, input), Err(WebauthnError::Flags));
    let wrong_rp = RelyingParty { id: "example.com", ..VECTOR_RP };
    assert_eq!(verify_assertion(&wrong_rp, &hex(AUTH_CHALLENGE), &reg.public_key, 0, input), Err(WebauthnError::RpId));
    assert_eq!(
        verify_assertion(&VECTOR_RP, &hex(REG_CHALLENGE), &reg.public_key, 0, input),
        Err(WebauthnError::Challenge)
    );
    let mut sig = hex(AUTH_SIGNATURE);
    let last = sig.len() - 1;
    sig[last] ^= 1;
    let bad = AssertionInput { signature: &sig, ..input };
    assert_eq!(
        verify_assertion(&VECTOR_RP, &hex(AUTH_CHALLENGE), &reg.public_key, 0, bad),
        Err(WebauthnError::Signature)
    );
}

#[test]
fn w3c_packed_attestation_is_rejected() {
    let challenge = hex("7869c2b772d4b58eba9378cf8f29e26cf935aa77df0da89fa99c0bdc0a76f7e5");
    let client = hex(
        "7b2274797065223a22776562617574686e2e637265617465222c226368616c6c656e6765223a2265476e4374334c55745936366b336a506a796e6962506b31716e666644616966715a774c33417032392d55222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73652c22657874726144617461223a22636c69656e74446174614a534f4e206d617920626520657874656e6465642077697468206164646974696f6e616c206669656c647320696e20746865206675747572652c207375636820617320746869733a205539685458764b453255526b4d6e625f307859485667227d",
    );
    assert_eq!(
        verify_registration(&VECTOR_RP, &challenge, &client, &hex(PACKED_ATTESTATION)),
        Err(WebauthnError::Attestation)
    );
}

const RP: RelyingParty<'static> = RelyingParty {
    id: "secrets.example.com",
    origins: &["https://secrets.example.com"],
    require_user_verification: true,
};

enum Soft {
    Es(p256::ecdsa::SigningKey),
    Ed(ed25519_dalek::SigningKey),
}

impl Soft {
    fn cose(&self) -> Vec<u8> {
        let v = match self {
            Self::Es(k) => {
                let point = k.verifying_key().to_sec1_point(false);
                Value::Map(vec![
                    (1.into(), 2.into()),
                    (3.into(), (-7).into()),
                    ((-1).into(), 1.into()),
                    ((-2).into(), Value::Bytes(point.x().unwrap().to_vec())),
                    ((-3).into(), Value::Bytes(point.y().unwrap().to_vec())),
                ])
            }
            Self::Ed(k) => Value::Map(vec![
                (1.into(), 1.into()),
                (3.into(), (-8).into()),
                ((-1).into(), 6.into()),
                ((-2).into(), Value::Bytes(k.verifying_key().to_bytes().to_vec())),
            ]),
        };
        let mut out = Vec::new();
        ciborium::ser::into_writer(&v, &mut out).unwrap();
        out
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::Es(k) => {
                let sig: p256::ecdsa::Signature = k.sign(msg);
                sig.to_der().as_bytes().to_vec()
            }
            Self::Ed(k) => ed25519_dalek::Signer::sign(k, msg).to_bytes().to_vec(),
        }
    }
}

fn es() -> Soft {
    Soft::Es(p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap())
}

fn ed() -> Soft {
    Soft::Ed(ed25519_dalek::SigningKey::from_bytes(&[8; 32]))
}

fn client_data(kind: &str, challenge: &[u8], origin: &str, extra: &str) -> Vec<u8> {
    format!(r#"{{"type":"{kind}","challenge":"{}","origin":"{origin}"{extra}}}"#, b64_encode(challenge)).into_bytes()
}

fn auth_data(rp_id: &str, flags: u8, count: u32, tail: &[u8]) -> Vec<u8> {
    let mut out = Sha256::digest(rp_id.as_bytes()).to_vec();
    out.push(flags);
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(tail);
    out
}

fn attested(soft: &Soft, cred: &[u8]) -> Vec<u8> {
    let mut tail = vec![0x11; 16];
    tail.extend_from_slice(&u16::try_from(cred.len()).unwrap().to_be_bytes());
    tail.extend_from_slice(cred);
    tail.extend_from_slice(&soft.cose());
    tail
}

fn attestation(fmt: &str, statement: Value, auth: Vec<u8>) -> Vec<u8> {
    let v = Value::Map(vec![
        ("fmt".into(), fmt.into()),
        ("attStmt".into(), statement),
        ("authData".into(), Value::Bytes(auth)),
    ]);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&v, &mut out).unwrap();
    out
}

fn register(soft: &Soft) -> Registration {
    let auth = auth_data(RP.id, 0x45, 3, &attested(soft, b"cred-1"));
    let att = attestation("none", Value::Map(vec![]), auth);
    verify_registration(
        &RP,
        b"challenge-1",
        &client_data("webauthn.create", b"challenge-1", "https://secrets.example.com", ""),
        &att,
    )
    .unwrap()
}

fn assert_with(
    soft: &Soft,
    reg: &Registration,
    stored: u32,
    count: u32,
    flags: u8,
    cd: &[u8],
) -> Result<u32, WebauthnError> {
    let auth = auth_data(RP.id, flags, count, &[]);
    let mut msg = auth.clone();
    msg.extend_from_slice(&Sha256::digest(cd));
    let sig = soft.sign(&msg);
    verify_assertion(
        &RP,
        b"challenge-2",
        &reg.public_key,
        stored,
        AssertionInput { client_data_json: cd, authenticator_data: &auth, signature: &sig },
    )
}

#[test]
fn soft_authenticators_register_and_assert() {
    for soft in [es(), ed()] {
        let reg = register(&soft);
        assert_eq!((reg.credential_id.as_slice(), reg.sign_count), (&b"cred-1"[..], 3));
        let cd = client_data("webauthn.get", b"challenge-2", "https://secrets.example.com", r#","crossOrigin":false"#);
        assert_eq!(assert_with(&soft, &reg, 3, 4, 0x05, &cd), Ok(4));
        assert_eq!(assert_with(&soft, &reg, 4, 4, 0x05, &cd), Err(WebauthnError::Counter));
        assert_eq!(assert_with(&soft, &reg, 0, 0, 0x05, &cd), Ok(0));
        assert_eq!(assert_with(&soft, &reg, 3, 4, 0x01, &cd), Err(WebauthnError::Flags));
        assert_eq!(assert_with(&soft, &reg, 3, 4, 0x04, &cd), Err(WebauthnError::Flags));
        let other = if matches!(soft, Soft::Es(_)) { es_other() } else { ed_other() };
        assert_eq!(assert_with(&other, &reg, 3, 4, 0x05, &cd), Err(WebauthnError::Signature));
    }
}

fn es_other() -> Soft {
    Soft::Es(p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap())
}

fn ed_other() -> Soft {
    Soft::Ed(ed25519_dalek::SigningKey::from_bytes(&[10; 32]))
}

#[test]
fn client_data_checks() {
    let soft = es();
    let reg = register(&soft);
    let cases = [
        (client_data("webauthn.create", b"challenge-2", "https://secrets.example.com", ""), WebauthnError::Type),
        (client_data("webauthn.get", b"other", "https://secrets.example.com", ""), WebauthnError::Challenge),
        (client_data("webauthn.get", b"challenge-2", "https://evil.example.com", ""), WebauthnError::Origin),
        (
            client_data("webauthn.get", b"challenge-2", "https://secrets.example.com", r#","crossOrigin":true"#),
            WebauthnError::Origin,
        ),
        (b"not json".to_vec(), WebauthnError::ClientData),
    ];
    for (cd, err) in cases {
        assert_eq!(assert_with(&soft, &reg, 3, 4, 0x05, &cd), Err(err));
    }
}

#[test]
fn registration_rejections() {
    let soft = es();
    let cd = client_data("webauthn.create", b"c", "https://secrets.example.com", "");
    let reg = |att: &[u8]| verify_registration(&RP, b"c", &cd, att);
    let good_tail = attested(&soft, b"id");
    let att = |fmt: &str, stmt: Value, flags: u8, tail: &[u8]| attestation(fmt, stmt, auth_data(RP.id, flags, 0, tail));
    assert!(reg(&att("none", Value::Map(vec![]), 0x45, &good_tail)).is_ok());
    assert_eq!(reg(&att("packed", Value::Map(vec![]), 0x45, &good_tail)), Err(WebauthnError::Attestation));
    assert_eq!(
        reg(&att("none", Value::Map(vec![("x".into(), 1.into())]), 0x45, &good_tail)),
        Err(WebauthnError::Attestation)
    );
    assert_eq!(reg(&att("none", Value::Map(vec![]), 0x05, &good_tail)), Err(WebauthnError::AuthenticatorData));
    assert_eq!(reg(&att("none", Value::Map(vec![]), 0x41, &good_tail)), Err(WebauthnError::Flags));
    let mut trailing = good_tail.clone();
    trailing.push(0);
    assert_eq!(reg(&att("none", Value::Map(vec![]), 0x45, &trailing)), Err(WebauthnError::AuthenticatorData));
    let mut ext = good_tail.clone();
    let mut ext_map = Vec::new();
    ciborium::ser::into_writer(&Value::Map(vec![("credProtect".into(), 1.into())]), &mut ext_map).unwrap();
    ext.extend_from_slice(&ext_map);
    assert!(reg(&att("none", Value::Map(vec![]), 0xc5, &ext)).is_ok());
    let wrong_rp = attestation("none", Value::Map(vec![]), auth_data("example.com", 0x45, 0, &good_tail));
    assert_eq!(reg(&wrong_rp), Err(WebauthnError::RpId));
    let mut rs256 = vec![0x11; 16];
    rs256.extend_from_slice(&2u16.to_be_bytes());
    rs256.extend_from_slice(b"id");
    let mut key = Vec::new();
    ciborium::ser::into_writer(&Value::Map(vec![(1.into(), 3.into()), (3.into(), (-257).into())]), &mut key).unwrap();
    rs256.extend_from_slice(&key);
    assert_eq!(reg(&att("none", Value::Map(vec![]), 0x45, &rs256)), Err(WebauthnError::PublicKey));
    let mut off_curve = vec![0x11; 16];
    off_curve.extend_from_slice(&2u16.to_be_bytes());
    off_curve.extend_from_slice(b"id");
    let mut key = Vec::new();
    let bad = Value::Map(vec![
        (1.into(), 2.into()),
        (3.into(), (-7).into()),
        ((-1).into(), 1.into()),
        ((-2).into(), Value::Bytes(vec![1; 32])),
        ((-3).into(), Value::Bytes(vec![2; 32])),
    ]);
    ciborium::ser::into_writer(&bad, &mut key).unwrap();
    off_curve.extend_from_slice(&key);
    assert_eq!(reg(&att("none", Value::Map(vec![]), 0x45, &off_curve)), Err(WebauthnError::PublicKey));
    assert_eq!(reg(b"\xff"), Err(WebauthnError::Attestation));
}
