use ciborium::Value;
use p256::ecdsa::signature::Signer;
use secrets_core::encoding::b64_encode;
use sha2::{Digest, Sha256};

pub struct SoftAuthenticator {
    key: p256::ecdsa::SigningKey,
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub origin: String,
}

pub struct Created {
    pub client_data_json: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

pub struct Asserted {
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

fn cbor(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).unwrap_or_default();
    out
}

impl SoftAuthenticator {
    pub fn new(seed: u8, rp_id: &str, origin: &str) -> Option<Self> {
        Some(Self {
            key: p256::ecdsa::SigningKey::from_slice(&[seed.max(1); 32]).ok()?,
            credential_id: vec![seed; 16],
            rp_id: rp_id.into(),
            origin: origin.into(),
        })
    }

    fn client_data(&self, kind: &str, challenge: &[u8]) -> Vec<u8> {
        format!(r#"{{"type":"{kind}","challenge":"{}","origin":"{}"}}"#, b64_encode(challenge), self.origin)
            .into_bytes()
    }

    pub fn auth_data(&self, flags: u8, count: u32, tail: &[u8]) -> Vec<u8> {
        let mut out = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        out.push(flags);
        out.extend_from_slice(&count.to_be_bytes());
        out.extend_from_slice(tail);
        out
    }

    pub fn cose(&self) -> Vec<u8> {
        let point = self.key.verifying_key().to_sec1_point(false);
        cbor(&Value::Map(vec![
            (1.into(), 2.into()),
            (3.into(), (-7).into()),
            ((-1).into(), 1.into()),
            ((-2).into(), Value::Bytes(point.x().map_or_default(|x| x.to_vec()))),
            ((-3).into(), Value::Bytes(point.y().map_or_default(|y| y.to_vec()))),
        ]))
    }

    pub fn attested_data(&self) -> Vec<u8> {
        let mut tail = vec![0; 16];
        tail.extend_from_slice(&u16::try_from(self.credential_id.len()).unwrap_or(0).to_be_bytes());
        tail.extend_from_slice(&self.credential_id);
        tail.extend_from_slice(&self.cose());
        tail
    }

    pub fn create(&self, challenge: &[u8]) -> Created {
        self.create_counted(challenge, 0)
    }

    pub fn create_counted(&self, challenge: &[u8], count: u32) -> Created {
        let auth = self.auth_data(0x45, count, &self.attested_data());
        let attestation_object = cbor(&Value::Map(vec![
            ("fmt".into(), "none".into()),
            ("attStmt".into(), Value::Map(vec![])),
            ("authData".into(), Value::Bytes(auth)),
        ]));
        Created { client_data_json: self.client_data("webauthn.create", challenge), attestation_object }
    }

    pub fn sign_assertion(&self, client_data_json: &[u8], flags: u8, count: u32, tail: &[u8]) -> Asserted {
        let authenticator_data = self.auth_data(flags, count, tail);
        let mut msg = authenticator_data.clone();
        msg.extend_from_slice(&Sha256::digest(client_data_json));
        let sig: p256::ecdsa::Signature = self.key.sign(&msg);
        Asserted {
            client_data_json: client_data_json.to_vec(),
            authenticator_data,
            signature: sig.to_der().as_bytes().to_vec(),
        }
    }

    pub fn get(&self, challenge: &[u8], count: u32) -> Asserted {
        self.sign_assertion(&self.client_data("webauthn.get", challenge), 0x05, count, &[])
    }
}

impl Asserted {
    pub fn input(&self) -> crate::AssertionInput<'_> {
        crate::AssertionInput {
            client_data_json: &self.client_data_json,
            authenticator_data: &self.authenticator_data,
            signature: &self.signature,
        }
    }
}
