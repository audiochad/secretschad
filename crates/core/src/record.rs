use alloc::string::String;
use alloc::vec::Vec;

use hmac::{KeyInit, Mac};
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Error;
use crate::aead::{NONCE_LEN, TAG_LEN, hkdf_sha256, open_in_place, seal_in_place};
use crate::encoding::aad;
use crate::envelope::EnvKey;
use crate::id::{Device, Env, Id, Project, Secret, User};
use crate::keys::{Purpose, Signature, SigningKey, VerifyingKey};
use crate::ports::Clock;
use crate::time::rfc3339;
use crate::value::{SecretType, TypedValue, stored_value, validate_value};

pub const MAX_NAME_LEN: usize = 128;
pub const MAX_VALUE_LEN: usize = 65_536;
pub const HASH_LEN: usize = 32;

pub struct EnvSubkeys {
    value: Zeroizing<[u8; 32]>,
    name: Zeroizing<[u8; 32]>,
    name_mac: Zeroizing<[u8; 32]>,
}

impl EnvSubkeys {
    pub fn derive(key: &EnvKey, env: &Id<Env>, epoch: u32) -> Result<Self, Error> {
        let env = env.encode();
        let sub = |purpose: &[u8]| -> Result<Zeroizing<[u8; 32]>, Error> {
            let info = aad(b"secrets/v1/ek-subkey", &[purpose, env.as_str().as_bytes(), &epoch.to_be_bytes()])?;
            hkdf_sha256(key.as_bytes(), None, &info)
        };
        Ok(Self { value: sub(b"value")?, name: sub(b"name")?, name_mac: sub(b"name-mac")? })
    }

    pub fn name_hmac(&self, name: &str) -> Result<[u8; HASH_LEN], Error> {
        let mut mac = hmac::Hmac::<Sha256>::new_from_slice(self.name_mac.as_ref()).map_err(|_| Error::Crypto)?;
        mac.update(name.as_bytes());
        Ok(mac.finalize().into_bytes().into())
    }
}

impl core::fmt::Debug for EnvSubkeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EnvSubkeys(..)")
    }
}

pub fn validate_name(name: &str) -> Result<(), Error> {
    let bytes = name.as_bytes();
    let valid_first = bytes.first().is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_');
    let valid_rest = bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if valid_first && valid_rest && bytes.len() <= MAX_NAME_LEN { Ok(()) } else { Err(Error::InvalidName) }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "lowercase")]
pub enum Writer {
    User(Id<User>),
    Device(Id<Device>),
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RecordBody {
    pub project_id: Id<Project>,
    pub env_id: Id<Env>,
    pub secret_id: Id<Secret>,
    pub version: u64,
    pub epoch: u32,
    #[serde(with = "crate::serde_b64::array")]
    pub name_hmac: [u8; HASH_LEN],
    #[serde(with = "crate::serde_b64::array")]
    pub name_nonce: [u8; NONCE_LEN],
    #[serde(with = "crate::serde_b64")]
    pub name_ciphertext: Vec<u8>,
    #[serde(with = "crate::serde_b64")]
    pub nonce: Vec<u8>,
    #[serde(with = "crate::serde_b64")]
    pub ciphertext: Vec<u8>,
    pub deleted: bool,
    pub log_seq: u64,
    #[serde(with = "crate::serde_b64::option_array")]
    pub prev_record_hash: Option<[u8; HASH_LEN]>,
    pub created_at: String,
    pub writer: Writer,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Record {
    #[serde(flatten)]
    pub body: RecordBody,
    #[serde(with = "crate::serde_b64::array")]
    pub sig: [u8; 64],
}

impl Record {
    pub fn hash(&self) -> Result<[u8; HASH_LEN], Error> {
        Ok(Sha256::digest(crate::jcs::to_vec(self)?).into())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RecordContext<'a> {
    pub project: &'a Id<Project>,
    pub env: &'a Id<Env>,
    pub secret: &'a Id<Secret>,
    pub version: u64,
    pub epoch: u32,
    pub log_seq: u64,
    pub prev: Option<&'a Record>,
    pub writer: Writer,
}

fn name_aad(
    project: &Id<Project>,
    env: &Id<Env>,
    secret: &Id<Secret>,
    version: u64,
    epoch: u32,
) -> Result<Vec<u8>, Error> {
    record_aad(b"secrets/v1/name", project, env, secret, version, epoch)
}

const fn value_domain(kind: SecretType) -> &'static [u8] {
    match kind {
        SecretType::String => b"secrets/v1/value",
        SecretType::List => b"secrets/v1/value/list",
        SecretType::Json => b"secrets/v1/value/json",
    }
}

fn value_aad(
    kind: SecretType,
    project: &Id<Project>,
    env: &Id<Env>,
    secret: &Id<Secret>,
    version: u64,
    epoch: u32,
) -> Result<Vec<u8>, Error> {
    record_aad(value_domain(kind), project, env, secret, version, epoch)
}

fn record_aad(
    domain: &[u8],
    project: &Id<Project>,
    env: &Id<Env>,
    secret: &Id<Secret>,
    version: u64,
    epoch: u32,
) -> Result<Vec<u8>, Error> {
    aad(
        domain,
        &[
            project.encode().as_str().as_bytes(),
            env.encode().as_str().as_bytes(),
            secret.encode().as_str().as_bytes(),
            &version.to_be_bytes(),
            &epoch.to_be_bytes(),
        ],
    )
}

fn seal_vec(key: &[u8; 32], nonce: &[u8; NONCE_LEN], ad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    let tag = seal_in_place(key, nonce, ad, &mut out)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

fn open_vec(key: &[u8; 32], nonce: &[u8; NONCE_LEN], ad: &[u8], sealed: &[u8]) -> Result<Zeroizing<String>, Error> {
    let split = sealed.len().checked_sub(TAG_LEN).ok_or(Error::Decrypt)?;
    let (ciphertext, tag) = sealed.split_at(split);
    let tag: [u8; TAG_LEN] = tag.try_into().map_err(|_| Error::Decrypt)?;
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    open_in_place(key, nonce, ad, &mut buf, &tag)?;
    let text = String::from_utf8(core::mem::take(&mut *buf)).map_err(|_| Error::Decrypt)?;
    Ok(Zeroizing::new(text))
}

pub fn seal_record<R: CryptoRng + ?Sized, C: Clock>(
    rng: &mut R,
    clock: &C,
    keys: &EnvSubkeys,
    signer: &SigningKey,
    ctx: RecordContext<'_>,
    name: &str,
    value: Option<TypedValue<'_>>,
) -> Result<Record, Error> {
    validate_name(name)?;
    let stored = value.map(|v| stored_value(v).map(|text| (v.kind, text))).transpose()?;
    let prev_record_hash = ctx.prev.map(Record::hash).transpose()?;
    let mut name_nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut name_nonce);
    let name_ciphertext = seal_vec(
        &keys.name,
        &name_nonce,
        &name_aad(ctx.project, ctx.env, ctx.secret, ctx.version, ctx.epoch)?,
        name.as_bytes(),
    )?;
    let (nonce, ciphertext) = match &stored {
        Some((kind, text)) => {
            let mut nonce = [0u8; NONCE_LEN];
            rng.fill_bytes(&mut nonce);
            let ad = value_aad(*kind, ctx.project, ctx.env, ctx.secret, ctx.version, ctx.epoch)?;
            (nonce.to_vec(), seal_vec(&keys.value, &nonce, &ad, text.as_bytes())?)
        }
        None => (Vec::new(), Vec::new()),
    };
    let body = RecordBody {
        project_id: *ctx.project,
        env_id: *ctx.env,
        secret_id: *ctx.secret,
        version: ctx.version,
        epoch: ctx.epoch,
        name_hmac: keys.name_hmac(name)?,
        name_nonce,
        name_ciphertext,
        nonce,
        ciphertext,
        deleted: stored.is_none(),
        log_seq: ctx.log_seq,
        prev_record_hash,
        created_at: String::from(rfc3339(clock.now()).as_str()),
        writer: ctx.writer,
    };
    let sig = signer.sign(Purpose::Record, &body)?;
    Ok(Record { body, sig: sig.0 })
}

#[derive(Debug)]
pub struct OpenedSecret {
    pub name: Zeroizing<String>,
    pub value: Option<Zeroizing<String>>,
    pub kind: SecretType,
}

/// The type is the AAD domain that opens the value: `string` first, the form of every record written before types.
fn open_value(keys: &EnvSubkeys, b: &RecordBody) -> Result<(SecretType, Zeroizing<String>), Error> {
    let nonce: [u8; NONCE_LEN] = b.nonce.as_slice().try_into().map_err(|_| Error::Integrity)?;
    for kind in SecretType::ALL {
        let ad = value_aad(kind, &b.project_id, &b.env_id, &b.secret_id, b.version, b.epoch)?;
        if let Ok(text) = open_vec(&keys.value, &nonce, &ad, &b.ciphertext) {
            validate_value(TypedValue::new(kind, &text)).map_err(|_| Error::Integrity)?;
            return Ok((kind, text));
        }
    }
    Err(Error::Decrypt)
}

pub fn open_record(keys: &EnvSubkeys, writer_key: &VerifyingKey, record: &Record) -> Result<OpenedSecret, Error> {
    writer_key.verify(Purpose::Record, &record.body, &Signature(record.sig))?;
    let b = &record.body;
    let name = open_vec(
        &keys.name,
        &b.name_nonce,
        &name_aad(&b.project_id, &b.env_id, &b.secret_id, b.version, b.epoch)?,
        &b.name_ciphertext,
    )?;
    validate_name(&name)?;
    if keys.name_hmac(&name)? != b.name_hmac {
        return Err(Error::Integrity);
    }
    if b.deleted {
        if !b.nonce.is_empty() || !b.ciphertext.is_empty() {
            return Err(Error::Integrity);
        }
        return Ok(OpenedSecret { name, value: None, kind: SecretType::String });
    }
    let (kind, value) = open_value(keys, b)?;
    Ok(OpenedSecret { name, value: Some(value), kind })
}

pub fn check_successor(prev: &Record, next: &Record) -> Result<(), Error> {
    let (p, n) = (&prev.body, &next.body);
    let same_secret = p.project_id == n.project_id && p.env_id == n.env_id && p.secret_id == n.secret_id;
    let in_order = p.version.checked_add(1) == Some(n.version) && n.epoch >= p.epoch && n.log_seq >= p.log_seq;
    if same_secret && in_order && n.prev_record_hash == Some(prev.hash()?) { Ok(()) } else { Err(Error::Integrity) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::{FixedClock, UnixTime};
    use crate::testing::SeqRng;

    struct Fixture {
        project: Id<Project>,
        env: Id<Env>,
        secret: Id<Secret>,
        signer: SigningKey,
        keys: EnvSubkeys,
    }

    fn fixture() -> Fixture {
        let env = Id::from_bytes([2; 16]);
        Fixture {
            project: Id::from_bytes([1; 16]),
            env,
            secret: Id::from_bytes([3; 16]),
            signer: SigningKey::from_seed(&[4; 32]),
            keys: EnvSubkeys::derive(&EnvKey::from_bytes([5; 32]), &env, 1).unwrap(),
        }
    }

    fn ctx<'a>(f: &'a Fixture, version: u64, prev: Option<&'a Record>) -> RecordContext<'a> {
        RecordContext {
            project: &f.project,
            env: &f.env,
            secret: &f.secret,
            version,
            epoch: 1,
            log_seq: 4,
            prev,
            writer: Writer::User(Id::from_bytes([6; 16])),
        }
    }

    fn seal(f: &Fixture, version: u64, prev: Option<&Record>, name: &str, value: Option<&str>) -> Record {
        seal_typed(f, version, prev, name, value.map(TypedValue::string))
    }

    fn seal_typed(
        f: &Fixture,
        version: u64,
        prev: Option<&Record>,
        name: &str,
        value: Option<TypedValue<'_>>,
    ) -> Record {
        let clock = FixedClock(UnixTime(1_795_464_840));
        seal_record(
            &mut SeqRng(u8::try_from(version).unwrap()),
            &clock,
            &f.keys,
            &f.signer,
            ctx(f, version, prev),
            name,
            value,
        )
        .unwrap()
    }

    #[test]
    fn round_trip_value_and_delete() {
        let f = fixture();
        let r1 = seal(&f, 1, None, "STRIPE_KEY", Some("sk_test_123"));
        assert_eq!(r1.body.created_at, "2026-11-23T20:14:00Z");
        let opened = open_record(&f.keys, &f.signer.verifying_key(), &r1).unwrap();
        assert_eq!(opened.name.as_str(), "STRIPE_KEY");
        assert_eq!(opened.value.as_deref().map(String::as_str), Some("sk_test_123"));
        let r2 = seal(&f, 2, Some(&r1), "STRIPE_KEY", None);
        let opened = open_record(&f.keys, &f.signer.verifying_key(), &r2).unwrap();
        assert!(opened.value.is_none());
        assert_eq!(check_successor(&r1, &r2), Ok(()));
    }

    #[test]
    fn json_round_trip_keeps_signature_valid() {
        let f = fixture();
        let r = seal(&f, 1, None, "A", Some("value with \"quotes\" and é"));
        let json = serde_json::to_string(&r).unwrap();
        let back: Record = serde_json::from_str(&json).unwrap();
        assert_eq!(back, r);
        assert!(open_record(&f.keys, &f.signer.verifying_key(), &back).is_ok());
        assert_eq!(back.hash(), r.hash());
    }

    #[test]
    fn name_hmac_is_keyed_and_epoch_specific() {
        let f = fixture();
        let other_epoch = EnvSubkeys::derive(&EnvKey::from_bytes([5; 32]), &f.env, 2).unwrap();
        let other_env = EnvSubkeys::derive(&EnvKey::from_bytes([5; 32]), &Id::from_bytes([9; 16]), 1).unwrap();
        let h = f.keys.name_hmac("DB_URL").unwrap();
        assert_ne!(h, other_epoch.name_hmac("DB_URL").unwrap());
        assert_ne!(h, other_env.name_hmac("DB_URL").unwrap());
        assert_ne!(h, f.keys.name_hmac("DB_URI").unwrap());
    }

    #[test]
    fn tampering_is_detected() {
        let f = fixture();
        let r = seal(&f, 1, None, "API_KEY", Some("v"));
        let vk = f.signer.verifying_key();
        let mut t = r.clone();
        t.body.version = 2;
        assert_eq!(open_record(&f.keys, &vk, &t).err(), Some(Error::BadSignature));
        let mut t = r.clone();
        t.sig[0] ^= 1;
        assert_eq!(open_record(&f.keys, &vk, &t).err(), Some(Error::BadSignature));
        let other = SigningKey::from_seed(&[7; 32]);
        assert_eq!(open_record(&f.keys, &other.verifying_key(), &r).err(), Some(Error::BadSignature));
    }

    #[test]
    fn writer_cannot_mislabel_name_or_swap_ciphertexts() {
        let f = fixture();
        let a = seal(&f, 1, None, "A", Some("alpha"));
        let b = seal(&f, 1, None, "B", Some("bravo"));
        let mut lie = a.body.clone();
        lie.name_hmac = b.body.name_hmac;
        let sig = f.signer.sign(Purpose::Record, &lie).unwrap();
        let forged = Record { body: lie, sig: sig.0 };
        assert_eq!(open_record(&f.keys, &f.signer.verifying_key(), &forged).err(), Some(Error::Integrity));
        let mut swap = a.body;
        swap.secret_id = Id::from_bytes([8; 16]);
        let sig = f.signer.sign(Purpose::Record, &swap).unwrap();
        let moved = Record { body: swap, sig: sig.0 };
        assert_eq!(open_record(&f.keys, &f.signer.verifying_key(), &moved).err(), Some(Error::Decrypt));
    }

    #[test]
    fn delete_must_carry_no_value() {
        let f = fixture();
        let mut body = seal(&f, 1, None, "A", Some("x")).body;
        body.deleted = true;
        let sig = f.signer.sign(Purpose::Record, &body).unwrap();
        let r = Record { body, sig: sig.0 };
        assert_eq!(open_record(&f.keys, &f.signer.verifying_key(), &r).err(), Some(Error::Integrity));
    }

    #[test]
    fn successor_rules() {
        let f = fixture();
        let r1 = seal(&f, 1, None, "A", Some("1"));
        let r2 = seal(&f, 2, Some(&r1), "A", Some("2"));
        let r3 = seal(&f, 3, Some(&r2), "A", Some("3"));
        assert_eq!(check_successor(&r1, &r2), Ok(()));
        assert_eq!(check_successor(&r1, &r3), Err(Error::Integrity));
        assert_eq!(check_successor(&r2, &r1), Err(Error::Integrity));
        let fork = seal(&f, 2, None, "A", Some("2"));
        assert_eq!(check_successor(&r1, &fork), Err(Error::Integrity));
    }

    #[test]
    fn types_round_trip_and_strings_keep_the_old_form() {
        let f = fixture();
        let vk = f.signer.verifying_key();
        let plain = seal(&f, 1, None, "A", Some("x"));
        let string = seal_typed(&f, 1, None, "A", Some(TypedValue::string("x")));
        assert_eq!(plain, string);
        assert_eq!(open_record(&f.keys, &vk, &plain).unwrap().kind, SecretType::String);
        let list = seal_typed(&f, 1, None, "HOSTS", Some(TypedValue::new(SecretType::List, "[ \"a\", 2 ]")));
        let opened = open_record(&f.keys, &vk, &list).unwrap();
        assert_eq!((opened.kind, opened.value.as_deref().map(String::as_str)), (SecretType::List, Some("[\"a\",2]")));
        let json = seal_typed(&f, 1, None, "CONF", Some(TypedValue::new(SecretType::Json, "{\"a\": null}")));
        let opened = open_record(&f.keys, &vk, &json).unwrap();
        assert_eq!(
            (opened.kind, opened.value.as_deref().map(String::as_str)),
            (SecretType::Json, Some("{\"a\": null}"))
        );
        assert_eq!(list.body.ciphertext.len(), "[\"a\",2]".len() + TAG_LEN);
    }

    #[test]
    fn a_typed_value_does_not_open_as_a_string() {
        let f = fixture();
        let r = seal_typed(&f, 1, None, "A", Some(TypedValue::new(SecretType::List, "[1]")));
        let b = &r.body;
        let nonce: [u8; NONCE_LEN] = b.nonce.as_slice().try_into().unwrap();
        let ad = value_aad(SecretType::String, &b.project_id, &b.env_id, &b.secret_id, b.version, b.epoch).unwrap();
        assert_eq!(open_vec(&f.keys.value, &nonce, &ad, &b.ciphertext).err(), Some(Error::Decrypt));
    }

    #[test]
    fn writes_and_reads_refuse_invalid_typed_values() {
        let f = fixture();
        let clock = FixedClock(UnixTime(0));
        let bad = Some(TypedValue::new(SecretType::List, "[null]"));
        let r = seal_record(&mut SeqRng(0), &clock, &f.keys, &f.signer, ctx(&f, 1, None), "A", bad);
        assert_eq!(r.err(), Some(Error::Value(crate::value::ValueError::ListItem)));
        let mut body = seal(&f, 1, None, "A", Some("x")).body;
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&body.nonce);
        let ad = value_aad(SecretType::Json, &body.project_id, &body.env_id, &body.secret_id, 1, 1).unwrap();
        body.ciphertext = seal_vec(&f.keys.value, &nonce, &ad, b"{not json").unwrap();
        let sig = f.signer.sign(Purpose::Record, &body).unwrap();
        let forged = Record { body, sig: sig.0 };
        assert_eq!(open_record(&f.keys, &f.signer.verifying_key(), &forged).err(), Some(Error::Integrity));
    }

    #[test]
    fn rejects_bad_names_and_large_values() {
        let f = fixture();
        let clock = FixedClock(UnixTime(0));
        let mut rng = SeqRng(0);
        for name in ["", "1A", "A-B", "A B", "É", &"A".repeat(129)] {
            let r = seal_record(
                &mut rng,
                &clock,
                &f.keys,
                &f.signer,
                ctx(&f, 1, None),
                name,
                Some(TypedValue::string("v")),
            );
            assert_eq!(r.err(), Some(Error::InvalidName), "{name}");
        }
        assert!(validate_name(&"A".repeat(128)).is_ok());
        assert!(validate_name("_private_1").is_ok());
        let big = "x".repeat(MAX_VALUE_LEN + 1);
        let r =
            seal_record(&mut rng, &clock, &f.keys, &f.signer, ctx(&f, 1, None), "A", Some(TypedValue::string(&big)));
        assert_eq!(r.err(), Some(Error::ValueTooLong));
    }
}
