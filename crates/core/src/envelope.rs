use alloc::vec::Vec;

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;
use crate::aead::hkdf_sha256;
use crate::encoding::aad;
use crate::id::{Env, Id, IdKind, Project};
use crate::keys::{EncryptionPublic, KeyPair, PublicKeys};
use crate::wrap::{self, Sealed, SealedXWing, Suite};

pub const COMMITMENT_LEN: usize = 32;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EnvKey([u8; 32]);

impl EnvKey {
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn commitment(&self, at: EnvKeyRef<'_>) -> Result<[u8; COMMITMENT_LEN], Error> {
        let info = aad(
            b"secrets/v1/ek-commit",
            &[at.project.encode().as_str().as_bytes(), at.env.encode().as_str().as_bytes(), &at.epoch.to_be_bytes()],
        )?;
        Ok(*hkdf_sha256(&self.0, None, &info)?)
    }
}

impl core::fmt::Debug for EnvKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EnvKey(..)")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EnvKeyRef<'a> {
    pub project: &'a Id<Project>,
    pub env: &'a Id<Env>,
    pub epoch: u32,
}

fn env_key_info<K: IdKind>(at: EnvKeyRef<'_>, recipient: &Id<K>) -> Result<alloc::vec::Vec<u8>, Error> {
    aad(
        b"secrets/v1/ek-wrap",
        &[
            at.project.encode().as_str().as_bytes(),
            at.env.encode().as_str().as_bytes(),
            &at.epoch.to_be_bytes(),
            recipient.encode().as_str().as_bytes(),
        ],
    )
}

/// An environment key sealed to one recipient, in the suite of the recipient's key.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(try_from = "TaggedWrap", into = "TaggedWrap")]
pub enum EnvKeyWrap {
    X25519(Sealed<32>),
    XWing(SealedXWing<32>),
}

/// The JSON form: `{"suite": "x25519" | "xwing", "sealed": base64url}`. A form without `suite` is `x25519`.
#[derive(Clone, Serialize, Deserialize)]
struct TaggedWrap {
    #[serde(default)]
    suite: Suite,
    #[serde(with = "crate::serde_b64")]
    sealed: Vec<u8>,
}

impl TryFrom<TaggedWrap> for EnvKeyWrap {
    type Error = Error;

    fn try_from(t: TaggedWrap) -> Result<Self, Error> {
        Self::from_parts(t.suite, &t.sealed)
    }
}

impl From<EnvKeyWrap> for TaggedWrap {
    fn from(w: EnvKeyWrap) -> Self {
        Self { suite: w.suite(), sealed: w.to_vec() }
    }
}

impl EnvKeyWrap {
    #[inline]
    pub const fn suite(&self) -> Suite {
        match self {
            Self::X25519(_) => Suite::X25519,
            Self::XWing(_) => Suite::XWing,
        }
    }

    /// `enc || ciphertext || tag`.
    pub fn to_vec(&self) -> Vec<u8> {
        match self {
            Self::X25519(s) => s.to_vec(),
            Self::XWing(s) => s.to_vec(),
        }
    }

    pub fn from_parts(suite: Suite, sealed: &[u8]) -> Result<Self, Error> {
        match suite {
            Suite::X25519 => Sealed::from_slice(sealed).map(Self::X25519),
            Suite::XWing => SealedXWing::from_slice(sealed).map(Self::XWing),
        }
    }
}

/// Seals the key to the recipient's X-Wing key when it has one, and to its X25519 key otherwise.
pub fn wrap_env_key<R: CryptoRng, K: IdKind>(
    rng: &mut R,
    key: &EnvKey,
    at: EnvKeyRef<'_>,
    recipient: &Id<K>,
    recipient_keys: &PublicKeys,
) -> Result<EnvKeyWrap, Error> {
    let info = env_key_info(at, recipient)?;
    match &recipient_keys.xwing {
        Some(x) => {
            x.check(&recipient_keys.sig)?;
            Ok(EnvKeyWrap::XWing(wrap::seal_xwing(rng, x.key(), &info, key.as_bytes())?))
        }
        None => Ok(EnvKeyWrap::X25519(wrap::seal(rng, &recipient_keys.enc, &info, key.as_bytes())?)),
    }
}

/// The wrap that a client before X-Wing makes. Kept for test vectors and tests of old data.
pub fn wrap_env_key_x25519<R: CryptoRng, K: IdKind>(
    rng: &mut R,
    key: &EnvKey,
    at: EnvKeyRef<'_>,
    recipient: &Id<K>,
    recipient_key: &EncryptionPublic,
) -> Result<EnvKeyWrap, Error> {
    Ok(EnvKeyWrap::X25519(wrap::seal(rng, recipient_key, &env_key_info(at, recipient)?, key.as_bytes())?))
}

pub fn unwrap_env_key<K: IdKind>(
    keys: &KeyPair,
    at: EnvKeyRef<'_>,
    recipient: &Id<K>,
    sealed: &EnvKeyWrap,
) -> Result<EnvKey, Error> {
    let info = env_key_info(at, recipient)?;
    let opened = match sealed {
        EnvKeyWrap::X25519(s) => wrap::open(&keys.enc, &info, s)?,
        EnvKeyWrap::XWing(s) => wrap::open_xwing(&keys.xwing, &info, s)?,
    };
    Ok(EnvKey::from_bytes(*opened))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{Device, User};
    use crate::keys::KeyPair;
    use crate::testing::SeqRng;

    fn user() -> Id<User> {
        Id::from_bytes([1; 16])
    }

    #[test]
    fn env_key_wrap_is_bound_to_project_env_epoch_and_recipient() {
        let recipient = KeyPair::generate(&mut SeqRng(3)).unwrap();
        let ek = EnvKey::generate(&mut SeqRng(200));
        let (p, e): (Id<Project>, Id<Env>) = (Id::from_bytes([6; 16]), Id::from_bytes([7; 16]));
        let at = EnvKeyRef { project: &p, env: &e, epoch: 3 };
        let old = PublicKeys { xwing: None, ..recipient.public() };
        for keys in [recipient.public(), old] {
            let sealed = wrap_env_key(&mut SeqRng(1), &ek, at, &user(), &keys).unwrap();
            assert_eq!(sealed.suite(), keys.suite());
            assert_eq!(unwrap_env_key(&recipient, at, &user(), &sealed).unwrap().as_bytes(), ek.as_bytes());
            let other_p: Id<Project> = Id::from_bytes([8; 16]);
            let other_e: Id<Env> = Id::from_bytes([8; 16]);
            assert!(unwrap_env_key(&recipient, EnvKeyRef { epoch: 4, ..at }, &user(), &sealed).is_err());
            assert!(unwrap_env_key(&recipient, EnvKeyRef { project: &other_p, ..at }, &user(), &sealed).is_err());
            assert!(unwrap_env_key(&recipient, EnvKeyRef { env: &other_e, ..at }, &user(), &sealed).is_err());
            let as_device: Id<Device> = Id::from_bytes(*user().as_bytes());
            assert!(unwrap_env_key(&recipient, at, &as_device, &sealed).is_err());
            let other = KeyPair::generate(&mut SeqRng(4)).unwrap();
            assert!(unwrap_env_key(&other, at, &user(), &sealed).is_err());
        }
    }

    #[test]
    fn new_keys_get_xwing_wraps_and_a_bad_binding_is_refused() {
        let recipient = KeyPair::generate(&mut SeqRng(3)).unwrap();
        let other = KeyPair::generate(&mut SeqRng(9)).unwrap();
        let ek = EnvKey::from_bytes([1; 32]);
        let (p, e): (Id<Project>, Id<Env>) = (Id::from_bytes([6; 16]), Id::from_bytes([7; 16]));
        let at = EnvKeyRef { project: &p, env: &e, epoch: 1 };
        let wrap = wrap_env_key(&mut SeqRng(1), &ek, at, &user(), &recipient.public()).unwrap();
        assert_eq!(wrap.suite(), Suite::XWing);
        assert_eq!(wrap.to_vec().len(), 1168);
        let swapped = PublicKeys { xwing: other.public().xwing, ..recipient.public() };
        assert_eq!(wrap_env_key(&mut SeqRng(1), &ek, at, &user(), &swapped), Err(Error::BadSignature));
    }

    #[test]
    fn json_form_names_the_suite_and_defaults_to_x25519() {
        let recipient = KeyPair::generate(&mut SeqRng(3)).unwrap();
        let ek = EnvKey::from_bytes([1; 32]);
        let (p, e): (Id<Project>, Id<Env>) = (Id::from_bytes([6; 16]), Id::from_bytes([7; 16]));
        let at = EnvKeyRef { project: &p, env: &e, epoch: 1 };
        let xwing = wrap_env_key(&mut SeqRng(1), &ek, at, &user(), &recipient.public()).unwrap();
        let x25519 = wrap_env_key_x25519(&mut SeqRng(1), &ek, at, &user(), &recipient.public().enc).unwrap();
        for wrap in [&xwing, &x25519] {
            let json = serde_json::to_value(wrap).unwrap();
            assert_eq!(json["suite"], wrap.suite().as_str());
            assert_eq!(&serde_json::from_value::<EnvKeyWrap>(json).unwrap(), wrap);
        }
        let old = serde_json::json!({ "sealed": crate::encoding::b64_encode(&x25519.to_vec()) });
        assert_eq!(serde_json::from_value::<EnvKeyWrap>(old).unwrap(), x25519);
        let wrong = serde_json::json!({ "suite": "xwing", "sealed": crate::encoding::b64_encode(&x25519.to_vec()) });
        assert!(serde_json::from_value::<EnvKeyWrap>(wrong).is_err());
        let unknown = serde_json::json!({ "suite": "mlkem", "sealed": crate::encoding::b64_encode(&x25519.to_vec()) });
        assert!(serde_json::from_value::<EnvKeyWrap>(unknown).is_err());
    }

    #[test]
    fn env_key_commitment_is_bound_to_key_and_context() {
        let (p, e): (Id<Project>, Id<Env>) = (Id::from_bytes([6; 16]), Id::from_bytes([7; 16]));
        let at = EnvKeyRef { project: &p, env: &e, epoch: 3 };
        let ek = EnvKey::from_bytes([1; 32]);
        let c = ek.commitment(at).unwrap();
        let other_p: Id<Project> = Id::from_bytes([8; 16]);
        let other_e: Id<Env> = Id::from_bytes([8; 16]);
        assert_eq!(EnvKey::from_bytes([1; 32]).commitment(at).unwrap(), c);
        assert_ne!(EnvKey::from_bytes([2; 32]).commitment(at).unwrap(), c);
        assert_ne!(ek.commitment(EnvKeyRef { epoch: 4, ..at }).unwrap(), c);
        assert_ne!(ek.commitment(EnvKeyRef { project: &other_p, ..at }).unwrap(), c);
        assert_ne!(ek.commitment(EnvKeyRef { env: &other_e, ..at }).unwrap(), c);
        assert_ne!(&c, ek.as_bytes());
    }

    proptest::proptest! {
        #[test]
        fn wrap_parser_takes_only_the_length_of_its_suite(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..1300), xwing in proptest::prelude::any::<bool>()) {
            let suite = if xwing { Suite::XWing } else { Suite::X25519 };
            let want = if xwing { 1168 } else { 80 };
            match EnvKeyWrap::from_parts(suite, &bytes) {
                Ok(w) => {
                    proptest::prop_assert_eq!(bytes.len(), want);
                    proptest::prop_assert_eq!(w.suite(), suite);
                    proptest::prop_assert_eq!(w.to_vec(), bytes);
                }
                Err(e) => {
                    proptest::prop_assert_ne!(bytes.len(), want);
                    proptest::prop_assert_eq!(e, Error::InvalidLength);
                }
            }
        }
    }

    #[test]
    fn debug_hides_env_key() {
        assert_eq!(std::format!("{:?}", EnvKey::from_bytes([1; 32])), "EnvKey(..)");
    }
}
