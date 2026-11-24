use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;
use crate::aead::{NONCE_LEN, TAG_LEN, hkdf_sha256, open_in_place, seal_in_place};
use crate::encoding::aad;
use crate::id::{Device, Env, Id, IdKind, Project, User};
use crate::keys::{EncryptionPublic, EncryptionSecret, KeyPair, SECRET_LEN};
use crate::wrap::{self, Sealed};

pub const UNLOCK_SECRET_LEN: usize = 32;
pub const SALT_LEN: usize = 32;
pub const COMMITMENT_LEN: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnlockMethod {
    Prf,
    Recovery,
}

impl UnlockMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prf => "prf",
            Self::Recovery => "recovery",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub struct IdentityEnvelope {
    #[serde(with = "crate::serde_b64::array")]
    pub salt: [u8; SALT_LEN],
    #[serde(with = "crate::serde_b64::array")]
    pub nonce: [u8; NONCE_LEN],
    #[serde(with = "crate::serde_b64::array")]
    pub ciphertext: [u8; SECRET_LEN],
    #[serde(with = "crate::serde_b64::array")]
    pub tag: [u8; TAG_LEN],
}

fn envelope_context(
    unlock_secret: &[u8; UNLOCK_SECRET_LEN],
    salt: &[u8; SALT_LEN],
    user: &Id<User>,
    kid: &str,
    method: UnlockMethod,
) -> Result<(Zeroizing<[u8; 32]>, alloc::vec::Vec<u8>), Error> {
    let user = user.encode();
    let info = aad(b"secrets/v1/identity-wrap", &[user.as_str().as_bytes()])?;
    let key = hkdf_sha256(unlock_secret, Some(salt), &info)?;
    let ad = aad(b"secrets/v1/identity", &[user.as_str().as_bytes(), kid.as_bytes(), method.as_str().as_bytes()])?;
    Ok((key, ad))
}

pub fn seal_identity<R: CryptoRng + ?Sized>(
    rng: &mut R,
    unlock_secret: &[u8; UNLOCK_SECRET_LEN],
    user: &Id<User>,
    kid: &str,
    method: UnlockMethod,
    keys: &KeyPair,
) -> Result<IdentityEnvelope, Error> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);
    let (key, ad) = envelope_context(unlock_secret, &salt, user, kid, method)?;
    let mut ciphertext = *keys.secret_bytes();
    let tag = seal_in_place(&key, &nonce, &ad, &mut ciphertext)?;
    Ok(IdentityEnvelope { salt, nonce, ciphertext, tag })
}

pub fn open_identity(
    unlock_secret: &[u8; UNLOCK_SECRET_LEN],
    user: &Id<User>,
    kid: &str,
    method: UnlockMethod,
    envelope: &IdentityEnvelope,
) -> Result<KeyPair, Error> {
    let (key, ad) = envelope_context(unlock_secret, &envelope.salt, user, kid, method)?;
    let mut buf = Zeroizing::new(envelope.ciphertext);
    open_in_place(&key, &envelope.nonce, &ad, buf.as_mut(), &envelope.tag)?;
    Ok(KeyPair::from_secret_bytes(&buf))
}

fn identity_to_device_info(user: &Id<User>, device: &Id<Device>) -> Result<alloc::vec::Vec<u8>, Error> {
    aad(b"secrets/v1/identity-to-device", &[user.encode().as_str().as_bytes(), device.encode().as_str().as_bytes()])
}

pub fn seal_identity_to_device<R: CryptoRng>(
    rng: &mut R,
    device_key: &EncryptionPublic,
    user: &Id<User>,
    device: &Id<Device>,
    keys: &KeyPair,
) -> Result<Sealed<SECRET_LEN>, Error> {
    wrap::seal(rng, device_key, &identity_to_device_info(user, device)?, &keys.secret_bytes())
}

pub fn open_identity_on_device(
    device_secret: &EncryptionSecret,
    user: &Id<User>,
    device: &Id<Device>,
    sealed: &Sealed<SECRET_LEN>,
) -> Result<KeyPair, Error> {
    let bytes = wrap::open(device_secret, &identity_to_device_info(user, device)?, sealed)?;
    Ok(KeyPair::from_secret_bytes(&bytes))
}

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

pub fn wrap_env_key<R: CryptoRng, K: IdKind>(
    rng: &mut R,
    key: &EnvKey,
    at: EnvKeyRef<'_>,
    recipient: &Id<K>,
    recipient_key: &EncryptionPublic,
) -> Result<Sealed<32>, Error> {
    wrap::seal(rng, recipient_key, &env_key_info(at, recipient)?, key.as_bytes())
}

pub fn unwrap_env_key<K: IdKind>(
    secret: &EncryptionSecret,
    at: EnvKeyRef<'_>,
    recipient: &Id<K>,
    sealed: &Sealed<32>,
) -> Result<EnvKey, Error> {
    Ok(EnvKey::from_bytes(*wrap::open(secret, &env_key_info(at, recipient)?, sealed)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::SeqRng;

    fn user() -> Id<User> {
        Id::from_bytes([1; 16])
    }

    #[test]
    fn identity_envelope_round_trip() {
        let keys = KeyPair::generate(&mut SeqRng(3));
        let env = seal_identity(&mut SeqRng(50), &[9; 32], &user(), "cred-1", UnlockMethod::Prf, &keys).unwrap();
        let opened = open_identity(&[9; 32], &user(), "cred-1", UnlockMethod::Prf, &env).unwrap();
        assert_eq!(opened.public(), keys.public());
    }

    #[test]
    fn identity_envelope_is_bound_to_its_context() {
        let keys = KeyPair::generate(&mut SeqRng(3));
        let env = seal_identity(&mut SeqRng(50), &[9; 32], &user(), "cred-1", UnlockMethod::Prf, &keys).unwrap();
        let fail =
            |secret: &[u8; 32], u: &Id<User>, kid: &str, m: UnlockMethod| open_identity(secret, u, kid, m, &env).err();
        assert_eq!(fail(&[8; 32], &user(), "cred-1", UnlockMethod::Prf), Some(Error::Decrypt));
        assert_eq!(fail(&[9; 32], &Id::from_bytes([2; 16]), "cred-1", UnlockMethod::Prf), Some(Error::Decrypt));
        assert_eq!(fail(&[9; 32], &user(), "cred-2", UnlockMethod::Prf), Some(Error::Decrypt));
        assert_eq!(fail(&[9; 32], &user(), "cred-1", UnlockMethod::Recovery), Some(Error::Decrypt));
        let mut salted = env;
        salted.salt[0] ^= 1;
        assert!(open_identity(&[9; 32], &user(), "cred-1", UnlockMethod::Prf, &salted).is_err());
    }

    #[test]
    fn identity_to_device_round_trip_and_binding() {
        let keys = KeyPair::generate(&mut SeqRng(3));
        let device = KeyPair::generate(&mut SeqRng(90));
        let dev_id: Id<Device> = Id::from_bytes([4; 16]);
        let sealed = seal_identity_to_device(&mut SeqRng(7), &device.public().enc, &user(), &dev_id, &keys).unwrap();
        let opened = open_identity_on_device(&device.enc, &user(), &dev_id, &sealed).unwrap();
        assert_eq!(opened.public(), keys.public());
        assert!(open_identity_on_device(&device.enc, &user(), &Id::from_bytes([5; 16]), &sealed).is_err());
        assert!(open_identity_on_device(&keys.enc, &user(), &dev_id, &sealed).is_err());
    }

    #[test]
    fn env_key_wrap_is_bound_to_project_env_epoch_and_recipient() {
        let recipient = KeyPair::generate(&mut SeqRng(3));
        let ek = EnvKey::generate(&mut SeqRng(200));
        let (p, e): (Id<Project>, Id<Env>) = (Id::from_bytes([6; 16]), Id::from_bytes([7; 16]));
        let at = EnvKeyRef { project: &p, env: &e, epoch: 3 };
        let sealed = wrap_env_key(&mut SeqRng(1), &ek, at, &user(), &recipient.public().enc).unwrap();
        assert_eq!(unwrap_env_key(&recipient.enc, at, &user(), &sealed).unwrap().as_bytes(), ek.as_bytes());
        let other_p: Id<Project> = Id::from_bytes([8; 16]);
        let other_e: Id<Env> = Id::from_bytes([8; 16]);
        assert!(unwrap_env_key(&recipient.enc, EnvKeyRef { epoch: 4, ..at }, &user(), &sealed).is_err());
        assert!(unwrap_env_key(&recipient.enc, EnvKeyRef { project: &other_p, ..at }, &user(), &sealed).is_err());
        assert!(unwrap_env_key(&recipient.enc, EnvKeyRef { env: &other_e, ..at }, &user(), &sealed).is_err());
        let as_device: Id<Device> = Id::from_bytes(*user().as_bytes());
        assert!(unwrap_env_key(&recipient.enc, at, &as_device, &sealed).is_err());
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

    #[test]
    fn debug_hides_env_key() {
        assert_eq!(std::format!("{:?}", EnvKey::from_bytes([1; 32])), "EnvKey(..)");
    }
}
