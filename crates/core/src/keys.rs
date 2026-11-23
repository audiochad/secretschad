use alloc::vec::Vec;

use ed25519_dalek::Signer;
use rand_core::CryptoRng;
use serde::Serialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;
use crate::fingerprint::Fingerprint;

const SIG_DOMAIN: &[u8] = b"secrets/v1/sig/";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Purpose {
    Record,
    Log,
    RecoveryProof,
}

impl Purpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Record => "record",
            Self::Log => "log",
            Self::RecoveryProof => "recovery-proof",
        }
    }
}

pub fn signing_input<T: Serialize + ?Sized>(purpose: Purpose, body: &T) -> Result<Vec<u8>, Error> {
    let canonical = crate::jcs::to_vec(body)?;
    let tag = purpose.as_str().as_bytes();
    let mut out = Vec::with_capacity(SIG_DOMAIN.len() + tag.len() + 1 + canonical.len());
    out.extend_from_slice(SIG_DOMAIN);
    out.extend_from_slice(tag);
    out.push(0);
    out.extend_from_slice(&canonical);
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Signature(pub [u8; 64]);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

impl VerifyingKey {
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, Error> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(bytes).map_err(|_| Error::InvalidKey)?;
        if key.is_weak() {
            return Err(Error::InvalidKey);
        }
        Ok(Self(key))
    }

    #[inline]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub fn verify_raw(&self, message: &[u8], signature: &Signature) -> Result<(), Error> {
        let signature = ed25519_dalek::Signature::from_bytes(&signature.0);
        self.0.verify_strict(message, &signature).map_err(|_| Error::BadSignature)
    }

    pub fn verify<T: Serialize + ?Sized>(
        &self,
        purpose: Purpose,
        body: &T,
        signature: &Signature,
    ) -> Result<(), Error> {
        self.verify_raw(&signing_input(purpose, body)?, signature)
    }
}

impl core::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VerifyingKey(")?;
        f.write_str(&crate::encoding::b64_encode(self.as_bytes()))?;
        f.write_str(")")
    }
}

pub struct SigningKey(ed25519_dalek::SigningKey);

impl SigningKey {
    #[inline]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(seed.as_mut());
        Self::from_seed(&seed)
    }

    #[inline]
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    #[inline]
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    #[inline]
    pub fn sign_raw(&self, message: &[u8]) -> Signature {
        Signature(self.0.sign(message).to_bytes())
    }

    pub fn sign<T: Serialize + ?Sized>(&self, purpose: Purpose, body: &T) -> Result<Signature, Error> {
        Ok(self.sign_raw(&signing_input(purpose, body)?))
    }
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SigningKey(..)")
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EncryptionSecret([u8; 32]);

impl EncryptionSecret {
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

    pub fn public(&self) -> EncryptionPublic {
        let secret = x25519_dalek::StaticSecret::from(self.0);
        EncryptionPublic(x25519_dalek::PublicKey::from(&secret).to_bytes())
    }
}

impl core::fmt::Debug for EncryptionSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EncryptionSecret(..)")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EncryptionPublic(pub [u8; 32]);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PublicKeys {
    pub sig: VerifyingKey,
    pub enc: EncryptionPublic,
}

impl PublicKeys {
    #[inline]
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(self.sig.as_bytes(), &self.enc.0)
    }
}

pub const SECRET_LEN: usize = 64;

#[derive(Debug)]
pub struct KeyPair {
    pub sig: SigningKey,
    pub enc: EncryptionSecret,
    enc_public: EncryptionPublic,
}

impl KeyPair {
    pub fn new(sig: SigningKey, enc: EncryptionSecret) -> Self {
        let enc_public = enc.public();
        Self { sig, enc, enc_public }
    }

    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self::new(SigningKey::generate(rng), EncryptionSecret::generate(rng))
    }

    pub fn from_secret_bytes(bytes: &[u8; SECRET_LEN]) -> Self {
        let mut sig = Zeroizing::new([0u8; 32]);
        let mut enc = [0u8; 32];
        let (s, e) = bytes.split_at(32);
        sig.copy_from_slice(s);
        enc.copy_from_slice(e);
        Self::new(SigningKey::from_seed(&sig), EncryptionSecret::from_bytes(enc))
    }

    #[inline]
    pub fn public(&self) -> PublicKeys {
        PublicKeys { sig: self.sig.verifying_key(), enc: self.enc_public }
    }

    pub fn secret_bytes(&self) -> Zeroizing<[u8; SECRET_LEN]> {
        let mut out = Zeroizing::new([0u8; SECRET_LEN]);
        let (sig, enc) = out.split_at_mut(32);
        sig.copy_from_slice(self.sig.seed().as_ref());
        enc.copy_from_slice(self.enc.as_bytes());
        out
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    pub(crate) struct SeqRng(pub u8);

    impl rand_core::TryRng for SeqRng {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for b in dst {
                *b = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for SeqRng {}

    #[test]
    fn rfc8032_test_vector_1() {
        let seed: [u8; 32] = *b"\x9d\x61\xb1\x9d\xef\xfd\x5a\x60\xba\x84\x4a\xf4\x92\xec\x2c\xc4\x44\x49\xc5\x69\x7b\x32\x69\x19\x70\x3b\xac\x03\x1c\xae\x7f\x60";
        let key = SigningKey::from_seed(&seed);
        assert_eq!(
            crate::encoding::b64_encode(key.verifying_key().as_bytes()),
            "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        );
        let sig = key.sign_raw(b"");
        assert_eq!(
            crate::encoding::b64_encode(&sig.0),
            "5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc-bRr0lv18FlbviRlUUFDjnoQCw"
        );
    }

    #[test]
    fn signing_input_layout() {
        let input = signing_input(Purpose::Log, &json!({ "b": 1, "a": "x" })).unwrap();
        assert_eq!(input, b"secrets/v1/sig/log\0{\"a\":\"x\",\"b\":1}");
    }

    #[test]
    fn sign_and_verify() {
        let key = SigningKey::generate(&mut SeqRng(7));
        let body = json!({ "seq": 1, "type": "genesis" });
        let sig = key.sign(Purpose::Log, &body).unwrap();
        let public = key.verifying_key();
        assert_eq!(public.verify(Purpose::Log, &body, &sig), Ok(()));
        assert_eq!(public.verify(Purpose::Record, &body, &sig), Err(Error::BadSignature));
        assert_eq!(
            public.verify(Purpose::Log, &json!({ "seq": 2, "type": "genesis" }), &sig),
            Err(Error::BadSignature)
        );
        let other = SigningKey::generate(&mut SeqRng(8)).verifying_key();
        assert_eq!(other.verify(Purpose::Log, &body, &sig), Err(Error::BadSignature));
    }

    #[test]
    fn rejects_weak_and_invalid_keys() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(VerifyingKey::from_bytes(&identity), Err(Error::InvalidKey));
        assert_eq!(VerifyingKey::from_bytes(&[0; 32]), Err(Error::InvalidKey));
    }

    #[test]
    fn rejects_non_canonical_signature_scalar() {
        let key = SigningKey::from_seed(&[3; 32]);
        let mut sig = key.sign_raw(b"m");
        let l: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for (s, l) in sig.0[32..].iter_mut().zip(l) {
            let sum = u16::from(*s) + u16::from(l) + carry;
            *s = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        assert_eq!(key.verifying_key().verify_raw(b"m", &sig), Err(Error::BadSignature));
    }

    #[test]
    fn secret_bytes_round_trip() {
        let pair = KeyPair::new(SigningKey::from_seed(&[1; 32]), EncryptionSecret::from_bytes([2; 32]));
        let bytes = pair.secret_bytes();
        assert_eq!(&bytes[..32], &[1; 32]);
        assert_eq!(&bytes[32..], &[2; 32]);
        assert_eq!(KeyPair::from_secret_bytes(&bytes).public(), pair.public());
    }

    #[test]
    fn rfc7748_x25519_public_key() {
        let alice: [u8; 32] = *b"\x77\x07\x6d\x0a\x73\x18\xa5\x7d\x3c\x16\xc1\x72\x51\xb2\x66\x45\xdf\x4c\x2f\x87\xeb\xc0\x99\x2a\xb1\x77\xfb\xa5\x1d\xb9\x2c\x2a";
        assert_eq!(
            crate::encoding::b64_encode(&EncryptionSecret::from_bytes(alice).public().0),
            "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"
        );
    }

    #[test]
    fn debug_never_prints_secrets() {
        let key = SigningKey::from_seed(&[0xab; 32]);
        let text = std::format!("{key:?} {:?}", EncryptionSecret::from_bytes([0xab; 32]));
        assert!(!text.contains("171") && !text.contains("ab"));
    }

    proptest! {
        #[test]
        fn any_seed_signs_and_verifies(seed in any::<[u8; 32]>(), msg in proptest::collection::vec(any::<u8>(), 0..128)) {
            let key = SigningKey::from_seed(&seed);
            let sig = key.sign_raw(&msg);
            prop_assert_eq!(key.verifying_key().verify_raw(&msg, &sig), Ok(()));
        }

        #[test]
        fn bit_flip_in_signature_fails(seed in any::<[u8; 32]>(), bit in 0usize..512) {
            let key = SigningKey::from_seed(&seed);
            let mut sig = key.sign_raw(b"msg");
            sig.0[bit / 8] ^= 1 << (bit % 8);
            prop_assert_eq!(key.verifying_key().verify_raw(b"msg", &sig), Err(Error::BadSignature));
        }
    }
}
