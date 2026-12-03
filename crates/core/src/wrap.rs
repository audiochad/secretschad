use alloc::boxed::Box;
use alloc::vec::Vec;

use hpke::kem::{X25519HkdfSha256, XWingRejectNonContrib};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::Error;
use crate::keys::{EncryptionPublic, EncryptionSecret, XWingSecret};

type Kdf = hpke::kdf::HkdfSha256;
type Aead = hpke::aead::ChaCha20Poly1305;

pub const ENC_LEN: usize = 32;
pub const XWING_ENC_LEN: usize = 1120;
pub const XWING_PUBLIC_LEN: usize = 1216;
pub const TAG_LEN: usize = 16;

/// The HPKE suite of a public key or a wrap. Every suite uses base mode, HKDF-SHA256 and ChaCha20-Poly1305.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Suite {
    /// DHKEM(X25519, HKDF-SHA256).
    #[default]
    X25519,
    /// X-Wing (ML-KEM-768 and X25519), KEM ID `0x647a`, non-contributory X25519 results refused.
    XWing,
}

impl Suite {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X25519 => "x25519",
            Self::XWing => "xwing",
        }
    }

    pub fn parse(text: &str) -> Result<Self, Error> {
        match text {
            "x25519" => Ok(Self::X25519),
            "xwing" => Ok(Self::XWing),
            _ => Err(Error::InvalidEncoding),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Sealed<const N: usize> {
    pub enc: [u8; ENC_LEN],
    pub ciphertext: [u8; N],
    pub tag: [u8; TAG_LEN],
}

impl<const N: usize> Sealed<N> {
    pub const LEN: usize = ENC_LEN + N + TAG_LEN;

    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.extend_from_slice(&self.enc);
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.tag);
        out
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::LEN {
            return Err(Error::InvalidLength);
        }
        let (enc, rest) = bytes.split_at(ENC_LEN);
        let (ciphertext, tag) = rest.split_at(N);
        Ok(Self {
            enc: enc.try_into().map_err(|_| Error::InvalidLength)?,
            ciphertext: ciphertext.try_into().map_err(|_| Error::InvalidLength)?,
            tag: tag.try_into().map_err(|_| Error::InvalidLength)?,
        })
    }
}

impl<const N: usize> serde::Serialize for Sealed<N> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        crate::serde_b64::serialize(&self.to_vec(), s)
    }
}

impl<'de, const N: usize> serde::Deserialize<'de> for Sealed<N> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let bytes = crate::serde_b64::deserialize(d)?;
        Self::from_slice(&bytes).map_err(|_| <D::Error as serde::de::Error>::custom("invalid sealed length"))
    }
}

/// The output of an X-Wing seal: `enc` (1,120 bytes), the ciphertext and the tag.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SealedXWing<const N: usize> {
    pub enc: Box<[u8; XWING_ENC_LEN]>,
    pub ciphertext: [u8; N],
    pub tag: [u8; TAG_LEN],
}

impl<const N: usize> SealedXWing<N> {
    pub const LEN: usize = XWING_ENC_LEN + N + TAG_LEN;

    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.extend_from_slice(self.enc.as_slice());
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.tag);
        out
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::LEN {
            return Err(Error::InvalidLength);
        }
        let (enc, rest) = bytes.split_at(XWING_ENC_LEN);
        let (ciphertext, tag) = rest.split_at(N);
        Ok(Self {
            enc: Box::<[u8; XWING_ENC_LEN]>::try_from(Vec::from(enc).into_boxed_slice())
                .map_err(|_| Error::InvalidLength)?,
            ciphertext: ciphertext.try_into().map_err(|_| Error::InvalidLength)?,
            tag: tag.try_into().map_err(|_| Error::InvalidLength)?,
        })
    }
}

type SealOutput<K, const N: usize> = (<K as hpke::Kem>::EncappedKey, [u8; N], [u8; TAG_LEN]);

fn seal_with<K: hpke::Kem, R: CryptoRng, const N: usize>(
    rng: &mut R,
    pk: &K::PublicKey,
    info: &[u8],
    plaintext: &[u8; N],
) -> Result<SealOutput<K, N>, Error> {
    let mut ciphertext = *plaintext;
    let (encapped, tag) = hpke::single_shot_seal_inout_detached_with_rng::<Aead, Kdf, K>(
        &OpModeS::Base,
        pk,
        info,
        ciphertext.as_mut_slice().into(),
        &[],
        rng,
    )
    .map_err(|_| Error::Crypto)?;
    let mut tag_bytes = [0u8; TAG_LEN];
    tag_bytes.copy_from_slice(&tag.to_bytes());
    Ok((encapped, ciphertext, tag_bytes))
}

fn open_with<K: hpke::Kem, const N: usize>(
    sk: &K::PrivateKey,
    enc: &[u8],
    info: &[u8],
    ciphertext: &[u8; N],
    tag: &[u8; TAG_LEN],
) -> Result<Zeroizing<[u8; N]>, Error> {
    let encapped = K::EncappedKey::from_bytes(enc).map_err(|_| Error::Decrypt)?;
    let tag = hpke::aead::AeadTag::<Aead>::from_bytes(tag).map_err(|_| Error::Decrypt)?;
    let mut buf = Zeroizing::new(*ciphertext);
    hpke::single_shot_open_inout_detached::<Aead, Kdf, K>(
        &OpModeR::Base,
        sk,
        &encapped,
        info,
        buf.as_mut_slice().into(),
        &[],
        &tag,
    )
    .map_err(|_| Error::Decrypt)?;
    Ok(buf)
}

pub fn seal<R: CryptoRng, const N: usize>(
    rng: &mut R,
    recipient: &EncryptionPublic,
    info: &[u8],
    plaintext: &[u8; N],
) -> Result<Sealed<N>, Error> {
    type Kem = X25519HkdfSha256;
    let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(&recipient.0).map_err(|_| Error::InvalidKey)?;
    let (encapped, ciphertext, tag) = seal_with::<Kem, R, N>(rng, &pk, info, plaintext)?;
    let mut enc = [0u8; ENC_LEN];
    enc.copy_from_slice(&encapped.to_bytes());
    Ok(Sealed { enc, ciphertext, tag })
}

pub fn open<const N: usize>(
    secret: &EncryptionSecret,
    info: &[u8],
    sealed: &Sealed<N>,
) -> Result<Zeroizing<[u8; N]>, Error> {
    type Kem = X25519HkdfSha256;
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(secret.as_bytes()).map_err(|_| Error::InvalidKey)?;
    open_with::<Kem, N>(&sk, &sealed.enc, info, &sealed.ciphertext, &sealed.tag)
}

/// The X-Wing public key of a seed.
pub(crate) fn xwing_public(secret: &XWingSecret) -> Result<Box<[u8; XWING_PUBLIC_LEN]>, Error> {
    type Kem = XWingRejectNonContrib;
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(secret.as_bytes()).map_err(|_| Error::InvalidKey)?;
    let mut out = Box::new([0u8; XWING_PUBLIC_LEN]);
    out.copy_from_slice(&<Kem as hpke::Kem>::sk_to_pk(&sk).to_bytes());
    Ok(out)
}

/// Is this a valid X-Wing public key?
pub(crate) fn xwing_public_valid(key: &[u8; XWING_PUBLIC_LEN]) -> bool {
    <XWingRejectNonContrib as hpke::Kem>::PublicKey::from_bytes(key).is_ok()
}

pub fn seal_xwing<R: CryptoRng, const N: usize>(
    rng: &mut R,
    recipient: &[u8; XWING_PUBLIC_LEN],
    info: &[u8],
    plaintext: &[u8; N],
) -> Result<SealedXWing<N>, Error> {
    type Kem = XWingRejectNonContrib;
    let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(recipient).map_err(|_| Error::InvalidKey)?;
    let (encapped, ciphertext, tag) = seal_with::<Kem, R, N>(rng, &pk, info, plaintext)?;
    let mut enc = Box::new([0u8; XWING_ENC_LEN]);
    enc.copy_from_slice(&encapped.to_bytes());
    Ok(SealedXWing { enc, ciphertext, tag })
}

pub fn open_xwing<const N: usize>(
    secret: &XWingSecret,
    info: &[u8],
    sealed: &SealedXWing<N>,
) -> Result<Zeroizing<[u8; N]>, Error> {
    type Kem = XWingRejectNonContrib;
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(secret.as_bytes()).map_err(|_| Error::InvalidKey)?;
    open_with::<Kem, N>(&sk, sealed.enc.as_slice(), info, &sealed.ciphertext, &sealed.tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::SeqRng;

    fn pair(seed: u8) -> (EncryptionSecret, EncryptionPublic) {
        let secret = EncryptionSecret::from_bytes([seed; 32]);
        let public = secret.public();
        (secret, public)
    }

    #[test]
    fn round_trip() {
        let (secret, public) = pair(1);
        let sealed = seal(&mut SeqRng(0), &public, b"info", &[42u8; 32]).unwrap();
        assert_eq!(*open(&secret, b"info", &sealed).unwrap(), [42u8; 32]);
        assert_eq!(Sealed::<32>::from_slice(&sealed.to_vec()), Ok(sealed));
    }

    #[test]
    fn wrong_info_key_or_bytes_fail() {
        let (secret, public) = pair(1);
        let (other, _) = pair(2);
        let sealed = seal(&mut SeqRng(0), &public, b"info", &[42u8; 32]).unwrap();
        assert_eq!(open(&secret, b"inf0", &sealed).map(|_| ()), Err(Error::Decrypt));
        assert_eq!(open(&other, b"info", &sealed).map(|_| ()), Err(Error::Decrypt));
        for i in 0..Sealed::<32>::LEN {
            let mut bytes = sealed.to_vec();
            bytes[i] ^= 0x80;
            let tampered = Sealed::<32>::from_slice(&bytes).unwrap();
            assert!(open(&secret, b"info", &tampered).is_err(), "byte {i}");
        }
    }

    #[test]
    fn fresh_randomness_gives_fresh_ciphertext() {
        let (_, public) = pair(1);
        let a = seal(&mut SeqRng(0), &public, b"i", &[0u8; 8]).unwrap();
        let b = seal(&mut SeqRng(100), &public, b"i", &[0u8; 8]).unwrap();
        assert_ne!(a.enc, b.enc);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    fn xwing_pair(seed: u8) -> (crate::keys::KeyPair, [u8; XWING_PUBLIC_LEN]) {
        let pair = crate::keys::KeyPair::from_secret_bytes(&[seed; 64]).unwrap();
        let key = *pair.public().xwing.unwrap().key();
        (pair, key)
    }

    #[test]
    fn xwing_round_trip_and_tampering() {
        let (pair, public) = xwing_pair(1);
        let (other, _) = xwing_pair(2);
        let sealed = seal_xwing(&mut SeqRng(0), &public, b"info", &[42u8; 32]).unwrap();
        assert_eq!(sealed.to_vec().len(), SealedXWing::<32>::LEN);
        assert_eq!(SealedXWing::<32>::LEN, 1168);
        assert_eq!(*open_xwing(&pair.xwing, b"info", &sealed).unwrap(), [42u8; 32]);
        assert_eq!(SealedXWing::<32>::from_slice(&sealed.to_vec()), Ok(sealed.clone()));
        assert_eq!(open_xwing(&pair.xwing, b"inf0", &sealed).map(|_| ()), Err(Error::Decrypt));
        assert_eq!(open_xwing(&other.xwing, b"info", &sealed).map(|_| ()), Err(Error::Decrypt));
        for i in (0..SealedXWing::<32>::LEN).step_by(7).chain([1119, 1120, 1167]) {
            let mut bytes = sealed.to_vec();
            bytes[i] ^= 0x80;
            let tampered = SealedXWing::<32>::from_slice(&bytes).unwrap();
            assert!(open_xwing(&pair.xwing, b"info", &tampered).is_err(), "byte {i}");
        }
    }

    #[test]
    fn xwing_refuses_bad_lengths_and_keys() {
        assert_eq!(SealedXWing::<32>::from_slice(&[0; 1167]), Err(Error::InvalidLength));
        assert_eq!(SealedXWing::<32>::from_slice(&[0; 80]), Err(Error::InvalidLength));
        assert!(!xwing_public_valid(&[0xff; XWING_PUBLIC_LEN]));
        assert_eq!(seal_xwing(&mut SeqRng(0), &[0xff; XWING_PUBLIC_LEN], b"i", &[0u8; 8]), Err(Error::InvalidKey));
    }

    #[test]
    fn suite_names() {
        for suite in [Suite::X25519, Suite::XWing] {
            assert_eq!(Suite::parse(suite.as_str()), Ok(suite));
            assert_eq!(serde_json::to_value(suite).unwrap(), suite.as_str());
        }
        assert_eq!(Suite::parse("XWing"), Err(Error::InvalidEncoding));
        assert_eq!(Suite::default(), Suite::X25519);
    }

    #[test]
    fn from_slice_rejects_wrong_length() {
        assert_eq!(Sealed::<32>::from_slice(&[0; 79]), Err(Error::InvalidLength));
        assert_eq!(Sealed::<32>::from_slice(&[0; 81]), Err(Error::InvalidLength));
    }
}
