use alloc::vec::Vec;

use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::Error;
use crate::keys::{EncryptionPublic, EncryptionSecret};

type Kem = X25519HkdfSha256;
type Kdf = hpke::kdf::HkdfSha256;
type Aead = hpke::aead::ChaCha20Poly1305;

pub const ENC_LEN: usize = 32;
pub const TAG_LEN: usize = 16;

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

pub fn seal<R: CryptoRng, const N: usize>(
    rng: &mut R,
    recipient: &EncryptionPublic,
    info: &[u8],
    plaintext: &[u8; N],
) -> Result<Sealed<N>, Error> {
    let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(&recipient.0).map_err(|_| Error::InvalidKey)?;
    let mut ciphertext = *plaintext;
    let (encapped, tag) = hpke::single_shot_seal_inout_detached_with_rng::<Aead, Kdf, Kem>(
        &OpModeS::Base,
        &pk,
        info,
        ciphertext.as_mut_slice().into(),
        &[],
        rng,
    )
    .map_err(|_| Error::Crypto)?;
    let mut enc = [0u8; ENC_LEN];
    enc.copy_from_slice(&encapped.to_bytes());
    let mut tag_bytes = [0u8; TAG_LEN];
    tag_bytes.copy_from_slice(&tag.to_bytes());
    Ok(Sealed { enc, ciphertext, tag: tag_bytes })
}

pub fn open<const N: usize>(
    secret: &EncryptionSecret,
    info: &[u8],
    sealed: &Sealed<N>,
) -> Result<Zeroizing<[u8; N]>, Error> {
    let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(secret.as_bytes()).map_err(|_| Error::InvalidKey)?;
    let encapped = <Kem as hpke::Kem>::EncappedKey::from_bytes(&sealed.enc).map_err(|_| Error::Decrypt)?;
    let tag = hpke::aead::AeadTag::<Aead>::from_bytes(&sealed.tag).map_err(|_| Error::Decrypt)?;
    let mut buf = Zeroizing::new(sealed.ciphertext);
    hpke::single_shot_open_inout_detached::<Aead, Kdf, Kem>(
        &OpModeR::Base,
        &sk,
        &encapped,
        info,
        buf.as_mut_slice().into(),
        &[],
        &tag,
    )
    .map_err(|_| Error::Decrypt)?;
    Ok(buf)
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

    #[test]
    fn from_slice_rejects_wrong_length() {
        assert_eq!(Sealed::<32>::from_slice(&[0; 79]), Err(Error::InvalidLength));
        assert_eq!(Sealed::<32>::from_slice(&[0; 81]), Err(Error::InvalidLength));
    }
}
