use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::Error;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

pub fn seal_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN], Error> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let tag = cipher.encrypt_inout_detached(&XNonce::from(*nonce), aad, buf.into()).map_err(|_| Error::Crypto)?;
    Ok(tag.into())
}

pub fn open_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), Error> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher.decrypt_inout_detached(&XNonce::from(*nonce), aad, buf.into(), tag.into()).map_err(|_| Error::Decrypt)
}

pub fn hkdf_sha256(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(salt, ikm).expand(info, out.as_mut()).map_err(|_| Error::Crypto)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn xchacha_draft_irtf_cfrg_xchacha_a3_1() {
        let key = hex::<32>("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = hex::<24>("404142434445464748494a4b4c4d4e4f5051525354555657");
        let aad = hex::<12>("50515253c0c1c2c3c4c5c6c7");
        let mut buf = *b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let tag = seal_in_place(&key, &nonce, &aad, &mut buf).unwrap();
        assert_eq!(&buf[..16], &hex::<16>("bd6d179d3e83d43b9576579493c0e939"));
        assert_eq!(tag, hex::<16>("c0875924c1c7987947deafd8780acf49"));
        open_in_place(&key, &nonce, &aad, &mut buf, &tag).unwrap();
        assert!(buf.starts_with(b"Ladies and Gentlemen"));
    }

    #[test]
    fn open_rejects_tampering() {
        let key = [7u8; 32];
        let nonce = [9u8; 24];
        let mut buf = *b"secret";
        let tag = seal_in_place(&key, &nonce, b"aad", &mut buf).unwrap();
        let mut flipped = buf;
        flipped[0] ^= 1;
        assert_eq!(open_in_place(&key, &nonce, b"aad", &mut flipped, &tag), Err(Error::Decrypt));
        let mut copy = buf;
        assert_eq!(open_in_place(&key, &nonce, b"aaD", &mut copy, &tag), Err(Error::Decrypt));
        let mut copy = buf;
        assert_eq!(open_in_place(&[8u8; 32], &nonce, b"aad", &mut copy, &tag), Err(Error::Decrypt));
    }

    #[test]
    fn hkdf_rfc5869_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = hex::<13>("000102030405060708090a0b0c");
        let info = hex::<10>("f0f1f2f3f4f5f6f7f8f9");
        let okm = hkdf_sha256(&ikm, Some(&salt), &info).unwrap();
        assert_eq!(*okm, hex::<32>("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"));
    }
}
