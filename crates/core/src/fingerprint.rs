use core::fmt;

use sha2::{Digest, Sha256};

use crate::id::digit_char;

const DOMAIN: &[u8] = b"secrets/v1/fpr";
pub const LEN: usize = 20;
const GROUPS: usize = 8;
const GROUP_LEN: usize = 4;
const DISPLAY_LEN: usize = GROUPS * GROUP_LEN + GROUPS - 1;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Fingerprint([u8; LEN]);

impl Fingerprint {
    pub fn of(sig_pub: &[u8; 32], enc_pub: &[u8; 32]) -> Self {
        let digest = Sha256::new().chain_update(DOMAIN).chain_update(sig_pub).chain_update(enc_pub).finalize();
        let mut out = [0u8; LEN];
        out.copy_from_slice(digest.get(..LEN).unwrap_or(&[0; LEN]));
        Self(out)
    }

    #[inline]
    pub const fn from_bytes(bytes: [u8; LEN]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; LEN] {
        &self.0
    }

    pub fn matches_text(&self, text: &str) -> bool {
        let skip = |c: &u8| *c == b'-' || c.is_ascii_whitespace();
        let typed = text.bytes().filter(|c| !skip(c)).map(|c| match c.to_ascii_uppercase() {
            b'O' => b'0',
            b'I' | b'L' => b'1',
            c => c,
        });
        typed.eq(self.display().as_str().bytes().filter(|c| *c != b'-'))
    }

    pub fn display(&self) -> FingerprintBuf {
        let mut buf = [b'-'; DISPLAY_LEN];
        for i in 0..GROUPS * GROUP_LEN {
            let bit = 5 * i;
            let hi = self.0.get(bit / 8).copied().unwrap_or(0);
            let lo = self.0.get(bit / 8 + 1).copied().unwrap_or(0);
            let window = u16::from_be_bytes([hi, lo]);
            let digit = (window >> (11 - bit % 8)) & 31;
            if let Some(slot) = buf.get_mut(i + i / GROUP_LEN) {
                *slot = digit_char(usize::from(digit)).to_ascii_uppercase();
            }
        }
        FingerprintBuf(buf)
    }
}

#[derive(Clone, Copy)]
pub struct FingerprintBuf([u8; DISPLAY_LEN]);

impl FingerprintBuf {
    #[inline]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display().as_str())
    }
}

impl serde::Serialize for Fingerprint {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        crate::serde_b64::array::serialize(&self.0, s)
    }
}

impl<'de> serde::Deserialize<'de> for Fingerprint {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        crate::serde_b64::array::deserialize(d).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn typed_fingerprints() {
        let f = Fingerprint::from_bytes([0x5a; LEN]);
        let text = std::string::String::from(f.display().as_str());
        assert!(f.matches_text(&text));
        assert!(f.matches_text(&std::format!(" {}\n", text.to_lowercase().replace('-', " "))));
        assert!(Fingerprint::from_bytes([0; LEN]).matches_text(&"O".repeat(32)));
        for bad in ["", "-", &text[1..], &std::format!("{text}0"), &text[..text.len() - 1], "y", "yes"] {
            assert!(!f.matches_text(bad), "{bad}");
        }
        for i in 0..text.len() {
            let mut other = text.clone().into_bytes();
            if other[i] != b'-' {
                other[i] = if other[i] == b'7' { b'8' } else { b'7' };
                assert!(!f.matches_text(core::str::from_utf8(&other).unwrap()), "{i}");
            }
        }
    }

    fn reference_display(bytes: &[u8; LEN]) -> std::string::String {
        let mut bits = std::vec::Vec::new();
        for b in bytes {
            for i in (0..8).rev() {
                bits.push((b >> i) & 1);
            }
        }
        let chars: std::vec::Vec<char> = bits
            .chunks(5)
            .map(|c| c.iter().fold(0usize, |acc, b| (acc << 1) | usize::from(*b)))
            .map(|d| char::from(digit_char(d)).to_ascii_uppercase())
            .collect();
        chars
            .chunks(GROUP_LEN)
            .map(|g| g.iter().collect::<std::string::String>())
            .collect::<std::vec::Vec<_>>()
            .join("-")
    }

    #[test]
    fn display_shape() {
        let s = Fingerprint([0; LEN]).display();
        assert_eq!(s.as_str(), "0000-0000-0000-0000-0000-0000-0000-0000");
        let s = Fingerprint([0xff; LEN]).display();
        assert_eq!(s.as_str(), "ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ");
    }

    #[test]
    fn of_is_domain_separated_and_ordered() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_ne!(Fingerprint::of(&a, &b), Fingerprint::of(&b, &a));
        assert_eq!(Fingerprint::of(&a, &b), Fingerprint::of(&a, &b));
    }

    proptest! {
        #[test]
        fn display_matches_bitwise_reference(bytes in any::<[u8; LEN]>()) {
            let display = Fingerprint(bytes).display();
            prop_assert_eq!(display.as_str(), reference_display(&bytes));
        }
    }
}
