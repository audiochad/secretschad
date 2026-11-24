use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;
use crate::id::{decode_digit, digit_char};

pub const KEY_LEN: usize = 32;
const CHECK_LEN: usize = 2;
const KEY_CHARS: usize = 52;
const CHECK_CHARS: usize = 4;
const CHARS: usize = KEY_CHARS + CHECK_CHARS;
const GROUP_LEN: usize = 4;
const DISPLAY_LEN: usize = CHARS + CHARS / GROUP_LEN - 1;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey([u8; KEY_LEN]);

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecoveryText([u8; DISPLAY_LEN]);

impl RecoveryText {
    #[inline]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or_default()
    }
}

fn checksum(key: &[u8; KEY_LEN]) -> [u8; CHECK_LEN] {
    let digest = Sha256::digest(key);
    [digest.first().copied().unwrap_or(0), digest.get(1).copied().unwrap_or(0)]
}

fn encode_bits(input: &[u8], out: &mut [u8]) {
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut chars = out.iter_mut();
    for &byte in input {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            if let Some(c) = chars.next() {
                *c = digit_char(((acc >> bits) & 31) as usize);
            }
        }
    }
    if bits > 0
        && let Some(c) = chars.next()
    {
        *c = digit_char(((acc << (5 - bits)) & 31) as usize);
    }
    acc.zeroize();
}

fn decode_bits(digits: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut bytes = out.iter_mut();
    for &d in digits {
        acc = ((acc << 5) | u32::from(d)) & 0xfff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            let slot = bytes.next().ok_or(Error::InvalidLength)?;
            *slot = ((acc >> bits) & 0xff) as u8;
        }
    }
    let padding_clear = acc & ((1 << bits) - 1) == 0;
    acc.zeroize();
    if bytes.next().is_none() && padding_clear { Ok(()) } else { Err(Error::InvalidEncoding) }
}

const fn normalize(c: u8) -> Option<u8> {
    match c.to_ascii_lowercase() {
        b'o' => Some(0),
        b'i' | b'l' => Some(1),
        other => decode_digit(other),
    }
}

impl RecoveryKey {
    #[inline]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut bytes = [0u8; KEY_LEN];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn display(&self) -> RecoveryText {
        let mut chars = [0u8; CHARS];
        let (key, check) = chars.split_at_mut(KEY_CHARS);
        encode_bits(&self.0, key);
        encode_bits(&checksum(&self.0), check);
        let mut out = [b'-'; DISPLAY_LEN];
        for (i, c) in chars.iter().enumerate() {
            if let Some(slot) = out.get_mut(i + i / GROUP_LEN) {
                *slot = c.to_ascii_uppercase();
            }
        }
        chars.zeroize();
        RecoveryText(out)
    }

    pub fn parse(input: &str) -> Result<Self, Error> {
        let mut digits = [0u8; CHARS];
        let mut n = 0;
        let mut result = Ok(());
        for c in input.bytes().filter(|c| *c != b'-' && !c.is_ascii_whitespace()) {
            match (normalize(c), digits.get_mut(n)) {
                (Some(d), Some(slot)) => *slot = d,
                (None, _) => result = Err(Error::InvalidEncoding),
                (_, None) => result = Err(Error::InvalidLength),
            }
            n += 1;
        }
        if n != CHARS {
            result = result.and(Err(Error::InvalidLength));
        }
        let mut key = Self([0; KEY_LEN]);
        let mut check = [0u8; CHECK_LEN];
        let (key_digits, check_digits) = digits.split_at(KEY_CHARS);
        let decoded = result
            .and_then(|()| decode_bits(key_digits, &mut key.0))
            .and_then(|()| decode_bits(check_digits, &mut check));
        digits.zeroize();
        decoded?;
        if checksum(&key.0) == check { Ok(key) } else { Err(Error::Checksum) }
    }
}

impl core::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecoveryKey(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn reference(bytes: &[u8]) -> std::string::String {
        let mut bits: std::vec::Vec<u8> = bytes.iter().flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1)).collect();
        while !bits.len().is_multiple_of(5) {
            bits.push(0);
        }
        bits.chunks(5)
            .map(|c| char::from(digit_char(c.iter().fold(0usize, |a, b| (a << 1) | usize::from(*b)))))
            .collect()
    }

    #[test]
    fn layout() {
        let key = RecoveryKey::from_bytes([0; KEY_LEN]);
        let text = key.display();
        assert_eq!(text.as_str().len(), 69);
        assert_eq!(text.as_str().split('-').count(), 14);
        assert!(text.as_str().split('-').all(|g| g.len() == 4));
        assert!(text.as_str().starts_with("0000-0000-"));
        assert_eq!(std::format!("{key:?}"), "RecoveryKey(..)");
    }

    #[test]
    fn matches_reference_encoding() {
        let key = RecoveryKey::from_bytes(core::array::from_fn(|i| u8::try_from(i * 7 % 256).unwrap()));
        let expect = std::format!("{}{}", reference(key.as_bytes()), reference(&checksum(key.as_bytes())));
        let compact: std::string::String = key.display().as_str().chars().filter(|c| *c != '-').collect();
        assert_eq!(compact, expect.to_ascii_uppercase());
    }

    #[test]
    fn parse_is_forgiving_about_case_separators_and_lookalikes() {
        let key = RecoveryKey::from_bytes([0x11; KEY_LEN]);
        let text = std::string::String::from(key.display().as_str());
        let lower = text.to_ascii_lowercase().replace('-', " ");
        assert_eq!(RecoveryKey::parse(&lower).unwrap().as_bytes(), key.as_bytes());
        let spaced = std::format!("  {}\n", text.replace('-', ""));
        assert_eq!(RecoveryKey::parse(&spaced).unwrap().as_bytes(), key.as_bytes());
        let zero = RecoveryKey::from_bytes([0; KEY_LEN]);
        let typed = zero.display().as_str().replacen('0', "O", 3);
        assert_eq!(RecoveryKey::parse(&typed).unwrap().as_bytes(), zero.as_bytes());
    }

    #[test]
    fn parse_rejects_bad_input() {
        let text = std::string::String::from(RecoveryKey::from_bytes([0x42; KEY_LEN]).display().as_str());
        assert_eq!(RecoveryKey::parse(&text[..text.len() - 1]).err(), Some(Error::InvalidLength));
        assert_eq!(RecoveryKey::parse(&std::format!("{text}0")).err(), Some(Error::InvalidLength));
        assert_eq!(RecoveryKey::parse(&std::format!("U{}", &text[1..])).err(), Some(Error::InvalidEncoding));
        assert_eq!(RecoveryKey::parse("").err(), Some(Error::InvalidLength));
        let mut chars: std::vec::Vec<u8> = text.into_bytes();
        chars[0] = if chars[0] == b'0' { b'1' } else { b'0' };
        assert_eq!(RecoveryKey::parse(core::str::from_utf8(&chars).unwrap()).err(), Some(Error::Checksum));
    }

    #[test]
    fn nonzero_padding_bits_are_rejected() {
        let key = RecoveryKey::from_bytes([0; KEY_LEN]);
        let mut chars: std::vec::Vec<u8> = std::string::String::from(key.display().as_str()).into_bytes();
        let last_key_char = 51 + 51 / 4;
        chars[last_key_char] = b'1';
        assert_eq!(RecoveryKey::parse(core::str::from_utf8(&chars).unwrap()).err(), Some(Error::InvalidEncoding));
    }

    #[test]
    fn every_single_character_change_is_rejected() {
        let key = RecoveryKey::from_bytes(core::array::from_fn(|i| u8::try_from(i * 13 % 256).unwrap()));
        let text: std::vec::Vec<u8> = std::string::String::from(key.display().as_str()).into_bytes();
        for pos in (0..text.len()).filter(|i| text[*i] != b'-') {
            for delta in 1..32 {
                let mut chars = text.clone();
                let d = decode_digit(chars[pos].to_ascii_lowercase()).unwrap();
                chars[pos] = digit_char((usize::from(d) + delta) % 32).to_ascii_uppercase();
                assert!(RecoveryKey::parse(core::str::from_utf8(&chars).unwrap()).is_err(), "{pos} {delta}");
            }
        }
    }

    proptest! {
        #[test]
        fn round_trip(bytes in any::<[u8; KEY_LEN]>()) {
            let parsed = RecoveryKey::parse(RecoveryKey::from_bytes(bytes).display().as_str()).unwrap();
            prop_assert_eq!(parsed.as_bytes(), &bytes);
        }
    }
}
