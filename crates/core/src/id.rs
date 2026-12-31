use core::fmt;
use core::marker::PhantomData;

use rand_core::CryptoRng;

use crate::Error;

const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
const BODY_LEN: usize = 26;

pub trait IdKind {
    const PREFIX: &'static str;
}

macro_rules! kinds {
    ($($name:ident => $prefix:literal),* $(,)?) => {
        $(
            #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
            pub enum $name {}
            impl IdKind for $name {
                const PREFIX: &'static str = $prefix;
            }
        )*
    };
}

kinds! {
    User => "usr_",
    Project => "prj_",
    Env => "env_",
    Device => "dev_",
    Secret => "sec_",
    Invite => "inv_",
}

pub struct Id<K> {
    bytes: [u8; 16],
    kind: PhantomData<fn() -> K>,
}

impl<K> Clone for Id<K> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}

impl<K> Copy for Id<K> {}

impl<K> PartialEq for Id<K> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl<K> Eq for Id<K> {}

impl<K> PartialOrd for Id<K> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<K> Ord for Id<K> {
    #[inline]
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.bytes.cmp(&other.bytes)
    }
}

impl<K> core::hash::Hash for Id<K> {
    #[inline]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl<K: IdKind> Id<K> {
    #[inline]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self { bytes, kind: PhantomData }
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.bytes
    }

    pub fn random<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut bytes = [0u8; 16];
        rng.fill_bytes(&mut bytes);
        Self::from_bytes(bytes)
    }

    pub fn encode(&self) -> IdBuf {
        let mut buf = [0u8; IdBuf::CAP];
        let prefix = K::PREFIX.as_bytes();
        let (head, tail) = buf.split_at_mut(prefix.len());
        head.copy_from_slice(prefix);
        let value = u128::from_be_bytes(self.bytes);
        for (i, out) in tail.iter_mut().take(BODY_LEN).enumerate() {
            let shift = 125 - 5 * i;
            *out = digit_char(usize::try_from((value >> shift) & 31).unwrap_or(0));
        }
        IdBuf { buf, len: prefix.len() + BODY_LEN }
    }

    pub fn parse(input: &str) -> Result<Self, Error> {
        let body = input.strip_prefix(K::PREFIX).ok_or(Error::InvalidPrefix)?;
        if body.len() != BODY_LEN {
            return Err(Error::InvalidLength);
        }
        let mut value: u128 = 0;
        for (i, c) in body.bytes().enumerate() {
            let digit = decode_digit(c).ok_or(Error::InvalidEncoding)?;
            if i == 0 && digit > 7 {
                return Err(Error::InvalidEncoding);
            }
            value = (value << 5) | u128::from(digit);
        }
        Ok(Self::from_bytes(value.to_be_bytes()))
    }
}

#[inline]
pub(crate) fn digit_char(digit: usize) -> u8 {
    ALPHABET.get(digit).copied().unwrap_or(b'0')
}

#[inline]
pub(crate) const fn decode_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'h' => Some(c - b'a' + 10),
        b'j' | b'k' => Some(c - b'j' + 18),
        b'm' | b'n' => Some(c - b'm' + 20),
        b'p'..=b't' => Some(c - b'p' + 22),
        b'v'..=b'z' => Some(c - b'v' + 27),
        _ => None,
    }
}

impl<K: IdKind> fmt::Display for Id<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.encode().as_str())
    }
}

impl<K: IdKind> fmt::Debug for Id<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.encode().as_str())
    }
}

impl<K: IdKind> serde::Serialize for Id<K> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.encode().as_str())
    }
}

impl<'de, K: IdKind> serde::Deserialize<'de> for Id<K> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <alloc::borrow::Cow<'de, str> as serde::Deserialize>::deserialize(d)?;
        Self::parse(&s).map_err(|_| <D::Error as serde::de::Error>::custom("invalid id"))
    }
}

#[derive(Clone, Copy)]
pub struct IdBuf {
    buf: [u8; Self::CAP],
    len: usize,
}

impl IdBuf {
    const CAP: usize = 4 + BODY_LEN;

    #[inline]
    pub fn as_str(&self) -> &str {
        self.buf.get(..self.len).and_then(|b| core::str::from_utf8(b).ok()).unwrap_or_default()
    }
}

impl AsRef<str> for IdBuf {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::string::ToString;

    #[test]
    fn alphabet_matches_decoder() {
        for (i, c) in ALPHABET.iter().enumerate() {
            assert_eq!(decode_digit(*c), Some(u8::try_from(i).unwrap()));
        }
        for c in *b"ilouAZ-_" {
            assert_eq!(decode_digit(c), None);
        }
    }

    #[test]
    fn known_encodings() {
        assert_eq!(Id::<Project>::from_bytes([0; 16]).encode().as_str(), "prj_00000000000000000000000000");
        assert_eq!(Id::<User>::from_bytes([0xff; 16]).encode().as_str(), "usr_7zzzzzzzzzzzzzzzzzzzzzzzzz");
        let mut one = [0; 16];
        one[15] = 1;
        assert_eq!(Id::<Env>::from_bytes(one).to_string(), "env_00000000000000000000000001");
    }

    #[test]
    fn parse_rejects_bad_input() {
        assert_eq!(Id::<Project>::parse("usr_00000000000000000000000000"), Err(Error::InvalidPrefix));
        assert_eq!(Id::<Project>::parse("prj_0000000000000000000000000"), Err(Error::InvalidLength));
        assert_eq!(Id::<Project>::parse("prj_8zzzzzzzzzzzzzzzzzzzzzzzzz"), Err(Error::InvalidEncoding));
        assert_eq!(Id::<Project>::parse("prj_0000000000000000000000000O"), Err(Error::InvalidEncoding));
        assert_eq!(Id::<Project>::parse("prj_0000000000000000000000000A"), Err(Error::InvalidEncoding));
    }

    #[test]
    fn random_uses_injected_rng() {
        struct Counter(u8);
        impl rand_core::TryRng for Counter {
            type Error = core::convert::Infallible;
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Ok(0)
            }
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                Ok(0)
            }
            fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
                for b in dst {
                    *b = self.0;
                    self.0 = self.0.wrapping_add(1);
                }
                Ok(())
            }
        }
        impl rand_core::TryCryptoRng for Counter {}
        let id = Id::<Device>::random(&mut Counter(0));
        assert_eq!(id.as_bytes(), &core::array::from_fn::<u8, 16, _>(|i| u8::try_from(i).unwrap()));
    }

    proptest! {
        #[test]
        fn round_trip(bytes in any::<[u8; 16]>()) {
            let id = Id::<Secret>::from_bytes(bytes);
            let encoded = id.encode();
            prop_assert_eq!(encoded.as_str().len(), 30);
            prop_assert_eq!(Id::<Secret>::parse(encoded.as_str()), Ok(id));
        }

        #[test]
        fn order_matches_encoding(a in any::<[u8; 16]>(), b in any::<[u8; 16]>()) {
            let (a, b) = (Id::<Invite>::from_bytes(a), Id::<Invite>::from_bytes(b));
            prop_assert_eq!(a.cmp(&b), a.encode().as_str().cmp(b.encode().as_str()));
        }

        #[test]
        fn serde_round_trip(bytes in any::<[u8; 16]>()) {
            let id = Id::<Project>::from_bytes(bytes);
            let json = serde_json::to_string(&id).unwrap();
            prop_assert_eq!(&json, &std::format!("\"{}\"", id.encode().as_str()));
            prop_assert_eq!(serde_json::from_str::<Id<Project>>(&json).unwrap(), id);
            prop_assert!(serde_json::from_str::<Id<User>>(&json).is_err());
        }

        #[test]
        fn parse_never_panics(s in "\\PC{0,40}") {
            let _ = Id::<User>::parse(&s);
        }
    }
}
