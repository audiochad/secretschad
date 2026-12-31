use alloc::vec::Vec;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serializer};

use crate::encoding::{b64_decode, b64_decode_array, b64_encode};

pub fn serialize<S: Serializer, T: AsRef<[u8]>>(bytes: &T, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&b64_encode(bytes.as_ref()))
}

pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let s = <alloc::borrow::Cow<'de, str>>::deserialize(d)?;
    b64_decode(&s).map_err(|_| D::Error::custom("invalid base64url"))
}

pub mod array {
    use super::*;

    pub fn serialize<S: Serializer, const N: usize>(bytes: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64_encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
        let s = <alloc::borrow::Cow<'de, str>>::deserialize(d)?;
        b64_decode_array(&s).map_err(|_| D::Error::custom("invalid base64url"))
    }
}

pub mod option_array {
    use super::*;

    #[allow(clippy::ref_option)]
    pub fn serialize<S: Serializer, const N: usize>(bytes: &Option<[u8; N]>, s: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => s.serialize_str(&b64_encode(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<Option<[u8; N]>, D::Error> {
        let s = Option::<alloc::borrow::Cow<'de, str>>::deserialize(d)?;
        s.map(|s| b64_decode_array(&s).map_err(|_| D::Error::custom("invalid base64url"))).transpose()
    }
}
