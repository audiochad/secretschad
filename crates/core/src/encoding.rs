use alloc::string::String;
use alloc::vec::Vec;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::Error;

#[inline]
pub const fn b64_len(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

pub fn b64_encode(input: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(input)
}

pub fn b64_encode_into(input: &[u8], out: &mut String) {
    URL_SAFE_NO_PAD.encode_string(input, out);
}

pub fn b64_decode(input: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD.decode(input).map_err(|_| Error::InvalidEncoding)
}

pub fn b64_decode_array<const N: usize>(input: &str) -> Result<[u8; N], Error> {
    if input.len() != b64_len(N) {
        return Err(Error::InvalidLength);
    }
    let mut out = [0u8; N];
    match URL_SAFE_NO_PAD.decode_slice(input, &mut out) {
        Ok(n) if n == N => Ok(out),
        Ok(_) => Err(Error::InvalidLength),
        Err(_) => Err(Error::InvalidEncoding),
    }
}

pub fn aad_len(domain: &[u8], fields: &[&[u8]]) -> usize {
    fields.iter().fold(domain.len(), |acc, f| acc + 4 + f.len())
}

pub fn write_aad(out: &mut Vec<u8>, domain: &[u8], fields: &[&[u8]]) -> Result<(), Error> {
    out.reserve(aad_len(domain, fields));
    out.extend_from_slice(domain);
    for field in fields {
        let len = u32::try_from(field.len()).map_err(|_| Error::FieldTooLong)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field);
    }
    Ok(())
}

pub fn aad(domain: &[u8], fields: &[&[u8]]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(aad_len(domain, fields));
    write_aad(&mut out, domain, fields)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn aad_layout() {
        let out = aad(b"d", &[b"ab", b""]).unwrap();
        assert_eq!(out, [b'd', 0, 0, 0, 2, b'a', b'b', 0, 0, 0, 0]);
        assert_eq!(out.capacity(), out.len());
    }

    #[test]
    fn aad_without_fields_is_domain() {
        assert_eq!(aad(b"secrets/v1/x", &[]), Ok(b"secrets/v1/x".to_vec()));
    }

    #[test]
    fn aad_field_boundaries_are_unambiguous() {
        assert_ne!(aad(b"d", &[b"ab", b"c"]), aad(b"d", &[b"a", b"bc"]));
    }

    #[test]
    fn b64_decode_array_rejects_wrong_length() {
        assert_eq!(b64_decode_array::<3>("AAAA="), Err(Error::InvalidLength));
        assert_eq!(b64_decode_array::<3>("AAA"), Err(Error::InvalidLength));
    }

    #[test]
    fn b64_rejects_padding_and_standard_alphabet() {
        assert_eq!(b64_decode("AA=="), Err(Error::InvalidEncoding));
        assert_eq!(b64_decode("+/8"), Err(Error::InvalidEncoding));
        assert_eq!(b64_decode("-_8"), Ok(alloc::vec![0xfb, 0xff]));
    }

    #[test]
    fn b64_rejects_non_canonical_trailing_bits() {
        assert_eq!(b64_decode_array::<1>("AB"), Err(Error::InvalidEncoding));
        assert_eq!(b64_decode_array::<1>("AA"), Ok([0]));
    }

    proptest! {
        #[test]
        fn b64_round_trip(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
            let encoded = b64_encode(&bytes);
            prop_assert_eq!(encoded.len(), b64_len(bytes.len()));
            prop_assert_eq!(b64_decode(&encoded), Ok(bytes));
        }

        #[test]
        fn b64_array_round_trip(bytes in any::<[u8; 32]>()) {
            prop_assert_eq!(b64_decode_array::<32>(&b64_encode(&bytes)), Ok(bytes));
        }

        #[test]
        fn b64_encode_into_appends(prefix in "[a-z]{0,8}", bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let mut out = prefix.clone();
            b64_encode_into(&bytes, &mut out);
            prop_assert_eq!(out, prefix + &b64_encode(&bytes));
        }

        #[test]
        fn aad_length_matches(domain in proptest::collection::vec(any::<u8>(), 0..32),
                              fields in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..8)) {
            let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
            let out = aad(&domain, &refs);
            prop_assert_eq!(out.map(|o| o.len()), Ok(aad_len(&domain, &refs)));
        }
    }
}
