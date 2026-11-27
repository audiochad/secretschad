use alloc::vec::Vec;

use serde::Serialize;
use serde_json::Value;

use crate::Error;

pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

pub fn to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
    let value = serde_json::to_value(value).map_err(|_| Error::Serialize)?;
    let mut out = Vec::with_capacity(128);
    write_value(&value, &mut out)?;
    Ok(out)
}

pub fn write_value(value: &Value, out: &mut Vec<u8>) -> Result<(), Error> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => write_integer(n, out)?,
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&alloc::string::String, &Value)> = map.iter().collect();
            entries.sort_unstable_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_string(key, out);
                out.push(b':');
                write_value(item, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_integer(n: &serde_json::Number, out: &mut Vec<u8>) -> Result<(), Error> {
    if let Some(u) = n.as_u64() {
        if u > MAX_SAFE_INTEGER {
            return Err(Error::UnsupportedNumber);
        }
        write_u64(u, out);
        return Ok(());
    }
    match n.as_i64() {
        Some(i) if i.unsigned_abs() <= MAX_SAFE_INTEGER => {
            out.push(b'-');
            write_u64(i.unsigned_abs(), out);
            Ok(())
        }
        _ => Err(Error::UnsupportedNumber),
    }
}

fn write_u64(mut n: u64, out: &mut Vec<u8>) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        if let Some(slot) = buf.get_mut(i) {
            *slot = b'0' + u8::try_from(n % 10).unwrap_or(0);
        }
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(buf.get(i..).unwrap_or_default());
}

fn write_string(s: &str, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.reserve(s.len() + 2);
    out.push(b'"');
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let escape: Option<&[u8]> = match b {
            b'"' => Some(b"\\\""),
            b'\\' => Some(b"\\\\"),
            0x08 => Some(b"\\b"),
            0x09 => Some(b"\\t"),
            0x0a => Some(b"\\n"),
            0x0c => Some(b"\\f"),
            0x0d => Some(b"\\r"),
            0x00..=0x1f => None,
            _ => continue,
        };
        out.extend_from_slice(bytes.get(start..i).unwrap_or_default());
        match escape {
            Some(e) => out.extend_from_slice(e),
            None => out.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0'),
                HEX.get(usize::from(b & 15)).copied().unwrap_or(b'0'),
            ]),
        }
        start = i + 1;
    }
    out.extend_from_slice(bytes.get(start..).unwrap_or_default());
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    fn jcs(v: &Value) -> std::string::String {
        std::string::String::from_utf8(to_vec(v).unwrap()).unwrap()
    }

    #[test]
    fn sorts_keys_and_removes_whitespace() {
        assert_eq!(
            jcs(&json!({ "b": 1, "a": [true, null, "x"], "c": { "z": 0, "y": -5 } })),
            r#"{"a":[true,null,"x"],"b":1,"c":{"y":-5,"z":0}}"#
        );
    }

    #[test]
    fn rfc8785_key_order_uses_utf16_code_units() {
        let v = json!({ "\u{20ac}": 1, "\r": 2, "\u{1f600}": 3, "\u{fb33}": 4, "1": 5, "\u{80}": 6, "\u{f6}": 7 });
        assert_eq!(
            jcs(&v),
            "{\"\\r\":2,\"1\":5,\"\u{80}\":6,\"\u{f6}\":7,\"\u{20ac}\":1,\"\u{1f600}\":3,\"\u{fb33}\":4}"
        );
    }

    #[test]
    fn escapes_like_rfc8785() {
        assert_eq!(
            jcs(&json!("a\"b\\c\u{8}\u{9}\u{a}\u{c}\u{d}\u{1}\u{1f}\u{7f}/é")),
            "\"a\\\"b\\\\c\\b\\t\\n\\f\\r\\u0001\\u001f\u{7f}/é\""
        );
    }

    #[test]
    fn integers_only_within_safe_range() {
        assert_eq!(jcs(&json!(0)), "0");
        assert_eq!(jcs(&json!(MAX_SAFE_INTEGER)), "9007199254740991");
        assert_eq!(jcs(&json!(-9_007_199_254_740_991_i64)), "-9007199254740991");
        assert_eq!(to_vec(&json!(MAX_SAFE_INTEGER + 1)), Err(Error::UnsupportedNumber));
        assert_eq!(to_vec(&json!(i64::MIN)), Err(Error::UnsupportedNumber));
        assert_eq!(to_vec(&json!(1.5)), Err(Error::UnsupportedNumber));
    }

    fn arb_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            (0..=MAX_SAFE_INTEGER).prop_map(Value::from),
            "\\PC{0,12}".prop_map(Value::from),
        ];
        leaf.prop_recursive(4, 32, 6, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                proptest::collection::btree_map("\\PC{0,6}", inner, 0..6)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        #[test]
        fn output_parses_back_to_the_same_value(v in arb_value()) {
            let bytes = to_vec(&v).unwrap();
            prop_assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), v);
        }

        #[test]
        fn canonical_form_is_a_fixed_point(v in arb_value()) {
            let once = to_vec(&v).unwrap();
            let again = to_vec(&serde_json::from_slice::<Value>(&once).unwrap()).unwrap();
            prop_assert_eq!(once, again);
        }
    }
}
