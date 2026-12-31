use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use serde::de::{self, Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::Error;
use crate::record::MAX_VALUE_LEN;

pub const MAX_JSON_DEPTH: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretType {
    #[default]
    String,
    List,
    Json,
}

impl SecretType {
    pub const ALL: [Self; 3] = [Self::String, Self::List, Self::Json];

    pub const fn id(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::List => "list",
            Self::Json => "json",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::List => "List",
            Self::Json => "JSON",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.id() == text)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum ValueError {
    #[error("the value is not valid JSON")]
    NotJson,
    #[error("the JSON value nests deeper than 32 levels")]
    TooDeep,
    #[error("a list must be a JSON array")]
    NotArray,
    #[error("a list item must be a string, a number or a boolean")]
    ListItem,
}

#[derive(Clone, Copy)]
pub struct TypedValue<'a> {
    pub kind: SecretType,
    pub text: &'a str,
}

impl<'a> TypedValue<'a> {
    pub const fn new(kind: SecretType, text: &'a str) -> Self {
        Self { kind, text }
    }

    pub const fn string(text: &'a str) -> Self {
        Self { kind: SecretType::String, text }
    }
}

pub struct ListItem {
    pub text: Zeroizing<String>,
    pub quoted: bool,
}

struct Scalar;

impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(ScalarVisitor)
    }
}

struct ScalarVisitor;

impl Visitor<'_> for ScalarVisitor {
    type Value = Scalar;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string, a number or a boolean")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Scalar, E> {
        Ok(Scalar)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Scalar, E> {
        Ok(Scalar)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Scalar, E> {
        Ok(Scalar)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Scalar, E> {
        Ok(Scalar)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Scalar, E> {
        Ok(Scalar)
    }
}

struct Flat;

impl<'de> Deserialize<'de> for Flat {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_seq(FlatVisitor)
    }
}

struct FlatVisitor;

impl<'de> Visitor<'de> for FlatVisitor {
    type Value = Flat;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of strings, numbers and booleans")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Flat, A::Error> {
        while seq.next_element::<Scalar>()?.is_some() {}
        Ok(Flat)
    }
}

/// Nesting is measured on the text first, so a deep value is refused before the parser recurses into it.
fn depth(text: &str) -> usize {
    let (mut now, mut max, mut quoted, mut escaped) = (0usize, 0usize, false, false);
    for b in text.bytes() {
        match (quoted, escaped, b) {
            (true, true, _) => escaped = false,
            (true, false, b'\\') => escaped = true,
            (true, false, b'"') | (false, _, b'"') => quoted = !quoted,
            (false, _, b'[' | b'{') => {
                now += 1;
                max = max.max(now);
            }
            (false, _, b']' | b'}') => now = now.saturating_sub(1),
            _ => {}
        }
    }
    max
}

fn check_json(text: &str) -> Result<(), Error> {
    if depth(text) > MAX_JSON_DEPTH {
        return Err(ValueError::TooDeep.into());
    }
    serde_json::from_str::<IgnoredAny>(text).map(|_| ()).map_err(|_| ValueError::NotJson.into())
}

fn check_list(text: &str) -> Result<(), Error> {
    check_json(text)?;
    if !text.trim_start().starts_with('[') {
        return Err(ValueError::NotArray.into());
    }
    serde_json::from_str::<Flat>(text).map(|_| ()).map_err(|_| ValueError::ListItem.into())
}

/// Checks a value of a type: a `list` is a JSON array of strings, numbers and booleans, a `json` is any JSON value
/// that nests at most 32 levels, and a `string` is any text. Every value is at most `MAX_VALUE_LEN` bytes.
pub fn validate_value(value: TypedValue<'_>) -> Result<(), Error> {
    if value.text.len() > MAX_VALUE_LEN {
        return Err(Error::ValueTooLong);
    }
    match value.kind {
        SecretType::String => Ok(()),
        SecretType::List => check_list(value.text),
        SecretType::Json => check_json(value.text),
    }
}

/// The text that a record stores: a `list` as compact JSON, a `json` and a `string` as given.
pub fn stored_value(value: TypedValue<'_>) -> Result<Zeroizing<String>, Error> {
    validate_value(value)?;
    Ok(match value.kind {
        SecretType::List => compact(value.text),
        SecretType::String | SecretType::Json => Zeroizing::new(String::from(value.text)),
    })
}

/// Removes the white space outside strings of a valid JSON text; numbers and strings keep their exact text.
pub fn compact(json: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(json.len()));
    let (mut quoted, mut escaped) = (false, false);
    for c in json.chars() {
        match (quoted, escaped, c) {
            (true, true, _) => escaped = false,
            (true, false, '\\') => escaped = true,
            (_, false, '"') => quoted = !quoted,
            (false, _, ' ' | '\t' | '\n' | '\r') => continue,
            _ => {}
        }
        out.push(c);
    }
    out
}

/// Appends `text` as a JSON string.
pub fn push_json_string(out: &mut String, text: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let b = u8::try_from(u32::from(c)).unwrap_or(0);
                out.push_str("\\u00");
                out.push(char::from(HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0')));
                out.push(char::from(HEX.get(usize::from(b & 0xf)).copied().unwrap_or(b'0')));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// The compact JSON text of a list. A quoted item becomes a JSON string; another item is written as its JSON text.
pub fn list_text<'a>(items: impl IntoIterator<Item = (&'a str, bool)>) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::from("["));
    for (i, (text, quoted)) in items.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        if quoted {
            push_json_string(&mut out, text);
        } else {
            out.push_str(text);
        }
    }
    out.push(']');
    out
}

/// The items of a valid list: strings decoded, numbers and booleans as their JSON text.
pub fn list_items(text: &str) -> Result<Vec<ListItem>, Error> {
    check_list(text)?;
    let flat = compact(text);
    let inner = flat.get(1..flat.len().saturating_sub(1)).unwrap_or_default();
    let bytes = inner.as_bytes();
    let mut items = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let start = at;
        let quoted = bytes.get(at) == Some(&b'"');
        if quoted {
            at += 1;
            while let Some(&b) = bytes.get(at) {
                at += if b == b'\\' { 2 } else { 1 };
                if b == b'"' {
                    break;
                }
            }
        } else {
            while bytes.get(at).is_some_and(|b| *b != b',') {
                at += 1;
            }
        }
        let token = inner.get(start..at).ok_or(ValueError::ListItem)?;
        let text = if quoted {
            Zeroizing::new(serde_json::from_str::<String>(token).map_err(|_| ValueError::ListItem)?)
        } else {
            Zeroizing::new(String::from(token))
        };
        items.push(ListItem { text, quoted });
        at += 1;
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;

    use proptest::prelude::*;

    use super::*;

    fn check(kind: SecretType, text: &str) -> Result<(), Error> {
        validate_value(TypedValue::new(kind, text))
    }

    #[test]
    fn strings_take_any_text() {
        assert!(check(SecretType::String, "").is_ok());
        assert!(check(SecretType::String, "[not json").is_ok());
        assert_eq!(check(SecretType::String, &"x".repeat(MAX_VALUE_LEN + 1)), Err(Error::ValueTooLong));
    }

    #[test]
    fn lists_hold_strings_numbers_and_booleans() {
        assert!(check(SecretType::List, "[]").is_ok());
        assert!(check(SecretType::List, " [\"a\", 1, -2.5e3, true, false] ").is_ok());
        assert_eq!(check(SecretType::List, "[\"a\""), Err(ValueError::NotJson.into()));
        assert_eq!(check(SecretType::List, "{\"a\":1}"), Err(ValueError::NotArray.into()));
        assert_eq!(check(SecretType::List, "\"a\""), Err(ValueError::NotArray.into()));
        for bad in ["[null]", "[[1]]", "[{}]", "[1,[]]"] {
            assert_eq!(check(SecretType::List, bad), Err(ValueError::ListItem.into()), "{bad}");
        }
    }

    #[test]
    fn json_nests_at_most_32_levels() {
        let nested = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(check(SecretType::Json, &nested(MAX_JSON_DEPTH)).is_ok());
        assert_eq!(check(SecretType::Json, &nested(MAX_JSON_DEPTH + 1)), Err(ValueError::TooDeep.into()));
        assert_eq!(check(SecretType::Json, &nested(500)), Err(ValueError::TooDeep.into()));
        assert!(check(SecretType::Json, "{\"a\":\"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[\"}").is_ok());
        for good in ["null", "1", "\"x\"", "{\"a\":[1,{\"b\":null}]}", " true "] {
            assert!(check(SecretType::Json, good).is_ok(), "{good}");
        }
        for bad in ["", "{", "{a:1}", "[1,]", "1 2", "'x'"] {
            assert_eq!(check(SecretType::Json, bad), Err(ValueError::NotJson.into()), "{bad}");
        }
    }

    #[test]
    fn errors_hold_no_value() {
        let e = check(SecretType::List, "[\"hunter2\", null]").unwrap_err().to_string();
        assert!(!e.contains("hunter2"));
        let e = check(SecretType::Json, "{\"hunter2\"").unwrap_err().to_string();
        assert!(!e.contains("hunter2"));
    }

    #[test]
    fn lists_are_stored_compact_and_json_as_written() {
        let list = stored_value(TypedValue::new(SecretType::List, "[ \"a b\" ,\n 1.50, true ]")).unwrap();
        assert_eq!(list.as_str(), "[\"a b\",1.50,true]");
        let json = "{ \"a\": [1, 2] }\n";
        assert_eq!(stored_value(TypedValue::new(SecretType::Json, json)).unwrap().as_str(), json);
        assert!(stored_value(TypedValue::new(SecretType::List, "[null]")).is_err());
    }

    #[test]
    fn list_text_escapes_items() {
        let text = list_text([("a\"b\\c\n", true), ("\u{1}é", true), ("5", false), ("true", false)]);
        assert_eq!(text.as_str(), "[\"a\\\"b\\\\c\\n\",\"\\u0001é\",5,true]");
        assert_eq!(list_text([]).as_str(), "[]");
        let items = list_items(&text).unwrap();
        let back: Vec<(&str, bool)> = items.iter().map(|i| (i.text.as_str(), i.quoted)).collect();
        assert_eq!(back, vec![("a\"b\\c\n", true), ("\u{1}é", true), ("5", false), ("true", false)]);
    }

    #[test]
    fn list_items_keep_number_text() {
        let items = list_items("[ 1.50 , \"x,y\" , -0 ]").unwrap();
        let back: Vec<&str> = items.iter().map(|i| i.text.as_str()).collect();
        assert_eq!(back, vec!["1.50", "x,y", "-0"]);
        assert!(list_items("[]").unwrap().is_empty());
        assert!(list_items("{}").is_err());
    }

    #[test]
    fn types_have_stable_ids() {
        for t in SecretType::ALL {
            assert_eq!(SecretType::parse(t.id()), Some(t));
            assert_eq!(serde_json::to_string(&t).unwrap(), format!("\"{}\"", t.id()));
        }
        assert_eq!(SecretType::default(), SecretType::String);
        assert_eq!(SecretType::parse("List"), None);
    }

    proptest! {
        #[test]
        fn string_lists_round_trip(items in proptest::collection::vec(any::<alloc::string::String>(), 0..8)) {
            let text = list_text(items.iter().map(|s| (s.as_str(), true)));
            prop_assert!(check(SecretType::List, &text).is_ok());
            let parsed: Vec<alloc::string::String> = serde_json::from_str(&text).unwrap();
            prop_assert_eq!(&parsed, &items);
            let back: Vec<alloc::string::String> = list_items(&text).unwrap().iter().map(|i| i.text.to_string()).collect();
            prop_assert_eq!(back, items);
        }

        #[test]
        fn compact_keeps_the_json_value(items in proptest::collection::vec(any::<(alloc::string::String, i32, bool)>(), 0..6)) {
            let pretty = serde_json::to_string(&items).unwrap().replace(',', " ,\n ");
            if let Ok(original) = serde_json::from_str::<serde_json::Value>(&pretty) {
                let compacted: serde_json::Value = serde_json::from_str(&compact(&pretty)).unwrap();
                prop_assert_eq!(original, compacted);
            }
        }

        #[test]
        fn validation_never_panics(text in ".{0,64}") {
            for t in SecretType::ALL {
                let _ = check(t, &text);
            }
            let _ = list_items(&text);
        }
    }
}
