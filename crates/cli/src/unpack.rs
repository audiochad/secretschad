use secrets_core::record::validate_name;
use secrets_core::value::SecretType;
use serde::de::IgnoredAny;
use zeroize::Zeroizing;

use crate::error::Failure;

type Result<T> = std::result::Result<T, Failure>;

pub const MAX_DEPTH: usize = 8;
pub const MAX_SECRETS: usize = 1000;
pub const SEPARATOR: &str = "__";

/// One value of an import, and where it came from: `aws:NAME`, `aws:NAME.KEY.KEY` or `FILE:KEY.KEY`. An array is a
/// `list`, an object kept with `--whole` is a `json`, and every other value is a `string`.
pub struct Item {
    pub source: String,
    pub name: String,
    pub value: Zeroizing<String>,
    pub kind: SecretType,
}

impl Item {
    pub fn string(source: String, name: String, value: Zeroizing<String>) -> Self {
        Self { source, name, value, kind: SecretType::String }
    }
}

/// A parsed JSON value that borrows the input: strings and numbers keep their exact text.
enum Json<'a> {
    Scalar(&'a str),
    Null,
    Array(Vec<Json<'a>>),
    Object(Vec<(&'a str, Json<'a>)>),
}

struct Scan<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Scan<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn space(&mut self) {
        while self.peek().is_some_and(|b| b.is_ascii_whitespace()) {
            self.at += 1;
        }
    }

    fn take(&mut self, byte: u8) -> Option<()> {
        self.space();
        (self.peek()? == byte).then(|| self.at += 1)
    }

    fn token(&mut self, start: usize) -> Option<&'a str> {
        self.text.get(start..self.at)
    }

    fn string(&mut self) -> Option<&'a str> {
        self.space();
        let start = self.at;
        self.take(b'"')?;
        loop {
            match self.peek()? {
                b'\\' => self.at += 2,
                b'"' => {
                    self.at += 1;
                    return self.token(start);
                }
                _ => self.at += 1,
            }
        }
    }

    fn list<T>(&mut self, end: u8, mut item: impl FnMut(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let mut out = Vec::new();
        if self.take(end).is_some() {
            return Some(out);
        }
        loop {
            out.push(item(self)?);
            self.space();
            match self.peek()? {
                b',' => self.at += 1,
                b if b == end => {
                    self.at += 1;
                    return Some(out);
                }
                _ => return None,
            }
        }
    }

    fn value(&mut self) -> Option<Json<'a>> {
        self.space();
        match self.peek()? {
            b'{' => {
                self.at += 1;
                let entries = self.list(b'}', |s| {
                    let key = s.string()?;
                    s.take(b':')?;
                    Some((key, s.value()?))
                })?;
                Some(Json::Object(entries))
            }
            b'[' => {
                self.at += 1;
                Some(Json::Array(self.list(b']', Self::value)?))
            }
            b'"' => self.string().map(Json::Scalar),
            b'n' => {
                self.at += 4;
                Some(Json::Null)
            }
            _ => {
                let start = self.at;
                while self.peek().is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.')) {
                    self.at += 1;
                }
                self.token(start).filter(|t| !t.is_empty()).map(Json::Scalar)
            }
        }
    }
}

/// `serde_json` checks the text; the scan then finds the exact text of each value.
fn parse(text: &str) -> Option<Json<'_>> {
    serde_json::from_str::<IgnoredAny>(text).ok()?;
    let mut scan = Scan { text, at: 0 };
    let value = scan.value()?;
    scan.space();
    (scan.at == text.len()).then_some(value)
}

fn compact(json: &Json<'_>, out: &mut String) {
    match json {
        Json::Scalar(text) => out.push_str(text),
        Json::Null => out.push_str("null"),
        Json::Array(items) => {
            out.push('[');
            for (i, value) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                compact(value, out);
            }
            out.push(']');
        }
        Json::Object(entries) => {
            out.push('{');
            for (i, (key, value)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(key);
                out.push(':');
                compact(value, out);
            }
            out.push('}');
        }
    }
}

fn decode(token: &str) -> Option<Zeroizing<String>> {
    serde_json::from_str::<String>(token).ok().map(Zeroizing::new)
}

fn quoted(text: &str, slash: bool) -> String {
    let bare = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || (slash && b == b'/');
    if !text.is_empty() && text.bytes().all(bare) {
        text.to_owned()
    } else {
        serde_json::to_string(text).unwrap_or_default()
    }
}

/// A key as a part of a source path: as is when it is `[A-Za-z0-9_-]+`, else as a JSON string.
pub fn quote(key: &str) -> String {
    quoted(key, false)
}

/// An AWS secret name in a source path: as is when it is `[A-Za-z0-9_/-]+`, else as a JSON string.
pub fn quote_name(name: &str) -> String {
    quoted(name, true)
}

/// A name from the parts of a path: upper case, `[A-Z0-9_]`, the parts joined by the separator, and `_` before a
/// leading digit.
pub fn name_of(parts: &[&str], separator: &str) -> String {
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push_str(separator);
        }
        out.extend(part.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }));
    }
    if !out.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        out.insert(0, '_');
    }
    out
}

pub fn separator(text: &str) -> Result<&str> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(Failure::new(2, "--separator takes one or more of A-Z, a-z, 0-9 and _"));
    }
    Ok(text)
}

/// How JSON values become secrets.
pub struct Rules<'a> {
    pub separator: &'a str,
    /// Source paths of objects that stay one secret.
    pub whole: &'a [String],
}

impl Rules<'_> {
    pub fn check(&self) -> Result<()> {
        separator(self.separator)?;
        for (i, path) in self.whole.iter().enumerate() {
            if self.whole.get(..i).is_some_and(|before| before.contains(path)) {
                return Err(Failure::new(2, format!("--whole {path} is given twice")));
            }
        }
        Ok(())
    }
}

/// Collects the values of one import. Nothing is returned if one of them cannot be imported.
pub struct Unpacked<'a> {
    rules: &'a Rules<'a>,
    items: Vec<Item>,
    refused: Vec<String>,
    kept: Vec<bool>,
}

impl<'a> Unpacked<'a> {
    pub fn new(rules: &'a Rules<'a>) -> Self {
        Self { rules, items: Vec::new(), refused: Vec::new(), kept: vec![false; rules.whole.len()] }
    }

    pub fn refuse(&mut self, why: String) {
        self.refused.push(why);
    }

    fn whole(&mut self, source: &str) -> bool {
        match self.rules.whole.iter().position(|w| w == source) {
            Some(i) => {
                if let Some(k) = self.kept.get_mut(i) {
                    *k = true;
                }
                true
            }
            None => false,
        }
    }

    fn keep(&mut self, source: String, name: String, json: &Json<'_>, size: usize) {
        let mut value = Zeroizing::new(String::with_capacity(size));
        compact(json, &mut value);
        let kind = if matches!(json, Json::Array(_)) { SecretType::List } else { SecretType::Json };
        self.items.push(Item { source, name, value, kind });
    }

    /// A text that is a JSON object unpacks; any other text is one secret named after `last`.
    pub fn secret(&mut self, source: &str, last: &str, text: Zeroizing<String>) {
        let parsed = text.trim_start().starts_with('{').then(|| parse(&text)).flatten();
        let Some(Json::Object(entries)) = parsed else {
            let name = name_of(&[last], self.rules.separator);
            self.items.push(Item::string(source.to_owned(), name, text));
            return;
        };
        if self.whole(source) {
            let name = name_of(&[last], self.rules.separator);
            self.keep(source.to_owned(), name, &Json::Object(entries), text.len());
        } else {
            self.object(source, '.', true, &mut Vec::new(), &entries, text.len());
        }
    }

    /// A file that holds one JSON object.
    pub fn file(&mut self, file: &str, text: &str) -> Result<()> {
        let Some(Json::Object(entries)) = parse(text) else {
            return Err(Failure::new(1, "the file is not a JSON object"));
        };
        self.object(file, ':', false, &mut Vec::new(), &entries, text.len());
        Ok(())
    }

    /// AWS keys become upper case; file keys stay as written, and `rename` refuses one that is not a valid name.
    fn object(
        &mut self,
        parent: &str,
        join: char,
        upper: bool,
        parts: &mut Vec<String>,
        entries: &[(&str, Json<'_>)],
        size: usize,
    ) {
        if entries.is_empty() {
            self.refused.push(format!("{parent} (an empty JSON object)"));
            return;
        }
        let mut keyed: Vec<(String, &Json<'_>)> = Vec::with_capacity(entries.len());
        for (token, value) in entries {
            match serde_json::from_str::<String>(token) {
                Ok(key) => keyed.push((key, value)),
                Err(_) => self.refused.push(format!("{parent} (a key that is not valid JSON)")),
            }
        }
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        for (i, (key, value)) in keyed.iter().enumerate() {
            let source = format!("{parent}{join}{}", quote(key));
            if i > 0 && keyed.get(i - 1).is_some_and(|(before, _)| before == key) {
                self.refused.push(format!("{source} (a key given twice)"));
                continue;
            }
            parts.push(key.clone());
            let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
            let name = if upper { name_of(&refs, self.rules.separator) } else { refs.join(self.rules.separator) };
            match value {
                Json::Null => self.refused.push(format!("{source} (null)")),
                Json::Scalar(token) if token.starts_with('"') => match decode(token) {
                    Some(value) => self.items.push(Item::string(source, name, value)),
                    None => self.refused.push(format!("{source} (not valid JSON)")),
                },
                Json::Scalar(token) => {
                    self.items.push(Item::string(source, name, Zeroizing::new((*token).to_owned())));
                }
                Json::Array(items) => {
                    if items.iter().any(|i| !matches!(i, Json::Scalar(_))) {
                        self.refused.push(format!("{source} (an array that holds an object, an array or null)"));
                    } else {
                        self.keep(source, name, value, size);
                    }
                }
                Json::Object(inner) => {
                    if self.whole(&source) {
                        self.keep(source, name, value, size);
                    } else if parts.len() >= MAX_DEPTH {
                        self.refused.push(format!("{source} (deeper than {MAX_DEPTH} levels: use --whole)"));
                    } else {
                        self.object(&source, '.', upper, parts, inner, size);
                    }
                }
            }
            parts.pop();
        }
    }

    pub fn finish(self) -> Result<Vec<Item>> {
        if !self.refused.is_empty() {
            return Err(Failure::new(
                2,
                format!("these cannot be imported: {}. Nothing was written.", self.refused.join(", ")),
            ));
        }
        if let Some((path, _)) = self.rules.whole.iter().zip(&self.kept).find(|(_, kept)| !**kept) {
            return Err(Failure::new(
                2,
                format!("--whole {path}: the import has no JSON object at this path. Nothing was written."),
            ));
        }
        if self.items.len() > MAX_SECRETS {
            return Err(Failure::new(
                2,
                format!(
                    "the import gives {} secrets, more than {MAX_SECRETS}: import fewer at a time. Nothing was written.",
                    self.items.len()
                ),
            ));
        }
        Ok(self.items)
    }
}

/// `OLD=NEW` pairs. OLD is a name that the import makes, or a source as the mapping prints it. Two renames of one OLD
/// are refused.
pub fn renames(pairs: &[String]) -> Result<Vec<(&str, &str)>> {
    let mut out: Vec<(&str, &str)> = Vec::with_capacity(pairs.len());
    for p in pairs {
        let (old, new) = p.rsplit_once('=').ok_or_else(|| Failure::new(2, "--rename takes OLD=NEW"))?;
        validate_name(new).map_err(|_| Failure::new(2, format!("{new} is not a valid name")))?;
        if out.iter().any(|(o, _)| *o == old) {
            return Err(Failure::new(2, format!("--rename {old} is given twice")));
        }
        out.push((old, new));
    }
    Ok(out)
}

/// Applies the renames in one pass to the names that the import makes: a rename of the source first, then of the name.
/// Refuses a rename that matches nothing, invalid names, and two values with one name.
pub fn rename(items: &mut [Item], renames: &[(&str, &str)]) -> Result<()> {
    if let Some((old, _)) = renames.iter().find(|(old, _)| !items.iter().any(|i| i.source == *old || i.name == *old)) {
        return Err(Failure::new(2, format!("--rename {old}: the import makes no secret with this source or name")));
    }
    let find = |key: &str| renames.iter().find(|(old, _)| *old == key).map(|(_, new)| *new);
    for item in items.iter_mut() {
        if let Some(new) = find(&item.source).or_else(|| find(&item.name)) {
            item.name = new.into();
        }
    }
    for item in items.iter() {
        validate_name(&item.name).map_err(|_| {
            Failure::new(
                2,
                format!("{} gives the invalid name {}: use --rename {}=NEW", item.source, item.name, item.source),
            )
        })?;
        if let Some(other) = items.iter().find(|o| o.name == item.name && o.source != item.source) {
            return Err(Failure::new(
                2,
                format!(
                    "{} and {} both give {}: use --rename {}=NEW",
                    item.source, other.source, item.name, other.source
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::Value;

    const PLAIN: Rules<'static> = Rules { separator: SEPARATOR, whole: &[] };

    fn file(text: &str, rules: &Rules<'_>) -> Result<Vec<Item>> {
        let mut u = Unpacked::new(rules);
        u.file("in.json", text)?;
        u.finish()
    }

    fn triples(items: &[Item]) -> Vec<(&str, &str, &str)> {
        items.iter().map(|i| (i.source.as_str(), i.name.as_str(), i.value.as_str())).collect()
    }

    #[test]
    fn nested_objects_unpack_and_scalars_keep_their_text() {
        let text = r#"{"db": {"host": "example.com", "port": 5432, "ratio": 1.50, "big": 12345678901234567890123,
            "tls": true}, "api-key": "secret-1", "list": ["a", 1.0, false], "none": []}"#;
        let got = file(text, &PLAIN).unwrap();
        assert_eq!(
            triples(&got),
            [
                ("in.json:api-key", "api-key", "secret-1"),
                ("in.json:db.big", "db__big", "12345678901234567890123"),
                ("in.json:db.host", "db__host", "example.com"),
                ("in.json:db.port", "db__port", "5432"),
                ("in.json:db.ratio", "db__ratio", "1.50"),
                ("in.json:db.tls", "db__tls", "true"),
                ("in.json:list", "list", r#"["a",1.0,false]"#),
                ("in.json:none", "none", "[]"),
            ]
        );
    }

    #[test]
    fn file_keys_keep_their_case_and_invalid_ones_need_a_rename() {
        let mut items = file(r#"{"Db": {"Host": "h"}, "api-key": "v", "2fa": "w"}"#, &PLAIN).unwrap();
        assert_eq!(items[1].name, "Db__Host");
        let e = rename(&mut items, &[]).unwrap_err();
        assert!(e.code == 2 && e.message.contains("in.json:2fa gives the invalid name 2fa"), "{e}");
        rename(&mut items, &[("in.json:2fa", "TWO_FA"), ("in.json:api-key", "API_KEY")]).unwrap();
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["TWO_FA", "Db__Host", "API_KEY"]);
    }

    #[test]
    fn refusals_name_their_source() {
        for (text, want) in [
            (r#"{"a": null}"#, "in.json:a (null)"),
            (r#"{"a": [1, {}]}"#, "in.json:a (an array"),
            (r#"{"a": [[1]]}"#, "in.json:a (an array"),
            (r#"{"a": [null]}"#, "in.json:a (an array"),
            (r#"{"a": {}}"#, "in.json:a (an empty JSON object)"),
            (r#"{"a": "1", "a": "2"}"#, "in.json:a (a key given twice)"),
            (r#"{"a.b": null}"#, r#"in.json:"a.b" (null)"#),
        ] {
            let e = file(text, &PLAIN).err().unwrap();
            assert!(e.code == 2 && e.message.contains(want) && e.message.contains("Nothing was written"), "{e}");
        }
        assert_eq!(file("[1]", &PLAIN).err().unwrap().code, 1);
        assert_eq!(file("{", &PLAIN).err().unwrap().code, 1);
    }

    #[test]
    fn depth_is_limited() {
        let nest = |n: usize| format!("{}\"x\"{}", r#"{"k":"#.repeat(n), "}".repeat(n));
        assert_eq!(file(&nest(MAX_DEPTH), &PLAIN).unwrap()[0].name, ["k"; MAX_DEPTH].join(SEPARATOR));
        let e = file(&nest(MAX_DEPTH + 1), &PLAIN).err().unwrap();
        assert!(e.code == 2 && e.message.contains("deeper than 8"), "{e}");
        let path = format!("in.json:{}", ["k"; MAX_DEPTH].join("."));
        let whole = [path];
        let got = file(&nest(MAX_DEPTH + 1), &Rules { separator: SEPARATOR, whole: &whole }).unwrap();
        assert_eq!(got[0].value.as_str(), r#"{"k":"x"}"#);
        assert_eq!(got[0].kind, SecretType::Json);
    }

    #[test]
    fn the_count_is_limited() {
        let entries = |n: usize| (0..n).map(|i| format!("\"k{i}\":\"v\"")).collect::<Vec<_>>().join(",");
        assert_eq!(file(&format!("{{{}}}", entries(MAX_SECRETS)), &PLAIN).unwrap().len(), MAX_SECRETS);
        let e = file(&format!("{{{}}}", entries(MAX_SECRETS + 1)), &PLAIN).err().unwrap();
        assert!(e.code == 2 && e.message.contains("1001 secrets"), "{e}");
    }

    #[test]
    fn whole_keeps_an_object_as_compact_json() {
        let text = r#"{"sa": {"type": "service_account", "n": 1.50, "keys": [ 1, "x" ]}, "other": "v"}"#;
        let whole = ["in.json:sa".to_owned()];
        let got = file(text, &Rules { separator: SEPARATOR, whole: &whole }).unwrap();
        assert_eq!(triples(&got)[1], ("in.json:sa", "sa", r#"{"type":"service_account","n":1.50,"keys":[1,"x"]}"#));
        for path in ["in.json:other", "in.json:nope", "in.json"] {
            let whole = [path.to_owned()];
            let e = file(text, &Rules { separator: SEPARATOR, whole: &whole }).err().unwrap();
            assert!(e.code == 2 && e.message.contains(path), "{e}");
        }
        let twice = ["a".to_owned(), "a".to_owned()];
        assert_eq!(Rules { separator: SEPARATOR, whole: &twice }.check().unwrap_err().code, 2);
    }

    #[test]
    fn separators() {
        let got = file(r#"{"db": {"host": "h"}}"#, &Rules { separator: "_X_", whole: &[] }).unwrap();
        assert_eq!(got[0].name, "db_X_host");
        for bad in ["", "-", "a.b", "é"] {
            assert_eq!(separator(bad).unwrap_err().code, 2, "{bad}");
        }
        let mut items = file(r#"{"a_b": "1", "a": {"b": "2"}}"#, &Rules { separator: "_", whole: &[] }).unwrap();
        let e = rename(&mut items, &[]).unwrap_err();
        assert!(e.message.contains("in.json:a.b and in.json:a_b both give a_b"), "{e}");
        rename(&mut items, &[("in.json:a.b", "AB")]).unwrap();
    }

    #[test]
    fn secrets_from_aws() {
        let mut u = Unpacked::new(&PLAIN);
        u.secret("aws:prod/key", "key", Zeroizing::new("secret-1".into()));
        u.secret("aws:prod/db", "db", Zeroizing::new(r#"{"db":{"host":"h"},"x.y":"v"}"#.into()));
        u.secret("aws:prod/odd", "odd", Zeroizing::new("{not json".into()));
        let got = u.finish().unwrap();
        assert_eq!(
            triples(&got),
            [
                ("aws:prod/key", "KEY", "secret-1"),
                ("aws:prod/db.db.host", "DB__HOST", "h"),
                (r#"aws:prod/db."x.y""#, "X_Y", "v"),
                ("aws:prod/odd", "ODD", "{not json"),
            ]
        );
        let whole = ["aws:prod/db".to_owned()];
        let rules = Rules { separator: SEPARATOR, whole: &whole };
        let mut u = Unpacked::new(&rules);
        u.secret("aws:prod/db", "db", Zeroizing::new(r#"{ "a" : 1 }"#.into()));
        assert_eq!(triples(&u.finish().unwrap()), [("aws:prod/db", "DB", r#"{"a":1}"#)]);
        let mut u = Unpacked::new(&PLAIN);
        u.secret("aws:e", "e", Zeroizing::new("{}".into()));
        assert!(u.finish().err().unwrap().message.contains("aws:e (an empty JSON object)"));
    }

    #[test]
    fn names_and_quotes() {
        for (parts, want) in [
            (&["db-password"][..], "DB_PASSWORD"),
            (&["api.key"], "API_KEY"),
            (&["2fa"], "_2FA"),
            (&["Ok_1"], "OK_1"),
            (&["db", "2fa"], "DB__2FA"),
        ] {
            assert_eq!(name_of(parts, SEPARATOR), want);
        }
        assert_eq!(quote("a-b_1"), "a-b_1");
        assert_eq!(quote("a.b"), r#""a.b""#);
        assert_eq!(quote(""), r#""""#);
        assert_eq!(quote("a\"b"), r#""a\"b""#);
        assert_eq!(quote_name("prod/db-1"), "prod/db-1");
        assert_eq!(quote_name("a.b"), r#""a.b""#);
        assert_eq!(quote("a/b"), r#""a/b""#);
    }

    #[test]
    fn renames_and_collisions() {
        let item = |source: &str, name: &str| Item::string(source.into(), name.into(), Zeroizing::default());
        let two = || vec![item("aws:a/key", "KEY"), item("aws:b/key", "KEY")];
        let e = rename(&mut two(), &[]).unwrap_err();
        assert!(e.message.contains("both give KEY") && e.message.contains("--rename aws:"), "{}", e.message);
        let pairs = vec!["KEY=OTHER".to_owned()];
        assert!(rename(&mut two(), &renames(&pairs).unwrap()).is_err(), "a rename of a name applies to every source");
        let mut list = two();
        let pairs = vec!["aws:b/key=B_KEY".to_owned(), "KEY=A_KEY".to_owned()];
        rename(&mut list, &renames(&pairs).unwrap()).unwrap();
        assert_eq!((list[0].name.as_str(), list[1].name.as_str()), ("A_KEY", "B_KEY"), "the source first");
        let mut list = vec![item("aws:a/x", "A"), item("aws:b/x", "B")];
        rename(&mut list, &[("A", "B"), ("B", "C")]).unwrap();
        assert_eq!((list[0].name.as_str(), list[1].name.as_str()), ("B", "C"), "renames do not chain");
        assert_eq!(rename(&mut list, &[("NOPE", "X")]).unwrap_err().code, 2);
        assert_eq!(renames(&["KEY".to_owned()]).unwrap_err().code, 2);
        assert_eq!(renames(&["KEY=1X".to_owned()]).unwrap_err().code, 2);
        assert_eq!(renames(&["A=B".to_owned(), "A=C".to_owned()]).unwrap_err().code, 2);
        let pairs = vec![r#"in.json:"a=b"=X"#.to_owned()];
        assert_eq!(renames(&pairs).unwrap(), [(r#"in.json:"a=b""#, "X")]);
    }

    fn json() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(Value::from),
            any::<f64>().prop_filter("finite", |f| f.is_finite()).prop_map(Value::from),
            any::<String>().prop_map(Value::String),
        ];
        leaf.prop_recursive(4, 32, 6, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                proptest::collection::btree_map(any::<String>(), inner, 0..6)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    fn leaves(value: &Value, path: &mut Vec<String>, out: &mut Vec<(Vec<String>, String)>) {
        match value {
            Value::Object(m) => m.iter().for_each(|(k, v)| {
                path.push(k.clone());
                leaves(v, path, out);
                path.pop();
            }),
            Value::String(s) => out.push((path.clone(), s.clone())),
            _ => {}
        }
    }

    fn strings() -> impl Strategy<Value = Value> {
        let leaf = any::<String>().prop_map(Value::String);
        leaf.prop_recursive(7, 64, 5, |inner| {
            proptest::collection::btree_map(any::<String>(), inner, 1..5)
                .prop_map(|m| Value::Object(m.into_iter().collect()))
        })
    }

    proptest! {
        #[test]
        fn compact_keeps_the_value(value in json()) {
            let text = serde_json::to_string_pretty(&value).unwrap();
            let mut out = String::new();
            compact(&parse(&text).unwrap(), &mut out);
            prop_assert_eq!(out, serde_json::to_string(&value).unwrap());
        }

        #[test]
        fn number_text_is_kept(int in "-?(0|[1-9][0-9]{0,40})", frac in "(\\.[0-9]{1,20})?", exp in "([eE][+-]?[0-9]{1,3})?") {
            let number = format!("{int}{frac}{exp}");
            let got = file(&format!(r#"{{"n": {number}, "a": [ {number} ]}}"#), &PLAIN).unwrap();
            prop_assert_eq!(got[0].value.as_str(), format!("[{number}]"));
            prop_assert_eq!(got[1].value.as_str(), number);
            prop_assert_eq!((got[0].kind, got[1].kind), (SecretType::List, SecretType::String));
        }

        #[test]
        fn every_string_leaf_is_one_secret(value in strings()) {
            let Value::Object(_) = value else { return Ok(()) };
            let mut want = Vec::new();
            leaves(&value, &mut Vec::new(), &mut want);
            let got = file(&serde_json::to_string(&value).unwrap(), &PLAIN).unwrap();
            prop_assert_eq!(got.len(), want.len());
            for (path, leaf) in &want {
                let source = format!("in.json:{}", path.iter().map(|p| quote(p)).collect::<Vec<_>>().join("."));
                let item = got.iter().find(|i| i.source == source).unwrap();
                prop_assert_eq!(item.value.as_str(), leaf.as_str());
                let refs: Vec<&str> = path.iter().map(String::as_str).collect();
                prop_assert_eq!(&item.name, &refs.join(SEPARATOR));
            }
        }

        #[test]
        fn the_parser_never_panics(text in any::<String>()) {
            let mut u = Unpacked::new(&PLAIN);
            let _ = u.file("in.json", &text);
            u.secret("aws:x", "x", Zeroizing::new(text));
            let _ = u.finish();
        }
    }
}
