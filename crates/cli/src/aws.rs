use std::collections::BTreeMap;
use std::fmt;

use secrets_core::record::validate_name;
use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

use crate::error::Failure;

type Result<T> = std::result::Result<T, Failure>;

pub struct Ran {
    pub ok: bool,
    pub out: Zeroizing<String>,
    /// The aws CLI writes no secret value here.
    pub err: String,
}

/// The AWS CLI.
pub trait Aws {
    /// `None` if it is not installed.
    fn run(&self, args: &[&str]) -> Option<Ran>;
}

/// What `--from aws:` names: one secret, or every secret whose name starts with a prefix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source<'a> {
    One(&'a str),
    Prefix(&'a str),
}

fn plain(text: &str) -> bool {
    !text.is_empty() && !text.starts_with('-') && !text.chars().any(char::is_control)
}

pub fn source(text: &str) -> Result<Source<'_>> {
    let rest = text.strip_prefix("aws:").ok_or_else(|| Failure::new(2, "--from takes aws:NAME or aws:PREFIX/*"))?;
    let (source, name) = match rest.strip_suffix('*') {
        Some(prefix) => (Source::Prefix(prefix), prefix),
        None => (Source::One(rest), rest),
    };
    if !plain(name) || name.contains('*') {
        return Err(Failure::new(2, "--from takes aws:NAME or aws:PREFIX/*"));
    }
    Ok(source)
}

/// The options that every call gets.
pub struct Options<'a> {
    pub region: Option<&'a str>,
    pub profile: Option<&'a str>,
}

impl Options<'_> {
    pub fn check(&self) -> Result<()> {
        let region =
            |r: &str| !r.is_empty() && r.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if self.region.is_some_and(|r| !region(r)) {
            return Err(Failure::new(2, "not a valid --region"));
        }
        if self.profile.is_some_and(|p| !plain(p)) {
            return Err(Failure::new(2, "not a valid --profile"));
        }
        Ok(())
    }

    fn args(&self) -> Vec<String> {
        let mut out = vec!["--output=json".to_owned()];
        out.extend(self.region.map(|r| format!("--region={r}")));
        out.extend(self.profile.map(|p| format!("--profile={p}")));
        out
    }
}

fn call(aws: &impl Aws, args: &[&str], options: &Options<'_>) -> Result<Zeroizing<String>> {
    let common = options.args();
    let all: Vec<&str> = args.iter().copied().chain(common.iter().map(String::as_str)).collect();
    let ran = aws
        .run(&all)
        .ok_or_else(|| Failure::new(2, "the aws CLI is not installed: get it at https://aws.amazon.com/cli/"))?;
    if ran.ok {
        return Ok(ran.out);
    }
    let err = ran.err.trim();
    let code = if err.contains("ResourceNotFoundException") {
        5
    } else if err.contains("AccessDenied") || err.contains("UnauthorizedOperation") {
        4
    } else if err.contains("credentials") || err.contains("ExpiredToken") || err.contains("Token has expired") {
        3
    } else {
        1
    };
    let shown: String = err.chars().filter(|c| !c.is_control() || *c == '\n').collect();
    Err(Failure::new(code, format!("aws failed: {shown}")))
}

#[derive(Deserialize)]
struct Listed {
    #[serde(rename = "SecretList", default)]
    list: Vec<Entry>,
    #[serde(rename = "NextToken")]
    next: Option<String>,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "Name")]
    name: String,
}

const MAX_PAGES: usize = 1000;

/// The names of the secrets with this prefix, page by page.
pub fn list(aws: &impl Aws, prefix: &str, options: &Options<'_>) -> Result<Vec<String>> {
    let filter = format!("--filters=Key=name,Values={prefix}");
    let mut names = Vec::new();
    let mut token: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let start = token.as_ref().map(|t| format!("--starting-token={t}"));
        let mut args = vec!["secretsmanager", "list-secrets", filter.as_str()];
        args.extend(start.as_deref());
        let out = call(aws, &args, options)?;
        let page: Listed =
            serde_json::from_str(&out).map_err(|_| Failure::new(1, "aws gave an answer that is not a list"))?;
        names.extend(page.list.into_iter().map(|e| e.name).filter(|n| n.starts_with(prefix)));
        match page.next {
            Some(next) if Some(&next) != token.as_ref() => token = Some(next),
            _ => break,
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// A JSON value that is kept only when it is a string, in memory that is cleared.
enum Field {
    Text(Zeroizing<String>),
    Other,
}

struct FieldVisitor;

impl<'de> Visitor<'de> for FieldVisitor {
    type Value = Field;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Field, E> {
        Ok(Field::Text(Zeroizing::new(v.to_owned())))
    }

    fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Field, E> {
        Ok(Field::Text(Zeroizing::new(v)))
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> std::result::Result<Field, E> {
        Ok(Field::Other)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> std::result::Result<Field, E> {
        Ok(Field::Other)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> std::result::Result<Field, E> {
        Ok(Field::Other)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> std::result::Result<Field, E> {
        Ok(Field::Other)
    }

    fn visit_unit<E: de::Error>(self) -> std::result::Result<Field, E> {
        Ok(Field::Other)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Field, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Field::Other)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Field, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Field::Other)
    }
}

impl<'de> Deserialize<'de> for Field {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        d.deserialize_any(FieldVisitor)
    }
}

#[derive(Deserialize)]
struct Fetched {
    #[serde(rename = "SecretString")]
    string: Option<Field>,
}

/// One value from AWS, and where it came from: `aws:NAME` or `aws:NAME.KEY`.
pub struct Item {
    pub source: String,
    pub name: String,
    pub value: Zeroizing<String>,
}

/// A valid name from a part of an AWS name or a JSON key: upper case, `[A-Z0-9_]`, not starting with a digit.
pub fn name_of(text: &str) -> String {
    let mut out: String =
        text.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
    if !out.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        out.insert(0, '_');
    }
    out
}

/// The values of one AWS secret. `refused` gets the sources that cannot be imported: binary values, and JSON values
/// that are not strings.
pub fn items(name: &str, out: &str, refused: &mut Vec<String>) -> Result<Vec<Item>> {
    let fetched: Fetched = serde_json::from_str(out)
        .map_err(|_| Failure::new(1, format!("aws gave an answer for {name} that is not a secret")))?;
    let Some(Field::Text(text)) = fetched.string else {
        refused.push(format!("aws:{name}"));
        return Ok(Vec::new());
    };
    let object = text
        .trim_start()
        .starts_with('{')
        .then(|| serde_json::from_str::<BTreeMap<String, Field>>(&text).ok())
        .flatten();
    let Some(object) = object else {
        let last = name.rsplit('/').next().unwrap_or(name);
        return Ok(vec![Item { source: format!("aws:{name}"), name: name_of(last), value: text }]);
    };
    let mut out = Vec::with_capacity(object.len());
    for (key, field) in object {
        let source = format!("aws:{name}.{key}");
        match field {
            Field::Text(value) => out.push(Item { name: name_of(&key), source, value }),
            Field::Other => refused.push(source),
        }
    }
    Ok(out)
}

/// `OLD=NEW` pairs, where OLD is a name that the import makes.
pub fn renames(pairs: &[String]) -> Result<Vec<(&str, &str)>> {
    pairs
        .iter()
        .map(|p| {
            let (old, new) = p.split_once('=').ok_or_else(|| Failure::new(2, "--rename takes OLD=NEW"))?;
            validate_name(new).map_err(|_| Failure::new(2, format!("{new} is not a valid name")))?;
            Ok((old, new))
        })
        .collect()
}

/// Applies the renames, and refuses invalid names, renames of names that the import does not make, and two values
/// with one name.
pub fn rename(items: &mut [Item], renames: &[(&str, &str)]) -> Result<()> {
    for (old, new) in renames {
        let found = items.iter_mut().filter(|i| i.name == *old).fold(0, |n, i| {
            i.name = (*new).into();
            n + 1
        });
        if found == 0 {
            return Err(Failure::new(2, format!("--rename {old}: the import makes no secret with this name")));
        }
    }
    for item in items.iter() {
        validate_name(&item.name).map_err(|_| {
            Failure::new(2, format!("{} gives the invalid name {}: use --rename", item.source, item.name))
        })?;
        if let Some(other) = items.iter().find(|o| o.name == item.name && o.source != item.source) {
            return Err(Failure::new(
                2,
                format!("{} and {} both give {}: use --rename", item.source, other.source, item.name),
            ));
        }
    }
    Ok(())
}

/// Reads the values from AWS. Nothing is returned if one of them cannot be imported.
pub fn read(aws: &impl Aws, from: Source<'_>, options: &Options<'_>) -> Result<Vec<Item>> {
    options.check()?;
    let names = match from {
        Source::One(name) => vec![name.to_owned()],
        Source::Prefix(prefix) => list(aws, prefix, options)?,
    };
    if names.is_empty() {
        return Err(Failure::new(5, "AWS has no secret with this prefix"));
    }
    let mut out = Vec::new();
    let mut refused = Vec::new();
    for name in &names {
        let id = format!("--secret-id={name}");
        let text = call(aws, &["secretsmanager", "get-secret-value", &id], options)?;
        out.extend(items(name, &text, &mut refused)?);
    }
    if !refused.is_empty() {
        return Err(Failure::new(
            2,
            format!(
                "these are binary, or JSON values that are not strings, and secrets-chad imports text: {}. Nothing was \
                 written.",
                refused.join(", ")
            ),
        ));
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Fake {
        answers: Vec<(&'static str, bool, &'static str)>,
        calls: RefCell<Vec<String>>,
    }

    impl Aws for Fake {
        fn run(&self, args: &[&str]) -> Option<Ran> {
            let line = args.join(" ");
            self.calls.borrow_mut().push(line.clone());
            let (_, ok, out) = self.answers.iter().find(|(start, ..)| line.starts_with(start))?;
            let (out, err) = if *ok { (*out, "") } else { ("", *out) };
            Some(Ran { ok: *ok, out: Zeroizing::new(out.into()), err: err.into() })
        }
    }

    fn fake(answers: Vec<(&'static str, bool, &'static str)>) -> Fake {
        Fake { answers, calls: RefCell::new(Vec::new()) }
    }

    const NONE: Options<'static> = Options { region: None, profile: None };

    #[test]
    fn sources() {
        assert_eq!(source("aws:prod/db").unwrap(), Source::One("prod/db"));
        assert_eq!(source("aws:prod/*").unwrap(), Source::Prefix("prod/"));
        for bad in ["prod/db", "aws:", "aws:*", "aws:-x", "aws:a*b*", "gcp:x"] {
            assert_eq!(source(bad).unwrap_err().code, 2, "{bad}");
        }
    }

    #[test]
    fn names_become_valid() {
        for (text, want) in [("db-password", "DB_PASSWORD"), ("api.key", "API_KEY"), ("2fa", "_2FA"), ("Ok_1", "OK_1")]
        {
            assert_eq!(name_of(text), want);
        }
    }

    #[test]
    fn a_json_object_gives_one_secret_per_key() {
        let mut refused = Vec::new();
        let out = r#"{"Name":"prod/db","SecretString":"{\"user\":\"example\",\"password\":\"secret-1\"}"}"#;
        let got = items("prod/db", out, &mut refused).unwrap();
        let pairs: Vec<(&str, &str, &str)> =
            got.iter().map(|i| (i.source.as_str(), i.name.as_str(), i.value.as_str())).collect();
        assert_eq!(pairs, [("aws:prod/db.password", "PASSWORD", "secret-1"), ("aws:prod/db.user", "USER", "example")]);
        let plain = r#"{"Name":"prod/stripe-key","SecretString":"secret-1"}"#;
        let got = items("prod/stripe-key", plain, &mut refused).unwrap();
        assert_eq!((got[0].name.as_str(), got[0].value.as_str()), ("STRIPE_KEY", "secret-1"));
        assert_eq!(refused, Vec::<String>::new());
        let odd = r#"{"Name":"a","SecretString":"{\"port\":5432,\"host\":\"example\",\"tags\":[1]}"}"#;
        assert_eq!(items("a", odd, &mut refused).unwrap().len(), 1);
        items("b", r#"{"Name":"b","SecretBinary":"AAEC"}"#, &mut refused).unwrap();
        assert_eq!(refused, ["aws:a.port", "aws:a.tags", "aws:b"]);
    }

    #[test]
    fn renames_and_collisions() {
        let item =
            |source: &str, name: &str| Item { source: source.into(), name: name.into(), value: Zeroizing::default() };
        let mut list = vec![item("aws:a/key", "KEY"), item("aws:b/key", "KEY")];
        assert!(rename(&mut list, &[]).unwrap_err().message.contains("both give KEY"));
        let pairs = vec!["KEY=OTHER".to_owned()];
        assert!(rename(&mut list, &renames(&pairs).unwrap()).is_err(), "a rename of a name applies to every source");
        let mut list = vec![item("aws:a/key", "KEY"), item("aws:b/token", "TOKEN")];
        rename(&mut list, &[("KEY", "A_KEY")]).unwrap();
        assert_eq!(list[0].name, "A_KEY");
        assert_eq!(rename(&mut list, &[("NOPE", "X")]).unwrap_err().code, 2);
        assert_eq!(renames(&["KEY".to_owned()]).unwrap_err().code, 2);
        assert_eq!(renames(&["KEY=1X".to_owned()]).unwrap_err().code, 2);
    }

    #[test]
    fn a_prefix_lists_every_page() {
        let aws = fake(vec![
            (
                "secretsmanager list-secrets --filters=Key=name,Values=prod/ --starting-token=t2",
                true,
                r#"{"SecretList":[{"Name":"prod/b"}]}"#,
            ),
            (
                "secretsmanager list-secrets",
                true,
                r#"{"SecretList":[{"Name":"prod/a"},{"Name":"production"}],"NextToken":"t2"}"#,
            ),
            (
                "secretsmanager get-secret-value --secret-id=prod/a",
                true,
                r#"{"Name":"prod/a","SecretString":"secret-1"}"#,
            ),
            (
                "secretsmanager get-secret-value --secret-id=prod/b",
                true,
                r#"{"Name":"prod/b","SecretString":"example"}"#,
            ),
        ]);
        let options = Options { region: Some("eu-west-1"), profile: Some("dev") };
        let got = read(&aws, Source::Prefix("prod/"), &options).unwrap();
        let names: Vec<&str> = got.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["A", "B"]);
        let calls = aws.calls.take();
        assert_eq!(calls.len(), 4);
        assert!(calls.iter().all(|c| c.ends_with("--output=json --region=eu-west-1 --profile=dev")), "{calls:?}");
    }

    #[test]
    fn failures_keep_their_reasons() {
        let gone = fake(vec![("secretsmanager", false, "An error occurred (ResourceNotFoundException) when calling")]);
        let e = read(&gone, Source::One("nope"), &NONE).err().unwrap();
        assert!(e.code == 5 && e.message.contains("ResourceNotFoundException"), "{}", e.message);
        let denied = fake(vec![("secretsmanager", false, "An error occurred (AccessDeniedException)")]);
        assert_eq!(read(&denied, Source::One("x"), &NONE).err().unwrap().code, 4);
        assert_eq!(read(&fake(vec![]), Source::One("x"), &NONE).err().unwrap().code, 2, "not installed");
        let empty = fake(vec![("secretsmanager list-secrets", true, r#"{"SecretList":[]}"#)]);
        assert_eq!(read(&empty, Source::Prefix("x/"), &NONE).err().unwrap().code, 5);
        let binary = fake(vec![("secretsmanager get-secret-value", true, r#"{"Name":"x","SecretBinary":"AAEC"}"#)]);
        let e = read(&binary, Source::One("x"), &NONE).err().unwrap();
        assert!(e.code == 2 && e.message.contains("aws:x"));
        assert_eq!(
            read(&fake(vec![]), Source::One("x"), &Options { region: Some("--x"), profile: None }).err().unwrap().code,
            2
        );
    }
}
