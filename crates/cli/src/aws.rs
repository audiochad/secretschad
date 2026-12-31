use std::borrow::Cow;
use std::fmt;

use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

use crate::error::Failure;
use crate::unpack::{Item, Rules, Unpacked, quote_name};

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
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Source<'a> {
    One(Cow<'a, str>),
    Prefix(&'a str),
}

fn plain(text: &str) -> bool {
    !text.is_empty() && !text.starts_with('-') && !text.chars().any(char::is_control)
}

/// `aws:NAME`, `aws:"NAME"` (a JSON string, as source paths quote a name), or `aws:PREFIX*`.
pub fn source(text: &str) -> Result<Source<'_>> {
    let usage = || Failure::new(2, "--from takes aws:NAME, aws:\"NAME\" or aws:PREFIX/*");
    let rest = text.strip_prefix("aws:").ok_or_else(usage)?;
    let (source, name) = if rest.starts_with('"') {
        let name: String = serde_json::from_str(rest).map_err(|_| usage())?;
        (Source::One(Cow::Owned(name.clone())), Cow::Owned(name))
    } else {
        match rest.strip_suffix('*') {
            Some(prefix) => (Source::Prefix(prefix), Cow::Borrowed(prefix)),
            None => (Source::One(Cow::Borrowed(rest)), Cow::Borrowed(rest)),
        }
    };
    if !plain(&name) || name.contains('*') {
        return Err(usage());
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
    for page in 0.. {
        if page == MAX_PAGES {
            return Err(Failure::new(
                1,
                format!("aws gave more than {MAX_PAGES} pages of secrets: use a longer prefix"),
            ));
        }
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
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "SecretString")]
    string: Option<Field>,
}

/// The values of one AWS secret, named after the `Name` in the answer: an ARN or a typed ID can differ from it.
pub fn items(id: &str, out: &str, unpacked: &mut Unpacked<'_>) -> Result<()> {
    let fetched: Fetched = serde_json::from_str(out)
        .map_err(|_| Failure::new(1, format!("aws gave an answer for {id} that is not a secret")))?;
    let name = fetched.name.as_str();
    let source = format!("aws:{}", quote_name(name));
    match fetched.string {
        Some(Field::Text(text)) => unpacked.secret(&source, name.rsplit('/').next().unwrap_or(name), text),
        _ => unpacked.refuse(format!("{source} (binary)")),
    }
    Ok(())
}

/// Reads the values from AWS. Nothing is returned if one of them cannot be imported.
pub fn read(aws: &impl Aws, from: Source<'_>, options: &Options<'_>, rules: &Rules<'_>) -> Result<Vec<Item>> {
    options.check()?;
    rules.check()?;
    let names = match from {
        Source::One(name) => vec![name.into_owned()],
        Source::Prefix(prefix) => list(aws, prefix, options)?,
    };
    if names.is_empty() {
        return Err(Failure::new(5, "AWS has no secret with this prefix"));
    }
    let mut unpacked = Unpacked::new(rules);
    for name in &names {
        let id = format!("--secret-id={name}");
        let text = call(aws, &["secretsmanager", "get-secret-value", &id], options)?;
        items(name, &text, &mut unpacked)?;
    }
    unpacked.finish()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::unpack::SEPARATOR;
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
        assert_eq!(source("aws:prod/db").unwrap(), Source::One("prod/db".into()));
        assert_eq!(source("aws:prod/*").unwrap(), Source::Prefix("prod/"));
        assert_eq!(source(r#"aws:"a.b""#).unwrap(), Source::One("a.b".into()));
        assert_eq!(source(r#"aws:"a\u002eb""#).unwrap(), Source::One("a.b".into()));
        for bad in ["prod/db", "aws:", "aws:*", "aws:-x", "aws:a*b*", "gcp:x", r#"aws:"a"#, r#"aws:"a".b"#, r#"aws:"""#]
        {
            assert_eq!(source(bad).unwrap_err().code, 2, "{bad}");
        }
    }

    const PLAIN: Rules<'static> = Rules { separator: SEPARATOR, whole: &[] };

    fn one(id: &str, out: &str) -> Result<Vec<Item>> {
        let mut unpacked = Unpacked::new(&PLAIN);
        items(id, out, &mut unpacked)?;
        unpacked.finish()
    }

    #[test]
    fn a_json_object_gives_one_secret_per_value() {
        let out = r#"{"Name":"prod/db","SecretString":"{\"user\":\"example\",\"password\":\"secret-1\"}"}"#;
        let got = one("prod/db", out).unwrap();
        let pairs: Vec<(&str, &str, &str)> =
            got.iter().map(|i| (i.source.as_str(), i.name.as_str(), i.value.as_str())).collect();
        assert_eq!(pairs, [("aws:prod/db.password", "PASSWORD", "secret-1"), ("aws:prod/db.user", "USER", "example")]);
        let got = one("prod/stripe-key", r#"{"Name":"prod/stripe-key","SecretString":"secret-1"}"#).unwrap();
        assert_eq!((got[0].name.as_str(), got[0].value.as_str()), ("STRIPE_KEY", "secret-1"));
        let odd = r#"{"Name":"a","SecretString":"{\"port\":5432,\"db\":{\"host\":\"example\"},\"tags\":[1]}"}"#;
        let got = one("a", odd).unwrap();
        let names: Vec<&str> = got.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["DB__HOST", "PORT", "TAGS"]);
        let e = one("b", r#"{"Name":"b","SecretBinary":"AAEC"}"#).err().unwrap();
        assert!(e.code == 2 && e.message.contains("aws:b (binary)"), "{e}");
    }

    #[test]
    fn a_name_with_a_dot_is_quoted() {
        let both = |renames: &[(&str, &str)], whole: &[String]| {
            let rules = Rules { separator: SEPARATOR, whole };
            let mut unpacked = Unpacked::new(&rules);
            items("a.b", r#"{"Name":"a.b","SecretString":"{\"key\":\"v-1\"}"}"#, &mut unpacked).unwrap();
            items("a", r#"{"Name":"a","SecretString":"{\"b\":\"v-2\"}"}"#, &mut unpacked).unwrap();
            let mut got = unpacked.finish()?;
            crate::unpack::rename(&mut got, renames)?;
            Ok::<_, Failure>(got.into_iter().map(|i| (i.source, i.name)).collect::<Vec<_>>())
        };
        let pair = |s: &str, n: &str| (s.to_owned(), n.to_owned());
        assert_eq!(both(&[], &[]).unwrap(), [pair(r#"aws:"a.b".key"#, "KEY"), pair("aws:a.b", "B")]);
        let got = both(&[("aws:a.b", "FROM_A")], &[]).unwrap();
        assert_eq!(got, [pair(r#"aws:"a.b".key"#, "KEY"), pair("aws:a.b", "FROM_A")]);
        let got = both(&[(r#"aws:"a.b".key"#, "FROM_A_B")], &[]).unwrap();
        assert_eq!(got, [pair(r#"aws:"a.b".key"#, "FROM_A_B"), pair("aws:a.b", "B")]);
        let got = both(&[], &[r#"aws:"a.b""#.to_owned()]).unwrap();
        assert_eq!(got, [pair(r#"aws:"a.b""#, "A_B"), pair("aws:a.b", "B")]);
        assert!(both(&[], &["aws:a.b".to_owned()]).is_err(), "aws:a.b is a string, the key b of a");
        let aws = fake(vec![(
            "secretsmanager get-secret-value --secret-id=a.b ",
            true,
            r#"{"Name":"a.b","SecretString":"v"}"#,
        )]);
        let got = read(&aws, source(r#"aws:"a.b""#).unwrap(), &NONE, &PLAIN).unwrap();
        assert_eq!((got[0].source.as_str(), got[0].name.as_str()), (r#"aws:"a.b""#, "A_B"));
    }

    #[test]
    fn names_come_from_the_answer() {
        let arn = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:prod/db-AbCdEf";
        let got = one(arn, r#"{"Name":"prod/db","SecretString":"secret-1"}"#).unwrap();
        assert_eq!((got[0].source.as_str(), got[0].name.as_str()), ("aws:prod/db", "DB"));
    }

    struct Endless(RefCell<usize>);

    impl Aws for Endless {
        fn run(&self, _: &[&str]) -> Option<Ran> {
            let n = self.0.replace_with(|n| *n + 1);
            let out = format!(r#"{{"SecretList":[],"NextToken":"t{n}"}}"#);
            Some(Ran { ok: true, out: Zeroizing::new(out), err: String::new() })
        }
    }

    #[test]
    fn too_many_pages_is_an_error() {
        let e = list(&Endless(RefCell::new(0)), "p/", &NONE).unwrap_err();
        assert!(e.code == 1 && e.message.contains("1000 pages"), "{}", e.message);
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
        let got = read(&aws, Source::Prefix("prod/"), &options, &PLAIN).unwrap();
        let names: Vec<&str> = got.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["A", "B"]);
        let calls = aws.calls.take();
        assert_eq!(calls.len(), 4);
        assert!(calls.iter().all(|c| c.ends_with("--output=json --region=eu-west-1 --profile=dev")), "{calls:?}");
    }

    #[test]
    fn failures_keep_their_reasons() {
        let gone = fake(vec![("secretsmanager", false, "An error occurred (ResourceNotFoundException) when calling")]);
        let e = read(&gone, Source::One("nope".into()), &NONE, &PLAIN).err().unwrap();
        assert!(e.code == 5 && e.message.contains("ResourceNotFoundException"), "{}", e.message);
        let denied = fake(vec![("secretsmanager", false, "An error occurred (AccessDeniedException)")]);
        assert_eq!(read(&denied, Source::One("x".into()), &NONE, &PLAIN).err().unwrap().code, 4);
        assert_eq!(read(&fake(vec![]), Source::One("x".into()), &NONE, &PLAIN).err().unwrap().code, 2, "not installed");
        let empty = fake(vec![("secretsmanager list-secrets", true, r#"{"SecretList":[]}"#)]);
        assert_eq!(read(&empty, Source::Prefix("x/"), &NONE, &PLAIN).err().unwrap().code, 5);
        let binary = fake(vec![("secretsmanager get-secret-value", true, r#"{"Name":"x","SecretBinary":"AAEC"}"#)]);
        let e = read(&binary, Source::One("x".into()), &NONE, &PLAIN).err().unwrap();
        assert!(e.code == 2 && e.message.contains("aws:x"));
        assert_eq!(
            read(&fake(vec![]), Source::One("x".into()), &Options { region: Some("--x"), profile: None }, &PLAIN)
                .err()
                .unwrap()
                .code,
            2
        );
    }
}
