use std::fmt::Write as _;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Line {
    pub key: String,
    pub value: String,
    pub start: usize,
    pub end: usize,
}

fn valid_key(key: &str) -> bool {
    let b = key.as_bytes();
    b.first().is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn double_quoted(text: &str) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut chars = text.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, i + 1)),
            '\\' => match chars.next()?.1 {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                e @ ('\\' | '"' | '$') => out.push(e),
                _ => return None,
            },
            c => out.push(c),
        }
    }
    None
}

fn parse_value(text: &str) -> Option<(String, usize, usize)> {
    let (value, used) = if let Some(rest) = text.strip_prefix('"') {
        let (v, n) = double_quoted(rest)?;
        (v, n + 1)
    } else if let Some(rest) = text.strip_prefix('\'') {
        let n = rest.find('\'')?;
        (rest.get(..n)?.to_owned(), n + 2)
    } else {
        let line = text.split(['\n', '\r']).next()?;
        let end = line
            .char_indices()
            .find(|(i, c)| *c == '#' && line.get(..*i).is_some_and(|p| p.is_empty() || p.ends_with([' ', '\t'])))
            .map_or(line.len(), |(i, _)| i);
        let raw = line.get(..end)?.trim_end();
        if raw.contains(['"', '\'', '\\', '$', '`']) {
            return None;
        }
        return Some((raw.to_owned(), raw.len(), line.len()));
    };
    let rest = text.get(used..)?;
    let tail = rest.split('\n').next()?;
    let trimmed = tail.trim();
    (trimmed.is_empty() || (trimmed.starts_with('#') && tail.starts_with([' ', '\t']))).then_some((
        value,
        used,
        used + tail.len(),
    ))
}

pub fn parse(text: &str) -> Result<Vec<Line>, usize> {
    let mut out: Vec<Line> = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let number = text.get(..at).unwrap_or_default().matches('\n').count() + 1;
        let rest = text.get(at..).unwrap_or_default();
        let line = rest.split('\n').next().unwrap_or_default();
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            at += line.len() + 1;
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let body = line.trim_start();
        let after = body.strip_prefix("export ").map_or(body, str::trim_start);
        let (key, value) = after.split_once('=').ok_or(number)?;
        let key = key.trim_end();
        if !valid_key(key) || out.iter().any(|l| l.key == key) {
            return Err(number);
        }
        let value_at = at + indent + (body.len() - value.len());
        let source = text.get(value_at..).ok_or(number)?;
        let skip = source.len() - source.trim_start_matches([' ', '\t']).len();
        let (parsed, width, used) = parse_value(source.get(skip..).ok_or(number)?).ok_or(number)?;
        let start = value_at + skip;
        let end = start + used;
        out.push(Line { key: key.into(), value: parsed, start, end: start + width });
        at = end + 1;
        if text.as_bytes().get(end) == Some(&b'\r') {
            at += 1;
        }
    }
    Ok(out)
}

pub fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '$' => out.push_str("\\$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn render(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (k, v) in pairs {
        writeln!(out, "{k}={}", quote(v)).ok();
    }
    out
}

pub fn merge(existing: &str, pairs: &[(&str, &str)], time: &str) -> Result<String, usize> {
    let lines = parse(existing)?;
    let mut out = String::with_capacity(existing.len() + 64);
    let mut at = 0;
    for line in &lines {
        if let Some((_, v)) = pairs.iter().find(|(k, _)| *k == line.key) {
            out.push_str(existing.get(at..line.start).unwrap_or_default());
            out.push_str(&quote(v));
            at = line.end;
        }
    }
    out.push_str(existing.get(at..).unwrap_or_default());
    let new: Vec<(&str, &str)> = pairs.iter().filter(|(k, _)| !lines.iter().any(|l| l.key == *k)).copied().collect();
    if !new.is_empty() {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        writeln!(out, "# added by secrets-chad {time}").ok();
        out.push_str(&render(&new));
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn pairs(text: &str) -> Vec<(String, String)> {
        parse(text).unwrap().into_iter().map(|l| (l.key, l.value)).collect()
    }

    #[test]
    fn accepted_forms() {
        let text = "# comment\n\nA=plain\nexport B = 'lit $x \\n'\nC=\"a\\n\\\"\\$\\\\\" # note\nD=\nE=x # y\r\nF=a#b\n  G=\"multi\nline\"\nH=end";
        let want = [
            ("A", "plain"),
            ("B", "lit $x \\n"),
            ("C", "a\n\"$\\"),
            ("D", ""),
            ("E", "x"),
            ("F", "a#b"),
            ("G", "multi\nline"),
            ("H", "end"),
        ];
        assert_eq!(pairs(text), want.map(|(k, v)| (k.to_owned(), v.to_owned())));
    }

    #[test]
    fn rejected_lines_report_their_number() {
        for (text, line) in [
            ("A=1\nnope", 2),
            ("A=1\n\n1B=2", 3),
            ("A=\"x", 1),
            ("A='x", 1),
            ("A=$HOME", 1),
            ("A=\"\\q\"", 1),
            ("A=\"x\"y", 1),
            ("A=1\nA=2", 2),
            ("A B=1", 1),
        ] {
            assert_eq!(parse(text), Err(line), "{text}");
        }
    }

    #[test]
    fn merge_keeps_everything_else() {
        let old = "# top\nA=1 # one\nKEEP='x'\n\nexport B=2\n# end\n";
        let got = merge(old, &[("A", "new"), ("B", "q\"$"), ("Z", "9")], "T").unwrap();
        assert_eq!(
            got,
            "# top\nA=\"new\" # one\nKEEP='x'\n\nexport B=\"q\\\"\\$\"\n# end\n# added by secrets-chad T\nZ=\"9\"\n"
        );
        assert_eq!(merge("", &[("A", "1")], "T").unwrap(), "# added by secrets-chad T\nA=\"1\"\n");
        assert_eq!(merge("X=1", &[("A", "1")], "T").unwrap(), "X=1\n# added by secrets-chad T\nA=\"1\"\n");
        assert_eq!(merge("X=1\n", &[("X", "1")], "T").unwrap(), "X=\"1\"\n");
        assert_eq!(merge("A=1\nbad", &[], "T"), Err(2));
    }

    proptest! {
        #[test]
        fn render_round_trips(values in proptest::collection::vec(any::<String>(), 0..6)) {
            let keys: Vec<String> = (0..values.len()).map(|i| format!("K{i}")).collect();
            let list: Vec<(&str, &str)> = keys.iter().zip(&values).map(|(k, v)| (k.as_str(), v.as_str())).collect();
            let want: Vec<(String, String)> = keys.iter().cloned().zip(values.iter().cloned()).collect();
            prop_assert_eq!(pairs(&render(&list)), want);
        }

        #[test]
        fn merge_gives_the_new_values(old in proptest::collection::vec(any::<String>(), 1..5), new in any::<String>()) {
            let keys: Vec<String> = (0..old.len()).map(|i| format!("K{i}")).collect();
            let list: Vec<(&str, &str)> = keys.iter().zip(&old).map(|(k, v)| (k.as_str(), v.as_str())).collect();
            let merged = merge(&render(&list), &[("K0", &new), ("NEW", &new)], "T").unwrap();
            let got = pairs(&merged);
            prop_assert_eq!(got.len(), old.len() + 1);
            for (k, v) in got {
                let i = keys.iter().position(|x| *x == k);
                let want = match i { Some(0) | None => &new, Some(i) => &old[i] };
                prop_assert_eq!(&v, want);
            }
        }

        #[test]
        fn parser_never_panics(text in any::<String>()) {
            let _ = parse(&text);
            let _ = merge(&text, &[("A", "1")], "T");
        }
    }
}
