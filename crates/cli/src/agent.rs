use std::io::{Read, Write};
use std::process::{Command, ExitStatus, Stdio};

use crate::error::Failure;

/// Variables that coding agents set for the commands that they run.
const AGENTS: [&str; 7] =
    ["CLAUDECODE", "AI_AGENT", "CODEX_SANDBOX", "CURSOR_AGENT", "GEMINI_CLI", "OPENCODE", "GOOSE_TERMINAL"];
/// Shorter values would hide ordinary text.
const SHORTEST: usize = 6;

pub const REFUSED: u8 = 9;

/// Is a coding agent reading this command's output? `SECRETS_AGENT` decides, if it is set.
pub fn detect(env: &impl Fn(&str) -> Option<String>) -> bool {
    match env("SECRETS_AGENT").as_deref() {
        Some("0" | "no" | "false") => false,
        Some("") | None => AGENTS.iter().any(|v| env(v).is_some_and(|t| !t.is_empty())),
        Some(_) => true,
    }
}

pub fn refuse(what: &str, instead: &str) -> Failure {
    Failure::new(
        REFUSED,
        format!(
            "refused: {what} would put a secret into an agent's context. {instead} \
             A person can run this in their own terminal."
        ),
    )
}

/// Replaces values in a stream with their names.
pub struct Mask {
    /// Longest first.
    values: Vec<(Vec<u8>, String)>,
    held: Vec<u8>,
}

fn base64(bytes: &[u8], alphabet: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 4 / 3 + 4);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |acc, b| acc << 8 | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            let at = (n >> (18 - 6 * i)) & 63;
            out.extend(usize::try_from(at).ok().and_then(|i| alphabet.get(i)));
        }
    }
    out
}

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

impl Mask {
    /// Masks each value, its lines, and its JSON and base64 forms.
    pub fn new<'a>(pairs: impl Iterator<Item = (&'a str, &'a str)>) -> Self {
        let mut values: Vec<(Vec<u8>, String)> = Vec::new();
        for (name, value) in pairs {
            let json = serde_json::to_string(value).unwrap_or_default();
            let mut forms = vec![value.as_bytes().to_vec(), json.trim_matches('"').as_bytes().to_vec()];
            forms.extend(value.lines().map(|l| l.trim().as_bytes().to_vec()));
            forms.push(base64(value.as_bytes(), STANDARD));
            forms.push(base64(value.as_bytes(), URL_SAFE));
            for form in forms {
                if form.len() >= SHORTEST && !values.iter().any(|(v, _)| *v == form) {
                    values.push((form, format!("[{name}]")));
                }
            }
        }
        values.sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
        Self { values, held: Vec::new() }
    }

    fn drain(&mut self, all: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.held.len());
        let mut i = 0;
        while let Some(rest) = self.held.get(i..).filter(|r| !r.is_empty()) {
            let whole = self.values.iter().find(|(v, _)| rest.starts_with(v));
            let maybe = self.values.iter().any(|(v, _)| v.len() > rest.len() && v.starts_with(rest));
            if maybe && !all {
                break;
            }
            if let Some((v, name)) = whole {
                out.extend_from_slice(name.as_bytes());
                i += v.len();
            } else {
                out.extend(rest.first());
                i += 1;
            }
        }
        self.held.drain(..i);
        out
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.held.extend_from_slice(chunk);
        self.drain(false)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        self.drain(true)
    }
}

impl Drop for Mask {
    fn drop(&mut self) {
        for (v, _) in &mut self.values {
            zeroize::Zeroize::zeroize(v);
        }
        zeroize::Zeroize::zeroize(&mut self.held);
    }
}

fn copy(mut from: impl Read, mut to: impl Write, mut mask: Mask) {
    let mut buf = [0; 8192];
    while let Ok(n) = from.read(&mut buf) {
        let out = match buf.get(..n).filter(|c| !c.is_empty()) {
            Some(chunk) => mask.push(chunk),
            None => break,
        };
        if to.write_all(&out).and_then(|()| to.flush()).is_err() {
            return;
        }
    }
    to.write_all(&mask.finish()).and_then(|()| to.flush()).ok();
}

fn code(status: ExitStatus) -> u8 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return u8::try_from(128 + signal).unwrap_or(1);
        }
    }
    status.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(1)
}

/// Runs a command and masks its output.
pub fn run_masked(mut command: Command, pairs: &[(String, &str)]) -> std::io::Result<u8> {
    let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let mask = || Mask::new(pairs.iter().map(|(k, v)| (k.as_str(), *v)));
    let (out, err) = (child.stdout.take(), child.stderr.take());
    let (a, b) = (mask(), mask());
    let out = std::thread::spawn(move || out.map(|o| copy(o, std::io::stdout(), a)));
    let err = std::thread::spawn(move || err.map(|e| copy(e, std::io::stderr(), b)));
    let status = child.wait()?;
    out.join().ok();
    err.join().ok();
    Ok(code(status))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const PAIRS: [(&str, &str); 4] =
        [("DB", "postgres://u:p$@h/x"), ("KEY", "supersecret"), ("LONG", "supersecret-longer"), ("PIN", "1234")];

    fn run(chunks: &[&[u8]]) -> String {
        let mut mask = Mask::new(PAIRS.into_iter());
        let mut out = Vec::new();
        for c in chunks {
            out.extend(mask.push(c));
        }
        out.extend(mask.finish());
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn values_become_names() {
        assert_eq!(run(&[b"url=postgres://u:p$@h/x;"]), "url=[DB];");
        assert_eq!(run(&[b"a supersecret b"]), "a [KEY] b");
        assert_eq!(run(&[b"supersecret-longer"]), "[LONG]", "the longest wins");
        assert_eq!(run(&[b"supersecret-long"]), "[KEY]-long");
        assert_eq!(run(&[b"pin 1234"]), "pin 1234", "too short to mask");
        assert_eq!(run(&[b"c3VwZXJzZWNyZXQ="]), "[KEY]=", "base64");
    }

    #[test]
    fn json_and_lines() {
        let key = "-----BEGIN-----\nabcdefgh\n-----END-----";
        let mut m = Mask::new([("PEM", key)].into_iter());
        let mut out = m.push(serde_json::to_string(key).unwrap().as_bytes());
        out.extend(m.push(b" abcdefgh "));
        out.extend(m.finish());
        assert_eq!(String::from_utf8(out).unwrap(), "\"[PEM]\" [PEM] ");
    }

    #[test]
    fn chunks_do_not_matter() {
        let text = b"x supersecret-longer y supersecret z postgres://u:p$@h/x";
        let want = run(&[text]);
        for i in 0..text.len() {
            let (a, b) = text.split_at(i);
            assert_eq!(run(&[a, b]), want, "split at {i}");
        }
        assert_eq!(run(&[b"super"]), "super", "nothing is lost at the end");
    }

    #[test]
    fn base64_matches_the_standard() {
        for (text, want) in [("f", "Zg"), ("fo", "Zm8"), ("foo", "Zm9v"), ("foob", "Zm9vYg"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(text.as_bytes(), STANDARD), want.as_bytes());
        }
    }

    #[test]
    fn agents_are_detected() {
        let with = |pairs: &'static [(&str, &str)]| {
            move |name: &str| pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| (*v).to_owned())
        };
        assert!(!detect(&with(&[])));
        assert!(detect(&with(&[("CLAUDECODE", "1")])));
        assert!(!detect(&with(&[("CLAUDECODE", "")])));
        assert!(detect(&with(&[("SECRETS_AGENT", "1")])));
        assert!(!detect(&with(&[("CLAUDECODE", "1"), ("SECRETS_AGENT", "0")])));
    }

    proptest! {
        #[test]
        fn no_value_survives(before in "[a-z ]{0,20}", after in "[a-z ]{0,20}", cut in 0usize..60) {
            let text = format!("{before}supersecret{after}");
            let cut = cut.min(text.len());
            let (a, b) = text.as_bytes().split_at(cut);
            prop_assert!(!run(&[a, b]).contains("supersecret"));
        }
    }
}
