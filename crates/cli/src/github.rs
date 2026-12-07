use crate::error::Failure;

pub const SECRET: &str = "SECRETS_DEVICE";

pub struct Ran {
    pub ok: bool,
    pub out: String,
}

/// The GitHub CLI.
pub trait Gh {
    /// `None` if it is not installed. `input` goes to its standard input.
    fn run(&self, args: &[&str], input: &str) -> Option<Ran>;
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum State {
    Missing,
    LoggedOut,
    Ready,
}

pub fn state(gh: &impl Gh) -> State {
    match gh.run(&["auth", "status", "--hostname", "github.com"], "") {
        None => State::Missing,
        Some(r) if r.ok => State::Ready,
        Some(_) => State::LoggedOut,
    }
}

/// Where GitHub keeps the key of a machine.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Place {
    pub repo: String,
    pub env: Option<String>,
    /// GitHub has a secret with this name there.
    pub taken: bool,
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.env {
            Some(env) => write!(f, "{} (environment {env})", self.repo),
            None => f.write_str(&self.repo),
        }
    }
}

fn valid_repo(text: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && !p.starts_with(['-', '.'])
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    text.split_once('/').is_some_and(|(owner, repo)| part(owner) && part(repo))
}

fn encoded(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(char::from(b));
        } else {
            write!(out, "%{b:02X}").ok();
        }
    }
    out
}

/// The repository, after a check that this person can store secrets in it. An empty name is the one of this folder.
pub fn find(gh: &impl Gh, repo: &str, env: Option<&str>) -> Result<Place, Failure> {
    if !repo.is_empty() && !valid_repo(repo) {
        return Err(Failure::new(2, "--github takes OWNER/REPO"));
    }
    if env.is_some_and(|e| e.is_empty() || e.chars().any(char::is_control)) {
        return Err(Failure::new(2, "not a valid environment"));
    }
    match state(gh) {
        State::Missing => {
            return Err(Failure::new(2, "gh is not installed: get it at https://cli.github.com, or use --out FILE"));
        }
        State::LoggedOut => return Err(Failure::new(3, "gh is not logged in: run `gh auth login`")),
        State::Ready => {}
    }
    let mut view = vec!["repo", "view"];
    if !repo.is_empty() {
        view.push(repo);
    }
    view.extend(["--json", "nameWithOwner", "--jq", ".nameWithOwner"]);
    let found = gh.run(&view, "").filter(|r| r.ok).map(|r| r.out.trim().to_owned()).filter(|r| valid_repo(r));
    let repo =
        found.ok_or_else(|| Failure::new(5, "no GitHub repository: run this in one, or give --github=OWNER/REPO"))?;
    let key = env.map_or_else(
        || format!("repos/{repo}/actions/secrets/public-key"),
        |e| format!("repos/{repo}/environments/{}/secrets/public-key", encoded(e)),
    );
    if !gh.run(&["api", "--silent", &key], "").is_some_and(|r| r.ok) {
        let what = env.map_or_else(|| repo.clone(), |e| format!("{repo}, or it has no environment {e}"));
        return Err(Failure::new(4, format!("gh cannot store secrets in {what}")));
    }
    let mut place = Place { repo, env: env.map(Into::into), taken: false };
    let list = gh.run(&with_place(&["secret", "list"], &place, &["--json", "name", "--jq", ".[].name"]), "");
    let list =
        list.filter(|r| r.ok).ok_or_else(|| Failure::new(4, format!("gh cannot list the secrets of {place}")))?;
    place.taken = list.out.lines().any(|l| l.trim() == SECRET);
    Ok(place)
}

fn with_place<'a>(first: &[&'a str], place: &'a Place, rest: &[&'a str]) -> Vec<&'a str> {
    let mut args = [first, &["--repo", &place.repo]].concat();
    if let Some(env) = &place.env {
        args.extend(["--env", env]);
    }
    args.extend(rest);
    args
}

/// The key goes through standard input: not into an argument, a file or the environment.
pub fn store(gh: &impl Gh, place: &Place, credential: &str) -> bool {
    gh.run(&with_place(&["secret", "set", SECRET], place, &[]), credential).is_some_and(|r| r.ok)
}

/// The lines of a workflow that uses the key.
pub fn workflow(place: &Place, target: &str, version: &str) -> String {
    let env = place.env.as_ref().map_or_default(|e| format!("    environment: {e}\n"));
    format!(
        "{env}    steps:\n      - uses: audiochad/secretschad@v{version}\n      - run: secrets-chad -e {target} run -- ./deploy.sh\n        env:\n          {SECRET}: ${{{{ secrets.{SECRET} }}}}\n"
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Fake {
        installed: bool,
        fails: &'static str,
        names: &'static str,
        calls: RefCell<Vec<(String, String)>>,
    }

    impl Gh for Fake {
        fn run(&self, args: &[&str], input: &str) -> Option<Ran> {
            let line = args.join(" ");
            self.calls.borrow_mut().push((line.clone(), input.into()));
            let out = match *args.first()? {
                "repo" => "jane/shop\n",
                "secret" => self.names,
                _ => "",
            };
            let ok = self.fails.is_empty() || !line.starts_with(self.fails);
            self.installed.then(|| Ran { ok, out: out.into() })
        }
    }

    fn ready() -> Fake {
        Fake { installed: true, ..Fake::default() }
    }

    #[test]
    fn states() {
        assert_eq!(state(&Fake::default()), State::Missing);
        assert_eq!(state(&Fake { fails: "auth", ..ready() }), State::LoggedOut);
        assert_eq!(state(&ready()), State::Ready);
    }

    #[test]
    fn a_place_is_checked_before_anything_is_stored() {
        let gh = ready();
        let place = find(&gh, "", None).unwrap();
        assert_eq!(place, Place { repo: "jane/shop".into(), env: None, taken: false });
        let calls: Vec<String> = gh.calls.take().into_iter().map(|c| c.0).collect();
        assert_eq!(
            calls[1..],
            [
                "repo view --json nameWithOwner --jq .nameWithOwner",
                "api --silent repos/jane/shop/actions/secrets/public-key",
                "secret list --repo jane/shop --json name --jq .[].name",
            ]
        );
        let gh = Fake { names: "OTHER\nSECRETS_DEVICE\n", ..ready() };
        let place = find(&gh, "jane/shop", Some("prod/eu 1")).unwrap();
        assert!(place.taken && place.to_string() == "jane/shop (environment prod/eu 1)");
        let calls: Vec<String> = gh.calls.take().into_iter().map(|c| c.0).collect();
        assert!(calls[1].starts_with("repo view jane/shop --json"));
        assert_eq!(calls[2], "api --silent repos/jane/shop/environments/prod%2Feu%201/secrets/public-key");
        assert!(calls[3].starts_with("secret list --repo jane/shop --env prod/eu 1 --json"));
        assert!(!find(&Fake { names: "MY_SECRETS_DEVICE\n", ..ready() }, "", None).unwrap().taken);
    }

    #[test]
    fn refusals() {
        for (gh, repo, code) in [
            (Fake::default(), "", 2),
            (Fake { fails: "auth", ..ready() }, "", 3),
            (Fake { fails: "repo", ..ready() }, "", 5),
            (Fake { fails: "api", ..ready() }, "", 4),
            (Fake { fails: "secret", ..ready() }, "", 4),
            (ready(), "shop", 2),
            (ready(), "--help/x", 2),
            (ready(), "a/b/c", 2),
            (ready(), "a/../b", 2),
            (ready(), "a/b c", 2),
            (ready(), "/b", 2),
        ] {
            assert_eq!(find(&gh, repo, None).unwrap_err().code, code, "{repo}");
        }
        for env in ["", "a\nb"] {
            assert_eq!(find(&ready(), "", Some(env)).unwrap_err().code, 2);
        }
        assert!(valid_repo("a-b/c.d_e"));
    }

    #[test]
    fn the_key_goes_through_standard_input() {
        let gh = ready();
        let place = Place { repo: "jane/shop".into(), env: Some("prod".into()), taken: false };
        assert!(store(&gh, &place, "sdc1_key"));
        let want = ("secret set SECRETS_DEVICE --repo jane/shop --env prod".to_owned(), "sdc1_key".to_owned());
        assert_eq!(gh.calls.take(), [want]);
        assert!(!store(&Fake { fails: "secret set", ..ready() }, &place, "k"));
        assert!(!store(&Fake::default(), &place, "k"));
    }

    #[test]
    fn workflow_lines() {
        let mut place = Place { repo: "jane/shop".into(), env: Some("prod".into()), taken: false };
        let text = workflow(&place, "shop/prod", "1.2.3");
        assert!(text.starts_with("    environment: prod\n    steps:\n      - uses: audiochad/secretschad@v1.2.3\n"));
        assert!(text.contains("secrets-chad -e shop/prod run -- ") && text.contains("${{ secrets.SECRETS_DEVICE }}"));
        place.env = None;
        assert!(workflow(&place, "a/b", "1").starts_with("    steps:"));
    }
}
