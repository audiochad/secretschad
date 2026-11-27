//! The rules of `secrets-chad serve`: routes, replies, the cache and who may connect. No I/O.

use secrets_core::record::validate_name;
use secrets_core::value::{SecretType, push_json_string};
use zeroize::Zeroizing;

/// Last verified values stay in use this many TTLs while the server cannot be reached.
const STALE_TTLS: u64 = 10;

pub struct Entry {
    pub name: Zeroizing<String>,
    pub kind: SecretType,
    pub version: u64,
    pub value: Zeroizing<String>,
}

/// Why values are not served.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Problem {
    Unverified,
    Unreachable,
    Integrity,
    Revoked,
    NoAccess,
    Stopped,
}

impl Problem {
    const fn code(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Unreachable => "unreachable",
            Self::Integrity => "integrity",
            Self::Revoked => "revoked",
            Self::NoAccess => "no_access",
            Self::Stopped => "stopped",
        }
    }
}

/// The result of one fetch: the verified secrets, or the exit code of the failure.
pub enum Outcome {
    Fetched(Vec<Entry>),
    Failed(u8),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Next {
    Serve,
    Stop(u8),
}

/// What a request does before it answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Begin {
    Answer,
    Fetch,
    Wait,
}

/// Times are milliseconds of a monotonic clock.
#[derive(Default)]
pub struct Cache {
    entries: Option<Vec<Entry>>,
    verified: Option<u64>,
    tried: Option<u64>,
    fetching: bool,
    problem: Option<Problem>,
}

impl Cache {
    /// A cache whose first fetch runs now.
    pub fn starting() -> Self {
        Self { fetching: true, ..Self::default() }
    }

    /// One fetch at a time, at most one per TTL. `Fetch` marks the fetch as running.
    pub fn begin(&mut self, now: u64, ttl: u64) -> Begin {
        if matches!(self.problem, Some(Problem::Revoked | Problem::NoAccess | Problem::Stopped)) {
            return Begin::Answer;
        }
        if self.fetching {
            return Begin::Wait;
        }
        if self.tried.is_some_and(|t| now.saturating_sub(t) < ttl) {
            return Begin::Answer;
        }
        self.fetching = true;
        Begin::Fetch
    }

    /// A network error keeps the last verified values. Any other failure drops them.
    pub fn apply(&mut self, now: u64, outcome: Outcome) -> Next {
        self.fetching = false;
        self.tried = Some(now);
        let (problem, next) = match outcome {
            Outcome::Fetched(entries) => {
                self.entries = Some(entries);
                self.verified = Some(now);
                self.problem = None;
                return Next::Serve;
            }
            Outcome::Failed(7) => {
                self.problem = Some(Problem::Unreachable);
                return Next::Serve;
            }
            Outcome::Failed(6) => (Problem::Integrity, Next::Serve),
            Outcome::Failed(3) => (Problem::Revoked, Next::Stop(3)),
            Outcome::Failed(code @ (4 | 5)) => (Problem::NoAccess, Next::Stop(code)),
            Outcome::Failed(code) => (Problem::Stopped, Next::Stop(code)),
        };
        self.entries = None;
        self.problem = Some(problem);
        next
    }

    /// The values that may be served now.
    pub fn view(&self, now: u64, ttl: u64) -> Result<&[Entry], Problem> {
        let fresh = self.verified.is_some_and(|v| now.saturating_sub(v) <= ttl.saturating_mul(STALE_TTLS));
        match (&self.entries, self.problem) {
            (Some(entries), None | Some(Problem::Unreachable)) if fresh => Ok(entries),
            (_, Some(problem)) => Err(problem),
            (Some(_), None) => Err(Problem::Unreachable),
            (None, None) => Err(Problem::Unverified),
        }
    }
}

/// The parts of a request that the routes read.
pub struct Head<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub accept: Option<&'a str>,
    pub body: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route<'a> {
    Health,
    List,
    Get { name: &'a str, json: bool },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    NotFound,
    Method,
    BadRequest,
    Peer,
}

fn wants_json(accept: Option<&str>) -> bool {
    accept.is_some_and(|a| {
        a.split(',')
            .any(|part| part.split(';').next().is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json")))
    })
}

pub fn route<'a>(head: &Head<'a>) -> Result<Route<'a>, Refusal> {
    let route = match head.path {
        "/healthz" => Route::Health,
        "/v1/secrets" => Route::List,
        path => match path.strip_prefix("/v1/secrets/") {
            Some(name) if validate_name(name).is_ok() => {
                Route::Get { name, json: head.query.is_some() || wants_json(head.accept) }
            }
            _ => return Err(Refusal::NotFound),
        },
    };
    if head.method != "GET" {
        return Err(Refusal::Method);
    }
    if head.body || head.query.is_some_and(|q| q != "format=json") {
        return Err(Refusal::BadRequest);
    }
    Ok(route)
}

pub const TEXT: &str = "text/plain; charset=utf-8";
pub const JSON: &str = "application/json";

pub struct Reply {
    pub status: u16,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Zeroizing<Vec<u8>>,
}

fn error(status: u16, code: &str) -> Reply {
    let body = format!("{{\"error\":\"{code}\"}}\n").into_bytes();
    let headers = if status == 405 { vec![("allow", "GET".into())] } else { Vec::new() };
    Reply { status, content_type: JSON, headers, body: Zeroizing::new(body) }
}

pub fn refused(refusal: Refusal) -> Reply {
    match refusal {
        Refusal::NotFound => error(404, "not_found"),
        Refusal::Method => error(405, "method_not_allowed"),
        Refusal::BadRequest => error(400, "bad_request"),
        Refusal::Peer => error(403, "peer_not_allowed"),
    }
}

/// `{"name":…,"type":…,"version":…,"value":…}`: a `list` or a `json` value is its JSON text.
fn value_json(e: &Entry) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(6 * (e.value.len() + e.name.len()) + 80));
    out.push_str("{\"name\":");
    push_json_string(&mut out, &e.name);
    out.push_str(",\"type\":\"");
    out.push_str(e.kind.id());
    out.push_str("\",\"version\":");
    out.push_str(&e.version.to_string());
    out.push_str(",\"value\":");
    match e.kind {
        SecretType::String => push_json_string(&mut out, &e.value),
        SecretType::List | SecretType::Json => out.push_str(&e.value),
    }
    out.push_str("}\n");
    out
}

fn bytes(text: &Zeroizing<String>) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(text.as_bytes().to_vec())
}

pub fn answer(route: &Route<'_>, view: Result<&[Entry], Problem>) -> Reply {
    let entries = match view {
        Ok(entries) => entries,
        Err(problem) => return error(503, problem.code()),
    };
    match *route {
        Route::Health => {
            Reply { status: 200, content_type: TEXT, headers: Vec::new(), body: Zeroizing::new(b"ok\n".to_vec()) }
        }
        Route::List => {
            let row = |e: &Entry| serde_json::json!({ "name": e.name.as_str(), "type": e.kind, "version": e.version });
            let list = format!("{}\n", entries.iter().map(row).collect::<serde_json::Value>());
            Reply { status: 200, content_type: JSON, headers: Vec::new(), body: Zeroizing::new(list.into_bytes()) }
        }
        Route::Get { name, json } => {
            let Some(e) = entries.iter().find(|e| e.name.as_str() == name) else {
                return error(404, "not_found");
            };
            let headers = vec![("x-secret-version", e.version.to_string()), ("x-secret-type", e.kind.id().into())];
            let (content_type, body) = if json { (JSON, bytes(&value_json(e))) } else { (TEXT, bytes(&e.value)) };
            Reply { status: 200, content_type, headers, body }
        }
    }
}

/// Who may connect: the user of the server, and the members of `--group`.
pub struct Peers {
    pub uid: u32,
    pub group: Option<Group>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Group {
    pub gid: u32,
    /// Users with the group as a supplementary group, or as their primary group in the user database.
    pub uids: Vec<u32>,
}

impl Peers {
    pub fn allows(&self, uid: u32, gid: u32) -> bool {
        uid == self.uid || self.group.as_ref().is_some_and(|g| g.gid == gid || g.uids.contains(&uid))
    }
}

fn fields(line: &str) -> Vec<&str> {
    line.split(':').collect()
}

/// The group named by `spec`, a name or a numeric ID, from the texts of `/etc/group` and `/etc/passwd`.
pub fn group(spec: &str, groups: &str, users: &str) -> Option<Group> {
    let numeric = spec.parse::<u32>().ok();
    let line = groups.lines().map(fields).find(|f| match (numeric, f.as_slice()) {
        (Some(id), [_, _, gid, ..]) => gid.parse() == Ok(id),
        (None, [name, ..]) => *name == spec,
        _ => false,
    });
    let gid = match (numeric, &line) {
        (Some(id), _) => id,
        (None, Some(f)) => f.get(2)?.parse().ok()?,
        (None, None) => return None,
    };
    let members: Vec<&str> = line
        .as_ref()
        .and_then(|f| f.get(3))
        .map_or_else(Vec::new, |m| m.split(',').filter(|n| !n.is_empty()).collect());
    let uids = users
        .lines()
        .map(fields)
        .filter_map(|f| match f.as_slice() {
            [name, _, uid, primary, ..] if members.contains(name) || primary.parse() == Ok(gid) => uid.parse().ok(),
            _ => None,
        })
        .collect();
    Some(Group { gid, uids })
}

/// Only the user of the server, or root, may change the directory of the socket. A directory that others can write to
/// is safe only with the sticky bit and owned by root, such as `/tmp`.
pub const fn safe_parent(mode: u32, owner: u32, euid: u32) -> bool {
    let trusted = owner == euid || owner == 0;
    let shared = mode & 0o022 != 0;
    trusted && (!shared || (mode & 0o1000 != 0 && owner == 0))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const TTL: u64 = 30_000;

    fn entry(name: &str, kind: SecretType, version: u64, value: &str) -> Entry {
        Entry { name: Zeroizing::new(name.into()), kind, version, value: Zeroizing::new(value.into()) }
    }

    fn one(value: &str) -> Vec<Entry> {
        vec![entry("A", SecretType::String, 1, value)]
    }

    fn get(name: &str) -> Head<'_> {
        Head { method: "GET", path: name, query: None, accept: None, body: false }
    }

    #[test]
    fn the_first_fetch_runs_at_start_and_requests_wait_for_it() {
        let mut c = Cache::starting();
        assert_eq!(c.begin(0, TTL), Begin::Wait);
        assert_eq!(c.view(0, TTL).err(), Some(Problem::Unverified));
        assert_eq!(c.apply(100, Outcome::Fetched(one("v1"))), Next::Serve);
        assert_eq!(c.view(100, TTL).unwrap().len(), 1);
    }

    #[test]
    fn a_request_after_the_ttl_fetches_once() {
        let mut c = Cache::starting();
        c.apply(0, Outcome::Fetched(one("v1")));
        assert_eq!(c.begin(TTL - 1, TTL), Begin::Answer);
        assert_eq!(c.begin(TTL, TTL), Begin::Fetch);
        assert_eq!(c.begin(TTL + 1, TTL), Begin::Wait, "one fetch at a time");
        c.apply(TTL + 5, Outcome::Fetched(one("v2")));
        assert_eq!(c.view(TTL + 5, TTL).unwrap()[0].value.as_str(), "v2");
        assert_eq!(c.begin(2 * TTL, TTL), Begin::Answer);
        assert_eq!(c.begin(2 * TTL + 5, TTL), Begin::Fetch);
    }

    #[test]
    fn an_unreachable_server_keeps_values_for_ten_ttls() {
        let mut c = Cache::starting();
        c.apply(0, Outcome::Fetched(one("v1")));
        c.begin(TTL, TTL);
        assert_eq!(c.apply(TTL, Outcome::Failed(7)), Next::Serve);
        assert!(c.view(10 * TTL, TTL).is_ok());
        assert_eq!(c.view(10 * TTL + 1, TTL).err(), Some(Problem::Unreachable));
        assert_eq!(c.begin(2 * TTL - 1, TTL), Begin::Answer, "at most one try per TTL");
        assert_eq!(c.begin(2 * TTL, TTL), Begin::Fetch);
        c.apply(11 * TTL, Outcome::Fetched(one("v2")));
        assert!(c.view(11 * TTL, TTL).is_ok());
    }

    #[test]
    fn a_first_fetch_that_cannot_reach_the_server_serves_nothing() {
        let mut c = Cache::starting();
        c.apply(0, Outcome::Failed(7));
        assert_eq!(c.view(0, TTL).err(), Some(Problem::Unreachable));
    }

    #[test]
    fn an_integrity_error_drops_the_values_until_a_fetch_verifies() {
        let mut c = Cache::starting();
        c.apply(0, Outcome::Fetched(one("v1")));
        c.begin(TTL, TTL);
        assert_eq!(c.apply(TTL, Outcome::Failed(6)), Next::Serve);
        assert!(c.entries.is_none());
        assert_eq!(c.view(TTL, TTL).err(), Some(Problem::Integrity));
        assert_eq!(c.begin(2 * TTL, TTL), Begin::Fetch);
        c.apply(2 * TTL, Outcome::Fetched(one("v1")));
        assert!(c.view(2 * TTL, TTL).is_ok());
    }

    #[test]
    fn revocation_and_other_failures_stop_the_server() {
        let mut c = Cache::starting();
        c.apply(0, Outcome::Fetched(one("v1")));
        c.begin(TTL, TTL);
        assert_eq!(c.apply(TTL, Outcome::Failed(3)), Next::Stop(3));
        assert_eq!(c.view(TTL, TTL).err(), Some(Problem::Revoked));
        assert_eq!(c.begin(5 * TTL, TTL), Begin::Answer, "no fetch after a revocation");
        let mut c = Cache::starting();
        assert_eq!(c.apply(0, Outcome::Failed(5)), Next::Stop(5), "a machine without a grant sees no project");
        assert_eq!(c.view(0, TTL).err(), Some(Problem::NoAccess));
        let mut c = Cache::starting();
        assert_eq!(c.apply(0, Outcome::Failed(1)), Next::Stop(1));
        assert_eq!(c.view(0, TTL).err(), Some(Problem::Stopped));
    }

    #[test]
    fn routes() {
        assert_eq!(route(&get("/healthz")), Ok(Route::Health));
        assert_eq!(route(&get("/v1/secrets")), Ok(Route::List));
        assert_eq!(route(&get("/v1/secrets/DB_URL")), Ok(Route::Get { name: "DB_URL", json: false }));
        let json = Head { query: Some("format=json"), ..get("/v1/secrets/A") };
        assert_eq!(route(&json), Ok(Route::Get { name: "A", json: true }));
        let accept = Head { accept: Some("text/html, Application/JSON; q=0.9"), ..get("/v1/secrets/A") };
        assert_eq!(route(&accept), Ok(Route::Get { name: "A", json: true }));
        let other = Head { accept: Some("application/jsonx"), ..get("/v1/secrets/A") };
        assert_eq!(route(&other), Ok(Route::Get { name: "A", json: false }));
        for path in ["/", "/v1/secrets/", "/v1/secrets/a/b", "/v1/secrets/1A", "/v1/secrets/A%41", "/V1/secrets"] {
            assert_eq!(route(&get(path)), Err(Refusal::NotFound), "{path}");
        }
        for method in ["POST", "PUT", "DELETE", "HEAD", "get"] {
            assert_eq!(route(&Head { method, ..get("/v1/secrets") }), Err(Refusal::Method), "{method}");
        }
        assert_eq!(route(&Head { query: Some("format=text"), ..get("/v1/secrets") }), Err(Refusal::BadRequest));
        assert_eq!(route(&Head { query: Some(""), ..get("/v1/secrets/A") }), Err(Refusal::BadRequest));
        assert_eq!(route(&Head { body: true, ..get("/healthz") }), Err(Refusal::BadRequest));
    }

    fn text(reply: &Reply) -> &str {
        std::str::from_utf8(&reply.body).unwrap()
    }

    #[test]
    fn replies_hold_the_value_only_for_one_name() {
        let entries = vec![
            entry("CONF", SecretType::Json, 2, r#"{"a": [1, 2]}"#),
            entry("HOSTS", SecretType::List, 1, r#"["a","b"]"#),
            entry("KEY", SecretType::String, 4, "line \"1\"\nline 2"),
        ];
        let list = answer(&Route::List, Ok(&entries));
        assert_eq!((list.status, list.content_type), (200, JSON));
        let rows: serde_json::Value = serde_json::from_str(text(&list)).unwrap();
        assert_eq!(rows[2], serde_json::json!({ "name": "KEY", "type": "string", "version": 4 }));
        assert!(!text(&list).contains("line"));
        let plain = answer(&Route::Get { name: "KEY", json: false }, Ok(&entries));
        assert_eq!((plain.status, plain.content_type, text(&plain)), (200, TEXT, "line \"1\"\nline 2"));
        assert_eq!(plain.headers, [("x-secret-version", "4".into()), ("x-secret-type", "string".into())]);
        for (name, value) in [
            ("KEY", serde_json::json!("line \"1\"\nline 2")),
            ("HOSTS", serde_json::json!(["a", "b"])),
            ("CONF", serde_json::json!({ "a": [1, 2] })),
        ] {
            let reply = answer(&Route::Get { name, json: true }, Ok(&entries));
            let got: serde_json::Value = serde_json::from_str(text(&reply)).unwrap();
            assert_eq!(got["value"], value, "{name}");
            assert_eq!(got["name"], name);
        }
        assert_eq!(answer(&Route::Get { name: "NOPE", json: false }, Ok(&entries)).status, 404);
        assert_eq!(text(&answer(&Route::Health, Ok(&entries))), "ok\n");
    }

    #[test]
    fn an_unavailable_cache_answers_503_with_the_reason() {
        for (problem, code) in [(Problem::Unverified, "unverified"), (Problem::Integrity, "integrity")] {
            for route in [Route::Health, Route::List, Route::Get { name: "A", json: false }] {
                let reply = answer(&route, Err(problem));
                assert_eq!((reply.status, text(&reply)), (503, format!("{{\"error\":\"{code}\"}}\n").as_str()));
            }
        }
        assert_eq!(text(&refused(Refusal::Peer)), "{\"error\":\"peer_not_allowed\"}\n");
        let reply = refused(Refusal::Method);
        assert_eq!((reply.status, reply.headers.as_slice()), (405, &[("allow", "GET".into())][..]));
    }

    const GROUPS: &str = "root:x:0:\napp:x:1001:web,api\nsidecar:x:1002:\nshared:x:2000:api\n";
    const USERS: &str = "root:x:0:0::/root:/bin/sh\nweb:x:1001:1001::/:/bin/false\napi:x:1003:1003::/:/bin/false\nsc:x:1002:2000::/:x\n";

    #[test]
    fn a_group_has_its_members_and_the_users_whose_primary_group_it_is() {
        assert_eq!(group("shared", GROUPS, USERS), Some(Group { gid: 2000, uids: vec![1003, 1002] }));
        assert_eq!(group("2000", GROUPS, USERS), group("shared", GROUPS, USERS));
        assert_eq!(group("4242", GROUPS, USERS), Some(Group { gid: 4242, uids: vec![] }));
        assert_eq!(group("nope", GROUPS, USERS), None);
        assert_eq!(group("", GROUPS, USERS), None);
    }

    #[test]
    fn peers_are_the_same_user_or_group_members() {
        let alone = Peers { uid: 1002, group: None };
        assert!(alone.allows(1002, 9));
        assert!(!alone.allows(0, 0) && !alone.allows(1003, 1002));
        let shared = Peers { uid: 1002, group: group("shared", GROUPS, USERS) };
        assert!(shared.allows(1003, 1003), "a supplementary member");
        assert!(shared.allows(5000, 2000), "a process with the group as its group");
        assert!(!shared.allows(1001, 1001));
    }

    #[test]
    fn the_parent_belongs_to_the_server_or_root_and_only_they_write_it() {
        for (mode, owner) in [(0o755, 1000), (0o750, 1000), (0o700, 0), (0o755, 0), (0o1777, 0)] {
            assert!(safe_parent(mode, owner, 1000), "{mode:o} {owner}");
        }
        for (mode, owner) in
            [(0o770, 1000), (0o775, 0), (0o777, 1000), (0o1777, 1000), (0o1770, 1000), (0o733, 0), (0o755, 1001)]
        {
            assert!(!safe_parent(mode, owner, 1000), "{mode:o} {owner}");
        }
    }

    proptest! {
        #[test]
        fn any_head_routes_without_panic(
            method in "[A-Za-z]{0,8}",
            path in "/[ -~]{0,40}",
            query in proptest::option::of("[ -~]{0,20}"),
            accept in proptest::option::of("[ -~]{0,40}"),
            body: bool,
        ) {
            let head = Head { method: &method, path: &path, query: query.as_deref(), accept: accept.as_deref(), body };
            match route(&head) {
                Ok(Route::Get { name, .. }) => {
                    prop_assert!(validate_name(name).is_ok());
                    prop_assert_eq!(method.as_str(), "GET");
                    prop_assert!(!body);
                }
                Ok(_) => prop_assert!(method == "GET" && !body),
                Err(_) => {}
            }
        }

        #[test]
        fn any_group_file_parses_without_panic(groups in "[ -~\n]{0,200}", users in "[ -~\n]{0,200}", spec in "[a-z0-9]{0,6}") {
            if let Some(g) = group(&spec, &groups, &users) {
                prop_assert!(spec.parse() == Ok(g.gid) || groups.contains(&spec));
            }
        }
    }
}
