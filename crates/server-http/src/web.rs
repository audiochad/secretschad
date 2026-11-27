use std::collections::HashMap;
use std::fmt;
use std::hash::{DefaultHasher, Hasher};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;

/// The largest web bundle the server holds in memory.
pub const MAX_BUNDLE: usize = 64 * 1024 * 1024;

const TYPES: &[(&str, &str)] = &[
    ("html", "text/html; charset=utf-8"),
    ("js", "text/javascript; charset=utf-8"),
    ("css", "text/css; charset=utf-8"),
    ("wasm", "application/wasm"),
    ("json", "application/json"),
    ("svg", "image/svg+xml"),
    ("png", "image/png"),
    ("ico", "image/x-icon"),
    ("webmanifest", "application/manifest+json"),
    ("woff2", "font/woff2"),
    ("txt", "text/plain; charset=utf-8"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleError {
    NoIndex,
    NoHeaders,
    Headers(usize),
    Type(String),
    Reserved(String),
    Size,
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoIndex => write!(f, "the web bundle has no index.html"),
            Self::NoHeaders => write!(f, "the web bundle has no _headers file"),
            Self::Headers(line) => write!(f, "the web bundle's _headers file is not valid at line {line}"),
            Self::Type(path) => write!(f, "the web bundle has a file of an unknown type: {path}"),
            Self::Reserved(path) => write!(f, "the web bundle has a file on an API path: {path}"),
            Self::Size => write!(f, "the web bundle is larger than {} MiB", MAX_BUNDLE / 1024 / 1024),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Pattern {
    All,
    Prefix(String),
    Exact(String),
}

impl Pattern {
    fn parse(text: &str) -> Option<Self> {
        let plain = |p: &str| p.starts_with('/') && !p.contains(['*', ':', ' ', '\t']);
        match text.strip_suffix('*') {
            Some("/") => Some(Self::All),
            Some(prefix) if prefix.ends_with('/') && plain(prefix) => Some(Self::Prefix(prefix.into())),
            Some(_) => None,
            None => plain(text).then(|| Self::Exact(text.into())),
        }
    }

    fn matches(&self, path: &str) -> bool {
        match self {
            Self::All => true,
            Self::Prefix(prefix) => path.starts_with(prefix.as_str()),
            Self::Exact(exact) => path == exact,
        }
    }
}

struct File {
    body: Bytes,
    content_type: HeaderValue,
    etag: HeaderValue,
}

/// A web bundle in memory, served for the paths outside the API, with the headers of its `_headers` file.
pub struct WebBundle {
    files: HashMap<String, File>,
    rules: Vec<(Pattern, HeaderName, HeaderValue)>,
}

impl fmt::Debug for WebBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebBundle").field("files", &self.files.len()).field("rules", &self.rules.len()).finish()
    }
}

impl WebBundle {
    /// Files as paths relative to the bundle root, with `/` between segments. Paths with a segment that starts with
    /// `.` or `_` are never served.
    pub fn new(files: Vec<(String, Vec<u8>)>, auth_path: &str) -> Result<Self, BundleError> {
        if files.iter().map(|(_, body)| body.len()).sum::<usize>() > MAX_BUNDLE {
            return Err(BundleError::Size);
        }
        let headers = files.iter().find(|(path, _)| path == "_headers").ok_or(BundleError::NoHeaders)?;
        let rules = rules(&String::from_utf8_lossy(&headers.1))?;
        let auth = auth_path.trim_start_matches('/');
        let mut served = HashMap::new();
        for (path, body) in files {
            if !path.split('/').all(segment_ok) {
                continue;
            }
            let first = path.split('/').next().unwrap_or_default();
            let under_auth = path.strip_prefix(auth).is_some_and(|r| r.is_empty() || r.starts_with('/'));
            if ["v1", "oauth", "healthz"].contains(&first) || under_auth {
                return Err(BundleError::Reserved(path));
            }
            let name = path.rsplit('/').next().unwrap_or_default();
            let extension = name.rsplit_once('.').map_or("", |(_, e)| e);
            let Some((_, content_type)) = TYPES.iter().find(|(e, _)| *e == extension) else {
                return Err(BundleError::Type(path));
            };
            let mut hasher = DefaultHasher::new();
            hasher.write(&body);
            let etag = HeaderValue::from_str(&format!("\"{:016x}-{:x}\"", hasher.finish(), body.len()))
                .map_err(|_| BundleError::Type(path.clone()))?;
            let file = File { body: Bytes::from(body), content_type: HeaderValue::from_static(content_type), etag };
            served.insert(path, file);
        }
        if !served.contains_key("index.html") {
            return Err(BundleError::NoIndex);
        }
        Ok(Self { files: served, rules })
    }

    fn find(&self, path: &str) -> Option<&File> {
        let rest = path.strip_prefix('/')?;
        if rest.is_empty() {
            return self.files.get("index.html");
        }
        let (rest, dir) = rest.strip_suffix('/').map_or((rest, false), |r| (r, true));
        if !rest.split('/').all(segment_ok) {
            return None;
        }
        let index = format!("{rest}/index.html");
        if dir { self.files.get(&index) } else { self.files.get(rest).or_else(|| self.files.get(&index)) }
    }

    fn headers(&self, path: &str, file: &File) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (pattern, name, value) in &self.rules {
            if pattern.matches(path) {
                headers.insert(name.clone(), value.clone());
            }
        }
        headers.insert(header::CONTENT_TYPE, file.content_type.clone());
        headers.insert(header::ETAG, file.etag.clone());
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(file.body.len()));
        headers
    }
}

fn segment_ok(segment: &str) -> bool {
    !segment.is_empty()
        && !segment.starts_with(['.', '_'])
        && segment.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn rules(text: &str) -> Result<Vec<(Pattern, HeaderName, HeaderValue)>, BundleError> {
    let mut out = Vec::new();
    let mut current = None;
    for (n, line) in text.lines().enumerate() {
        let bad = || BundleError::Headers(n + 1);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with([' ', '\t']) {
            current = Some(Pattern::parse(trimmed).ok_or_else(bad)?);
            continue;
        }
        let pattern = current.as_ref().ok_or_else(bad)?;
        let (name, value) = trimmed.split_once(':').ok_or_else(bad)?;
        let name = HeaderName::try_from(name.trim()).map_err(|_| bad())?;
        let value = HeaderValue::from_str(value.trim()).map_err(|_| bad())?;
        out.push((pattern.clone(), name, value));
    }
    Ok(out)
}

/// Answers a `GET` or `HEAD` for a file of the bundle; passes every other request to the API.
pub async fn serve(State(web): State<Arc<WebBundle>>, req: Request, next: Next) -> Response {
    let head = req.method() == Method::HEAD;
    let path = req.uri().path();
    let Some(file) = (head || req.method() == Method::GET).then(|| web.find(path)).flatten() else {
        return next.run(req).await;
    };
    let headers = web.headers(path, file);
    let fresh = req.headers().get(header::IF_NONE_MATCH).is_some_and(|tag| *tag == file.etag);
    let (status, body) = match (fresh, head) {
        (true, _) => (StatusCode::NOT_MODIFIED, Body::empty()),
        (false, true) => (StatusCode::OK, Body::empty()),
        (false, false) => (StatusCode::OK, Body::from(file.body.clone())),
    };
    let mut res = Response::new(body);
    *res.status_mut() = status;
    *res.headers_mut() = headers;
    if fresh {
        res.headers_mut().remove(header::CONTENT_LENGTH);
    }
    res
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        assert_eq!(Pattern::parse("/*"), Some(Pattern::All));
        assert_eq!(Pattern::parse("/a/*"), Some(Pattern::Prefix("/a/".into())));
        assert_eq!(Pattern::parse("/a"), Some(Pattern::Exact("/a".into())));
        for bad in ["*", "a", "/a*", "/:x", "/*/a", "/a b", "https://x.example.com/*"] {
            assert_eq!(Pattern::parse(bad), None, "{bad}");
        }
        assert!(Pattern::Prefix("/a/".into()).matches("/a/b"));
        assert!(!Pattern::Prefix("/a/".into()).matches("/ab"));
    }

    #[test]
    fn header_rules() {
        let r = rules("# page\n/*\n  X-A: 1\n\n/b\n\tX-B: two words\n").unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[1].2, "two words");
        assert_eq!(rules("  X-A: 1\n"), Err(BundleError::Headers(1)));
        assert_eq!(rules("/*\n  X-A\n"), Err(BundleError::Headers(2)));
        assert_eq!(rules("/*\n  Bad Name: 1\n"), Err(BundleError::Headers(2)));
        assert_eq!(rules("/*\n  X-A: a\u{7}\n"), Err(BundleError::Headers(2)));
        assert_eq!(rules("/x*\n"), Err(BundleError::Headers(1)));
    }

    impl PartialEq for File {
        fn eq(&self, other: &Self) -> bool {
            self.body == other.body
        }
    }

    impl fmt::Debug for File {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{:?}", self.body)
        }
    }

    fn bundle(extra: &[(&str, &str)]) -> Result<WebBundle, BundleError> {
        let mut files = vec![("index.html", "<!doctype html>"), ("_headers", "/*\n  X-A: 1\n")];
        files.extend_from_slice(extra);
        WebBundle::new(files.into_iter().map(|(p, b)| (p.into(), b.into())).collect(), "/v1/auth")
    }

    #[test]
    fn finds_files_and_indexes() {
        let web =
            bundle(&[("signup/index.html", "s"), ("style.css", "c"), (".well-known/secrets-server", "{}")]).unwrap();
        let body = |p: &str| web.find(p).map(|f| f.body.clone());
        assert_eq!(body("/"), Some(Bytes::from("<!doctype html>")));
        assert_eq!(body("/signup"), Some(Bytes::from("s")));
        assert_eq!(body("/signup/"), Some(Bytes::from("s")));
        assert_eq!(body("/style.css"), Some(Bytes::from("c")));
        assert_eq!(web.find("/style.css").unwrap().content_type, "text/css; charset=utf-8");
        for refused in [
            "/style.css/",
            "/_headers",
            "/.well-known/secrets-server",
            "/../index.html",
            "/signup/../index.html",
            "/./index.html",
            "//index.html",
            "/%2e%2e/index.html",
            "/signup%2findex.html",
            "/signup\\index.html",
            "/missing",
            "index.html",
            "",
        ] {
            assert_eq!(web.find(refused), None, "{refused}");
        }
    }

    #[test]
    fn refuses_bad_bundles() {
        assert_eq!(bundle(&[("v1/me", "x")]).err(), Some(BundleError::Reserved("v1/me".into())));
        assert_eq!(bundle(&[("oauth/x.html", "x")]).err(), Some(BundleError::Reserved("oauth/x.html".into())));
        assert_eq!(bundle(&[("run.sh", "x")]).err(), Some(BundleError::Type("run.sh".into())));
        assert_eq!(bundle(&[("README", "x")]).err(), Some(BundleError::Type("README".into())));
        assert_eq!(bundle(&[("a.css/b", "x")]).err(), Some(BundleError::Type("a.css/b".into())));
        let none: Vec<(String, Vec<u8>)> = vec![("_headers".into(), b"/*\n".to_vec())];
        assert_eq!(WebBundle::new(none, "/v1/auth").err(), Some(BundleError::NoIndex));
        let none: Vec<(String, Vec<u8>)> = vec![("index.html".into(), b"x".to_vec())];
        assert_eq!(WebBundle::new(none, "/v1/auth").err(), Some(BundleError::NoHeaders));
        let custom: Vec<(String, Vec<u8>)> = vec![
            ("index.html".into(), b"x".to_vec()),
            ("_headers".into(), Vec::new()),
            ("accounts/a.html".into(), b"x".to_vec()),
        ];
        assert_eq!(WebBundle::new(custom, "/accounts").err(), Some(BundleError::Reserved("accounts/a.html".into())));
        let big = vec![("index.html".into(), vec![0; MAX_BUNDLE]), ("_headers".into(), vec![0])];
        assert_eq!(WebBundle::new(big, "/v1/auth").err(), Some(BundleError::Size));
    }
}
