use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use axum::extract::{ConnectInfo, MatchedPath, Request, State};
use axum::http::{HeaderName, HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use secrets_core::encoding::b64_encode;
use secrets_core::ports::Clock;
use secrets_core::time::rfc3339;
use secrets_server_app::{App, Ports};

use crate::Fail;
use crate::error::Failure;

pub trait LogSink: Send + Sync + 'static {
    fn write_line(&self, line: &str);
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoLog;

impl LogSink for NoLog {
    fn write_line(&self, _: &str) {}
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogFormat {
    Json,
    Logfmt,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogField {
    Time,
    Method,
    Route,
    Status,
    DurationMs,
    Actor,
    ClientIp,
    RequestId,
    BytesIn,
    BytesOut,
}

impl LogField {
    pub const ALL: [Self; 10] = [
        Self::Time,
        Self::Method,
        Self::Route,
        Self::Status,
        Self::DurationMs,
        Self::Actor,
        Self::ClientIp,
        Self::RequestId,
        Self::BytesIn,
        Self::BytesOut,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Time => "time",
            Self::Method => "method",
            Self::Route => "route",
            Self::Status => "status",
            Self::DurationMs => "duration_ms",
            Self::Actor => "actor",
            Self::ClientIp => "client_ip",
            Self::RequestId => "request_id",
            Self::BytesIn => "bytes_in",
            Self::BytesOut => "bytes_out",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.name() == name)
    }

    const fn numeric(self) -> bool {
        matches!(self, Self::Status | Self::DurationMs | Self::BytesIn | Self::BytesOut)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RequestLogConfig {
    pub format: LogFormat,
    pub fields: Vec<LogField>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RateLimits {
    /// Calls of the account API without a login, per address, counted in the store.
    pub auth_per_minute: u32,
    /// Changes through this application's own routes, per address, counted in this process.
    pub writes_per_minute: u32,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self { auth_per_minute: 20, writes_per_minute: 600 }
    }
}

#[derive(Clone, Debug, Default)]
pub struct HttpOptions {
    pub request_log: Option<RequestLogConfig>,
    pub client_ip_header: Option<HeaderName>,
    pub rate_limits: RateLimits,
    pub hide_ips: bool,
    /// A web bundle to serve for the paths outside the API (server single origin).
    pub web_bundle: Option<Arc<crate::WebBundle>>,
}

#[derive(Clone, Copy)]
pub struct ClientIp(pub IpAddr);

/// `client_ip_header` is set, and the request has no usable value in it: the proxy does not set it.
#[derive(Clone, Copy)]
pub struct MissingClientIp;

#[derive(Clone, Default)]
pub struct ActorSlot(pub Arc<OnceLock<String>>);

const PRUNE_AT: usize = 16_384;

#[derive(Default)]
struct Limiter {
    buckets: Mutex<HashMap<IpAddr, (f64, u64)>>,
}

impl Limiter {
    #[allow(clippy::cast_precision_loss)]
    fn allow(&self, ip: IpAddr, per_minute: u32, now: u64) -> bool {
        let Ok(mut buckets) = self.buckets.lock() else { return false };
        let capacity = f64::from(per_minute);
        let rate = capacity / 60.0;
        if buckets.len() >= PRUNE_AT {
            buckets.retain(|_, (tokens, last)| *tokens + rate * (now.saturating_sub(*last) as f64) < capacity);
        }
        let (tokens, last) = buckets.entry(ip).or_insert((capacity, now));
        *tokens = (*tokens + rate * (now.saturating_sub(*last)) as f64).min(capacity);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub struct Ops<P: Ports, W> {
    app: Arc<App<P>>,
    options: HttpOptions,
    sink: W,
    limiter: Limiter,
}

impl<P: Ports, W: LogSink> Ops<P, W> {
    pub fn new(app: Arc<App<P>>, options: HttpOptions, sink: W) -> Self {
        Self { app, options, sink, limiter: Limiter::default() }
    }
}

/// A change through this application's own routes. The account API limits its own calls in the store.
fn is_write(method: &Method, route: &str, auth_path: &str) -> bool {
    let account = route.strip_prefix(auth_path).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    let safe = *method == Method::GET || *method == Method::HEAD || *method == Method::OPTIONS;
    !safe && !account && !route.starts_with("/oauth/") && !route.starts_with("/.well-known/")
}

fn client_ip(req: &Request, header: Option<&HeaderName>) -> Option<IpAddr> {
    if let Some(name) = header {
        let mut values = req.headers().get_all(name).iter();
        return match (values.next(), values.next()) {
            (Some(v), None) => v.to_str().ok().and_then(|v| v.trim().parse().ok()),
            _ => None,
        };
    }
    req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())
}

fn content_length(headers: &axum::http::HeaderMap) -> u64 {
    headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).unwrap_or(0)
}

pub(crate) struct Entry<'a> {
    time: &'a str,
    method: &'a str,
    route: &'a str,
    status: u16,
    duration_ms: u128,
    actor: &'a str,
    client_ip: &'a str,
    request_id: &'a str,
    bytes_in: u64,
    bytes_out: u64,
}

impl Entry<'_> {
    fn value(&self, field: LogField) -> String {
        match field {
            LogField::Time => self.time.into(),
            LogField::Method => self.method.into(),
            LogField::Route => self.route.into(),
            LogField::Status => self.status.to_string(),
            LogField::DurationMs => self.duration_ms.to_string(),
            LogField::Actor => self.actor.into(),
            LogField::ClientIp => self.client_ip.into(),
            LogField::RequestId => self.request_id.into(),
            LogField::BytesIn => self.bytes_in.to_string(),
            LogField::BytesOut => self.bytes_out.to_string(),
        }
    }
}

pub(crate) fn format_line(config: &RequestLogConfig, entry: &Entry<'_>) -> String {
    let mut out = String::with_capacity(160);
    match config.format {
        LogFormat::Json => {
            out.push('{');
            for (i, field) in config.fields.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let value = entry.value(*field);
                let value = if field.numeric() { value } else { serde_json::Value::String(value).to_string() };
                write!(out, "\"{}\":{value}", field.name()).ok();
            }
            out.push('}');
        }
        LogFormat::Logfmt => {
            for (i, field) in config.fields.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                let value = entry.value(*field);
                if value.is_empty() || value.contains([' ', '"', '=']) {
                    write!(out, "{}={}", field.name(), serde_json::Value::String(value)).ok();
                } else {
                    write!(out, "{}={value}", field.name()).ok();
                }
            }
        }
    }
    out
}

pub async fn middleware<P: Ports, W: LogSink>(
    State(ops): State<Arc<Ops<P, W>>>,
    mut req: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let now = ops.app.clock().now();
    let mut id = [0u8; 16];
    ops.app.random_fill(&mut id);
    let request_id = b64_encode(&id);
    let ip = client_ip(&req, ops.options.client_ip_header.as_ref());
    let route = req.extensions().get::<MatchedPath>().map_or("-", MatchedPath::as_str).to_owned();
    let method = req.method().clone();
    let per_minute = ops.options.rate_limits.writes_per_minute;
    let allowed = !is_write(&method, &route, &ops.app.settings().auth_path)
        || ops.limiter.allow(ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), per_minute, now.0);
    let slot = ActorSlot::default();
    req.extensions_mut().insert(slot.clone());
    if ip.is_none() && ops.options.client_ip_header.is_some() {
        req.extensions_mut().insert(MissingClientIp);
    }
    if let Some(ip) = ip.map(|i| i.to_canonical()) {
        req.extensions_mut().insert(ip);
        if !ops.options.hide_ips {
            req.extensions_mut().insert(ClientIp(ip));
        }
    }
    let bytes_in = content_length(req.headers());
    let mut res = if allowed {
        next.run(req).await
    } else {
        let mut res = ops.app.fail(Failure::RateLimited).into_response();
        res.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        res
    };
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        res.headers_mut().insert("x-request-id", value);
    }
    if let Some(config) = &ops.options.request_log {
        let time = rfc3339(now);
        let ip = ip.map_or_else(|| "-".to_owned(), |i| i.to_string());
        let entry = Entry {
            time: time.as_str(),
            method: method.as_str(),
            route: &route,
            status: res.status().as_u16(),
            duration_ms: started.elapsed().as_millis(),
            actor: slot.0.get().map_or("-", String::as_str),
            client_ip: &ip,
            request_id: &request_id,
            bytes_in,
            bytes_out: content_length(res.headers()),
        };
        ops.sink.write_line(&format_line(config, &entry));
    }
    res
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn entry() -> Entry<'static> {
        Entry {
            time: "2026-11-23T20:14:00Z",
            method: "GET",
            route: "/v1/projects/{p}/log",
            status: 200,
            duration_ms: 3,
            actor: "usr_01",
            client_ip: "203.0.113.7",
            request_id: "abc",
            bytes_in: 0,
            bytes_out: 512,
        }
    }

    #[test]
    fn json_and_logfmt_lines_follow_the_configured_fields() {
        let fields = vec![LogField::Time, LogField::Method, LogField::Route, LogField::Status, LogField::Actor];
        let json = format_line(&RequestLogConfig { format: LogFormat::Json, fields: fields.clone() }, &entry());
        assert_eq!(
            json,
            r#"{"time":"2026-11-23T20:14:00Z","method":"GET","route":"/v1/projects/{p}/log","status":200,"actor":"usr_01"}"#
        );
        let logfmt = format_line(&RequestLogConfig { format: LogFormat::Logfmt, fields }, &entry());
        assert_eq!(logfmt, "time=2026-11-23T20:14:00Z method=GET route=/v1/projects/{p}/log status=200 actor=usr_01");
        let all = format_line(&RequestLogConfig { format: LogFormat::Json, fields: LogField::ALL.to_vec() }, &entry());
        assert!(all.ends_with(r#""bytes_in":0,"bytes_out":512}"#));
    }

    #[test]
    fn field_names_round_trip() {
        for f in LogField::ALL {
            assert_eq!(LogField::parse(f.name()), Some(f));
        }
        assert_eq!(LogField::parse("query"), None);
    }

    #[test]
    fn client_ip_never_trusts_a_list() {
        let name = HeaderName::from_static("x-real-ip");
        let ip = |values: &[&str]| {
            let mut b = Request::builder();
            for v in values {
                b = b.header("x-real-ip", *v);
            }
            client_ip(&b.body(axum::body::Body::empty()).unwrap(), Some(&name))
        };
        assert_eq!(ip(&["203.0.113.7"]), "203.0.113.7".parse().ok());
        assert_eq!(ip(&["2001:db8::1"]), "2001:db8::1".parse().ok());
        assert_eq!(ip(&["198.51.100.1, 203.0.113.7"]), None);
        assert_eq!(ip(&["198.51.100.1", "203.0.113.7"]), None);
        assert_eq!(ip(&["nope"]), None);
        assert_eq!(ip(&[]), None);
    }

    #[test]
    fn writes() {
        assert!(!is_write(&Method::POST, "/v1/auth/login/finish", "/v1/auth"), "the account API limits itself");
        assert!(!is_write(&Method::POST, "/v1/auth", "/v1/auth"));
        assert!(!is_write(&Method::POST, "/oauth/token", "/v1/auth"));
        assert!(is_write(&Method::POST, "/v1/authors", "/v1/auth"), "only below the path");
        assert!(is_write(&Method::PUT, "/v1/projects/{p}/envs/{e}/secrets", "/v1/auth"));
        assert!(!is_write(&Method::GET, "/v1/projects/{p}/log", "/v1/auth"));
    }

    #[test]
    fn token_bucket() {
        let l = Limiter::default();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));
        for _ in 0..3 {
            assert!(l.allow(ip, 3, 100));
        }
        assert!(!l.allow(ip, 3, 100));
        assert!(l.allow(other, 3, 100));
        assert!(!l.allow(ip, 3, 119));
        assert!(l.allow(ip, 3, 120));
    }
}
