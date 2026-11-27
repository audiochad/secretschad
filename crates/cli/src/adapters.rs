use std::future::Future;
use std::time::Duration;

use auth_chad_client::Error;
use secrets_client::{Clock, Draws, Http, Request, Response};

const MAX_BODY: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct SystemClock;

fn seconds() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Clock for SystemClock {
    fn now(&self) -> auth_chad_core::UnixTime {
        auth_chad_core::UnixTime(seconds())
    }
}

impl secrets_core::ports::Clock for SystemClock {
    fn now(&self) -> secrets_core::ports::UnixTime {
        secrets_core::ports::UnixTime(seconds())
    }
}

#[derive(Clone, Copy)]
pub struct OsEntropy;

impl Draws for OsEntropy {
    fn fill(&mut self, _: &'static str, buf: &mut [u8]) {
        if getrandom::fill(buf).is_err() {
            std::process::abort();
        }
    }
}

#[derive(Clone)]
pub struct Net(ureq::Agent);

impl Net {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            .max_redirects(0)
            .build();
        Self(config.into())
    }
}

impl Http for Net {
    fn send(&self, r: Request) -> impl Future<Output = Result<Response, Error>> {
        let mut builder = ureq::http::Request::builder().method(r.method).uri(&r.url);
        for (k, v) in &r.headers {
            builder = builder.header(*k, v);
        }
        let result = builder.body(r.body).map_err(|_| Error::Network).and_then(|req| {
            let mut res = self.0.run(req).map_err(|_| Error::Network)?;
            let status = res.status().as_u16();
            let dpop_nonce = res.headers().get("dpop-nonce").and_then(|v| v.to_str().ok()).map(String::from);
            let body = res.body_mut().with_config().limit(MAX_BODY).read_to_vec().map_err(|_| Error::Network)?;
            Ok(Response { status, dpop_nonce, body })
        });
        std::future::ready(result)
    }
}

/// The program that opens an address. It gets the address as one argument, without a shell.
pub struct SystemBrowser;

impl crate::show::Opener for SystemBrowser {
    fn open(&self, url: &str) -> bool {
        let (program, first): (&str, &[&str]) = if cfg!(target_os = "macos") {
            ("open", &[])
        } else if cfg!(windows) {
            ("rundll32", &["url.dll,FileProtocolHandler"])
        } else {
            ("xdg-open", &[])
        };
        let null = std::process::Stdio::null;
        let mut command = std::process::Command::new(program);
        command.args(first).arg(url).stdin(null()).stdout(null()).stderr(null());
        command.env_remove("SECRETS_DEVICE").env_remove("SECRETS_DEVICE_FILE").spawn().is_ok()
    }
}

/// The GitHub CLI. `GH_DEBUG` would show what it sends.
pub struct SystemGh;

impl crate::github::Gh for SystemGh {
    fn run(&self, args: &[&str], input: &str) -> Option<crate::github::Ran> {
        use std::io::Write as _;
        use std::process::Stdio;
        let mut child = std::process::Command::new("gh")
            .args(args)
            .env_remove("SECRETS_DEVICE")
            .env_remove("SECRETS_DEVICE_FILE")
            .env_remove("GH_DEBUG")
            .env("GH_PROMPT_DISABLED", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let written = child.stdin.take().is_some_and(|mut pipe| pipe.write_all(input.as_bytes()).is_ok());
        let done = child.wait_with_output().ok()?;
        let ok = done.status.success() && (written || input.is_empty());
        Some(crate::github::Ran { ok, out: String::from_utf8_lossy(&done.stdout).into_owned() })
    }
}

/// The AWS CLI. It gets no secret from secrets-chad, and its answers stay in memory that is cleared.
pub struct SystemAws;

impl crate::aws::Aws for SystemAws {
    fn run(&self, args: &[&str]) -> Option<crate::aws::Ran> {
        use std::process::Stdio;
        let done = std::process::Command::new("aws")
            .args(args)
            .env_remove("SECRETS_DEVICE")
            .env_remove("SECRETS_DEVICE_FILE")
            .env("AWS_PAGER", "")
            .env("AWS_CLI_AUTO_PROMPT", "off")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .ok()?;
        let out = zeroize::Zeroizing::new(done.stdout);
        let text = std::str::from_utf8(&out)
            .map_or_else(|_| zeroize::Zeroizing::default(), |t| zeroize::Zeroizing::new(t.to_owned()));
        Some(crate::aws::Ran {
            ok: done.status.success(),
            out: text,
            err: String::from_utf8_lossy(&done.stderr).into_owned(),
        })
    }
}

pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
        std::thread::yield_now();
    }
}
