use std::future::Future;
use std::time::Duration;

use secrets_client::{Entropy, Error, Http, Request, Response};
use secrets_core::ports::{Clock, UnixTime};

const MAX_BODY: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UnixTime {
        UnixTime(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()))
    }
}

#[derive(Clone, Copy)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&self, buf: &mut [u8]) {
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
