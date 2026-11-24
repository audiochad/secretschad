use secrets_client::{Entropy, Error, Http, Request, Response};
use secrets_core::ports::{Clock, UnixTime};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Headers, RequestCredentials, RequestInit, RequestMode, RequestRedirect};

use crate::js::{buffer, bytes};

#[derive(Clone, Copy)]
pub struct BrowserClock;

impl Clock for BrowserClock {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn now(&self) -> UnixTime {
        UnixTime((js_sys::Date::now() / 1000.0) as u64)
    }
}

#[derive(Clone, Copy)]
pub struct BrowserEntropy;

impl Entropy for BrowserEntropy {
    fn fill(&self, buf: &mut [u8]) {
        if getrandom::fill(buf).is_err() {
            std::process::abort();
        }
    }
}

#[derive(Clone, Copy)]
pub struct Fetch;

async fn fetch(r: &Request) -> Option<Response> {
    let headers = Headers::new().ok()?;
    for (k, v) in &r.headers {
        headers.set(k, v).ok()?;
    }
    let init = RequestInit::new();
    init.set_method(r.method);
    init.set_headers(&headers);
    init.set_mode(RequestMode::Cors);
    init.set_credentials(RequestCredentials::Omit);
    init.set_redirect(RequestRedirect::Error);
    if !r.body.is_empty() {
        init.set_body(&buffer(&r.body));
    }
    let promise = web_sys::window()?.fetch_with_str_and_init(&r.url, &init);
    let res: web_sys::Response = JsFuture::from(promise).await.ok()?.dyn_into().ok()?;
    let dpop_nonce = res.headers().get("dpop-nonce").ok().flatten();
    let body = JsFuture::from(res.array_buffer().ok()?).await.ok()?;
    Some(Response { status: res.status(), dpop_nonce, body: bytes(&body) })
}

impl Http for Fetch {
    async fn send(&self, request: Request) -> Result<Response, Error> {
        fetch(&request).await.ok_or(Error::Network)
    }
}
