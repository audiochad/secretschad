use auth_chad_core::DeviceId;
use auth_chad_dpop::{Target, assertion, prove};
use secrets_api::{Discovery, OAuthErrorResponse, PROTOCOL_VERSION, Problem, RenewResponse, TokenResponse};
use secrets_core::id::{Device, Id};
use secrets_core::keys::SigningKey;
use secrets_core::ports::{Clock, UnixTime};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::Error;
use crate::ports::{Entropy, EntropyRng, Http, Request, Response};

pub const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const RENEW_MARGIN_SECS: u64 = 30;

fn is_local(rest: &str) -> bool {
    ["localhost", "127.0.0.1", "[::1]"]
        .iter()
        .any(|h| rest == *h || rest.strip_prefix(h).is_some_and(|p| p.starts_with(':')))
}

fn base_url(host: &str) -> Result<String, Error> {
    let invalid = Err(Error::Invalid("the host must be a host name, an https:// origin, or http:// on localhost"));
    let (scheme, rest) = host.split_once("://").unwrap_or(("https", host));
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let plain = !rest.is_empty() && !rest.contains(['/', '?', '#', '@', ' ', '\\']);
    match scheme {
        "https" if plain => Ok(format!("https://{rest}")),
        "http" if plain && is_local(rest) => Ok(format!("http://{rest}")),
        _ => invalid,
    }
}

pub async fn discover<H: Http>(http: &H, host: &str) -> Result<Discovery<'static>, Error> {
    let url = format!("{}/.well-known/secrets-server", base_url(host)?);
    let res = http.send(Request { method: "GET", url, headers: Vec::new(), body: Vec::new() }).await?;
    if res.status != 200 {
        return Err(Error::NotFound("no secrets server at this host"));
    }
    let doc: Discovery<'static> = serde_json::from_slice(&res.body).map_err(|_| Error::Response)?;
    if !doc.protocol_versions.iter().any(|v| v == PROTOCOL_VERSION) {
        return Err(Error::Protocol);
    }
    let issuer = base_url(&doc.issuer)?;
    if issuer != doc.issuer
        || doc.api_base != format!("{issuer}/v1")
        || doc.token_endpoint != format!("{issuer}/oauth/token")
    {
        return Err(Error::Response);
    }
    Ok(doc)
}

pub fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut out = String::new();
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        for b in v.bytes() {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                out.push(char::from(b));
            } else {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                for n in [b >> 4, b & 15] {
                    out.push(char::from(HEX.get(usize::from(n)).copied().unwrap_or(b'0')));
                }
            }
        }
    }
    out.into_bytes()
}

struct Token {
    value: Zeroizing<String>,
    expires: UnixTime,
}

pub struct Api<H, C, E> {
    pub http: H,
    pub clock: C,
    pub entropy: E,
    issuer: String,
    key: SigningKey,
    device: Option<Id<Device>>,
    token: Option<Token>,
    nonce: Option<String>,
}

#[derive(Clone, Copy)]
pub struct Call<'a> {
    pub method: &'static str,
    pub path: &'a str,
    pub query: &'a str,
    pub if_match: Option<u64>,
}

impl<'a> Call<'a> {
    pub const fn get(path: &'a str) -> Self {
        Self { method: "GET", path, query: "", if_match: None }
    }

    pub const fn post(path: &'a str) -> Self {
        Self { method: "POST", path, query: "", if_match: None }
    }

    pub const fn delete(path: &'a str) -> Self {
        Self { method: "DELETE", path, query: "", if_match: None }
    }

    pub const fn put(path: &'a str) -> Self {
        Self { method: "PUT", path, query: "", if_match: None }
    }
}

fn problem_code(res: &Response) -> Option<String> {
    serde_json::from_slice::<Problem<'_>>(&res.body).ok().map(|p| p.code.into_owned())
}

fn oauth_code(res: &Response) -> Option<String> {
    serde_json::from_slice::<OAuthErrorResponse>(&res.body).ok().map(|e| e.error)
}

impl<H: Http, C: Clock, E: Entropy> Api<H, C, E> {
    pub const fn new(http: H, clock: C, entropy: E, issuer: String, key: SigningKey) -> Self {
        Self { http, clock, entropy, issuer, key, device: None, token: None, nonce: None }
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub const fn rng(&self) -> EntropyRng<'_, E> {
        EntropyRng(&self.entropy)
    }

    pub fn set_device(&mut self, device: Id<Device>) {
        self.device = Some(device);
    }

    pub fn session_key(&self) -> Zeroizing<[u8; 32]> {
        self.key.seed()
    }

    pub fn session_token(&self) -> Option<(&str, UnixTime)> {
        self.token.as_ref().map(|t| (t.value.as_str(), t.expires))
    }

    pub fn resume(&mut self, token: String, expires: UnixTime) {
        self.token = Some(Token { value: Zeroizing::new(token), expires });
    }

    pub fn set_token(&mut self, value: String, expires_in: u64) {
        let expires = UnixTime(self.clock.now().0.saturating_add(expires_in));
        self.token = Some(Token { value: Zeroizing::new(value), expires });
    }

    fn signer(&self) -> auth_chad_keys::SigningKey {
        auth_chad_keys::SigningKey::ed25519(&self.key.seed())
    }

    fn now(&self) -> auth_chad_core::UnixTime {
        auth_chad_core::UnixTime(self.clock.now().0)
    }

    async fn attempt(
        &mut self,
        call: Call<'_>,
        token: Option<&str>,
        content_type: Option<&'static str>,
        body: &[u8],
    ) -> Result<Response, Error> {
        let mut last = None;
        for _ in 0..2 {
            let url = format!("{}{}", self.issuer, call.path);
            let target = Target { method: call.method, path: call.path, token };
            let mut dice = EntropyRng(&self.entropy);
            let proof = prove(&self.signer(), self.now(), &mut dice, &self.issuer, target, self.nonce.as_deref())
                .map_err(|_| Error::Response)?;
            let mut headers = vec![("dpop", proof)];
            if let Some(t) = token {
                headers.push(("authorization", format!("DPoP {t}")));
            }
            if let Some(t) = content_type {
                headers.push(("content-type", t.into()));
            }
            if let Some(seq) = call.if_match {
                headers.push(("if-match", format!("\"log:{seq}\"")));
            }
            let url = if call.query.is_empty() { url } else { format!("{url}?{}", call.query) };
            let res = self.http.send(Request { method: call.method, url, headers, body: body.to_vec() }).await?;
            if let Some(n) = &res.dpop_nonce {
                self.nonce = Some(n.clone());
            }
            let code = if res.status < 400 { None } else { problem_code(&res).or_else(|| oauth_code(&res)) };
            let retry = code.as_deref() == Some("use_dpop_nonce");
            last = Some(res);
            if !retry {
                break;
            }
        }
        last.ok_or(Error::Network)
    }

    pub async fn oauth<T: DeserializeOwned>(&mut self, path: &str, pairs: &[(&str, &str)]) -> Result<T, Error> {
        let body = form(pairs);
        let res = self.attempt(Call::post(path), None, Some("application/x-www-form-urlencoded"), &body).await?;
        if res.status == 200 {
            return serde_json::from_slice(&res.body).map_err(|_| Error::Response);
        }
        match oauth_code(&res) {
            Some(code) => Err(Error::OAuth(code)),
            None => Err(Error::Status { status: res.status, code: problem_code(&res).unwrap_or_default() }),
        }
    }

    pub async fn public<B: Serialize, T: DeserializeOwned>(&mut self, path: &str, body: &B) -> Result<T, Error> {
        let body = serde_json::to_vec(body).map_err(|_| Error::Response)?;
        let res = self.attempt(Call::post(path), None, Some("application/json"), &body).await?;
        if res.status == 200 {
            return serde_json::from_slice(&res.body).map_err(|_| Error::Response);
        }
        Err(Error::Status { status: res.status, code: problem_code(&res).unwrap_or_default() })
    }

    async fn renew_session(&mut self) -> Result<(), Error> {
        let token = self.token.as_ref().map(|t| t.value.clone()).ok_or(Error::OAuth("not_logged_in".into()))?;
        let res = self.attempt(Call::post("/v1/session/renew"), Some(&token), None, &[]).await?;
        match res.status {
            200 => {
                let new: RenewResponse = serde_json::from_slice(&res.body).map_err(|_| Error::Response)?;
                self.set_token(new.access_token, new.expires_in);
                Ok(())
            }
            401 | 403 => {
                self.token = None;
                Err(Error::LoggedOut)
            }
            status => Err(Error::Status { status, code: problem_code(&res).unwrap_or_default() }),
        }
    }

    pub async fn renew(&mut self) -> Result<(), Error> {
        if self.device.is_none() {
            return self.renew_session().await;
        }
        let device = self.device.ok_or(Error::OAuth("not_logged_in".into()))?;
        let url = format!("{}/oauth/token", self.issuer);
        let subject = DeviceId(*device.as_bytes()).to_string();
        let mut dice = EntropyRng(&self.entropy);
        let assertion =
            assertion(&self.signer(), self.now(), &mut dice, &subject, &url).map_err(|_| Error::Response)?;
        let token: TokenResponse =
            self.oauth("/oauth/token", &[("grant_type", JWT_BEARER), ("assertion", &assertion)]).await?;
        if token.device_id != device {
            return Err(Error::Integrity("the server answered for another device"));
        }
        self.set_token(token.access_token, token.expires_in);
        Ok(())
    }

    async fn current_token(&mut self) -> Result<Zeroizing<String>, Error> {
        let limit = self.clock.now().0.saturating_add(RENEW_MARGIN_SECS);
        if self.token.as_ref().is_none_or(|t| t.expires.0 <= limit) {
            self.renew().await?;
        }
        self.token.as_ref().map(|t| t.value.clone()).ok_or(Error::OAuth("not_logged_in".into()))
    }

    async fn authorized(&mut self, call: Call<'_>, body: &[u8], json: bool) -> Result<Response, Error> {
        let content_type = json.then_some("application/json");
        let token = self.current_token().await?;
        let mut res = self.attempt(call, Some(&token), content_type, body).await?;
        if res.status == 401 && problem_code(&res).as_deref() == Some("step_up_required") {
            return Err(Error::StepUp);
        }
        if res.status == 401 {
            self.renew().await?;
            let token = self.current_token().await?;
            res = self.attempt(call, Some(&token), content_type, body).await?;
        }
        if res.status < 300 {
            return Ok(res);
        }
        match problem_code(&res).unwrap_or_default() {
            code if code == "rotation_required" => Err(Error::RotationRequired),
            code => Err(Error::Status { status: res.status, code }),
        }
    }

    pub async fn fetch<T: DeserializeOwned>(&mut self, call: Call<'_>) -> Result<T, Error> {
        let res = self.authorized(call, &[], false).await?;
        serde_json::from_slice(&res.body).map_err(|_| Error::Response)
    }

    pub async fn discard(&mut self, call: Call<'_>) -> Result<(), Error> {
        self.authorized(call, &[], false).await.map(|_| ())
    }

    pub async fn answer<B: Serialize, T: DeserializeOwned>(&mut self, call: Call<'_>, body: &B) -> Result<T, Error> {
        let body = serde_json::to_vec(body).map_err(|_| Error::Response)?;
        let res = self.authorized(call, &body, true).await?;
        serde_json::from_slice(&res.body).map_err(|_| Error::Response)
    }

    pub async fn submit<B: Serialize>(&mut self, call: Call<'_>, body: &B) -> Result<(), Error> {
        let body = serde_json::to_vec(body).map_err(|_| Error::Response)?;
        self.authorized(call, &body, true).await.map(|_| ())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(base_url("secrets.example.com").unwrap(), "https://secrets.example.com");
        assert_eq!(base_url("https://secrets.example.com/").unwrap(), "https://secrets.example.com");
        assert_eq!(base_url("secrets.example.com:8443").unwrap(), "https://secrets.example.com:8443");
        for ok in ["http://localhost:8470", "http://127.0.0.1:1", "http://[::1]:2", "http://localhost"] {
            assert_eq!(base_url(ok).unwrap(), ok);
        }
        for bad in [
            "",
            "http://secrets.example.com",
            "http://localhost.evil.com",
            "https://",
            "ftp://x",
            "https://a/b",
            "https://u@a",
            "a b",
        ] {
            assert!(base_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn form_encoding() {
        assert_eq!(form(&[("a", "x y&z=1"), ("b", "é-._~")]), b"a=x%20y%26z%3D1&b=%C3%A9-._~");
        assert_eq!(form(&[]), b"");
    }
}
