use auth_chad_client::Client;
use auth_chad_core::UserId;
use secrets_api::{AUTH_PATH, Discovery, PROTOCOL_VERSION};
use secrets_core::id::{Device, Id, User};
use secrets_core::keys::SigningKey;
use secrets_core::ports::UnixTime;
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::Error;
use crate::ports::{Clock, Draws, Http, Request, Response, Rng, Tick};

/// The namespace of the account API.
pub const NAMESPACE: &str = "secrets/v1";

fn is_local(rest: &str) -> bool {
    ["localhost", "127.0.0.1", "[::1]"]
        .iter()
        .any(|h| rest == *h || rest.strip_prefix(h).is_some_and(|p| p.starts_with(':')))
}

fn base_url(host: &str) -> Result<String, Error> {
    let invalid = Err(Error::Invalid(
        "the host must be a host name, an https:// origin, or http:// on localhost, without a path",
    ));
    let (scheme, rest) = host.split_once("://").unwrap_or(("https", host));
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let plain = !rest.is_empty() && !rest.contains(['/', '?', '#', '@', ' ', '\\']);
    match scheme {
        "https" if plain => Ok(format!("https://{rest}")),
        "http" if plain && is_local(rest) => Ok(format!("http://{rest}")),
        _ => invalid,
    }
}

/// The canonical form of a host, the key of a login on a computer: lower case, without `https://`, without the
/// default port and without a trailing `/`. `http://` stays in the key: it is allowed on localhost only, and a server
/// there over http is another server than one over https. A path, query, fragment or user is refused, because a
/// server answers at the root of its origin and a host with a path is a mistake.
pub fn host_key(host: &str) -> Result<String, Error> {
    let url = base_url(&host.trim().to_ascii_lowercase())?;
    if let Some(rest) = url.strip_prefix("https://") {
        Ok(rest.strip_suffix(":443").unwrap_or(rest).to_owned())
    } else {
        Ok(url.strip_suffix(":80").unwrap_or(&url).to_owned())
    }
}

/// A path below the issuer: `/`, then lower-case letters, digits, `-`, `_` and `/`.
fn path_ok(path: &str) -> bool {
    path.len() > 1
        && path.starts_with('/')
        && !path.ends_with('/')
        && path.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_/".contains(&b))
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
        || !path_ok(&doc.auth_path)
    {
        return Err(Error::Response);
    }
    Ok(doc)
}

/// The text of a user in the envelopes of the identity key: this application's form of the ID.
fn label(user: UserId) -> String {
    Id::<User>::from_bytes(user.0).encode().as_str().to_owned()
}

/// One account's (or one device's) connection to one server: the account API of authchad, and this application's own
/// routes with the same login.
pub struct Api<H, C, D> {
    pub client: Client<H, C, D>,
    issuer: String,
    mount: Option<String>,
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

fn parse<T: DeserializeOwned>(res: &Response) -> Result<T, Error> {
    serde_json::from_slice(&res.body).map_err(|_| Error::Response)
}

impl<H: Http, C: Clock, D: Draws + Clone> Api<H, C, D> {
    /// `key` is this client's own key: a device key, or the key of a browser session. Calls of the account API find it
    /// in the server's discovery document when they first need it. Logins, signups and passkeys use the path that
    /// [`Api::with_mount`] gives, by default [`AUTH_PATH`].
    pub fn new(http: H, clock: C, draws: D, issuer: String, key: &SigningKey) -> Self {
        let key = auth_chad_keys::SigningKey::ed25519(&key.seed());
        let client = Client::new(http, clock, draws, &issuer, NAMESPACE, key).with_label(label).mounted_at(AUTH_PATH);
        Self { client, issuer, mount: None }
    }

    /// Where the server has the account API, from its discovery document.
    #[must_use]
    pub fn with_mount(mut self, mount: &str) -> Self {
        self.client = self.client.mounted_at(mount);
        self.mount = Some(mount.into());
        self
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn rng(&self) -> Rng<D> {
        Rng(self.client.draws.clone())
    }

    pub const fn clock(&self) -> Tick<'_, C> {
        Tick(&self.client.clock)
    }

    pub const fn set_device(&mut self, device: Id<Device>) {
        self.client.set_device(auth_chad_core::DeviceId(*device.as_bytes()));
    }

    /// The seed of this client's key, to keep it with the session.
    pub fn session_key(&self) -> Zeroizing<[u8; 32]> {
        self.client.key().seed().unwrap_or_default()
    }

    pub fn session_token(&self) -> Option<(&str, UnixTime)> {
        self.client.token().map(|(t, end)| (t, UnixTime(end.0)))
    }

    pub fn resume(&mut self, token: String, expires: UnixTime) {
        self.client.resume(token, auth_chad_core::UnixTime(expires.0));
    }

    pub async fn renew(&mut self) -> Result<(), Error> {
        Ok(self.client.renew().await?)
    }

    /// The path of the account API, from the discovery document if nobody gave it.
    async fn mount(&mut self) -> Result<String, Error> {
        if let Some(mount) = &self.mount {
            return Ok(mount.clone());
        }
        let found = discover(&self.client.http, &self.issuer).await.map_or_else(|_| AUTH_PATH.into(), |d| d.auth_path);
        let mount = found.into_owned();
        self.mount = Some(mount.clone());
        Ok(mount)
    }

    pub(crate) async fn account(&mut self, path: &str) -> Result<String, Error> {
        Ok(format!("{}{path}", self.mount().await?))
    }

    async fn send(&mut self, call: Call<'_>, body: Option<&[u8]>) -> Result<Response, Error> {
        let path = if call.query.is_empty() { call.path.to_owned() } else { format!("{}?{}", call.path, call.query) };
        let headers: Vec<(&'static str, String)> =
            call.if_match.map(|seq| ("if-match", format!("\"log:{seq}\""))).into_iter().collect();
        Ok(self.client.call_with(call.method, &path, &headers, body).await?)
    }

    pub async fn fetch<T: DeserializeOwned>(&mut self, call: Call<'_>) -> Result<T, Error> {
        parse(&self.send(call, None).await?)
    }

    pub async fn discard(&mut self, call: Call<'_>) -> Result<(), Error> {
        self.send(call, None).await.map(|_| ())
    }

    pub async fn answer<B: Serialize, T: DeserializeOwned>(&mut self, call: Call<'_>, body: &B) -> Result<T, Error> {
        let body = serde_json::to_vec(body).map_err(|_| Error::Response)?;
        parse(&self.send(call, Some(&body)).await?)
    }

    pub async fn submit<B: Serialize>(&mut self, call: Call<'_>, body: &B) -> Result<(), Error> {
        let body = serde_json::to_vec(body).map_err(|_| Error::Response)?;
        self.send(call, Some(&body)).await.map(|_| ())
    }

    /// A `GET` on the account API.
    pub(crate) async fn account_get<T: DeserializeOwned>(&mut self, path: &str) -> Result<T, Error> {
        let path = self.account(path).await?;
        self.fetch(Call::get(&path)).await
    }

    /// A change on the account API, with a JSON body if one is given.
    pub(crate) async fn account_send<B: Serialize>(
        &mut self,
        method: &'static str,
        path: &str,
        body: Option<&B>,
    ) -> Result<Response, Error> {
        let path = self.account(path).await?;
        let call = Call { method, ..Call::get(&path) };
        let body = body.map(serde_json::to_vec).transpose().map_err(|_| Error::Response)?;
        self.send(call, body.as_deref()).await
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
    fn host_keys() {
        for (given, key) in [
            ("secrets.example.com", "secrets.example.com"),
            ("https://secrets.example.com", "secrets.example.com"),
            ("https://secrets.example.com/", "secrets.example.com"),
            ("secrets.example.com/", "secrets.example.com"),
            ("HTTPS://Secrets.Example.COM/", "secrets.example.com"),
            (" secrets.example.com\n", "secrets.example.com"),
            ("secrets.example.com:443", "secrets.example.com"),
            ("https://secrets.example.com:8443/", "secrets.example.com:8443"),
            ("http://localhost:8470", "http://localhost:8470"),
            ("HTTP://LocalHost:8470/", "http://localhost:8470"),
            ("http://127.0.0.1:1", "http://127.0.0.1:1"),
            ("http://[::1]:2/", "http://[::1]:2"),
            ("http://localhost:80", "http://localhost"),
            ("localhost:8470", "localhost:8470"),
        ] {
            assert_eq!(host_key(given).unwrap(), key, "{given}");
            assert_eq!(host_key(key).unwrap(), key, "{key} is canonical");
            assert!(base_url(key).is_ok(), "{key}");
        }
        for bad in [
            "",
            "https://secrets.example.com/v1",
            "secrets.example.com/path",
            "secrets.example.com?x=1",
            "https://secrets.example.com#x",
            "http://secrets.example.com",
            "https://u@secrets.example.com",
        ] {
            assert!(host_key(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn account_paths() {
        assert!(path_ok("/v1/auth") && path_ok("/accounts"));
        for bad in ["", "/", "v1/auth", "/v1/auth/", "/x?y", "https://evil.example.com"] {
            assert!(!path_ok(bad), "{bad}");
        }
    }

    #[test]
    fn users_in_envelopes_have_this_application_s_form() {
        assert_eq!(label(UserId([0; 16])), Id::<User>::from_bytes([0; 16]).to_string());
        assert!(label(UserId([1; 16])).starts_with("usr_"));
    }
}
