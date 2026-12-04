//! What a deployment adds to the generic web bundle, and the files `secrets-server setup` writes. No I/O.
#![forbid(unsafe_code)]

mod brand;
mod setup;

use std::borrow::Cow;

use secrets_api::Discovery;
use serde::Serialize;

pub use brand::{BrandError, BrandOptions, LOGO_MAX, Logo, svg_ok};
pub use secrets_api::WebBrand;
pub use setup::{
    BINARY_PATH, CONFIG_PATH, DEFAULT_DATABASE, DEFAULT_LISTEN, Deployment, MailWorker, Options, Setup, SetupError,
    WORKER, setup,
};

/// Where the account API is, below the issuer, when a deployment does not say.
pub const AUTH_PATH: &str = "/v1/auth";

/// The URLs that a web bundle's per-domain files name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Site<'a> {
    pub issuer: &'a str,
    pub web: &'a str,
    pub auth_path: &'a str,
}

/// The headers of every page of the web app.
fn page_headers(issuer: &str) -> [(&'static str, String); 7] {
    [
        (
            "Content-Security-Policy",
            format!(
                "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self' {issuer}; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            ),
        ),
        ("Strict-Transport-Security", "max-age=63072000".into()),
        ("X-Content-Type-Options", "nosniff".into()),
        ("Referrer-Policy", "no-referrer".into()),
        ("Cross-Origin-Opener-Policy", "same-origin".into()),
        (
            "Permissions-Policy",
            "publickey-credentials-create=(self), publickey-credentials-get=(self), camera=(), microphone=(), geolocation=()"
                .into(),
        ),
        ("Cache-Control", "public, no-cache, no-transform".into()),
    ]
}

/// `config.json` of the web app. A struct keeps the order of the keys the same in every build: Cargo unifies the
/// features of `serde_json` across a build, and `preserve_order` changes the order of a `serde_json::Map`.
#[derive(Serialize)]
struct Config<'a> {
    api_base: String,
    auth_path: &'a str,
    #[serde(skip_serializing_if = "WebBrand::is_empty")]
    brand: &'a WebBrand<'a>,
    issuer: &'a str,
}

/// `config.json`, `_headers` and `.well-known/secrets-server`: the files that make the generic bundle one site's.
/// `config.json` has a `brand` object when `brand` sets a field.
pub fn web_files(site: &Site<'_>, brand: &WebBrand<'_>) -> [(&'static str, String); 3] {
    let Site { issuer, web, auth_path } = *site;
    let config = Config { api_base: format!("{issuer}/v1"), auth_path, brand, issuer };
    let list = |items: &[&'static str]| Cow::Owned(items.iter().map(|i| Cow::Borrowed(*i)).collect());
    let discovery = Discovery {
        issuer: issuer.into(),
        api_base: format!("{issuer}/v1").into(),
        auth_path: auth_path.into(),
        web_app: web.into(),
        device_authorization_endpoint: format!("{issuer}/oauth/device_authorization").into(),
        token_endpoint: format!("{issuer}/oauth/token").into(),
        verification_uri: format!("{web}/device").into(),
        protocol_versions: list(&["1"]),
        dpop_signing_alg_values_supported: list(&["EdDSA"]),
        server_version: env!("CARGO_PKG_VERSION").into(),
    };
    let page: String = page_headers(issuer).iter().flat_map(|(name, value)| ["  ", name, ": ", value, "\n"]).collect();
    let headers = format!("/*\n{page}/.well-known/secrets-server\n  Content-Type: application/json\n");
    [("config.json", json(&config)), ("_headers", headers), (".well-known/secrets-server", json(&discovery))]
}

/// One line of JSON. These types always encode.
fn json(value: &impl Serialize) -> String {
    serde_json::to_string(value).map_or_default(|text| text + "\n")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const SITE: Site<'static> =
        Site { issuer: "https://secrets-api.example.com", web: "https://secrets.example.com", auth_path: AUTH_PATH };

    #[test]
    fn config_names_the_api() {
        let [(name, config), ..] = web_files(&SITE, &WebBrand::default());
        assert_eq!(name, "config.json");
        assert_eq!(
            config,
            "{\"api_base\":\"https://secrets-api.example.com/v1\",\"auth_path\":\"/v1/auth\",\"issuer\":\"https://secrets-api.example.com\"}\n"
        );
    }

    #[test]
    fn config_has_the_brand_it_is_given() {
        let brand = WebBrand { name: Some("Example Vault".into()), css: true, ..WebBrand::default() };
        let [(_, config), ..] = web_files(&SITE, &brand);
        assert!(config.contains(",\"brand\":{\"css\":true,\"name\":\"Example Vault\"},"), "{config}");
        let read: secrets_api::WebBrandConfig<'_> = serde_json::from_str(&config).unwrap();
        assert_eq!(read.valid(), Some(brand));
    }

    #[test]
    fn discovery_is_the_wire_type() {
        let [.., (name, text)] = web_files(&SITE, &WebBrand::default());
        assert_eq!(name, ".well-known/secrets-server");
        assert!(text.starts_with("{\"issuer\":\"https://secrets-api.example.com\",\"api_base\":"), "{text}");
        let doc: secrets_api::Discovery<'_> = serde_json::from_str(&text).unwrap();
        assert_eq!(doc.issuer, SITE.issuer);
        assert_eq!(doc.web_app, SITE.web);
        assert_eq!(doc.verification_uri, "https://secrets.example.com/device");
        assert_eq!(doc.token_endpoint, "https://secrets-api.example.com/oauth/token");
        assert_eq!(doc.server_version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn headers_allow_only_the_api() {
        let [_, (name, headers), _] = web_files(&SITE, &WebBrand::default());
        assert_eq!(name, "_headers");
        assert!(headers.starts_with("/*\n  Content-Security-Policy: default-src 'none'; "));
        assert!(headers.contains("connect-src 'self' https://secrets-api.example.com;"));
        assert_eq!(headers.lines().filter(|l| l.starts_with("  ")).count(), 8);
        assert!(headers.ends_with("/.well-known/secrets-server\n  Content-Type: application/json\n"));
    }
}
