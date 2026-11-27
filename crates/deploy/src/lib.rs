//! What a deployment adds to the generic web bundle, and the files `secrets-server setup` writes. No I/O.
#![forbid(unsafe_code)]

mod setup;

pub use setup::{
    BINARY_PATH, CONFIG_PATH, DEFAULT_DATABASE, DEFAULT_LISTEN, Deployment, Options, Setup, SetupError, WORKER, setup,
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
pub fn page_headers(issuer: &str) -> [(&'static str, String); 7] {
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

/// `config.json`, `_headers` and `.well-known/secrets-server`: the files that make the generic bundle one site's.
pub fn web_files(site: &Site<'_>) -> [(&'static str, String); 3] {
    let Site { issuer, web, auth_path } = *site;
    let config = serde_json::json!({ "api_base": format!("{issuer}/v1"), "auth_path": auth_path, "issuer": issuer });
    let discovery = serde_json::json!({
        "issuer": issuer,
        "api_base": format!("{issuer}/v1"),
        "auth_path": auth_path,
        "web_app": web,
        "device_authorization_endpoint": format!("{issuer}/oauth/device_authorization"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "verification_uri": format!("{web}/device"),
        "protocol_versions": ["1"],
        "dpop_signing_alg_values_supported": ["EdDSA"],
        "server_version": env!("CARGO_PKG_VERSION"),
    });
    let page: String = page_headers(issuer).iter().flat_map(|(name, value)| ["  ", name, ": ", value, "\n"]).collect();
    let headers = format!("/*\n{page}/.well-known/secrets-server\n  Content-Type: application/json\n");
    [
        ("config.json", format!("{config}\n")),
        ("_headers", headers),
        (".well-known/secrets-server", format!("{discovery}\n")),
    ]
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const SITE: Site<'static> =
        Site { issuer: "https://secrets-api.example.com", web: "https://secrets.example.com", auth_path: AUTH_PATH };

    #[test]
    fn config_names_the_api() {
        let [(name, config), ..] = web_files(&SITE);
        assert_eq!(name, "config.json");
        assert_eq!(
            config,
            "{\"api_base\":\"https://secrets-api.example.com/v1\",\"auth_path\":\"/v1/auth\",\"issuer\":\"https://secrets-api.example.com\"}\n"
        );
    }

    #[test]
    fn discovery_is_the_wire_type() {
        let [.., (name, text)] = web_files(&SITE);
        assert_eq!(name, ".well-known/secrets-server");
        let doc: secrets_api::Discovery<'_> = serde_json::from_str(&text).unwrap();
        assert_eq!(doc.issuer, SITE.issuer);
        assert_eq!(doc.web_app, SITE.web);
        assert_eq!(doc.verification_uri, "https://secrets.example.com/device");
        assert_eq!(doc.token_endpoint, "https://secrets-api.example.com/oauth/token");
        assert_eq!(doc.server_version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn headers_allow_only_the_api() {
        let [_, (name, headers), _] = web_files(&SITE);
        assert_eq!(name, "_headers");
        assert!(headers.starts_with("/*\n  Content-Security-Policy: default-src 'none'; "));
        assert!(headers.contains("connect-src 'self' https://secrets-api.example.com;"));
        assert_eq!(headers.lines().filter(|l| l.starts_with("  ")).count(), 8);
        assert!(headers.ends_with("/.well-known/secrets-server\n  Content-Type: application/json\n"));
    }
}
