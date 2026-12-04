use std::borrow::Cow;

use secrets_core::brand::{logo_path_ok, name_ok};
use serde::{Deserialize, Serialize};

/// The `brand` object of the web app's `config.json`. Without it, or when one field is not valid, the page keeps its
/// own brand.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebBrand<'a> {
    // The fields are in the order of their names: `secrets-deploy` writes `config.json` in this order, as a
    // `serde_json::Map` without `preserve_order` did before.
    /// Whether the page loads `/brand.css` after its own style sheet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub css: bool,
    /// Whether the wordmark ends with the accent dot. Without it, it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dot: Option<bool>,
    /// A path of the web app, such as `/brand/logo.svg`, in place of the key icon.
    #[serde(default, borrow, skip_serializing_if = "Option::is_none")]
    pub logo: Option<Cow<'a, str>>,
    /// The product name, in the title and the header.
    #[serde(default, borrow, skip_serializing_if = "Option::is_none")]
    pub name: Option<Cow<'a, str>>,
}

impl WebBrand<'_> {
    pub fn valid(&self) -> bool {
        self.name.as_deref().is_none_or(name_ok) && self.logo.as_deref().is_none_or(logo_path_ok)
    }

    pub fn is_empty(&self) -> bool {
        self == &WebBrand::default()
    }
}

/// The part of `config.json` that the page reads for its brand. Other fields stay unread.
#[derive(Clone, PartialEq, Eq, Debug, Default, Deserialize)]
pub struct WebBrandConfig<'a> {
    #[serde(default, borrow)]
    pub brand: Option<WebBrand<'a>>,
}

impl<'a> WebBrandConfig<'a> {
    /// The brand, when it is there and valid.
    pub fn valid(self) -> Option<WebBrand<'a>> {
        self.brand.filter(WebBrand::valid)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn read(json: &str) -> Option<WebBrand<'_>> {
        serde_json::from_str::<WebBrandConfig<'_>>(json).ok()?.valid()
    }

    #[test]
    fn reads_the_brand_of_a_config() {
        let full = r#"{"issuer":"https://secrets.example.com","brand":{"name":"Example Vault","dot":false,"logo":"/brand/logo.svg","css":true}}"#;
        let brand = read(full).unwrap();
        assert_eq!(brand.name.as_deref(), Some("Example Vault"));
        assert_eq!((brand.dot, brand.logo.as_deref(), brand.css), (Some(false), Some("/brand/logo.svg"), true));
        assert_eq!(read(r#"{"issuer":"https://secrets.example.com"}"#), None);
        assert_eq!(read(r#"{"brand":{}}"#), Some(WebBrand::default()));
        assert!(read(r#"{"brand":{}}"#).unwrap().is_empty());
    }

    #[test]
    fn refuses_a_brand_that_is_not_valid() {
        for bad in [
            r#"{"brand":{"name":""}}"#,
            r#"{"brand":{"name":"<b>x</b>"}}"#,
            r#"{"brand":{"name":"a\nb"}}"#,
            r#"{"brand":{"logo":"https://evil.example.com/logo.svg"}}"#,
            r#"{"brand":{"logo":"//evil.example.com/logo.svg"}}"#,
            r#"{"brand":{"logo":"/brand/logo.gif"}}"#,
            r##"{"brand":{"colour":"#ffffff"}}"##,
            r#"{"brand":{"dot":"yes"}}"#,
            r#"{"brand":"Example Vault"}"#,
        ] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }

    #[test]
    fn writes_only_the_fields_it_has() {
        let brand = WebBrand { name: Some("Example Vault".into()), ..WebBrand::default() };
        assert_eq!(serde_json::to_string(&brand).unwrap(), r#"{"name":"Example Vault"}"#);
        let all = WebBrand { name: None, dot: Some(false), logo: Some("/brand/logo.png".into()), css: true };
        assert_eq!(serde_json::to_string(&all).unwrap(), r#"{"css":true,"dot":false,"logo":"/brand/logo.png"}"#);
    }
}
