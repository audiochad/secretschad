use auth_chad_client::browser::Fetch;
use secrets_api::WebBrandConfig;
use secrets_client::{Http, Request};

use crate::browser;

/// What the header and the title show.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Brand {
    pub name: String,
    pub dot: bool,
    pub logo: Option<String>,
}

impl Default for Brand {
    fn default() -> Self {
        Self { name: String::from("secretschad"), dot: true, logo: None }
    }
}

/// The brand of `config.json`, and whether `brand.css` exists. Without a valid brand, secretschad's.
pub async fn load() -> (Brand, bool) {
    let Some((origin, _, _)) = browser::location() else { return (Brand::default(), false) };
    let request =
        Request { method: "GET", url: format!("{origin}/config.json"), headers: Vec::new(), body: Vec::new() };
    let Ok(response) = Fetch.send(request).await else { return (Brand::default(), false) };
    let found = serde_json::from_slice::<WebBrandConfig<'_>>(&response.body).ok().and_then(WebBrandConfig::valid);
    let Some(found) = found else { return (Brand::default(), false) };
    let base = Brand::default();
    let brand = Brand {
        name: found.name.map_or(base.name, Into::into),
        dot: found.dot.unwrap_or(base.dot),
        logo: found.logo.map(Into::into),
    };
    (brand, found.css)
}

/// Sets the title, and adds `/brand.css` after the page's own style sheet.
pub fn apply(brand: &Brand, css: bool) {
    let Some(document) = web_sys::window().and_then(|w| w.document()) else { return };
    document.set_title(&brand.name);
    if !css {
        return;
    }
    let Ok(link) = document.create_element("link") else { return };
    let added = link.set_attribute("rel", "stylesheet").and_then(|()| link.set_attribute("href", "/brand.css"));
    if let (Ok(()), Some(head)) = (added, document.head()) {
        head.append_child(&link).ok();
    }
}
