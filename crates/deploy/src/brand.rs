use secrets_api::WebBrand;
use secrets_core::brand::{Color, name_ok};

/// The largest logo file, in bytes.
pub const LOGO_MAX: usize = 100 * 1024;
const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

/// A logo file: its name, for the extension, and its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Logo<'a> {
    pub file_name: &'a str,
    pub bytes: &'a [u8],
}

/// What `--brand-name`, `--logo` and `--accent` ask for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BrandOptions<'a> {
    pub name: Option<&'a str>,
    pub logo: Option<Logo<'a>>,
    pub accent: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum BrandError {
    #[error(
        "--brand-name must be 1 to 40 characters, without control characters, '<' or '>', and without spaces at either end"
    )]
    Name,
    #[error("--accent must be #rrggbb, such as #d5f33d")]
    Accent,
    #[error("--logo must be a .svg or .png file")]
    LogoKind,
    #[error("--logo must be at most 100 KiB")]
    LogoSize,
    #[error("--logo is not a PNG image")]
    Png,
    #[error(
        "--logo is an SVG file with a script, an event handler, a link or reference outside the file, an entity or a foreign object; export a plain SVG or use a PNG"
    )]
    Svg,
}

/// The checked brand: the files it adds to the web bundle, and the lines of `[brand]`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checked<'a> {
    pub name: Option<&'a str>,
    pub logo: Option<(&'static str, &'a [u8])>,
    pub accent: Option<Color>,
}

pub fn check<'a>(o: &BrandOptions<'a>) -> Result<Checked<'a>, BrandError> {
    if o.name.is_some_and(|n| !name_ok(n)) {
        return Err(BrandError::Name);
    }
    let accent = o.accent.map(|a| Color::parse(a).ok_or(BrandError::Accent)).transpose()?;
    let logo = o.logo.map(|l| logo(&l).map(|path| (path, l.bytes))).transpose()?;
    Ok(Checked { name: o.name, logo, accent })
}

/// The path of the logo below the web files, after its checks.
fn logo(logo: &Logo<'_>) -> Result<&'static str, BrandError> {
    let extension = logo.file_name.rsplit_once('.').map_or_else(String::new, |(_, e)| e.to_ascii_lowercase());
    let path = match extension.as_str() {
        "svg" => "brand/logo.svg",
        "png" => "brand/logo.png",
        _ => return Err(BrandError::LogoKind),
    };
    if logo.bytes.len() > LOGO_MAX {
        return Err(BrandError::LogoSize);
    }
    match path {
        "brand/logo.png" if !logo.bytes.starts_with(PNG_SIGNATURE) => Err(BrandError::Png),
        "brand/logo.svg" if !svg_ok(logo.bytes) => Err(BrandError::Svg),
        _ => Ok(path),
    }
}

/// A plain SVG: UTF-8 with an `<svg` element, and nothing that runs, loads or expands. It refuses what it does not
/// know to be safe and never repairs a file.
pub fn svg_ok(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else { return false };
    let lower = text.to_ascii_lowercase();
    let banned = [
        "<script",
        "<!entity",
        "<!doctype",
        "<foreignobject",
        "<?xml-stylesheet",
        "<iframe",
        "<embed",
        "<object",
        "@import",
        "javascript:",
        "data:",
        "&#",
    ];
    lower.contains("<svg")
        && !banned.iter().any(|b| lower.contains(b))
        && !has_event_handler(&lower)
        && references_inside(&lower, "href")
        && references_inside(&lower, "url(")
}

/// An attribute `on…=` after white space, such as `onload=`.
fn has_event_handler(lower: &str) -> bool {
    lower.match_indices("on").any(|(at, _)| {
        let before = lower.get(..at).and_then(|b| b.chars().next_back());
        let rest = lower.get(at + 2..).unwrap_or_default();
        let name_len = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
        let after = rest.get(name_len..).unwrap_or_default().trim_start();
        before.is_some_and(|c| c.is_whitespace() || c == '/') && name_len > 0 && after.starts_with('=')
    })
}

/// Every `href…` attribute value or `url(…)` starts with `#`: a reference to an element of the same file.
fn references_inside(lower: &str, marker: &str) -> bool {
    lower.match_indices(marker).all(|(at, _)| {
        let rest = lower.get(at + marker.len()..).unwrap_or_default();
        let value = if marker == "href" {
            let Some(rest) = rest.trim_start().strip_prefix('=') else { return true };
            rest.trim_start().trim_start_matches(['"', '\''])
        } else {
            rest.trim_start().trim_start_matches(['"', '\''])
        };
        value.starts_with('#')
    })
}

/// The `brand` object of `config.json`.
pub fn web_brand<'a>(c: &Checked<'a>) -> WebBrand<'a> {
    WebBrand {
        name: c.name.map(Into::into),
        dot: None,
        logo: c.logo.map(|(path, _)| format!("/{path}").into()),
        css: c.accent.is_some(),
    }
}

/// `brand.css`: the accent as the `--lime` token.
pub fn brand_css(accent: Color) -> String {
    format!(
        "/* Written by secrets-server setup. Only color tokens of style.css; see the branding recipe. */\n:root {{\n  --lime: {accent};\n}}\n"
    )
}

/// The `[brand]` section of `server.toml`: the keys that the options set, or a commented example.
pub fn toml_section(c: &Checked<'_>) -> String {
    let head = "# The product name and colors of the mails. See spec section 12.4 and the branding recipe.\n";
    if c.name.is_none() && c.accent.is_none() {
        return format!("{head}# [brand]\n# name = \"secretschad\"\n# dot = true\n# lime = \"#d5f33d\"\n");
    }
    let name =
        c.name.map_or_else(String::new, |n| format!("name = {}\n", serde_json::to_string(n).unwrap_or_default()));
    let lime = c.accent.map_or_else(String::new, |a| format!("lime = \"{a}\"\n"));
    format!("{head}[brand]\n{name}{lime}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 16 16"><defs><linearGradient id="g"><stop offset="0" stop-color="#d5f33d"/></linearGradient><path id="p" d="M0 0h16v16H0z"/></defs><use href="#p" fill="url(#g)"/><use xlink:href = '#p'/><text font-family="monospace">Only one</text></svg>"##;

    #[test]
    fn accepts_a_plain_svg() {
        assert!(svg_ok(PLAIN.as_bytes()));
        assert!(svg_ok(include_bytes!("../../web/assets/icon.svg")));
    }

    #[test]
    fn refuses_svg_that_runs_loads_or_expands() {
        for bad in [
            "<svg><script>alert(1)</script></svg>",
            "<svg><SCRIPT href=\"/x.js\"/></svg>",
            "<svg onload=\"alert(1)\"></svg>",
            "<svg><rect\nonclick = 'x'/></svg>",
            "<svg><a href=\"https://evil.example.com\">x</a></svg>",
            "<svg><image xlink:href=\"//evil.example.com/x.png\"/></svg>",
            "<svg><image href='data:image/png;base64,AAAA'/></svg>",
            "<svg><rect style=\"fill:url(https://evil.example.com/x)\"/></svg>",
            "<svg><style>@import 'https://evil.example.com/x.css';</style></svg>",
            "<?xml-stylesheet href=\"x.css\"?><svg/>",
            "<!DOCTYPE svg [<!ENTITY x \"y\">]><svg>&x;</svg>",
            "<svg><foreignObject><div/></foreignObject></svg>",
            "<svg><a href=\"&#106;avascript:x\">x</a></svg>",
            "<svg><a href=\"javascript:alert(1)\">x</a></svg>",
            "<html>no svg</html>",
        ] {
            assert!(!svg_ok(bad.as_bytes()), "{bad}");
        }
        assert!(!svg_ok(b"<svg>\xff</svg>"));
    }

    #[test]
    fn checks_the_logo_file() {
        let png = [PNG_SIGNATURE, b"rest"].concat();
        let ok = |file_name, bytes| logo(&Logo { file_name, bytes });
        assert_eq!(ok("logo.png", &png[..]), Ok("brand/logo.png"));
        assert_eq!(ok("Logo.SVG", PLAIN.as_bytes()), Ok("brand/logo.svg"));
        assert_eq!(ok("logo.gif", &png[..]), Err(BrandError::LogoKind));
        assert_eq!(ok("logo", &png[..]), Err(BrandError::LogoKind));
        assert_eq!(ok("logo.png", b"<svg/>"), Err(BrandError::Png));
        assert_eq!(ok("logo.svg", b"<svg onload=x/>"), Err(BrandError::Svg));
        let big = [PNG_SIGNATURE, &vec![0; LOGO_MAX]].concat();
        assert_eq!(ok("logo.png", &big[..]), Err(BrandError::LogoSize));
    }

    #[test]
    fn writes_the_accent_and_the_name() {
        let c = check(&BrandOptions { name: Some("Example \"Vault\""), logo: None, accent: Some("#FFCC00") }).unwrap();
        assert_eq!(brand_css(c.accent.unwrap()).lines().nth(2), Some("  --lime: #ffcc00;"));
        assert!(toml_section(&c).ends_with("[brand]\nname = \"Example \\\"Vault\\\"\"\nlime = \"#ffcc00\"\n"));
        assert!(toml_section(&Checked::default()).contains("# [brand]\n"));
        let bad = |name, accent| check(&BrandOptions { name, logo: None, accent }).err();
        assert_eq!(bad(Some("<b>"), None), Some(BrandError::Name));
        assert_eq!(bad(Some(""), None), Some(BrandError::Name));
        assert_eq!(bad(None, Some("lime")), Some(BrandError::Accent));
        assert_eq!(bad(None, Some("#fff")), Some(BrandError::Accent));
    }
}
