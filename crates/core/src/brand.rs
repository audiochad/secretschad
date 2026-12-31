//! The brand of a deployment: its name, its colors and the path of its logo. Validation only.

use core::fmt;

/// The longest product name, in characters.
pub const NAME_MAX: usize = 40;

/// A product name: 1 to [`NAME_MAX`] characters, no control character, no `<` or `>`, no space at either end.
pub fn name_ok(name: &str) -> bool {
    let count = name.chars().count();
    (1..=NAME_MAX).contains(&count)
        && name.trim() == name
        && !name.chars().any(|c| c.is_control() || c == '<' || c == '>')
}

/// A path of the web app for a logo: `/` and then letters, digits, `-`, `_`, `.` and `/`, ending in `.svg` or `.png`,
/// without an empty, `.` or `..` segment.
pub fn logo_path_ok(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else { return false };
    let chars = rest.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b));
    let segments = rest.split('/').all(|s| !s.is_empty() && s != "." && s != "..");
    path.len() <= 128 && chars && segments && matches!(rest.rsplit_once('.'), Some((_, "svg" | "png")))
}

/// A color as `#rrggbb`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Color(pub [u8; 3]);

impl Color {
    /// Only `#` and six hexadecimal digits.
    pub fn parse(text: &str) -> Option<Self> {
        let hex = text.strip_prefix('#')?;
        if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let byte = |at: usize| hex.get(at..at + 2).and_then(|h| u8::from_str_radix(h, 16).ok());
        Some(Self([byte(0)?, byte(2)?, byte(4)?]))
    }
}

impl fmt::Display for Color {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [r, g, b] = self.0;
        write!(f, "#{r:02x}{g:02x}{b:02x}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use proptest::prelude::*;

    #[test]
    fn names() {
        for good in ["secretschad", "Example Vault", "a", "Ünïcode name", &"x".repeat(NAME_MAX)] {
            assert!(name_ok(good), "{good}");
        }
        for bad in
            ["", " lead", "trail ", "a<b", "a>b", "tab\there", "line\nbreak", "\u{7f}", &"x".repeat(NAME_MAX + 1)]
        {
            assert!(!name_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn logo_paths() {
        for good in ["/brand/logo.svg", "/brand/logo.png", "/logo-2_x.svg"] {
            assert!(logo_path_ok(good), "{good}");
        }
        for bad in [
            "",
            "brand/logo.svg",
            "//evil.example.com/logo.svg",
            "https://evil.example.com/logo.svg",
            "/brand/../logo.svg",
            "/brand/./logo.svg",
            "/brand/logo.gif",
            "/brand/logo.svg?x",
            "/brand logo.svg",
            "/brand/logo.svg\"",
            "/.svg/",
        ] {
            assert!(!logo_path_ok(bad), "{bad}");
        }
    }

    #[test]
    fn colors() {
        assert_eq!(Color::parse("#d5F33d"), Some(Color([0xd5, 0xf3, 0x3d])));
        assert_eq!(Color([0xd5, 0xf3, 0x3d]).to_string(), "#d5f33d");
        for bad in ["", "#", "d5f33d", "#d5f33", "#d5f33d0", "#d5f33g", "#fff", "red", "#+5f33d", " #d5f33d"] {
            assert_eq!(Color::parse(bad), None, "{bad}");
        }
    }

    proptest! {
        #[test]
        fn colors_round_trip(rgb: [u8; 3]) {
            prop_assert_eq!(Color::parse(&Color(rgb).to_string()), Some(Color(rgb)));
        }

        #[test]
        fn parse_never_panics(text in "\\PC*") {
            let _ = Color::parse(&text);
            let _ = name_ok(&text);
            let _ = logo_path_ok(&text);
        }
    }
}
