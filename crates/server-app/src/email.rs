//! Email addresses: the identifier of an account. An address is a contact and a lookup key, never a login factor.

const MAX_ADDRESS: usize = 254;
const MAX_LOCAL: usize = 64;
const REFUSED: &[char] = &['<', '>', '(', ')', '[', ']', ',', ';', ':', '"', '\\'];

/// A checked address. `display` is the address as written, with a lower-case domain. `key` is all of it in lower case:
/// lookups and uniqueness use it, so they ignore case.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Address {
    pub display: String,
    pub key: String,
}

fn domain_ok(domain: &str) -> bool {
    let mut labels = domain.split('.');
    domain.contains('.') && labels.all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'))
}

/// Trims and checks an address: ASCII only (an internationalized domain in its `xn--` form), one `@`, a non-empty local
/// part of at most 64 bytes, a domain with a dot, at most 254 bytes, no space, control or quoting character. ASCII only,
/// because Unicode case folding maps some characters to ASCII ones: the key of one address would be another's. A handle
/// has no `@`, so it is never an address.
pub fn parse(text: &str) -> Option<Address> {
    let text = text.trim();
    let (local, domain) = text.split_once('@')?;
    let ok = !local.is_empty()
        && local.len() <= MAX_LOCAL
        && text.len() <= MAX_ADDRESS
        && !domain.contains('@')
        && !local.starts_with('.')
        && !local.ends_with('.')
        && text.is_ascii()
        && domain_ok(domain)
        && !text.chars().any(|c| c.is_whitespace() || c.is_control() || REFUSED.contains(&c));
    if !ok {
        return None;
    }
    let display = format!("{local}@{}", domain.to_ascii_lowercase());
    let key = display.to_ascii_lowercase();
    Some(Address { display, key })
}

/// The lookup key of an address, or `None` when it is not one.
pub fn key(text: &str) -> Option<String> {
    parse(text).map(|a| a.key)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn keeps_the_local_part_and_folds_the_key() {
        let a = parse("  Alice.Smith@Example.COM ").unwrap();
        assert_eq!((a.display.as_str(), a.key.as_str()), ("Alice.Smith@example.com", "alice.smith@example.com"));
        assert_eq!(key("ALICE@example.com"), key("alice@EXAMPLE.com"));
    }

    #[test]
    fn refuses_what_is_not_a_simple_address() {
        let long_local = format!("{}@example.com", "a".repeat(65));
        let long = format!("a@{}.com", "b".repeat(250));
        for bad in [
            "alice",
            "@example.com",
            "alice@",
            "alice@example",
            "a@b@example.com",
            "a b@example.com",
            "a\u{7}@example.com",
            "<a@example.com>",
            "a,b@example.com",
            "a@example..com",
            "a@-example.com",
            ".a@example.com",
            long_local.as_str(),
            long.as_str(),
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        assert!(parse("a+tag@sub.example.co").is_some());
        assert!(parse("jane@xn--bcher-kva.example").is_some(), "a domain in its punycode form");
        for unicode in
            ["\u{212A}im@example.com", "j\u{e4}ne@example.com", "jane@b\u{fc}cher.example", "\u{131}@example.com"]
        {
            assert_eq!(parse(unicode), None, "{unicode:?}");
        }
    }

    proptest! {
        #[test]
        fn a_parsed_address_parses_to_itself(text in "\\PC{0,80}") {
            if let Some(a) = parse(&text) {
                prop_assert_eq!(parse(&a.display), Some(a.clone()));
                prop_assert_eq!(key(&a.key), Some(a.key.clone()));
                prop_assert!(a.key.len() == a.display.len() && a.key.is_ascii());
            }
        }
    }
}
