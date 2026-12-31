//! The code and the message of a refusal that an operator's own rules give. Validation only.

/// The longest refusal code, in bytes.
pub const CODE_MAX: usize = 48;

/// The longest refusal message, in characters.
pub const MESSAGE_MAX: usize = 200;

/// A refusal code: 1 to [`CODE_MAX`] of `a`–`z`, `0`–`9` and `_`.
pub fn code_ok(code: &str) -> bool {
    (1..=CODE_MAX).contains(&code.len())
        && code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A refusal message: plain text of 1 to [`MESSAGE_MAX`] characters, no control or direction character, no space at
/// either end.
pub fn message_ok(message: &str) -> bool {
    let count = message.chars().count();
    (1..=MESSAGE_MAX).contains(&count)
        && message.trim() == message
        && !message.chars().any(|c| {
            c.is_control() || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use proptest::prelude::*;

    #[test]
    fn codes() {
        for good in ["frozen", "new_account", "a", "x9_", &"a".repeat(CODE_MAX)] {
            assert!(code_ok(good), "{good}");
        }
        for bad in ["", "Frozen", "new-account", "a b", "é", "a\n", &"a".repeat(CODE_MAX + 1)] {
            assert!(!code_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn messages() {
        for good in ["Changes resume at noon.", "<b>is text</b>", "Ünïcode", &"x".repeat(MESSAGE_MAX)] {
            assert!(message_ok(good), "{good}");
        }
        for bad in [
            "",
            " lead",
            "trail ",
            "line\nbreak",
            "tab\there",
            "\u{1b}[31mred",
            "\u{7f}",
            "a\u{202e}b",
            "a\u{2066}b",
            &"x".repeat(MESSAGE_MAX + 1),
        ] {
            assert!(!message_ok(bad), "{bad:?}");
        }
    }

    proptest! {
        #[test]
        fn a_valid_code_has_only_its_bytes(code in "\\PC{0,60}") {
            if code_ok(&code) {
                prop_assert!(code.len() <= CODE_MAX && code.bytes().all(|b| b"abcdefghijklmnopqrstuvwxyz0123456789_".contains(&b)));
            }
        }

        #[test]
        fn a_valid_message_has_no_control_character(message in any::<String>()) {
            if message_ok(&message) {
                prop_assert!(message.chars().count() <= MESSAGE_MAX && !message.chars().any(char::is_control));
            }
        }
    }
}
