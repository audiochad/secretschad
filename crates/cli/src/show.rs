use std::io::Write;

use qrcodegen::{QrCode, QrCodeEcc};
use secrets_api::DeviceAuthorizationResponse;

/// Opens an address in the person's browser.
pub trait Opener {
    fn open(&self, url: &str) -> bool;
}

/// Where a person sees this device's request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Screen {
    /// A person looks at the terminal.
    pub person: bool,
    /// There is a browser on this machine.
    pub browser: bool,
}

pub fn screen(env: &impl Fn(&str) -> Option<String>, terminal: bool, agent: bool, no_browser: bool) -> Screen {
    let set = |name| env(name).is_some_and(|v| !v.is_empty());
    let person = terminal && !agent;
    let remote = set("SSH_CONNECTION") || set("SSH_TTY");
    let desktop = cfg!(any(target_os = "macos", windows)) || set("DISPLAY") || set("WAYLAND_DISPLAY");
    Screen { person, browser: person && desktop && !remote && !no_browser }
}

/// The link with the code in it, only if it leads to the web app of this server.
pub fn link<'a>(asked: &'a DeviceAuthorizationResponse, web: &str) -> Option<&'a str> {
    let url = asked.verification_uri_complete.as_str();
    let code = url.strip_prefix(web)?.strip_prefix("/device?user_code=")?;
    let secure =
        web.starts_with("https://") || web.starts_with("http://localhost") || web.starts_with("http://127.0.0.1");
    (secure && code == asked.user_code && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')).then_some(url)
}

const QUIET: i32 = 2;

/// Half blocks, black on white in every colour scheme.
pub fn qr(text: &str) -> Option<String> {
    let code = QrCode::encode_text(text, QrCodeEcc::Low).ok()?;
    let range = || -QUIET..code.size() + QUIET;
    let mut out = String::new();
    for y in range().step_by(2) {
        out.push_str("  \x1b[38;5;16;48;5;231m");
        for x in range() {
            out.push(match (code.get_module(x, y), code.get_module(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push_str("\x1b[0m\n");
    }
    Some(out)
}

pub fn announce(
    out: &mut impl Write,
    browser: &impl Opener,
    asked: &DeviceAuthorizationResponse,
    fingerprint: &str,
    web: &str,
    screen: Screen,
) -> std::io::Result<()> {
    let link = link(asked, web).filter(|_| screen.person);
    let opened = link.is_some_and(|url| screen.browser && browser.open(url));
    if let Some(picture) = link.and_then(qr) {
        writeln!(out, "Scan this with your phone, or open the address below.\n\n{picture}")?;
    }
    writeln!(out, "Open {} and enter the code {}", asked.verification_uri, asked.user_code)?;
    writeln!(out, "Device fingerprint: {fingerprint}")?;
    if opened {
        writeln!(out, "Your browser should open now.")?;
    }
    writeln!(out, "Approve only if the browser shows the same code and device fingerprint. Waiting...")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Fake(RefCell<Vec<String>>);

    impl Opener for Fake {
        fn open(&self, url: &str) -> bool {
            self.0.borrow_mut().push(url.into());
            true
        }
    }

    const WEB: &str = "https://secrets.example.com";
    const ALL: Screen = Screen { person: true, browser: true };

    fn asked(url: &str) -> DeviceAuthorizationResponse {
        DeviceAuthorizationResponse {
            device_code: "c".into(),
            user_code: "BCDF-GHJK".into(),
            verification_uri: format!("{WEB}/device"),
            verification_uri_complete: url.into(),
            expires_in: 600,
            interval: 5,
        }
    }

    fn good() -> DeviceAuthorizationResponse {
        asked("https://secrets.example.com/device?user_code=BCDF-GHJK")
    }

    fn shown(asked: &DeviceAuthorizationResponse, screen: Screen) -> (String, Vec<String>) {
        let (mut out, opener) = (Vec::new(), Fake::default());
        announce(&mut out, &opener, asked, "AB12", WEB, screen).unwrap();
        (String::from_utf8(out).unwrap(), opener.0.into_inner())
    }

    #[test]
    fn a_person_at_a_desktop_gets_everything() {
        let (text, opened) = shown(&good(), ALL);
        assert_eq!(opened, ["https://secrets.example.com/device?user_code=BCDF-GHJK"]);
        assert!(text.contains('▀') && text.contains("Device fingerprint: AB12") && text.contains("code BCDF-GHJK"));
    }

    #[test]
    fn without_a_browser_or_a_person() {
        let (text, opened) = shown(&good(), Screen { browser: false, ..ALL });
        assert!(opened.is_empty() && text.contains('▀') && !text.contains("should open"));
        let (text, opened) = shown(&good(), Screen { person: false, browser: false });
        assert!(opened.is_empty() && !text.contains('\x1b') && text.contains("code BCDF-GHJK"));
    }

    #[test]
    fn a_server_cannot_open_another_address() {
        for bad in [
            "https://secrets.example.com.evil.example/device?user_code=BCDF-GHJK",
            "https://evil.example/device?user_code=BCDF-GHJK",
            "https://secrets.example.com/device?user_code=ZZZZ-ZZZZ",
            "https://secrets.example.com/device?user_code=BCDF-GHJK&x=1",
            "https://secrets.example.com/other?user_code=BCDF-GHJK",
            "file:///etc/passwd",
            "",
        ] {
            let (text, opened) = shown(&asked(bad), ALL);
            assert!(opened.is_empty() && !text.contains('\x1b') && !text.contains("should open"), "{bad}");
        }
        let odd =
            DeviceAuthorizationResponse { user_code: "A;b".into(), ..asked(&format!("{WEB}/device?user_code=A;b")) };
        assert_eq!(link(&odd, WEB), None);
        let plain = asked("http://secrets.example.com/device?user_code=BCDF-GHJK");
        assert_eq!(link(&plain, "http://secrets.example.com"), None);
    }

    #[test]
    fn screens() {
        let env = |names: &'static [&'static str]| move |n: &str| names.contains(&n).then(|| "1".to_owned());
        let desktop = env(&["DISPLAY"]);
        assert_eq!(screen(&desktop, true, false, false), ALL);
        assert_eq!(screen(&desktop, true, false, true), Screen { browser: false, ..ALL });
        assert_eq!(screen(&env(&["DISPLAY", "SSH_CONNECTION"]), true, false, false), Screen { browser: false, ..ALL });
        assert_eq!(screen(&env(&["WAYLAND_DISPLAY", "SSH_TTY"]), true, false, false), Screen { browser: false, ..ALL });
        for (terminal, agent) in [(false, false), (true, true), (false, true)] {
            assert_eq!(screen(&desktop, terminal, agent, false), Screen { person: false, browser: false });
        }
        #[cfg(target_os = "linux")]
        assert_eq!(screen(&env(&[]), true, false, false), Screen { browser: false, ..ALL });
    }

    #[test]
    fn the_picture_has_a_quiet_zone() {
        let text = qr("https://secrets.example.com/device?user_code=BCDF-GHJK").unwrap();
        let rows: Vec<&str> = text
            .lines()
            .map(|l| l.trim_start().trim_start_matches("\x1b[38;5;16;48;5;231m").trim_end_matches("\x1b[0m"))
            .collect();
        let width = rows.first().unwrap().chars().count();
        assert!(rows.iter().all(|r| r.chars().count() == width && r.starts_with("  ") && r.ends_with("  ")));
        assert!(rows.first().unwrap().trim().is_empty() && width < 60 && rows.len() < 30, "{width} x {}", rows.len());
    }
}
