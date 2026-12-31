//! The mails of the server: what is queued, and how a queued mail becomes a message. authchad's mail crate renders
//! this application's templates with its brand.

use std::borrow::Cow;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use auth_chad_core::{Ctx, Draws, Write};
use secrets_core::brand::Color;
use secrets_core::ports::UnixTime;
use serde::{Deserialize, Serialize};

use auth_chad_mail::{Action, Content, Layout};

pub use auth_chad_mail::Message;
use auth_chad_mail::when;

use crate::ports::{MailError, MailTransport};

/// The prefix of this application's kinds in the outbox of authchad.
const KIND_PREFIX: &str = "secrets.";

/// Mail clients do not load web fonts reliably, so a stack of installed monospace fonts.
const FONT: &str = "ui-monospace, 'SF Mono', Menlo, Consolas, 'Liberation Mono', 'Courier New', monospace";

/// The colors of a mail, by their names in the templates.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Colors {
    pub ink: Color,
    pub cream: Color,
    pub page: Color,
    pub soft: Color,
    pub dash: Color,
    pub lime: Color,
    pub coral: Color,
    /// The dot after the wordmark, and the button.
    pub blue: Color,
}

impl Colors {
    pub const NAMES: [&'static str; 8] = ["ink", "cream", "page", "soft", "dash", "lime", "coral", "blue"];

    pub const SECRETSCHAD: Self = Self {
        ink: Color([0x1a, 0x19, 0x17]),
        cream: Color([0xf9, 0xf3, 0xe5]),
        page: Color([0xed, 0xe5, 0xd8]),
        soft: Color([0x5c, 0x58, 0x4e]),
        dash: Color([0xb5, 0xac, 0x99]),
        lime: Color([0xd5, 0xf3, 0x3d]),
        coral: Color([0xfd, 0x74, 0x50]),
        blue: Color([0x38, 0x55, 0xcb]),
    };

    pub const fn all(&self) -> [Color; 8] {
        [self.ink, self.cream, self.page, self.soft, self.dash, self.lime, self.coral, self.blue]
    }
}

/// How a mail looks: the product name, the dot after the wordmark, and the colors. `[brand]` of the server's
/// configuration changes it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Brand {
    /// Valid by [`secrets_core::brand::name_ok`].
    pub name: Cow<'static, str>,
    pub dot: bool,
    pub colors: Colors,
}

impl Brand {
    pub const SECRETSCHAD: Self = Self { name: Cow::Borrowed("secretschad"), dot: true, colors: Colors::SECRETSCHAD };
}

impl Default for Brand {
    fn default() -> Self {
        Self::SECRETSCHAD
    }
}

/// A security notice that `[mail] notices` can turn off.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Notice {
    Device,
    Recovery,
    Disabled,
    Member,
    Passkey,
}

impl Notice {
    pub const ALL: [Self; 5] = [Self::Device, Self::Recovery, Self::Disabled, Self::Member, Self::Passkey];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Recovery => "recovery",
            Self::Disabled => "disabled",
            Self::Member => "member",
            Self::Passkey => "passkey",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|n| n.name() == name)
    }

    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// The notices that the server sends.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Notices(u8);

impl Notices {
    pub const ALL: Self = Self(0b1_1111);
    pub const NONE: Self = Self(0);

    #[must_use]
    pub const fn with(self, notice: Notice) -> Self {
        Self(self.0 | notice.bit())
    }

    pub const fn has(self, notice: Notice) -> bool {
        self.0 & notice.bit() != 0
    }
}

/// The server sends mail. Without it, nothing is ever queued.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MailSettings {
    pub notices: Notices,
}

/// A queued mail: the data of its outbox entry.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "mail", rename_all = "snake_case")]
pub enum Mail {
    /// `link` is a secret: it creates an account.
    Invite {
        link: String,
        address: String,
        by: Option<String>,
        expires: u64,
    },
    /// `code` proves `address` once.
    Code {
        code: String,
        address: String,
        minutes: u64,
    },
    /// `code` proves `address` once, for an open signup.
    SignupCode {
        code: String,
        address: String,
        minutes: u64,
    },
    /// A signup asked for an address that has an account: the mail says how to log in, and has no code.
    AccountExists {
        address: String,
    },
    /// An account asked to use an address that another account has: the mail says so, and has no code.
    AddressTaken {
        address: String,
    },
    /// To the old address of an account: the account now has the address `new`, shortened. No link.
    AddressChanged {
        new: String,
    },
    Device {
        name: String,
        machine: bool,
    },
    /// A user device was approved again (a move to X-Wing): its identity envelope is sealed to a new encryption key.
    DeviceKey {
        name: String,
    },
    /// A passkey was added to the account, or removed from it. authchad queues it.
    Passkey {
        added: bool,
    },
    Recovery,
    Disabled,
    Member {
        by: String,
        project: String,
        role: String,
    },
    Test,
}

impl Mail {
    const fn kind(&self) -> &'static str {
        match self {
            Self::Invite { .. } => "secrets.invite",
            Self::Code { .. } => "secrets.code",
            Self::SignupCode { .. } => "secrets.signup_code",
            Self::AccountExists { .. } => "secrets.account_exists",
            Self::AddressTaken { .. } => "secrets.address_taken",
            Self::AddressChanged { .. } => "secrets.address_changed",
            Self::Device { .. } => "secrets.device",
            Self::DeviceKey { .. } => "secrets.device_key",
            Self::Passkey { .. } => "secrets.passkey",
            Self::Recovery => "secrets.recovery",
            Self::Disabled => "secrets.disabled",
            Self::Member { .. } => "secrets.member",
            Self::Test => "secrets.test",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Queued {
    time: u64,
    #[serde(flatten)]
    mail: Mail,
}

/// The outbox entry of a mail to `to`, for the commit of the change that it tells about.
pub(crate) fn queue(ctx: &Ctx<'_>, draws: &mut impl Draws, to: &str, mail: Mail) -> Write {
    let kind = mail.kind();
    let data = serde_json::to_string(&Queued { time: ctx.now.0, mail }).unwrap_or_default();
    auth_chad_recovery::queue(ctx, draws, kind, to, data)
}

/// A queued mail back from the outbox, with its time. `None` for an entry of another application or a broken one.
pub fn unqueue(kind: &str, data: &str) -> Option<(UnixTime, Mail)> {
    let queued: Queued = serde_json::from_str(data).ok()?;
    (kind.starts_with(KIND_PREFIX) && queued.mail.kind() == kind).then_some((UnixTime(queued.time), queued.mail))
}

/// This application's mail for a mail of authchad's email flows, with its address. `None` for another mail of
/// authchad: recovery links and notices never come, because end-to-end encryption turns recovery by mail off, and this application
/// turns the other sign-in methods off.
pub fn library(mail: &auth_chad_recovery::Mail<'_>) -> Option<(String, Mail)> {
    use auth_chad_email::Purpose;
    use auth_chad_recovery::Mail as Library;
    let signup = Purpose::Signup.name();
    let identifier = Purpose::Identifier.name();
    match *mail {
        Library::Code { to, purpose, code, minutes } => {
            let (code, address) = (code.to_owned(), to.to_owned());
            let made = if purpose == signup {
                Mail::SignupCode { code, address, minutes }
            } else if purpose == identifier {
                Mail::Code { code, address, minutes }
            } else {
                return None;
            };
            Some((to.into(), made))
        }
        Library::Known { to, purpose } => {
            let address = to.to_owned();
            let made = if purpose == signup {
                Mail::AccountExists { address }
            } else if purpose == identifier {
                Mail::AddressTaken { address }
            } else {
                return None;
            };
            Some((to.into(), made))
        }
        Library::Changed { to, new } => Some((to.into(), Mail::AddressChanged { new: new.into() })),
        Library::Passkey { to, added } => Some((to.into(), Mail::Passkey { added })),
        Library::Link { .. }
        | Library::Notice { .. }
        | Library::SignIn { .. }
        | Library::Confirm { .. }
        | Library::Identity { .. }
        | Library::Password { .. }
        | Library::Totp { .. }
        | Library::TotpFailed { .. }
        | Library::App { .. } => None,
    }
}

/// The mail of an outbox entry: of this application, or of authchad's email flows. `None` for another entry.
pub fn read(kind: &str, to: &str, data: &str) -> Option<Mail> {
    use auth_chad_recovery::{EMAIL_CHANGED, EMAIL_CODE, EMAIL_KNOWN, Mail as Library, PASSKEY_CHANGED};
    let mail = match kind {
        EMAIL_CODE => {
            let mut parts = data.splitn(3, ' ');
            let (purpose, code, minutes) = (parts.next()?, parts.next()?, parts.next()?.parse().ok()?);
            Library::Code { to, purpose, code, minutes }
        }
        EMAIL_KNOWN => Library::Known { to, purpose: data },
        EMAIL_CHANGED => Library::Changed { to, new: data },
        PASSKEY_CHANGED => Library::Passkey { to, added: data == "added" },
        _ => return unqueue(kind, data).map(|(_, m)| m),
    };
    library(&mail).map(|(_, m)| m)
}

/// Where the mail comes from: the web app that people know, for example `https://secrets.example.com`.
#[derive(Clone, Copy, Debug)]
pub struct Sender<'a> {
    pub origin: &'a str,
    pub brand: &'a Brand,
}

const LAYOUT: Layout<'static> =
    Layout { html: LAYOUT_HTML, text: LAYOUT_TEXT, paragraph: PARAGRAPH, button: BUTTON, code: CODE };

const LAYOUT_HTML: &str = include_str!("../mail/layout.html");
const LAYOUT_TEXT: &str = include_str!("../mail/layout.txt");
const PARAGRAPH: &str = include_str!("../mail/paragraph.html");
const BUTTON: &str = include_str!("../mail/button.html");
const CODE: &str = include_str!("../mail/code.html");

fn content(mail: &Mail) -> &'static str {
    match mail {
        Mail::Invite { .. } => include_str!("../mail/invite.txt"),
        Mail::Code { .. } => include_str!("../mail/code.txt"),
        Mail::SignupCode { .. } => include_str!("../mail/signup.txt"),
        Mail::AccountExists { .. } => include_str!("../mail/exists.txt"),
        Mail::AddressTaken { .. } => include_str!("../mail/taken.txt"),
        Mail::AddressChanged { .. } => include_str!("../mail/changed.txt"),
        Mail::Device { .. } => include_str!("../mail/device.txt"),
        Mail::DeviceKey { .. } => include_str!("../mail/device_key.txt"),
        Mail::Passkey { .. } => include_str!("../mail/passkey.txt"),
        Mail::Recovery => include_str!("../mail/recovery.txt"),
        Mail::Disabled => include_str!("../mail/disabled.txt"),
        Mail::Member { .. } => include_str!("../mail/member.txt"),
        Mail::Test => include_str!("../mail/test.txt"),
    }
}

fn values(mail: &Mail, host: &str) -> Vec<(&'static str, String)> {
    match mail {
        Mail::Invite { address, by, expires, .. } => vec![
            ("by", by.clone().unwrap_or_else(|| format!("An admin of {host}"))),
            ("address", address.clone()),
            ("expires", when(auth_chad_core::UnixTime(*expires))),
        ],
        Mail::Code { code, address, minutes } | Mail::SignupCode { code, address, minutes } => {
            vec![("code", code.clone()), ("address", address.clone()), ("minutes", minutes.to_string())]
        }
        Mail::Device { name, machine } => {
            vec![("name", name.clone()), ("device", if *machine { "machine" } else { "device" }.into())]
        }
        Mail::DeviceKey { name } => vec![("name", name.clone())],
        Mail::Member { by, project, role } => {
            vec![("by", by.clone()), ("project", project.clone()), ("role", role.clone())]
        }
        Mail::AccountExists { address } | Mail::AddressTaken { address } => vec![("address", address.clone())],
        Mail::AddressChanged { new } => vec![("new", new.clone())],
        Mail::Passkey { added } => {
            let (change, way) = if *added { ("added", "added to") } else { ("removed", "removed from") };
            vec![("change", change.into()), ("way", way.into())]
        }
        Mail::Recovery | Mail::Disabled | Mail::Test => Vec::new(),
    }
}

/// The message of a queued mail to `to`, sent about something at `time`.
pub fn render(sender: &Sender<'_>, to: &str, time: UnixTime, mail: &Mail) -> Message {
    let b = sender.brand;
    let colors = b.colors.all().map(|c| c.to_string());
    let named: Vec<(&str, &str)> = Colors::NAMES.into_iter().zip(colors.iter().map(String::as_str)).collect();
    let brand = auth_chad_mail::Brand { name: &b.name, dot: b.dot, font: FONT, colors: &named };
    let frame = auth_chad_mail::Sender { origin: sender.origin, brand: &brand, layout: &LAYOUT };
    let own = values(mail, frame.host());
    let values: Vec<(&str, &str)> = own.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let action = match mail {
        Mail::Invite { link, .. } => Action::Link(link),
        Mail::Code { code, .. } | Mail::SignupCode { code, .. } => Action::Code(code),
        _ => Action::None,
    };
    let content = Content { template: content(mail), values: &values, action };
    auth_chad_mail::render(&frame, to, auth_chad_core::UnixTime(time.0), &content)
}

/// Keeps the messages instead of sending them, for tests. While `failing`, it refuses them.
#[derive(Debug, Default)]
pub struct MemoryMail {
    sent: Mutex<Vec<Message>>,
    failing: AtomicBool,
}

impl MemoryMail {
    pub fn sent(&self) -> Vec<Message> {
        self.sent.lock().map_or_default(|s| s.clone())
    }

    pub fn fail(&self, failing: bool) {
        self.failing.store(failing, Ordering::Relaxed);
    }
}

impl MemoryMail {
    fn keep(&self, message: &Message) -> Result<(), MailError> {
        if self.failing.load(Ordering::Relaxed) {
            return Err(MailError);
        }
        self.sent.lock().map_err(|_| MailError)?.push(message.clone());
        Ok(())
    }
}

impl MailTransport for MemoryMail {
    fn send(&self, message: &Message) -> impl Future<Output = Result<(), MailError>> + Send {
        core::future::ready(self.keep(message))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const SENDER: Sender<'static> = Sender { origin: "https://secrets.example.com", brand: &Brand::SECRETSCHAD };

    fn all() -> Vec<Mail> {
        vec![
            Mail::Invite {
                link: "https://secrets.example.com/signup?invite=t0ken".into(),
                address: "alice@example.com".into(),
                by: Some("Bob <b>".into()),
                expires: 86_400,
            },
            Mail::Code { code: "123456".into(), address: "alice@example.com".into(), minutes: 10 },
            Mail::Device { name: "laptop".into(), machine: false },
            Mail::Recovery,
            Mail::SignupCode { code: "654321".into(), address: "alice@example.com".into(), minutes: 10 },
            Mail::AccountExists { address: "alice@example.com".into() },
            Mail::AddressTaken { address: "alice@example.com".into() },
            Mail::Disabled,
            Mail::Member { by: "Bob".into(), project: "api & <web>".into(), role: "writer".into() },
            Mail::Test,
            Mail::AddressChanged { new: "a\u{2026}@example.org".into() },
            Mail::DeviceKey { name: "laptop".into() },
        ]
    }

    #[test]
    fn every_mail_has_both_parts_and_no_placeholder_left() {
        for mail in all() {
            let m = render(&SENDER, "alice@example.com", UnixTime(1_795_788_180), &mail);
            for part in [&m.subject, &m.text, &m.html] {
                assert!(!part.contains("{{") && !part.contains("}}"), "{mail:?}: {part}");
            }
            assert!(!m.subject.is_empty() && m.subject.contains("secrets.example.com"), "{}", m.subject);
            assert!(m.text.contains("Not you?") && m.html.contains("Not you?"));
            assert!(m.text.contains("2026-11-27 14:03 UTC") && m.html.contains("2026-11-27 14:03 UTC"));
            assert!(m.html.contains("secretschad<span style=\"color:#3855cb;\">.</span>"));
            assert!(!m.html.contains("<img") && !m.html.contains("<script") && !m.html.contains("url("));
            let links: Vec<&str> = m.html.match_indices("href=\"").map(|(i, _)| &m.html[i + 6..]).collect();
            for link in links {
                assert!(link.starts_with("https://secrets.example.com"), "{mail:?}: {link}");
            }
        }
    }

    #[test]
    fn values_are_escaped_in_html_only() {
        let member = render(&SENDER, "a@example.com", UnixTime(0), &all()[8]);
        assert!(member.html.contains("api &amp; &lt;web&gt;") && !member.html.contains("<web>"));
        assert!(
            member.text.contains("\"api & <web>\"")
                && member.subject == "You were added to api & <web> on secrets.example.com"
        );
        let invite = render(&SENDER, "a@example.com", UnixTime(0), &all()[0]);
        assert!(
            invite.html.contains("Bob &lt;b&gt; invited you")
                && invite.html.contains("href=\"https://secrets.example.com/signup?invite=t0ken\"")
        );
        assert!(invite.text.contains("Create your account: https://secrets.example.com/signup?invite=t0ken"));
        assert!(invite.text.contains("until 1970-01-02 00:00 UTC"));
        let code = render(&SENDER, "a@example.com", UnixTime(0), &all()[1]);
        assert!(code.text.contains("Code: 123456") && code.html.contains(">123456</td>"));
        assert!(!code.html.contains("href=\"https://secrets.example.com/signup"));
        let signup = render(&SENDER, "a@example.com", UnixTime(0), &all()[4]);
        assert!(signup.text.contains("Code: 654321") && signup.html.contains(">654321</td>"));
        assert_eq!(signup.subject, "Your signup code for secrets.example.com: 654321");
        let exists = render(&SENDER, "a@example.com", UnixTime(0), &all()[5]);
        assert!(!exists.text.contains("Code:") && exists.text.contains("already has an account"));
        assert!(exists.text.contains("open https://secrets.example.com and use your passkey"));
        let taken = render(&SENDER, "a@example.com", UnixTime(0), &all()[6]);
        assert!(!taken.text.contains("Code:") && taken.text.contains("already belongs to your account"));
    }

    #[test]
    fn a_custom_brand_changes_name_dot_and_colors() {
        let brand = Brand {
            name: Cow::Borrowed("Example & Vault"),
            dot: false,
            colors: Colors { lime: Color([0xff, 0xcc, 0x00]), blue: Color([0x12, 0x34, 0x56]), ..Colors::SECRETSCHAD },
        };
        let sender = Sender { origin: "https://secrets.example.com", brand: &brand };
        let invite = render(&sender, "a@example.com", UnixTime(0), &all()[0]);
        assert_eq!(invite.subject, "Your invite to Example & Vault on secrets.example.com");
        assert!(invite.html.contains(">Example &amp; Vault<span style=\"color:#123456;\"></span></td>"));
        assert!(invite.html.contains("background:#123456;") && !invite.html.contains("#3855cb"));
        assert!(!invite.html.contains("Example & Vault") && !invite.html.contains("secretschad"));
        assert!(invite.text.starts_with("Example & Vault  secrets.example.com"));
        assert!(invite.html.contains("Bob &lt;b&gt; invited you"));
        let code = render(&sender, "a@example.com", UnixTime(0), &all()[1]);
        assert!(code.html.contains("background:#ffcc00;") && !code.html.contains("#d5f33d"));
    }

    #[test]
    fn a_queued_mail_comes_back() {
        for mail in all() {
            let data = serde_json::to_string(&Queued { time: 7, mail: mail.clone() }).unwrap();
            assert_eq!(unqueue(mail.kind(), &data), Some((UnixTime(7), mail.clone())));
            assert_eq!(unqueue("recovery_link", &data), None);
        }
        assert_eq!(unqueue("secrets.test", "{"), None);
    }

    #[test]
    fn notices() {
        let some = Notices::NONE.with(Notice::Device).with(Notice::Member);
        assert!(some.has(Notice::Device) && some.has(Notice::Member) && !some.has(Notice::Recovery));
        assert!(Notice::ALL.iter().all(|n| Notices::ALL.has(*n) && Notice::parse(n.name()) == Some(*n)));
        assert_eq!(Notice::parse("devices"), None);
    }
}
