//! Mail over SMTP with TLS: implicit TLS or STARTTLS, never plaintext.

use std::time::Duration;

use lettre::message::{Mailbox as Address, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls as ClientTls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use secrets_server_app::{MailError, MailTransport, Message};

use crate::config::{Mail, Mailbox, Tls};

/// For each operation on the socket.
const TIMEOUT: Duration = Duration::from_secs(20);
/// For a whole send: shorter than the outbox lease of a minute, so that a slow server does not get a mail twice.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(40);

pub struct Smtp {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Address,
    reply_to: Option<Address>,
}

fn address(mailbox: &Mailbox) -> Option<Address> {
    Some(Address::new(mailbox.name.clone(), mailbox.address.parse().ok()?))
}

impl Smtp {
    /// `login` is the content of `username_file` and `password_file`. `hello` names this server in the greeting.
    pub fn new(mail: &Mail, login: Option<(String, String)>, hello: &str) -> Option<Self> {
        let tls = TlsParameters::new(mail.host.clone()).ok()?;
        let client_tls = match mail.tls {
            Tls::Implicit => ClientTls::Wrapper(tls),
            Tls::Starttls => ClientTls::Required(tls),
        };
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(mail.host.as_str())
            .port(mail.port)
            .tls(client_tls)
            .hello_name(ClientId::Domain(hello.into()))
            .timeout(Some(TIMEOUT));
        if let Some((username, password)) = login {
            builder = builder.credentials(Credentials::new(username, password));
        }
        let from = address(&Mailbox::parse(&mail.from)?)?;
        let reply_to = match Mailbox::parse(&mail.reply_to) {
            Some(m) => Some(address(&m)?),
            None => None,
        };
        Some(Self { transport: builder.build(), from, reply_to })
    }
}

/// The message in the format of the mail library: plain text and HTML as alternatives.
fn build(from: &Address, reply_to: Option<&Address>, message: &Message) -> Option<lettre::Message> {
    let to: Address = message.to.parse().ok()?;
    let mut builder = lettre::Message::builder().from(from.clone()).to(to).subject(message.subject.as_str());
    if let Some(reply_to) = reply_to {
        builder = builder.reply_to(reply_to.clone());
    }
    let body = MultiPart::alternative_plain_html(message.text.clone(), message.html.clone());
    builder.multipart(body).ok()
}

impl MailTransport for Smtp {
    async fn send(&self, message: &Message) -> Result<(), MailError> {
        let built = build(&self.from, self.reply_to.as_ref(), message).ok_or(MailError)?;
        self.transport.send(built).await.map(|_| ()).map_err(|_| MailError)
    }
}

/// A transport whose sends end after `limit`, finished or not.
pub struct Bounded<T> {
    inner: T,
    limit: Duration,
}

impl<T: MailTransport> Bounded<T> {
    pub const fn new(inner: T, limit: Duration) -> Self {
        Self { inner, limit }
    }
}

impl<T: MailTransport> MailTransport for Bounded<T> {
    async fn send(&self, message: &Message) -> Result<(), MailError> {
        tokio::time::timeout(self.limit, self.inner.send(message)).await.map_err(|_| MailError)?
    }
}

/// The transport of the server: SMTP with `[mail]`, nothing without it.
pub enum ServerMail {
    Off,
    Smtp(Box<Bounded<Smtp>>),
}

impl MailTransport for ServerMail {
    async fn send(&self, message: &Message) -> Result<(), MailError> {
        match self {
            Self::Off => Err(MailError),
            Self::Smtp(smtp) => smtp.send(message).await,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn builds_both_parts_without_sending() {
        let from = address(&Mailbox::parse("secretschad <secrets@example.com>").unwrap()).unwrap();
        let message = Message {
            to: "Alice@example.com".into(),
            subject: "Test mail from secrets.example.com".into(),
            text: "plain".into(),
            html: "<p>html</p>".into(),
        };
        let built = build(&from, Some(&from), &message).unwrap();
        let raw = String::from_utf8(built.formatted()).unwrap();
        for part in [
            "From: secretschad <secrets@example.com>",
            "To: Alice@example.com",
            "Reply-To:",
            "multipart/alternative",
            "text/plain",
            "text/html",
        ] {
            assert!(raw.contains(part), "{part}: {raw}");
        }
        assert!(build(&from, None, &Message { to: "not an address".into(), ..message }).is_none());
    }

    struct Hangs;

    impl MailTransport for Hangs {
        fn send(&self, _: &Message) -> impl Future<Output = Result<(), MailError>> + Send {
            std::future::pending()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_send_ends_before_the_outbox_lease() {
        assert!(SEND_TIMEOUT < Duration::from_secs(60));
        let message = Message { to: "a@example.com".into(), subject: "s".into(), text: "t".into(), html: "h".into() };
        let bounded = Bounded::new(Hangs, SEND_TIMEOUT);
        let started = tokio::time::Instant::now();
        assert_eq!(bounded.send(&message).await, Err(MailError));
        assert_eq!(started.elapsed(), SEND_TIMEOUT);
    }

    #[test]
    fn refuses_a_bad_sender() {
        let mail = Mail {
            worker: crate::config::Worker::InProcess,
            host: "smtp.example.com".into(),
            port: 465,
            tls: Tls::Implicit,
            username_file: String::new(),
            password_file: String::new(),
            from: "nobody".into(),
            reply_to: String::new(),
            notices: Vec::new(),
        };
        assert!(Smtp::new(&mail, None, "secrets.example.com").is_none());
        let good = Mail { from: "secrets@example.com".into(), ..mail };
        assert!(Smtp::new(&good, None, "secrets.example.com").is_some());
    }
}
