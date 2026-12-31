//! The server's mail transport: authchad's SMTP sender with `[mail]`, nothing without it.

use auth_chad_mail::Mailbox;
use auth_chad_mail::smtp::{Bounded, Login, SEND_TIMEOUT, Smtp, SmtpConfig, Tls as SmtpTls};
use secrets_server_app::{MailError, MailTransport, Message};

use crate::config::{Mail, Tls};

/// The transport of the server: SMTP with `[mail]`, nothing without it.
pub enum ServerMail {
    Off,
    Smtp(Box<Bounded<Smtp>>),
}

impl ServerMail {
    /// `login` is the content of `username_file` and `password_file`. `hello` names this server in the greeting.
    /// `None` when the configuration has no valid sender.
    pub fn smtp(mail: &Mail, login: Option<Login>, hello: &str) -> Option<Self> {
        let from = Mailbox::parse(&mail.from)?;
        let reply_to = match mail.reply_to.as_str() {
            "" => None,
            text => Some(Mailbox::parse(text)?),
        };
        let tls = match mail.tls {
            Tls::Implicit => SmtpTls::Implicit,
            Tls::Starttls => SmtpTls::Starttls,
        };
        let config =
            SmtpConfig { host: &mail.host, port: mail.port, tls, from: &from, reply_to: reply_to.as_ref(), hello };
        let smtp = Smtp::new(&config, login)?;
        Some(Self::Smtp(Box::new(Bounded::new(smtp, SEND_TIMEOUT))))
    }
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
        assert!(ServerMail::smtp(&mail, None, "secrets.example.com").is_none());
        let good = Mail { from: "secrets@example.com".into(), ..mail };
        assert!(ServerMail::smtp(&good, None, "secrets.example.com").is_some());
        let bad_reply = Mail { reply_to: "nobody".into(), ..good };
        assert!(ServerMail::smtp(&bad_reply, None, "secrets.example.com").is_none());
    }
}
