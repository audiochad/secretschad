//! Open signup: a person proves an address with a mailed code, and the proved address gets a short invite for itself.
//! The code never logs anyone in. An address that has an account gets the same answer, and a mail that says so.

use auth_chad_core::Code;
use auth_chad_email::{self as codes, Checked, OpenSignup};

use crate::app::App;
use crate::error::AppError;
use crate::identity::{AppMails, open_invite_data};
use crate::ports::{AuthStore, Batch, Ports, ProjectStore};

pub use auth_chad_email::{MAX_DOMAINS, MAX_PER_HOUR, SIGNUP_INVITE_MINUTES, valid_domain};

/// Who may create an account.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SignupMode {
    /// Only with a server invite.
    #[default]
    Invite,
    /// Anyone who proves an address with a mailed code, and invites too. Needs mail.
    Open,
}

/// `signup` and `[signup]` of the configuration.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignupSettings {
    pub mode: SignupMode,
    /// Signup codes for one client address in an hour.
    pub per_ip_per_hour: u32,
    /// Signup codes for the whole server in an hour.
    pub per_hour: u32,
    /// Signup codes for the addresses of one domain in an hour.
    pub per_domain_per_hour: u32,
    /// Lookups of an account by address that one account makes in a day, in both modes.
    pub lookups_per_day: u32,
    /// Lower-case domains whose addresses cannot sign up.
    pub blocked_domains: Vec<String>,
    /// If not empty, the only lower-case domains whose addresses can sign up.
    pub allowed_domains: Vec<String>,
}

impl Default for SignupSettings {
    fn default() -> Self {
        Self {
            mode: SignupMode::Invite,
            per_ip_per_hour: 5,
            per_hour: 100,
            per_domain_per_hour: 20,
            lookups_per_day: 50,
            blocked_domains: Vec::new(),
            allowed_domains: Vec::new(),
        }
    }
}

impl SignupSettings {
    /// The settings of authchad's open signup.
    pub fn open(&self) -> OpenSignup {
        OpenSignup {
            per_ip_per_hour: self.per_ip_per_hour,
            per_hour: self.per_hour,
            per_domain_per_hour: self.per_domain_per_hour,
            blocked_domains: self.blocked_domains.clone(),
            allowed_domains: self.allowed_domains.clone(),
        }
    }
}

/// May an address of this lower-case domain sign up? A blocked domain never; with an allow list, only its domains.
pub fn domain_allowed(settings: &SignupSettings, domain: &str) -> bool {
    settings.open().allows(domain)
}

impl<P: Ports> App<P> {
    fn open_signup(&self) -> Result<(), AppError> {
        match self.settings.signup.mode {
            SignupMode::Open if self.settings.mail.is_some() => Ok(()),
            _ => Err(AppError::Auth(Code::SignupClosed)),
        }
    }

    /// Mails a signup code to `email`, or, if an account has this address, a mail that says so. Both answer the same
    /// state, so the answer tells nobody whether the address has an account. `ip` is the client's address.
    pub async fn signup_start(&self, ip: Option<&str>, email: &str) -> Result<String, AppError> {
        self.open_signup()?;
        let ctx = self.ctx(None);
        let store = AuthStore(self.store.clone());
        let settings = self.settings.signup.open();
        let made = codes::signup_start(&ctx, &store, &mut self.dice(), &AppMails, &settings, ip, email).await?;
        self.store.commit(Batch::auth(made.writes)).await?;
        Ok(made.out)
    }

    /// Takes the mailed code back and answers the token of an invite for the proved address, valid for
    /// [`SIGNUP_INVITE_MINUTES`]. A state works once: a wrong code uses it up. An address that has an account has no
    /// right code, so every code for it is wrong.
    pub async fn signup_finish(&self, ip: Option<&str>, token: &str, code: &str) -> Result<String, AppError> {
        self.open_signup()?;
        let ctx = self.ctx(None);
        let store = AuthStore(self.store.clone());
        let done = codes::signup_finish(&ctx, &store, &mut self.dice(), ip, token, code, open_invite_data).await?;
        self.store.commit(Batch::auth(done.writes)).await?;
        match done.out {
            Checked::Right(invite) => Ok(invite),
            Checked::Wrong => Err(AppError::WrongCode),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(blocked: &[&str], allowed: &[&str]) -> SignupSettings {
        let list = |l: &[&str]| l.iter().map(|d| String::from(*d)).collect();
        SignupSettings { blocked_domains: list(blocked), allowed_domains: list(allowed), ..SignupSettings::default() }
    }

    #[test]
    fn domains_are_strict() {
        for good in ["example.com", "mail.example.co", "xn--bcher-kva.example", "a-b.example"] {
            assert!(valid_domain(good), "{good}");
        }
        for bad in ["", "example", "Example.com", ".example.com", "example..com", "-a.example", "a-.example", "a b.com"]
        {
            assert!(!valid_domain(bad), "{bad}");
        }
        assert!(!valid_domain(&format!("{}.com", "a".repeat(64))));
    }

    #[test]
    fn a_blocked_domain_never_and_an_allow_list_only_its_domains() {
        assert!(domain_allowed(&settings(&[], &[]), "example.com"));
        assert!(!domain_allowed(&settings(&["example.com"], &[]), "example.com"));
        assert!(domain_allowed(&settings(&["example.com"], &[]), "sub.example.com"), "exact domains only");
        let company = settings(&["old.example.com"], &["example.com", "old.example.com"]);
        assert!(domain_allowed(&company, "example.com"));
        assert!(!domain_allowed(&company, "example.org"));
        assert!(!domain_allowed(&company, "old.example.com"), "a blocked domain wins");
    }

    #[test]
    fn the_default_is_invite_only() {
        let d = SignupSettings::default();
        assert_eq!((d.mode, d.per_ip_per_hour, d.per_hour), (SignupMode::Invite, 5, 100));
    }
}
