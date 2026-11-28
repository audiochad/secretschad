//! The settings of open signup. authchad's routes (`signup/code/start`, `signup/code`) run it: a person proves an
//! address with a mailed code, and the proved address gets a short invite for itself.

use auth_chad_email::OpenSignup;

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
