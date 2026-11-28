//! Open signup: a person proves an address with a mailed code, and the proved address gets a short invite for itself.
//! The code never logs anyone in. An address that has an account gets the same answer, and a mail that says so.

use auth_chad_core::Write;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Invite, Used};
use auth_chad_core::{Code, Draws, Reader, Tenant, token_hash};
use serde::{Deserialize, Serialize};

use crate::abuse::ip_bucket;
use crate::app::App;
use crate::email::{self, Address};
use crate::error::AppError;
use crate::identity::{CODE_MINUTES, address_marks, code_of, mark, open_invite_data, same, used_mark, wrong_mark};
use crate::mail::{self, Mail};
use crate::ports::{Batch, Ports, ProjectStore};

/// How long the invite of a proved address works: the time to choose a name and create a passkey.
pub const SIGNUP_INVITE_MINUTES: u64 = 30;
const HOUR: u64 = 60 * 60;
/// The highest limit per hour that `[signup]` takes.
pub const MAX_PER_HOUR: u32 = 10_000;
/// The most domains in each list of `[signup]`.
pub const MAX_DOMAINS: usize = 1_000;
const STATE_PURPOSE: &[u8] = b"signup";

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

/// A domain of `[signup]`: lower-case ASCII, a dot, no empty or hyphen-edged label, at most 253 bytes.
pub fn valid_domain(domain: &str) -> bool {
    let labels_ok = domain.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    domain.len() <= 253 && domain.contains('.') && labels_ok
}

/// May an address of this lower-case domain sign up? A blocked domain never; with an allow list, only its domains.
pub fn domain_allowed(settings: &SignupSettings, domain: &str) -> bool {
    let listed = |list: &[String]| list.iter().any(|d| d == domain);
    !listed(&settings.blocked_domains) && (settings.allowed_domains.is_empty() || listed(&settings.allowed_domains))
}

fn domain_of(address: &Address) -> &str {
    address.key.rsplit_once('@').map_or("", |(_, d)| d)
}

#[derive(Serialize, Deserialize)]
struct SignupState {
    address: String,
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    challenge: [u8; 32],
    expires: u64,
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
        let limits = &self.settings.signup;
        let bucket = ip_bucket(ip);
        let by_ip = format!("signup_ip.{bucket}");
        let max = |n: u32| usize::try_from(n).unwrap_or(usize::MAX);
        let (per_ip, all) = (max(limits.per_ip_per_hour), max(limits.per_hour));
        if self.counted(&by_ip, ctx.now, per_ip).await? >= per_ip || self.counted("signup", ctx.now, all).await? >= all
        {
            return Err(AppError::Auth(Code::RateLimited));
        }
        let address = email::parse(email).ok_or(AppError::Auth(Code::InvalidRequest))?;
        if !domain_allowed(limits, domain_of(&address)) {
            return Err(AppError::DomainRefused);
        }
        let by_domain = format!("signup_domain.{}", domain_of(&address));
        let per_domain = max(limits.per_domain_per_hour);
        if self.counted(&by_domain, ctx.now, per_domain).await? >= per_domain {
            return Err(AppError::Auth(Code::RateLimited));
        }
        let mut dice = self.dice();
        self.address_allowed(&mut dice, &address, &bucket, ctx.now).await?;
        let challenge: [u8; 32] = dice.bytes("signup_code");
        let expires = ctx.now.plus(CODE_MINUTES * 60).0;
        let token =
            self.seal_state(STATE_PURPOSE, &SignupState { address: address.display.clone(), challenge, expires })?;
        let mail = if self.by_key(&address.key).await?.is_some() {
            Mail::AccountExists { address: address.display.clone() }
        } else {
            Mail::SignupCode {
                code: code_of(&self.keys, &challenge)?,
                address: address.display.clone(),
                minutes: CODE_MINUTES,
            }
        };
        let mut writes = vec![
            mail::queue(&ctx, &mut dice, &address.display, mail),
            mark(&by_ip, ctx.now, HOUR, &mut dice),
            mark("signup", ctx.now, HOUR, &mut dice),
            mark(&by_domain, ctx.now, HOUR, &mut dice),
        ];
        writes.extend(address_marks(&address, &bucket, ctx.now, &mut dice));
        self.store.commit(Batch::auth(writes)).await?;
        Ok(token)
    }

    /// Takes the mailed code back and answers the token of an invite for the proved address, valid for
    /// [`SIGNUP_INVITE_MINUTES`]. A state works once: a wrong code uses it up. An address that has an account has no
    /// right code, so every code for it is wrong.
    pub async fn signup_finish(&self, ip: Option<&str>, token: &str, code: &str) -> Result<String, AppError> {
        self.open_signup()?;
        let ctx = self.ctx(None);
        let state: SignupState = self.open_state(STATE_PURPOSE, token)?;
        if state.expires <= ctx.now.0 {
            return Err(AppError::Auth(Code::Ceremony));
        }
        let used = used_mark(&state.challenge, state.expires);
        if self.store.get::<Used>(&[used.hash.store()]).await?.is_some() {
            return Err(AppError::Auth(Code::Ceremony));
        }
        let address = email::parse(&state.address).ok_or(AppError::Auth(Code::InvalidRequest))?;
        let mut dice = self.dice();
        let right = same(code.trim(), &code_of(&self.keys, &state.challenge)?);
        if !right || self.by_key(&address.key).await?.is_some() {
            let wrong = wrong_mark(&address, &ip_bucket(ip), ctx.now, &mut dice);
            self.store.commit(Batch::auth(vec![Write::insert(used), wrong])).await?;
            return Err(AppError::WrongCode);
        }
        let invite = dice.token("invite");
        let row = Invite {
            hash: token_hash(&invite),
            tenant: Tenant::ROOT,
            creator: None,
            identifier: Some(address.key.clone()),
            data: open_invite_data(&address),
            created: ctx.now,
            expires: ctx.now.plus(SIGNUP_INVITE_MINUTES * 60),
        };
        self.store.commit(Batch::auth(vec![Write::insert(used), Write::insert(row)])).await?;
        Ok(invite)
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
