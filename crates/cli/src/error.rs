use std::fmt;

#[derive(Debug)]
pub struct Failure {
    pub code: u8,
    pub message: String,
}

impl Failure {
    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

/// An address with no account, when an owner adds a member.
pub fn no_account(email: &str, failure: Failure) -> Failure {
    if failure.code != 5 {
        return failure;
    }
    Failure::new(
        5,
        format!(
            "No account with the email address {email} on this server. Check the address: it must match exactly. A person who has no account needs an invite: an admin creates one for their address in the web app under Account → Invite people to this server."
        ),
    )
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<secrets_client::Error> for Failure {
    fn from(e: secrets_client::Error) -> Self {
        use secrets_client::Error as E;
        let code = match &e {
            E::OAuth(_) | E::LoggedOut | E::StepUp | E::Status { status: 401, .. } => 3,
            E::Forbidden(_) | E::Status { status: 403, .. } => 4,
            E::NotFound(_) | E::Status { status: 404, .. } => 5,
            E::Integrity(_) => 6,
            E::Network | E::Response | E::Protocol | E::Status { status: 429 | 500..=599, .. } => 7,
            E::RotationRequired => 8,
            _ => 1,
        };
        let message = match &e {
            E::LoggedOut => "not logged in, or this device was revoked".into(),
            E::OAuth(c) if c == "invalid_grant" => "not logged in, or this device was revoked".into(),
            E::Integrity(m) => format!("INTEGRITY ERROR: {m}. Nothing was read or written."),
            other => other.to_string(),
        };
        Self { code, message }
    }
}

impl From<secrets_core::Error> for Failure {
    fn from(e: secrets_core::Error) -> Self {
        secrets_client::Error::Core(e).into()
    }
}
