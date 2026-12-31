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
            E::Forbidden(_) | E::Status { status: 402 | 403, .. } => 4,
            E::Status { status: 429, code, .. } if !matches!(code.as_str(), "rate_limited" | "too_many_codes") => 4,
            E::NotFound(_) | E::Status { status: 404, .. } => 5,
            E::Integrity(_) => 6,
            E::Network | E::Response | E::Protocol | E::Status { status: 429 | 500..=599, .. } => 7,
            E::RotationRequired => 8,
            _ => 1,
        };
        let message = match &e {
            E::Status { message: Some(told), .. } => told.clone(),
            E::Status { code, .. } if code == "projects_admins_only" => {
                "only admins of this server can create projects".into()
            }
            E::Status { code, .. } if code == "limit_reached" => {
                "a limit of this server is reached: ask its operator".into()
            }
            E::Status { status: 402 | 403 | 429, code, .. } => refused(code),
            E::LoggedOut => "not logged in, or this device was revoked".into(),
            E::OAuth(c) if c == "invalid_grant" => "not logged in, or this device was revoked".into(),
            E::Integrity(m) => format!("INTEGRITY ERROR: {m}. Nothing was read or written."),
            other => other.to_string(),
        };
        Self { code, message }
    }
}

/// What a client says for a refusal that the server gave no message for.
fn refused(code: &str) -> String {
    format!("this server refused the change: {code}")
}

/// The refusal of a change that met a limit of the server, with the limit that a change of this kind meets.
pub fn limited(limit: &'static str) -> impl Fn(secrets_client::Error) -> Failure {
    refused_as(format!("the limit {limit} of this server is reached: ask its operator"))
}

/// The refusal of a change that met a limit of the server, with what `limit_reached` means for this change.
pub fn refused_as(reached: String) -> impl Fn(secrets_client::Error) -> Failure {
    move |e| match &e {
        secrets_client::Error::Status { code, message: None, .. } if code == "limit_reached" => {
            Failure::new(4, reached.clone())
        }
        _ => e.into(),
    }
}

/// The refusal of a device name: the server takes no blank name, no more than 64 characters and no control characters.
pub fn bad_name(e: secrets_client::Error) -> Failure {
    match &e {
        secrets_client::Error::Status { code, .. } if code == "invalid_request" => {
            Failure::new(2, "the name must not be blank, at most 64 characters, without control characters")
        }
        _ => e.into(),
    }
}

impl From<secrets_core::Error> for Failure {
    fn from(e: secrets_core::Error) -> Self {
        secrets_client::Error::Core(e).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrets_client::Error as E;

    fn status(status: u16, code: &str, message: Option<&str>) -> E {
        E::status(status, code.into(), message.map(String::from))
    }

    #[test]
    fn a_server_message_is_shown() {
        let f = Failure::from(status(403, "frozen", Some("Changes resume at noon.")));
        assert_eq!((f.code, f.message.as_str()), (4, "Changes resume at noon."));
        let f = Failure::from(status(402, "limit_reached", Some("Ask the operator.")));
        assert_eq!((f.code, f.message.as_str()), (4, "Ask the operator."));
        let f = limited("envs_per_project")(status(403, "limit_reached", Some("Not today.")));
        assert_eq!(f.message, "Not today.");
    }

    #[test]
    fn a_refusal_without_a_message_is_neutral() {
        for code in [402, 403] {
            let f = Failure::from(status(code, "new_account", None));
            assert_eq!((f.code, f.message.as_str()), (4, "this server refused the change: new_account"));
        }
        let f = Failure::from(status(429, "frozen", None));
        assert_eq!((f.code, f.message.as_str()), (4, "this server refused the change: frozen"));
        assert_eq!(Failure::from(status(429, "rate_limited", None)).code, 7);
        let f = Failure::from(status(403, "limit_reached", None));
        assert_eq!(f.message, "a limit of this server is reached: ask its operator");
    }

    #[test]
    fn a_message_that_is_not_plain_text_is_dropped() {
        let f = Failure::from(status(403, "frozen", Some("\u{1b}[2Jgone")));
        assert_eq!(f.message, "this server refused the change: frozen");
    }
}
