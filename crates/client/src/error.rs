#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot reach the server")]
    Network,
    #[error("the server sent an invalid response")]
    Response,
    #[error("this server speaks no protocol version this client supports")]
    Protocol,
    #[error("server error {status}: {code}")]
    Status { status: u16, code: String },
    #[error("your session ended: log in again")]
    LoggedOut,
    #[error("use your passkey again, then repeat this")]
    StepUp,
    #[error("the passkey was not used: {0}")]
    Passkey(&'static str),
    #[error("login failed: {0}")]
    OAuth(String),
    #[error("not found: {0}")]
    NotFound(&'static str),
    #[error("not allowed: {0}")]
    Forbidden(&'static str),
    #[error("integrity check failed: {0}")]
    Integrity(&'static str),
    #[error("an owner must rotate this environment before it can be written")]
    RotationRequired,
    #[error("{0}")]
    Invalid(&'static str),
    #[error("{0}")]
    Core(#[from] secrets_core::Error),
}

/// What a browser says when a passkey gives no PRF output.
pub const NO_PRF: &str =
    "This passkey cannot unlock your key: the browser or the password manager does not support the PRF extension.";

/// A device whose key the token endpoint refuses (`invalid_grant`) is logged out: it was revoked.
impl From<auth_chad_client::Error> for Error {
    fn from(e: auth_chad_client::Error) -> Self {
        use auth_chad_client::Error as E;
        match e {
            E::Network => Self::Network,
            E::Malformed => Self::Response,
            E::Refused { code, .. } if code == "rotation_required" => Self::RotationRequired,
            E::Refused { code, .. } if code == "invalid_grant" => Self::LoggedOut,
            E::Refused { status, code } => Self::Status { status, code },
            E::StepUp => Self::StepUp,
            E::LoggedOut => Self::LoggedOut,
            E::Passkey(why) => Self::Passkey(why),
            E::NoPrf => Self::Invalid(NO_PRF),
            E::Key => Self::Integrity("the key does not open"),
        }
    }
}
