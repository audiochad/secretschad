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
