use auth_chad_core::Code;

use secrets_core::id::{Id, User};

use crate::entitlements::Refusal;
use crate::ports::{Conflict, StoreError};

#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
pub enum AppError {
    #[error("not found")]
    NotFound,
    #[error("forbidden")]
    Forbidden,
    #[error("invalid: {0}")]
    Invalid(#[from] secrets_core::Error),
    #[error("missing or unexpected key wraps")]
    Wraps,
    /// A new `x25519` wrap to a key set with an X-Wing key, after the end date of `x25519` wraps.
    #[error("x25519 wraps to a key set with an X-Wing key have ended on this server")]
    X25519Ended,
    #[error("records do not match the rotation")]
    Records,
    #[error("conflict")]
    Conflict(Conflict),
    #[error("log head is {0}")]
    Precondition(u64),
    #[error("{}", .0.as_str())]
    Auth(Code),
    #[error("storage backend failed")]
    Backend,
    #[error("this server sends no mail")]
    MailOff,
    #[error("the mail server did not take the message")]
    MailFailed,
    #[error("wrong code")]
    WrongCode,
    #[error("too many codes for this address or account today: try again tomorrow")]
    TooManyCodes,
    #[error("this address's domain cannot sign up on this server")]
    DomainRefused,
    #[error("the typed address is not the account's")]
    Unconfirmed,
    #[error("the account is the only owner of a project")]
    SoleOwner,
    #[error("this is the last enabled admin")]
    LastAdmin,
    #[error("refused by the entitlements")]
    Refused(Refusal),
    /// The change would make this user own more projects than the entitlements allow.
    #[error("refused by the entitlements of another account")]
    RefusedFor(Id<User>, Refusal),
}

impl From<StoreError> for AppError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Conflict(c) => Self::Conflict(c),
            StoreError::Backend => Self::Backend,
        }
    }
}

impl From<auth_chad_core::Error> for AppError {
    fn from(e: auth_chad_core::Error) -> Self {
        match e.code() {
            Code::NotFound => Self::NotFound,
            Code::Forbidden => Self::Forbidden,
            Code::Conflict => Self::Conflict(Conflict::State),
            Code::Taken => Self::Conflict(Conflict::Duplicate),
            Code::Backend => Self::Backend,
            Code::WrongCode => Self::WrongCode,
            Code::TooManyCodes => Self::TooManyCodes,
            Code::DomainRefused => Self::DomainRefused,
            Code::Unconfirmed => Self::Unconfirmed,
            code => Self::Auth(code),
        }
    }
}

impl From<auth_chad_core::StoreError> for AppError {
    fn from(_: auth_chad_core::StoreError) -> Self {
        Self::Backend
    }
}
