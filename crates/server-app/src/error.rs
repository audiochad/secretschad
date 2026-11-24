use crate::ports::{Conflict, StoreError};

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum AppError {
    #[error("not found")]
    NotFound,
    #[error("forbidden")]
    Forbidden,
    #[error("invalid: {0}")]
    Invalid(#[from] secrets_core::Error),
    #[error("missing or unexpected key wraps")]
    Wraps,
    #[error("records do not match the rotation")]
    Records,
    #[error("conflict")]
    Conflict(Conflict),
    #[error("log head is {0}")]
    Precondition(u64),
    #[error("storage backend failed")]
    Backend,
}

impl From<StoreError> for AppError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Conflict(c) => Self::Conflict(c),
            StoreError::Backend => Self::Backend,
        }
    }
}
