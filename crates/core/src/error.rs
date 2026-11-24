#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid length")]
    InvalidLength,
    #[error("invalid encoding")]
    InvalidEncoding,
    #[error("invalid prefix")]
    InvalidPrefix,
    #[error("field too long")]
    FieldTooLong,
    #[error("serialization failed")]
    Serialize,
    #[error("unsupported number")]
    UnsupportedNumber,
    #[error("invalid key")]
    InvalidKey,
    #[error("bad signature")]
    BadSignature,
    #[error("cryptographic operation failed")]
    Crypto,
    #[error("decryption failed")]
    Decrypt,
    #[error("invalid secret name")]
    InvalidName,
    #[error("value too long")]
    ValueTooLong,
    #[error("integrity check failed")]
    Integrity,
    #[error("checksum mismatch")]
    Checksum,
    #[error("invalid project log: {0}")]
    Log(#[from] LogError),
    #[error("invalid token: {0}")]
    Jwt(#[from] JwtError),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum JwtError {
    #[error("malformed")]
    Malformed,
    #[error("unsupported header")]
    UnsupportedHeader,
    #[error("claim mismatch")]
    Claims,
    #[error("outside the allowed time")]
    Time,
    #[error("access token hash mismatch")]
    AccessTokenHash,
    #[error("missing or stale nonce")]
    Nonce,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum LogError {
    #[error("broken chain")]
    Chain,
    #[error("wrong project")]
    Project,
    #[error("unknown key")]
    UnknownKey,
    #[error("author is not a member")]
    NotMember,
    #[error("author lacks the required role")]
    Forbidden,
    #[error("project must keep an owner")]
    LastOwner,
    #[error("entry inconsistent with state")]
    Inconsistent,
    #[error("rotation pending")]
    PendingRotation,
    #[error("fork or rollback")]
    Rollback,
}
