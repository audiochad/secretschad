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
}
