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
}
