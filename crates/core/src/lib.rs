#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod aead;
pub mod encoding;
pub mod envelope;
mod error;
pub mod fingerprint;
pub mod id;
pub mod jcs;
pub mod jose;
pub mod keys;
pub mod log;
pub mod ports;
pub mod record;
pub mod recovery;
pub mod serde_b64;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod time;
pub mod wrap;

pub use error::{Error, JwtError, LogError};
