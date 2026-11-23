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
pub mod keys;
pub mod ports;
pub mod wrap;

pub use error::Error;
