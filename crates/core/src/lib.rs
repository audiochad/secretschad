#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod encoding;
mod error;
pub mod fingerprint;
pub mod id;
pub mod jcs;
pub mod keys;
pub mod ports;

pub use error::Error;
