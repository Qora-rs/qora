//! Certificate storage, PEM loading and automatic self-signed generation.
//!
//! The store is an RCU snapshot: the TLS resolver reads it lock-free on every
//! handshake, while reloads build a new map and swap it in.

mod pem;
mod self_signed;
mod store;

pub use pem::{load_certified_key, load_certified_key_files};
pub use self_signed::{generate_self_signed_pem, write_self_signed};
pub use store::{CertMap, CertStore};
