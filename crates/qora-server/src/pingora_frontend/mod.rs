//! TCP front-end (Pingora).

mod headers;
mod proxy;
mod resolve;
mod respond;

pub use proxy::QoraProxy;
