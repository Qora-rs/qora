//! TCP front-end (Pingora).

mod headers;
mod proxy;
pub(crate) mod proxy_protocol;
mod resolve;
mod respond;

pub use proxy::QoraProxy;
