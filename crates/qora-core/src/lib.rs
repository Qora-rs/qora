//! Core, transport-agnostic building blocks for Qora.
//!
//! The crate intentionally contains no sockets and no async runtime: routing,
//! configuration models, middleware and certificate selection are pure data
//! structures so they can be exercised from unit tests and reused by both the
//! TCP (Pingora) and QUIC (quinn/h3) front-ends.

pub mod cert;
pub mod compression;
pub mod config;
pub mod error;
pub mod middleware;
pub mod request;
pub mod route;

pub use error::{CertError, CompileError, ConfigError, MiddlewareError, RouteError};
pub use request::{
    Decision, HeaderView, HeaderViewMut, ImmediateResponse, Protocol, RequestView, ResponseView,
};
