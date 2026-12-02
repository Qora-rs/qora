//! Routing: host lookup, prefix trie, compiled routes and the immutable
//! routing snapshot.

mod access;
mod circuit;
mod compiler;
mod digest_auth;
mod in_flight;
mod path;
mod router;
mod rules;
mod upstream;

pub use access::{Access, ForwardAuth};
pub use circuit::{CircuitBreaker, CircuitRequest};
pub use compiler::{compile, CompileOptions, CompileResult};
pub use digest_auth::DigestAccess;
pub use in_flight::{InFlight, InFlightGuard};
pub use router::{CompiledRoute, HostRoutes, Router};
pub use rules::{EntryPoint, Rewrite};
pub use upstream::{Endpoint, Upstream, UpstreamTls};

/// Remove the port from a `Host` header value. Handles bracketed IPv6.
#[inline]
pub fn strip_host_port(host: &str) -> &str {
    if host.starts_with('[') {
        if let Some(end) = host.find(']') {
            return &host[..end + 1];
        }
    }
    match host.rfind(':') {
        Some(idx) if host[idx + 1..].bytes().all(|b| b.is_ascii_digit()) => &host[..idx],
        _ => host,
    }
}

/// Lower-case ASCII host name without allocating when it is already lower-case.
#[inline]
pub fn host_is_lowercase(host: &str) -> bool {
    !host.bytes().any(|b| b.is_ascii_uppercase())
}
