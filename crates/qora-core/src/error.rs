use std::io;

use thiserror::Error;

/// Error returned while validating a single route specification.
#[derive(Debug, Error)]
pub enum RouteError {
    #[error("route has no upstream")]
    MissingUpstream,
    #[error("invalid upstream {url:?}: {reason}")]
    InvalidUpstream { url: String, reason: String },
    #[error("invalid host {host:?}: {reason}")]
    InvalidHost { host: String, reason: String },
    #[error("invalid path {path:?}: {reason}")]
    InvalidPath { path: String, reason: String },
    #[error("invalid timeout {0}ms")]
    InvalidTimeout(u64),
    #[error("invalid upstream TLS configuration: {0}")]
    InvalidUpstreamTls(String),
    #[error("invalid upstream policy: {0}")]
    InvalidUpstreamPolicy(String),
    #[error("invalid routing rule: {0}")]
    InvalidRule(String),
    #[error("middleware error: {0}")]
    Middleware(String),
    #[error("duplicate route for host {host:?} path {path:?}")]
    Duplicate { host: String, path: String },
}

/// Error produced while compiling one route. Invalid routes are skipped; the
/// rest of the configuration keeps serving.
#[derive(Debug, Error)]
#[error("route {id:?} from {origin}: {kind}")]
pub struct CompileError {
    pub id: String,
    pub origin: String,
    #[source]
    pub kind: RouteError,
}

/// Error produced while loading or validating the top-level configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid listen address {addr:?}: {reason}")]
    InvalidListen { addr: String, reason: String },
    #[error("invalid certificate entry: {0}")]
    InvalidCert(String),
    #[error("invalid tls configuration: {0}")]
    Tls(String),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("yaml error: {0}")]
    Yaml(String),
    #[error("toml error: {0}")]
    Toml(String),
    #[error("file provider: {0}")]
    FileProvider(String),
}

/// Error returned by a middleware factory or by a middleware at runtime.
#[derive(Debug, Error)]
pub enum MiddlewareError {
    #[error("unknown middleware {0:?}")]
    Unknown(String),
    #[error("invalid configuration for middleware {name:?}: {reason}")]
    InvalidConfig { name: String, reason: String },
    #[error("middleware {name:?} failed: {reason}")]
    Runtime { name: String, reason: String },
}

/// Error returned while loading, generating or selecting certificates.
#[derive(Debug, Error)]
pub enum CertError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("pem error: {0}")]
    Pem(String),
    #[error("invalid certificate/key: {0}")]
    Invalid(String),
    #[error("certificate generation failed: {0}")]
    Generation(String),
}
