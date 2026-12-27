//! Minimal Docker API client and label-to-route mapping.
//!
//! Deliberately dependency-free: a blocking unix-socket HTTP/1.1 request is
//! issued from `spawn_blocking` during a reload (every 2 s by default), never
//! on a request path. This keeps the binary small and avoids pulling a full
//! async Docker SDK into the proxy.

mod client;
mod container;
mod labels;
mod swarm;

use std::path::PathBuf;

use qora_core::config::RouteSpec;

#[derive(Debug, thiserror::Error)]
pub enum DockerError {
    #[error("invalid label snapshot: {0}")]
    Snapshot(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid http response from docker: {0}")]
    Http(String),
    #[error("docker returned status {status}: {body}")]
    Status { status: u16, body: String },
    #[error("invalid docker json: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Clone)]
pub struct DockerClient {
    socket: PathBuf,
    api_version: Option<String>,
}

pub struct DockerRoutes {
    pub routes: Vec<RouteSpec>,
    pub errors: Vec<String>,
    pub containers: usize,
}
