use std::sync::Arc;
use std::time::Instant;

use http::HeaderValue;
use pingora::protocols::http::compression::ResponseCompressionCtx;
use qora_core::request::Protocol;
use qora_core::route::CompiledRoute;

pub struct ProxyCtx {
    pub(super) route: Option<Arc<CompiledRoute>>,
    pub(super) origin: Option<HeaderValue>,
    pub(super) peer: std::net::SocketAddr,
    pub(super) protocol: Protocol,
    pub(super) compression: Option<Box<ResponseCompressionCtx>>,
    pub(super) start: Instant,
    pub(super) endpoint: Option<usize>,
    pub(super) connect_retried: bool,
    pub(super) request_slot: Option<qora_core::route::InFlightGuard>,
    pub(super) circuit: Option<qora_core::route::CircuitRequest>,
}

impl ProxyCtx {
    pub(super) fn new() -> Self {
        Self {
            route: None,
            origin: None,
            peer: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            protocol: Protocol::Http1,
            compression: None,
            start: Instant::now(),
            endpoint: None,
            connect_retried: false,
            request_slot: None,
            circuit: None,
        }
    }
}
