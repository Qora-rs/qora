//! Shared process state. Everything on the request path is read-only except
//! atomics and RCU snapshots.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use arc_swap::ArcSwap;
use http::HeaderValue;
use qora_core::cert::CertStore;
use qora_core::config::FileConfig;
use qora_core::route::Router;

/// State shared by Pingora workers, the QUIC runtime and the reload loop.
pub struct SharedState {
    pub router: ArcSwap<Router>,
    pub certs: Arc<CertStore>,
    pub config: Arc<FileConfig>,
    pub metrics: crate::metrics::Metrics,
    pub basic_auth: Arc<crate::policy::basic_auth::BasicAuth>,
    /// `h3=":port"; ma=86400` when QUIC is enabled.
    pub alt_svc: Option<HeaderValue>,
    /// `private, max-age=N` for body-less GET responses; None when disabled.
    pub browser_cache: Option<HeaderValue>,
    pub access_log: bool,
    pub error_log: bool,
    /// HTTP-01 challenge tokens served on plain HTTP before routing.
    pub challenges: Arc<RwLock<HashMap<String, Arc<str>>>>,
    pub tls_challenges: Arc<CertStore>,
    /// Internal TLS listener address → public HTTPS bind, used by SNI
    /// passthrough so named listeners keep matching rules.
    pub https_listener_aliases: HashMap<std::net::SocketAddr, std::net::SocketAddr>,
}

impl SharedState {
    #[inline]
    pub fn router(&self) -> arc_swap::Guard<Arc<Router>> {
        self.router.load()
    }

    pub fn listener_name(
        &self,
        entrypoint: qora_core::route::EntryPoint,
        local: std::net::SocketAddr,
    ) -> Option<&str> {
        let local = self
            .https_listener_aliases
            .get(&local)
            .copied()
            .unwrap_or(local);
        self.config
            .listeners
            .named
            .iter()
            .find_map(|(name, listener)| {
                let bind = listener.address;
                let matches = bind == local
                    || bind.port() == local.port()
                        && bind.is_ipv4() == local.is_ipv4()
                        && bind.ip().is_unspecified();
                (matches && listener.protocol == entrypoint.as_str()).then_some(name.as_str())
            })
    }
}
