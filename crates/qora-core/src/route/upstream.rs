use std::fmt;
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use http::Uri;

use crate::config::{LoadBalance, UpstreamTlsSpec};

/// One backend address.
#[derive(Debug)]
pub struct Endpoint {
    pub host: Box<str>,
    pub port: u16,
    /// `host:port`, precomputed for the H3 client's absolute URI.
    pub authority: Box<str>,
    pub healthy: AtomicBool,
    pub cookie_id: Box<str>,
    pub latency_us: AtomicU64,
}

/// TLS policy for an HTTPS upstream, loaded once during config compilation.
#[derive(Clone, PartialEq)]
pub struct UpstreamTls {
    pub sni: Option<Box<str>>,
    pub verify_cert: bool,
    pub verify_hostname: bool,
    pub client_cert_pem: Option<Arc<[u8]>>,
    pub client_key_pem: Option<Arc<[u8]>>,
    pub alpn: Option<Box<str>>,
}

impl Default for UpstreamTls {
    fn default() -> Self {
        Self {
            sni: None,
            verify_cert: true,
            verify_hostname: true,
            client_cert_pem: None,
            client_key_pem: None,
            alpn: None,
        }
    }
}

impl fmt::Debug for UpstreamTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamTls")
            .field("sni", &self.sni)
            .field("verify_cert", &self.verify_cert)
            .field("verify_hostname", &self.verify_hostname)
            .field("client_cert", &self.client_cert_pem.is_some())
            .field("alpn", &self.alpn)
            .finish()
    }
}

/// A validated upstream URL plus round-robin state.
#[derive(Debug)]
pub struct Upstream {
    pub(super) endpoints: Box<[Endpoint]>,
    pub(super) tls: bool,
    pub(super) scheme: &'static str,
    tls_options: Option<UpstreamTls>,
    cursor: AtomicUsize,
    weights: Box<[usize]>,
    total_weight: usize,
    algorithm: LoadBalance,
}

impl Upstream {
    pub fn new(endpoints: Vec<Endpoint>, tls: bool, tls_options: Option<UpstreamTls>) -> Self {
        Self::with_weights(
            endpoints,
            if tls { "https" } else { "http" },
            tls_options,
            &[],
            LoadBalance::RoundRobin,
        )
    }

    pub(super) fn with_weights(
        endpoints: Vec<Endpoint>,
        scheme: &'static str,
        tls_options: Option<UpstreamTls>,
        weights: &[u16],
        algorithm: LoadBalance,
    ) -> Self {
        debug_assert!(!endpoints.is_empty());
        Self {
            endpoints: endpoints.into_boxed_slice(),
            tls: scheme == "https",
            scheme,
            tls_options,
            cursor: AtomicUsize::new(0),
            weights: weights.iter().map(|weight| usize::from(*weight)).collect(),
            total_weight: weights.iter().map(|weight| usize::from(*weight)).sum(),
            algorithm,
        }
    }

    #[inline]
    pub fn tls_options(&self) -> Option<&UpstreamTls> {
        self.tls_options.as_ref()
    }

    /// Next endpoint, round-robin. One atomic increment per request; relaxed
    /// ordering is sufficient for balancing.
    #[inline]
    pub fn next_endpoint(&self) -> Option<(usize, &Endpoint)> {
        let cursor = if self.endpoints.len() == 1 {
            0
        } else {
            self.cursor.fetch_add(1, Ordering::Relaxed)
        };
        let index = if self.weights.is_empty() {
            cursor % self.endpoints.len()
        } else {
            let mut slot = cursor % self.total_weight;
            self.weights
                .iter()
                .position(|weight| {
                    if slot < *weight {
                        true
                    } else {
                        slot -= *weight;
                        false
                    }
                })
                .expect("weight sum includes every slot")
        };
        let endpoint = &self.endpoints[index];
        if self.algorithm == LoadBalance::Adaptive && self.endpoints.len() > 1 && cursor % 8 != 0 {
            let count = self.endpoints.len();
            let alternative = (index + 1 + cursor / count % (count - 1)) % count;
            let candidate = &self.endpoints[alternative];
            if candidate.healthy.load(Ordering::Relaxed) {
                let latency = candidate.latency_us.load(Ordering::Relaxed);
                let selected_latency = endpoint.latency_us.load(Ordering::Relaxed);
                if !endpoint.healthy.load(Ordering::Relaxed)
                    || (latency != 0 && selected_latency != 0 && latency < selected_latency)
                {
                    return Some((alternative, candidate));
                }
            }
        }
        if endpoint.healthy.load(Ordering::Relaxed) {
            return Some((index, endpoint));
        }
        self.alternate_endpoint(index)
    }

    pub fn alternate_endpoint(&self, index: usize) -> Option<(usize, &Endpoint)> {
        (1..self.endpoints.len()).find_map(|offset| {
            let index = (index + offset) % self.endpoints.len();
            let endpoint = &self.endpoints[index];
            endpoint
                .healthy
                .load(Ordering::Relaxed)
                .then_some((index, endpoint))
        })
    }

    pub fn endpoints(&self) -> &[Endpoint] {
        &self.endpoints
    }

    pub fn observe_latency(&self, index: usize, start: Instant) {
        if self.algorithm != LoadBalance::Adaptive {
            return;
        }
        let sample = start.elapsed().as_micros().clamp(1, 3_600_000_000) as u64;
        let latency = &self.endpoints[index].latency_us;
        // `try_update` is unavailable on the minimum supported Rust version.
        #[allow(deprecated)]
        let _ = latency.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |previous| {
            Some(if previous == 0 {
                sample
            } else {
                (previous * 7 + sample) / 8
            })
        });
    }

    pub fn sticky_endpoint(&self, id: &str) -> Option<(usize, &Endpoint)> {
        self.endpoints.iter().enumerate().find(|(_, endpoint)| {
            endpoint.cookie_id.as_ref() == id && endpoint.healthy.load(Ordering::Relaxed)
        })
    }

    #[inline]
    pub fn is_tls(&self) -> bool {
        self.tls
    }

    #[inline]
    pub fn scheme(&self) -> &'static str {
        self.scheme
    }

    #[inline]
    pub fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }
}

/// Validate and load per-route upstream TLS material. Reading happens during
/// config compilation, not per request.
pub fn load_upstream_tls(
    spec: &UpstreamTlsSpec,
    upstream_tls: bool,
) -> Result<Option<UpstreamTls>, String> {
    if !upstream_tls {
        return Err("upstream_tls is only valid for https:// upstreams".to_string());
    }
    let (client_cert_pem, client_key_pem) = match (&spec.client_cert, &spec.client_key) {
        (None, None) => (None, None),
        (Some(cert), Some(key)) => {
            let cert_bytes = read_pem(cert)?;
            let key_bytes = read_pem(key)?;
            crate::cert::load_certified_key(&cert_bytes, &key_bytes)
                .map_err(|err| format!("invalid upstream client certificate or key: {err}"))?;
            (Some(Arc::from(cert_bytes)), Some(Arc::from(key_bytes)))
        }
        _ => {
            return Err("client_cert and client_key must be configured together".to_string());
        }
    };
    let alpn = match spec.alpn.as_deref() {
        None => None,
        Some("h1" | "h2" | "h2h1") => spec.alpn.as_deref().map(Box::<str>::from),
        Some(other) => {
            return Err(format!("alpn must be one of h1, h2, h2h1 (got {other:?})"));
        }
    };
    Ok(Some(UpstreamTls {
        sni: spec.sni.as_deref().map(Box::<str>::from),
        verify_cert: spec.verify_cert,
        verify_hostname: spec.verify_hostname,
        client_cert_pem,
        client_key_pem,
        alpn,
    }))
}

fn read_pem(path: &Path) -> Result<Vec<u8>, String> {
    let bytes =
        fs::read(path).map_err(|err| format!("upstream TLS file {}: {err}", path.display()))?;
    if bytes.is_empty() {
        return Err(format!("upstream TLS file {} is empty", path.display()));
    }
    Ok(bytes)
}

/// Parse an upstream URL of the form `scheme://host[:port]`.
///
/// A non-empty path other than `/` is rejected: path rewriting belongs to the
/// route (`strip_prefix`), not to hidden URL magic.
pub fn parse_upstream(url: &str) -> Result<(Endpoint, &'static str), String> {
    let uri: Uri = url.parse().map_err(|err| format!("not a URI: {err}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or("missing scheme (http://, https:// or h2c://)")?;
    let scheme = match scheme {
        "http" => "http",
        "https" => "https",
        "h2c" => "h2c",
        other => return Err(format!("unsupported scheme {other:?}")),
    };
    let authority = uri.authority().ok_or("missing host")?;
    if authority.as_str().contains('@') {
        return Err("userinfo is not supported".to_string());
    }
    let host = authority.host();
    if host.is_empty() {
        return Err("empty host".to_string());
    }
    let port = authority
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    if port == 0 {
        return Err("port must not be zero".to_string());
    }
    let path = uri.path();
    if !path.is_empty() && path != "/" {
        return Err(format!("upstream base path {path:?} is not supported"));
    }
    if uri.query().is_some() {
        return Err("upstream query is not supported".to_string());
    }
    let authority = format!("{host}:{port}");
    let mut id = DefaultHasher::new();
    authority.hash(&mut id);
    Ok((
        Endpoint {
            host: host.to_string().into_boxed_str(),
            port,
            authority: authority.into_boxed_str(),
            healthy: AtomicBool::new(true),
            cookie_id: format!("{:016x}", id.finish()).into(),
            latency_us: AtomicU64::new(0),
        },
        scheme,
    ))
}

#[derive(Debug)]
pub struct InFlight {
    max: usize,
    running: AtomicUsize,
}

impl InFlight {
    pub(super) fn new(max: usize) -> Self {
        Self {
            max,
            running: AtomicUsize::new(0),
        }
    }

    pub fn try_acquire(self: &Arc<Self>) -> Option<InFlightGuard> {
        #[allow(deprecated)]
        self.running
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < self.max).then_some(count + 1)
            })
            .ok()?;
        Some(InFlightGuard(self.clone()))
    }
}

pub struct InFlightGuard(Arc<InFlight>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::Relaxed);
    }
}
