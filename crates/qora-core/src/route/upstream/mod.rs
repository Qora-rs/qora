mod endpoint;
mod tls;

pub use endpoint::{parse_upstream, Endpoint};
pub use tls::{load_upstream_tls, UpstreamTls};

use crate::config::LoadBalance;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

/// A validated upstream URL plus round-robin state.
#[derive(Debug)]
pub struct Upstream {
    pub(super) endpoints: Box<[Endpoint]>,
    pub(super) tls: bool,
    pub(super) scheme: &'static str,
    tls_options: Option<Box<UpstreamTls>>,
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
            tls_options: tls_options.map(Box::new),
            cursor: AtomicUsize::new(0),
            weights: weights.iter().map(|weight| usize::from(*weight)).collect(),
            total_weight: weights.iter().map(|weight| usize::from(*weight)).sum(),
            algorithm,
        }
    }

    #[inline]
    pub fn tls_options(&self) -> Option<&UpstreamTls> {
        self.tls_options.as_deref()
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
