mod service;
pub use service::MetricsService;

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use qora_core::request::Protocol;

const BUCKETS_US: [u64; 9] = [
    500, 1_000, 5_000, 10_000, 50_000, 100_000, 500_000, 1_000_000, 5_000_000,
];
const SHARDS: usize = 64;
static NEXT_SHARD: AtomicU64 = AtomicU64::new(0);
thread_local! {
    static SHARD: usize = (NEXT_SHARD.fetch_add(1, Relaxed) as usize).min(SHARDS - 1);
}

/// Labels come from fixed sets; request URLs, IPs and arbitrary methods cannot
/// create a series. No formatting or map lookups occur on the request path.
pub struct Metrics {
    pub no_route: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub reloads: AtomicU64,
    pub reload_errors: AtomicU64,
    tls_passthrough: [AtomicU64; 4],
    requests: Box<[RequestShard]>,
}

#[derive(Default)]
#[repr(align(64))]
struct RequestShard([RequestMetrics; 3]);

impl Metrics {
    pub fn new(enabled: bool) -> Self {
        Self {
            no_route: AtomicU64::default(),
            upstream_errors: AtomicU64::default(),
            reloads: AtomicU64::default(),
            reload_errors: AtomicU64::default(),
            tls_passthrough: Default::default(),
            requests: if enabled {
                (0..SHARDS).map(|_| RequestShard::default()).collect()
            } else {
                Box::new([])
            },
        }
    }
}

#[derive(Default)]
struct RequestMetrics {
    statuses: [AtomicU64; 6],
    duration_us: AtomicU64,
    buckets: [AtomicU64; 10],
}

impl Metrics {
    pub fn enabled(&self) -> bool {
        !self.requests.is_empty()
    }

    /// Count one SNI passthrough decision: 0 local, 1 upstream, 2 reject, 3 error.
    #[inline]
    pub fn observe_tls_passthrough(&self, decision: usize) {
        self.tls_passthrough[decision.min(3)].fetch_add(1, Relaxed);
    }

    #[inline]
    pub fn observe(&self, protocol: Protocol, status: u16, elapsed: Duration) {
        if !self.enabled() {
            return;
        }
        use Protocol::*;
        let protocol = match protocol {
            Http1 => 0,
            Http2 => 1,
            Http3 => 2,
        };
        let shard = SHARD.with(|index| *index);
        let stats = &self.requests[shard].0[protocol];
        let micros = elapsed.as_micros() as u64;
        let bucket = BUCKETS_US.partition_point(|limit| *limit < micros);
        let class = (status / 100) as usize;
        let status_count = &stats.statuses[if class <= 5 { class } else { 0 }];
        let bucket_count = &stats.buckets[bucket];
        if shard < SHARDS - 1 {
            // This worker is the only writer. Scrapes only read these atomics,
            // so a read/modify/write instruction is unnecessary.
            status_count.store(status_count.load(Relaxed).wrapping_add(1), Relaxed);
            stats.duration_us.store(
                stats.duration_us.load(Relaxed).wrapping_add(micros),
                Relaxed,
            );
            bucket_count.store(bucket_count.load(Relaxed).wrapping_add(1), Relaxed);
        } else {
            // The last shard is shared if the process uses more workers.
            status_count.fetch_add(1, Relaxed);
            stats.duration_us.fetch_add(micros, Relaxed);
            bucket_count.fetch_add(1, Relaxed);
        }
    }

    fn render(&self, body: &mut String) {
        for (name, help, counter) in [
            (
                "no_route_total",
                "Requests with no matching route.",
                &self.no_route,
            ),
            (
                "upstream_errors_total",
                "Errors encountered while proxying.",
                &self.upstream_errors,
            ),
            (
                "reloads_total",
                "Routing snapshots published.",
                &self.reloads,
            ),
            (
                "reload_errors_total",
                "Configuration reload errors.",
                &self.reload_errors,
            ),
        ] {
            let _ = writeln!(
                body,
                "# HELP qora_{name} {help}\n# TYPE qora_{name} counter\nqora_{name} {}",
                counter.load(Relaxed)
            );
        }
        body.push_str("# HELP qora_tls_passthrough_total TLS connections routed by SNI decision.\n# TYPE qora_tls_passthrough_total counter\n");
        for (index, decision) in ["local", "upstream", "reject", "error"]
            .into_iter()
            .enumerate()
        {
            let _ = writeln!(
                body,
                "qora_tls_passthrough_total{{decision=\"{decision}\"}} {}",
                self.tls_passthrough[index].load(Relaxed)
            );
        }
        body.push_str("# HELP qora_http_requests_total Completed HTTP requests by protocol and response class.\n# TYPE qora_http_requests_total counter\n");
        let protocols = ["http1", "http2", "http3"];
        for (index, protocol) in protocols.iter().enumerate() {
            for (status, class) in ["none", "1xx", "2xx", "3xx", "4xx", "5xx"]
                .into_iter()
                .enumerate()
            {
                let count: u64 = self
                    .requests
                    .iter()
                    .map(|shard| shard.0[index].statuses[status].load(Relaxed))
                    .sum();
                let _ = writeln!(
                    body,
                    "qora_http_requests_total{{protocol=\"{protocol}\",class=\"{class}\"}} {count}"
                );
            }
        }
        body.push_str("# HELP qora_http_request_duration_seconds Time to complete an HTTP request, in seconds.\n# TYPE qora_http_request_duration_seconds histogram\n");
        for (index, protocol) in protocols.iter().enumerate() {
            let mut count = 0;
            for bucket in 0..=BUCKETS_US.len() {
                count += self
                    .requests
                    .iter()
                    .map(|shard| shard.0[index].buckets[bucket].load(Relaxed))
                    .sum::<u64>();
                let bound = BUCKETS_US.get(bucket).map_or_else(
                    || "+Inf".into(),
                    |limit| (*limit as f64 / 1_000_000.0).to_string(),
                );
                let _ = writeln!(body, "qora_http_request_duration_seconds_bucket{{protocol=\"{protocol}\",le=\"{bound}\"}} {count}");
            }
            let micros: u64 = self
                .requests
                .iter()
                .map(|shard| shard.0[index].duration_us.load(Relaxed))
                .sum();
            let seconds = micros as f64 / 1_000_000.0;
            let _ = writeln!(body, "qora_http_request_duration_seconds_count{{protocol=\"{protocol}\"}} {count}\nqora_http_request_duration_seconds_sum{{protocol=\"{protocol}\"}} {seconds}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_overflow_shard_does_not_lose_samples() {
        let metrics = Metrics::new(true);
        std::thread::scope(|scope| {
            for _ in 0..(SHARDS + 4) {
                scope.spawn(|| {
                    for _ in 0..100 {
                        metrics.observe(Protocol::Http2, 200, Duration::from_micros(250));
                    }
                });
            }
        });
        let mut body = String::new();
        metrics.render(&mut body);
        assert!(body.contains(&format!(
            "qora_http_requests_total{{protocol=\"http2\",class=\"2xx\"}} {}\n",
            (SHARDS + 4) * 100
        )));
        assert!(body.contains(&format!(
            "qora_http_request_duration_seconds_count{{protocol=\"http2\"}} {}\n",
            (SHARDS + 4) * 100
        )));
    }
}
