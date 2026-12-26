//! Fixed-window rate limiting used as an example middleware and as a cheap
//! overload guard.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use http::{HeaderValue, StatusCode};
use serde::Deserialize;

use crate::config::ConfigValue;
use crate::error::MiddlewareError;
use crate::middleware::{parse_options, Middleware};
use crate::request::{Decision, ImmediateResponse, RequestView};

#[derive(Debug, Deserialize)]
#[serde(default)]
struct Options {
    rps: u64,
    burst: u64,
    per_ip: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            rps: 1_000,
            burst: 0,
            per_ip: false,
        }
    }
}

type PerIpWindows = Mutex<(u64, HashMap<IpAddr, (u64, u64)>)>;

pub struct RateLimit {
    limit: u64,
    per_ip: bool,
    window: AtomicU64,
    used: AtomicU64,
    /// (second of the last prune, per-IP (window, count)).
    per_ip_windows: PerIpWindows,
}

impl Middleware for RateLimit {
    fn contract(&self, request: bool) -> Option<crate::middleware::v1::Contract> {
        use crate::middleware::v1::{Contract, Read, Write};
        request.then(|| Contract::new(&[Read::Ip], &[Write::Respond]))
    }
    #[inline]
    fn name(&self) -> &'static str {
        "rate_limit"
    }

    fn on_request(&self, req: &mut RequestView<'_>) -> Decision {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let exceeded = if self.per_ip {
            self.check_per_ip(req.peer.ip(), now)
        } else {
            self.check_global(now)
        };
        if exceeded {
            let mut response =
                ImmediateResponse::with_body(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
            if let Ok(value) = HeaderValue::from_str(&self.limit.to_string()) {
                response.headers.insert(http::header::RETRY_AFTER, value);
            }
            Decision::Respond(response)
        } else {
            Decision::Continue
        }
    }
}

impl RateLimit {
    #[inline]
    fn check_global(&self, now: u64) -> bool {
        if self.window.load(Ordering::Relaxed) != now {
            self.window.store(now, Ordering::Relaxed);
            self.used.store(0, Ordering::Relaxed);
        }
        self.used.fetch_add(1, Ordering::Relaxed) >= self.limit
    }

    fn check_per_ip(&self, ip: IpAddr, now: u64) -> bool {
        let mut guard = self.per_ip_windows.lock().expect("rate limit lock");
        let (last_prune, windows) = &mut *guard;
        let exceeded = {
            let entry = windows.entry(ip).or_insert((now, 0));
            if entry.0 != now {
                *entry = (now, 0);
            }
            entry.1 += 1;
            entry.1 > self.limit
        };
        // Bound memory under source-address churn. At most one O(n) sweep per
        // second: sweeping on every request while all entries are current would
        // make a many-source flood quadratic.
        if windows.len() > 65_536 && *last_prune != now {
            *last_prune = now;
            windows.retain(|_, (window, _)| *window == now);
        }
        exceeded
    }
}

pub fn build(options: &ConfigValue) -> Result<Arc<dyn Middleware>, MiddlewareError> {
    let opts: Options = parse_options("rate_limit", options)?;
    if opts.rps == 0 {
        return Err(MiddlewareError::InvalidConfig {
            name: "rate_limit".to_string(),
            reason: "rps must be greater than zero".to_string(),
        });
    }
    let limit = opts.rps.saturating_add(opts.burst);
    Ok(Arc::new(RateLimit {
        limit,
        per_ip: opts.per_ip,
        window: AtomicU64::new(0),
        used: AtomicU64::new(0),
        per_ip_windows: Mutex::new((0, HashMap::new())),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(rps: u64) -> RateLimit {
        RateLimit {
            limit: rps,
            per_ip: true,
            window: AtomicU64::new(0),
            used: AtomicU64::new(0),
            per_ip_windows: Mutex::new((0, HashMap::new())),
        }
    }

    #[test]
    fn per_ip_limits_and_resets_each_second() {
        let rl = limiter(2);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(!rl.check_per_ip(ip, 100));
        assert!(!rl.check_per_ip(ip, 100));
        assert!(rl.check_per_ip(ip, 100));
        assert!(!rl.check_per_ip(ip, 101));
    }

    #[test]
    fn sweep_runs_once_per_second() {
        let rl = limiter(1_000_000);
        for i in 0..70_000u32 {
            rl.check_per_ip(IpAddr::from(i.to_be_bytes()), 100);
        }
        // Old-window entries are dropped at the next second's first sweep only.
        rl.check_per_ip(IpAddr::from([1, 1, 1, 1]), 101);
        let len = rl.per_ip_windows.lock().unwrap().1.len();
        assert!(len <= 2, "len {len}");
        for i in 0..70_000u32 {
            rl.check_per_ip(IpAddr::from(i.to_be_bytes()), 101);
        }
        assert_eq!(rl.per_ip_windows.lock().unwrap().0, 101);
    }
}
