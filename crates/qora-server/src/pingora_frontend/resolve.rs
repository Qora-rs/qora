//! Upstream address resolution for the Pingora path.
//!
//! `HttpPeer::new((host, port), ..)` calls blocking `getaddrinfo` and
//! `unwrap()`s the result, so hostnames must be resolved here: IP literals are
//! parsed, hostnames go through tokio's resolver (blocking pool) and a short TTL
//! cache keyed by the precomputed `host:port` authority.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::RwLock;
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(5);

#[derive(Default)]
pub struct Resolver {
    cache: RwLock<HashMap<Box<str>, (SocketAddr, Instant)>>,
}

impl Resolver {
    /// `authority` is `host:port` (the key); `host` may be a bracketed IPv6 literal.
    pub async fn resolve(&self, authority: &str, host: &str, port: u16) -> io::Result<SocketAddr> {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(ip, port));
        }
        let stale = {
            let cache = self.cache.read().unwrap_or_else(|e| e.into_inner());
            match cache.get(authority) {
                Some((addr, at)) if at.elapsed() < TTL => return Ok(*addr),
                Some((addr, _)) => Some(*addr),
                None => None,
            }
        };
        match tokio::net::lookup_host((host, port)).await {
            Ok(addrs) => {
                // Prefer IPv4 for backends listening only on 127.0.0.1.
                let addrs: Vec<SocketAddr> = addrs.collect();
                let addr = addrs
                    .iter()
                    .find(|addr| addr.is_ipv4())
                    .or_else(|| addrs.first())
                    .copied()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no addresses"))?;
                self.cache
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(authority.into(), (addr, Instant::now()));
                Ok(addr)
            }
            // Keep serving the last known address through a resolver outage.
            Err(_) if stale.is_some() => Ok(stale.expect("checked")),
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn literals_skip_the_resolver() {
        let resolver = Resolver::default();
        let v4 = resolver
            .resolve("127.0.0.1:9", "127.0.0.1", 9)
            .await
            .unwrap();
        assert_eq!(v4, "127.0.0.1:9".parse().unwrap());
        let v6 = resolver.resolve("[::1]:9", "[::1]", 9).await.unwrap();
        assert_eq!(v6, "[::1]:9".parse().unwrap());
        assert!(resolver.cache.read().unwrap().is_empty());
    }

    #[tokio::test]
    async fn hostnames_are_cached_and_failures_are_errors() {
        let resolver = Resolver::default();
        let addr = resolver
            .resolve("localhost:80", "localhost", 80)
            .await
            .unwrap();
        assert_eq!(addr.port(), 80);
        assert!(addr.is_ipv4());
        assert!(resolver.cache.read().unwrap().contains_key("localhost:80"));
        assert!(resolver
            .resolve("nonexistent.invalid:80", "nonexistent.invalid", 80)
            .await
            .is_err());
    }
}
