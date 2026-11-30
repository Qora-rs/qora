//! Compiled routing snapshot.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::compression::CompressionPolicy;
use crate::config::MatchKind;
use crate::middleware::Middleware;
use crate::route::compiler::HostKey;
use crate::route::path::PathRouter;
use crate::route::rules::{EntryPoint, Rewrite, Rules};
use crate::route::upstream::Upstream;
use crate::route::{host_is_lowercase, strip_host_port};
use http::{HeaderMap, Method, Uri};

/// One compiled route. Everything needed per request was prepared at reload
/// time: upstream, middleware chain and prefix to strip.
pub struct CompiledRoute {
    pub id: Arc<str>,
    pub origin: Arc<str>,
    pub upstream: Upstream,
    pub strip_prefix: Option<Arc<str>>,
    pub middlewares: Arc<[Arc<dyn Middleware>]>,
    /// `Some` only when the route enables compression; disabled routes do no
    /// per-request compression work.
    pub compression: Option<CompressionPolicy>,
    pub timeout: Duration,
    pub health_check: Option<crate::config::HealthCheckSpec>,
    pub rewrite: Option<Rewrite>,
    pub access: Option<super::Access>,
    pub sticky_cookie: Option<crate::config::StickyCookieSpec>,
    pub in_flight: Option<Arc<super::InFlight>>,
    pub circuit: Option<Arc<super::CircuitBreaker>>,
    pub pass_host_header: bool,
}

impl std::fmt::Debug for CompiledRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledRoute")
            .field("id", &self.id)
            .field("origin", &self.origin)
            .field("strip_prefix", &self.strip_prefix)
            .field("upstream", &self.upstream)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Paths belonging to one host (or to the default host).
#[derive(Debug, Default)]
pub struct HostRoutes {
    pub(crate) paths: PathRouter,
}

impl HostRoutes {
    #[inline]
    pub fn lookup(&self, path: &str) -> Option<Arc<CompiledRoute>> {
        self.paths.lookup(path)
    }
}

#[derive(Debug)]
struct WildcardHost {
    /// Lower-case suffix without the leading `*.`
    suffix: Box<str>,
    routes: HostRoutes,
}

/// Immutable routing table, swapped atomically on reload.
#[derive(Debug, Default)]
pub struct Router {
    exact_hosts: HashMap<Box<str>, HostRoutes>,
    wildcard_hosts: Box<[WildcardHost]>,
    default_host: Option<HostRoutes>,
    pub health_routes: Vec<Arc<CompiledRoute>>,
    pub routes: Vec<Arc<CompiledRoute>>,
    conditional: Vec<ConditionalRoute>,
}

#[derive(Debug)]
pub(super) struct ConditionalRoute {
    pub hosts: Vec<HostKey>,
    pub path: String,
    pub kind: MatchKind,
    pub rules: Rules,
    pub route: Arc<CompiledRoute>,
}

impl ConditionalRoute {
    fn matches_path(&self, path: &str) -> bool {
        self.path == path
            || (self.kind == MatchKind::Prefix
                && (self.path == "/"
                    || path
                        .strip_prefix(&self.path)
                        .is_some_and(|tail| tail.starts_with('/'))))
    }
}

impl Router {
    pub(super) fn new(
        exact_hosts: HashMap<Box<str>, HostRoutes>,
        mut wildcard_hosts: Vec<(Box<str>, HostRoutes)>,
        default_host: Option<HostRoutes>,
        routes: Vec<Arc<CompiledRoute>>,
        mut conditional: Vec<ConditionalRoute>,
    ) -> Self {
        // Longest suffix first so `*.a.example.com` wins over `*.example.com`.
        wildcard_hosts.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        conditional.sort_by_key(|route| std::cmp::Reverse(route.rules.priority));
        let health_routes = routes
            .iter()
            .filter(|route| route.health_check.is_some())
            .cloned()
            .collect();
        Self {
            exact_hosts,
            wildcard_hosts: wildcard_hosts
                .into_iter()
                .map(|(suffix, routes)| WildcardHost { suffix, routes })
                .collect(),
            default_host,
            health_routes,
            routes,
            conditional,
        }
    }

    #[inline]
    pub fn resolve_request(
        &self,
        host: Option<&str>,
        uri: &Uri,
        method: &Method,
        headers: &HeaderMap,
        entrypoint: EntryPoint,
        listener_name: Option<&str>,
    ) -> Option<Arc<CompiledRoute>> {
        if self.conditional.is_empty() {
            return self.resolve(host, uri.path());
        }
        let name = host.map(strip_host_port);
        let (preferred, fallback) = self.conditional.split_at(
            self.conditional
                .partition_point(|route| route.rules.priority >= 0),
        );
        let find = |routes: &[ConditionalRoute]| {
            routes
                .iter()
                .find(|route| {
                    route.matches_path(uri.path())
                        && route.hosts.iter().any(|host| host.matches(name))
                        && route.rules.matches(
                            name,
                            uri,
                            method,
                            headers,
                            entrypoint,
                            listener_name,
                        )
                })
                .map(|route| route.route.clone())
        };
        find(preferred)
            .or_else(|| self.resolve(host, uri.path()))
            .or_else(|| find(fallback))
    }

    /// Resolve a request. `host` may contain a port. Exact hosts win over
    /// wildcards; if neither yields a path match, the default (`*`) rules are
    /// tried.
    #[inline]
    pub fn resolve(&self, host: Option<&str>, path: &str) -> Option<Arc<CompiledRoute>> {
        // A default-only table cannot match any host; skip host parsing and
        // the (empty) host maps on the hot path.
        if self.exact_hosts.is_empty() && self.wildcard_hosts.is_empty() {
            return self.default_host.as_ref()?.lookup(path);
        }
        if let Some(host) = host {
            let host = strip_host_port(host);
            if !host.is_empty() {
                if host_is_lowercase(host) {
                    if let Some(route) = self.resolve_lower(host, path) {
                        return Some(route);
                    }
                } else if host.len() <= 255 {
                    let mut buf = [0u8; 255];
                    for (slot, byte) in buf.iter_mut().zip(host.bytes()) {
                        *slot = byte.to_ascii_lowercase();
                    }
                    if let Ok(lower) = std::str::from_utf8(&buf[..host.len()]) {
                        if let Some(route) = self.resolve_lower(lower, path) {
                            return Some(route);
                        }
                    }
                }
            }
        }
        self.default_host.as_ref()?.lookup(path)
    }

    #[inline]
    fn resolve_lower(&self, host: &str, path: &str) -> Option<Arc<CompiledRoute>> {
        if let Some(routes) = self.exact_hosts.get(host) {
            if let Some(route) = routes.lookup(path) {
                return Some(route);
            }
        }
        for wildcard in self.wildcard_hosts.iter() {
            let suffix = &*wildcard.suffix;
            if host.len() > suffix.len()
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
                && &host[host.len() - suffix.len()..] == suffix
            {
                if let Some(route) = wildcard.routes.lookup(path) {
                    return Some(route);
                }
            }
        }
        None
    }

    /// Number of distinct host rule sets, for startup diagnostics.
    pub fn host_count(&self) -> usize {
        self.exact_hosts.len()
            + self.wildcard_hosts.len()
            + usize::from(self.default_host.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_host_port_handles_ipv6() {
        assert_eq!(strip_host_port("[::1]:8443"), "[::1]");
        assert_eq!(strip_host_port("example.com:443"), "example.com");
        assert_eq!(strip_host_port("example.com"), "example.com");
        assert_eq!(strip_host_port("[::1]"), "[::1]");
    }
}
