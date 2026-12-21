//! Compiled routing snapshot.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::compression::CompressionPolicy;
use crate::config::MatchKind;
use crate::middleware::Middleware;
use crate::route::compiler::HostKey;
use crate::route::path::{PathRouter, PrefixTrie};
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
    preferred: ConditionalPaths,
    fallback: ConditionalPaths,
}

#[derive(Debug)]
pub(super) struct ConditionalRoute {
    pub hosts: Vec<HostKey>,
    pub path: String,
    pub kind: MatchKind,
    pub rules: Rules,
    pub route: Arc<CompiledRoute>,
}

#[derive(Debug, Default)]
struct ConditionalPaths {
    routes: Vec<ConditionalRoute>,
    exact: HashMap<String, Vec<usize>>,
    prefixes: Option<PrefixTrie<Vec<usize>>>,
}

impl ConditionalPaths {
    fn new(routes: Vec<ConditionalRoute>) -> Self {
        let mut paths = Self {
            routes,
            ..Self::default()
        };
        if paths.routes.len() <= 1 {
            return paths;
        }
        let mut prefixes = HashMap::new();
        for (rank, route) in paths.routes.iter().enumerate() {
            let index = match route.kind {
                MatchKind::Exact => &mut paths.exact,
                MatchKind::Prefix => &mut prefixes,
            };
            index.entry(route.path.clone()).or_default().push(rank);
        }
        if !prefixes.is_empty() {
            let mut trie = PrefixTrie::default();
            for (path, ranks) in prefixes {
                trie.insert(&path, ranks);
            }
            paths.prefixes = Some(trie);
        }
        paths
    }

    fn find(
        &self,
        host: Option<&str>,
        uri: &Uri,
        method: &Method,
        headers: &HeaderMap,
        entrypoint: EntryPoint,
        listener_name: Option<&str>,
    ) -> Option<Arc<CompiledRoute>> {
        let matches = |route: &ConditionalRoute| {
            route.hosts.iter().any(|key| key.matches(host))
                && route
                    .rules
                    .matches(host, uri, method, headers, entrypoint, listener_name)
        };
        let path = uri.path();
        match self.routes.as_slice() {
            [] => return None,
            [route] => {
                let path_matches = route.path == path
                    || (route.kind == MatchKind::Prefix
                        && (route.path == "/"
                            || path
                                .strip_prefix(&route.path)
                                .is_some_and(|tail| tail.starts_with('/'))));
                return (path_matches && matches(route)).then(|| route.route.clone());
            }
            _ => {}
        }
        let mut best = self.routes.len();
        // All buckets use the same rank, so priority and config order win
        // across exact paths and every matching prefix.
        let mut check = |candidates: &Vec<usize>| {
            for &rank in candidates {
                if rank >= best {
                    break;
                }
                let route = &self.routes[rank];
                if matches(route) {
                    best = rank;
                    break;
                }
            }
        };
        if let Some(candidates) = self.exact.get(path) {
            check(candidates);
        }
        if let Some(prefixes) = &self.prefixes {
            prefixes.visit_matches(path, check);
        }
        self.routes.get(best).map(|route| route.route.clone())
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
        let fallback =
            conditional.split_off(conditional.partition_point(|route| route.rules.priority >= 0));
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
            preferred: ConditionalPaths::new(conditional),
            fallback: ConditionalPaths::new(fallback),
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
        if self.preferred.routes.is_empty() && self.fallback.routes.is_empty() {
            return self.resolve(host, uri.path());
        }
        let name = host.map(strip_host_port);
        self.preferred
            .find(name, uri, method, headers, entrypoint, listener_name)
            .or_else(|| self.resolve(host, uri.path()))
            .or_else(|| {
                self.fallback
                    .find(name, uri, method, headers, entrypoint, listener_name)
            })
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

    /// True when `host` has an explicitly configured exact or wildcard rule
    /// (the default `*` host does not count). Used by TLS passthrough to decide
    /// whether Qora terminates TLS for the SNI name.
    pub fn host_is_configured(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.');
        if host.is_empty() {
            return false;
        }
        let lower;
        let host = if host_is_lowercase(host) {
            host
        } else {
            lower = host.to_ascii_lowercase();
            lower.as_str()
        };
        if self.exact_hosts.contains_key(host) {
            return true;
        }
        self.wildcard_hosts.iter().any(|wildcard| {
            let suffix = &*wildcard.suffix;
            host.len() > suffix.len()
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
                && &host[host.len() - suffix.len()..] == suffix
        })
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

    #[test]
    fn configured_hosts_exclude_default_route() {
        let registry = crate::middleware::MiddlewareRegistry::default();
        let options = crate::route::CompileOptions {
            default_timeout: std::time::Duration::from_secs(5),
            global_middlewares: Vec::new(),
        };
        let result = crate::route::compile(
            &[
                crate::config::RouteSpec {
                    host: crate::config::HostList::One("app.example.com".into()),
                    upstream: Some("http://127.0.0.1:1".into()),
                    ..Default::default()
                },
                crate::config::RouteSpec {
                    host: crate::config::HostList::One("*.wild.example.com".into()),
                    upstream: Some("http://127.0.0.1:1".into()),
                    ..Default::default()
                },
                crate::config::RouteSpec {
                    upstream: Some("http://127.0.0.1:1".into()),
                    ..Default::default()
                },
            ],
            &registry,
            options,
        );
        let router = result.router;
        assert!(router.host_is_configured("app.example.com"));
        assert!(router.host_is_configured("APP.example.com".to_ascii_lowercase().as_str()));
        assert!(router.host_is_configured("a.wild.example.com"));
        assert!(router.host_is_configured("deep.a.wild.example.com"));
        assert!(!router.host_is_configured("legacy.example.org"));
        assert!(!router.host_is_configured("app.example.com.evil"));
        assert!(!router.host_is_configured(""));
    }
}
