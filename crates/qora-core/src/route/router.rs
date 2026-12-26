//! Compiled routing snapshot.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::compression::CompressionPolicy;
use crate::config::MatchKind;
use crate::middleware::Middleware;
use crate::route::compiler::HostKey;
use crate::route::path::{PathRouter, PathTable};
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
    pub plan: Arc<crate::middleware::contract::Plan>,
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

#[derive(Debug, Default)]
enum WildcardHosts {
    #[default]
    Empty,
    Small(Box<[(Box<str>, HostRoutes)]>),
    Indexed {
        by_suffix: HashMap<Box<str>, HostRoutes>,
        max_len: usize,
    },
}

impl WildcardHosts {
    fn new(mut hosts: Vec<(Box<str>, HostRoutes)>) -> Self {
        match hosts.len() {
            0 => Self::Empty,
            1..=16 => {
                hosts.sort_unstable_by_key(|(suffix, _)| std::cmp::Reverse(suffix.len()));
                Self::Small(hosts.into_boxed_slice())
            }
            _ => Self::Indexed {
                max_len: hosts.iter().map(|(suffix, _)| suffix.len()).max().unwrap(),
                by_suffix: hosts.into_iter().collect(),
            },
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Small(hosts) => hosts.len(),
            Self::Indexed { by_suffix, .. } => by_suffix.len(),
        }
    }

    /// Try the most specific suffix first. A path miss can still match
    /// a broader wildcard, whereas TLS only needs the first matching host.
    #[inline]
    fn find<T>(&self, host: &str, mut select: impl FnMut(&HostRoutes) -> Option<T>) -> Option<T> {
        match self {
            Self::Empty => None,
            Self::Small(hosts) => hosts.iter().find_map(|(suffix, routes)| {
                let offset = host.len().checked_sub(suffix.len())?;
                if offset > 0
                    && host.as_bytes()[offset - 1] == b'.'
                    && &host.as_bytes()[offset..] == suffix.as_bytes()
                {
                    select(routes)
                } else {
                    None
                }
            }),
            Self::Indexed { by_suffix, max_len } => {
                // Skip labels that cannot fit a configured suffix, including
                // on oversized Host headers with many dots.
                let start = host.len().saturating_sub(max_len + 1);
                let mut tail = &host[host.ceil_char_boundary(start)..];
                while let Some((_, suffix)) = tail.split_once('.') {
                    if let Some(found) = by_suffix.get(suffix).and_then(&mut select) {
                        return Some(found);
                    }
                    tail = suffix;
                }
                None
            }
        }
    }
}

/// Exact-host table: skip hashing and host normalization for the common
/// single-host deployment.
#[derive(Debug, Default)]
enum ExactHosts {
    #[default]
    Empty,
    Single(Box<str>, HostRoutes),
    Many(HashMap<Box<str>, HostRoutes>),
}

impl ExactHosts {
    fn from_map(map: HashMap<Box<str>, HostRoutes>) -> Self {
        if map.is_empty() {
            Self::Empty
        } else if map.len() == 1 {
            let (host, routes) = map.into_iter().next().expect("one exact host");
            Self::Single(host, routes)
        } else {
            Self::Many(map)
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Single(..) => 1,
            Self::Many(map) => map.len(),
        }
    }

    #[inline]
    fn get(&self, host: &str) -> Option<&HostRoutes> {
        match self {
            Self::Empty => None,
            Self::Single(name, routes) => (host == &**name).then_some(routes),
            Self::Many(map) => map.get(host),
        }
    }

    #[inline]
    fn contains_key(&self, host: &str) -> bool {
        self.get(host).is_some()
    }
}

/// Immutable routing table, swapped atomically on reload.
#[derive(Debug, Default)]
pub struct Router {
    exact_hosts: ExactHosts,
    wildcard_hosts: WildcardHosts,
    default_host: Option<HostRoutes>,
    pub health_routes: Vec<Arc<CompiledRoute>>,
    pub routes: Vec<Arc<CompiledRoute>>,
    preferred: ConditionalPaths,
    fallback: ConditionalPaths,
}

#[derive(Debug)]
#[repr(C)]
pub(super) struct ConditionalRoute {
    pub hosts: Box<[HostKey]>,
    pub path: Box<str>,
    pub kind: MatchKind,
    pub rules: Rules,
    pub route: Arc<CompiledRoute>,
}

const MULTI_BUCKET: u32 = 1 << 31;

#[derive(Clone, Copy, Debug, Default)]
struct Bucket {
    start: u32,
    count: u32,
}

#[derive(Debug, Default)]
struct ConditionalPaths {
    routes: Box<[ConditionalRoute]>,
    /// `None` when there are zero or one conditional routes.
    index: Option<PathTable>,
    buckets: Box<[Bucket]>,
    candidates: Box<[u32]>,
}

impl ConditionalPaths {
    fn new(mut routes: Vec<ConditionalRoute>) -> Self {
        if routes.len() <= 1 {
            return Self {
                routes: routes.into_boxed_slice(),
                ..Self::default()
            };
        }
        assert!(
            routes.len() < MULTI_BUCKET as usize,
            "too many conditional routes"
        );
        let mut hosts = std::collections::HashSet::<Arc<str>>::new();
        for route in &mut routes {
            for key in &mut route.hosts {
                if let HostKey::Exact(host) | HostKey::Wildcard(host) = key {
                    if let Some(existing) = hosts.get(host.as_ref()) {
                        *host = existing.clone();
                    } else {
                        hosts.insert(host.clone());
                    }
                }
            }
        }

        // Sort ranks, not routes. Equal paths keep configuration priority.
        let mut ranks: Vec<_> = (0..routes.len() as u32).collect();
        let key = |rank: u32| {
            let route = &routes[rank as usize];
            (route.path.as_ref(), route.kind == MatchKind::Exact)
        };
        ranks.sort_unstable_by_key(|&rank| (key(rank), rank));
        let mut paths = Vec::new();
        let mut buckets = Vec::new();
        let mut candidates = Vec::new();
        for group in ranks.chunk_by(|&a, &b| key(a) == key(b)) {
            let first = &routes[group[0] as usize];
            let encoded = if group.len() == 1 {
                group[0]
            } else {
                let id = MULTI_BUCKET | buckets.len() as u32;
                buckets.push(Bucket {
                    start: candidates.len() as u32,
                    count: group.len() as u32,
                });
                candidates.extend_from_slice(group);
                id
            };
            paths.push((first.path.as_ref(), first.kind, encoded));
        }
        let index = PathTable::build(paths.iter().copied());
        Self {
            routes: routes.into_boxed_slice(),
            index: Some(index),
            candidates: candidates.into_boxed_slice(),
            buckets: buckets.into_boxed_slice(),
        }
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
        match &self.routes[..] {
            [] => return None,
            [route] => {
                let route_path = route.path.as_ref();
                let path_matches = route_path == path
                    || (route.kind == MatchKind::Prefix
                        && (route_path == "/"
                            || path
                                .strip_prefix(route_path)
                                .is_some_and(|tail| tail.starts_with('/'))));
                return (path_matches && matches(route)).then(|| route.route.clone());
            }
            _ => {}
        }
        let index = self.index.as_ref()?;
        let mut best = self.routes.len();
        // All buckets use the same rank, so priority and config order win
        // across exact paths and every matching prefix.
        let check = |encoded: u32| {
            if encoded & MULTI_BUCKET == 0 {
                let rank = encoded as usize;
                if rank < best && matches(&self.routes[rank]) {
                    best = rank;
                }
                return;
            }
            let bucket = self.buckets[(encoded & !MULTI_BUCKET) as usize];
            let start = bucket.start as usize;
            let end = start + bucket.count as usize;
            for &rank in &self.candidates[start..end] {
                let rank = rank as usize;
                if rank >= best {
                    break;
                }
                if matches(&self.routes[rank]) {
                    best = rank;
                    break;
                }
            }
        };
        index.visit_buckets(path, check);
        self.routes.get(best).map(|route| route.route.clone())
    }
}

impl Router {
    pub(super) fn new(
        exact_hosts: HashMap<Box<str>, HostRoutes>,
        wildcard_hosts: Vec<(Box<str>, HostRoutes)>,
        default_host: Option<HostRoutes>,
        routes: Vec<Arc<CompiledRoute>>,
        mut conditional: Vec<ConditionalRoute>,
    ) -> Self {
        conditional.sort_by_key(|route| std::cmp::Reverse(route.rules.priority));
        let fallback =
            conditional.split_off(conditional.partition_point(|route| route.rules.priority >= 0));
        let health_routes = routes
            .iter()
            .filter(|route| route.health_check.is_some())
            .cloned()
            .collect();
        Self {
            exact_hosts: ExactHosts::from_map(exact_hosts),
            wildcard_hosts: WildcardHosts::new(wildcard_hosts),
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
        if self.exact_hosts.is_empty() && matches!(self.wildcard_hosts, WildcardHosts::Empty) {
            return self.default_host.as_ref()?.lookup(path);
        }
        if let Some(host) = host {
            let host = strip_host_port(host);
            if !host.is_empty() {
                if let ExactHosts::Single(name, routes) = &self.exact_hosts {
                    if host.eq_ignore_ascii_case(name) {
                        if let Some(route) = routes.lookup(path) {
                            return Some(route);
                        }
                    }
                    if matches!(self.wildcard_hosts, WildcardHosts::Empty) {
                        return self.default_host.as_ref()?.lookup(path);
                    }
                }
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
        // Single exact hosts were already checked before lowercasing.
        if let ExactHosts::Many(hosts) = &self.exact_hosts {
            if let Some(route) = hosts.get(host).and_then(|routes| routes.lookup(path)) {
                return Some(route);
            }
        }
        self.wildcard_hosts.find(host, |routes| routes.lookup(path))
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
        self.wildcard_hosts.find(host, |_| Some(())).is_some()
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
    fn wildcard_indexes_preserve_host_and_path_precedence() {
        use crate::config::{HostList, RouteSpec};
        let spec = |host: &str, path: &str, id: &str| RouteSpec {
            host: HostList::One(host.into()),
            path: Some(path.into()),
            id: Some(id.into()),
            upstream: Some("http://127.0.0.1:1".into()),
            ..Default::default()
        };
        for padding in [0, 100] {
            let mut specs = vec![
                spec("*", "/", "default"),
                spec("*.example.org", "/api", "broad"),
                spec("*.a.example.org", "/api/v2", "narrow"),
                spec("deep.a.example.org", "/api/v2/x", "exact"),
            ];
            specs.extend((0..padding).map(|i| spec(&format!("*.p{i}.test"), "/", "other")));
            let compiled = crate::route::compile(&specs, &Default::default(), Default::default());
            assert!(compiled.errors.is_empty());
            let router = compiled.router;
            let resolve = |host, path| router.resolve(Some(host), path).unwrap().id.clone();
            let host = "DEEP.A.EXAMPLE.ORG:8443";
            assert_eq!(&*resolve(host, "/api/v2/x"), "exact");
            assert_eq!(&*resolve(host, "/api/v2"), "narrow");
            assert_eq!(&*resolve(host, "/api/v1"), "broad");
            assert_eq!(&*resolve(host, "/missing"), "default");
            assert_eq!(&*resolve("example.org", "/api"), "default");
            assert_eq!(&*resolve("ééé.example.org", "/api"), "broad");
            assert!(router.host_is_configured("foo.a.EXAMPLE.org."));
            assert!(!router.host_is_configured("foo.notexample.org"));
        }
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
