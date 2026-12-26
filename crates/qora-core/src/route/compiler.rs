//! Compile route specifications into an immutable router.
//!
//! Compilation is the only place where configuration strings are parsed. A
//! malformed route is reported and skipped; it never prevents other routes or
//! the listeners from running.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use crate::compression::{parse_policy, CompressionPolicy};
use crate::config::{HostList, MatchKind, MiddlewareSpec, RouteSpec};
use crate::error::{CompileError, RouteError};
use crate::middleware::Middleware;
use crate::middleware::MiddlewareRegistry;
use crate::route::path::PathRouterBuilder;
use crate::route::router::{CompiledRoute, ConditionalRoute, HostRoutes, Router};
use crate::route::rules::{Rewrite, Rules};
use crate::route::strip_host_port;
use crate::route::upstream::{load_upstream_tls, parse_upstream, Upstream, UpstreamTls};

/// Compilation tuning.
#[derive(Debug, Clone)]
pub struct CompileOptions {
    pub default_timeout: Duration,
    /// Chain compiled once and shared by every route (rate limits and CORS
    /// state must not be duplicated per route).
    pub global_middlewares: Vec<MiddlewareSpec>,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            default_timeout: Duration::from_secs(30),
            global_middlewares: Vec::new(),
        }
    }
}

/// Result of a configuration compilation pass.
pub struct CompileResult {
    pub router: Router,
    /// Invalid routes, individually reported.
    pub errors: Vec<CompileError>,
    /// Host names that need certificates (wildcards included as `*.name`).
    pub hosts: Vec<String>,
    /// Number of routes actually inserted.
    pub route_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum HostKey {
    Exact(Arc<str>),
    Wildcard(Arc<str>),
    Default,
}

impl HostKey {
    #[inline]
    pub fn matches(&self, host: Option<&str>) -> bool {
        match self {
            Self::Default => true,
            Self::Exact(expected) => {
                host.is_some_and(|host| host == &**expected || host.eq_ignore_ascii_case(expected))
            }
            Self::Wildcard(suffix) => host.is_some_and(|host| {
                let offset = host.len().saturating_sub(suffix.len());
                offset > 0
                    && host.as_bytes()[offset - 1] == b'.'
                    && host
                        .get(offset..)
                        .is_some_and(|host| host.eq_ignore_ascii_case(suffix))
            }),
        }
    }
    fn key(&self) -> &str {
        match self {
            Self::Exact(host) | Self::Wildcard(host) => host,
            Self::Default => "*",
        }
    }

    fn cert_name(&self) -> Option<String> {
        match self {
            Self::Exact(host) => Some(host.to_string()),
            Self::Wildcard(suffix) => Some(format!("*.{suffix}")),
            Self::Default => None,
        }
    }
}

struct PreparedRoute {
    route: Arc<CompiledRoute>,
    hosts: Vec<HostKey>,
    path: String,
    kind: MatchKind,
}

/// Compile all route specs. Never panics on bad input.
pub fn compile(
    specs: &[RouteSpec],
    registry: &MiddlewareRegistry,
    options: CompileOptions,
) -> CompileResult {
    let mut errors = Vec::new();
    let mut exact: HashMap<Arc<str>, PathRouterBuilder> = HashMap::new();
    let mut wildcard: HashMap<Arc<str>, PathRouterBuilder> = HashMap::new();
    let mut default: Option<PathRouterBuilder> = None;
    let mut seen = HashSet::new();
    let mut cert_hosts: BTreeSet<String> = BTreeSet::new();
    let mut route_count = 0usize;
    let mut routes = Vec::new();
    let mut conditional = Vec::new();
    let mut conditional_keys = HashSet::new();

    let mut global_compression: Option<CompressionPolicy> = None;
    let mut global_middlewares: Vec<Arc<dyn Middleware>> =
        Vec::with_capacity(options.global_middlewares.len());
    for spec in &options.global_middlewares {
        if spec.name == "compression" {
            match parse_policy(&spec.options) {
                Ok(policy) => global_compression = policy,
                Err(err) => errors.push(CompileError {
                    id: "middleware:compression".to_string(),
                    origin: "config".to_string(),
                    kind: RouteError::Middleware(format!("compression: {err}")),
                }),
            }
            continue;
        }
        match registry.build(spec) {
            Ok(middleware) => global_middlewares.push(middleware),
            Err(err) => errors.push(CompileError {
                id: format!("middleware:{}", spec.name),
                origin: "config".to_string(),
                kind: RouteError::Middleware(err.to_string()),
            }),
        }
    }

    for spec in specs {
        if !spec.enabled {
            continue;
        }
        let prepared = match prepare(
            spec,
            registry,
            &options,
            &global_middlewares,
            global_compression.as_ref(),
        ) {
            Ok(prepared) => prepared,
            Err(kind) => {
                errors.push(CompileError {
                    id: spec
                        .id
                        .clone()
                        .unwrap_or_else(|| format!("{:?}", spec.path)),
                    origin: spec.source.clone().unwrap_or_else(|| "static".to_string()),
                    kind,
                });
                continue;
            }
        };

        if let Some(spec_rules) = &spec.rules {
            let rules = match Rules::compile(spec_rules) {
                Ok(rules) => rules,
                Err(kind) => {
                    errors.push(CompileError {
                        id: prepared.route.id.to_string(),
                        origin: prepared.route.origin.to_string(),
                        kind,
                    });
                    continue;
                }
            };
            if !conditional_keys.insert((
                prepared.hosts.clone(),
                prepared.path.clone(),
                prepared.kind,
                spec_rules,
            )) {
                errors.push(CompileError {
                    id: prepared.route.id.to_string(),
                    origin: prepared.route.origin.to_string(),
                    kind: RouteError::InvalidRule("duplicate conditional route".into()),
                });
                continue;
            }
            cert_hosts.extend(prepared.hosts.iter().filter_map(HostKey::cert_name));
            routes.push(prepared.route.clone());
            conditional.push(ConditionalRoute {
                hosts: prepared.hosts.into_boxed_slice(),
                path: prepared.path.into_boxed_str(),
                kind: prepared.kind,
                rules,
                route: prepared.route,
            });
            route_count += 1;
            continue;
        }
        let mut inserted = false;
        for host in &prepared.hosts {
            let duplicate_key = (host.key().to_owned(), prepared.path.clone(), prepared.kind);
            if !seen.insert(duplicate_key) {
                errors.push(CompileError {
                    id: prepared.route.id.to_string(),
                    origin: prepared.route.origin.to_string(),
                    kind: RouteError::Duplicate {
                        host: host.key().to_owned(),
                        path: prepared.path.clone(),
                    },
                });
                continue;
            }
            if let Some(name) = host.cert_name() {
                cert_hosts.insert(name);
            }
            match host {
                HostKey::Exact(name) => exact.entry(name.clone()).or_default().insert(
                    &prepared.path,
                    prepared.kind,
                    prepared.route.clone(),
                ),
                HostKey::Wildcard(suffix) => wildcard.entry(suffix.clone()).or_default().insert(
                    &prepared.path,
                    prepared.kind,
                    prepared.route.clone(),
                ),
                HostKey::Default => default.get_or_insert_with(PathRouterBuilder::new).insert(
                    &prepared.path,
                    prepared.kind,
                    prepared.route.clone(),
                ),
            }
            inserted = true;
        }
        if inserted {
            route_count += 1;
            routes.push(prepared.route);
        }
    }

    drop(seen);
    drop(conditional_keys);
    let exact = exact
        .into_iter()
        .map(|(host, builder)| {
            (
                host.to_string().into_boxed_str(),
                HostRoutes {
                    paths: builder.build(),
                },
            )
        })
        .collect();
    let wildcard = wildcard
        .into_iter()
        .map(|(suffix, builder)| {
            (
                suffix.to_string().into_boxed_str(),
                HostRoutes {
                    paths: builder.build(),
                },
            )
        })
        .collect();
    let default = default.map(|builder| HostRoutes {
        paths: builder.build(),
    });

    CompileResult {
        router: Router::new(exact, wildcard, default, routes, conditional),
        errors,
        hosts: cert_hosts.into_iter().collect(),
        route_count,
    }
}

fn prepare(
    spec: &RouteSpec,
    registry: &MiddlewareRegistry,
    options: &CompileOptions,
    global_middlewares: &[Arc<dyn Middleware>],
    global_compression: Option<&CompressionPolicy>,
) -> Result<PreparedRoute, RouteError> {
    let hosts = parse_hosts(&spec.host)?;
    let path = normalize_path(spec.path.as_deref().unwrap_or("/"))?;

    let mut urls: Vec<&str> = Vec::new();
    if let Some(primary) = spec.upstream.as_deref() {
        if !primary.trim().is_empty() {
            urls.push(primary.trim());
        }
    }
    for url in &spec.upstreams {
        if !url.trim().is_empty() {
            urls.push(url.trim());
        }
    }
    if urls.is_empty() {
        return Err(RouteError::MissingUpstream);
    }
    let mut endpoints = Vec::with_capacity(urls.len());
    let mut scheme = None;
    for url in urls {
        let (endpoint, endpoint_scheme) =
            parse_upstream(url).map_err(|reason| RouteError::InvalidUpstream {
                url: url.to_string(),
                reason,
            })?;
        match scheme {
            None => scheme = Some(endpoint_scheme),
            Some(expected) if expected != endpoint_scheme => {
                return Err(RouteError::InvalidUpstream {
                    url: url.to_string(),
                    reason: "all endpoints of a route must use the same scheme".to_string(),
                });
            }
            Some(_) => {}
        }
        endpoints.push(endpoint);
    }
    let scheme = scheme.expect("upstream list is nonempty");
    let upstream_tls_enabled = scheme == "https";
    let upstream_tls = spec
        .upstream_tls
        .as_ref()
        .map(|tls| load_upstream_tls(tls, upstream_tls_enabled))
        .transpose()
        .map_err(RouteError::InvalidUpstreamTls)?
        .flatten()
        .or_else(|| upstream_tls_enabled.then(UpstreamTls::default));
    if !spec.upstream_weights.is_empty()
        && (spec.upstream_weights.len() != endpoints.len() || spec.upstream_weights.contains(&0))
    {
        return Err(RouteError::InvalidUpstreamPolicy(
            "provide one positive weight per endpoint".into(),
        ));
    }
    if let Some(check) = &spec.health_check {
        let path: http::uri::PathAndQuery = check
            .path
            .parse()
            .map_err(|_| RouteError::InvalidUpstreamPolicy("invalid health check path".into()))?;
        if !path.path().starts_with('/')
            || check.path.contains('#')
            || check.interval_ms < 250
            || check.timeout_ms == 0
            || check.timeout_ms > 3_600_000
            || check.interval_ms > 86_400_000
        {
            return Err(RouteError::InvalidUpstreamPolicy("health check needs an absolute path, interval 250–86400000ms and timeout 1–3600000ms".into()));
        }
    }
    let upstream = Upstream::with_weights(
        endpoints,
        scheme,
        upstream_tls,
        &spec.upstream_weights,
        spec.load_balance,
    );
    if spec.max_in_flight == Some(0) {
        return Err(RouteError::InvalidUpstreamPolicy(
            "max_in_flight must be positive".into(),
        ));
    }
    if spec.circuit_breaker.as_ref().is_some_and(|policy| {
        policy.consecutive_failures == 0 || !(1..=86_400_000).contains(&policy.open_ms)
    }) {
        return Err(RouteError::InvalidUpstreamPolicy(
            "circuit breaker requires a positive failure threshold and open_ms 1–86400000".into(),
        ));
    }
    if let Some(cookie) = &spec.sticky_cookie {
        if cookie.name.is_empty()
            || !cookie
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            return Err(RouteError::InvalidUpstreamPolicy(
                "sticky cookie name must contain only letters, digits, _ or -".into(),
            ));
        }
    }

    let timeout_ms = spec
        .timeout_ms
        .unwrap_or(options.default_timeout.as_millis() as u64);
    if timeout_ms == 0 || timeout_ms > 3_600_000 {
        return Err(RouteError::InvalidTimeout(timeout_ms));
    }

    let route_compression = spec
        .middlewares
        .iter()
        .rev()
        .find(|middleware| middleware.name == "compression");
    let compression = match route_compression {
        Some(spec) => parse_policy(&spec.options)
            .map_err(|err| RouteError::Middleware(format!("compression: {err}")))?,
        None => global_compression.cloned(),
    };

    let overridden: HashSet<&str> = spec
        .middlewares
        .iter()
        .map(|middleware| middleware.name.as_str())
        .collect();
    let mut middlewares = Vec::with_capacity(global_middlewares.len() + spec.middlewares.len());
    for middleware in global_middlewares {
        if !overridden.contains(middleware.name()) {
            middlewares.push(middleware.clone());
        }
    }
    for middleware in &spec.middlewares {
        if middleware.name == "compression" {
            continue;
        }
        middlewares.push(
            registry
                .build(middleware)
                .map_err(|err| RouteError::Middleware(err.to_string()))?,
        );
    }

    let id: Arc<str> = spec
        .id
        .clone()
        .unwrap_or_else(|| {
            let hosts = hosts.iter().map(HostKey::key).collect::<Vec<_>>().join(",");
            format!("{hosts}|{path}|{:?}", spec.match_kind)
        })
        .into();
    let origin: Arc<str> = spec
        .source
        .clone()
        .unwrap_or_else(|| "static".to_string())
        .into();

    let route = Arc::new(CompiledRoute {
        id,
        origin,
        upstream,
        strip_prefix: if spec.strip_prefix && path != "/" {
            Some(path.clone().into())
        } else {
            None
        },
        plan: if middlewares.is_empty() {
            static EMPTY: std::sync::LazyLock<Arc<crate::middleware::contract::Plan>> =
                std::sync::LazyLock::new(Arc::default);
            EMPTY.clone()
        } else {
            Arc::new(
                crate::middleware::contract::Plan::compile(&middlewares)
                    .map_err(RouteError::Middleware)?,
            )
        },
        middlewares: middlewares.into(),
        compression,
        timeout: Duration::from_millis(timeout_ms),
        health_check: spec.health_check.clone(),
        rewrite: spec.rewrite.as_ref().map(Rewrite::compile).transpose()?,
        access: spec
            .access
            .as_ref()
            .map(super::Access::compile)
            .transpose()?,
        sticky_cookie: spec.sticky_cookie.clone(),
        in_flight: spec
            .max_in_flight
            .map(|max| Arc::new(super::InFlight::new(max))),
        circuit: spec
            .circuit_breaker
            .as_ref()
            .map(|policy| Arc::new(super::CircuitBreaker::new(policy))),
        pass_host_header: spec.pass_host_header,
    });

    Ok(PreparedRoute {
        route,
        hosts,
        path,
        kind: spec.match_kind,
    })
}

fn parse_hosts(list: &HostList) -> Result<Vec<HostKey>, RouteError> {
    let mut hosts = Vec::new();
    for entry in list.as_slice() {
        for part in entry.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let host = normalize_route_host(part)?;
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
    }
    if hosts.is_empty() {
        hosts.push(HostKey::Default);
    }
    Ok(hosts)
}

fn normalize_route_host(raw: &str) -> Result<HostKey, RouteError> {
    if raw == "*" {
        return Ok(HostKey::Default);
    }
    let lower = raw.to_ascii_lowercase();
    let host = strip_host_port(&lower);
    if host.is_empty() {
        return Err(RouteError::InvalidHost {
            host: raw.to_string(),
            reason: "empty host".to_string(),
        });
    }
    let invalid = |reason: &str| RouteError::InvalidHost {
        host: raw.to_string(),
        reason: reason.to_string(),
    };
    let invalid_chars = |value: &str| {
        value
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@' | b'*'))
    };
    if let Some(suffix) = host.strip_prefix("*.") {
        if suffix.is_empty()
            || suffix.contains(':')
            || suffix.starts_with('.')
            || invalid_chars(suffix)
        {
            return Err(invalid("invalid wildcard suffix"));
        }
        return Ok(HostKey::Wildcard(Arc::from(suffix)));
    }
    if invalid_chars(host) {
        return Err(invalid("contains invalid characters"));
    }
    Ok(HostKey::Exact(Arc::from(host)))
}

fn normalize_path(path: &str) -> Result<String, RouteError> {
    let path = path.trim();
    if !path.starts_with('/') {
        return Err(RouteError::InvalidPath {
            path: path.to_string(),
            reason: "path must start with `/`".to_string(),
        });
    }
    if path
        .bytes()
        .any(|b| b.is_ascii_whitespace() || matches!(b, b'?' | b'#'))
    {
        return Err(RouteError::InvalidPath {
            path: path.to_string(),
            reason: "path must not contain whitespace, `?` or `#`".to_string(),
        });
    }
    let trimmed = path.trim_end_matches('/');
    Ok(if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{MiddlewareSpec, RouteSpec};

    fn spec(host: &str, path: &str, upstream: &str) -> RouteSpec {
        RouteSpec {
            host: HostList::One(host.to_string()),
            path: Some(path.to_string()),
            upstream: Some(upstream.to_string()),
            ..RouteSpec::default()
        }
    }

    #[test]
    fn conditional_index_preserves_priority_order_and_path_boundaries() {
        let route = |id: &str, path, match_kind, priority: Option<i32>| RouteSpec {
            id: Some(id.into()),
            match_kind,
            rules: priority.map(|priority| crate::config::RouteRules {
                priority,
                methods: vec!["GET".into()],
                ..Default::default()
            }),
            ..spec("api.example.com", path, "http://127.0.0.1:9001")
        };
        use MatchKind::{Exact, Prefix};
        let specs = [
            route("wide", "/api", Prefix, Some(10)),
            route("narrow", "/api/v1", Prefix, Some(10)),
            route("exact", "/api/v1", Exact, Some(10)),
            route("higher", "/api/v2", Exact, Some(11)),
            route("ordinary", "/about", Exact, None),
            route("fallback", "/", Prefix, Some(-1)),
        ];
        let compiled = compile(
            &specs,
            &MiddlewareRegistry::default(),
            CompileOptions::default(),
        );
        assert!(compiled.errors.is_empty(), "{:?}", compiled.errors);
        for (path, expected) in [
            ("/api/v1", "wide"),
            ("/api/v2?tab=1", "higher"),
            ("/apix", "fallback"),
            ("/about", "ordinary"),
        ] {
            let found = compiled.router.resolve_request(
                Some("API.EXAMPLE.COM:443"),
                &path.parse().unwrap(),
                &http::Method::GET,
                &http::HeaderMap::new(),
                crate::route::EntryPoint::Http,
                None,
            );
            assert_eq!(found.unwrap().id.as_ref(), expected, "{path}");
        }
    }

    #[test]
    fn compiles_and_resolves_hosts_paths() {
        let registry = MiddlewareRegistry::default();
        let specs = vec![
            spec("api.example.com", "/v1", "http://127.0.0.1:9001"),
            spec("*.example.com", "/", "http://127.0.0.1:9002"),
            spec("*", "/health", "http://127.0.0.1:9003"),
        ];
        let result = compile(&specs, &registry, CompileOptions::default());
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.route_count, 3);
        assert_eq!(
            result
                .router
                .resolve(Some("api.example.com:443"), "/v1/x")
                .unwrap()
                .id
                .as_ref(),
            "api.example.com|/v1|Prefix"
        );
        assert_eq!(
            result
                .router
                .resolve(Some("API.EXAMPLE.COM"), "/v2")
                .unwrap()
                .id
                .as_ref(),
            "example.com|/|Prefix"
        );
        assert_eq!(
            result
                .router
                .resolve(Some("a.example.com"), "/x")
                .unwrap()
                .id
                .as_ref(),
            "example.com|/|Prefix"
        );
        assert_eq!(
            result.router.resolve(None, "/health").unwrap().id.as_ref(),
            "*|/health|Prefix"
        );
        assert!(result.router.resolve(Some("other.test"), "/v1").is_none());
    }

    #[test]
    fn invalid_route_does_not_break_others() {
        let registry = MiddlewareRegistry::default();
        let mut bad = spec("bad.example.com", "no-slash", "http://127.0.0.1:1");
        bad.id = Some("bad".to_string());
        let specs = vec![
            bad,
            spec("ok.example.com", "/", "http://127.0.0.1:2"),
            spec("no-upstream.example.com", "/", ""),
        ];
        let result = compile(&specs, &registry, CompileOptions::default());
        assert_eq!(result.errors.len(), 2);
        assert_eq!(result.route_count, 1);
        assert!(result.router.resolve(Some("ok.example.com"), "/").is_some());
        assert!(result
            .router
            .resolve(Some("bad.example.com"), "/")
            .is_none());
    }

    #[test]
    fn middleware_is_compiled_and_unknown_is_skipped() {
        let registry = MiddlewareRegistry::default();
        let mut ok = spec("a.test", "/", "http://127.0.0.1:1");
        ok.middlewares = vec![MiddlewareSpec::new("request_id")];
        let mut bad = spec("b.test", "/", "http://127.0.0.1:1");
        bad.middlewares = vec![MiddlewareSpec::new("nope")];
        let result = compile(&[ok, bad], &registry, CompileOptions::default());
        assert_eq!(result.errors.len(), 1);
        assert_eq!(
            result
                .router
                .resolve(Some("a.test"), "/")
                .unwrap()
                .middlewares
                .len(),
            1
        );
    }

    #[test]
    fn global_middlewares_are_shared_and_route_overrides_win() {
        let registry = MiddlewareRegistry::default();
        let mut override_route = spec("b.test", "/", "http://127.0.0.1:2");
        override_route.middlewares = vec![MiddlewareSpec::with_options(
            "rate_limit",
            crate::config::ConfigValue::map([("rps", 10_000u64.into())]),
        )];
        let specs = vec![spec("a.test", "/", "http://127.0.0.1:1"), override_route];
        let options = CompileOptions {
            global_middlewares: vec![
                MiddlewareSpec::new("request_id"),
                MiddlewareSpec::with_options(
                    "rate_limit",
                    crate::config::ConfigValue::map([("rps", 5u64.into())]),
                ),
            ],
            ..CompileOptions::default()
        };
        let result = compile(&specs, &registry, options);
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        let a = result.router.resolve(Some("a.test"), "/").unwrap();
        let b = result.router.resolve(Some("b.test"), "/").unwrap();
        assert_eq!(a.middlewares.len(), 2);
        assert_eq!(b.middlewares.len(), 2);
        assert_eq!(a.middlewares[0].name(), "request_id");
        assert_eq!(a.middlewares[1].name(), "rate_limit");
        // Global instances are shared between routes.
        assert!(Arc::ptr_eq(&a.middlewares[0], &b.middlewares[0]));
        // The route-level rate_limit replaces the global one.
        assert!(!Arc::ptr_eq(&a.middlewares[1], &b.middlewares[1]));
        assert_eq!(b.middlewares[1].name(), "rate_limit");
    }

    #[test]
    fn global_compression_is_inherited_and_can_be_disabled_per_route() {
        let registry = MiddlewareRegistry::default();
        let mut plain = spec("plain.test", "/", "http://127.0.0.1:1");
        plain.middlewares = vec![MiddlewareSpec::with_options(
            "compression",
            crate::config::ConfigValue::map([("enabled", false.into())]),
        )];
        let specs = vec![spec("compressed.test", "/", "http://127.0.0.1:2"), plain];
        let options = CompileOptions {
            global_middlewares: vec![MiddlewareSpec::with_options(
                "compression",
                crate::config::ConfigValue::map([
                    ("level", 5u64.into()),
                    ("algorithms", "gzip".into()),
                ]),
            )],
            ..CompileOptions::default()
        };
        let result = compile(&specs, &registry, options);
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        let compressed = result.router.resolve(Some("compressed.test"), "/").unwrap();
        let plain = result.router.resolve(Some("plain.test"), "/").unwrap();
        let policy = compressed.compression.as_ref().expect("global compression");
        assert_eq!(policy.level, 5);
        assert_eq!(policy.algorithms.len(), 1);
        assert!(plain.compression.is_none());
        assert!(compressed.middlewares.is_empty());
        assert!(plain.middlewares.is_empty());
    }

    #[test]
    fn invalid_global_middleware_does_not_drop_routes() {
        let registry = MiddlewareRegistry::default();
        let specs = vec![spec("a.test", "/", "http://127.0.0.1:1")];
        let options = CompileOptions {
            global_middlewares: vec![MiddlewareSpec::new("does_not_exist")],
            ..CompileOptions::default()
        };
        let result = compile(&specs, &registry, options);
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.route_count, 1);
        let route = result.router.resolve(Some("a.test"), "/").unwrap();
        assert!(route.middlewares.is_empty());
    }

    #[test]
    fn duplicate_route_is_rejected() {
        let registry = MiddlewareRegistry::default();
        let specs = vec![
            spec("a.test", "/api", "http://127.0.0.1:1"),
            spec("a.test", "/api/", "http://127.0.0.1:2"),
        ];
        let result = compile(&specs, &registry, CompileOptions::default());
        assert_eq!(result.errors.len(), 1);
        assert!(matches!(
            result.errors[0].kind,
            RouteError::Duplicate { .. }
        ));
    }

    #[test]
    fn strip_prefix_only_when_configured() {
        let registry = MiddlewareRegistry::default();
        let mut route = spec("a.test", "/api", "http://127.0.0.1:1");
        route.strip_prefix = true;
        let result = compile(&[route], &registry, CompileOptions::default());
        assert_eq!(
            result
                .router
                .resolve(Some("a.test"), "/api")
                .unwrap()
                .strip_prefix
                .as_deref(),
            Some("/api")
        );
    }

    #[test]
    fn conditional_duplicate_keys_include_rule_contents() {
        let mut get = spec("api.example.com", "/", "http://127.0.0.1:1");
        get.rules = Some(crate::config::RouteRules {
            methods: vec!["GET".into()],
            ..Default::default()
        });
        let mut post = get.clone();
        post.id = Some("post".into());
        post.rules.as_mut().unwrap().methods = vec!["POST".into()];
        let result = compile(
            &[get.clone(), post, get],
            &MiddlewareRegistry::default(),
            CompileOptions::default(),
        );
        assert_eq!(result.route_count, 2);
        assert_eq!(result.errors.len(), 1);
        assert!(
            matches!(&result.errors[0].kind, RouteError::InvalidRule(msg) if msg == "duplicate conditional route")
        );
        let found = result
            .router
            .resolve_request(
                Some("api.example.com"),
                &"/".parse().unwrap(),
                &http::Method::POST,
                &http::HeaderMap::new(),
                crate::route::EntryPoint::Http,
                None,
            )
            .unwrap();
        assert_eq!(found.id.as_ref(), "post");
    }

    #[test]
    fn conditional_method_mask_handles_custom_methods() {
        let route = |path: &str, methods: &[&str]| RouteSpec {
            id: Some(format!("{path}|{}", methods.join(","))),
            rules: Some(crate::config::RouteRules {
                methods: methods.iter().map(|method| method.to_string()).collect(),
                ..Default::default()
            }),
            ..spec("api.example.com", path, "http://127.0.0.1:1")
        };
        let compiled = compile(
            &[route("/a", &["GET", "BREW"]), route("/b", &[])],
            &MiddlewareRegistry::default(),
            CompileOptions::default(),
        );
        assert!(compiled.errors.is_empty(), "{:?}", compiled.errors);
        let resolve = |path: &str, method: &str| {
            compiled
                .router
                .resolve_request(
                    Some("api.example.com"),
                    &path.parse().unwrap(),
                    &http::Method::from_bytes(method.as_bytes()).unwrap(),
                    &http::HeaderMap::new(),
                    crate::route::EntryPoint::Http,
                    None,
                )
                .map(|route| route.id.to_string())
        };
        assert!(resolve("/a", "GET").is_some());
        assert!(resolve("/a", "BREW").is_some());
        assert!(resolve("/a", "POST").is_none());
        assert!(resolve("/b", "POST").is_some());
    }

    #[test]
    fn hashed_conditional_indexes_keep_exact_prefix_and_fallback_order() {
        let conditional =
            |id: String, path: String, match_kind: MatchKind, priority: i32| RouteSpec {
                id: Some(id),
                match_kind,
                rules: Some(crate::config::RouteRules {
                    priority,
                    methods: vec!["GET".into()],
                    ..Default::default()
                }),
                ..spec("api.example.com", &path, "http://127.0.0.1:1")
            };
        let mut specs = Vec::new();
        for index in 0..100 {
            specs.push(conditional(
                format!("exact-{index}"),
                format!("/e/{index:03}"),
                MatchKind::Exact,
                0,
            ));
            specs.push(conditional(
                format!("prefix-{index}"),
                format!("/p/{index:03}"),
                MatchKind::Prefix,
                0,
            ));
        }
        specs.push(conditional(
            "fallback".into(),
            "/".into(),
            MatchKind::Prefix,
            -1,
        ));
        let compiled = compile(
            &specs,
            &MiddlewareRegistry::default(),
            CompileOptions::default(),
        );
        assert!(compiled.errors.is_empty(), "{:?}", compiled.errors);
        let resolve = |path: &str, method: &http::Method| {
            compiled
                .router
                .resolve_request(
                    Some("API.EXAMPLE.COM:443"),
                    &path.parse().unwrap(),
                    method,
                    &http::HeaderMap::new(),
                    crate::route::EntryPoint::Http,
                    None,
                )
                .map(|route| route.id.to_string())
        };
        assert_eq!(
            resolve("/e/050", &http::Method::GET).as_deref(),
            Some("exact-50")
        );
        assert_eq!(
            resolve("/p/050/item", &http::Method::GET).as_deref(),
            Some("prefix-50")
        );
        assert_eq!(
            resolve("/p/999/item", &http::Method::GET).as_deref(),
            Some("fallback")
        );
        assert_eq!(resolve("/e/050", &http::Method::POST), None);
    }
}
