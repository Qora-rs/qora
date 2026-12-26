use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use qora_core::config::{from_value, parse_bool, ConfigValue, DockerConfig, RouteSpec};

use super::container::Container;
use super::DockerRoutes;

pub(super) fn collect_routes(containers: &[Container], cfg: &DockerConfig) -> DockerRoutes {
    let mut routes = Vec::with_capacity(containers.len());
    let mut errors = Vec::new();
    let mut groups: BTreeMap<String, Vec<RouteSpec>> = BTreeMap::new();
    let prefix = cfg.label_prefix.trim_matches('.');
    let backend_label = format!("{prefix}.backend");
    let mut expanded = Vec::new();
    for container in containers {
        match expand_routes(container, prefix) {
            Ok(routes) => expanded.extend(routes),
            Err(err) => errors.push(format!("docker container {}: {err}", container.name())),
        }
    }
    for container in &expanded {
        if !container.state.is_empty() && container.state != "running" {
            continue;
        }
        match route_from_container(container, cfg) {
            Ok(Some(route)) => {
                let backend = container.labels.get(&backend_label).cloned().or_else(|| {
                    let project = container.labels.get("com.docker.compose.project")?;
                    let service = container.labels.get("com.docker.compose.service")?;
                    Some(format!("compose:{project}:{service}"))
                });
                if let Some(backend) = backend {
                    groups.entry(backend).or_default().push(route);
                } else {
                    routes.push(route);
                }
            }
            Ok(None) => {}
            Err(err) => errors.push(format!("docker container {}: {err}", container.name())),
        }
    }
    for (backend, entries) in groups {
        let mut services: Vec<RouteSpec> = Vec::new();
        let mut conflicts = Vec::new();
        for mut route in entries {
            let mut endpoints = Vec::new();
            if let Some(endpoint) = route.upstream.take() {
                endpoints.push(endpoint);
            }
            endpoints.append(&mut route.upstreams);
            if endpoints.is_empty() {
                errors.push(format!(
                    "docker backend {backend}: discovered route has no upstream"
                ));
                continue;
            }
            if route
                .id
                .as_deref()
                .is_none_or(|id| id.starts_with("docker:"))
            {
                route.id = Some(format!(
                    "docker:{backend}:{}:{}",
                    route.host.as_slice().join(","),
                    route.path.as_deref().unwrap_or("/")
                ));
            }
            route.source = Some(format!("docker:{backend}"));
            if let Some(service) = services.iter_mut().find(|service| {
                service.host == route.host
                    && service.path == route.path
                    && service.match_kind == route.match_kind
            }) {
                let endpoint_scheme = endpoints[0].split_once("://").map(|(scheme, _)| scheme);
                if service.middlewares != route.middlewares
                    || service.strip_prefix != route.strip_prefix
                    || service.health_check != route.health_check
                    || service.rules != route.rules
                    || service.rewrite != route.rewrite
                    || service.access != route.access
                    || service.load_balance != route.load_balance
                    || service.sticky_cookie != route.sticky_cookie
                    || service.max_in_flight != route.max_in_flight
                    || service.circuit_breaker != route.circuit_breaker
                    || service.pass_host_header != route.pass_host_header
                    || service.timeout_ms != route.timeout_ms
                    || service.upstream_weights != route.upstream_weights
                    || service
                        .upstreams
                        .first()
                        .and_then(|upstream| upstream.split_once("://"))
                        .map(|(scheme, _)| scheme)
                        != endpoint_scheme
                {
                    errors.push(format!(
                        "docker backend {backend}: replicas disagree on route configuration"
                    ));
                    conflicts.push((
                        service.host.clone(),
                        service.path.clone(),
                        service.match_kind,
                    ));
                    continue;
                }
                service.upstreams.extend(endpoints);
            } else {
                route.upstreams = endpoints;
                services.push(route);
            }
        }
        for mut service in services {
            if conflicts.contains(&(
                service.host.clone(),
                service.path.clone(),
                service.match_kind,
            )) {
                continue;
            }
            service.upstreams.sort();
            service.upstreams.dedup();
            routes.push(service);
        }
    }
    routes.sort_by(|a, b| a.id.cmp(&b.id));
    DockerRoutes {
        routes,
        errors,
        containers: containers.len(),
    }
}

fn expand_routes<'a>(
    container: &'a Container,
    prefix: &str,
) -> Result<Vec<Cow<'a, Container>>, String> {
    let routes_key = format!("{prefix}.routes");
    let named_prefix = format!("{prefix}.routes.");
    if container.labels.contains_key(&routes_key) {
        return Err(format!(
            "`{routes_key}` JSON syntax was removed; use `{named_prefix}<name>.<field>=<value>`"
        ));
    }

    let mut routes: BTreeMap<String, Vec<(&str, &str)>> = BTreeMap::new();
    for (key, value) in &container.labels {
        let Some(rest) = key.strip_prefix(&named_prefix) else {
            continue;
        };
        let Some((name, field)) = rest.split_once('.') else {
            return Err(format!(
                "invalid label {key:?}: expected {named_prefix}<name>.<field>"
            ));
        };
        if name.is_empty()
            || field.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            return Err(format!(
                "invalid Docker route name {name:?} in label {key:?}"
            ));
        }
        routes
            .entry(name.to_string())
            .or_default()
            .push((field, value.as_str()));
    }
    if routes.is_empty() {
        return Ok(vec![Cow::Borrowed(container)]);
    }
    if container
        .labels
        .get(&format!("{prefix}.enable"))
        .is_some_and(|value| !parse_bool(value))
    {
        return Ok(Vec::new());
    }

    let mut base = container.clone();
    base.labels
        .retain(|key, _| !key.starts_with(&named_prefix) && key != &routes_key);
    let mut expanded = Vec::with_capacity(routes.len());
    for (name, fields) in routes {
        if fields
            .iter()
            .any(|(field, value)| matches!(*field, "enable" | "enabled") && !parse_bool(value))
        {
            continue;
        }
        let mut item = base.clone();
        item.names = vec![format!("{}:{name}", container.name())];
        for (field, value) in fields {
            item.labels
                .insert(format!("{prefix}.{field}"), value.to_string());
        }
        if let Some(backend) = item.labels.get_mut(&format!("{prefix}.backend")) {
            backend.push(':');
            backend.push_str(&name);
        } else if let Some(service) = item.labels.get_mut("com.docker.compose.service") {
            service.push(':');
            service.push_str(&name);
        }
        expanded.push(Cow::Owned(item));
    }
    Ok(expanded)
}

fn route_from_container(
    container: &Container,
    cfg: &DockerConfig,
) -> Result<Option<RouteSpec>, String> {
    let prefix = cfg.label_prefix.trim_matches('.');
    let own: BTreeMap<&str, &str> = container
        .labels
        .iter()
        .filter_map(|(key, value)| {
            key.strip_prefix(prefix)
                .and_then(|rest| rest.strip_prefix('.'))
                .map(|rest| (rest, value.as_str()))
        })
        .collect();
    if own.is_empty() {
        return Ok(None);
    }
    if own
        .get("enable")
        .is_some_and(|enabled| !parse_bool(enabled))
    {
        return Ok(None);
    }

    let has_explicit_upstream = own
        .get("upstream")
        .is_some_and(|url| !url.trim().is_empty());
    let has_upstreams =
        own.contains_key("upstreams") || own.keys().any(|key| key.starts_with("upstreams."));
    let mut route_fields: BTreeMap<String, ConfigValue> = BTreeMap::new();

    for (key, value) in &own {
        if matches!(
            *key,
            "enable"
                | "host"
                | "hosts"
                | "middlewares"
                | "port"
                | "network"
                | "scheme"
                | "swarm_vip"
        ) || key.starts_with("middleware.")
        {
            continue;
        }
        let segments: Vec<&str> = key.split('.').collect();
        if segments.iter().any(|segment| segment.is_empty()) {
            return Err(format!("invalid label key {key:?}: empty path segment"));
        }
        insert_path(
            &mut route_fields,
            &segments,
            ConfigValue::String(value.to_string()),
        )?;
    }

    if let Some(host_value) = own.get("hosts").or_else(|| own.get("host")) {
        let hosts: Vec<ConfigValue> = host_value
            .split(',')
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .map(|host| ConfigValue::String(host.to_string()))
            .collect();
        route_fields.insert("host".to_string(), ConfigValue::Seq(hosts));
    }

    if !has_explicit_upstream && !has_upstreams {
        let upstream = discover_upstream(&own, container, cfg)?;
        route_fields.insert("upstream".to_string(), ConfigValue::String(upstream));
    }

    if let Some(middlewares) = build_middlewares(&own)? {
        route_fields.insert("middlewares".to_string(), middlewares);
    }

    let mut route: RouteSpec = from_value(ConfigValue::Map(route_fields))
        .map_err(|err| format!("invalid route labels: {err}"))?;
    if route.id.is_none() {
        route.id = Some(format!(
            "docker:{}:{}",
            container.name(),
            route.path.as_deref().unwrap_or("/")
        ));
    }
    route.source = Some(format!("docker:{}", container.name()));
    if route.upstream.is_none() && route.upstreams.is_empty() {
        return Err(
            "needs `port`, an exposed TCP port, an `upstream` or `upstreams` label".to_string(),
        );
    }
    Ok(Some(route))
}

fn discover_upstream(
    own: &BTreeMap<&str, &str>,
    container: &Container,
    cfg: &DockerConfig,
) -> Result<String, String> {
    let port: u16 = match own.get("port") {
        Some(port) => port
            .trim()
            .parse()
            .map_err(|_| format!("invalid port label {port:?}"))?,
        None => container
            .ports
            .iter()
            .filter(|port| port.protocol == "tcp")
            .map(|port| port.private_port)
            .filter(|port| *port != 0)
            .min()
            .ok_or("needs `port`, an exposed TCP port, or an `upstream` label")?,
    };
    if port == 0 {
        return Err("port must be greater than zero".to_string());
    }
    let network = own.get("network").copied().or(cfg.network.as_deref());
    let ip = container_ip(container, network).ok_or_else(|| {
        format!(
            "no container IP address in network {:?}",
            network.unwrap_or("<any>")
        )
    })?;
    let scheme = own.get("scheme").copied().unwrap_or("http");
    if !matches!(scheme, "http" | "https" | "h2c") {
        return Err(format!("unsupported scheme {scheme:?}"));
    }
    if ip.contains(':') {
        Ok(format!("{scheme}://[{ip}]:{port}"))
    } else {
        Ok(format!("{scheme}://{ip}:{port}"))
    }
}

fn build_middlewares(own: &BTreeMap<&str, &str>) -> Result<Option<ConfigValue>, String> {
    let mut options: BTreeMap<String, BTreeMap<String, ConfigValue>> = BTreeMap::new();
    for (key, value) in own {
        let Some(rest) = key.strip_prefix("middleware.") else {
            continue;
        };
        let Some((name, option)) = rest.split_once('.') else {
            return Err(format!(
                "invalid middleware label {key:?}: use `<name>.<option>=<value>`"
            ));
        };
        if name.is_empty() || option.is_empty() {
            return Err(format!("invalid middleware label {key:?}"));
        }
        let segments: Vec<&str> = option.split('.').collect();
        if segments.iter().any(|segment| segment.is_empty()) {
            return Err(format!(
                "invalid middleware label {key:?}: empty path segment"
            ));
        }
        let entry = options.entry(name.to_string()).or_default();
        insert_path(entry, &segments, ConfigValue::String(value.to_string()))?;
    }

    let listed: Vec<&str> = own
        .get("middlewares")
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if listed.is_empty() && options.is_empty() {
        return Ok(None);
    }

    let mut seen = BTreeSet::new();
    let mut specs = Vec::new();
    for name in listed {
        if !seen.insert(name.to_string()) {
            continue;
        }
        specs.push(middleware_value(name, options.remove(name)));
    }
    for (name, opts) in options {
        if !seen.insert(name.clone()) {
            continue;
        }
        specs.push(middleware_value(&name, Some(opts)));
    }
    Ok(Some(ConfigValue::Seq(specs)))
}

fn middleware_value(name: &str, options: Option<BTreeMap<String, ConfigValue>>) -> ConfigValue {
    match options {
        Some(options) => ConfigValue::map([(
            name,
            if options.is_empty() {
                ConfigValue::Null
            } else {
                ConfigValue::Map(options)
            },
        )]),
        None => ConfigValue::String(name.to_string()),
    }
}

fn insert_path(
    map: &mut BTreeMap<String, ConfigValue>,
    segments: &[&str],
    value: ConfigValue,
) -> Result<(), String> {
    let Some((head, tail)) = segments.split_first() else {
        return Err("empty label path".to_string());
    };
    if tail.is_empty() {
        if map.contains_key(*head) {
            return Err(format!("duplicate label path {head}"));
        }
        map.insert((*head).to_string(), value);
        return Ok(());
    }
    let entry = map
        .entry((*head).to_string())
        .or_insert_with(|| ConfigValue::Map(BTreeMap::new()));
    match entry {
        ConfigValue::Map(child) => insert_path(child, tail, value),
        _ => Err(format!(
            "label path {} conflicts with scalar value",
            segments.join(".")
        )),
    }
}

fn container_ip(container: &Container, network: Option<&str>) -> Option<String> {
    let networks = &container.network_settings.networks;
    if let Some(name) = network {
        return networks.get(name).and_then(|network| {
            if !network.ip_address.is_empty() {
                Some(network.ip_address.clone())
            } else if !network.global_ipv6_address.is_empty() {
                Some(network.global_ipv6_address.clone())
            } else {
                None
            }
        });
    }
    let mut names: Vec<&String> = networks.keys().collect();
    names.sort();
    for name in names {
        let network = &networks[name];
        if !network.ip_address.is_empty() {
            return Some(network.ip_address.clone());
        }
        if !network.global_ipv6_address.is_empty() {
            return Some(network.global_ipv6_address.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::super::container::{Network, NetworkSettings};
    use super::*;
    use qora_core::config::MatchKind;

    fn container(labels: &[(&str, &str)], ip: &str) -> Container {
        let mut map = HashMap::new();
        for (key, value) in labels {
            map.insert((*key).to_string(), (*value).to_string());
        }
        let mut networks = HashMap::new();
        networks.insert(
            "bridge".to_string(),
            Network {
                ip_address: ip.to_string(),
                global_ipv6_address: String::new(),
            },
        );
        Container {
            id: "abc".into(),
            names: vec!["/web".into()],
            labels: map,
            state: "running".into(),
            network_settings: NetworkSettings { networks },
            ports: Vec::new(),
        }
    }

    fn cfg() -> DockerConfig {
        DockerConfig::default()
    }

    fn find<'a>(routes: &'a [RouteSpec], host: &str) -> &'a RouteSpec {
        routes
            .iter()
            .find(|route| route.host.as_slice().iter().any(|value| value == host))
            .unwrap_or_else(|| panic!("no route for {host}: {routes:?}"))
    }

    #[test]
    fn derives_route_from_labels() {
        let c = container(
            &[
                ("qora.host", "app.example.com"),
                ("qora.path", "/api"),
                ("qora.port", "8080"),
                ("qora.middlewares", "request_id,cors"),
                ("qora.middleware.cors.origins", "https://app.test"),
                ("qora.middleware.cors.credentials", "true"),
            ],
            "172.18.0.5",
        );
        let route = route_from_container(&c, &cfg()).unwrap().unwrap();
        assert_eq!(route.upstream.as_deref(), Some("http://172.18.0.5:8080"));
        assert_eq!(route.host.as_slice(), ["app.example.com"]);
        assert_eq!(route.path.as_deref(), Some("/api"));
        assert_eq!(route.middlewares.len(), 2);
        assert_eq!(route.middlewares[1].name, "cors");
        assert!(route.middlewares[1].options.get("origins").is_some());
        assert!(route.middlewares[1].options.get("credentials").is_some());
        assert_eq!(route.id.as_deref(), Some("docker:web:/api"));
    }

    #[test]
    fn ignores_unlabelled_and_disabled_containers() {
        assert!(route_from_container(&container(&[], "172.18.0.5"), &cfg())
            .unwrap()
            .is_none());
        assert!(route_from_container(
            &container(
                &[("qora.enable", "false"), ("qora.port", "80")],
                "172.18.0.5"
            ),
            &cfg()
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn explicit_upstream_wins() {
        let c = container(
            &[
                ("qora.enable", "true"),
                ("qora.upstream", "http://127.0.0.1:9000"),
            ],
            "172.18.0.5",
        );
        let route = route_from_container(&c, &cfg()).unwrap().unwrap();
        assert_eq!(route.upstream.as_deref(), Some("http://127.0.0.1:9000"));
    }

    #[test]
    fn json_routes_label_is_rejected() {
        let c = container(
            &[
                ("qora.host", "app.test"),
                ("qora.port", "80"),
                ("qora.routes", r#"{"web":{"host":"web.test"}}"#),
            ],
            "172.18.0.5",
        );
        let err = expand_routes(&c, "qora").unwrap_err();
        assert!(err.contains("JSON syntax was removed"), "{err}");
    }

    #[test]
    fn named_routes_inherit_base_labels_and_override() {
        let labels = [
            ("qora.network", "bridge"),
            ("qora.port", "8000"),
            ("qora.routes.web.host", "web.test"),
            ("qora.routes.web.path", "/app"),
            ("qora.routes.api.host", "api.test,alt.test"),
            ("qora.routes.api.port", "9000"),
            ("qora.routes.api.match", "exact"),
            ("qora.routes.api.pass_host_header", "false"),
            ("qora.routes.api.strip_prefix", "true"),
            ("qora.routes.api.rewrite.regex", "^/old/(.*)$"),
            ("qora.routes.api.rewrite.replacement", "/new/$1"),
            ("qora.routes.api.health_check.path", "/ready"),
            ("qora.routes.api.health_check.interval_ms", "5000"),
            ("qora.routes.api.health_check.timeout_ms", "1000"),
            ("qora.routes.api.upstream_tls.verify_cert", "false"),
            ("qora.routes.api.upstream_tls.verify_hostname", "false"),
            ("qora.routes.api.upstream_tls.alpn", "h2"),
            (
                "qora.routes.api.access.allowed_ips",
                "127.0.0.1/32,10.0.0.0/8",
            ),
            (
                "qora.routes.api.access.forward_auth.url",
                "http://auth/check",
            ),
            ("qora.routes.api.access.forward_auth.timeout_ms", "1500"),
            ("qora.routes.api.rules.priority", "15"),
            ("qora.routes.api.rules.entrypoints", "http,https"),
            ("qora.routes.api.rules.methods", "GET,POST"),
            ("qora.routes.api.rules.headers.X-Env", "prod"),
            ("qora.routes.api.rules.path_regex", "^/new"),
            ("qora.routes.api.rules.query.debug", "1"),
            ("qora.routes.api.sticky_cookie.name", "qora_backend"),
            ("qora.routes.api.sticky_cookie.secure", "false"),
            ("qora.routes.api.circuit_breaker.consecutive_failures", "3"),
            ("qora.routes.api.circuit_breaker.open_ms", "500"),
            ("qora.routes.api.timeout_ms", "4000"),
            ("qora.routes.api.max_in_flight", "10"),
            ("qora.routes.api.load_balance", "adaptive"),
        ];
        let c = container(&labels, "172.18.0.6");
        let routes = expand_routes(&c, "qora").unwrap();
        assert_eq!(routes.len(), 2);
        let discovered = collect_routes(&[container(&labels, "172.18.0.6")], &cfg());
        assert!(discovered.errors.is_empty(), "{:?}", discovered.errors);
        assert_eq!(discovered.routes.len(), 2);
        let route = find(&discovered.routes, "web.test");
        assert_eq!(route.path.as_deref(), Some("/app"));
        assert_eq!(route.upstream.as_deref(), Some("http://172.18.0.6:8000"));
    }

    #[test]
    fn nested_route_fields_are_deserialized() {
        let labels = [
            ("qora.port", "9000"),
            ("qora.routes.api.host", "api.test,alt.test"),
            ("qora.routes.api.match", "exact"),
            ("qora.routes.api.pass_host_header", "false"),
            ("qora.routes.api.strip_prefix", "true"),
            ("qora.routes.api.rewrite.regex", "^/old/(.*)$"),
            ("qora.routes.api.rewrite.replacement", "/new/$1"),
            ("qora.routes.api.health_check.path", "/ready"),
            ("qora.routes.api.health_check.interval_ms", "5000"),
            ("qora.routes.api.health_check.timeout_ms", "1000"),
            ("qora.routes.api.upstream_tls.verify_cert", "false"),
            ("qora.routes.api.upstream_tls.verify_hostname", "false"),
            ("qora.routes.api.upstream_tls.alpn", "h2"),
            (
                "qora.routes.api.access.allowed_ips",
                "127.0.0.1/32,10.0.0.0/8",
            ),
            (
                "qora.routes.api.access.forward_auth.url",
                "http://auth/check",
            ),
            (
                "qora.routes.api.access.forward_auth.response_headers",
                "X-User,X-Email",
            ),
            ("qora.routes.api.access.forward_auth.timeout_ms", "1500"),
            ("qora.routes.api.rules.priority", "15"),
            ("qora.routes.api.rules.entrypoints", "http,https"),
            ("qora.routes.api.rules.methods", "GET,POST"),
            ("qora.routes.api.rules.headers.X-Env", "prod"),
            ("qora.routes.api.rules.header_regex.User-Agent", "^curl"),
            ("qora.routes.api.rules.path_regex", "^/new"),
            ("qora.routes.api.rules.query.debug", "1"),
            ("qora.routes.api.sticky_cookie.name", "qora_backend"),
            ("qora.routes.api.sticky_cookie.secure", "false"),
            ("qora.routes.api.circuit_breaker.consecutive_failures", "3"),
            ("qora.routes.api.circuit_breaker.open_ms", "500"),
            ("qora.routes.api.timeout_ms", "4000"),
            ("qora.routes.api.max_in_flight", "10"),
            ("qora.routes.api.load_balance", "adaptive"),
            ("qora.routes.api.enabled", "true"),
        ];
        let c = container(&labels, "172.18.0.6");
        let expanded = expand_routes(&c, "qora").unwrap();
        let route = route_from_container(&expanded[0], &cfg()).unwrap().unwrap();
        assert_eq!(route.host.as_slice(), ["api.test", "alt.test"]);
        assert_eq!(route.match_kind, MatchKind::Exact);
        assert!(!route.pass_host_header);
        assert!(route.strip_prefix);
        assert_eq!(route.rewrite.as_ref().unwrap().replacement, "/new/$1");
        let health = route.health_check.as_ref().unwrap();
        assert_eq!(health.path, "/ready");
        assert_eq!(health.interval_ms, 5000);
        assert_eq!(health.timeout_ms, 1000);
        let tls = route.upstream_tls.as_ref().unwrap();
        assert!(!tls.verify_cert);
        assert!(!tls.verify_hostname);
        assert_eq!(tls.alpn.as_deref(), Some("h2"));
        let access = route.access.as_ref().unwrap();
        assert_eq!(access.allowed_ips.len(), 2);
        let forward = access.forward_auth.as_ref().unwrap();
        assert_eq!(forward.url, "http://auth/check");
        assert_eq!(forward.response_headers, ["X-User", "X-Email"]);
        assert_eq!(forward.timeout_ms, 1500);
        let rules = route.rules.as_ref().unwrap();
        assert_eq!(rules.priority, 15);
        assert_eq!(rules.entrypoints, ["http", "https"]);
        assert_eq!(rules.methods, ["GET", "POST"]);
        assert_eq!(rules.headers["X-Env"], "prod");
        assert_eq!(rules.header_regex["User-Agent"], "^curl");
        assert_eq!(rules.path_regex.as_deref(), Some("^/new"));
        assert_eq!(rules.query["debug"], "1");
        let sticky = route.sticky_cookie.as_ref().unwrap();
        assert_eq!(sticky.name, "qora_backend");
        assert!(!sticky.secure);
        let breaker = route.circuit_breaker.as_ref().unwrap();
        assert_eq!(breaker.consecutive_failures, 3);
        assert_eq!(breaker.open_ms, 500);
        assert_eq!(route.timeout_ms, Some(4000));
        assert_eq!(route.max_in_flight, Some(10));
        assert_eq!(route.load_balance, qora_core::config::LoadBalance::Adaptive);
    }

    #[test]
    fn disabled_named_route_is_skipped() {
        let labels = [
            ("qora.port", "80"),
            ("qora.routes.a.host", "a.test"),
            ("qora.routes.a.enable", "false"),
            ("qora.routes.b.host", "b.test"),
        ];
        let c = container(&labels, "172.18.0.5");
        let expanded = expand_routes(&c, "qora").unwrap();
        assert_eq!(expanded.len(), 1);
        let route = route_from_container(&expanded[0], &cfg()).unwrap().unwrap();
        assert_eq!(route.host.as_slice(), ["b.test"]);
    }

    #[test]
    fn compose_replicas_group_by_service_and_segment() {
        let labels = [
            ("com.docker.compose.project", "project"),
            ("com.docker.compose.service", "web"),
            ("qora.routes.web.host", "web.test"),
            ("qora.routes.web.port", "8000"),
            ("qora.routes.api.host", "api.test"),
            ("qora.routes.api.port", "9000"),
        ];
        let discovered = collect_routes(
            &[
                container(&labels, "172.18.0.5"),
                container(&labels, "172.18.0.6"),
            ],
            &cfg(),
        );
        assert!(discovered.errors.is_empty(), "{:?}", discovered.errors);
        assert_eq!(discovered.routes.len(), 2);
        assert_eq!(discovered.routes[0].host.as_slice(), ["api.test"]);
        assert_eq!(
            discovered.routes[0].upstreams,
            ["http://172.18.0.5:9000", "http://172.18.0.6:9000"]
        );
        assert_eq!(discovered.routes[1].host.as_slice(), ["web.test"]);
        assert_eq!(
            discovered.routes[1].upstreams,
            ["http://172.18.0.5:8000", "http://172.18.0.6:8000"]
        );
    }

    #[test]
    fn middleware_contract_from_labels() {
        let labels = [
            ("qora.port", "80"),
            ("qora.host", "test.example"),
            ("qora.middlewares", "external"),
            ("qora.middleware.external.service", "test"),
            ("qora.middleware.external.request.reads", "path,route,body"),
            (
                "qora.middleware.external.request.writes",
                "headers,rewrite,body",
            ),
            ("qora.middleware.external.request.body", "buffered"),
            ("qora.middleware.external.request.limit", "4096"),
        ];
        let result = collect_routes(&[container(&labels, "172.18.0.5")], &cfg());
        assert_eq!(result.routes.len(), 1, "{:?}", result.errors);
        let mut policy = qora_core::config::PluginPolicy::default();
        policy.services.insert(
            "test".into(),
            qora_core::config::PluginService {
                capnp: None,
                grpc: Some("127.0.0.1:9702".parse().unwrap()),
                timeout_ms: None,
            },
        );
        let registry = crate::plugins::registry(&policy).unwrap();
        let middleware = registry.build(&result.routes[0].middlewares[0]).unwrap();
        let plan = qora_core::middleware::v1::Plan::compile(&[middleware]).unwrap();
        assert!(plan.path && plan.route && plan.has_body());
        assert_eq!(plan.request.limit, 4096);
        assert!(plan.response.hooks.is_empty());
    }

    #[test]
    fn wasm_options_are_inherited_by_named_routes() {
        let labels = [
            ("qora.port", "80"),
            ("qora.middlewares", "wasm"),
            (
                "qora.middleware.wasm.url",
                "https://cdn.example/filter.wasm",
            ),
            ("qora.middleware.wasm.sha256", "abcd"),
            ("qora.routes.first.host", "a.example"),
            ("qora.routes.second.host", "b.example"),
            ("qora.routes.second.middleware.wasm.phase", "response"),
        ];
        let result = collect_routes(&[container(&labels, "172.18.0.5")], &cfg());
        assert_eq!(result.routes.len(), 2, "{:?}", result.errors);
        for route in &result.routes {
            let spec = &route.middlewares[0];
            assert_eq!(spec.name, "wasm");
            assert_eq!(
                spec.options.get("url").and_then(ConfigValue::as_str),
                Some("https://cdn.example/filter.wasm")
            );
            assert_eq!(
                spec.options.get("phase").is_some(),
                route.host.as_slice() == ["b.example"]
            );
        }
    }

    #[test]
    fn route_middlewares_can_override_top_level_options() {
        let labels = [
            ("qora.port", "80"),
            ("qora.middlewares", "redirect,request_id"),
            (
                "qora.middleware.redirect.location",
                "https://fallback.test/",
            ),
            ("qora.routes.app.host", "app.test"),
            (
                "qora.routes.app.middleware.redirect.location",
                "https://app.test/new",
            ),
            ("qora.routes.app.middleware.redirect.permanent", "true"),
            ("qora.routes.app.middleware.redirect.regex", ".*"),
        ];
        let c = container(&labels, "172.18.0.5");
        let expanded = expand_routes(&c, "qora").unwrap();
        let route = route_from_container(&expanded[0], &cfg()).unwrap().unwrap();
        assert_eq!(route.middlewares.len(), 2);
        assert_eq!(route.middlewares[0].name, "redirect");
        let redirect = &route.middlewares[0].options;
        assert_eq!(
            redirect.get("location").and_then(ConfigValue::as_str),
            Some("https://app.test/new")
        );
        assert_eq!(
            redirect.get("permanent").and_then(ConfigValue::as_bool),
            Some(true)
        );
    }

    #[test]
    fn middleware_options_only_are_registered_in_sorted_order() {
        let c = container(
            &[
                ("qora.port", "80"),
                ("qora.middleware.rate_limit.rps", "100"),
                ("qora.middleware.cors.origins", "*"),
            ],
            "172.18.0.5",
        );
        let route = route_from_container(&c, &cfg()).unwrap().unwrap();
        let names: Vec<&str> = route
            .middlewares
            .iter()
            .map(|middleware| middleware.name.as_str())
            .collect();
        assert_eq!(names, ["cors", "rate_limit"]);
        assert_eq!(
            route.middlewares[1]
                .options
                .get("rps")
                .and_then(ConfigValue::as_u64),
            Some(100)
        );
    }

    #[test]
    fn missing_port_is_an_error() {
        let c = container(&[("qora.enable", "true")], "172.18.0.5");
        assert!(route_from_container(&c, &cfg()).is_err());
    }

    #[test]
    fn malformed_nested_label_is_an_error() {
        let c = container(
            &[
                ("qora.port", "80"),
                ("qora.routes.web.host", "web.test"),
                ("qora.routes.web.middleware.cors", "{}"),
            ],
            "172.18.0.5",
        );
        let err = collect_routes(&[c], &cfg()).errors;
        assert_eq!(err.len(), 1);
        assert!(err[0].contains("invalid middleware label"), "{err:?}");
    }

    #[test]
    fn indexed_sequence_labels_are_supported() {
        let c = container(
            &[
                ("qora.port", "80"),
                ("qora.routes.web.host", "web.test"),
                ("qora.routes.web.middlewares", "cors"),
                (
                    "qora.routes.web.middleware.cors.origins.1",
                    "https://b.test",
                ),
                (
                    "qora.routes.web.middleware.cors.origins.0",
                    "https://a.test",
                ),
            ],
            "172.18.0.5",
        );
        let expanded = expand_routes(&c, "qora").unwrap();
        let route = route_from_container(&expanded[0], &cfg()).unwrap().unwrap();
        let origins = route.middlewares[0]
            .options
            .get("origins")
            .and_then(|origins| match origins {
                ConfigValue::Map(map) => Some(map.keys().cloned().collect::<Vec<_>>()),
                _ => None,
            })
            .unwrap();
        assert_eq!(origins, ["0", "1"]);
    }

    #[test]
    fn conflicting_nested_label_paths_are_rejected() {
        let labels = [
            ("qora.port", "80"),
            ("qora.routes.web.host", "web.test"),
            ("qora.routes.web.rules", "scalar"),
            ("qora.routes.web.rules.priority", "10"),
        ];
        let errors = collect_routes(&[container(&labels, "172.18.0.5")], &cfg()).errors;
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("conflicts with scalar"), "{errors:?}");
    }

    #[test]
    fn invalid_values_are_reported() {
        let labels = [
            ("qora.routes.web.host", "web.test"),
            ("qora.routes.web.port", "not-a-port"),
        ];
        let errors = collect_routes(&[container(&labels, "172.18.0.5")], &cfg()).errors;
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("invalid port"), "{errors:?}");

        let labels = [
            ("qora.routes.web.host", "web.test"),
            ("qora.routes.web.port", "80"),
            ("qora.routes.web.access.allowed_ips", "not-an-ip"),
        ];
        let errors = collect_routes(&[container(&labels, "172.18.0.5")], &cfg()).errors;
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("invalid route labels"), "{errors:?}");
    }

    #[test]
    fn route_prefix_and_exposed_port_are_supported() {
        let mut c = container(
            &[("edge.host", "edge.test"), ("edge.enable", "true")],
            "172.18.0.5",
        );
        c.ports.push(super::super::container::ContainerPort {
            private_port: 8080,
            protocol: "tcp".to_string(),
        });
        let mut custom = cfg();
        custom.label_prefix = "edge".to_string();
        let route = route_from_container(&c, &custom).unwrap().unwrap();
        assert_eq!(route.upstream.as_deref(), Some("http://172.18.0.5:8080"));
        assert_eq!(route.host.as_slice(), ["edge.test"]);
    }

    #[test]
    fn discovered_routes_compile_into_the_router() {
        let labels = [
            ("qora.network", "bridge"),
            ("qora.port", "8080"),
            ("qora.middlewares", "request_id,cors"),
            ("qora.middleware.cors.origins", "https://app.test"),
            ("qora.routes.web.host", "web.test"),
            ("qora.routes.web.path", "/app"),
            ("qora.routes.web.rules.methods", "GET,HEAD"),
            ("qora.routes.api.host", "api.test"),
            ("qora.routes.api.path", "/v1"),
            ("qora.routes.api.match", "exact"),
            ("qora.routes.api.strip_prefix", "true"),
        ];
        let discovered = collect_routes(&[container(&labels, "172.18.0.5")], &cfg());
        assert!(discovered.errors.is_empty(), "{:?}", discovered.errors);
        let result = qora_core::route::compile(
            &discovered.routes,
            &qora_core::middleware::MiddlewareRegistry::default(),
            qora_core::route::CompileOptions::default(),
        );
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        let uri: http::Uri = "/app/x".parse().unwrap();
        let method = http::Method::GET;
        let headers = http::HeaderMap::new();
        let web = result
            .router
            .resolve_request(
                Some("web.test"),
                &uri,
                &method,
                &headers,
                qora_core::route::EntryPoint::Http,
                None,
            )
            .unwrap();
        assert_eq!(web.middlewares.len(), 2);
        assert!(result.router.resolve(Some("api.test"), "/v1").is_some());
        assert!(result.router.resolve(Some("api.test"), "/v2").is_none());
    }

    #[test]
    fn named_route_without_port_uses_base_port() {
        let labels = [("qora.port", "8080"), ("qora.routes.web.host", "web.test")];
        let discovered = collect_routes(&[container(&labels, "172.18.0.5")], &cfg());
        assert!(discovered.errors.is_empty(), "{:?}", discovered.errors);
        assert_eq!(
            discovered.routes[0].upstream.as_deref(),
            Some("http://172.18.0.5:8080")
        );
    }

    #[test]
    fn explicit_upstreams_are_not_grouped_into_one_endpoint() {
        let labels = [
            ("com.docker.compose.project", "p"),
            ("com.docker.compose.service", "web"),
            ("qora.host", "web.test"),
            ("qora.upstreams", "http://a:80,http://b:80"),
            ("qora.upstream_weights", "3,1"),
        ];
        let discovered = collect_routes(&[container(&labels, "172.18.0.5")], &cfg());
        assert!(discovered.errors.is_empty(), "{:?}", discovered.errors);
        assert_eq!(discovered.routes.len(), 1);
        assert_eq!(
            discovered.routes[0].upstreams,
            ["http://a:80", "http://b:80"]
        );
        assert_eq!(discovered.routes[0].upstream_weights, [3, 1]);
    }
}
