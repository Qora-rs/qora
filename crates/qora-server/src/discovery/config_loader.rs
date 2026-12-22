//! YAML loading and validation. Static route errors are collected so callers
//! can report them together before rejecting startup or reload.

use std::path::Path;

use qora_core::config::{FileConfig, RouteSpec};
use qora_core::ConfigError;
use serde_yaml_ng::Value;

pub fn validate_pem(config: &FileConfig) -> Vec<String> {
    let mut errors: Vec<_> = config
        .tls
        .certs
        .iter()
        .filter_map(|spec| {
            if spec.hosts.is_empty() {
                return Some(format!(
                    "certificate {} has no host names",
                    spec.cert.display()
                ));
            }
            qora_core::cert::load_certified_key_files(&spec.cert, &spec.key)
                .err()
                .map(|err| format!("certificate {}: {err}", spec.cert.display()))
        })
        .collect();
    if let Some(spec) = &config.tls.default_certificate {
        if let Err(err) = qora_core::cert::load_certified_key_files(&spec.cert, &spec.key) {
            errors.push(format!(
                "default certificate {}: {err}",
                spec.cert.display()
            ));
        }
    }
    if let Err(err) = crate::security::tls::client_verifier(&config.tls) {
        errors.push(format!("client CA: {err:#}"));
    }
    let acme = &config.tls.acme;
    if acme.enabled {
        use qora_core::config::AcmeChallenge::*;
        match acme.challenge {
            Http01 if config.listeners.http.is_empty() => {
                errors.push("ACME HTTP-01 requires a TCP HTTP listener".into())
            }
            TlsAlpn01
                if config.listeners.https.is_empty() || !config.tls.client_ca_files.is_empty() =>
            {
                errors.push(
                    "ACME TLS-ALPN-01 requires a TCP HTTPS listener without client authentication"
                        .into(),
                );
            }
            Dns01
                if acme
                    .dns_hook
                    .as_ref()
                    .is_none_or(|path| !path.is_absolute() || !path.is_file())
                    || acme.dns_wait_secs > 600 =>
            {
                errors.push("ACME DNS-01 requires an absolute executable dns_hook path and dns_wait_secs ≤ 600".into());
            }
            _ => {}
        }
    }
    errors
}

pub struct LoadedConfig {
    pub config: FileConfig,
    /// Per-route problems (bad shape, missing upstream, invalid middleware...).
    pub route_errors: Vec<String>,
}

/// Load `path`, tolerating individual bad routes.
pub fn load_file(path: &Path) -> Result<LoadedConfig, ConfigError> {
    let text = std::fs::read_to_string(path)?;
    load_str(&text, Some(&path.display().to_string()))
}

pub fn load_str(text: &str, source: Option<&str>) -> Result<LoadedConfig, ConfigError> {
    let value: Value =
        serde_yaml_ng::from_str(text).map_err(|err| ConfigError::Yaml(err.to_string()))?;
    let mut mapping = match value {
        Value::Null => serde_yaml_ng::Mapping::new(),
        Value::Mapping(mapping) => mapping,
        other => {
            return Err(ConfigError::Yaml(format!(
                "top-level configuration must be a mapping, got {}",
                type_name(&other)
            )))
        }
    };

    let routes_value = mapping.remove(Value::String("routes".to_string()));
    if mapping.remove(Value::String("stats".to_string())).is_some() {
        log::warn!("`stats` is obsolete; configure the Prometheus listener with `metrics.listen`");
    }
    let mut config: FileConfig = serde_yaml_ng::from_value(Value::Mapping(mapping))
        .map_err(|err| ConfigError::Yaml(err.to_string()))?;

    let mut route_errors = Vec::new();
    config.routes = parse_routes(routes_value, source, &mut route_errors);
    for (address, trusted) in &config.listeners.proxy_protocol {
        if trusted.is_empty()
            || address.port() == 0
            || !config
                .listeners
                .http
                .iter()
                .chain(&config.listeners.https)
                .any(|bind| bind.parse::<std::net::SocketAddr>() == Ok(*address))
        {
            route_errors.push(format!(
                "PROXY protocol on {address} requires a nonzero TCP bind and trusted peers"
            ));
        }
    }
    for (name, listener) in &config.listeners.named {
        let reserved = matches!(name.as_str(), "http" | "https" | "quic");
        let found = match listener.protocol.as_str() {
            "http" => &config.listeners.http,
            "https" => &config.listeners.https,
            "quic" => &config.listeners.quic,
            _ => {
                route_errors.push(format!(
                    "named listener {name:?}: unknown protocol {:?}",
                    listener.protocol
                ));
                continue;
            }
        }
        .iter()
        .any(|address| address.parse::<std::net::SocketAddr>() == Ok(listener.address));
        if reserved || !found || listener.address.port() == 0 {
            route_errors.push(format!("named listener {name:?} must reference an existing nonzero bind and use a nonreserved name"));
        }
    }
    let passthrough = &config.listeners.tls_passthrough;
    if passthrough.enabled {
        if config.listeners.https.is_empty() {
            route_errors.push("listeners.tls_passthrough requires an HTTPS listener".into());
        }
        if !config.listeners.quic.is_empty() {
            route_errors.push(
                "listeners.tls_passthrough does not support QUIC listeners; set listeners.quic to []"
                    .into(),
            );
        }
        if !valid_host_port(&passthrough.upstream) {
            route_errors.push(format!(
                "listeners.tls_passthrough.upstream must be host:port (got {:?})",
                passthrough.upstream
            ));
        }
        if passthrough.hello_timeout_ms == 0 || passthrough.hello_timeout_ms > 60_000 {
            route_errors.push("listeners.tls_passthrough.hello_timeout_ms must be 1–60000".into());
        }
        if config.listeners.proxy_protocol.keys().any(|address| {
            config
                .listeners
                .https
                .iter()
                .any(|bind| bind.parse::<std::net::SocketAddr>() == Ok(*address))
        }) {
            route_errors.push(
                "listeners.tls_passthrough cannot be combined with PROXY protocol on HTTPS binds"
                    .into(),
            );
        }
    }
    for route in &config.routes {
        if let Some(rules) = &route.rules {
            for name in &rules.entrypoints {
                if !matches!(name.as_str(), "http" | "https" | "quic")
                    && !config.listeners.named.contains_key(name)
                {
                    route_errors.push(format!(
                        "{}: unknown entrypoint {name:?}",
                        route.source.as_deref().unwrap_or("route")
                    ));
                }
            }
        }
    }
    Ok(LoadedConfig {
        config,
        route_errors,
    })
}

fn valid_host_port(value: &str) -> bool {
    let (host, port) = match value.rsplit_once(':') {
        Some(pair) => pair,
        None => return false,
    };
    let host_ok = if host.starts_with('[') {
        host.ends_with(']') && host.len() > 2 && host.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        !host.is_empty()
            && !host.contains(':')
            && !host.contains('/')
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
    };
    host_ok && port.parse::<u16>().is_ok_and(|port| port > 0)
}

fn parse_routes(
    value: Option<Value>,
    source: Option<&str>,
    errors: &mut Vec<String>,
) -> Vec<RouteSpec> {
    let items = match value {
        None | Some(Value::Null) => return Vec::new(),
        Some(Value::Sequence(items)) => items,
        Some(other) => {
            errors.push(format!(
                "`routes` must be a list, got {}",
                type_name(&other)
            ));
            return Vec::new();
        }
    };
    let mut routes = Vec::with_capacity(items.len());
    for (index, item) in items.into_iter().enumerate() {
        match serde_yaml_ng::from_value::<RouteSpec>(item) {
            Ok(mut route) => {
                if route.source.is_none() {
                    route.source = Some(match source {
                        Some(path) => format!("{path}#routes[{index}]"),
                        None => format!("routes[{index}]"),
                    });
                }
                routes.push(route);
            }
            Err(err) => errors.push(format!(
                "{}#routes[{index}]: {err}",
                source.unwrap_or("config")
            )),
        }
    }
    routes
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Sequence(_) => "list",
        Value::Mapping(_) => "mapping",
        Value::Tagged(_) => "tagged value",
    }
}

/// Validate listener strings. Invalid listeners are skipped individually.
pub fn validate_listeners(
    kind: &str,
    values: &[String],
    errors: &mut Vec<String>,
) -> Vec<std::net::SocketAddr> {
    let mut addrs = Vec::with_capacity(values.len());
    for value in values {
        match value.parse::<std::net::SocketAddr>() {
            Ok(addr) => addrs.push(addr),
            Err(err) => errors.push(format!("{kind} listener {value:?}: {err}")),
        }
    }
    addrs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_route_is_isolated() {
        let yaml = r#"
listeners:
  http: ["127.0.0.1:0"]
routes:
  - host: ok.test
    path: /
    upstream: http://127.0.0.1:1
  - host: bad.test
    path: /x
    upstream: {not: a string}
  - host: also.test
    path: /y
    upstream: http://127.0.0.1:2
"#;
        let loaded = load_str(yaml, None).unwrap();
        assert_eq!(loaded.config.routes.len(), 2);
        assert_eq!(loaded.route_errors.len(), 1);
        assert!(loaded.route_errors[0].contains("routes[1]"));
    }

    #[test]
    fn bad_routes_container_does_not_kill_config() {
        let yaml = "routes: {nope: true}\nlisteners:\n  http: ['127.0.0.1:8080']\n";
        let loaded = load_str(yaml, None).unwrap();
        assert!(loaded.config.routes.is_empty());
        assert_eq!(loaded.route_errors.len(), 1);
    }

    #[test]
    fn validates_tls_passthrough() {
        let valid = r#"
listeners:
  http: ["127.0.0.1:80"]
  https: ["127.0.0.1:443"]
  tls_passthrough:
    enabled: true
    upstream: "backend.example:443"
    unknown_sni: reject
"#;
        let loaded = load_str(valid, None).unwrap();
        assert!(loaded.route_errors.is_empty(), "{:?}", loaded.route_errors);
        let passthrough = &loaded.config.listeners.tls_passthrough;
        assert!(passthrough.enabled);
        assert_eq!(passthrough.upstream, "backend.example:443");
        assert_eq!(
            passthrough.unknown_sni,
            qora_core::config::UnknownSni::Reject
        );
        assert_eq!(passthrough.hello_timeout_ms, 5_000);

        let missing_https = r#"
listeners:
  https: []
  tls_passthrough: {enabled: true, upstream: "backend.example:443"}
"#;
        let loaded = load_str(missing_https, None).unwrap();
        assert!(loaded
            .route_errors
            .iter()
            .any(|error| error.contains("requires an HTTPS listener")));

        let with_quic = r#"
listeners:
  https: ["127.0.0.1:443"]
  quic: ["127.0.0.1:443"]
  tls_passthrough: {enabled: true, upstream: "backend.example:443"}
"#;
        let loaded = load_str(with_quic, None).unwrap();
        assert!(loaded
            .route_errors
            .iter()
            .any(|error| error.contains("does not support QUIC")));

        let bad_upstream = r#"
listeners:
  https: ["127.0.0.1:443"]
  tls_passthrough: {enabled: true, upstream: "https://backend.example"}
"#;
        let loaded = load_str(bad_upstream, None).unwrap();
        assert!(loaded
            .route_errors
            .iter()
            .any(|error| error.contains("must be host:port")));

        let proxy_protocol = r#"
listeners:
  https: ["127.0.0.1:443"]
  proxy_protocol:
    "127.0.0.1:443": ["10.0.0.0/8"]
  tls_passthrough: {enabled: true, upstream: "backend.example:443"}
"#;
        let loaded = load_str(proxy_protocol, None).unwrap();
        assert!(loaded
            .route_errors
            .iter()
            .any(|error| error.contains("PROXY protocol")));
    }

    #[test]
    fn validates_listeners_individually() {
        let mut errors = Vec::new();
        let addrs = validate_listeners(
            "http",
            &["127.0.0.1:8080".into(), "nope".into(), "[::1]:8081".into()],
            &mut errors,
        );
        assert_eq!(addrs.len(), 2);
        assert_eq!(errors.len(), 1);
    }
    #[test]
    fn nested_yaml_middleware_options_are_parsed_without_json() {
        let yaml = r#"
middlewares:
  - cors:
      origins: [https://app.test]
      credentials: true
routes:
  - host: app.test
    path: /
    upstream: http://127.0.0.1:1
    middlewares:
      - request_id
      - rate_limit:
          rps: 5
          per_ip: true
      - compression:
          enabled: false
"#;
        let loaded = load_str(yaml, None).unwrap();
        assert!(loaded.route_errors.is_empty(), "{:?}", loaded.route_errors);
        assert_eq!(loaded.config.middlewares.len(), 1);
        assert_eq!(loaded.config.middlewares[0].name, "cors");
        let route = &loaded.config.routes[0];
        assert_eq!(route.middlewares.len(), 3);
        assert_eq!(route.middlewares[1].name, "rate_limit");
        assert_eq!(
            route.middlewares[1]
                .options
                .get("rps")
                .and_then(qora_core::config::ConfigValue::as_u64),
            Some(5)
        );
        assert_eq!(
            route.middlewares[1]
                .options
                .get("per_ip")
                .and_then(qora_core::config::ConfigValue::as_bool),
            Some(true)
        );
    }

    #[test]
    fn nested_route_fields_are_parsed_from_yaml() {
        let yaml = r#"
routes:
  - host: app.test
    path: /
    upstream: http://127.0.0.1:1
    rules:
      priority: 15
      methods: [GET, POST]
      headers:
        X-Env: prod
    health_check:
      path: /ready
      interval_ms: 1000
      timeout_ms: 500
    access:
      allowed_ips: [127.0.0.1/32]
    rewrite:
      regex: "^/old/(.*)$"
      replacement: "/new/$1"
"#;
        let loaded = load_str(yaml, None).unwrap();
        assert!(loaded.route_errors.is_empty(), "{:?}", loaded.route_errors);
        let route = &loaded.config.routes[0];
        assert_eq!(route.rules.as_ref().unwrap().priority, 15);
        assert_eq!(route.rules.as_ref().unwrap().methods, ["GET", "POST"]);
        assert_eq!(route.health_check.as_ref().unwrap().path, "/ready");
        assert_eq!(route.access.as_ref().unwrap().allowed_ips.len(), 1);
        assert_eq!(route.rewrite.as_ref().unwrap().replacement, "/new/$1");
    }
}
