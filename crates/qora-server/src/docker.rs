//! Minimal Docker API client and label-to-route mapping.
//!
//! Deliberately dependency-free: a blocking unix-socket HTTP/1.1 request is
//! issued from `spawn_blocking` during a reload (every 2 s by default), never
//! on a request path. This keeps the binary small and avoids pulling a full
//! async Docker SDK into the proxy.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use qora_core::config::{
    parse_bool, DockerConfig, HostList, MatchKind, MiddlewareSpec, RouteSpec,
};
use serde::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum DockerError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid http response from docker: {0}")]
    Http(String),
    #[error("docker returned status {status}: {body}")]
    Status { status: u16, body: String },
    #[error("invalid docker json: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Clone)]
pub struct DockerClient {
    socket: PathBuf,
    api_version: Option<String>,
}

pub struct DockerRoutes {
    pub routes: Vec<RouteSpec>,
    pub errors: Vec<String>,
    pub containers: usize,
}

impl DockerClient {
    pub fn new(cfg: &DockerConfig) -> Self {
        Self {
            socket: cfg.socket.clone(),
            api_version: cfg.api_version.clone(),
        }
    }

    /// List running containers and derive routes from labels.
    pub fn list_routes(&self, cfg: &DockerConfig) -> Result<DockerRoutes, DockerError> {
        if cfg.swarm_mode {
            return self.list_swarm_routes(cfg);
        }
        let body = self.get("/containers/json")?;
        let containers: Vec<Container> = serde_json::from_slice(&body)?;
        Ok(collect_routes(&containers, cfg))
    }

    fn list_swarm_routes(&self, cfg: &DockerConfig) -> Result<DockerRoutes, DockerError> {
        let services: Vec<SwarmService> = serde_json::from_slice(&self.get("/services")?)?;
        let tasks: Vec<SwarmTask> = serde_json::from_slice(&self.get("/tasks")?)?;
        let networks: Vec<SwarmNetwork> = serde_json::from_slice(&self.get("/networks")?)?;
        let networks: HashMap<_, _> = networks
            .into_iter()
            .map(|network| (network.id, network.name))
            .collect();
        let mut tasks_by_service: HashMap<_, Vec<_>> = HashMap::new();
        for task in tasks {
            if task.desired_state == "running" && task.status.state == "running" {
                tasks_by_service
                    .entry(task.service_id.clone())
                    .or_default()
                    .push(task);
            }
        }
        let mut containers = Vec::new();
        for service in services {
            let mut labels = service.spec.labels;
            let prefix = cfg.label_prefix.trim_matches('.');
            if !labels.keys().any(|key| {
                key.strip_prefix(prefix)
                    .is_some_and(|suffix| suffix.starts_with('.'))
            }) {
                continue;
            }
            labels
                .entry(format!("{prefix}.backend"))
                .or_insert_with(|| format!("swarm:{}", service.id));
            if labels
                .get(&format!("{prefix}.swarm_vip"))
                .is_some_and(|value| parse_bool(value))
            {
                containers.push(swarm_container(
                    service.id,
                    service.spec.name,
                    labels,
                    service
                        .endpoint
                        .virtual_ips
                        .into_iter()
                        .filter_map(|vip| network_address(&networks, &vip.network_id, [vip.addr])),
                ));
                continue;
            }
            for task in tasks_by_service.remove(&service.id).unwrap_or_default() {
                containers.push(swarm_container(
                    task.id,
                    service.spec.name.clone(),
                    labels.clone(),
                    task.networks_attachments
                        .into_iter()
                        .filter_map(|attachment| {
                            network_address(&networks, &attachment.network.id, attachment.addresses)
                        }),
                ));
            }
        }
        Ok(collect_routes(&containers, cfg))
    }

    fn get(&self, path: &str) -> Result<Vec<u8>, DockerError> {
        let mut stream = UnixStream::connect(&self.socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let full_path = match &self.api_version {
            Some(version) if !version.is_empty() => {
                format!("/{}{}", version.trim_matches('/'), path)
            }
            _ => path.to_string(),
        };
        write!(
            stream,
            "GET {full_path} HTTP/1.1\r\nHost: docker\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        )?;
        let mut response = Vec::with_capacity(16 * 1024);
        stream.read_to_end(&mut response)?;
        let (status, body) = parse_http_response(&response)?;
        if status != 200 {
            return Err(DockerError::Status {
                status,
                body: String::from_utf8_lossy(&body[..body.len().min(512)]).into_owned(),
            });
        }
        Ok(body)
    }
}

fn collect_routes(containers: &[Container], cfg: &DockerConfig) -> DockerRoutes {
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
            let endpoint = route
                .upstream
                .take()
                .expect("discovered route has an upstream");
            route.id = Some(format!(
                "docker:{backend}:{}:{}",
                route.host.as_slice().join(","),
                route.path.as_deref().unwrap_or("/")
            ));
            route.source = Some(format!("docker:{backend}"));
            if let Some(service) = services.iter_mut().find(|service| {
                service.host == route.host
                    && service.path == route.path
                    && service.match_kind == route.match_kind
            }) {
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
                    || service.upstreams[0]
                        .split_once("://")
                        .map(|(scheme, _)| scheme)
                        != endpoint.split_once("://").map(|(scheme, _)| scheme)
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
                service.upstreams.push(endpoint);
            } else {
                route.upstreams.push(endpoint);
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
    let Some(raw) = container.labels.get(&routes_key) else {
        return Ok(vec![Cow::Borrowed(container)]);
    };
    if container
        .labels
        .get(&format!("{prefix}.enable"))
        .is_some_and(|value| !parse_bool(value))
    {
        return Ok(Vec::new());
    }
    let routes: BTreeMap<String, BTreeMap<String, String>> =
        serde_json::from_str(raw).map_err(|err| format!("invalid routes label: {err}"))?;
    let mut expanded = Vec::with_capacity(routes.len());
    for (name, route) in routes {
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            return Err(format!("invalid Docker route name {name:?}"));
        }
        let mut item = container.clone();
        item.names = vec![format!("{}:{name}", container.name())];
        item.labels.remove(&routes_key);
        item.labels.extend(
            route
                .into_iter()
                .map(|(key, value)| (format!("{prefix}.{key}"), value)),
        );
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

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SwarmService {
    #[serde(rename = "ID")]
    id: String,
    spec: SwarmSpec,
    #[serde(default)]
    endpoint: SwarmEndpoint,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SwarmSpec {
    name: String,
    #[serde(default)]
    labels: HashMap<String, String>,
}

#[derive(Default, Deserialize)]
struct SwarmEndpoint {
    #[serde(default, rename = "VirtualIPs")]
    virtual_ips: Vec<SwarmVip>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SwarmVip {
    #[serde(rename = "NetworkID")]
    network_id: String,
    addr: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SwarmTask {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "ServiceID")]
    service_id: String,
    desired_state: String,
    status: SwarmStatus,
    #[serde(default)]
    networks_attachments: Vec<SwarmAttachment>,
}

#[derive(Deserialize)]
struct SwarmStatus {
    #[serde(rename = "State")]
    state: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SwarmAttachment {
    network: SwarmNetwork,
    #[serde(default)]
    addresses: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SwarmNetwork {
    #[serde(rename = "ID", alias = "Id")]
    id: String,
    #[serde(default)]
    name: String,
}

fn network_address(
    networks: &HashMap<String, String>,
    id: &str,
    addresses: impl IntoIterator<Item = String>,
) -> Option<(String, Network)> {
    let mut network = Network::default();
    for address in addresses {
        let address = address.split('/').next().unwrap_or_default();
        match address.parse::<std::net::IpAddr>().ok()? {
            std::net::IpAddr::V4(_) => network.ip_address = address.into(),
            std::net::IpAddr::V6(_) => network.global_ipv6_address = address.into(),
        }
    }
    Some((networks.get(id)?.clone(), network))
}

fn swarm_container(
    id: String,
    name: String,
    labels: HashMap<String, String>,
    networks: impl IntoIterator<Item = (String, Network)>,
) -> Container {
    Container {
        id,
        names: vec![name],
        labels,
        state: "running".into(),
        network_settings: NetworkSettings {
            networks: networks.into_iter().collect(),
        },
        ports: Vec::new(),
    }
}

#[derive(Debug, Clone, Deserialize)]
struct Container {
    #[serde(default, rename = "Id")]
    id: String,
    #[serde(default, rename = "Names")]
    names: Vec<String>,
    #[serde(default, rename = "Labels")]
    labels: HashMap<String, String>,
    #[serde(default, rename = "State")]
    state: String,
    #[serde(default, rename = "NetworkSettings")]
    network_settings: NetworkSettings,
    #[serde(default, rename = "Ports")]
    ports: Vec<ContainerPort>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ContainerPort {
    private_port: u16,
    #[serde(rename = "Type")]
    protocol: String,
}

impl Container {
    fn name(&self) -> &str {
        self.names
            .first()
            .map(|name| name.trim_start_matches('/'))
            .unwrap_or(&self.id)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
struct NetworkSettings {
    #[serde(default, rename = "Networks")]
    networks: HashMap<String, Network>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct Network {
    #[serde(default, rename = "IPAddress")]
    ip_address: String,
    #[serde(default, rename = "GlobalIPv6Address")]
    global_ipv6_address: String,
}

fn route_from_container(
    container: &Container,
    cfg: &DockerConfig,
) -> Result<Option<RouteSpec>, String> {
    let prefix = cfg.label_prefix.trim_matches('.');
    let labels = &container.labels;
    let own: BTreeMap<&str, &str> = labels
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
    if let Some(enabled) = own.get("enable") {
        if !parse_bool(enabled) {
            return Ok(None);
        }
    }

    let host = own
        .get("hosts")
        .or_else(|| own.get("host"))
        .map(|value| HostList::from_comma_list(value))
        .unwrap_or_default();

    let upstream = match own.get("upstream").filter(|url| !url.trim().is_empty()) {
        Some(url) => url.trim().to_string(),
        None => {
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
                    .ok_or("needs `port`, an exposed TCP port, or the `upstream` label")?,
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
                format!("{scheme}://[{ip}]:{port}")
            } else {
                format!("{scheme}://{ip}:{port}")
            }
        }
    };

    let path = own.get("path").copied().unwrap_or("/").to_string();
    let match_kind = match own.get("match").map(|value| value.to_ascii_lowercase()) {
        None => MatchKind::Prefix,
        Some(value) if value == "prefix" => MatchKind::Prefix,
        Some(value) if value == "exact" => MatchKind::Exact,
        Some(other) => return Err(format!("invalid match label {other:?}")),
    };

    let middlewares = parse_middlewares(prefix, labels, own.get("middlewares").copied())?;
    let timeout_ms = match own.get("timeout_ms") {
        Some(value) => Some(
            value
                .trim()
                .parse()
                .map_err(|_| format!("invalid timeout_ms label {value:?}"))?,
        ),
        None => None,
    };
    let strip_prefix = own
        .get("strip_prefix")
        .map(|value| parse_bool(value))
        .unwrap_or(false);

    let name = container.name();
    Ok(Some(RouteSpec {
        id: Some(
            own.get("id")
                .map(|value| value.to_string())
                .unwrap_or_else(|| format!("docker:{name}:{path}")),
        ),
        host,
        path: Some(path),
        rules: own
            .get("rules")
            .map(|value| serde_json::from_str(value))
            .transpose()
            .map_err(|err| format!("invalid rules: {err}"))?,
        rewrite: own
            .get("rewrite")
            .map(|value| serde_json::from_str(value))
            .transpose()
            .map_err(|err| format!("invalid rewrite: {err}"))?,
        access: own
            .get("access")
            .map(|value| serde_json::from_str(value))
            .transpose()
            .map_err(|err| format!("invalid access: {err}"))?,
        sticky_cookie: own
            .get("sticky_cookie")
            .map(|value| serde_json::from_str(value))
            .transpose()
            .map_err(|err| format!("invalid sticky_cookie: {err}"))?,
        max_in_flight: own
            .get("max_in_flight")
            .map(|value| value.parse())
            .transpose()
            .map_err(|err| format!("invalid max_in_flight: {err}"))?,
        circuit_breaker: own
            .get("circuit_breaker")
            .map(|value| serde_json::from_str(value))
            .transpose()
            .map_err(|err| format!("invalid circuit_breaker: {err}"))?,
        pass_host_header: own
            .get("pass_host_header")
            .is_none_or(|value| parse_bool(value)),
        match_kind,
        upstream: Some(upstream),
        upstreams: Vec::new(),
        upstream_weights: Vec::new(),
        load_balance: own
            .get("load_balance")
            .map(|value| serde_json::from_value(serde_json::Value::String((*value).into())))
            .transpose()
            .map_err(|err| format!("invalid load_balance: {err}"))?
            .unwrap_or_default(),
        health_check: own
            .get("health_check")
            .map(|value| serde_json::from_str(value))
            .transpose()
            .map_err(|err| format!("invalid health_check: {err}"))?,
        upstream_tls: None,
        strip_prefix,
        middlewares,
        timeout_ms,
        enabled: true,
        source: Some(format!("docker:{name}")),
    }))
}

fn parse_middlewares(
    prefix: &str,
    labels: &HashMap<String, String>,
    list: Option<&str>,
) -> Result<Vec<MiddlewareSpec>, String> {
    let mut options: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let options_prefix = format!("{prefix}.middleware.");
    for (key, value) in labels {
        let Some(name) = key.strip_prefix(&options_prefix) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let parsed: serde_json::Value = serde_json::from_str(value)
            .map_err(|err| format!("invalid JSON in label {key:?}: {err}"))?;
        options.insert(name.to_string(), parsed);
    }
    let mut middlewares = Vec::new();
    let mut listed: Vec<String> = Vec::new();
    if let Some(list) = list {
        for name in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let name = name.to_string();
            if listed.iter().any(|existing| existing == &name) {
                continue;
            }
            let opts = options.remove(&name).unwrap_or(serde_json::Value::Null);
            middlewares.push(MiddlewareSpec::with_options(name.clone(), opts));
            listed.push(name);
        }
    }
    for (name, opts) in options {
        if listed.contains(&name) {
            continue;
        }
        middlewares.push(MiddlewareSpec::with_options(name, opts));
    }
    Ok(middlewares)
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

fn parse_http_response(response: &[u8]) -> Result<(u16, Vec<u8>), DockerError> {
    let header_end = find_subslice(response, b"\r\n\r\n")
        .ok_or_else(|| DockerError::Http("missing header terminator".to_string()))?;
    let head = std::str::from_utf8(&response[..header_end])
        .map_err(|_| DockerError::Http("non-utf8 headers".to_string()))?;
    let body = &response[header_end + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| DockerError::Http("empty response".to_string()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| DockerError::Http("missing status code".to_string()))?
        .parse()
        .map_err(|_| DockerError::Http("invalid status code".to_string()))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.eq_ignore_ascii_case("chunked")
        {
            chunked = true;
        }
    }
    let body = if chunked {
        decode_chunked(body)?
    } else if let Some(len) = content_length {
        body[..body.len().min(len)].to_vec()
    } else {
        body.to_vec()
    };
    Ok((status, body))
}

fn decode_chunked(mut body: &[u8]) -> Result<Vec<u8>, DockerError> {
    let mut out = Vec::with_capacity(body.len());
    loop {
        let line_end = find_subslice(body, b"\r\n")
            .ok_or_else(|| DockerError::Http("truncated chunk size".to_string()))?;
        let line = std::str::from_utf8(&body[..line_end])
            .map_err(|_| DockerError::Http("invalid chunk size".to_string()))?;
        let size_field = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_field, 16)
            .map_err(|_| DockerError::Http("invalid chunk size".to_string()))?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size + 2 {
            return Err(DockerError::Http("truncated chunk body".to_string()));
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn derives_route_from_labels() {
        let c = container(
            &[
                ("qora.host", "app.example.com"),
                ("qora.path", "/api"),
                ("qora.port", "8080"),
                ("qora.middlewares", "request_id,cors"),
                ("qora.middleware.cors", "{\"origins\":[\"*\"]}"),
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
        assert_eq!(route.id.as_deref(), Some("docker:web:/api"));
    }

    #[test]
    fn ignores_unlabelled_and_disabled_containers() {
        assert!(route_from_container(&container(&[], "172.18.0.5"), &cfg())
            .unwrap()
            .is_none());
        assert!(route_from_container(
            &container(&[("qora.enable", "false"), ("qora.port", "80")], "172.18.0.5"),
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
    fn compose_replicas_group_by_service_and_segment() {
        let labels = [
            ("com.docker.compose.project", "project"),
            ("com.docker.compose.service", "web"),
            (
                "qora.routes",
                r#"{"web":{"host":"web.test","port":"8000"},"api":{"host":"api.test","port":"9000"}}"#,
            ),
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
    fn missing_port_is_an_error() {
        let c = container(&[("qora.enable", "true")], "172.18.0.5");
        assert!(route_from_container(&c, &cfg()).is_err());
    }

    #[test]
    fn parses_chunked_body() {
        let response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n[{\"\r\n2\r\n}]\r\n0\r\n\r\n";
        let (status, body) = parse_http_response(response).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"[{\"}]");
    }

    #[test]
    fn parses_content_length_body() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]extra";
        let (status, body) = parse_http_response(response).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"[]");
    }
}
