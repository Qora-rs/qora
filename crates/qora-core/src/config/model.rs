use std::path::PathBuf;

use super::value::ConfigValue;
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};

fn default_poll_ms() -> u64 {
    2_000
}

fn default_route_timeout_ms() -> u64 {
    30_000
}

fn default_renew_days() -> u64 {
    30
}

fn default_cert_days() -> u32 {
    90
}

/// Top-level YAML or TOML configuration.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct FileConfig {
    pub providers: Providers,
    pub plugins: PluginPolicy,
    pub listeners: Listeners,
    pub tls: TlsConfig,
    pub docker: DockerConfig,
    pub runtime: RuntimeConfig,
    pub log: LogConfig,
    pub metrics: MetricsConfig,
    /// Middleware applied to every route. A route middleware with the same
    /// name replaces the global one for that route.
    pub middlewares: Vec<MiddlewareSpec>,
    /// Static routes. Docker-discovered routes are merged with these.
    pub routes: Vec<RouteSpec>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Providers {
    pub file: Option<FileProvider>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum FileProvider {
    Filename { filename: PathBuf },
    Directory { directory: PathBuf },
}

/// Trust boundaries are configured by the operator, never by Docker labels.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct PluginPolicy {
    pub allowed_hosts: Vec<String>,
    pub cache_dir: Option<PathBuf>,
    pub services: std::collections::BTreeMap<String, PluginService>,
    pub sources: std::collections::BTreeMap<String, PluginSource>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginSource {
    pub url: String,
    pub refresh_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PluginService {
    pub capnp: Option<std::net::SocketAddr>,
    pub grpc: Option<std::net::SocketAddr>,
    pub timeout_ms: Option<u64>,
}

/// Listening sockets. `https` and `quic` share the same port in the default
/// deployment; QUIC is UDP while HTTPS is TCP.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Listeners {
    pub http: Vec<String>,
    pub https: Vec<String>,
    pub quic: Vec<String>,
    /// Give an existing bind a name for route rules.
    pub named: std::collections::BTreeMap<String, NamedListener>,
    /// Require PROXY protocol on these TCP binds, accepting only listed peers.
    pub proxy_protocol: std::collections::BTreeMap<std::net::SocketAddr, Vec<ipnet::IpNet>>,
    /// Tunnel raw TLS connections whose SNI is unknown to Qora.
    pub tls_passthrough: TlsPassthrough,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownSni {
    #[default]
    Passthrough,
    Reject,
}

/// SNI-based L4 passthrough for names Qora does not serve itself.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsPassthrough {
    pub enabled: bool,
    /// TCP upstream for unknown SNI, `host:port` (for example `backend.example:443`).
    pub upstream: String,
    pub unknown_sni: UnknownSni,
    /// Time allowed for reading the ClientHello before dropping the connection.
    pub hello_timeout_ms: u64,
}

impl Default for TlsPassthrough {
    fn default() -> Self {
        Self {
            enabled: false,
            upstream: String::new(),
            unknown_sni: UnknownSni::Passthrough,
            hello_timeout_ms: 5_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NamedListener {
    pub protocol: String,
    pub address: std::net::SocketAddr,
}

impl Default for Listeners {
    fn default() -> Self {
        Self {
            http: vec!["0.0.0.0:8080".to_string()],
            https: Vec::new(),
            quic: Vec::new(),
            named: Default::default(),
            proxy_protocol: Default::default(),
            tls_passthrough: TlsPassthrough::default(),
        }
    }
}

/// TLS material. Provided certificates take precedence over generated ones.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct TlsConfig {
    /// Explicit host -> certificate mappings.
    pub certs: Vec<CertSpec>,
    /// Automatic self-signed certificates, used when no other material
    /// matches the SNI or when ACME is disabled.
    pub self_signed: SelfSignedConfig,
    /// Automatic ACME certificate issuance.
    pub acme: AcmeConfig,
    /// Offer h2 on TLS listeners (ALPN h2,h1).
    pub http2: bool,
    /// Also accept TLS 1.2 on TCP listeners.
    pub tls12: bool,
    pub client_ca_files: Vec<PathBuf>,
    pub client_cert_optional: bool,
    pub strict_sni: bool,
    pub default_certificate: Option<DefaultCertSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DefaultCertSpec {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// A provided certificate/key pair.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CertSpec {
    /// Host names covered by the certificate. `*.example.com` is supported.
    #[serde(default)]
    pub hosts: HostList,
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// Automatic self-signed certificate generation.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct SelfSignedConfig {
    pub enabled: bool,
    /// Persistent directory for generated key material.
    pub dir: PathBuf,
    pub days: u32,
    /// Extra hosts to mint certificates for (route hosts are added
    /// automatically).
    pub hosts: HostList,
}

impl Default for SelfSignedConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            dir: PathBuf::from("certs"),
            days: default_cert_days(),
            hosts: HostList::default(),
        }
    }
}

/// ACME certificate issuance and renewal.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct AcmeConfig {
    pub enabled: bool,
    /// ACME directory URL. Use the staging URL while testing.
    pub directory: String,
    pub email: Option<String>,
    /// Persistent state (account credentials, issued certificates).
    pub state_dir: PathBuf,
    pub challenge: AcmeChallenge,
    /// Executable that accepts `present|cleanup`, TXT record name and value.
    pub dns_hook: Option<PathBuf>,
    pub dns_wait_secs: u64,
    /// Renew when fewer days than this remain.
    pub renew_before_days: u64,
    /// Extra host names to request. Route hosts are added automatically.
    pub hosts: HostList,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            directory: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
            email: None,
            state_dir: PathBuf::from("acme"),
            challenge: AcmeChallenge::Http01,
            dns_hook: None,
            dns_wait_secs: 30,
            renew_before_days: default_renew_days(),
            hosts: HostList::default(),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub enum AcmeChallenge {
    #[default]
    #[serde(rename = "http-01")]
    Http01,
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01,
    #[serde(rename = "dns-01")]
    Dns01,
}

/// Docker label discovery.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct DockerConfig {
    pub enabled: bool,
    pub socket: PathBuf,
    /// Atomic exports of container-list entries instead of access to the engine socket.
    pub snapshots: Vec<PathBuf>,
    /// Only inspect this Docker network (default: the first network with an IP).
    pub network: Option<String>,
    /// Label namespace.
    pub label_prefix: String,
    pub poll_interval_ms: u64,
    /// Optional Docker API version to prefix to requests.
    pub api_version: Option<String>,
    pub swarm_mode: bool,
}

impl Default for DockerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            socket: PathBuf::from("/var/run/docker.sock"),
            snapshots: Vec::new(),
            network: None,
            label_prefix: "qora".to_string(),
            poll_interval_ms: default_poll_ms(),
            api_version: None,
            swarm_mode: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct BasicAuthConfig {
    pub workers: usize,
    pub queue_size: usize,
    pub queue_timeout_ms: u64,
    pub cache_ttl_secs: u64,
    pub cache_capacity: usize,
}

impl Default for BasicAuthConfig {
    fn default() -> Self {
        Self {
            workers: 0,
            queue_size: 1024,
            queue_timeout_ms: 3000,
            cache_ttl_secs: 60,
            cache_capacity: 10_000,
        }
    }
}

/// Runtime tuning.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct RuntimeConfig {
    pub basic_auth: BasicAuthConfig,
    /// Pingora worker threads per service. 0 selects the default.
    pub threads: usize,
    /// Work-stealing scheduler for Pingora services.
    pub work_stealing: bool,
    /// Upstream keepalive pool size per worker.
    pub upstream_keepalive_pool_size: usize,
    /// Default upstream timeout when a route does not set one.
    pub route_timeout_ms: u64,
    /// Worker threads for the QUIC/HTTP3 runtime. 0 selects all cores.
    pub quic_threads: usize,
    /// Add `Alt-Svc: h3` to TCP responses when QUIC is enabled.
    pub advertise_h3: bool,
    /// Add `X-Forwarded-For/Proto/Host` to upstream requests.
    pub forwarded: bool,
    /// Incoming forwarding chains are preserved only for these proxy networks.
    pub trusted_proxies: Vec<ipnet::IpNet>,
    pub http_redirect: HttpRedirect,
    pub https_redirect_port: Option<u16>,
    /// Browser cache lifetime for body-less GET 200 responses that carry no
    /// caching headers of their own. 0 disables it.
    pub browser_cache_secs: u64,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            basic_auth: BasicAuthConfig::default(),
            threads: 0,
            work_stealing: true,
            upstream_keepalive_pool_size: 128,
            route_timeout_ms: default_route_timeout_ms(),
            quic_threads: 0,
            advertise_h3: true,
            forwarded: true,
            trusted_proxies: Vec::new(),
            http_redirect: HttpRedirect::Issued,
            https_redirect_port: None,
            browser_cache_secs: 5,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpRedirect {
    Off,
    #[default]
    Issued,
    Always,
}

/// Access logging.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct LogConfig {
    /// Enables one line per request. Off by default: formatting is measurable
    /// at high request rates.
    pub access_log: bool,
    /// Log 4xx/5xx details. Invalid routes are always logged.
    pub errors: bool,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            access_log: false,
            errors: true,
        }
    }
}

/// Separate local listener for Prometheus metrics and process health.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    pub listen: Option<String>,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            listen: Some("127.0.0.1:9090".into()),
        }
    }
}

/// Path match kind.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, Eq, PartialEq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum MatchKind {
    /// Match the prefix on a path segment boundary (`/api` matches `/api` and
    /// `/api/x`, not `/apix`).
    #[default]
    Prefix,
    /// Match the whole path exactly.
    Exact,
}

/// TLS options for an HTTPS upstream.
///
/// Client certificates are loaded when the route is compiled.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct UpstreamTlsSpec {
    /// SNI sent to the upstream. Defaults to the upstream hostname.
    pub sni: Option<String>,
    /// Verify the upstream certificate chain.
    pub verify_cert: bool,
    /// Verify that the certificate matches the SNI/hostname.
    pub verify_hostname: bool,
    /// PEM client certificate for mutual TLS.
    pub client_cert: Option<PathBuf>,
    /// PEM private key for mutual TLS.
    pub client_key: Option<PathBuf>,
    /// ALPN preference: `h1`, `h2` or `h2h1`. Required by gRPC upstreams (`h2`).
    pub alpn: Option<String>,
}

impl Default for UpstreamTlsSpec {
    fn default() -> Self {
        Self {
            sni: None,
            verify_cert: true,
            verify_hostname: true,
            client_cert: None,
            client_key: None,
            alpn: None,
        }
    }
}

/// One route, from YAML or Docker labels.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(default)]
pub struct RouteSpec {
    pub id: Option<String>,
    /// Host names. `*` (or an empty list) means "any host".
    #[serde(alias = "hosts")]
    pub host: HostList,
    /// Path pattern. Defaults to `/`.
    pub path: Option<String>,
    pub rules: Option<RouteRules>,
    pub rewrite: Option<PathRewrite>,
    pub access: Option<AccessSpec>,
    pub sticky_cookie: Option<StickyCookieSpec>,
    pub max_in_flight: Option<usize>,
    pub circuit_breaker: Option<CircuitBreakerSpec>,
    /// Preserve the incoming Host when true; otherwise use the upstream authority.
    pub pass_host_header: bool,
    #[serde(rename = "match")]
    pub match_kind: MatchKind,
    /// Full upstream URL, e.g. `http://10.0.0.4:8080`.
    pub upstream: Option<String>,
    /// Alternative upstreams; requests are distributed round-robin.
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// One positive weight per upstream, in the order they are listed.
    pub upstream_weights: Vec<u16>,
    pub load_balance: LoadBalance,
    pub health_check: Option<HealthCheckSpec>,
    /// TLS options for `https://` upstreams (SNI, verification, client cert).
    pub upstream_tls: Option<UpstreamTlsSpec>,
    /// Remove the matched path prefix before forwarding.
    pub strip_prefix: bool,
    /// Ordered middleware chain.
    pub middlewares: Vec<MiddlewareSpec>,
    /// Per-route upstream timeout.
    pub timeout_ms: Option<u64>,
    pub enabled: bool,
    /// Diagnostics only (Docker container name, config file path).
    #[serde(skip)]
    pub source: Option<String>,
}

impl Default for RouteSpec {
    fn default() -> Self {
        Self {
            id: None,
            host: HostList::default(),
            path: None,
            rules: None,
            rewrite: None,
            access: None,
            sticky_cookie: None,
            max_in_flight: None,
            circuit_breaker: None,
            pass_host_header: true,
            match_kind: MatchKind::Prefix,
            upstream: None,
            upstreams: Vec::new(),
            upstream_weights: Vec::new(),
            load_balance: LoadBalance::RoundRobin,
            health_check: None,
            upstream_tls: None,
            strip_prefix: false,
            middlewares: Vec::new(),
            timeout_ms: None,
            enabled: true,
            source: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RouteRules {
    pub priority: i32,
    pub entrypoints: Vec<String>,
    pub host_regex: Option<String>,
    pub path_regex: Option<String>,
    pub methods: Vec<String>,
    pub headers: std::collections::BTreeMap<String, String>,
    pub header_regex: std::collections::BTreeMap<String, String>,
    /// Match raw query name/value pairs.
    pub query: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PathRewrite {
    pub regex: Option<String>,
    pub replacement: String,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccessSpec {
    pub allowed_ips: Vec<ipnet::IpNet>,
    pub basic_users_file: Option<PathBuf>,
    pub digest: Option<DigestAuthSpec>,
    pub forward_auth: Option<ForwardAuthSpec>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DigestAuthSpec {
    pub realm: String,
    pub users_file: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct StickyCookieSpec {
    pub name: String,
    pub secure: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreakerSpec {
    pub consecutive_failures: u32,
    pub open_ms: u64,
}

impl Default for StickyCookieSpec {
    fn default() -> Self {
        Self {
            name: "qora_backend".into(),
            secure: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardAuthSpec {
    pub url: String,
    #[serde(default)]
    pub response_headers: Vec<String>,
    #[serde(default = "default_auth_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_auth_timeout_ms() -> u64 {
    3_000
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct HealthCheckSpec {
    pub path: String,
    pub interval_ms: u64,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalance {
    #[default]
    RoundRobin,
    Adaptive,
}

impl Default for HealthCheckSpec {
    fn default() -> Self {
        Self {
            path: "/health".into(),
            interval_ms: 30_000,
            timeout_ms: 5_000,
        }
    }
}

/// List of host names. Accepts both `"example.com"` and `["a", "b"]`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(untagged)]
pub enum HostList {
    #[default]
    Empty,
    One(String),
    Many(Vec<String>),
}

impl HostList {
    pub fn as_slice(&self) -> &[String] {
        match self {
            Self::Empty => &[],
            Self::One(_) => std::slice::from_ref(match self {
                Self::One(s) => s,
                _ => unreachable!(),
            }),
            Self::Many(v) => v,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }

    pub fn into_vec(self) -> Vec<String> {
        match self {
            Self::Empty => Vec::new(),
            Self::One(s) => vec![s],
            Self::Many(v) => v,
        }
    }

    /// Comma-separated form used by Docker labels.
    pub fn from_comma_list(value: &str) -> Self {
        let mut hosts: Vec<String> = value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        match hosts.len() {
            0 => Self::Empty,
            1 => Self::One(hosts.remove(0)),
            _ => Self::Many(hosts),
        }
    }
}

/// Middleware declaration. Accepts either a bare name or a one-key map:
///
/// ```yaml
/// middlewares:
///   - request_id
///   - cors: { origins: ["https://example.com"] }
/// ```
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MiddlewareSpec {
    pub name: String,
    pub options: ConfigValue,
}

impl MiddlewareSpec {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            options: ConfigValue::Null,
        }
    }

    pub fn with_options(name: impl Into<String>, options: ConfigValue) -> Self {
        Self {
            name: name.into(),
            options,
        }
    }
}

impl<'de> Deserialize<'de> for MiddlewareSpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = ConfigValue::deserialize(deserializer)?;
        match value {
            ConfigValue::String(name) => Ok(Self::new(name)),
            ConfigValue::Map(mut map) => {
                // Accept both the explicit form
                //   { name: cors, options: {...} }
                // and the compact single-key form
                //   { cors: {...} }.
                if let Some(name) = map.remove("name") {
                    let ConfigValue::String(name) = name else {
                        return Err(de::Error::custom("middleware `name` must be a string"));
                    };
                    let options = map.remove("options").unwrap_or(ConfigValue::Null);
                    if !map.is_empty() {
                        return Err(de::Error::custom(
                            "middleware object only supports `name` and `options`",
                        ));
                    }
                    return Ok(Self::with_options(name, options));
                }
                if map.len() != 1 {
                    return Err(de::Error::custom(
                        "middleware must be a string, `name/options` object, or one-key object",
                    ));
                }
                let (name, options) = map.into_iter().next().expect("len checked");
                Ok(Self::with_options(name, options))
            }
            other => Err(de::Error::custom(format!(
                "middleware must be a string or one-key object, got {other:?}"
            ))),
        }
    }
}

/// Convenience for Docker label values.
pub fn parse_bool(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on" | "enabled"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_list_accepts_string_and_list() {
        let one: HostList = serde_yaml_ng::from_str("'example.com'").unwrap();
        assert_eq!(one.as_slice(), ["example.com"]);
        let many: HostList = serde_yaml_ng::from_str("[a, b]").unwrap();
        assert_eq!(many.as_slice(), ["a", "b"]);
    }

    #[test]
    fn middleware_spec_accepts_name_options_and_compact_forms() {
        let explicit: MiddlewareSpec =
            serde_yaml_ng::from_str("name: cors\noptions:\n  origins: ['https://app.test']\n")
                .unwrap();
        assert_eq!(explicit.name, "cors");
        assert!(explicit.options.get("origins").is_some());
        let compact: MiddlewareSpec = serde_yaml_ng::from_str("cors:\n  origins: ['*']\n").unwrap();
        assert_eq!(compact.name, "cors");
        assert!(compact.options.get("origins").is_some());
        let bare: MiddlewareSpec = serde_yaml_ng::from_str("request_id").unwrap();
        assert_eq!(bare.name, "request_id");
    }

    #[test]
    fn middleware_spec_accepts_both_forms() {
        let specs: Vec<MiddlewareSpec> =
            serde_yaml_ng::from_str("- request_id\n- cors:\n    origins: ['*']\n").unwrap();
        assert_eq!(specs[0].name, "request_id");
        assert_eq!(specs[1].name, "cors");
        assert!(specs[1].options.get("origins").is_some());
    }

    #[test]
    fn docker_host_list_parses_commas() {
        let hosts = HostList::from_comma_list("a.example, b.example");
        assert_eq!(hosts.as_slice(), ["a.example", "b.example"]);
    }
}
