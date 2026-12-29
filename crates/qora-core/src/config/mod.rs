//! Configuration data model.
//!
//! Everything here is parsed once at startup (or on a route reload). Nothing in
//! this module is touched per request except through immutable compiled routes.

mod model;
pub mod value;

pub use model::{
    parse_bool, AccessSpec, AcmeChallenge, AcmeConfig, BasicAuthConfig, CertSpec,
    CircuitBreakerSpec, DigestAuthSpec, DockerConfig, FileConfig, FileProvider, ForwardAuthSpec,
    HealthCheckSpec, HostList, HttpRedirect, Listeners, LoadBalance, LogConfig, MatchKind,
    MetricsConfig, MiddlewareSpec, PathRewrite, PluginPolicy, PluginService, PluginSource,
    Providers, RouteRules, RouteSpec, RuntimeConfig, SelfSignedConfig, StickyCookieSpec, TlsConfig,
    TlsPassthrough, UnknownSni, UpstreamTlsSpec,
};
pub use value::{from_value, ConfigValue, ConfigValueError};
