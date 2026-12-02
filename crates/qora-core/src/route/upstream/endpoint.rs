use http::Uri;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64};

/// One backend address.
#[derive(Debug)]
pub struct Endpoint {
    pub host: Box<str>,
    pub port: u16,
    /// `host:port`, precomputed for the H3 client's absolute URI.
    pub authority: Box<str>,
    pub healthy: AtomicBool,
    pub cookie_id: Box<str>,
    pub latency_us: AtomicU64,
}

/// Parse an upstream URL of the form `scheme://host[:port]`.
///
/// A non-empty path other than `/` is rejected: path rewriting belongs to the
/// route (`strip_prefix`), not to hidden URL magic.
pub fn parse_upstream(url: &str) -> Result<(Endpoint, &'static str), String> {
    let uri: Uri = url.parse().map_err(|err| format!("not a URI: {err}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or("missing scheme (http://, https:// or h2c://)")?;
    let scheme = match scheme {
        "http" => "http",
        "https" => "https",
        "h2c" => "h2c",
        other => return Err(format!("unsupported scheme {other:?}")),
    };
    let authority = uri.authority().ok_or("missing host")?;
    if authority.as_str().contains('@') {
        return Err("userinfo is not supported".to_string());
    }
    let host = authority.host();
    if host.is_empty() {
        return Err("empty host".to_string());
    }
    let port = authority
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    if port == 0 {
        return Err("port must not be zero".to_string());
    }
    let path = uri.path();
    if !path.is_empty() && path != "/" {
        return Err(format!("upstream base path {path:?} is not supported"));
    }
    if uri.query().is_some() {
        return Err("upstream query is not supported".to_string());
    }
    let authority = format!("{host}:{port}");
    let mut id = DefaultHasher::new();
    authority.hash(&mut id);
    Ok((
        Endpoint {
            host: host.to_string().into_boxed_str(),
            port,
            authority: authority.into_boxed_str(),
            healthy: AtomicBool::new(true),
            cookie_id: format!("{:016x}", id.finish()).into(),
            latency_us: AtomicU64::new(0),
        },
        scheme,
    ))
}
