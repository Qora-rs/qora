use crate::config::UpstreamTlsSpec;
use std::{fmt, fs, path::Path, sync::Arc};

/// TLS policy for an HTTPS upstream, loaded once during config compilation.
#[derive(Clone, PartialEq)]
pub struct UpstreamTls {
    pub sni: Option<Box<str>>,
    pub verify_cert: bool,
    pub verify_hostname: bool,
    pub client_cert_pem: Option<Arc<[u8]>>,
    pub client_key_pem: Option<Arc<[u8]>>,
    pub alpn: Option<Box<str>>,
}

impl Default for UpstreamTls {
    fn default() -> Self {
        Self {
            sni: None,
            verify_cert: true,
            verify_hostname: true,
            client_cert_pem: None,
            client_key_pem: None,
            alpn: None,
        }
    }
}

impl fmt::Debug for UpstreamTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamTls")
            .field("sni", &self.sni)
            .field("verify_cert", &self.verify_cert)
            .field("verify_hostname", &self.verify_hostname)
            .field("client_cert", &self.client_cert_pem.is_some())
            .field("alpn", &self.alpn)
            .finish()
    }
}

/// Validate and load per-route upstream TLS material. Reading happens during
/// config compilation, not per request.
pub fn load_upstream_tls(
    spec: &UpstreamTlsSpec,
    upstream_tls: bool,
) -> Result<Option<UpstreamTls>, String> {
    if !upstream_tls {
        return Err("upstream_tls is only valid for https:// upstreams".to_string());
    }
    let (client_cert_pem, client_key_pem) = match (&spec.client_cert, &spec.client_key) {
        (None, None) => (None, None),
        (Some(cert), Some(key)) => {
            let cert_bytes = read_pem(cert)?;
            let key_bytes = read_pem(key)?;
            crate::cert::load_certified_key(&cert_bytes, &key_bytes)
                .map_err(|err| format!("invalid upstream client certificate or key: {err}"))?;
            (Some(Arc::from(cert_bytes)), Some(Arc::from(key_bytes)))
        }
        _ => {
            return Err("client_cert and client_key must be configured together".to_string());
        }
    };
    let alpn = match spec.alpn.as_deref() {
        None => None,
        Some("h1" | "h2" | "h2h1") => spec.alpn.as_deref().map(Box::<str>::from),
        Some(other) => {
            return Err(format!("alpn must be one of h1, h2, h2h1 (got {other:?})"));
        }
    };
    Ok(Some(UpstreamTls {
        sni: spec.sni.as_deref().map(Box::<str>::from),
        verify_cert: spec.verify_cert,
        verify_hostname: spec.verify_hostname,
        client_cert_pem,
        client_key_pem,
        alpn,
    }))
}

fn read_pem(path: &Path) -> Result<Vec<u8>, String> {
    let bytes =
        fs::read(path).map_err(|err| format!("upstream TLS file {}: {err}", path.display()))?;
    if bytes.is_empty() {
        return Err(format!("upstream TLS file {} is empty", path.display()));
    }
    Ok(bytes)
}
