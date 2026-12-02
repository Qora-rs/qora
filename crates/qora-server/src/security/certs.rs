//! Certificate material assembly: provided PEMs, cached self-signed
//! certificates and ACME-issued certificates.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use qora_core::cert::{load_certified_key_files, write_self_signed, CertMap, CertStore};
use qora_core::config::TlsConfig;
use log::{debug, warn};

pub struct CertBuild {
    pub map: CertMap,
    pub errors: Vec<String>,
    pub generated: usize,
}

/// Build a complete certificate map for the current host set.
///
/// Order (later wins): provided certificates, cached ACME certificates,
/// self-signed certificates. Missing certificates are generated and persisted.
pub fn build_map(tls: &TlsConfig, route_hosts: &[String]) -> CertBuild {
    let mut map = CertMap::new();
    let mut errors = Vec::new();
    let mut generated = 0usize;
    if let Some(spec) = &tls.default_certificate {
        match load_certified_key_files(&spec.cert, &spec.key) {
            Ok(key) => map.set_default(key),
            Err(err) => errors.push(format!(
                "failed to load default certificate {}: {err}",
                spec.cert.display()
            )),
        }
    }

    for spec in &tls.certs {
        let hosts = spec.hosts.as_slice();
        if hosts.is_empty() {
            errors.push(format!(
                "certificate {} has no host names",
                spec.cert.display()
            ));
            continue;
        }
        match load_certified_key_files(&spec.cert, &spec.key) {
            Ok(key) => map.insert_provided(hosts, key),
            Err(err) => errors.push(format!(
                "failed to load certificate {}: {err}",
                spec.cert.display()
            )),
        }
    }

    let mut hosts: Vec<String> = route_hosts.to_vec();
    hosts.extend(tls.self_signed.hosts.as_slice().iter().cloned());
    hosts.extend(tls.acme.hosts.as_slice().iter().cloned());
    hosts.sort();
    hosts.dedup();

    // ACME certificates are loaded before self-signed ones only for names that
    // do not already have a provided certificate.
    if tls.acme.enabled {
        for host in &hosts {
            if map.resolve_name(host).is_some() {
                continue;
            }
            match load_issued(&tls.acme.state_dir, host) {
                Ok(Some(key)) => map.insert(std::slice::from_ref(host), key),
                Ok(None) => {}
                Err(err) => {
                    errors.push(format!("failed to load ACME certificate for {host}: {err}"))
                }
            }
        }
    }

    if tls.self_signed.enabled {
        for host in &hosts {
            if map.resolve_name(host).is_some() {
                continue;
            }
            match ensure_self_signed(
                &tls.self_signed.dir,
                host,
                std::slice::from_ref(host),
                tls.self_signed.days,
            ) {
                Ok((key, was_generated)) => {
                    generated += usize::from(was_generated);
                    map.insert(std::slice::from_ref(host), key);
                    debug!("certificate ready for {host} (generated={was_generated})");
                }
                Err(err) => errors.push(format!("self-signed certificate for {host}: {err}")),
            }
        }
        // A default certificate keeps unknown SNI and IP-only clients working.
        if map.resolve(None).is_none() {
            match ensure_self_signed(
                &tls.self_signed.dir,
                "_default",
                &[
                    "localhost".to_string(),
                    "127.0.0.1".to_string(),
                    "::1".to_string(),
                ],
                tls.self_signed.days,
            ) {
                Ok((key, was_generated)) => {
                    generated += usize::from(was_generated);
                    map.set_default(key);
                }
                Err(err) => errors.push(format!("default self-signed certificate: {err}")),
            }
        }
    }

    CertBuild {
        map,
        errors,
        generated,
    }
}

pub fn issued_bundle(dir: &Path, host: &str) -> PathBuf {
    host_paths(dir, host).0.with_extension("pem")
}

pub fn load_issued(
    dir: &Path,
    host: &str,
) -> Result<Option<Arc<rustls::sign::CertifiedKey>>, qora_core::CertError> {
    match std::fs::read(issued_bundle(dir, host)) {
        Ok(bytes) => qora_core::cert::load_certified_key(&bytes, &bytes).map(Some),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let (cert, key) = host_paths(dir, host);
            if cert.exists() && key.exists() {
                return load_certified_key_files(&cert, &key).map(Some);
            }
            Ok(None)
        }
        Err(err) => Err(qora_core::CertError::Io(err)),
    }
}

/// Rebuild the store in place (RCU swap).
pub fn refresh_store(store: &CertStore, tls: &TlsConfig, route_hosts: &[String]) -> CertBuild {
    let build = build_map(tls, route_hosts);
    if build.errors.is_empty() {
        store.replace(build.map.clone());
    }
    build
}

fn ensure_self_signed(
    dir: &Path,
    name: &str,
    hosts: &[String],
    days: u32,
) -> Result<(std::sync::Arc<rustls::sign::CertifiedKey>, bool), String> {
    let (cert_path, key_path) = host_paths(dir, name);
    if cert_path.exists() && key_path.exists() {
        if let Ok(key) = load_certified_key_files(&cert_path, &key_path) {
            return Ok((key, false));
        }
        warn!(
            "cached certificate for {name} is unreadable, regenerating ({})",
            cert_path.display()
        );
    }
    let (cert_path, key_path) =
        write_self_signed(dir, name, hosts, days).map_err(|err| err.to_string())?;
    let key = load_certified_key_files(&cert_path, &key_path).map_err(|err| err.to_string())?;
    Ok((key, true))
}

/// Deterministic, filesystem-safe paths for a host certificate.
pub fn host_paths(dir: &Path, host: &str) -> (PathBuf, PathBuf) {
    let safe: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    (
        dir.join(format!("{safe}.crt")),
        dir.join(format!("{safe}.key")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use qora_core::config::{SelfSignedConfig, TlsConfig};

    #[test]
    fn builds_self_signed_for_route_hosts() {
        let dir = std::env::temp_dir().join(format!(
            "qora-cert-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let tls = TlsConfig {
            self_signed: SelfSignedConfig {
                enabled: true,
                dir: dir.clone(),
                days: 5,
                ..SelfSignedConfig::default()
            },
            ..TlsConfig::default()
        };
        let build = build_map(&tls, &["app.test".to_string()]);
        assert!(build.errors.is_empty(), "{:?}", build.errors);
        assert!(build.map.resolve(Some("app.test")).is_some());
        assert!(build.map.resolve(None).is_some());
        assert!(host_paths(&dir, "app.test").0.exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
