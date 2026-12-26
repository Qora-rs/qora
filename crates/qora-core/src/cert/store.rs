//! Lock-free SNI certificate selection.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::route::host_is_lowercase;

/// Immutable certificate map. Exact names win over wildcards; the default is
/// used when SNI is absent or unknown.
#[derive(Clone, Default)]
pub struct CertMap {
    exact: HashMap<Box<str>, Arc<CertifiedKey>>,
    /// TLS wildcards match exactly one label, so only one suffix is eligible.
    wildcards: HashMap<Box<str>, Arc<CertifiedKey>>,
    default: Option<Arc<CertifiedKey>>,
    provided: Vec<String>,
}

impl fmt::Debug for CertMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertMap")
            .field("exact", &self.exact.len())
            .field("wildcards", &self.wildcards.len())
            .field("has_default", &self.default.is_some())
            .finish()
    }
}

impl CertMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a certificate for the listed names. `*.example.com` is treated as a
    /// wildcard; every other name is exact.
    pub fn insert(&mut self, hosts: &[String], key: Arc<CertifiedKey>) {
        for host in hosts {
            let host = host.to_ascii_lowercase();
            if let Some(suffix) = host.strip_prefix("*.") {
                self.wildcards.insert(suffix.into(), key.clone());
            } else {
                self.exact.insert(host.into(), key.clone());
            }
        }
    }

    pub fn insert_provided(&mut self, hosts: &[String], key: Arc<CertifiedKey>) {
        self.provided
            .extend(hosts.iter().map(|host| host.to_ascii_lowercase()));
        self.insert(hosts, key);
    }

    pub fn has_provided(&self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        self.provided.iter().any(|host| {
            host == &name
                || host.strip_prefix("*.").is_some_and(|suffix| {
                    name.split_once('.').is_some_and(|(_, tail)| tail == suffix)
                })
        })
    }

    #[inline]
    pub fn set_default(&mut self, key: Arc<CertifiedKey>) {
        self.default = Some(key);
    }

    fn remove_exact(&mut self, name: &str) {
        self.exact.remove(name.to_ascii_lowercase().as_str());
    }

    #[inline]
    pub fn default_key(&self) -> Option<Arc<CertifiedKey>> {
        self.default.clone()
    }

    /// Resolve an SNI name. Case-insensitive without allocating on the common
    /// all-lowercase path.
    #[inline]
    pub fn resolve(&self, name: Option<&str>) -> Option<Arc<CertifiedKey>> {
        name.and_then(|name| self.resolve_name(name))
            .or_else(|| self.default.clone())
    }

    pub fn resolve_name(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        self.find_name(name).cloned()
    }

    fn find_name(&self, name: &str) -> Option<&Arc<CertifiedKey>> {
        if host_is_lowercase(name) {
            return self.find_lower(name);
        }
        let mut buf = [0u8; 255];
        let lower = buf.get_mut(..name.len())?;
        lower.copy_from_slice(name.as_bytes());
        lower.make_ascii_lowercase();
        self.find_lower(std::str::from_utf8(lower).ok()?)
    }

    /// `name` has a CA-issued certificate (exact or wildcard; leaf + chain, i.e. ACME or a provided
    /// bundle). Self-signed ones (a lone leaf) and the default fallback do not count: a browser
    /// would reject them, so plain HTTP must not be redirected to them.
    pub fn has_issued(&self, name: &str) -> bool {
        self.find_name(name).is_some_and(|key| key.cert.len() > 1)
    }

    #[inline]
    fn find_lower(&self, name: &str) -> Option<&Arc<CertifiedKey>> {
        if let Some(key) = self.exact.get(name) {
            return Some(key);
        }
        let (_, tail) = name.split_once('.')?;
        self.wildcards.get(tail)
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.wildcards.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Atomic certificate snapshot shared by the TCP and QUIC listeners.
pub struct CertStore {
    inner: ArcSwap<CertMap>,
}

impl fmt::Debug for CertStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertStore")
            .field("certs", &self.inner.load().len())
            .finish()
    }
}

impl CertStore {
    pub fn new(map: CertMap) -> Arc<Self> {
        Arc::new(Self {
            inner: ArcSwap::from_pointee(map),
        })
    }

    pub fn empty() -> Arc<Self> {
        Self::new(CertMap::new())
    }

    /// Replace the whole map (reload path).
    pub fn replace(&self, map: CertMap) {
        self.inner.store(Arc::new(map));
    }

    /// Add one certificate (ACME issuance path) without disturbing the rest.
    pub fn insert(&self, hosts: &[String], key: Arc<CertifiedKey>) {
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.insert(hosts, key.clone());
            next
        });
    }

    /// An ACME result must never replace a certificate explicitly configured by
    /// the operator, including one installed while issuance was in progress.
    pub fn insert_acme(&self, host: &str, key: Arc<CertifiedKey>) {
        self.inner.rcu(|current| {
            if current.has_provided(host) {
                return current.clone();
            }
            let mut next = (**current).clone();
            next.insert(&[host.to_string()], key.clone());
            Arc::new(next)
        });
    }

    pub fn set_default(&self, key: Arc<CertifiedKey>) {
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.set_default(key.clone());
            next
        });
    }

    pub fn remove_exact(&self, name: &str) {
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.remove_exact(name);
            next
        });
    }

    /// Snapshot for diagnostics/tests.
    pub fn snapshot(&self) -> arc_swap::Guard<Arc<CertMap>> {
        self.inner.load()
    }
}

impl ResolvesServerCert for CertStore {
    #[inline]
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.inner.load().resolve(client_hello.server_name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{generate_self_signed_pem, load_certified_key};

    fn key() -> Arc<CertifiedKey> {
        let (cert, key) = generate_self_signed_pem(&["example.com".into()], 10).unwrap();
        load_certified_key(cert.as_bytes(), key.as_bytes()).unwrap()
    }

    #[test]
    fn exact_wildcard_default_precedence() {
        let key = key();
        let mut map = CertMap::new();
        map.insert(&["example.com".into()], key.clone());
        map.insert(&["*.example.com".into()], key.clone());
        assert!(map.resolve(Some("example.com")).is_some());
        assert!(map.resolve(Some("api.example.com")).is_some());
        assert!(map.resolve(Some("deep.api.example.com")).is_none());
        assert!(map.resolve(Some("other.test")).is_none());
        map.set_default(key.clone());
        assert!(map.resolve(Some("other.test")).is_some());
        assert!(map.resolve(None).is_some());
        assert!(map.resolve(Some("API.EXAMPLE.COM")).is_some());
    }

    #[test]
    fn wildcard_replacement_preserves_exact_certificate() {
        let exact = key();
        let replacement = key();
        let mut map = CertMap::new();
        map.insert(
            &["*.example.com".into(), "api.example.com".into()],
            exact.clone(),
        );
        map.insert(&["*.EXAMPLE.COM".into()], replacement.clone());
        assert_eq!(map.len(), 2);
        assert!(Arc::ptr_eq(
            &map.resolve_name("api.example.com").unwrap(),
            &exact
        ));
        assert!(Arc::ptr_eq(
            &map.resolve_name("foo.example.com").unwrap(),
            &replacement
        ));
        assert!(map.resolve_name("deep.foo.example.com").is_none());
    }

    #[test]
    fn wildcard_does_not_match_apex() {
        let key = key();
        let mut map = CertMap::new();
        map.insert(&["*.example.com".into()], key);
        assert!(map.resolve(Some("example.com")).is_none());
    }
}
