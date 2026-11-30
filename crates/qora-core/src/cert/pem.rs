//! PEM helpers.

use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;

use crate::error::CertError;

/// Parse a PEM certificate chain and private key into a rustls [`CertifiedKey`].
pub fn load_certified_key(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<CertifiedKey>, CertError> {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut Cursor::new(cert_pem))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| CertError::Pem(err.to_string()))?;
    if certs.is_empty() {
        return Err(CertError::Invalid(
            "certificate PEM contains no certificates".to_string(),
        ));
    }
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut Cursor::new(key_pem))
        .map_err(|err| CertError::Pem(err.to_string()))?
        .ok_or_else(|| CertError::Invalid("key PEM contains no private key".to_string()))?;
    let provider = rustls::crypto::ring::default_provider();
    let key = CertifiedKey::from_der(certs, key, &provider)
        .map_err(|err| CertError::Invalid(err.to_string()))?;
    Ok(Arc::new(key))
}

/// Load a certificate/key pair from disk.
pub fn load_certified_key_files(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<CertifiedKey>, CertError> {
    let cert = std::fs::read(cert_path)?;
    let key = std::fs::read(key_path)?;
    load_certified_key(&cert, &key)
}
