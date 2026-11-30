//! Self-signed certificate generation (ECDSA P-256).
//!
//! Used as the zero-configuration TLS path and as the fallback for SNI names
//! that have no explicitly provided or ACME-issued certificate.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rcgen::{date_time_ymd, CertificateParams, DistinguishedName, DnType, KeyPair};

use crate::error::CertError;

/// Generate a self-signed certificate and key in PEM form.
pub fn generate_self_signed_pem(
    hosts: &[String],
    days: u32,
) -> Result<(String, String), CertError> {
    if hosts.is_empty() {
        return Err(CertError::Generation(
            "at least one host name is required".to_string(),
        ));
    }
    if days == 0 || days > 825 {
        return Err(CertError::Generation(format!(
            "validity {days} days is outside 1..=825"
        )));
    }
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|err| CertError::Generation(err.to_string()))?;

    let mut params = CertificateParams::new(hosts.to_vec())
        .map_err(|err| CertError::Generation(err.to_string()))?;
    let now_days = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 86_400) as i64;
    let (y0, m0, d0) = civil_from_days(now_days - 1);
    let (y1, m1, d1) = civil_from_days(now_days + i64::from(days));
    params.not_before = date_time_ymd(y0, m0, d0);
    params.not_after = date_time_ymd(y1, m1, d1);
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, hosts[0].clone());

    let cert = params
        .self_signed(&key)
        .map_err(|err| CertError::Generation(err.to_string()))?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// Generate and persist `<name>.crt` / `<name>.key` under `dir`.
///
/// Returns the paths. Existing files are overwritten atomically (temp + rename)
/// so a crash cannot leave a truncated key.
pub fn write_self_signed(
    dir: &Path,
    name: &str,
    hosts: &[String],
    days: u32,
) -> Result<(std::path::PathBuf, std::path::PathBuf), CertError> {
    std::fs::create_dir_all(dir)?;
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cert_path = dir.join(format!("{safe}.crt"));
    let key_path = dir.join(format!("{safe}.key"));
    let (cert, key) = generate_self_signed_pem(hosts, days)?;
    write_atomic(&cert_path, cert.as_bytes(), 0o644)?;
    write_atomic(&key_path, key.as_bytes(), 0o600)?;
    Ok((cert_path, key_path))
}

fn write_atomic(path: &Path, contents: &[u8], mode: u32) -> Result<(), CertError> {
    use std::io::Write;

    let tmp = path.with_extension("tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)?;
        file.write_all(contents)?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        std::fs::write(&tmp, contents)?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Howard Hinnant's civil-from-days algorithm (proleptic Gregorian).
fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u8, d as u8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::load_certified_key;

    #[test]
    fn generates_parseable_pair() {
        let (cert, key) = generate_self_signed_pem(&["localhost".into(), "127.0.0.1".into()], 30)
            .expect("generate");
        assert!(cert.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(key.contains("BEGIN PRIVATE KEY"));
        let key = load_certified_key(cert.as_bytes(), key.as_bytes()).expect("parse");
        assert!(!key.cert.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn persisted_key_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "qora-key-mode-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let (cert, key) =
            write_self_signed(&dir, "mode.test", &["mode.test".into()], 1).expect("write");
        let key_mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
        let cert_mode = std::fs::metadata(&cert).unwrap().permissions().mode() & 0o777;
        assert_eq!(key_mode, 0o600);
        assert_eq!(cert_mode, 0o644);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_zero_days() {
        assert!(generate_self_signed_pem(&["a.test".into()], 0).is_err());
    }

    #[test]
    fn civil_dates_are_correct() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(civil_from_days(20_454), (2026, 1, 1));
    }
}
