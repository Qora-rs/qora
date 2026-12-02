//! ACME HTTP-01 issuance and renewal.
//!
//! Runs as a background task inside the control runtime. Failures are logged
//! and retried on the next cycle; they never take listeners or routes down.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qora_core::cert::CertStore;
use qora_core::config::{AcmeChallenge, AcmeConfig};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use log::{info, warn};
use tokio::sync::mpsc;

pub type Challenges = Arc<RwLock<HashMap<String, Arc<str>>>>;

/// Next cycle after a failed issuance (e.g. DNS not yet pointing here). Stays under
/// Let's Encrypt's 5 failed authorizations per host per hour.
const RETRY_FAILED: Duration = Duration::from_secs(15 * 60);
const RENEW_CHECK: Duration = Duration::from_secs(12 * 3600);

struct Acme {
    cfg: AcmeConfig,
    account: Account,
    challenges: Challenges,
    tls_challenges: Arc<CertStore>,
    store: Arc<CertStore>,
    known: BTreeSet<String>,
    retry_until: HashMap<String, u64>,
}

pub async fn run(
    cfg: AcmeConfig,
    store: Arc<CertStore>,
    challenges: Challenges,
    tls_challenges: Arc<CertStore>,
    initial_hosts: Vec<String>,
    mut rx: mpsc::Receiver<Vec<String>>,
) {
    if !cfg.enabled {
        return;
    }
    let account = loop {
        match init_account(&cfg).await {
            Ok(account) => break account,
            Err(err) => warn!("ACME account initialization failed: {err}; retrying"),
        }
        tokio::time::sleep(RETRY_FAILED).await;
    };
    let known = initial_hosts
        .into_iter()
        .chain(cfg.hosts.as_slice().iter().cloned())
        .filter(|host| renewable(host, cfg.challenge))
        .collect();
    let mut acme = Acme {
        cfg,
        account,
        challenges,
        tls_challenges,
        store,
        known,
        retry_until: HashMap::new(),
    };
    loop {
        let next = if acme.renew_due().await {
            RENEW_CHECK
        } else {
            RETRY_FAILED
        };
        tokio::select! {
            incoming = rx.recv() => {
                match incoming {
                    Some(hosts) => {
                        acme.known = hosts.into_iter().chain(acme.cfg.hosts.as_slice().iter().cloned())
                            .filter(|host| renewable(host, acme.cfg.challenge)).collect();
                    }
                    None => break,
                }
            }
            _ = tokio::time::sleep(next) => {}
        }
    }
}

impl Acme {
    /// Issues everything due; `false` if any issuance failed.
    async fn renew_due(&mut self) -> bool {
        let mut ok = true;
        let now = unix_now();
        let hosts: Vec<String> = self.known.iter().cloned().collect();
        for host in hosts {
            if self
                .retry_until
                .get(&host)
                .is_some_and(|until| now < *until)
            {
                ok = false;
                continue;
            }
            if !self.needs_issue(&host, now) {
                continue;
            }
            match self.issue(&host).await {
                Ok(()) => {
                    self.retry_until.remove(&host);
                }
                Err(err) => {
                    warn!("ACME issuance for {host} failed: {err}");
                    self.retry_until
                        .insert(host, unix_now() + RETRY_FAILED.as_secs());
                    ok = false;
                }
            }
        }
        ok
    }

    fn needs_issue(&self, host: &str, now: u64) -> bool {
        if self.store.snapshot().has_provided(host) {
            return false;
        }
        let Ok(Some(key)) = crate::security::certs::load_issued(&self.cfg.state_dir, host) else {
            return true;
        };
        let Ok((_, cert)) = x509_parser::parse_x509_certificate(key.cert[0].as_ref()) else {
            return true;
        };
        let start = cert.validity().not_before.timestamp();
        let expiry = cert.validity().not_after.timestamp();
        let lifetime = expiry.saturating_sub(start).max(0) as u64;
        let lead = self
            .cfg
            .renew_before_days
            .saturating_mul(86_400)
            .min(lifetime / 3);
        (expiry.max(0) as u64).saturating_sub(lead) <= now
    }

    async fn issue(&mut self, host: &str) -> Result<(), String> {
        let mut changes = ChallengeChanges::default();
        let result = self.issue_inner(host, &mut changes).await;
        if let Ok(mut challenges) = self.challenges.write() {
            for token in changes.tokens {
                challenges.remove(&token);
            }
        }
        for name in changes.tls_names {
            self.tls_challenges.remove_exact(&name);
        }
        for (name, value) in changes.dns_records {
            if let Err(err) = self.dns_hook("cleanup", &name, &value).await {
                warn!("DNS challenge cleanup for {name} failed: {err}");
            }
        }
        result
    }

    async fn issue_inner(&self, host: &str, changes: &mut ChallengeChanges) -> Result<(), String> {
        let identifiers = [Identifier::Dns(host.to_string())];
        let mut order = self
            .account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .map_err(|err| format!("new order: {err}"))?;

        {
            let mut authorizations = order.authorizations();
            while let Some(authorization) = authorizations.next().await {
                let mut authorization =
                    authorization.map_err(|err| format!("authorization: {err}"))?;
                if authorization.status == AuthorizationStatus::Valid {
                    continue;
                }
                let challenge_type = match self.cfg.challenge {
                    AcmeChallenge::Http01 => ChallengeType::Http01,
                    AcmeChallenge::TlsAlpn01 => ChallengeType::TlsAlpn01,
                    AcmeChallenge::Dns01 => ChallengeType::Dns01,
                };
                let mut challenge = authorization.challenge(challenge_type).ok_or_else(|| {
                    "ACME server did not offer the configured challenge".to_string()
                })?;
                let token = challenge.token.clone();
                if token.is_empty() {
                    return Err("empty http-01 token".to_string());
                }
                let key = challenge.key_authorization();
                match self.cfg.challenge {
                    AcmeChallenge::Http01 => {
                        self.challenges
                            .write()
                            .map_err(|_| "challenge lock poisoned".to_string())?
                            .insert(token.clone(), Arc::from(key.as_str()));
                        changes.tokens.push(token);
                    }
                    AcmeChallenge::TlsAlpn01 => {
                        let cert = alpn_certificate(host, key.digest().as_ref())?;
                        self.tls_challenges.insert(&[host.to_string()], cert);
                        changes.tls_names.push(host.to_string());
                    }
                    AcmeChallenge::Dns01 => {
                        let name = format!("_acme-challenge.{}", host.trim_start_matches("*."));
                        let value = key.dns_value();
                        changes.dns_records.push((name.clone(), value.clone()));
                        self.dns_hook("present", &name, &value).await?;
                        tokio::time::sleep(Duration::from_secs(self.cfg.dns_wait_secs)).await;
                    }
                }
                challenge
                    .set_ready()
                    .await
                    .map_err(|err| format!("challenge ready: {err}"))?;
            }
        }

        let policy = RetryPolicy::new().timeout(Duration::from_secs(120));
        let status = order
            .poll_ready(&policy)
            .await
            .map_err(|err| format!("poll ready: {err}"))?;
        if status != OrderStatus::Ready {
            return Err(format!("unexpected order status {status:?}"));
        }

        let key_pem = order
            .finalize()
            .await
            .map_err(|err| format!("finalize: {err}"))?;
        let cert_pem = order
            .poll_certificate(&policy)
            .await
            .map_err(|err| format!("certificate download: {err}"))?;

        let path = crate::security::certs::issued_bundle(&self.cfg.state_dir, host);
        std::fs::create_dir_all(&self.cfg.state_dir)
            .map_err(|err| format!("create state dir: {err}"))?;
        let key = qora_core::cert::load_certified_key(cert_pem.as_bytes(), key_pem.as_bytes())
            .map_err(|err| format!("invalid issued certificate: {err}"))?;
        let bundle = format!("{cert_pem}\n{key_pem}");
        write_atomic(&path, bundle.as_bytes())
            .map_err(|err| format!("write certificate bundle: {err}"))?;
        self.store.insert_acme(host, key);
        info!("ACME certificate issued for {host}");
        Ok(())
    }

    async fn dns_hook(&self, action: &str, name: &str, value: &str) -> Result<(), String> {
        let program = self.cfg.dns_hook.as_ref().ok_or("missing dns_hook")?;
        let mut command = tokio::process::Command::new(program);
        command
            .args([action, name, value])
            .kill_on_drop(true)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null());
        let status = tokio::time::timeout(Duration::from_secs(30), command.status())
            .await
            .map_err(|_| "DNS hook timed out".to_string())?
            .map_err(|err| format!("DNS hook: {err}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("DNS hook exited with {status}"))
        }
    }
}

#[derive(Default)]
struct ChallengeChanges {
    tokens: Vec<String>,
    tls_names: Vec<String>,
    dns_records: Vec<(String, String)>,
}

fn alpn_certificate(host: &str, digest: &[u8]) -> Result<Arc<rustls::sign::CertifiedKey>, String> {
    let mut params =
        rcgen::CertificateParams::new(vec![host.into()]).map_err(|err| err.to_string())?;
    let mut octet_string = vec![0x04, 32];
    octet_string.extend_from_slice(digest);
    let mut extension =
        rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 31], octet_string);
    extension.set_criticality(true);
    params.custom_extensions.push(extension);
    let key = rcgen::KeyPair::generate().map_err(|err| err.to_string())?;
    let cert = params.self_signed(&key).map_err(|err| err.to_string())?;
    // The RFC 8737 extension is critical and intentionally unknown to the
    // WebPKI parser. This certificate and its key were generated together.
    let der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
    let signing_key = rustls::crypto::ring::default_provider()
        .key_provider
        .load_private_key(der.into())
        .map_err(|err| err.to_string())?;
    Ok(Arc::new(rustls::sign::CertifiedKey::new(
        vec![cert.der().clone()],
        signing_key,
    )))
}

async fn init_account(cfg: &AcmeConfig) -> Result<Account, String> {
    std::fs::create_dir_all(&cfg.state_dir)
        .map_err(|err| format!("create state dir {}: {err}", cfg.state_dir.display()))?;
    let path = cfg.state_dir.join("account.json");
    if let Ok(bytes) = std::fs::read(&path) {
        match serde_json::from_slice::<AccountCredentials>(&bytes) {
            Ok(credentials) => {
                return Account::builder()
                    .map_err(|err| format!("account builder: {err}"))?
                    .from_credentials(credentials)
                    .await
                    .map_err(|err| format!("restore account: {err}"));
            }
            Err(err) => warn!("ignoring unreadable ACME account state: {err}"),
        }
    }

    let contact = cfg.email.as_ref().map(|email| format!("mailto:{email}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (account, credentials) = Account::builder()
        .map_err(|err| format!("account builder: {err}"))?
        .create(
            &NewAccount {
                contact: &contacts,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            cfg.directory.clone(),
            None,
        )
        .await
        .map_err(|err| format!("create account: {err}"))?;
    let bytes = serde_json::to_vec_pretty(&credentials)
        .map_err(|err| format!("serialize account: {err}"))?;
    write_atomic(&path, &bytes).map_err(|err| format!("persist account: {err}"))?;
    Ok(account)
}

fn renewable(host: &str, challenge: AcmeChallenge) -> bool {
    let name = if challenge == AcmeChallenge::Dns01 {
        host.trim_start_matches("*.")
    } else {
        host
    };
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
        && host.parse::<std::net::IpAddr>().is_err()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn write_atomic(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension(format!(
        "{}.tmp",
        path.extension().and_then(|ext| ext.to_str()).unwrap_or("")
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    file.write_all(contents)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)
}
