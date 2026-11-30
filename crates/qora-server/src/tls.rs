//! rustls/quinn TLS wiring shared by the TCP and QUIC listeners.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use qora_core::cert::CertStore;
use qora_core::config::{AcmeChallenge, TlsConfig};
use pingora::listeners::tls::TlsSettings;
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;

/// Install the ring crypto provider once per process.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Pingora TCP TLS settings using the shared SNI resolver.
pub fn pingora_tls(
    store: Arc<CertStore>,
    challenges: Arc<CertStore>,
    config: &TlsConfig,
) -> anyhow::Result<TlsSettings> {
    install_crypto_provider();
    let mut settings = TlsSettings::intermediate("", "")?;
    let tls_alpn = config.acme.enabled && config.acme.challenge == AcmeChallenge::TlsAlpn01;
    let resolver = resolver(store, config);
    settings.set_cert_resolver(if tls_alpn {
        Arc::new(AcmeAlpn {
            normal: resolver,
            challenges,
        })
    } else {
        resolver
    });
    if let Some(verifier) = client_verifier(config)? {
        settings.set_client_cert_verifier(verifier);
    }
    if config.tls12 {
        settings.enable_tls12();
    }
    if config.http2 {
        settings.enable_h2();
    }
    // Stateless tickets: resumed handshakes skip the certificate signature.
    settings.set_config_hook(move |config| {
        if tls_alpn {
            if config.alpn_protocols.is_empty() {
                config.alpn_protocols.push(b"http/1.1".to_vec());
            }
            config.alpn_protocols.push(b"acme-tls/1".to_vec());
        }
        match rustls::crypto::ring::Ticketer::new() {
            Ok(ticketer) => config.ticketer = ticketer,
            Err(err) => log::warn!("TLS session tickets unavailable: {err}"),
        }
    });
    Ok(settings)
}

/// QUIC server configuration with HTTP/3 ALPN.
pub fn quic_server_config(
    store: Arc<CertStore>,
    config: &TlsConfig,
) -> anyhow::Result<quinn::ServerConfig> {
    install_crypto_provider();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let builder = match client_verifier(config)? {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut tls = builder.with_cert_resolver(resolver(store, config));
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0;
    match rustls::crypto::ring::Ticketer::new() {
        Ok(ticketer) => tls.ticketer = ticketer,
        Err(err) => log::warn!("QUIC session tickets unavailable: {err}"),
    }

    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(1024u32.into());
    transport.max_concurrent_uni_streams(16u32.into());
    transport.max_idle_timeout(Some(
        Duration::from_secs(30)
            .try_into()
            .map_err(|err| anyhow::anyhow!("idle timeout: {err}"))?,
    ));
    transport.datagram_send_buffer_size(0);
    transport.datagram_receive_buffer_size(Some(0));

    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server.transport_config(Arc::new(transport));
    server.migration(false);
    Ok(server)
}

pub fn client_verifier(config: &TlsConfig) -> anyhow::Result<Option<Arc<dyn ClientCertVerifier>>> {
    if config.client_ca_files.is_empty() {
        if config.client_cert_optional {
            bail!("client_cert_optional requires client_ca_files");
        }
        return Ok(None);
    }
    let mut roots = rustls::RootCertStore::empty();
    for path in &config.client_ca_files {
        let file =
            std::fs::File::open(path).with_context(|| format!("client CA {}", path.display()))?;
        let mut reader = std::io::BufReader::new(file);
        let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
        if certs.is_empty() {
            bail!("no certificates in client CA {}", path.display());
        }
        for cert in certs {
            roots.add(cert)?;
        }
    }
    let builder = WebPkiClientVerifier::builder(Arc::new(roots));
    let builder = if config.client_cert_optional {
        builder.allow_unauthenticated()
    } else {
        builder
    };
    Ok(Some(builder.build()?))
}

fn resolver(store: Arc<CertStore>, config: &TlsConfig) -> Arc<dyn ResolvesServerCert> {
    if config.strict_sni {
        Arc::new(StrictSni(store))
    } else {
        store
    }
}

#[derive(Debug)]
struct StrictSni(Arc<CertStore>);

impl ResolvesServerCert for StrictSni {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.snapshot().resolve_name(hello.server_name()?)
    }
}

#[derive(Debug)]
struct AcmeAlpn {
    normal: Arc<dyn ResolvesServerCert>,
    challenges: Arc<CertStore>,
}

impl ResolvesServerCert for AcmeAlpn {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if hello.alpn().is_some_and(|mut protocols| {
            protocols.next() == Some(b"acme-tls/1") && protocols.next().is_none()
        }) {
            return self
                .challenges
                .snapshot()
                .resolve_name(hello.server_name()?);
        }
        self.normal.resolve(hello)
    }
}
