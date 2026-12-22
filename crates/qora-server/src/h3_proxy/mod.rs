//! QUIC/HTTP/3 front-end.
//!
//! Pingora has no HTTP/3 listener, so the UDP path is implemented with
//! quinn + h3. It shares the exact same immutable router, middleware chain and
//! certificate store as the TCP path.

mod forward;
mod server;

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use hyper_rustls::{ConfigBuilderExt, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use qora_core::route::UpstreamTls;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use crate::app::shared::SharedState;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type H3Client = Client<HttpConnector, UnsyncBoxBody<Bytes, BoxError>>;
pub type H3TlsClient = Client<HttpsConnector<HttpConnector>, UnsyncBoxBody<Bytes, BoxError>>;
type TlsClientCache = Mutex<HashMap<Arc<str>, (UpstreamTls, Arc<H3TlsClient>)>>;

pub struct H3Shared {
    pub state: Arc<SharedState>,
    pub client: H3Client,
    pub h2c_client: H3Client,
    tls_clients: TlsClientCache,
}

impl H3Shared {
    pub fn new(state: Arc<SharedState>) -> Arc<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(std::time::Duration::from_secs(60))
            .pool_max_idle_per_host(256)
            .build_http::<UnsyncBoxBody<Bytes, BoxError>>();
        let h2c_client = Client::builder(TokioExecutor::new())
            .http2_only(true)
            .pool_idle_timeout(std::time::Duration::from_secs(60))
            .build_http();
        Arc::new(Self {
            state,
            client,
            h2c_client,
            tls_clients: Mutex::new(HashMap::new()),
        })
    }

    pub fn tls_client(
        &self,
        route: &Arc<str>,
        tls: &UpstreamTls,
    ) -> anyhow::Result<Arc<H3TlsClient>> {
        let mut clients = self
            .tls_clients
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((existing, client)) = clients.get(route) {
            if existing == tls {
                return Ok(client.clone());
            }
        }
        let client = Arc::new(build_tls_client(tls)?);
        clients.insert(route.clone(), (tls.clone(), client.clone()));
        Ok(client)
    }
}

fn build_tls_client(tls: &UpstreamTls) -> anyhow::Result<H3TlsClient> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let client_auth = match (&tls.client_cert_pem, &tls.client_key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            let certs = rustls_pemfile::certs(&mut Cursor::new(cert_pem.as_ref()))
                .collect::<Result<Vec<_>, _>>()?;
            let key = rustls_pemfile::private_key(&mut Cursor::new(key_pem.as_ref()))?
                .ok_or_else(|| anyhow::anyhow!("upstream client key contains no private key"))?;
            Some((certs, key))
        }
        _ => None,
    };
    let config = if tls.verify_cert && tls.verify_hostname {
        let builder = builder.with_native_roots()?;
        match client_auth {
            Some((certs, key)) => builder.with_client_auth_cert(certs, key)?,
            None => builder.with_no_client_auth(),
        }
    } else {
        let chain = if tls.verify_cert {
            let mut roots = rustls::RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            Some(rustls::client::WebPkiServerVerifier::builder(Arc::new(roots)).build()?)
        } else {
            None
        };
        let builder = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(UpstreamVerifier { provider, chain }));
        match client_auth {
            Some((certs, key)) => builder.with_client_auth_cert(certs, key)?,
            None => builder.with_no_client_auth(),
        }
    };
    let mut connector = HttpsConnectorBuilder::new()
        .with_tls_config(config)
        .https_only();
    if let Some(sni) = &tls.sni {
        #[allow(deprecated)]
        {
            connector = connector.with_server_name(sni.to_string());
        }
    }
    let connector = match tls.alpn.as_deref() {
        Some("h2") => connector.enable_http2().wrap_connector(http()),
        Some("h2h1") => connector
            .enable_http1()
            .enable_http2()
            .wrap_connector(http()),
        _ => connector.enable_http1().wrap_connector(http()),
    };
    Ok(Client::builder(TokioExecutor::new())
        .pool_idle_timeout(std::time::Duration::from_secs(60))
        .pool_max_idle_per_host(16)
        .build(connector))
}

fn http() -> HttpConnector {
    let mut connector = HttpConnector::new();
    connector.enforce_http(false);
    connector
}

#[derive(Debug)]
struct UpstreamVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    chain: Option<Arc<rustls::client::WebPkiServerVerifier>>,
}

impl ServerCertVerifier for UpstreamVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        use rustls::CertificateError::{NotValidForName, NotValidForNameContext};
        let Some(chain) = &self.chain else {
            return Ok(ServerCertVerified::assertion());
        };
        match chain.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now) {
            Err(rustls::Error::InvalidCertificate(
                NotValidForName | NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            result => result,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Kernel socket buffer per UDP socket; the kernel clamps it to
/// `net.core.{r,w}mem_max`. The 208 KiB default drops packets under bursts and
/// turns them into QUIC loss and retransmits.
const SOCKET_BUFFER: usize = 4 << 20;

/// Bind `count` SO_REUSEPORT UDP sockets on `addr`, one QUIC endpoint each.
///
/// A quinn endpoint is driven by a single task, so one endpoint caps all
/// connections on that address at one core. The kernel spreads flows over the
/// sockets by 4-tuple, so each connection stays on one endpoint; connection
/// migration is therefore disabled (a migrated flow could hash elsewhere).
/// Must run inside the QUIC tokio runtime.
pub fn start(
    addr: std::net::SocketAddr,
    count: usize,
    shared: Arc<H3Shared>,
) -> anyhow::Result<Vec<quinn::Endpoint>> {
    let runtime = quinn::default_runtime().ok_or_else(|| anyhow::anyhow!("no tokio runtime"))?;
    // One config for every endpoint so TLS tickets resume on any of them.
    let config = crate::security::tls::quic_server_config(
        shared.state.certs.clone(),
        &shared.state.config.tls,
    )?;
    let mut endpoints = Vec::with_capacity(count.max(1));
    for _ in 0..count.max(1) {
        let config = config.clone();
        let socket = udp_socket(addr)?;
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(config),
            socket,
            runtime.clone(),
        )?;
        let accept = endpoint.clone();
        let shared = shared.clone();
        tokio::spawn(async move {
            if let Err(err) = server::accept_loop(accept, shared).await {
                log::error!("quic accept loop stopped on {addr}: {err}");
            }
        });
        endpoints.push(endpoint);
    }
    Ok(endpoints)
}

fn udp_socket(addr: std::net::SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    socket.set_reuse_port(true)?;
    // Best effort: a clamped or refused buffer size is not fatal.
    let _ = socket.set_recv_buffer_size(SOCKET_BUFFER);
    let _ = socket.set_send_buffer_size(SOCKET_BUFFER);
    socket.bind(&addr.into())?;
    Ok(socket.into())
}
