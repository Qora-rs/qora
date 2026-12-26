//! HTTP/3 load generator used for apples-to-apples QUIC benchmarks.
//!
//! `connections` QUIC connections (one UDP socket each, so the server can
//! spread them over cores), `concurrency` request loops in total, optional TLS
//! certificate verification bypass (benchmark only).

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use bytes::Bytes;
use clap::Parser;
use h3::client::SendRequest;
use http::Request;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

#[derive(Parser, Debug)]
struct Args {
    /// Absolute https URL, e.g. https://127.0.0.1:8443/
    url: String,
    #[arg(short = 'n', long, default_value_t = 100_000)]
    requests: u64,
    #[arg(short = 'c', long, default_value_t = 64)]
    concurrency: usize,
    /// Number of QUIC connections; request loops are spread round-robin.
    #[arg(short = 'C', long, default_value_t = 1)]
    connections: usize,
    /// Connect to this address instead of resolving the URL host.
    #[arg(long)]
    connect: Option<String>,
    /// Count a successful status with a different body length as an error.
    #[arg(long)]
    expect_bytes: Option<usize>,
    /// Record successful request latencies, including body reads (8 bytes/sample).
    #[arg(long)]
    latency: bool,
}

#[derive(Debug)]
struct SkipVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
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
            &self.0.signature_verification_algorithms,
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
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    anyhow::ensure!(
        args.concurrency > 0 && args.requests > 0,
        "requests and concurrency must be positive"
    );
    let uri: http::Uri = args.url.parse().context("url")?;
    let host = uri.host().context("url host")?.to_string();
    let port = uri.port_u16().unwrap_or(443);
    let connect_addr = match &args.connect {
        Some(addr) => addr.parse().context("connect addr")?,
        None => format!("{host}:{port}").parse().context("resolve addr")?,
    };

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipVerify(provider)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(
        u32::try_from(args.concurrency.max(1))
            .unwrap_or(1024)
            .min(1024),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.max_idle_timeout(Some(Duration::from_secs(60).try_into()?));
    client_config.transport_config(Arc::new(transport));

    let connections = args.connections.clamp(1, args.concurrency.max(1));
    let mut endpoints = Vec::with_capacity(connections);
    let mut senders = Vec::with_capacity(connections);
    let mut drivers = Vec::with_capacity(connections);
    for _ in 0..connections {
        let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
        endpoint.set_default_client_config(client_config.clone());
        let connection = endpoint
            .connect(connect_addr, &host)?
            .await
            .context("quic connect")?;
        let (driver, send_request) = h3::client::new(h3_quinn::Connection::new(connection)).await?;
        drivers.push(tokio::spawn(async move {
            let mut driver = driver;
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        }));
        senders.push(send_request);
        endpoints.push(endpoint);
    }

    let per_worker = args.requests / args.concurrency as u64;
    let remainder = args.requests % args.concurrency as u64;
    let started = Instant::now();
    let mut tasks = Vec::with_capacity(args.concurrency);
    for worker in 0..args.concurrency {
        let mut sender = senders[worker % connections].clone();
        let url = uri.clone();
        let count = per_worker + u64::from((worker as u64) < remainder);
        tasks.push(tokio::spawn(async move {
            worker_loop(&mut sender, &url, count, args.expect_bytes, args.latency).await
        }));
    }
    let mut ok = 0u64;
    let mut errors = 0u64;
    let mut samples = Vec::new();
    for task in tasks {
        let (good, bad, timings) = task.await.context("worker join")?;
        ok += good;
        errors += bad;
        samples.push(timings);
    }
    let elapsed = started.elapsed();
    let total = ok + errors;
    let rps = total as f64 / elapsed.as_secs_f64();
    println!(
        "h3load: {} requests ({} ok, {} errors) in {:.3}s = {:.0} req/s, concurrency={}, connections={}",
        total,
        ok,
        errors,
        elapsed.as_secs_f64(),
        rps,
        args.concurrency,
        connections
    );
    drop(senders);
    if args.latency && ok > 0 {
        let mut timings: Vec<_> = samples.into_iter().flatten().collect();
        timings.sort_unstable();
        println!(
            "latency: p50={} us, p95={} us, p99={} us",
            percentile(&timings, 50),
            percentile(&timings, 95),
            percentile(&timings, 99)
        );
    }
    for driver in drivers {
        let _ = tokio::time::timeout(Duration::from_secs(2), driver).await;
    }
    for endpoint in endpoints {
        endpoint.close(0u32.into(), b"done");
    }
    if args.expect_bytes.is_some() {
        anyhow::ensure!(errors == 0, "{errors} failed or wrong-sized responses");
    }
    Ok(())
}

fn percentile(sorted: &[u64], percent: usize) -> u64 {
    sorted[(sorted.len() * percent).div_ceil(100) - 1]
}

async fn worker_loop(
    sender: &mut SendRequest<h3_quinn::OpenStreams, Bytes>,
    url: &http::Uri,
    count: u64,
    expect_bytes: Option<usize>,
    latency: bool,
) -> (u64, u64, Vec<u64>) {
    let mut ok = 0;
    let mut errors = 0;
    let mut timings = Vec::new();
    for _ in 0..count {
        let start = latency.then(Instant::now);
        let request = Request::builder()
            .method(http::Method::GET)
            .uri(url.clone())
            .header("user-agent", "h3load")
            .body(())
            .expect("request");
        let result = async {
            let mut stream = sender
                .send_request(request)
                .await
                .map_err(|err| err.to_string())?;
            stream.finish().await.map_err(|err| err.to_string())?;
            let response = stream
                .recv_response()
                .await
                .map_err(|err| err.to_string())?;
            let status = response.status();
            let mut size = 0usize;
            while let Some(data) = stream.recv_data().await.map_err(|err| err.to_string())? {
                use bytes::Buf;
                size += data.remaining();
            }
            if !status.is_success() {
                return Err(format!("status {status}"));
            }
            if expect_bytes.is_some_and(|expected| size != expected) {
                return Err(format!("unexpected body length {size}"));
            }
            Ok::<(), String>(())
        }
        .await;
        match result {
            Ok(()) => {
                ok += 1;
                if let Some(start) = start {
                    timings.push(start.elapsed().as_micros() as u64);
                }
            }
            Err(_) => errors += 1,
        }
    }
    (ok, errors, timings)
}

#[test]
fn nearest_rank_percentiles() {
    assert_eq!(percentile(&[123], 99), 123);
    assert_eq!(percentile(&[1, 2, 3, 4], 50), 2);
    assert_eq!(percentile(&(1..=100).collect::<Vec<_>>(), 99), 99);
}
