//! HTTPS HTTP/1.1 load generator for TLS and SNI passthrough benchmarks.
//!
//! Keeps one TLS connection per worker by default; `--fresh` negotiates a new
//! TCP+TLS connection for every request to measure handshake throughput.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Context;
use clap::Parser;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

#[derive(Parser, Debug)]
struct Args {
    /// Absolute https URL, e.g. https://known.test:8443/
    url: String,
    /// Connect to this address instead of resolving the URL host.
    #[arg(long)]
    connect: Option<String>,
    /// Override TLS SNI and Host header name.
    #[arg(long)]
    sni: Option<String>,
    #[arg(short = 'n', long, default_value_t = 20_000)]
    requests: u64,
    #[arg(short = 'c', long, default_value_t = 32)]
    concurrency: usize,
    /// Establish a new TCP+TLS connection for every request.
    #[arg(long)]
    fresh: bool,
    /// Extra requests per worker before timing starts.
    #[arg(long, default_value_t = 0)]
    warmup: u64,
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
    let uri: http::Uri = args.url.parse().context("url")?;
    let host_from_url = uri.host().context("url host")?.to_string();
    let sni = args.sni.clone().unwrap_or_else(|| host_from_url.clone());
    let port = uri.port_u16().unwrap_or(443);
    let authority = if args.sni.is_some() {
        if port == 443 {
            sni.clone()
        } else {
            format!("{sni}:{port}")
        }
    } else {
        uri.authority()
            .map(|authority| authority.as_str().to_string())
            .context("url authority")?
    };
    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();
    let connect = match &args.connect {
        Some(addr) => addr.clone(),
        None => format!("{host_from_url}:{port}"),
    };
    let addr = resolve(&connect).await?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipVerify(provider)))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: tlsload\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
    )
    .into_bytes();
    let request: Arc<[u8]> = request.into();

    let workers = args.concurrency.max(1);
    let per_worker = args.requests / workers as u64;
    let remainder = args.requests % workers as u64;
    let started = Instant::now();
    let mut tasks = Vec::with_capacity(workers);
    for worker in 0..workers {
        let count = per_worker + u64::from((worker as u64) < remainder);
        let connector = connector.clone();
        let sni = sni.clone();
        let request = request.clone();
        tasks.push(tokio::spawn(async move {
            run_worker(
                addr,
                sni,
                request,
                connector,
                count,
                args.fresh,
                args.warmup,
            )
            .await
        }));
    }
    let mut ok = 0u64;
    let mut errors = 0u64;
    let mut latencies = Vec::new();
    let mut first_error: Option<String> = None;
    for task in tasks {
        let result = task.await.context("worker join")?;
        ok += result.0;
        errors += result.1;
        latencies.extend(result.2);
        if first_error.is_none() {
            first_error = result.3;
        }
    }
    let elapsed = started.elapsed();
    let total = ok + errors;
    let rps = total as f64 / elapsed.as_secs_f64();
    latencies.sort_unstable();
    let p50 = latencies
        .get(latencies.len() * 50 / 100)
        .copied()
        .unwrap_or(0);
    let p99 = latencies
        .get((latencies.len() * 99 / 100).min(latencies.len().saturating_sub(1)))
        .copied()
        .unwrap_or(0);
    let mean = if latencies.is_empty() {
        0
    } else {
        latencies.iter().sum::<u64>() / latencies.len() as u64
    };
    println!(
        "tlsload: {total} requests ({ok} ok, {errors} err) in {:.3}s = {rps:.0} req/s, mean={mean}us p50={p50}us p99={p99}us, concurrency={workers}, fresh={}",
        elapsed.as_secs_f64(),
        args.fresh
    );
    if let Some(error) = first_error {
        eprintln!("tlsload: first error: {error}");
    }
    Ok(())
}

async fn resolve(connect: &str) -> anyhow::Result<SocketAddr> {
    if let Ok(addr) = connect.parse() {
        return Ok(addr);
    }
    tokio::net::lookup_host(connect)
        .await
        .context("resolve connect address")?
        .next()
        .context("connect address resolved to nothing")
}

type Stats = (u64, u64, Vec<u64>, Option<String>);

async fn run_worker(
    addr: SocketAddr,
    sni: String,
    request: Arc<[u8]>,
    connector: TlsConnector,
    count: u64,
    fresh: bool,
    warmup: u64,
) -> Stats {
    let mut ok = 0u64;
    let mut errors = 0u64;
    let mut latencies = Vec::with_capacity(count as usize);
    let mut first_error = None;
    if fresh {
        for _ in 0..warmup {
            let _ = one_fresh(addr, &sni, &request, &connector).await;
        }
        for _ in 0..count {
            let started = Instant::now();
            match one_fresh(addr, &sni, &request, &connector).await {
                Ok(()) => {
                    ok += 1;
                    latencies.push(started.elapsed().as_micros() as u64);
                }
                Err(err) => {
                    errors += 1;
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }
        return (ok, errors, latencies, first_error);
    }
    let mut stream = match open(addr, &sni, &connector).await {
        Ok(stream) => stream,
        Err(err) => return (0, count, Vec::new(), Some(err)),
    };
    let mut pending = Vec::with_capacity(1024);
    for _ in 0..warmup {
        if let Err(err) = exchange(&mut stream, &request, &mut pending).await {
            return (0, count, Vec::new(), Some(err));
        }
    }
    for _ in 0..count {
        let started = Instant::now();
        match exchange(&mut stream, &request, &mut pending).await {
            Ok(()) => {
                ok += 1;
                latencies.push(started.elapsed().as_micros() as u64);
            }
            Err(err) => {
                errors += 1;
                if first_error.is_none() {
                    first_error = Some(err);
                }
                match open(addr, &sni, &connector).await {
                    Ok(new_stream) => {
                        stream = new_stream;
                        pending.clear();
                    }
                    Err(open_err) => {
                        first_error = Some(open_err);
                        break;
                    }
                }
            }
        }
    }
    (ok, errors, latencies, first_error)
}

async fn one_fresh(
    addr: SocketAddr,
    sni: &str,
    request: &[u8],
    connector: &TlsConnector,
) -> Result<(), String> {
    let mut stream = open(addr, sni, connector).await?;
    let mut pending = Vec::with_capacity(1024);
    exchange(&mut stream, request, &mut pending).await
}

async fn open(
    addr: SocketAddr,
    sni: &str,
    connector: &TlsConnector,
) -> Result<TlsStream<TcpStream>, String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|err| format!("tcp connect: {err}"))?;
    let _ = tcp.set_nodelay(true);
    let name = ServerName::try_from(sni.to_string()).map_err(|err| format!("sni: {err}"))?;
    connector
        .connect(name, tcp)
        .await
        .map_err(|err| format!("tls handshake: {err}"))
}

async fn exchange<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    request: &[u8],
    pending: &mut Vec<u8>,
) -> Result<(), String> {
    stream
        .write_all(request)
        .await
        .map_err(|err| format!("write: {err}"))?;
    let mut header_end = None;
    loop {
        if header_end.is_none() {
            header_end = pending.windows(4).position(|window| window == b"\r\n\r\n");
        }
        if let Some(end) = header_end {
            let status = status_code(&pending[..end]);
            let mut total = end + 4;
            if status != 204 && status != 304 {
                total += content_length(&pending[..end]);
            }
            if pending.len() >= total {
                pending.drain(..total);
                return if status == 200 {
                    Ok(())
                } else {
                    Err(format!("status {status}"))
                };
            }
        }
        let mut chunk = [0u8; 4096];
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|err| format!("read: {err}"))?;
        if read == 0 {
            return Err("connection closed".into());
        }
        pending.extend_from_slice(&chunk[..read]);
    }
}

fn status_code(headers: &[u8]) -> u16 {
    let line_end = headers
        .windows(2)
        .position(|window| window == b"\r\n")
        .unwrap_or(headers.len());
    let line = String::from_utf8_lossy(&headers[..line_end]);
    line.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

fn content_length(headers: &[u8]) -> usize {
    let text = String::from_utf8_lossy(headers);
    for line in text.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                return value.trim().parse().unwrap_or(0);
            }
        }
    }
    0
}
