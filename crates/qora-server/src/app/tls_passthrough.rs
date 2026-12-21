//! SNI-based L4 passthrough in front of the Pingora TLS listener.
//!
//! Connections whose SNI belongs to an explicitly configured Qora host are
//! forwarded to the internal Pingora TLS listener, which terminates TLS as
//! usual. Unknown names are tunnelled byte-for-byte to a raw TCP upstream so
//! its own certificates and TLS settings stay untouched.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use log::debug;
use qora_core::config::{TlsPassthrough, UnknownSni};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout_at, Instant};

use crate::app::shared::SharedState;
use crate::metrics::Metrics;

const MAX_CLIENT_HELLO_BYTES: usize = 64 * 1024;
const TLS_UNRECOGNIZED_NAME_ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70];

#[derive(Debug, PartialEq, Eq)]
enum HelloOutcome {
    Sni(String),
    NoSni,
}

#[derive(Debug, PartialEq, Eq)]
enum ParseResult {
    NeedMore,
    Done(HelloOutcome),
}

pub async fn serve(
    listener: TcpListener,
    internal: SocketAddr,
    config: TlsPassthrough,
    state: Arc<SharedState>,
) {
    let timeout = Duration::from_millis(config.hello_timeout_ms.max(1));
    let local = listener.local_addr().ok();
    loop {
        let (mut client, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                log::warn!("tls passthrough accept failed: {err}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let config = config.clone();
        let state = state.clone();
        tokio::spawn(async move {
            let _ = client.set_nodelay(true);
            let (initial, outcome) = match read_hello(&mut client, timeout).await {
                Ok(value) => value,
                Err(err) => {
                    debug!("tls passthrough handshake from {peer}: {err}");
                    state.metrics.observe_tls_passthrough(2);
                    return;
                }
            };
            match outcome {
                HelloOutcome::Sni(host) if known_host(&state, &host) => {
                    state.metrics.observe_tls_passthrough(0);
                    let header = local
                        .map(|local| proxy_v1_header(peer, local))
                        .unwrap_or_default();
                    tunnel(
                        client,
                        &header,
                        &initial,
                        Target::Addr(internal),
                        &state.metrics,
                    )
                    .await;
                }
                HelloOutcome::Sni(host) => {
                    debug!("tls passthrough sni={host}");
                    passthrough_or_reject(client, &initial, &config, &state.metrics).await;
                }
                HelloOutcome::NoSni => {
                    passthrough_or_reject(client, &initial, &config, &state.metrics).await;
                }
            }
        });
    }
}

async fn passthrough_or_reject(
    mut client: TcpStream,
    initial: &[u8],
    config: &TlsPassthrough,
    metrics: &Metrics,
) {
    match config.unknown_sni {
        UnknownSni::Passthrough => {
            metrics.observe_tls_passthrough(1);
            tunnel(
                client,
                &[],
                initial,
                Target::HostPort(&config.upstream),
                metrics,
            )
            .await;
        }
        UnknownSni::Reject => {
            metrics.observe_tls_passthrough(2);
            let _ = client.write_all(&TLS_UNRECOGNIZED_NAME_ALERT).await;
            let _ = client.shutdown().await;
        }
    }
}

enum Target<'a> {
    Addr(SocketAddr),
    HostPort(&'a str),
}

async fn tunnel(
    mut client: TcpStream,
    prefix: &[u8],
    initial: &[u8],
    target: Target<'_>,
    metrics: &Metrics,
) {
    let upstream = match target {
        Target::Addr(addr) => TcpStream::connect(addr).await,
        // shortcut: upstream DNS is resolved per connection; cache it if DNS
        // latency becomes visible in benchmarks.
        Target::HostPort(host_port) => TcpStream::connect(host_port).await,
    };
    let mut upstream = match upstream {
        Ok(stream) => stream,
        Err(err) => {
            debug!("tls passthrough upstream connect failed: {err}");
            metrics.observe_tls_passthrough(3);
            return;
        }
    };
    let _ = upstream.set_nodelay(true);
    if !prefix.is_empty() {
        if let Err(err) = upstream.write_all(prefix).await {
            debug!("tls passthrough proxy header write failed: {err}");
            metrics.observe_tls_passthrough(3);
            return;
        }
    }
    if let Err(err) = upstream.write_all(initial).await {
        debug!("tls passthrough initial write failed: {err}");
        metrics.observe_tls_passthrough(3);
        return;
    }
    if let Err(err) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
        debug!("tls passthrough tunnel ended: {err}");
        metrics.observe_tls_passthrough(3);
    }
}

fn proxy_v1_header(peer: SocketAddr, local: SocketAddr) -> Vec<u8> {
    let (family, source, target) = match (peer.ip(), local.ip()) {
        (IpAddr::V4(source), IpAddr::V4(target)) => {
            ("TCP4", source.to_string(), target.to_string())
        }
        (IpAddr::V6(source), IpAddr::V6(target)) => {
            ("TCP6", source.to_string(), target.to_string())
        }
        (IpAddr::V4(source), IpAddr::V6(target)) => (
            "TCP6",
            source.to_ipv6_mapped().to_string(),
            target.to_string(),
        ),
        (IpAddr::V6(source), IpAddr::V4(target)) => (
            "TCP6",
            source.to_string(),
            target.to_ipv6_mapped().to_string(),
        ),
    };
    format!(
        "PROXY {family} {source} {target} {} {}\r\n",
        peer.port(),
        local.port()
    )
    .into_bytes()
}

/// `host` must already be lowercase without a port or trailing dot.
pub(crate) fn known_host(state: &SharedState, host: &str) -> bool {
    let router = state.router();
    if router.host_is_configured(host) {
        return true;
    }
    if state.certs.snapshot().resolve_name(host).is_some()
        || state.tls_challenges.snapshot().resolve_name(host).is_some()
    {
        return true;
    }
    let tls = &state.config.tls;
    host_listed(tls.acme.hosts.as_slice(), host)
        || host_listed(tls.self_signed.hosts.as_slice(), host)
        || tls
            .certs
            .iter()
            .any(|spec| host_listed(spec.hosts.as_slice(), host))
}

fn host_listed(hosts: &[String], host: &str) -> bool {
    hosts.iter().any(|entry| {
        let entry = entry.trim_end_matches('.').to_ascii_lowercase();
        match entry.strip_prefix("*.") {
            // Certificate wildcards match exactly one label.
            Some(suffix) => host.split_once('.').is_some_and(|(_, tail)| tail == suffix),
            None => host == entry,
        }
    })
}

async fn read_hello(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<(Vec<u8>, HelloOutcome), String> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    loop {
        match parse_client_hello(&buf).map_err(str::to_string)? {
            ParseResult::Done(outcome) => return Ok((buf, outcome)),
            ParseResult::NeedMore => {}
        }
        if buf.len() >= MAX_CLIENT_HELLO_BYTES {
            return Err("ClientHello exceeds limit".into());
        }
        let read = timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| "ClientHello timeout".to_string())?
            .map_err(|err| format!("read failed: {err}"))?;
        if read == 0 {
            return Err("connection closed before ClientHello".into());
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

fn parse_client_hello(buf: &[u8]) -> Result<ParseResult, &'static str> {
    let mut pos = 0;
    let mut handshake: Vec<u8> = Vec::new();
    while pos < buf.len() {
        if buf.len() - pos < 5 {
            return Ok(ParseResult::NeedMore);
        }
        if buf[pos] != 0x16 {
            return Err("not a TLS handshake record");
        }
        if buf[pos + 1] != 0x03 {
            return Err("unsupported TLS record version");
        }
        let record_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if record_len == 0 || record_len > 16_384 + 2_048 {
            return Err("invalid TLS record length");
        }
        if buf.len() - pos - 5 < record_len {
            return Ok(ParseResult::NeedMore);
        }
        handshake.extend_from_slice(&buf[pos + 5..pos + 5 + record_len]);
        pos += 5 + record_len;
        if handshake.len() >= 4 {
            if handshake[0] != 0x01 {
                return Err("not a TLS ClientHello");
            }
            let hello_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | handshake[3] as usize;
            if hello_len > MAX_CLIENT_HELLO_BYTES {
                return Err("ClientHello too large");
            }
            if handshake.len() >= 4 + hello_len {
                return parse_client_hello_body(&handshake[4..4 + hello_len])
                    .map(ParseResult::Done);
            }
        }
    }
    Ok(ParseResult::NeedMore)
}

fn parse_client_hello_body(body: &[u8]) -> Result<HelloOutcome, &'static str> {
    if body.len() < 34 {
        return Err("truncated ClientHello");
    }
    let mut pos = 34;
    pos = skip_vec8(body, pos, "session id")?;
    pos = skip_vec16(body, pos, "cipher suites")?;
    pos = skip_vec8(body, pos, "compression methods")?;
    if pos == body.len() {
        return Ok(HelloOutcome::NoSni);
    }
    if body.len() - pos < 2 {
        return Err("truncated extensions length");
    }
    let extensions_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let end = pos
        .checked_add(extensions_len)
        .filter(|end| *end <= body.len())
        .ok_or("truncated extensions")?;
    while pos < end {
        if end - pos < 4 {
            return Err("truncated extension header");
        }
        let extension_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if end - pos < len {
            return Err("truncated extension body");
        }
        if extension_type == 0 {
            return parse_sni_extension(&body[pos..pos + len]);
        }
        pos += len;
    }
    Ok(HelloOutcome::NoSni)
}

fn skip_vec8(body: &[u8], pos: usize, what: &'static str) -> Result<usize, &'static str> {
    if body.len() - pos < 1 {
        return Err(what);
    }
    let len = body[pos] as usize;
    let next = pos + 1 + len;
    if next > body.len() {
        return Err(what);
    }
    Ok(next)
}

fn skip_vec16(body: &[u8], pos: usize, what: &'static str) -> Result<usize, &'static str> {
    if body.len() - pos < 2 {
        return Err(what);
    }
    let len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    let next = pos + 2 + len;
    if next > body.len() {
        return Err(what);
    }
    Ok(next)
}

fn parse_sni_extension(data: &[u8]) -> Result<HelloOutcome, &'static str> {
    if data.len() < 2 {
        return Err("truncated SNI extension");
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if list_len == 0 || list_len > data.len() - 2 {
        return Err("invalid SNI list length");
    }
    let end = 2 + list_len;
    let mut pos = 2;
    while pos < end {
        if end - pos < 3 {
            return Err("truncated SNI entry");
        }
        let name_type = data[pos];
        let len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
        pos += 3;
        if end - pos < len {
            return Err("truncated SNI name");
        }
        if name_type == 0 {
            return validate_sni_name(&data[pos..pos + len]).map(HelloOutcome::Sni);
        }
        pos += len;
    }
    Ok(HelloOutcome::NoSni)
}

fn validate_sni_name(name: &[u8]) -> Result<String, &'static str> {
    let name = std::str::from_utf8(name).map_err(|_| "SNI is not ASCII")?;
    let name = name.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return Err("invalid SNI length");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
    {
        return Err("invalid SNI character");
    }
    if name
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63)
    {
        return Err("invalid SNI label");
    }
    Ok(name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello_bytes(sni: Option<&str>) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0); // session id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        if let Some(name) = sni {
            let mut sni_data = Vec::new();
            sni_data.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
            sni_data.push(0);
            sni_data.extend_from_slice(&(name.len() as u16).to_be_bytes());
            sni_data.extend_from_slice(name.as_bytes());
            let mut extensions = Vec::new();
            extensions.extend_from_slice(&0u16.to_be_bytes());
            extensions.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&sni_data);
            body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
            body.extend_from_slice(&extensions);
        }
        let mut handshake = vec![0x01];
        let len = body.len();
        handshake.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn parses_sni_and_normalizes() {
        let bytes = client_hello_bytes(Some("App.Example.COM."));
        assert_eq!(
            parse_client_hello(&bytes).unwrap(),
            ParseResult::Done(HelloOutcome::Sni("app.example.com".into()))
        );
    }

    #[test]
    fn missing_sni_is_no_sni() {
        let bytes = client_hello_bytes(None);
        assert_eq!(
            parse_client_hello(&bytes).unwrap(),
            ParseResult::Done(HelloOutcome::NoSni)
        );
    }

    #[test]
    fn partial_input_needs_more() {
        let bytes = client_hello_bytes(Some("app.example.com"));
        for cut in [0, 1, 4, 5, 10, bytes.len() - 1] {
            assert_eq!(
                parse_client_hello(&bytes[..cut]).unwrap(),
                ParseResult::NeedMore,
                "cut={cut}"
            );
        }
    }

    #[test]
    fn handshake_split_across_records() {
        let bytes = client_hello_bytes(Some("split.example.com"));
        let payload = &bytes[5..];
        let split = 9;
        let mut joined = Vec::new();
        joined.extend_from_slice(&[0x16, 0x03, 0x01]);
        joined.extend_from_slice(&(split as u16).to_be_bytes());
        joined.extend_from_slice(&payload[..split]);
        joined.extend_from_slice(&[0x16, 0x03, 0x01]);
        joined.extend_from_slice(&((payload.len() - split) as u16).to_be_bytes());
        joined.extend_from_slice(&payload[split..]);
        assert_eq!(
            parse_client_hello(&joined).unwrap(),
            ParseResult::Done(HelloOutcome::Sni("split.example.com".into()))
        );
    }

    #[test]
    fn rejects_non_tls_and_malformed() {
        assert!(parse_client_hello(b"GET / HTTP/1.1\r\n\r\n").is_err());
        let mut bad = client_hello_bytes(Some("app.example.com"));
        bad[0] = 0x17;
        assert!(parse_client_hello(&bad).is_err());
        let mut bad_len = client_hello_bytes(Some("app.example.com"));
        let last = bad_len.len();
        bad_len[last - 1] = 0xff;
        // A corrupted name byte is rejected by name validation.
        assert!(parse_client_hello(&bad_len).is_err());
    }

    #[test]
    fn validates_sni_names() {
        assert!(validate_sni_name(b"app.example.com").is_ok());
        assert!(validate_sni_name(b"").is_err());
        assert!(validate_sni_name(b"bad host").is_err());
        assert!(validate_sni_name(b"a..b").is_err());
        assert!(validate_sni_name(&[b'a'; 64]).is_err());
        assert!(validate_sni_name(&[b'a'; 254]).is_err());
    }

    #[test]
    fn host_list_wildcards_match_one_label() {
        let hosts = vec!["*.roskvartal.ru".to_string(), "exact.test".to_string()];
        assert!(host_listed(&hosts, "dispatch.roskvartal.ru"));
        assert!(!host_listed(&hosts, "a.b.roskvartal.ru"));
        assert!(!host_listed(&hosts, "roskvartal.ru"));
        assert!(host_listed(&hosts, "exact.test"));
        assert!(!host_listed(&hosts, "other.test"));
    }
}
