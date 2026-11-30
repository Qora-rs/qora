use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::time::Duration;

use async_trait::async_trait;
use pingora::listeners::PreTlsProcess;
use pingora::protocols::l4::socket::SocketAddr as PingoraAddr;
use pingora::protocols::l4::stream::Stream;
use pingora::protocols::raw_connect::ProxyDigest;
use pingora::protocols::GetProxyDigest;
use pingora::proxy::Session;
use tokio::io::AsyncReadExt;

pub struct ProxyProtocol(pub BTreeMap<SocketAddr, Vec<ipnet::IpNet>>);

#[async_trait]
impl PreTlsProcess for ProxyProtocol {
    async fn process(&self, stream: &mut Stream) -> pingora::Result<()> {
        let fd = stream.as_raw_fd();
        let Some(local) =
            PingoraAddr::from_raw_fd(fd, false).and_then(|address| address.as_inet().copied())
        else {
            return Ok(());
        };
        let trusted = self.0.get(&local).or_else(|| {
            self.0.iter().find_map(|(bind, proxies)| {
                (bind.port() == local.port()
                    && bind.is_ipv4() == local.is_ipv4()
                    && bind.ip().is_unspecified())
                .then_some(proxies)
            })
        });
        let Some(trusted) = trusted else {
            return Ok(());
        };
        let Some(peer) =
            PingoraAddr::from_raw_fd(fd, true).and_then(|address| address.as_inet().copied())
        else {
            return Err(pingora::Error::explain(
                pingora::ErrorType::ReadError,
                "unavailable PROXY protocol transport peer",
            ));
        };
        if !trusted
            .iter()
            .any(|network| network.contains(&peer.ip().to_canonical()))
        {
            return Err(pingora::Error::explain(
                pingora::ErrorType::ReadError,
                "untrusted PROXY protocol transport peer",
            ));
        }
        let read = tokio::time::timeout(Duration::from_secs(3), read_header(stream))
            .await
            .map_err(|err| {
                pingora::Error::because(pingora::ErrorType::ReadTimedout, "PROXY protocol", err)
            })?
            .map_err(|err| {
                pingora::Error::because(pingora::ErrorType::ReadError, "PROXY protocol", err)
            })?;
        let address = read.ok_or_else(|| {
            pingora::Error::explain(
                pingora::ErrorType::ReadError,
                "PROXY protocol did not provide a client address",
            )
        })?;
        let placeholder = pingora::http::ResponseHeader::build(200, None)?;
        stream.set_proxy_digest(ProxyDigest::new(
            Box::new(placeholder),
            Some(Box::new(address)),
        ));
        Ok(())
    }
}

pub fn client_address(session: &Session) -> Option<SocketAddr> {
    session
        .digest()?
        .proxy_digest
        .as_ref()?
        .user_data
        .as_ref()?
        .downcast_ref::<SocketAddr>()
        .copied()
}

async fn read_header(stream: &mut Stream) -> io::Result<Option<SocketAddr>> {
    let first = stream.read_u8().await?;
    match first {
        b'P' => read_v1(stream).await,
        b'\r' => read_v2(stream).await,
        _ => Err(invalid()),
    }
}

async fn read_v1(stream: &mut Stream) -> io::Result<Option<SocketAddr>> {
    let mut line = [0; 108];
    line[0] = b'P';
    for index in 1..line.len() {
        line[index] = stream.read_u8().await?;
        if line[index] != b'\n' {
            continue;
        }
        let header = std::str::from_utf8(&line[..=index])
            .map_err(|_| invalid())?
            .strip_prefix("PROXY ")
            .and_then(|line| line.strip_suffix("\r\n"))
            .ok_or_else(invalid)?;
        let mut fields = header.split(' ');
        let family = fields.next().ok_or_else(invalid)?;
        if family == "UNKNOWN" {
            return Ok(None);
        }
        let source: IpAddr = next_field(&mut fields)?;
        let target: IpAddr = next_field(&mut fields)?;
        let port = next_field(&mut fields)?;
        let _: u16 = next_field(&mut fields)?;
        let family_ok = match (family, source, target) {
            ("TCP4", IpAddr::V4(_), IpAddr::V4(_)) | ("TCP6", IpAddr::V6(_), IpAddr::V6(_)) => true,
            _ => false,
        };
        if !family_ok || fields.next().is_some() {
            return Err(invalid());
        }
        return Ok(Some(SocketAddr::new(source, port)));
    }
    Err(invalid())
}

fn next_field<T: std::str::FromStr>(fields: &mut std::str::Split<'_, char>) -> io::Result<T> {
    fields
        .next()
        .and_then(|field| field.parse().ok())
        .ok_or_else(invalid)
}

async fn read_v2(stream: &mut Stream) -> io::Result<Option<SocketAddr>> {
    let mut header = [0; 16];
    header[0] = b'\r';
    stream.read_exact(&mut header[1..]).await?;
    if &header[..12] != b"\r\n\r\n\0\r\nQUIT\n" || header[12] >> 4 != 2 {
        return Err(invalid());
    }
    let length = usize::from(u16::from_be_bytes([header[14], header[15]]));
    if length > 4096 {
        return Err(invalid());
    }
    let mut buffer = vec![0; length];
    stream.read_exact(&mut buffer).await?;
    match (header[12] & 0x0f, header[13], &buffer[..]) {
        (0, _, _) | (1, 0, _) => Ok(None),
        (1, 0x11, [a, b, c, d, _, _, _, _, high, low, _, _, ..]) => Ok(Some(SocketAddr::new(
            Ipv4Addr::new(*a, *b, *c, *d).into(),
            u16::from_be_bytes([*high, *low]),
        ))),
        (1, 0x21, data) if data.len() >= 36 => {
            let octets: [u8; 16] = data[..16].try_into().expect("16-byte IPv6 address");
            Ok(Some(SocketAddr::new(
                Ipv6Addr::from(octets).into(),
                u16::from_be_bytes([data[32], data[33]]),
            )))
        }
        _ => Err(invalid()),
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid PROXY protocol header")
}
