//! QUIC connection and HTTP/3 stream dispatching.

use std::sync::Arc;

use h3::server::RequestStream;
use log::{debug, warn};

use super::forward;
use super::H3Shared;

pub async fn accept_loop(endpoint: quinn::Endpoint, shared: Arc<H3Shared>) -> anyhow::Result<()> {
    let local = endpoint.local_addr()?;
    while let Some(incoming) = endpoint.accept().await {
        let shared = shared.clone();
        tokio::spawn(async move {
            let remote = incoming.remote_address();
            let connection = match incoming.await {
                Ok(connection) => connection,
                Err(err) => {
                    debug!("quic handshake from {remote} failed: {err}");
                    return;
                }
            };
            if let Err(err) = serve_connection(connection, remote, local, shared).await {
                debug!("quic connection from {remote} ended: {err}");
            }
        });
    }
    Ok(())
}

async fn serve_connection(
    connection: quinn::Connection,
    remote: std::net::SocketAddr,
    local: std::net::SocketAddr,
    shared: Arc<H3Shared>,
) -> anyhow::Result<()> {
    let h3_connection = h3_quinn::Connection::new(connection);
    let mut connection = h3::server::Connection::new(h3_connection).await?;
    let runtime = &shared.state.config.runtime;
    let forwarding = runtime.forwarded.then(|| forward::Forwarding {
        trusted: runtime
            .trusted_proxies
            .iter()
            .any(|net| net.contains(&remote.ip())),
        address: http::HeaderValue::from_str(&remote.ip().to_string())
            .expect("an IP address is visible ASCII"),
    });
    loop {
        match connection.accept().await {
            Ok(Some(resolver)) => {
                let shared = shared.clone();
                let forwarding = forwarding.clone();
                tokio::spawn(async move {
                    let (request, stream) = match resolver.resolve_request().await {
                        Ok(parts) => parts,
                        Err(err) => {
                            debug!("h3 request error from {remote}: {err}");
                            return;
                        }
                    };
                    if let Err(err) =
                        forward::handle(request, stream, remote, local, shared, forwarding).await
                    {
                        debug!("h3 stream error from {remote}: {err}");
                    }
                });
            }
            Ok(None) => break,
            Err(err) => {
                warn!("h3 connection error from {remote}: {err}");
                break;
            }
        }
    }
    Ok(())
}

pub type H3Stream = RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>;
