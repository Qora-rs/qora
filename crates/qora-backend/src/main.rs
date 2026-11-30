//! Minimal keep-alive benchmark backend.
//!
//! Written by hand to keep the comparison focused on the proxy: no framework,
//! no logging, one prebuilt response buffer per process.

use std::sync::Arc;

use anyhow::Context;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let addr = args.next().unwrap_or_else(|| "127.0.0.1:9000".to_string());
    let size: usize = args
        .next()
        .unwrap_or_else(|| "128".to_string())
        .parse()
        .context("body size")?;
    let body = vec![b'x'; size];
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {size}\r\nConnection: keep-alive\r\n\r\n"
    )
    .into_bytes();
    response.extend_from_slice(&body);
    let response: Arc<[u8]> = response.into();

    let listener = TcpListener::bind(&addr).await.context("bind")?;
    eprintln!("bench-backend listening on {addr} body={size}");
    loop {
        let (socket, _) = listener.accept().await?;
        socket.set_nodelay(true)?;
        let response = response.clone();
        tokio::spawn(async move {
            if let Err(err) = serve(socket, response).await {
                let _ = err;
            }
        });
    }
}

async fn serve(mut socket: TcpStream, response: Arc<[u8]>) -> std::io::Result<()> {
    let mut buffer = vec![0u8; 8192];
    loop {
        let mut used = 0;
        let header_end = loop {
            if used == buffer.len() {
                buffer.resize(buffer.len() * 2, 0);
            }
            let read = socket.read(&mut buffer[used..]).await?;
            if read == 0 {
                return Ok(());
            }
            used += read;
            if let Some(position) = find_header_end(&buffer[..used]) {
                break position;
            }
        };

        let content_length = content_length(&buffer[..header_end]);
        let mut remaining = content_length.saturating_sub(used - header_end - 4);
        while remaining > 0 {
            let limit = remaining.min(buffer.len());
            let read = socket.read(&mut buffer[..limit]).await?;
            if read == 0 {
                return Ok(());
            }
            remaining -= read;
        }

        socket.write_all(&response).await?;
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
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
