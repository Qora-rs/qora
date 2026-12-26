use bytes::{Buf, Bytes};
use http::{header, HeaderMap, HeaderValue, Response, StatusCode};

pub enum Io<'a> {
    Tcp(&'a mut pingora::proxy::Session),
    Quic(
        &'a mut h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
        h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
    ),
}

impl Io<'_> {
    pub(super) fn is_empty(&mut self) -> bool {
        match self {
            Self::Tcp(s) => s.is_body_empty(),
            Self::Quic(..) => false,
        }
    }

    pub(super) async fn read(&mut self) -> anyhow::Result<Option<Bytes>> {
        Ok(match self {
            Self::Tcp(s) => s.read_request_body().await?,
            Self::Quic(_, s) => s
                .recv_data()
                .await?
                .map(|mut b| b.copy_to_bytes(b.remaining())),
        })
    }

    pub(super) async fn head(
        &mut self,
        status: StatusCode,
        mut headers: HeaderMap,
        empty: bool,
    ) -> anyhow::Result<()> {
        match self {
            Self::Tcp(s) => {
                if !s.is_http2() && !empty && !headers.contains_key(header::CONTENT_LENGTH) {
                    headers.insert(
                        header::TRANSFER_ENCODING,
                        HeaderValue::from_static("chunked"),
                    );
                }
                let mut h =
                    pingora::http::ResponseHeader::build(status.as_u16(), Some(headers.len()))?;
                for (key, value) in &headers {
                    h.append_header(key.clone(), value.clone())?;
                }
                s.write_response_header(Box::new(h), empty).await?;
            }
            Self::Quic(s, _) => {
                let mut response = Response::new(());
                *response.status_mut() = status;
                *response.headers_mut() = headers;
                s.send_response(response).await?;
                if empty {
                    s.finish().await?;
                }
            }
        }
        Ok(())
    }

    pub(super) async fn write(&mut self, bytes: Bytes, end: bool) -> anyhow::Result<()> {
        match self {
            Self::Tcp(s) => s.write_response_body(Some(bytes), end).await?,
            Self::Quic(s, _) => {
                if !bytes.is_empty() {
                    s.send_data(bytes).await?;
                }
                if end {
                    s.finish().await?;
                }
            }
        }
        Ok(())
    }
}
