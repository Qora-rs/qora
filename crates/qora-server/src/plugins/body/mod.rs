//! Only routes with explicit body capabilities enter this adapter. Both
//! downstream transports use the same pooled Hyper clients and framing rules.
use crate::{h3_proxy::H3Shared, policy::request_policy};
use anyhow::ensure;
use bytes::{Bytes, BytesMut};
use http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode, Version};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody};
use qora_core::{middleware::v1::*, request::Protocol, route::CompiledRoute};
use tokio::{sync::mpsc, time::timeout};

mod downstream;
pub use downstream::Io;

fn clean(headers: &mut HeaderMap, changes: bool) {
    if let Some(value) = headers
        .get(header::CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    {
        for key in value.split(',') {
            headers.remove(key.trim());
        }
    }
    for key in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "trailer",
        "te",
        "expect",
        "proxy-authenticate",
        "proxy-authorization",
        "alt-svc",
    ] {
        headers.remove(key);
    }
    if changes {
        for key in [
            "content-length",
            "etag",
            "digest",
            "content-digest",
            "content-md5",
            "accept-ranges",
            "last-modified",
        ] {
            headers.remove(key);
        }
    }
}

async fn upload(
    io: &mut Io<'_>,
    route: &CompiledRoute,
    ctx: &mut Context,
    tx: mpsc::Sender<Bytes>,
) -> anyhow::Result<()> {
    let plan = &route.plan.request;
    loop {
        let Some(mut bytes) = io.read().await? else {
            break;
        };
        while !bytes.is_empty() {
            let size = if plan.mode == BodyMode::Stream {
                plan.limit.min(32768)
            } else {
                bytes.len()
            };
            let mut chunk = bytes.split_to(bytes.len().min(size));
            if plan.mode == BodyMode::Stream {
                chunk = ctx.filter_body(route, true, chunk, false).await?;
            }
            if !chunk.is_empty() {
                tx.send(chunk).await?;
            }
        }
    }
    if plan.mode == BodyMode::Stream {
        let tail = ctx.filter_body(route, true, Bytes::new(), true).await?;
        if !tail.is_empty() {
            tx.send(tail).await?;
        }
    }
    Ok(())
}

pub async fn forward(
    io: &mut Io<'_>,
    clients: &H3Shared,
    route: &CompiledRoute,
    request: Request<()>,
    ctx: &mut Context,
    origin: Option<&HeaderValue>,
    protocol: Protocol,
) -> anyhow::Result<u16> {
    let mut committed = false;
    let mut failure = StatusCode::BAD_GATEWAY;
    let result = async {
        let (mut parts, ()) = request.into_parts();
        let req = &route.plan.request;
        let res = &route.plan.response;
        let head = parts.method == Method::HEAD;
        // Bound memory independently of the number of open client streams.
        static BUFFERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(64);
        failure = StatusCode::SERVICE_UNAVAILABLE;
        let _slot = if req.mode == BodyMode::Buffered || res.mode == BodyMode::Buffered {
            Some(BUFFERS.try_acquire()?)
        } else {
            None
        };
        if req.mode == BodyMode::Buffered
            && parts
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .is_some_and(|len| len > req.limit as u64)
        {
            failure = StatusCode::PAYLOAD_TOO_LARGE;
            anyhow::bail!("request too large");
        }
        failure = StatusCode::UNSUPPORTED_MEDIA_TYPE;
        ensure!(
            parts.method != Method::CONNECT && !parts.headers.contains_key(header::UPGRADE),
            "body filters do not support tunnels"
        );
        if req.mode != BodyMode::None {
            ensure!(
                !parts.headers.contains_key(header::CONTENT_ENCODING)
                    && !parts.headers.contains_key(header::CONTENT_RANGE),
                "encoded request"
            );
        }
        if res.mode != BodyMode::None {
            parts.headers.insert(
                header::ACCEPT_ENCODING,
                HeaderValue::from_static("identity"),
            );
        }
        failure = StatusCode::SERVICE_UNAVAILABLE;
        let (index, endpoint) = request_policy::sticky_id(route, &parts.headers)
            .and_then(|id| route.upstream.sticky_endpoint(id))
            .or_else(|| route.upstream.next_endpoint())
            .ok_or_else(|| anyhow::anyhow!("no healthy endpoint"))?;
        let cookie = request_policy::sticky_response(route, index, &parts.headers);
        failure = StatusCode::BAD_GATEWAY;
        let tls = route.upstream.tls_options();
        let h2 =
            route.upstream.scheme() == "h2c" || tls.and_then(|t| t.alpn.as_deref()) == Some("h2");
        parts.version = if h2 {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        };
        let mut uri = parts.uri.into_parts();
        uri.authority = Some(endpoint.uri_authority.clone());
        uri.scheme = Some(if route.upstream.is_tls() {
            http::uri::Scheme::HTTPS
        } else {
            http::uri::Scheme::HTTP
        });
        parts.uri = http::Uri::from_parts(uri)?;
        clean(&mut parts.headers, req.mode != BodyMode::None);
        if !route.pass_host_header {
            parts
                .headers
                .insert(header::HOST, HeaderValue::from_str(&endpoint.authority)?);
        }
        let mut sender = None;
        let body = if req.mode == BodyMode::None && io.is_empty() {
            http_body_util::Empty::<Bytes>::new()
                .map_err(|never| match never {})
                .boxed_unsync()
        } else if req.mode == BodyMode::Buffered {
            let mut buf = BytesMut::new();
            while let Some(data) = io.read().await? {
                if data.len() > req.limit - buf.len() {
                    failure = StatusCode::PAYLOAD_TOO_LARGE;
                    anyhow::bail!("request too large");
                }
                buf.extend_from_slice(&data);
            }
            let bytes = ctx.filter_body(route, true, buf.freeze(), true).await?;
            parts
                .headers
                .insert(header::CONTENT_LENGTH, bytes.len().into());
            Full::new(bytes)
                .map_err(|never| match never {})
                .boxed_unsync()
        } else {
            let (tx, rx) = mpsc::channel::<Bytes>(2);
            sender = Some(tx);
            let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                let data = rx.recv().await?;
                Some((Ok::<_, crate::h3_proxy::BoxError>(Frame::data(data)), rx))
            });
            if !h2 && !parts.headers.contains_key(header::CONTENT_LENGTH) {
                parts.headers.insert(
                    header::TRANSFER_ENCODING,
                    HeaderValue::from_static("chunked"),
                );
            }
            StreamBody::new(stream).boxed_unsync()
        };
        let request = Request::from_parts(parts, body);
        let start = std::time::Instant::now();
        let dispatch = if let Some(tls) = tls {
            clients.tls_client(&route.id, tls)?.request(request)
        } else if h2 {
            clients.h2c_client.request(request)
        } else {
            clients.client.request(request)
        };
        tokio::pin!(dispatch);
        let response = if let Some(tx) = sender {
            tokio::select! {
                result = upload(io, route, ctx, tx) => {
                    result?;
                    dispatch.await?
                },
                response = &mut dispatch => response?,
            }
        } else {
            dispatch.await?
        };
        route.upstream.observe_latency(index, start);
        let (mut parts, mut body) = response.into_parts();
        let empty = head || matches!(parts.status.as_u16(), 204 | 205 | 304);
        if !empty && res.mode != BodyMode::None {
            ensure!(
                !parts.headers.contains_key(header::CONTENT_ENCODING)
                    && !parts.headers.contains_key(header::CONTENT_RANGE),
                "encoded response"
            );
        }
        clean(&mut parts.headers, !empty && res.mode != BodyMode::None);
        ctx.dispatch_response(
            route,
            &mut ResponseView {
                status: &mut parts.status,
                headers: &mut parts.headers,
                origin,
                protocol,
            },
        )
        .await?;
        if let Some(value) = cookie {
            parts.headers.append(header::SET_COOKIE, value);
        }
        if let Some(value) = &clients.state.alt_svc {
            parts.headers.insert("alt-svc", value.clone());
        }
        let status = parts.status;
        let buffered = if !empty && res.mode == BodyMode::Buffered {
            let mut buf = BytesMut::new();
            while let Some(frame) = body.frame().await {
                if let Ok(data) = frame?.into_data() {
                    ensure!(data.len() <= res.limit - buf.len(), "response too large");
                    buf.extend_from_slice(&data);
                }
            }
            let data = ctx.filter_body(route, false, buf.freeze(), true).await?;
            parts
                .headers
                .insert(header::CONTENT_LENGTH, data.len().into());
            Some(data)
        } else {
            None
        };
        committed = true;
        io.head(status, parts.headers, empty).await?;
        if let Some(bytes) = buffered {
            io.write(bytes, true).await?;
        } else if !empty {
            while let Some(frame) = body.frame().await {
                if let Ok(mut data) = frame?.into_data() {
                    if res.mode == BodyMode::Stream {
                        while !data.is_empty() {
                            let chunk = data.split_to(data.len().min(res.limit.min(32768)));
                            let output = ctx.filter_body(route, false, chunk, false).await?;
                            if !output.is_empty() {
                                io.write(output, false).await?;
                            }
                        }
                    } else {
                        io.write(data, false).await?;
                    }
                }
            }
            let tail = ctx.filter_body(route, false, Bytes::new(), true).await?;
            io.write(tail, true).await?;
        }
        Ok::<_, anyhow::Error>(status.as_u16())
    };
    match timeout(route.timeout, result).await {
        Ok(Ok(status)) => return Ok(status),
        Ok(Err(e)) if committed => return Err(e),
        Err(e) if committed => return Err(e.into()),
        Err(_) => failure = StatusCode::GATEWAY_TIMEOUT,
        Ok(Err(e)) => log::debug!("body middleware: {e}"),
    }
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    io.head(failure, headers, true).await?;
    Ok(failure.as_u16())
}
