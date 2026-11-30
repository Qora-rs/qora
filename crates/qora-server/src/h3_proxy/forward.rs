//! HTTP/3 request forwarding.

use std::sync::Arc;

use bytes::{Buf, Bytes};
use futures_util::stream;
use qora_core::request::{Decision, ImmediateResponse, Protocol, RequestView, ResponseView};
use http::{header, HeaderMap, HeaderValue, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, StreamBody};
use log::warn;

use super::server::H3Stream;
use super::{BoxError, H3Shared};

type H3Send = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type H3Recv = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;

pub async fn handle(
    request: Request<()>,
    stream: H3Stream,
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
    shared: Arc<H3Shared>,
) -> anyhow::Result<()> {
    let (mut send, recv) = stream.split();
    let mut hit = RequestMetrics {
        metrics: &shared.state.metrics,
        status: 0,
        start: std::time::Instant::now(),
        circuit: None,
        upstream_success: None,
    };

    let route = {
        let host = request
            .headers()
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .or_else(|| request.uri().authority().map(|authority| authority.host()));
        let entry = qora_core::route::EntryPoint::Quic;
        shared.state.router().resolve_request(
            host,
            request.uri(),
            request.method(),
            request.headers(),
            entry,
            shared.state.listener_name(entry, local),
        )
    };
    let Some(route) = route else {
        shared
            .state
            .metrics
            .no_route
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        hit.status = 404;
        return send_plain(&mut send, StatusCode::NOT_FOUND, "no route\n").await;
    };

    let method = route.compression.as_ref().map(|_| request.method().clone());
    let mut compression = route.compression.as_ref().and_then(|policy| {
        crate::compression::build_ctx(
            policy,
            request.headers().get(header::ACCEPT_ENCODING),
            method.as_ref()?,
        )
    });

    let cacheable = route.access.is_none()
        && crate::browser_cache::request_cacheable(request.method(), request.headers());
    let (mut parts, ()) = request.into_parts();
    let origin = parts.headers.get(header::ORIGIN).cloned();

    if let Some(policy) = &route.access {
        let auth = match crate::access::authorize(
            policy,
            peer.ip(),
            &parts.method,
            &parts.uri,
            &parts.headers,
            true,
        )
        .await
        {
            Ok(auth) => auth,
            Err(response) => {
                hit.status = response.status.as_u16();
                return send_immediate(&mut send, response).await;
            }
        };
        if auth.remove_credentials {
            parts.headers.remove(header::AUTHORIZATION);
        }
        for (name, value) in auth.replacements {
            parts.headers.remove(&name);
            if let Some(value) = value {
                parts.headers.insert(name, value);
            }
        }
    }

    if !route.middlewares.is_empty() {
        let decision = {
            let method = parts.method.clone();
            let mut view = RequestView {
                method: &method,
                path: parts.uri.path(),
                headers: &mut parts.headers,
                peer,
                protocol: Protocol::Http3,
            };
            let mut decision = Decision::Continue;
            for middleware in route.middlewares.iter() {
                match middleware.on_request(&mut view) {
                    Decision::Continue => {}
                    other => {
                        decision = other;
                        break;
                    }
                }
            }
            decision
        };
        if let Decision::Respond(response) = decision {
            hit.status = response.status.as_u16();
            return send_immediate(&mut send, response).await;
        }
    }

    if shared.state.config.runtime.forwarded {
        let trusted = shared
            .state
            .config
            .runtime
            .trusted_proxies
            .iter()
            .any(|net| net.contains(&peer.ip()));
        add_forwarded(&mut parts, peer, trusted);
    }

    sanitize_request_headers(&mut parts.headers);
    if !parts.headers.contains_key(header::HOST) {
        if let Some(authority) = parts.uri.authority() {
            if let Ok(value) = HeaderValue::from_str(authority.as_str()) {
                parts.headers.insert(header::HOST, value);
            }
        }
    }
    if let Some((target, prefix, replaced)) =
        crate::request_policy::rewritten_target(&route, &parts.uri)
    {
        parts.uri = target
            .parse()
            .map_err(|err| anyhow::anyhow!("rewrite path: {err}"))?;
        if let Some(prefix) = prefix {
            parts.headers.insert("x-forwarded-prefix", prefix);
        }
        if let Some(replaced) = replaced {
            parts.headers.insert("x-replaced-path", replaced);
        }
    }

    let _slot = if let Some(limit) = &route.in_flight {
        let Some(slot) = limit.try_acquire() else {
            hit.status = 429;
            return send_plain(
                &mut send,
                StatusCode::TOO_MANY_REQUESTS,
                "upstream concurrency limit\n",
            )
            .await;
        };
        Some(slot)
    } else {
        None
    };
    if let Some(circuit) = &route.circuit {
        let Some(request) = circuit.try_request() else {
            hit.status = 503;
            return send_plain(
                &mut send,
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream circuit open\n",
            )
            .await;
        };
        hit.circuit = Some(request);
    }
    let preferred = if route.sticky_cookie.is_some() {
        crate::request_policy::sticky_id(&route, &parts.headers)
            .and_then(|id| route.upstream.sticky_endpoint(id))
    } else {
        None
    };
    let Some((mut index, endpoint)) = preferred.or_else(|| route.upstream.next_endpoint()) else {
        hit.upstream_success = Some(false);
        hit.status = 503;
        return send_plain(
            &mut send,
            StatusCode::SERVICE_UNAVAILABLE,
            "no healthy upstream\n",
        )
        .await;
    };
    let mut sticky_cookie = crate::request_policy::sticky_response(&route, index, &parts.headers);
    if !route.pass_host_header {
        parts
            .headers
            .insert(header::HOST, HeaderValue::from_str(&endpoint.authority)?);
    }
    let tls = route.upstream.tls_options();
    let uri: Uri = {
        let path_and_query = parts
            .uri
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/");
        Uri::builder()
            .scheme(if route.upstream.is_tls() {
                "https"
            } else {
                "http"
            })
            .authority(endpoint.authority.as_ref())
            .path_and_query(path_and_query)
            .build()?
    };
    parts.uri = uri;
    let use_h2 = route.upstream.scheme() == "h2c"
        || tls
            .and_then(|tls| tls.alpn.as_deref())
            .is_some_and(|alpn| alpn == "h2");
    parts.version = if use_h2 {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    };

    let mut recv = recv;
    let content_length = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let method_may_have_body = !matches!(
        parts.method,
        http::Method::GET
            | http::Method::HEAD
            | http::Method::OPTIONS
            | http::Method::TRACE
            | http::Method::CONNECT
    );
    let drain_required = match content_length {
        Some(length) => length == 0,
        None => !method_may_have_body,
    };
    if drain_required {
        while let Ok(Some(_)) = recv.recv_data().await {}
    }
    let body = if drain_required {
        empty_body()
    } else {
        request_body(recv)
    };
    let retry = if drain_required && parts.method.is_safe() && route.upstream.endpoint_count() > 1 {
        route
            .upstream
            .alternate_endpoint(index)
            .map(|(retry_index, retry_endpoint)| {
                let mut request = Request::new(empty_body());
                *request.method_mut() = parts.method.clone();
                *request.version_mut() = parts.version;
                *request.headers_mut() = parts.headers.clone();
                let mut uri = parts.uri.clone().into_parts();
                uri.authority = Some(retry_endpoint.authority.parse()?);
                *request.uri_mut() = Uri::from_parts(uri)?;
                if !route.pass_host_header {
                    request.headers_mut().insert(
                        header::HOST,
                        HeaderValue::from_str(&retry_endpoint.authority)?,
                    );
                }
                let cookie =
                    crate::request_policy::sticky_response(&route, retry_index, request.headers());
                Ok::<_, anyhow::Error>((retry_index, request, cookie))
            })
            .transpose()?
    } else {
        None
    };
    let upstream_request = Request::from_parts(parts, body);
    let deadline = tokio::time::Instant::now() + route.timeout;
    let response = if let Some(tls) = tls {
        let client = match shared.tls_client(&route.id, tls) {
            Ok(client) => client,
            Err(err) => {
                shared
                    .state
                    .metrics
                    .upstream_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                warn!("upstream {} tls client failed: {err}", endpoint.authority);
                hit.upstream_success = Some(false);
                hit.status = 502;
                return send_plain(&mut send, StatusCode::BAD_GATEWAY, "bad gateway\n").await;
            }
        };
        let initial = tokio::time::timeout_at(deadline, client.request(upstream_request)).await;
        if let Some((retry_index, request, cookie)) = retry.filter(|_| is_connect_failure(&initial))
        {
            index = retry_index;
            sticky_cookie = cookie;
            tokio::time::timeout_at(deadline, client.request(request)).await
        } else {
            initial
        }
    } else {
        let client = if route.upstream.scheme() == "h2c" {
            &shared.h2c_client
        } else {
            &shared.client
        };
        let initial = tokio::time::timeout_at(deadline, client.request(upstream_request)).await;
        if let Some((retry_index, request, cookie)) = retry.filter(|_| is_connect_failure(&initial))
        {
            index = retry_index;
            sticky_cookie = cookie;
            tokio::time::timeout_at(deadline, client.request(request)).await
        } else {
            initial
        }
    };
    let response = match response {
        Ok(Ok(response)) => response,
        Ok(Err(err)) => {
            shared
                .state
                .metrics
                .upstream_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            warn!("upstream {} failed: {err}", endpoint.authority);
            hit.upstream_success = Some(false);
            hit.status = 502;
            return send_plain(&mut send, StatusCode::BAD_GATEWAY, "bad gateway\n").await;
        }
        Err(_) => {
            shared
                .state
                .metrics
                .upstream_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            hit.status = 504;
            hit.upstream_success = Some(false);
            return send_plain(&mut send, StatusCode::GATEWAY_TIMEOUT, "upstream timeout\n").await;
        }
    };

    route.upstream.observe_latency(index, hit.start);
    let (mut parts, mut body) = response.into_parts();
    sanitize_response_headers(&mut parts.headers);
    if let Some(cookie) = sticky_cookie {
        parts.headers.append(header::SET_COOKIE, cookie);
    }

    if !route.middlewares.is_empty() {
        let mut status = parts.status;
        {
            let mut view = ResponseView {
                status: &mut status,
                headers: &mut parts.headers,
                protocol: Protocol::Http3,
                origin: origin.as_ref(),
            };
            for middleware in route.middlewares.iter() {
                middleware.on_response(&mut view);
            }
        }
        parts.status = status;
    }

    if let (true, Some(cache_control)) = (cacheable, &shared.state.browser_cache) {
        crate::browser_cache::apply(parts.status, &mut parts.headers, cache_control);
    }

    if let (Some(policy), Some(ctx)) = (&route.compression, compression.as_mut()) {
        if crate::compression::response_eligible(
            policy,
            method.as_ref().expect("compression method"),
            parts.status,
            &parts.headers,
        ) {
            let mut header =
                crate::compression::pingora_response_header(parts.status, &parts.headers)?;
            ctx.response_header_filter(&mut header, false);
            if ctx.is_enabled() {
                let header_parts: http::response::Parts = header.into();
                parts.headers = header_parts.headers;
                // The Pingora context frames transformed bodies with
                // `Transfer-Encoding: chunked`, which HTTP/3 forbids.
                sanitize_response_headers(&mut parts.headers);
            } else {
                compression = None;
            }
        } else {
            compression = None;
        }
    }

    hit.status = parts.status.as_u16();
    send.send_response(Response::from_parts(parts, ())).await?;

    loop {
        let frame = match tokio::time::timeout(route.timeout, body.frame()).await {
            Ok(Some(Ok(frame))) => frame,
            Ok(Some(Err(err))) => {
                shared
                    .state
                    .metrics
                    .upstream_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                hit.upstream_success = Some(false);
                return Err(anyhow::anyhow!("upstream body error: {err}"));
            }
            Ok(None) => break,
            Err(_) => {
                shared
                    .state
                    .metrics
                    .upstream_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                hit.upstream_success = Some(false);
                return Err(anyhow::anyhow!("upstream body timeout"));
            }
        };
        match frame.into_data() {
            Ok(data) => {
                if let Some(ctx) = compression.as_mut() {
                    match ctx.response_body_filter(Some(&data), false) {
                        Some(data) => {
                            if !data.is_empty() {
                                send.send_data(data).await?;
                            }
                        }
                        None => {
                            compression = None;
                            send.send_data(data).await?;
                        }
                    }
                } else {
                    send.send_data(data).await?;
                }
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    if let Some(mut ctx) = compression.take() {
                        if let Some(tail) = ctx.response_body_filter(None, true) {
                            if !tail.is_empty() {
                                send.send_data(tail).await?;
                            }
                        }
                    }
                    send.send_trailers(trailers).await?;
                }
            }
        }
    }
    hit.upstream_success = Some(hit.status < 500);
    if let Some(mut ctx) = compression.take() {
        if let Some(tail) = ctx.response_body_filter(None, true) {
            if !tail.is_empty() {
                send.send_data(tail).await?;
            }
        }
    }
    send.finish().await?;
    Ok(())
}

/// Records the request on every exit path, including when no status was written.
struct RequestMetrics<'a> {
    metrics: &'a crate::metrics::Metrics,
    status: u16,
    start: std::time::Instant,
    circuit: Option<qora_core::route::CircuitRequest>,
    upstream_success: Option<bool>,
}

impl Drop for RequestMetrics<'_> {
    fn drop(&mut self) {
        if let (Some(circuit), Some(success)) = (self.circuit.take(), self.upstream_success) {
            circuit.complete(success);
        }
        self.metrics
            .observe(Protocol::Http3, self.status, self.start.elapsed());
    }
}

fn empty_body() -> http_body_util::combinators::UnsyncBoxBody<Bytes, BoxError> {
    http_body_util::Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn is_connect_failure(
    response: &Result<
        Result<Response<hyper::body::Incoming>, hyper_util::client::legacy::Error>,
        tokio::time::error::Elapsed,
    >,
) -> bool {
    matches!(response, Ok(Err(error)) if error.is_connect())
}

/// Stream the HTTP/3 request body into hyper without buffering.
fn request_body(recv: H3Recv) -> http_body_util::combinators::UnsyncBoxBody<Bytes, BoxError> {
    enum State {
        Recv(H3Recv),
        Done,
    }
    let stream = stream::unfold(State::Recv(recv), |state| async move {
        let (item, next) = match state {
            State::Done => return None,
            State::Recv(mut recv) => match recv.recv_data().await {
                Ok(Some(mut buf)) => {
                    let size = buf.remaining();
                    let bytes = buf.copy_to_bytes(size);
                    (Ok(http_body::Frame::data(bytes)), State::Recv(recv))
                }
                Ok(None) => match recv.recv_trailers().await {
                    Ok(Some(trailers)) => (Ok(http_body::Frame::trailers(trailers)), State::Done),
                    Ok(None) => return None,
                    Err(err) => (Err(Box::new(err) as BoxError), State::Done),
                },
                Err(err) => (Err(Box::new(err) as BoxError), State::Done),
            },
        };
        Some((item, next))
    });
    StreamBody::new(stream).boxed_unsync()
}

fn add_forwarded(parts: &mut http::request::Parts, peer: std::net::SocketAddr, trusted: bool) {
    let ip = peer.ip();
    if !trusted && crate::request_policy::has_incoming_forwarding(&parts.headers) {
        for name in crate::request_policy::INCOMING_FORWARDING {
            parts.headers.remove(name);
        }
    }
    let value = match parts
        .headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
    {
        Some(existing) if !existing.is_empty() => format!("{existing}, {ip}"),
        _ => ip.to_string(),
    };
    if let Ok(value) = HeaderValue::from_str(&value) {
        parts.headers.insert("x-forwarded-for", value);
    }
    parts
        .headers
        .insert("x-forwarded-proto", HeaderValue::from_static("https"));
    let forwarded_host = parts.headers.get(header::HOST).cloned().or_else(|| {
        parts
            .uri
            .authority()
            .and_then(|authority| HeaderValue::from_str(authority.host()).ok())
    });
    if let Some(value) = forwarded_host {
        parts.headers.insert("x-forwarded-host", value);
    }
}

fn sanitize_request_headers(headers: &mut HeaderMap) {
    for name in [
        header::CONNECTION,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        header::TE,
        header::TRAILER,
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
    ] {
        headers.remove(name);
    }
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
}

fn sanitize_response_headers(headers: &mut HeaderMap) {
    for name in [
        header::CONNECTION,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        header::TRAILER,
    ] {
        headers.remove(name);
    }
    headers.remove("alt-svc");
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
}

async fn send_immediate(send: &mut H3Send, response: ImmediateResponse) -> anyhow::Result<()> {
    let mut builder = Response::builder().status(response.status);
    let headers = builder
        .headers_mut()
        .ok_or_else(|| anyhow::anyhow!("invalid response headers"))?;
    *headers = response.headers;
    if !headers.contains_key(header::CONTENT_LENGTH) {
        headers.insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&response.body.len().to_string())?,
        );
    }
    send.send_response(builder.body(())?).await?;
    if !response.body.is_empty() {
        send.send_data(response.body).await?;
    }
    send.finish().await?;
    Ok(())
}

async fn send_plain(
    send: &mut H3Send,
    status: StatusCode,
    body: &'static str,
) -> anyhow::Result<()> {
    let mut response = ImmediateResponse::with_body(status, Bytes::from_static(body.as_bytes()));
    response.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    send_immediate(send, response).await
}
