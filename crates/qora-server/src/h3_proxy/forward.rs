//! HTTP/3 request forwarding.

use std::sync::Arc;

use bytes::{Buf, Bytes};
use futures_util::stream;
use http::{
    header, HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri, Version,
};
use http_body_util::{BodyExt, StreamBody};
use log::warn;
use qora_core::request::{Decision, ImmediateResponse, Protocol, RequestView, ResponseView};

use super::server::H3Stream;
use super::{BoxError, H3Shared};
use crate::policy::request_policy::{
    X_FORWARDED_FOR, X_FORWARDED_HOST, X_FORWARDED_PREFIX, X_FORWARDED_PROTO, X_REPLACED_PATH,
};

type H3Send = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type H3Recv = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;

#[derive(Clone)]
pub(super) struct Forwarding {
    pub trusted: bool,
    pub address: HeaderValue,
}

pub async fn handle(
    request: Request<()>,
    stream: H3Stream,
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
    shared: Arc<H3Shared>,
    forwarding: Option<Forwarding>,
) -> anyhow::Result<()> {
    let (mut send, recv) = stream.split();
    let mut hit = RequestMetrics {
        metrics: &shared.state.metrics,
        status: 0,
        start: std::time::Instant::now(),
        circuit: None,
        upstream_success: None,
    };

    let (mut parts, ()) = request.into_parts();
    let mut hops = 0;
    let (route, origin, mut middleware_ctx, method, mut compression, cacheable) = loop {
        let route = {
            let host = parts
                .headers
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
                .or_else(|| parts.uri.authority().map(|authority| authority.host()));
            let entry = qora_core::route::EntryPoint::Quic;
            shared.state.router().resolve_request(
                host,
                &parts.uri,
                &parts.method,
                &parts.headers,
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

        let method = route.compression.as_ref().map(|_| parts.method.clone());
        let compression = route.compression.as_ref().and_then(|policy| {
            crate::policy::compression::build_ctx(
                policy,
                parts.headers.get(header::ACCEPT_ENCODING),
                method.as_ref()?,
            )
        });

        let cacheable = shared.state.browser_cache.is_some()
            && route.access.is_none()
            && crate::policy::browser_cache::request_cacheable(&parts.method, &parts.headers);
        let origin = if !route.plan.origin {
            None
        } else {
            parts.headers.get(header::ORIGIN).cloned()
        };

        if let Some(policy) = &route.access {
            let auth = match crate::policy::access::authorize(
                &shared.state.basic_auth,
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
                    return send_immediate(&mut send, *response).await;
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

        let mut middleware_ctx = qora_core::middleware::v1::Context::default();
        if !route.plan.request.hooks.is_empty() || route.plan.route {
            let host = route
                .plan
                .reroute
                .then(|| parts.headers.get(header::HOST).cloned());
            let decision = {
                let mut view = RequestView {
                    method: &parts.method,
                    path: parts.uri.path(),
                    headers: &mut parts.headers,
                    peer,
                    protocol: Protocol::Http3,
                };
                middleware_ctx.dispatch_request(&route, &mut view).await
            };
            match decision {
                Decision::Continue => (),
                Decision::Respond(response) => {
                    hit.status = response.status.as_u16();
                    return send_immediate(&mut send, response).await;
                }
                other => {
                    let reroute = matches!(other, Decision::Reroute(_));
                    let (Decision::Rewrite(path) | Decision::Reroute(path)) = other else {
                        unreachable!()
                    };
                    let mut uri = parts.uri.into_parts();
                    uri.path_and_query = Some(path);
                    parts.uri = Uri::from_parts(uri)?;
                    if reroute {
                        if host.as_ref().and_then(Option::as_ref) != parts.headers.get(header::HOST)
                        {
                            hit.status = 502;
                            return send_plain(
                                &mut send,
                                StatusCode::BAD_GATEWAY,
                                "host changed\n",
                            )
                            .await;
                        }
                        if hops == 4 {
                            hit.status = 508;
                            return send_plain(
                                &mut send,
                                StatusCode::LOOP_DETECTED,
                                "reroute loop\n",
                            )
                            .await;
                        }
                        hops += 1;
                        continue;
                    }
                }
            }
        }
        break (
            route,
            origin,
            middleware_ctx,
            method,
            compression,
            cacheable,
        );
    };

    sanitize_request_headers(&mut parts.headers);
    if let Some(forwarding) = forwarding {
        add_forwarded(&mut parts, peer, forwarding);
    }

    if route.pass_host_header && !parts.headers.contains_key(header::HOST) {
        if let Some(authority) = parts.uri.authority() {
            if let Ok(value) = HeaderValue::from_str(authority.as_str()) {
                parts.headers.insert(header::HOST, value);
            }
        }
    }
    if let Some((target, prefix, replaced)) =
        crate::policy::request_policy::rewritten_target(&route, &parts.uri)
    {
        parts.uri = target
            .parse()
            .map_err(|err| anyhow::anyhow!("rewrite path: {err}"))?;
        if let Some(prefix) = prefix {
            parts.headers.insert(X_FORWARDED_PREFIX, prefix);
        }
        if let Some(replaced) = replaced {
            parts.headers.insert(X_REPLACED_PATH, replaced);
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
    if route.plan.has_body() {
        let mut io = crate::plugins::body::Io::Quic(&mut send, recv);
        hit.status = Box::pin(crate::plugins::body::forward(
            &mut io,
            &shared,
            &route,
            Request::from_parts(parts, ()),
            &mut middleware_ctx,
            origin.as_ref(),
            Protocol::Http3,
        ))
        .await?;
        hit.upstream_success = Some(hit.status < 500);
        return Ok(());
    }
    let preferred = crate::policy::request_policy::sticky_id(&route, &parts.headers)
        .and_then(|id| route.upstream.sticky_endpoint(id));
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
    let mut sticky_cookie =
        crate::policy::request_policy::sticky_response(&route, index, &parts.headers);
    if !route.pass_host_header {
        parts
            .headers
            .insert(header::HOST, HeaderValue::from_str(&endpoint.authority)?);
    }
    let tls = route.upstream.tls_options();
    let mut uri = parts.uri.into_parts();
    uri.scheme = Some(if route.upstream.is_tls() {
        http::uri::Scheme::HTTPS
    } else {
        http::uri::Scheme::HTTP
    });
    uri.authority = Some(endpoint.uri_authority.clone());
    uri.path_and_query
        .get_or_insert_with(|| http::uri::PathAndQuery::from_static("/"));
    parts.uri = Uri::from_parts(uri)?;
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
                uri.authority = Some(retry_endpoint.uri_authority.clone());
                *request.uri_mut() = Uri::from_parts(uri)?;
                if !route.pass_host_header {
                    request.headers_mut().insert(
                        header::HOST,
                        HeaderValue::from_str(&retry_endpoint.authority)?,
                    );
                }
                let cookie = crate::policy::request_policy::sticky_response(
                    &route,
                    retry_index,
                    request.headers(),
                );
                Ok::<_, anyhow::Error>((retry_index, request, cookie))
            })
            .transpose()?
    } else {
        None
    };
    let upstream_request = Request::from_parts(parts, body);
    let deadline = tokio::time::Instant::now() + route.timeout;
    let tls_client = if let Some(tls) = tls {
        match shared.tls_client(&route.id, tls) {
            Ok(client) => Some(client),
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
        }
    } else {
        None
    };
    let dispatch = |request| {
        let response = match &tls_client {
            Some(client) => client.request(request),
            None if use_h2 => shared.h2c_client.request(request),
            None => shared.client.request(request),
        };
        tokio::time::timeout_at(deadline, response)
    };
    let initial = dispatch(upstream_request).await;
    let response = if let Some((retry_index, request, cookie)) =
        retry.filter(|_| is_connect_failure(&initial))
    {
        index = retry_index;
        sticky_cookie = cookie;
        dispatch(request).await
    } else {
        initial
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

    if !route.plan.response.hooks.is_empty() {
        let mut status = parts.status;
        {
            let mut view = ResponseView {
                status: &mut status,
                headers: &mut parts.headers,
                protocol: Protocol::Http3,
                origin: origin.as_ref(),
            };
            if middleware_ctx
                .dispatch_response(&route, &mut view)
                .await
                .is_err()
            {
                hit.status = 502;
                return send_plain(&mut send, StatusCode::BAD_GATEWAY, "middleware failed\n").await;
            }
        }
        parts.status = status;
    }

    if let (true, Some(cache_control)) = (cacheable, &shared.state.browser_cache) {
        crate::policy::browser_cache::apply(parts.status, &mut parts.headers, cache_control);
    }

    if let (Some(policy), Some(ctx)) = (&route.compression, compression.as_mut()) {
        if crate::policy::compression::response_eligible(
            policy,
            method.as_ref().expect("compression method"),
            parts.status,
            &parts.headers,
        ) {
            let mut header =
                crate::policy::compression::pingora_response_header(parts.status, &parts.headers)?;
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

    while !http_body::Body::is_end_stream(&body) {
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

fn add_forwarded(
    parts: &mut http::request::Parts,
    peer: std::net::SocketAddr,
    forwarding: Forwarding,
) {
    if !forwarding.trusted && crate::policy::request_policy::has_incoming_forwarding(&parts.headers)
    {
        for name in crate::policy::request_policy::INCOMING_FORWARDING {
            parts.headers.remove(name);
        }
    }
    let value = if forwarding.trusted && parts.headers.contains_key(&X_FORWARDED_FOR) {
        crate::policy::request_policy::forwarded_for(&parts.headers, peer.ip())
    } else {
        forwarding.address
    };
    parts.headers.insert(X_FORWARDED_FOR, value);
    parts
        .headers
        .insert(X_FORWARDED_PROTO, HeaderValue::from_static("https"));
    let forwarded_host = parts.headers.get(header::HOST).cloned().or_else(|| {
        parts
            .uri
            .authority()
            .and_then(|authority| HeaderValue::from_str(authority.host()).ok())
    });
    if let Some(value) = forwarded_host {
        parts.headers.insert(X_FORWARDED_HOST, value);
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
    headers.remove(HeaderName::from_static("keep-alive"));
    headers.remove(HeaderName::from_static("proxy-connection"));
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
    headers.remove(HeaderName::from_static("keep-alive"));
    headers.remove(HeaderName::from_static("proxy-connection"));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_forwarding_only_extends_trusted_chains() {
        let peer = "127.0.0.1:1234".parse().unwrap();
        for (trusted, expected) in [(false, "127.0.0.1"), (true, "192.0.2.1, 127.0.0.1")] {
            let (mut parts, ()) = Request::builder()
                .uri("https://example.org/")
                .header(X_FORWARDED_FOR, "192.0.2.1")
                .body(())
                .unwrap()
                .into_parts();
            add_forwarded(
                &mut parts,
                peer,
                Forwarding {
                    trusted,
                    address: HeaderValue::from_static("127.0.0.1"),
                },
            );
            assert_eq!(parts.headers[X_FORWARDED_FOR], expected);
            assert_eq!(parts.headers[X_FORWARDED_HOST], "example.org");
        }
    }
}
