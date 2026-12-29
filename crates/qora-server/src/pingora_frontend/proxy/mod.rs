//! Pingora `ProxyHttp` implementation for TCP (HTTP/1.1 and HTTP/2).

mod context;
mod peer;

use context::ProxyCtx;
use peer::CachedClientCert;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use http::{header, HeaderName, HeaderValue};
use log::{debug, info};
use pingora::http::ResponseHeader;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::Result;
use qora_core::request::{Decision, HeaderViewMut, Protocol, RequestView, ResponseView};
use qora_core::route::EntryPoint;

use crate::app::shared::SharedState;
use crate::pingora_frontend::respond;

const ALT_SVC: HeaderName = HeaderName::from_static("alt-svc");

pub struct QoraProxy {
    body_clients: std::sync::OnceLock<Arc<crate::h3_proxy::H3Shared>>,
    state: Arc<SharedState>,
    redirect_port: Option<u16>,
    /// Parsed upstream client certificates, keyed by route id. Only routes with
    /// mutual TLS populate this cache.
    upstream_certs: Mutex<HashMap<Arc<str>, CachedClientCert>>,
    resolver: crate::pingora_frontend::resolve::Resolver,
}

impl QoraProxy {
    pub fn new(state: Arc<SharedState>) -> Self {
        let redirect_port = state.config.runtime.https_redirect_port.or_else(|| {
            state
                .config
                .listeners
                .https
                .first()?
                .rsplit(':')
                .next()?
                .parse()
                .ok()
        });
        Self {
            body_clients: Default::default(),
            state,
            redirect_port,
            upstream_certs: Mutex::default(),
            resolver: Default::default(),
        }
    }

    /// Redirect for a plain-HTTP request when an HTTPS listener exists and the host has a CA-issued
    /// certificate (ACME/provided, not self-signed); `None` — serve as is.
    fn https_redirect(
        &self,
        session: &Session,
        is_tls: bool,
    ) -> Option<qora_core::ImmediateResponse> {
        use qora_core::config::HttpRedirect;
        let config = &self.state.config;
        let policy = config.runtime.http_redirect;
        if policy == HttpRedirect::Off || is_tls {
            return None;
        }
        let port = self.redirect_port?;
        let certs = (policy == HttpRedirect::Issued).then(|| self.state.certs.snapshot());
        if certs.as_ref().is_some_and(|map| map.is_empty()) {
            return None;
        }
        let req = session.req_header();
        let host = req
            .headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())?;
        let name = host
            .rsplit_once(':')
            .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
            .map_or(host, |(n, _)| n);
        if config.listeners.tls_passthrough.enabled {
            let normalized = name
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !crate::app::tls_passthrough::known_host(&self.state, &normalized) {
                return None;
            }
        }
        if certs
            .is_some_and(|map| !map.has_issued(name.trim_start_matches('[').trim_end_matches(']')))
        {
            return None;
        }
        let target = req.uri.path_and_query().map_or("/", |pq| pq.as_str());
        respond::https_redirect(&req.method, host, target, port)
    }
}

#[async_trait]
impl ProxyHttp for QoraProxy {
    type CTX = ProxyCtx;

    fn init_downstream_modules(&self, _modules: &mut pingora::modules::http::HttpModules) {
        // Compression is negotiated by route in request_filter. Pingora's
        // default disabled compressor would allocate a second context per request.
    }

    fn new_ctx(&self) -> Self::CTX {
        ProxyCtx::new()
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        // Use Pingora's cancel-safe downstream task writer: it coalesces the
        // response header and first body chunk into one write instead of
        // blocking the upstream reader while the client is slow.
        session.set_proxy_tasks_enabled(true);
        ctx.protocol = if session.is_http2() {
            Protocol::Http2
        } else {
            Protocol::Http1
        };
        ctx.is_tls = session
            .digest()
            .is_some_and(|digest| digest.ssl_digest.is_some());
        let transport_peer = session
            .client_addr()
            .and_then(|addr| addr.as_inet())
            .copied()
            .unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
        let proxy_peer = if self.state.config.listeners.proxy_protocol.is_empty()
            && !self.state.config.listeners.tls_passthrough.enabled
        {
            None
        } else {
            crate::pingora_frontend::proxy_protocol::client_address(session)
        };
        ctx.peer = proxy_peer.unwrap_or(transport_peer);
        // Internal SNI passthrough connections carry the real client address in
        // a loopback PROXY header; evaluate incoming forwarding chains against
        // that address rather than the loopback transport peer.
        let internal_https = !self.state.https_listener_aliases.is_empty()
            && session
                .server_addr()
                .and_then(|addr| addr.as_inet())
                .is_some_and(|addr| self.state.https_listener_aliases.contains_key(addr));
        let transport_peer = if internal_https {
            ctx.peer
        } else {
            transport_peer
        };
        // ACME HTTP-01 challenges are served before routing, on any TCP
        // listener (the CA always uses plain HTTP on port 80).
        let http_challenge = self.state.config.tls.acme.enabled
            && self.state.config.tls.acme.challenge == qora_core::config::AcmeChallenge::Http01
            && !ctx.is_tls;
        if let Some(token) = session
            .req_header()
            .uri
            .path()
            .strip_prefix("/.well-known/acme-challenge/")
            .filter(|_| http_challenge)
        {
            let value = if token.is_empty() || token.contains('/') {
                None
            } else {
                self.state
                    .challenges
                    .read()
                    .ok()
                    .and_then(|challenges| challenges.get(token).cloned())
            };
            if let Some(value) = value {
                let mut response = qora_core::ImmediateResponse::with_body(
                    http::StatusCode::OK,
                    bytes::Bytes::copy_from_slice(value.as_bytes()),
                );
                response
                    .headers
                    .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                respond::send(&mut *session, response).await?;
                return Ok(true);
            }
            // With TLS passthrough, unknown hosts belong to the upstream proxy;
            // let its HTTP-01 challenges reach the normal routing table.
            let host = session
                .req_header()
                .headers
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
                .map(|host| {
                    qora_core::route::strip_host_port(host)
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                });
            let foreign = self.state.config.listeners.tls_passthrough.enabled
                && host
                    .as_deref()
                    .is_none_or(|host| !crate::app::tls_passthrough::known_host(&self.state, host));
            if !foreign {
                let response = respond::plain(http::StatusCode::NOT_FOUND, "no challenge\n");
                respond::send(&mut *session, response).await?;
                return Ok(true);
            }
        }

        // Plain HTTP for a host with a CA-issued certificate → HTTPS (ACME above stays on HTTP).
        if let Some(response) = self.https_redirect(session, ctx.is_tls) {
            respond::send(&mut *session, response).await?;
            return Ok(true);
        }

        let mut hops = 0;
        let route = loop {
            let route = {
                let req = session.req_header();
                let host = req
                    .headers
                    .get(header::HOST)
                    .and_then(|value| value.to_str().ok())
                    .or_else(|| req.uri.authority().map(|authority| authority.host()));
                let entry = if ctx.is_tls {
                    EntryPoint::Https
                } else {
                    EntryPoint::Http
                };
                let name = if self.state.config.listeners.named.is_empty() {
                    None
                } else {
                    session
                        .as_ref()
                        .server_addr()
                        .and_then(|address| address.as_inet())
                        .and_then(|address| self.state.listener_name(entry, *address))
                };
                self.state.router().resolve_request(
                    host,
                    &req.uri,
                    &req.method,
                    &req.headers,
                    entry,
                    name,
                )
            };
            let Some(route) = route else {
                self.state
                    .metrics
                    .no_route
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                respond::send(
                    &mut *session,
                    respond::plain(http::StatusCode::NOT_FOUND, "no route\n"),
                )
                .await?;
                return Ok(true);
            };

            if let Some(policy) = &route.access {
                let req = session.req_header();
                let auth = match crate::policy::access::authorize(
                    &self.state.basic_auth,
                    policy,
                    ctx.peer.ip(),
                    &req.method,
                    &req.uri,
                    &req.headers,
                    ctx.is_tls,
                )
                .await
                {
                    Ok(auth) => auth,
                    Err(response) => {
                        respond::send(session, *response).await?;
                        return Ok(true);
                    }
                };
                let mut headers = crate::pingora_frontend::headers::PingoraRequestHeaders(
                    session.req_header_mut(),
                );
                if auth.remove_credentials {
                    headers.remove_header("authorization");
                }
                for (name, value) in auth.replacements {
                    headers.remove_header(name.as_str());
                    if let Some(value) = value {
                        headers.set_header(name, value);
                    }
                }
            }

            // Ensure Host is present for HTTP/2 requests where only :authority was sent.
            {
                let req = session.req_header_mut();
                if !req.headers.contains_key(header::HOST) {
                    let authority = req
                        .uri
                        .authority()
                        .and_then(|value| HeaderValue::from_str(value.as_str()).ok());
                    if let Some(authority) = authority {
                        let _ = req.insert_header(header::HOST, authority);
                    }
                }
            }

            if route.plan.origin {
                ctx.origin = session.req_header().headers.get(header::ORIGIN).cloned();
            }
            if !route.middlewares.is_empty() {
                ctx.middleware = Some(Box::default());
            }
            if !route.plan.request.hooks.is_empty() || route.plan.route {
                let middleware = ctx.middleware.as_deref_mut().expect("request plan");
                let host = route
                    .plan
                    .reroute
                    .then(|| session.req_header().headers.get(header::HOST).cloned());
                let decision = {
                    let req = session.req_header_mut();
                    let method = route.plan.method.then(|| req.method.clone());
                    // Uri shares its path bytes; the adapter needs an exclusive
                    // borrow of the whole Pingora request during middleware calls.
                    let uri = route.plan.path.then(|| req.uri.clone());
                    let mut headers = crate::pingora_frontend::headers::PingoraRequestHeaders(req);
                    let mut view = RequestView {
                        method: method.as_ref().unwrap_or(&http::Method::GET),
                        path: uri.as_ref().map_or("", http::Uri::path),
                        headers: &mut headers,
                        peer: ctx.peer,
                        protocol: ctx.protocol,
                    };
                    middleware.dispatch_request(&route, &mut view).await
                };
                match decision {
                    Decision::Continue => (),
                    Decision::Respond(response) => {
                        respond::send(&mut *session, response).await?;
                        return Ok(true);
                    }
                    Decision::Rewrite(path) => session
                        .req_header_mut()
                        .set_raw_path(path.as_str().as_bytes())?,
                    Decision::Reroute(path) => {
                        if host.as_ref().and_then(Option::as_ref)
                            != session.req_header().headers.get(header::HOST)
                        {
                            respond::send(
                                session,
                                respond::plain(http::StatusCode::BAD_GATEWAY, "host changed\n"),
                            )
                            .await?;
                            return Ok(true);
                        }
                        if hops == 4 {
                            respond::send(
                                session,
                                respond::plain(http::StatusCode::LOOP_DETECTED, "reroute loop\n"),
                            )
                            .await?;
                            return Ok(true);
                        }
                        hops += 1;
                        session
                            .req_header_mut()
                            .set_raw_path(path.as_str().as_bytes())?;
                        ctx.origin = None;
                        ctx.middleware = None;
                        continue;
                    }
                }
            }
            break route;
        };

        if self.state.config.runtime.forwarded {
            let trusted = self
                .state
                .config
                .runtime
                .trusted_proxies
                .iter()
                .any(|net| net.contains(&transport_peer.ip().to_canonical()));
            add_forwarded_headers(session.req_header_mut(), ctx, trusted)?;
        }
        if route.strip_prefix.is_some() || route.rewrite.is_some() {
            if let Some((target, prefix, replaced)) =
                crate::policy::request_policy::rewritten_target(&route, &session.req_header().uri)
            {
                let req = session.req_header_mut();
                req.set_raw_path(target.as_bytes())?;
                if let Some(prefix) = prefix {
                    req.insert_header("x-forwarded-prefix", prefix)?;
                }
                if let Some(replaced) = replaced {
                    req.insert_header("x-replaced-path", replaced)?;
                }
            }
        }

        if let Some(policy) = &route.compression {
            let request = session.req_header();
            ctx.compression = crate::policy::compression::build_ctx(
                policy,
                request.headers.get(header::ACCEPT_ENCODING),
                &request.method,
            )
            .map(Box::new);
        }

        if let Some(limit) = &route.in_flight {
            let Some(slot) = limit.try_acquire() else {
                respond::send(
                    session,
                    respond::plain(
                        http::StatusCode::TOO_MANY_REQUESTS,
                        "upstream concurrency limit\n",
                    ),
                )
                .await?;
                return Ok(true);
            };
            ctx.request_slot = Some(slot);
        }
        if let Some(circuit) = &route.circuit {
            let Some(request) = circuit.try_request() else {
                respond::send(
                    session,
                    respond::plain(
                        http::StatusCode::SERVICE_UNAVAILABLE,
                        "upstream circuit open\n",
                    ),
                )
                .await?;
                return Ok(true);
            };
            ctx.circuit = Some(request);
        }
        ctx.route = Some(route);
        if ctx.route.as_ref().is_some_and(|route| {
            route.health_check.is_some()
                && !route
                    .upstream
                    .endpoints()
                    .iter()
                    .any(|endpoint| endpoint.healthy.load(std::sync::atomic::Ordering::Relaxed))
        }) {
            respond::send(
                session,
                respond::plain(
                    http::StatusCode::SERVICE_UNAVAILABLE,
                    "no healthy upstream\n",
                ),
            )
            .await?;
            return Ok(true);
        }
        if let Some(route) = ctx.route.as_ref().filter(|r| r.plan.has_body()) {
            let clients = self
                .body_clients
                .get_or_init(|| crate::h3_proxy::H3Shared::new(self.state.clone()));
            let req = session.req_header();
            let mut request = http::Request::new(());
            *request.method_mut() = req.method.clone();
            *request.uri_mut() = req.uri.clone();
            *request.headers_mut() = req.headers.clone();
            let mut io = crate::plugins::body::Io::Tcp(session);
            Box::pin(crate::plugins::body::forward(
                &mut io,
                clients,
                route,
                request,
                ctx.middleware.as_deref_mut().expect("body plan"),
                ctx.origin.as_ref(),
                ctx.protocol,
            ))
            .await
            .map_err(|e| {
                pingora::Error::explain(pingora::ErrorType::HTTPStatus(502), e.to_string())
            })?;
            return Ok(true);
        }
        Ok(false)
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        self.select_peer(session, ctx).await
    }

    fn fail_to_connect(
        &self,
        _session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut error: Box<pingora::Error>,
    ) -> Box<pingora::Error> {
        if !ctx.connect_retried
            && ctx
                .endpoint
                .zip(ctx.route.as_ref())
                .is_some_and(|(index, route)| route.upstream.alternate_endpoint(index).is_some())
        {
            ctx.connect_retried = true;
            error.set_retry(true);
        }
        error
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        request: &mut pingora::http::RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let (Some(route), Some(index)) = (&ctx.route, ctx.endpoint) {
            if !route.pass_host_header {
                request.insert_header(
                    header::HOST,
                    route.upstream.endpoints()[index].authority.as_ref(),
                )?;
            }
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(route) = &ctx.route {
            if !route.plan.response.hooks.is_empty() {
                let mut status = upstream_response.status;
                {
                    let mut headers =
                        crate::pingora_frontend::headers::PingoraResponseHeaders(upstream_response);
                    let mut view = ResponseView {
                        status: &mut status,
                        headers: &mut headers,
                        protocol: ctx.protocol,
                        origin: ctx.origin.as_ref(),
                    };
                    ctx.middleware
                        .as_deref_mut()
                        .expect("response plan")
                        .dispatch_response(route, &mut view)
                        .await
                        .map_err(|_| pingora::Error::new(pingora::ErrorType::HTTPStatus(502)))?;
                }
                if status != upstream_response.status {
                    upstream_response.set_status(status)?;
                }
            }
        }
        if let (Some(route), Some(index)) = (&ctx.route, ctx.endpoint) {
            route.upstream.observe_latency(index, ctx.start);
            if let Some(cookie) = crate::policy::request_policy::sticky_response(
                route,
                index,
                &session.req_header().headers,
            ) {
                upstream_response.append_header(header::SET_COOKIE, cookie)?;
            }
        }

        if let Some(cache_control) = &self.state.browser_cache {
            let req = session.req_header();
            if ctx
                .route
                .as_ref()
                .is_none_or(|route| route.access.is_none())
                && crate::policy::browser_cache::request_cacheable(&req.method, &req.headers)
                && crate::policy::browser_cache::response_eligible(
                    upstream_response.status,
                    &upstream_response.headers,
                )
            {
                upstream_response.insert_header(header::CACHE_CONTROL, cache_control.clone())?;
                upstream_response
                    .append_header("vary", crate::policy::browser_cache::VARY_VALUE.clone())?;
            }
        }

        if let Some(route) = &ctx.route {
            if let Some(policy) = &route.compression {
                if let Some(mut compression) = ctx.compression.take() {
                    if crate::policy::compression::response_eligible(
                        policy,
                        &session.req_header().method,
                        upstream_response.status,
                        &upstream_response.headers,
                    ) {
                        compression.response_header_filter(upstream_response, false);
                        if compression.is_enabled() {
                            ctx.compression = Some(compression);
                        }
                    }
                }
            }
        }

        // Never advertise an upstream's h3 endpoint; advertise ours.
        if let Some(alt_svc) = &self.state.alt_svc {
            upstream_response.insert_header("alt-svc", alt_svc.clone())?;
        } else {
            upstream_response.remove_header(&ALT_SVC);
        }
        Ok(())
    }

    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<bytes::Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        if let Some(compression) = ctx.compression.as_mut() {
            if let Some(compressed) = compression.response_body_filter(body.as_ref(), end_of_stream)
            {
                *body = Some(compressed);
            }
        }
        if end_of_stream {
            ctx.compression = None;
        }
        Ok(None)
    }

    async fn logging(
        &self,
        session: &mut Session,
        e: Option<&pingora::Error>,
        ctx: &mut Self::CTX,
    ) {
        let upstream_error =
            e.is_some_and(|error| matches!(error.esource(), pingora::ErrorSource::Upstream));
        if upstream_error {
            self.state
                .metrics
                .upstream_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let status = session
            .response_written()
            .map_or(0, |response| response.status.as_u16());
        if let Some(circuit) = ctx.circuit.take() {
            if e.is_none() || upstream_error {
                circuit.complete(e.is_none() && status > 0 && status < 500);
            }
        }
        if self.state.metrics.enabled() || self.state.access_log {
            let elapsed = ctx.start.elapsed();
            self.state.metrics.observe(ctx.protocol, status, elapsed);
            if self.state.access_log {
                let req = session.req_header();
                info!(
                    "{} {} {} {} {}us route={}",
                    ctx.peer.ip(),
                    req.method,
                    req.uri.path(),
                    status,
                    elapsed.as_micros(),
                    ctx.route
                        .as_ref()
                        .map(|route| route.id.as_ref())
                        .unwrap_or("-")
                );
            }
        }
        if let Some(error) = e {
            if self.state.error_log {
                debug!("proxy error: {error}");
            }
        }
    }
}

fn add_forwarded_headers(
    req: &mut pingora::http::RequestHeader,
    ctx: &ProxyCtx,
    trusted: bool,
) -> Result<()> {
    let ip = ctx.peer.ip();
    if !trusted && crate::policy::request_policy::has_incoming_forwarding(&req.headers) {
        for name in crate::policy::request_policy::INCOMING_FORWARDING {
            req.remove_header(name);
        }
    }
    let value = crate::policy::request_policy::forwarded_for(&req.headers, ip);
    // Pingora copies custom HeaderName bytes for its case map. Static strings
    // already provide the wire spelling and can be borrowed.
    req.insert_header("x-forwarded-for", value)?;
    req.insert_header(
        "x-forwarded-proto",
        HeaderValue::from_static(if ctx.is_tls { "https" } else { "http" }),
    )?;
    if let Some(host) = req.headers.get(header::HOST).cloned() {
        req.insert_header("x-forwarded-host", host)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_forwarding_replaces_spoofed_headers_on_the_wire() {
        let mut req = pingora::http::RequestHeader::build("GET", b"/", None).unwrap();
        req.insert_header(header::HOST, "example.org").unwrap();
        req.append_header("X-Forwarded-For", "192.0.2.1").unwrap();
        req.append_header("X-Forwarded-For", "192.0.2.2").unwrap();
        req.insert_header("X-Forwarded-Proto", "http").unwrap();
        let mut ctx = ProxyCtx::new();
        ctx.peer = "127.0.0.1:1234".parse().unwrap();
        ctx.is_tls = true;
        add_forwarded_headers(&mut req, &ctx, false).unwrap();
        let mut wire = Vec::new();
        req.header_to_h1_wire(&mut wire);
        let wire = String::from_utf8(wire).unwrap().to_ascii_lowercase();
        assert_eq!(wire.matches("x-forwarded-for:").count(), 1);
        assert!(wire.contains("x-forwarded-for: 127.0.0.1\r\n"));
        assert!(wire.contains("x-forwarded-host: example.org\r\n"));
        assert!(wire.contains("x-forwarded-proto: https\r\n"));
        assert!(!wire.contains("192.0.2."));
    }
}
