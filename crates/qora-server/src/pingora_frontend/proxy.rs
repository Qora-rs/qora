//! Pingora `ProxyHttp` implementation for TCP (HTTP/1.1 and HTTP/2).

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use qora_core::request::{Decision, HeaderViewMut, Protocol, RequestView, ResponseView};
use qora_core::route::{CompiledRoute, EntryPoint};
use http::{header, HeaderValue};
use log::{debug, info};
use pingora::http::ResponseHeader;
use pingora::protocols::http::compression::ResponseCompressionCtx;
use pingora::protocols::tls::ALPN;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::utils::tls::CertKey;
use pingora::Result;

use crate::pingora_frontend::respond;
use crate::shared::SharedState;

pub struct QoraProxy {
    pub state: Arc<SharedState>,
    /// Parsed upstream client certificates, keyed by route id. Only routes with
    /// mutual TLS populate this cache.
    pub(crate) upstream_certs: Mutex<HashMap<Arc<str>, CachedClientCert>>,
    pub(crate) resolver: crate::pingora_frontend::resolve::Resolver,
}

pub(crate) struct CachedClientCert {
    policy: qora_core::route::UpstreamTls,
    key: Arc<CertKey>,
}

pub struct ProxyCtx {
    route: Option<Arc<CompiledRoute>>,
    origin: Option<HeaderValue>,
    peer: std::net::SocketAddr,
    protocol: Protocol,
    compression: Option<ResponseCompressionCtx>,
    start: Instant,
    endpoint: Option<usize>,
    connect_retried: bool,
    request_slot: Option<qora_core::route::InFlightGuard>,
    circuit: Option<qora_core::route::CircuitRequest>,
}

impl ProxyCtx {
    fn new() -> Self {
        Self {
            route: None,
            origin: None,
            peer: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            protocol: Protocol::Http1,
            compression: None,
            start: Instant::now(),
            endpoint: None,
            connect_retried: false,
            request_slot: None,
            circuit: None,
        }
    }
}

impl QoraProxy {
    fn client_cert(&self, route: &CompiledRoute) -> Option<Arc<CertKey>> {
        let tls = route.upstream.tls_options()?;
        let cert_pem = tls.client_cert_pem.as_deref()?;
        let key_pem = tls.client_key_pem.as_deref()?;
        let mut cache = self.upstream_certs.lock().ok()?;
        if let Some(cert) = cache.get(&route.id) {
            if &cert.policy == tls {
                return Some(cert.key.clone());
            }
        }
        let certs: Vec<Vec<u8>> = rustls_pemfile::certs(&mut Cursor::new(cert_pem))
            .filter_map(Result::ok)
            .map(|cert| cert.to_vec())
            .collect();
        let key = rustls_pemfile::private_key(&mut Cursor::new(key_pem))
            .ok()
            .flatten()?
            .secret_der()
            .to_vec();
        if certs.is_empty() {
            debug!("upstream client certificate for {} is empty", route.id);
            return None;
        }
        let cert = Arc::new(CertKey::new(certs, key));
        cache.insert(
            route.id.clone(),
            CachedClientCert {
                policy: tls.clone(),
                key: cert.clone(),
            },
        );
        Some(cert)
    }

    /// Redirect for a plain-HTTP request when an HTTPS listener exists and the host has a CA-issued
    /// certificate (ACME/provided, not self-signed); `None` — serve as is.
    fn https_redirect(&self, session: &Session) -> Option<qora_core::ImmediateResponse> {
        use qora_core::config::HttpRedirect;
        let config = &self.state.config;
        let policy = config.runtime.http_redirect;
        if policy == HttpRedirect::Off {
            return None;
        }
        if session
            .digest()
            .is_some_and(|digest| digest.ssl_digest.is_some())
        {
            return None;
        }
        let port = config.runtime.https_redirect_port.or_else(|| {
            config
                .listeners
                .https
                .first()?
                .rsplit(':')
                .next()?
                .parse()
                .ok()
        })?;
        let req = session.req_header();
        let host = req
            .headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())?;
        let name = host
            .rsplit_once(':')
            .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
            .map_or(host, |(n, _)| n);
        if policy == HttpRedirect::Issued
            && !self
                .state
                .certs
                .snapshot()
                .has_issued(name.trim_start_matches('[').trim_end_matches(']'))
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

    fn new_ctx(&self) -> Self::CTX {
        ProxyCtx::new()
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        // Use Pingora's cancel-safe downstream task writer: it coalesces the
        // response header and first body chunk into one write instead of
        // blocking the upstream reader while the client is slow.
        session.set_proxy_tasks_enabled(true);
        ctx.start = Instant::now();
        ctx.protocol = if session.is_http2() {
            Protocol::Http2
        } else {
            Protocol::Http1
        };
        let transport_peer = session
            .client_addr()
            .and_then(|addr| addr.as_inet())
            .copied()
            .unwrap_or_else(|| std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
        ctx.peer = if self.state.config.listeners.proxy_protocol.is_empty() {
            transport_peer
        } else {
            crate::proxy_protocol::client_address(session).unwrap_or(transport_peer)
        };
        // ACME HTTP-01 challenges are served before routing, on any TCP
        // listener (the CA always uses plain HTTP on port 80).
        let http_challenge = self.state.config.tls.acme.enabled
            && self.state.config.tls.acme.challenge == qora_core::config::AcmeChallenge::Http01
            && session
                .digest()
                .is_none_or(|digest| digest.ssl_digest.is_none());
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
            let response = match value {
                Some(value) => {
                    let mut response = qora_core::ImmediateResponse::with_body(
                        http::StatusCode::OK,
                        bytes::Bytes::copy_from_slice(value.as_bytes()),
                    );
                    response
                        .headers
                        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                    response
                }
                None => respond::plain(http::StatusCode::NOT_FOUND, "no challenge\n"),
            };
            respond::send(&mut *session, response).await?;
            return Ok(true);
        }

        // Plain HTTP for a host with a CA-issued certificate → HTTPS (ACME above stays on HTTP).
        if let Some(response) = self.https_redirect(session) {
            respond::send(&mut *session, response).await?;
            return Ok(true);
        }

        ctx.origin = session.req_header().headers.get(header::ORIGIN).cloned();

        let route = {
            let req = session.req_header();
            let host = req
                .headers
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
                .or_else(|| req.uri.authority().map(|authority| authority.host()));
            let entry = if session
                .digest()
                .is_some_and(|digest| digest.ssl_digest.is_some())
            {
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
            let https = session
                .digest()
                .is_some_and(|digest| digest.ssl_digest.is_some());
            let req = session.req_header();
            let auth = match crate::access::authorize(
                policy,
                ctx.peer.ip(),
                &req.method,
                &req.uri,
                &req.headers,
                https,
            )
            .await
            {
                Ok(auth) => auth,
                Err(response) => {
                    respond::send(session, response).await?;
                    return Ok(true);
                }
            };
            let mut headers =
                crate::pingora_frontend::headers::PingoraRequestHeaders(session.req_header_mut());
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
                let authority = req.uri.authority().map(|value| value.as_str().to_string());
                if let Some(authority) = authority {
                    let _ = req.insert_header(header::HOST, authority);
                }
            }
        }

        if !route.middlewares.is_empty() {
            let decision = {
                let req = session.req_header_mut();
                let method = req.method.clone();
                let path = req.uri.path().to_string();
                let mut headers = crate::pingora_frontend::headers::PingoraRequestHeaders(req);
                let mut view = RequestView {
                    method: &method,
                    path: &path,
                    headers: &mut headers,
                    peer: ctx.peer,
                    protocol: ctx.protocol,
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
                respond::send(&mut *session, response).await?;
                return Ok(true);
            }
        }

        if self.state.config.runtime.forwarded {
            let trusted = self
                .state
                .config
                .runtime
                .trusted_proxies
                .iter()
                .any(|net| net.contains(&transport_peer.ip().to_canonical()));
            add_forwarded_headers(session, ctx, trusted);
        }
        if let Some((target, prefix, replaced)) =
            crate::request_policy::rewritten_target(&route, &session.req_header().uri)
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

        if let Some(policy) = &route.compression {
            let request = session.req_header();
            ctx.compression = crate::compression::build_ctx(
                policy,
                request.headers.get(header::ACCEPT_ENCODING),
                &request.method,
            );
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
        Ok(false)
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let route = ctx
            .route
            .as_ref()
            .expect("upstream_peer called without a route");
        let preferred = if route.sticky_cookie.is_some() && ctx.endpoint.is_none() {
            crate::request_policy::sticky_id(route, &session.req_header().headers)
                .and_then(|id| route.upstream.sticky_endpoint(id))
        } else {
            None
        };
        let (index, endpoint) = preferred
            .or_else(|| match ctx.endpoint {
                Some(previous) => route
                    .upstream
                    .alternate_endpoint(previous)
                    .or_else(|| route.upstream.next_endpoint()),
                None => route.upstream.next_endpoint(),
            })
            .ok_or_else(|| pingora::Error::new(pingora::ErrorType::HTTPStatus(503)))?;
        ctx.endpoint = Some(index);
        let tls = route.upstream.tls_options();
        let sni = if route.upstream.is_tls() {
            tls.and_then(|tls| tls.sni.as_ref())
                .map_or_else(|| endpoint.host.to_string(), |sni| sni.to_string())
        } else {
            String::new()
        };
        let addr = self
            .resolver
            .resolve(&endpoint.authority, &endpoint.host, endpoint.port)
            .await
            .map_err(|err| {
                let mut error = pingora::Error::because(
                    pingora::ErrorType::ConnectNoRoute,
                    format!("resolve {}", endpoint.authority),
                    err,
                );
                error.as_up();
                error
            })?;
        let mut peer = Box::new(HttpPeer::new(addr, route.upstream.is_tls(), sni));
        peer.options.connection_timeout = Some(route.timeout.min(Duration::from_secs(5)));
        peer.options.read_timeout = Some(route.timeout);
        peer.options.write_timeout = Some(route.timeout);
        if route.upstream.scheme() == "h2c" {
            peer.options.alpn = ALPN::H2;
        }
        if let Some(tls) = tls {
            peer.options.verify_cert = tls.verify_cert;
            peer.options.verify_hostname = tls.verify_hostname;
            peer.options.alpn = match tls.alpn.as_deref() {
                Some("h1") => ALPN::H1,
                Some("h2") => ALPN::H2,
                Some("h2h1") => ALPN::H2H1,
                _ => peer.options.alpn.clone(),
            };
            peer.client_cert_key = self.client_cert(route);
        }
        Ok(peer)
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
            if !route.middlewares.is_empty() {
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
                    for middleware in route.middlewares.iter() {
                        middleware.on_response(&mut view);
                    }
                }
                if status != upstream_response.status {
                    upstream_response.set_status(status)?;
                }
            }
        }
        if let (Some(route), Some(index)) = (&ctx.route, ctx.endpoint) {
            route.upstream.observe_latency(index, ctx.start);
            if let Some(cookie) =
                crate::request_policy::sticky_response(route, index, &session.req_header().headers)
            {
                upstream_response.append_header(header::SET_COOKIE, cookie)?;
            }
        }

        if let Some(cache_control) = &self.state.browser_cache {
            let req = session.req_header();
            if ctx
                .route
                .as_ref()
                .is_none_or(|route| route.access.is_none())
                && crate::browser_cache::request_cacheable(&req.method, &req.headers)
                && crate::browser_cache::response_eligible(
                    upstream_response.status,
                    &upstream_response.headers,
                )
            {
                upstream_response.insert_header(header::CACHE_CONTROL, cache_control.clone())?;
                upstream_response.append_header(header::VARY, crate::browser_cache::VARY)?;
            }
        }

        if let Some(route) = &ctx.route {
            if let Some(policy) = &route.compression {
                if let Some(mut compression) = ctx.compression.take() {
                    if crate::compression::response_eligible(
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
        upstream_response.remove_header("alt-svc");
        if let Some(alt_svc) = &self.state.alt_svc {
            let _ = upstream_response.insert_header("alt-svc", alt_svc.clone());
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
        if let Some(error) = e {
            if self.state.error_log {
                debug!("proxy error: {error}");
            }
        }
    }
}

fn add_forwarded_headers(session: &mut Session, ctx: &ProxyCtx, trusted: bool) {
    let tls = session
        .digest()
        .is_some_and(|digest| digest.ssl_digest.is_some());
    let req = session.req_header_mut();
    let ip = ctx.peer.ip();
    if !trusted && crate::request_policy::has_incoming_forwarding(&req.headers) {
        for name in crate::request_policy::INCOMING_FORWARDING {
            req.remove_header(name);
        }
    }
    let value = match req.headers.get("x-forwarded-for") {
        Some(existing) => match existing.to_str() {
            Ok(existing) if !existing.is_empty() => format!("{existing}, {ip}"),
            _ => ip.to_string(),
        },
        None => ip.to_string(),
    };
    if let Ok(value) = HeaderValue::from_str(&value) {
        let _ = req.insert_header("x-forwarded-for", value);
    }
    let _ = req.insert_header("x-forwarded-proto", if tls { "https" } else { "http" });
    if let Some(host) = req.headers.get(header::HOST).cloned() {
        let _ = req.insert_header("x-forwarded-host", host);
    }
}
