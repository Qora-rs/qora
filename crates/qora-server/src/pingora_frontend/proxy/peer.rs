use super::{ProxyCtx, QoraProxy};
use log::debug;
use pingora::{
    protocols::tls::ALPN, proxy::Session, upstreams::peer::HttpPeer, utils::tls::CertKey, Result,
};
use qora_core::route::CompiledRoute;
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct CachedClientCert {
    policy: qora_core::route::UpstreamTls,
    key: Arc<CertKey>,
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

    pub(super) async fn select_peer(
        &self,
        session: &mut Session,
        ctx: &mut ProxyCtx,
    ) -> Result<Box<HttpPeer>> {
        let route = ctx
            .route
            .as_ref()
            .expect("upstream_peer called without a route");
        let preferred = if route.sticky_cookie.is_some() && ctx.endpoint.is_none() {
            crate::policy::request_policy::sticky_id(route, &session.req_header().headers)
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
        let addr = if let Some(ip) = endpoint.ip {
            std::net::SocketAddr::new(ip, endpoint.port)
        } else {
            self.resolver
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
                })?
        };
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
}
