use crate::app::shared::SharedState;
use async_trait::async_trait;
use http::{header, Method, Response, StatusCode};
use pingora::apps::http_app::ServeHttp;
use pingora::protocols::http::ServerSession;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

pub struct MetricsService(pub Arc<SharedState>);

#[async_trait]
impl ServeHttp for MetricsService {
    async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        let request = session.req_header();
        let (status, kind, body) = match (request.uri.path(), &request.method) {
            ("/ping", &Method::GET | &Method::HEAD) => {
                (StatusCode::OK, "text/plain", String::from("OK\n"))
            }
            ("/metrics", &Method::GET | &Method::HEAD) => {
                let mut body = String::new();
                self.0.metrics.render(&mut body);
                self.0.basic_auth.render(&mut body);
                render_upstreams(&mut body, &self.0.router());
                (
                    StatusCode::OK,
                    "text/plain; version=0.0.4; charset=utf-8",
                    body,
                )
            }
            ("/api/routes", &Method::GET | &Method::HEAD) => {
                let router = self.0.router();
                let routes: Vec<_> = router
                    .routes
                    .iter()
                    .map(|route| {
                        let upstreams: Vec<_> = route
                            .upstream
                            .endpoints()
                            .iter()
                            .map(|endpoint| {
                                serde_json::json!({
                                    "address": endpoint.authority.as_ref(),
                                    "healthy": endpoint.healthy.load(Relaxed),
                                })
                            })
                            .collect();
                        serde_json::json!({
                            "id": route.id.as_ref(),
                            "source": route.origin.as_ref(),
                            "scheme": route.upstream.scheme(),
                            "upstreams": upstreams,
                        })
                    })
                    .collect();
                (
                    StatusCode::OK,
                    "application/json",
                    serde_json::Value::Array(routes).to_string(),
                )
            }
            ("/ping" | "/metrics" | "/api/routes", _) => {
                (StatusCode::METHOD_NOT_ALLOWED, "text/plain", String::new())
            }
            _ => (StatusCode::NOT_FOUND, "text/plain", String::new()),
        };
        let mut response = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, kind)
            .header(header::CONTENT_LENGTH, body.len().to_string());
        if status == StatusCode::METHOD_NOT_ALLOWED {
            response = response.header(header::ALLOW, "GET, HEAD");
        }
        response
            .body(if request.method == Method::HEAD {
                Vec::new()
            } else {
                body.into_bytes()
            })
            .expect("valid metrics response")
    }
}

fn render_upstreams(body: &mut String, router: &qora_core::route::Router) {
    let _ = writeln!(
        body,
        "# HELP qora_routes Active routing entries.\n# TYPE qora_routes gauge\nqora_routes {}",
        router.routes.len()
    );
    body.push_str("# HELP qora_upstream_healthy Health check status for each configured endpoint.\n# TYPE qora_upstream_healthy gauge\n");
    let mut endpoints = BTreeMap::new();
    for route in &router.health_routes {
        for endpoint in route.upstream.endpoints() {
            let healthy = endpoint.healthy.load(Relaxed);
            endpoints
                .entry((route.id.as_ref(), endpoint.authority.as_ref()))
                .and_modify(|existing| *existing &= healthy)
                .or_insert(healthy);
        }
    }
    for ((route, address), healthy) in endpoints {
        let route = escape_label(route);
        let address = escape_label(address);
        let _ = writeln!(
            body,
            "qora_upstream_healthy{{route=\"{route}\",endpoint=\"{address}\"}} {}",
            u8::from(healthy)
        );
    }
}

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}
