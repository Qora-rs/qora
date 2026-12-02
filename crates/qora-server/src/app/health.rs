use std::collections::HashMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{stream, StreamExt};
use http::{Request, Uri};
use http_body_util::{BodyExt, Empty};
use qora_core::route::{CompiledRoute, Endpoint, Router};

use crate::app::shared::SharedState;
use crate::h3_proxy::H3Shared;

pub fn inherit(previous: &Router, next: &Router) {
    for route in &next.health_routes {
        let Some(old) = previous.health_routes.iter().find(|old| {
            old.id == route.id
                && old.health_check == route.health_check
                && old.upstream.scheme() == route.upstream.scheme()
                && old.upstream.tls_options() == route.upstream.tls_options()
        }) else {
            continue;
        };
        for endpoint in route.upstream.endpoints() {
            if let Some(old) = old
                .upstream
                .endpoints()
                .iter()
                .find(|old| old.authority == endpoint.authority)
            {
                endpoint.healthy.store(old.healthy.load(Relaxed), Relaxed);
            }
        }
    }
}

pub async fn run(state: Arc<SharedState>, clients: Arc<H3Shared>) {
    let mut ticker = tokio::time::interval(Duration::from_millis(250));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut schedule = HashMap::new();
    loop {
        ticker.tick().await;
        let router = state.router.load_full();
        let now = Instant::now();
        let mut next = HashMap::new();
        let mut checks = Vec::new();
        for route in &router.health_routes {
            let check = route
                .health_check
                .as_ref()
                .expect("registered health check");
            for (index, endpoint) in route.upstream.endpoints().iter().enumerate() {
                let key = (
                    route.id.clone(),
                    endpoint.authority.clone(),
                    Arc::as_ptr(route) as usize,
                );
                let due = schedule.remove(&key).unwrap_or(now);
                let next_due = if due <= now {
                    checks.push((route.clone(), index));
                    now + Duration::from_millis(check.interval_ms)
                } else {
                    due
                };
                next.insert(key, next_due);
            }
        }
        schedule = next;
        stream::iter(checks.into_iter().map(|(route, index)| {
            let clients = clients.clone();
            async move {
                let endpoint = &route.upstream.endpoints()[index];
                let healthy = probe(&clients, &route, endpoint).await;
                if endpoint.healthy.swap(healthy, Relaxed) != healthy {
                    log::info!(
                        "health check: {} {} healthy={healthy}",
                        route.id,
                        endpoint.authority
                    );
                }
            }
        }))
        .buffer_unordered(32)
        .for_each(|()| async {})
        .await;
    }
}

async fn probe(clients: &H3Shared, route: &CompiledRoute, endpoint: &Endpoint) -> bool {
    let check = route
        .health_check
        .as_ref()
        .expect("registered health check");
    let Ok(uri) = Uri::builder()
        .scheme(if route.upstream.is_tls() {
            "https"
        } else {
            "http"
        })
        .authority(endpoint.authority.as_ref())
        .path_and_query(check.path.as_str())
        .build()
    else {
        return false;
    };
    let mut request = Request::new(Empty::new().map_err(|never| match never {}).boxed_unsync());
    *request.uri_mut() = uri;
    let result = tokio::time::timeout(Duration::from_millis(check.timeout_ms), async {
        let response = if let Some(tls) = route.upstream.tls_options() {
            clients.tls_client(&route.id, tls)?.request(request).await?
        } else if route.upstream.scheme() == "h2c" {
            clients.h2c_client.request(request).await?
        } else {
            clients.client.request(request).await?
        };
        Ok::<_, anyhow::Error>(response.status())
    })
    .await;
    matches!(result, Ok(Ok(status)) if status.is_success() || status.is_redirection())
}
