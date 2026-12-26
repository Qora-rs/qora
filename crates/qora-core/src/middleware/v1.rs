//! Stable native middleware surface. Context values belong to one invocation
//! of one chain entry, including when a factory instance is shared by routes.
use super::contract::Headers;
pub use super::contract::{BodyMode, Contract, Plan, Read, Write};
pub use super::{parse_options, Middleware, MiddlewareRegistry};
use crate::route::CompiledRoute;
use bytes::Bytes;
pub struct BodyEvent<'a> {
    pub request: bool,
    pub bytes: &'a Bytes,
    pub end: bool,
}
pub use crate::{Decision, ImmediateResponse, MiddlewareError, RequestView, ResponseView};
use arc_swap::ArcSwap;
use std::{any::Any, future::Future, pin::Pin, sync::Arc, time::Duration};

/// Use `Ready` for inline work and `Hook::pending(async move { ... })` for I/O.
pub enum Hook<'a, T> {
    Ready(T),
    Pending(Pin<Box<dyn Future<Output = T> + Send + 'a>>),
}

impl<'a, T> Hook<'a, T> {
    pub fn pending(future: impl Future<Output = T> + Send + 'a) -> Self {
        Self::Pending(Box::pin(future))
    }
}

type Value = Box<dyn Any + Send + Sync>;

#[derive(Default)]
pub struct Context {
    route: Option<Arc<str>>,
    index: usize,
    values: Vec<(usize, Value)>,
}

impl Context {
    pub fn route(&self) -> Option<&str> {
        self.route.as_deref()
    }

    pub async fn filter_body(
        &mut self,
        route: &CompiledRoute,
        request: bool,
        mut bytes: Bytes,
        end: bool,
    ) -> Result<Bytes, MiddlewareError> {
        let phase = if request {
            &route.plan.request
        } else {
            &route.plan.response
        };
        for &(i, writable) in &phase.bodies {
            self.index = i;
            let mw = &route.middlewares[i];
            let event = BodyEvent {
                request,
                bytes: &bytes,
                end,
            };
            let result = match mw.body(event, self) {
                Hook::Ready(r) => r?,
                Hook::Pending(f) => f.await?,
            };
            if let Some(new) = result {
                if !writable || new.len() > phase.limit {
                    return Err(MiddlewareError::Runtime {
                        name: mw.name().into(),
                        reason: "invalid body replacement".into(),
                    });
                }
                bytes = new;
            }
        }
        Ok(bytes)
    }
    /// Replace the value owned by this chain entry for this HTTP exchange.
    pub fn set<T: Send + Sync + 'static>(&mut self, value: T) {
        if let Some((_, slot)) = self.values.iter_mut().find(|(i, _)| *i == self.index) {
            *slot = Box::new(value);
        } else {
            self.values.push((self.index, Box::new(value)));
        }
    }

    /// Returns `None` if the entry has no value or its type differs.
    pub fn get<T: 'static>(&self) -> Option<&T> {
        self.values
            .iter()
            .find(|(i, _)| *i == self.index)?
            .1
            .downcast_ref()
    }

    pub async fn dispatch_request(
        &mut self,
        route: &CompiledRoute,
        req: &mut RequestView<'_>,
    ) -> Decision {
        if route.plan.route {
            self.route = Some(route.id.clone());
        }
        self.request_hooks(&route.middlewares, &route.plan, req)
            .await
    }
    pub async fn run_request(
        &mut self,
        chain: &[Arc<dyn Middleware>],
        req: &mut RequestView<'_>,
    ) -> Decision {
        let Ok(plan) = Plan::compile(chain) else {
            return invalid();
        };
        self.request_hooks(chain, &plan, req).await
    }
    async fn request_hooks(
        &mut self,
        chain: &[Arc<dyn Middleware>],
        plan: &Plan,
        req: &mut RequestView<'_>,
    ) -> Decision {
        let mut rewrite: Option<http::uri::PathAndQuery> = None;
        for (i, c) in &plan.request.hooks {
            self.index = *i;
            let mut headers = Headers::new(req.headers, c);
            let mut view = RequestView {
                path: rewrite.as_ref().map_or(req.path, |p| p.path()),
                headers: &mut headers,
                ..*req
            };
            let decision = match chain[*i].request(&mut view, self) {
                Hook::Ready(result) => result,
                Hook::Pending(future) => future.await,
            };
            if headers.denied {
                return invalid();
            }
            match decision {
                Decision::Continue => (),
                Decision::Respond(_) if c.writes.contains(&Write::Respond) => return decision,
                Decision::Rewrite(p) if c.writes.contains(&Write::Rewrite) && valid(&p) => {
                    rewrite = Some(p)
                }
                Decision::Reroute(ref p) if c.writes.contains(&Write::Reroute) && valid(p) => {
                    return decision
                }
                _ => return invalid(),
            }
        }
        rewrite.map_or(Decision::Continue, Decision::Rewrite)
    }

    pub async fn run_response(
        &mut self,
        chain: &[Arc<dyn Middleware>],
        resp: &mut ResponseView<'_>,
    ) -> Result<(), MiddlewareError> {
        let plan = Plan::compile(chain).map_err(|reason| MiddlewareError::InvalidConfig {
            name: "chain".into(),
            reason,
        })?;
        self.response_hooks(chain, &plan, resp).await
    }
    pub async fn dispatch_response(
        &mut self,
        route: &CompiledRoute,
        resp: &mut ResponseView<'_>,
    ) -> Result<(), MiddlewareError> {
        self.response_hooks(&route.middlewares, &route.plan, resp)
            .await
    }
    async fn response_hooks(
        &mut self,
        chain: &[Arc<dyn Middleware>],
        plan: &Plan,
        resp: &mut ResponseView<'_>,
    ) -> Result<(), MiddlewareError> {
        for (i, c) in &plan.response.hooks {
            self.index = *i;
            let old = *resp.status;
            let mut headers = Headers::new(resp.headers, c);
            let mut view = ResponseView {
                headers: &mut headers,
                status: &mut *resp.status,
                origin: resp.origin.filter(|_| c.reads.contains(&Read::Origin)),
                protocol: resp.protocol,
            };
            match chain[*i].response(&mut view, self) {
                Hook::Ready(result) => result?,
                Hook::Pending(future) => future.await?,
            }
            if headers.denied || (old != *resp.status && !c.writes.contains(&Write::Status)) {
                return Err(MiddlewareError::Runtime {
                    name: chain[*i].name().into(),
                    reason: "response mutation not declared".into(),
                });
            }
        }
        Ok(())
    }
}
fn valid(p: &http::uri::PathAndQuery) -> bool {
    p.as_str().starts_with('/') && !p.as_str().starts_with("//") && !p.as_str().contains('\\')
}
fn invalid() -> Decision {
    Decision::Respond(ImmediateResponse::new(http::StatusCode::BAD_GATEWAY))
}

/// Preload on the configuration thread. Reads never wait for the loader.
/// Dropping the last owner wakes the refresh thread and stops future loads.
pub struct Snapshot<T> {
    current: Arc<ArcSwap<T>>,
    _stop: std::sync::mpsc::Sender<()>,
}

impl<T: Send + Sync + 'static> Snapshot<T> {
    pub fn preload<E: std::fmt::Display>(
        interval: Duration,
        mut load: impl FnMut() -> Result<T, E> + Send + 'static,
    ) -> Result<Self, MiddlewareError> {
        let error = |reason| MiddlewareError::Runtime {
            name: "snapshot".into(),
            reason,
        };
        if interval < Duration::from_secs(1) {
            return Err(error("refresh interval must be at least one second".into()));
        }
        let current = Arc::new(ArcSwap::from_pointee(
            load().map_err(|e| error(e.to_string()))?,
        ));
        let (stop, rx) = std::sync::mpsc::channel();
        let target = current.clone();
        std::thread::Builder::new()
            .name("qora-refresh".into())
            .spawn(move || {
                while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                    rx.recv_timeout(interval)
                {
                    match load() {
                        Ok(value) => target.store(Arc::new(value)),
                        Err(e) => {
                            log::warn!("middleware refresh failed; retaining last snapshot: {e}")
                        }
                    }
                }
            })
            .map_err(|e| error(e.to_string()))?;
        Ok(Self {
            current,
            _stop: stop,
        })
    }

    pub fn load(&self) -> Arc<T> {
        self.current.load_full()
    }
}
