//! Middleware foundation.
//!
//! Native hooks run inline. Only middleware doing asynchronous work boxes a future.
//!
//! New middleware is registered through [`MiddlewareRegistry::register`], so a
//! deployment can add its own rules without touching the router.

use std::collections::HashMap;
use std::sync::Arc;

use crate::config::ConfigValue;

use crate::error::MiddlewareError;
use crate::request::{Decision, RequestView, ResponseView};

pub mod builtin;
pub mod contract;
pub mod v1;

use builtin::{cors, rate_limit, redirect, request_id, require_header, set_headers};

/// A compiled middleware instance, shared by every request of a route.
pub trait Middleware: Send + Sync + 'static {
    /// Return None to skip this phase. Defaults preserve existing native hooks.
    fn contract(&self, request: bool) -> Option<contract::Contract> {
        use contract::{Contract, Read::*, Write};
        Some(if request {
            Contract::new(
                &[Method, Path, Ip, Protocol, Headers],
                &[Write::Headers, Write::Respond, Write::Context],
            )
        } else {
            Contract::new(
                &[Origin, Status, Protocol, Headers, Context],
                &[Write::Headers, Write::Status],
            )
        })
    }

    fn body<'a>(
        &'a self,
        _event: v1::BodyEvent<'a>,
        _ctx: &'a mut v1::Context,
    ) -> v1::Hook<'a, Result<Option<bytes::Bytes>, MiddlewareError>> {
        v1::Hook::Ready(Ok(None))
    }
    /// Stable name used in diagnostics.
    fn name(&self) -> &'static str;

    /// Inspect/mutate the request. Return [`Decision::Respond`] to skip the
    /// upstream and send a response immediately.
    #[inline]
    fn on_request(&self, _req: &mut RequestView<'_>) -> Decision {
        Decision::Continue
    }

    /// Inspect/mutate the upstream response headers.
    #[inline]
    fn on_response(&self, _resp: &mut ResponseView<'_>) {}

    fn request<'a>(
        &'a self,
        req: &'a mut RequestView<'_>,
        _ctx: &'a mut v1::Context,
    ) -> v1::Hook<'a, Decision> {
        v1::Hook::Ready(self.on_request(req))
    }

    fn response<'a>(
        &'a self,
        resp: &'a mut ResponseView<'_>,
        _ctx: &'a mut v1::Context,
    ) -> v1::Hook<'a, Result<(), MiddlewareError>> {
        self.on_response(resp);
        v1::Hook::Ready(Ok(()))
    }
}

type Factory =
    Box<dyn Fn(&ConfigValue) -> Result<Arc<dyn Middleware>, MiddlewareError> + Send + Sync>;

/// Registry of middleware factories. `Default` includes the built-ins.
pub struct MiddlewareRegistry {
    factories: HashMap<&'static str, Factory>,
}

impl Default for MiddlewareRegistry {
    fn default() -> Self {
        let mut registry = Self {
            factories: HashMap::with_capacity(8),
        };
        registry.register("request_id", Box::new(request_id::build));
        registry.register("require_header", Box::new(require_header::build));
        registry.register("headers", Box::new(set_headers::build));
        registry.register("cors", Box::new(cors::build));
        registry.register("rate_limit", Box::new(rate_limit::build));
        registry.register("redirect", Box::new(redirect::build));
        registry
    }
}

impl MiddlewareRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or replace a middleware factory.
    pub fn register(&mut self, name: &'static str, factory: Factory) {
        self.factories.insert(name, factory);
    }

    /// Compile a configuration entry into a middleware instance.
    pub fn build(
        &self,
        spec: &crate::config::MiddlewareSpec,
    ) -> Result<Arc<dyn Middleware>, MiddlewareError> {
        let factory = self
            .factories
            .get(spec.name.as_str())
            .ok_or_else(|| MiddlewareError::Unknown(spec.name.clone()))?;
        factory(&spec.options)
    }
}

/// Parse middleware options, mapping serde errors to [`MiddlewareError`].
pub fn parse_options<T>(name: &str, options: &ConfigValue) -> Result<T, MiddlewareError>
where
    T: serde::de::DeserializeOwned + Default,
{
    if options.is_null() {
        return Ok(T::default());
    }
    T::deserialize(options.clone()).map_err(|err| MiddlewareError::InvalidConfig {
        name: name.to_string(),
        reason: err.to_string(),
    })
}
