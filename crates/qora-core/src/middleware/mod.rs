//! Middleware foundation.
//!
//! Middleware is deliberately synchronous and allocation-light: it runs on the
//! request hot path of both front-ends. Anything that needs to await belongs in
//! the front-end (proxy) layer, not here.
//!
//! New middleware is registered through [`MiddlewareRegistry::register`], so a
//! deployment can add its own rules without touching the router.

use std::collections::HashMap;
use std::sync::Arc;

use crate::config::ConfigValue;

use crate::error::MiddlewareError;
use crate::request::{Decision, RequestView, ResponseView};

pub mod builtin;

use builtin::{cors, rate_limit, redirect, request_id, require_header, set_headers};

/// A compiled middleware instance, shared by every request of a route.
pub trait Middleware: Send + Sync + 'static {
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
pub(crate) fn parse_options<T>(name: &str, options: &ConfigValue) -> Result<T, MiddlewareError>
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
