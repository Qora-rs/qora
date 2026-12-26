//! Request id propagation.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use http::{HeaderName, HeaderValue};
use serde::Deserialize;

use crate::config::ConfigValue;
use crate::error::MiddlewareError;
use crate::middleware::{parse_options, Middleware};
use crate::request::{Decision, RequestView};

#[derive(Debug, Deserialize)]
#[serde(default)]
struct Options {
    header: String,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            header: "x-request-id".to_string(),
        }
    }
}

pub struct RequestId {
    header: HeaderName,
    counter: AtomicU64,
}

impl Middleware for RequestId {
    fn contract(&self, request: bool) -> Option<crate::middleware::v1::Contract> {
        use crate::middleware::v1::{Contract, Read, Write};
        request.then(|| Contract::new(&[Read::Headers], &[Write::Headers]))
    }
    #[inline]
    fn name(&self) -> &'static str {
        "request_id"
    }

    #[inline]
    fn on_request(&self, req: &mut RequestView<'_>) -> Decision {
        if !req.headers.has_header(self.header.as_str()) {
            let value = self.next_value();
            if let Ok(value) = HeaderValue::from_str(&value) {
                req.headers.set_header(self.header.clone(), value);
            }
        }
        Decision::Continue
    }
}

impl RequestId {
    #[inline]
    fn next_value(&self) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let seq = self.counter.fetch_add(1, Ordering::Relaxed);
        format!("{now:016x}{seq:08x}")
    }
}

pub fn build(options: &ConfigValue) -> Result<Arc<dyn Middleware>, MiddlewareError> {
    let opts: Options = parse_options("request_id", options)?;
    let header = HeaderName::from_bytes(opts.header.as_bytes()).map_err(|err| {
        MiddlewareError::InvalidConfig {
            name: "request_id".to_string(),
            reason: format!("invalid header {:?}: {err}", opts.header),
        }
    })?;
    Ok(Arc::new(RequestId {
        header,
        counter: AtomicU64::new(0),
    }))
}
