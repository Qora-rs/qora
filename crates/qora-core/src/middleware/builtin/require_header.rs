//! Return 404 when the configured request header is missing or has a different value.

use std::sync::Arc;

use http::{HeaderName, HeaderValue, StatusCode};
use serde::Deserialize;

use crate::config::ConfigValue;
use crate::error::MiddlewareError;
use crate::middleware::{parse_options, Middleware};
use crate::request::{Decision, ImmediateResponse, RequestView};

#[derive(Debug, Default, Deserialize)]
struct Options {
    name: String,
    value: String,
}

pub struct RequireHeader {
    name: HeaderName,
    value: HeaderValue,
}

impl Middleware for RequireHeader {
    fn contract(&self, request: bool) -> Option<crate::middleware::v1::Contract> {
        use crate::middleware::v1::{Contract, Read, Write};
        request.then(|| Contract::new(&[Read::Headers], &[Write::Respond]))
    }
    #[inline]
    fn name(&self) -> &'static str {
        "require_header"
    }

    #[inline]
    fn on_request(&self, req: &mut RequestView<'_>) -> Decision {
        match req.headers.header(self.name.as_str()) {
            Some(value) if value == self.value => Decision::Continue,
            _ => Decision::Respond(ImmediateResponse::new(StatusCode::NOT_FOUND)),
        }
    }
}

pub fn build(options: &ConfigValue) -> Result<Arc<dyn Middleware>, MiddlewareError> {
    let opts: Options = parse_options("require_header", options)?;
    let name = HeaderName::from_bytes(opts.name.as_bytes()).map_err(|err| {
        MiddlewareError::InvalidConfig {
            name: "require_header".to_string(),
            reason: format!("invalid header name {:?}: {err}", opts.name),
        }
    })?;
    let value =
        HeaderValue::from_str(&opts.value).map_err(|err| MiddlewareError::InvalidConfig {
            name: "require_header".to_string(),
            reason: format!("invalid header value: {err}"),
        })?;
    Ok(Arc::new(RequireHeader { name, value }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderMap;

    fn request<'a>(
        headers: &'a mut HeaderMap,
        method: &'a http::Method,
        path: &'a str,
    ) -> RequestView<'a> {
        RequestView {
            method,
            path,
            headers,
            peer: "127.0.0.1:1234".parse().unwrap(),
            protocol: crate::request::Protocol::Http1,
        }
    }

    #[test]
    fn allows_exact_value_and_rejects_others() {
        let middleware = build(&ConfigValue::map([
            ("name", "X-Internal-Key".into()),
            ("value", "test-key".into()),
        ]))
        .unwrap();
        let method = http::Method::GET;
        let mut headers = HeaderMap::new();
        headers.insert("x-internal-key", HeaderValue::from_static("test-key"));
        assert!(matches!(
            middleware.on_request(&mut request(&mut headers, &method, "/")),
            Decision::Continue
        ));
        headers.insert("x-internal-key", HeaderValue::from_static("wrong"));
        assert!(matches!(
            middleware.on_request(&mut request(&mut headers, &method, "/")),
            Decision::Respond(_)
        ));
        let mut empty = HeaderMap::new();
        assert!(matches!(
            middleware.on_request(&mut request(&mut empty, &method, "/")),
            Decision::Respond(_)
        ));
    }
}
