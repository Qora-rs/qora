//! CORS middleware.

use std::sync::Arc;

use http::{header, HeaderName, HeaderValue, Method, StatusCode};
use serde::Deserialize;

use crate::config::ConfigValue;
use crate::error::MiddlewareError;
use crate::middleware::{parse_options, Middleware};
use crate::request::{Decision, HeaderViewMut, ImmediateResponse, RequestView, ResponseView};

#[derive(Debug, Deserialize)]
#[serde(default)]
struct Options {
    origins: Vec<String>,
    methods: String,
    headers: String,
    expose_headers: String,
    max_age: u64,
    credentials: bool,
    timing_allow_origin: bool,
    cross_origin_resource_policy: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            origins: vec!["*".to_string()],
            methods: "GET, POST, PUT, PATCH, DELETE, OPTIONS".to_string(),
            headers: "*".to_string(),
            expose_headers: String::new(),
            max_age: 86_400,
            credentials: false,
            timing_allow_origin: true,
            cross_origin_resource_policy: Some("cross-origin".to_string()),
        }
    }
}

pub struct Cors {
    /// `None` means "any origin" (`*`).
    origins: Option<Box<[Box<str>]>>,
    allow_wildcard: bool,
    methods: HeaderValue,
    headers: HeaderValue,
    expose_headers: Option<HeaderValue>,
    max_age: HeaderValue,
    credentials: bool,
    timing_allow_origin: bool,
    cross_origin_resource_policy: Option<HeaderValue>,
}

impl Middleware for Cors {
    fn contract(&self, request: bool) -> Option<crate::middleware::v1::Contract> {
        use crate::middleware::v1::{Contract, Read, Write};
        Some(if request {
            Contract::new(&[Read::Headers, Read::Method], &[Write::Respond])
        } else {
            Contract::new(&[Read::Origin, Read::Headers], &[Write::Headers])
        })
    }
    #[inline]
    fn name(&self) -> &'static str {
        "cors"
    }

    fn on_request(&self, req: &mut RequestView<'_>) -> Decision {
        if req.method != Method::OPTIONS || !req.headers.has_header("access-control-request-method")
        {
            return Decision::Continue;
        }
        let origin = match req.headers.header(header::ORIGIN.as_str()) {
            Some(origin) => origin,
            None => return Decision::Continue,
        };
        let Some(allow_origin) = self.allow_origin(origin) else {
            return Decision::Respond(ImmediateResponse::new(StatusCode::FORBIDDEN));
        };
        let mut response = ImmediateResponse::new(StatusCode::NO_CONTENT);
        set(
            &mut response.headers,
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            &allow_origin,
        );
        set(
            &mut response.headers,
            header::ACCESS_CONTROL_ALLOW_METHODS,
            &self.methods,
        );
        set(
            &mut response.headers,
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            &self.headers,
        );
        set(
            &mut response.headers,
            header::ACCESS_CONTROL_MAX_AGE,
            &self.max_age,
        );
        append_vary(&mut response.headers);
        if self.credentials {
            set(
                &mut response.headers,
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                &HeaderValue::from_static("true"),
            );
        }
        self.set_resource_headers(&mut response.headers);
        Decision::Respond(response)
    }

    fn on_response(&self, resp: &mut ResponseView<'_>) {
        let Some(origin) = resp.origin else {
            return;
        };
        let Some(allow_origin) = self.allow_origin(origin) else {
            return;
        };
        set(
            resp.headers,
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            &allow_origin,
        );
        append_vary_headers(resp.headers);
        if self.credentials {
            set(
                resp.headers,
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                &HeaderValue::from_static("true"),
            );
        }
        if let Some(expose) = &self.expose_headers {
            set(resp.headers, header::ACCESS_CONTROL_EXPOSE_HEADERS, expose);
        }
        self.set_resource_headers(resp.headers);
    }
}

impl Cors {
    fn set_resource_headers(&self, headers: &mut dyn HeaderViewMut) {
        if self.timing_allow_origin {
            set(
                headers,
                HeaderName::from_static("timing-allow-origin"),
                &HeaderValue::from_static("*"),
            );
        }
        if let Some(policy) = &self.cross_origin_resource_policy {
            set(
                headers,
                HeaderName::from_static("cross-origin-resource-policy"),
                policy,
            );
        }
    }

    #[inline]
    fn allow_origin(&self, origin: &HeaderValue) -> Option<HeaderValue> {
        if self.allow_wildcard && !self.credentials {
            return Some(HeaderValue::from_static("*"));
        }
        let origins = self.origins.as_ref()?;
        let origin_str = origin.to_str().ok()?;
        if origins.iter().any(|allowed| allowed.as_ref() == origin_str) {
            Some(origin.clone())
        } else {
            None
        }
    }
}

#[inline]
fn set(headers: &mut dyn HeaderViewMut, name: HeaderName, value: &HeaderValue) {
    headers.set_header(name, value.clone());
}

#[inline]
fn append_vary(headers: &mut dyn HeaderViewMut) {
    append_vary_headers(headers);
}

fn append_vary_headers(headers: &mut dyn HeaderViewMut) {
    if headers.header("vary").is_none() {
        headers.set_header(header::VARY, HeaderValue::from_static("Origin"));
    }
}

pub fn build(options: &ConfigValue) -> Result<Arc<dyn Middleware>, MiddlewareError> {
    let opts: Options = parse_options("cors", options)?;
    let (origins, allow_wildcard) = if opts.origins.iter().any(|o| o == "*") {
        (None, true)
    } else {
        (
            Some(
                opts.origins
                    .into_iter()
                    .map(String::into_boxed_str)
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            ),
            false,
        )
    };
    let methods =
        HeaderValue::from_str(&opts.methods).map_err(|e| MiddlewareError::InvalidConfig {
            name: "cors".to_string(),
            reason: format!("invalid methods: {e}"),
        })?;
    let headers_value =
        HeaderValue::from_str(&opts.headers).map_err(|e| MiddlewareError::InvalidConfig {
            name: "cors".to_string(),
            reason: format!("invalid headers: {e}"),
        })?;
    let expose_headers = if opts.expose_headers.is_empty() {
        None
    } else {
        Some(HeaderValue::from_str(&opts.expose_headers).map_err(|e| {
            MiddlewareError::InvalidConfig {
                name: "cors".to_string(),
                reason: format!("invalid expose_headers: {e}"),
            }
        })?)
    };
    let max_age = HeaderValue::from_str(&opts.max_age.to_string()).expect("digits");
    let cross_origin_resource_policy = match opts.cross_origin_resource_policy.as_deref() {
        Some(value) if !value.is_empty() => {
            Some(
                HeaderValue::from_str(value).map_err(|err| MiddlewareError::InvalidConfig {
                    name: "cors".to_string(),
                    reason: format!("invalid cross_origin_resource_policy: {err}"),
                })?,
            )
        }
        _ => None,
    };
    Ok(Arc::new(Cors {
        origins,
        allow_wildcard,
        methods,
        headers: headers_value,
        expose_headers,
        max_age,
        credentials: opts.credentials,
        timing_allow_origin: opts.timing_allow_origin,
        cross_origin_resource_policy,
    }))
}
