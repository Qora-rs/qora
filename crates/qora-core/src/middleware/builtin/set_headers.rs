//! Static header rules, request and response side.

use std::collections::BTreeMap;
use std::sync::Arc;

use http::{HeaderName, HeaderValue};
use serde::Deserialize;

use crate::config::ConfigValue;
use crate::error::MiddlewareError;
use crate::middleware::{parse_options, Middleware};
use crate::request::{Decision, RequestView, ResponseView};

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Options {
    set: BTreeMap<String, String>,
    remove: Vec<String>,
    response_set: BTreeMap<String, String>,
    response_remove: Vec<String>,
}

struct HeaderRule {
    set: Box<[(HeaderName, HeaderValue)]>,
    remove: Box<[HeaderName]>,
}

pub struct HeaderRules {
    request: HeaderRule,
    response: HeaderRule,
}

impl Middleware for HeaderRules {
    fn contract(&self, request: bool) -> Option<crate::middleware::v1::Contract> {
        use crate::middleware::v1::{Contract, Write};
        let rule = if request {
            &self.request
        } else {
            &self.response
        };
        (!rule.set.is_empty() || !rule.remove.is_empty())
            .then(|| Contract::new(&[], &[Write::Headers]))
    }
    #[inline]
    fn name(&self) -> &'static str {
        "headers"
    }

    #[inline]
    fn on_request(&self, req: &mut RequestView<'_>) -> Decision {
        apply(&self.request, req.headers);
        Decision::Continue
    }

    #[inline]
    fn on_response(&self, resp: &mut ResponseView<'_>) {
        apply(&self.response, resp.headers);
    }
}

#[inline]
fn apply(rule: &HeaderRule, headers: &mut dyn crate::request::HeaderViewMut) {
    for name in rule.remove.iter() {
        headers.remove_header(name.as_str());
    }
    for (name, value) in rule.set.iter() {
        headers.set_header(name.clone(), value.clone());
    }
}

fn build_side(
    name: &'static str,
    set: BTreeMap<String, String>,
    remove: Vec<String>,
) -> Result<HeaderRule, MiddlewareError> {
    let mut set_out = Vec::with_capacity(set.len());
    for (key, value) in set {
        let header_name = HeaderName::from_bytes(key.as_bytes()).map_err(|err| {
            MiddlewareError::InvalidConfig {
                name: name.to_string(),
                reason: format!("invalid header name {key:?}: {err}"),
            }
        })?;
        let header_value =
            HeaderValue::from_str(&value).map_err(|err| MiddlewareError::InvalidConfig {
                name: name.to_string(),
                reason: format!("invalid value for {key:?}: {err}"),
            })?;
        set_out.push((header_name, header_value));
    }
    let mut remove_out = Vec::with_capacity(remove.len());
    for key in remove {
        remove_out.push(HeaderName::from_bytes(key.as_bytes()).map_err(|err| {
            MiddlewareError::InvalidConfig {
                name: name.to_string(),
                reason: format!("invalid header name {key:?}: {err}"),
            }
        })?);
    }
    Ok(HeaderRule {
        set: set_out.into_boxed_slice(),
        remove: remove_out.into_boxed_slice(),
    })
}

pub fn build(options: &ConfigValue) -> Result<Arc<dyn Middleware>, MiddlewareError> {
    let opts: Options = parse_options("headers", options)?;
    Ok(Arc::new(HeaderRules {
        request: build_side("headers", opts.set, opts.remove)?,
        response: build_side("headers", opts.response_set, opts.response_remove)?,
    }))
}
