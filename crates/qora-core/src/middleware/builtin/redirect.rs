use std::sync::Arc;

use http::{header, HeaderValue, Method, StatusCode, Uri};
use regex::Regex;
use serde::Deserialize;

use crate::config::ConfigValue;
use crate::error::MiddlewareError;
use crate::middleware::{parse_options, Middleware};
use crate::request::{Decision, ImmediateResponse, RequestView};

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Options {
    regex: Option<String>,
    location: String,
    permanent: bool,
}

struct Redirect {
    regex: Option<Regex>,
    location: String,
    permanent: bool,
}

pub fn build(options: &ConfigValue) -> Result<Arc<dyn Middleware>, MiddlewareError> {
    let options: Options = parse_options("redirect", options)?;
    let invalid = |reason| MiddlewareError::InvalidConfig {
        name: "redirect".into(),
        reason,
    };
    if !valid_location(&options.location) {
        return Err(invalid(
            "location must be an absolute path or an HTTP(S) URL".into(),
        ));
    }
    let regex = options
        .regex
        .as_deref()
        .map(Regex::new)
        .transpose()
        .map_err(|err| invalid(err.to_string()))?;
    Ok(Arc::new(Redirect {
        regex,
        location: options.location,
        permanent: options.permanent,
    }))
}

impl Middleware for Redirect {
    fn contract(&self, request: bool) -> Option<crate::middleware::v1::Contract> {
        use crate::middleware::v1::{Contract, Read, Write};
        request.then(|| Contract::new(&[Read::Path, Read::Method], &[Write::Respond]))
    }
    fn name(&self) -> &'static str {
        "redirect"
    }

    fn on_request(&self, request: &mut RequestView<'_>) -> Decision {
        let target = match &self.regex {
            Some(regex) => {
                let Some(captures) = regex.captures(request.path) else {
                    return Decision::Continue;
                };
                let mut target = String::new();
                captures.expand(&self.location, &mut target);
                target
            }
            None => self.location.clone(),
        };
        if !valid_location(&target) {
            return Decision::Respond(ImmediateResponse::new(StatusCode::BAD_REQUEST));
        }
        let Ok(target) = HeaderValue::from_str(&target) else {
            return Decision::Respond(ImmediateResponse::new(StatusCode::BAD_REQUEST));
        };
        let status = match (
            self.permanent,
            matches!(*request.method, Method::GET | Method::HEAD),
        ) {
            (true, true) => StatusCode::MOVED_PERMANENTLY,
            (true, false) => StatusCode::PERMANENT_REDIRECT,
            (false, true) => StatusCode::FOUND,
            (false, false) => StatusCode::TEMPORARY_REDIRECT,
        };
        let mut response = ImmediateResponse::new(status);
        response.headers.insert(header::LOCATION, target);
        Decision::Respond(response)
    }
}

fn valid_location(value: &str) -> bool {
    if value.starts_with('/') && !value.starts_with("//") {
        return !value.contains('\\');
    }
    value.parse::<Uri>().is_ok_and(|uri| {
        matches!(uri.scheme_str(), Some("http" | "https"))
            && uri
                .authority()
                .is_some_and(|authority| !authority.as_str().contains(['@', '$', '\\']))
    })
}
