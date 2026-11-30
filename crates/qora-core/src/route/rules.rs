use std::borrow::Cow;

use http::{header::HeaderName, HeaderMap, Method, Uri};
use regex::Regex;

use crate::config::{PathRewrite, RouteRules};
use crate::error::RouteError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryPoint {
    Http,
    Https,
    Quic,
}

impl EntryPoint {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Quic => "quic",
        }
    }
}

#[derive(Debug)]
pub(super) struct Rules {
    pub priority: i32,
    entrypoints: Vec<String>,
    host: Option<Regex>,
    path: Option<Regex>,
    methods: Vec<Method>,
    headers: Vec<(HeaderName, String)>,
    header_regex: Vec<(HeaderName, Regex)>,
    query: Vec<(String, String)>,
}

impl Rules {
    pub fn compile(spec: &RouteRules) -> Result<Self, RouteError> {
        for name in &spec.entrypoints {
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            {
                return Err(RouteError::InvalidRule(format!(
                    "invalid entrypoint name {name:?}"
                )));
            }
        }
        let methods = spec
            .methods
            .iter()
            .map(|value| {
                value
                    .parse()
                    .map_err(|_| RouteError::InvalidRule(format!("invalid method {value:?}")))
            })
            .collect::<Result<_, _>>()?;
        let headers = spec
            .headers
            .iter()
            .map(|(name, value)| Ok((header_name(name)?, value.clone())))
            .collect::<Result<_, _>>()?;
        let header_regex = spec
            .header_regex
            .iter()
            .map(|(name, pattern)| Ok((header_name(name)?, regex(pattern)?)))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            priority: spec.priority,
            entrypoints: spec.entrypoints.clone(),
            host: spec
                .host_regex
                .as_deref()
                .map(|pattern| regex(&format!("(?i:{pattern})")))
                .transpose()?,
            path: spec.path_regex.as_deref().map(regex).transpose()?,
            methods,
            headers,
            header_regex,
            query: spec
                .query
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        })
    }

    pub fn matches(
        &self,
        host: Option<&str>,
        uri: &Uri,
        method: &Method,
        headers: &HeaderMap,
        entrypoint: EntryPoint,
        name: Option<&str>,
    ) -> bool {
        (self.entrypoints.is_empty()
            || self
                .entrypoints
                .iter()
                .any(|entry| entry == entrypoint.as_str() || Some(entry.as_str()) == name))
            && (self.methods.is_empty() || self.methods.contains(method))
            && self
                .host
                .as_ref()
                .is_none_or(|pattern| host.is_some_and(|host| pattern.is_match(host)))
            && self
                .path
                .as_ref()
                .is_none_or(|pattern| pattern.is_match(uri.path()))
            && self.headers.iter().all(|(name, expected)| {
                headers
                    .get_all(name)
                    .iter()
                    .any(|value| value.as_bytes() == expected.as_bytes())
            })
            && self.header_regex.iter().all(|(name, pattern)| {
                headers
                    .get_all(name)
                    .iter()
                    .any(|value| value.to_str().is_ok_and(|value| pattern.is_match(value)))
            })
            && self.query.iter().all(|(name, value)| {
                uri.query().is_some_and(|query| {
                    query
                        .split('&')
                        .any(|pair| pair.split_once('=') == Some((name.as_str(), value.as_str())))
                })
            })
    }
}

#[derive(Debug)]
pub struct Rewrite {
    regex: Option<Regex>,
    replacement: String,
}

impl Rewrite {
    pub(super) fn compile(spec: &PathRewrite) -> Result<Self, RouteError> {
        if !spec.replacement.starts_with('/')
            || spec.replacement.starts_with("//")
            || spec.replacement.contains(['?', '#'])
        {
            return Err(RouteError::InvalidRule(
                "rewrite replacement must be an absolute path".into(),
            ));
        }
        Ok(Self {
            regex: spec.regex.as_deref().map(regex).transpose()?,
            replacement: spec.replacement.clone(),
        })
    }

    pub fn apply<'a>(&'a self, path: &'a str) -> Cow<'a, str> {
        match &self.regex {
            Some(regex) => regex.replace(path, &self.replacement),
            None => Cow::Borrowed(&self.replacement),
        }
    }
}

fn regex(pattern: &str) -> Result<Regex, RouteError> {
    Regex::new(pattern).map_err(|err| RouteError::InvalidRule(err.to_string()))
}

fn header_name(name: &str) -> Result<HeaderName, RouteError> {
    name.parse()
        .map_err(|_| RouteError::InvalidRule(format!("invalid header name {name:?}")))
}
