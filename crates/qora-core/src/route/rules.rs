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
    method_mask: u16,
    extra: Option<Box<Predicates>>,
}

/// Method-only routes don't need space for regexes or collections.
#[derive(Debug)]
struct Predicates {
    entrypoints: Box<[String]>,
    host: Option<Box<Regex>>,
    path: Option<Box<Regex>>,
    custom_methods: Box<[Method]>,
    headers: Box<[(HeaderName, String)]>,
    header_regex: Box<[(HeaderName, Regex)]>,
    query: Box<[(String, String)]>,
}

#[inline]
fn method_bit(method: &Method) -> u16 {
    if method == Method::GET {
        1 << 0
    } else if method == Method::POST {
        1 << 1
    } else if method == Method::PUT {
        1 << 2
    } else if method == Method::DELETE {
        1 << 3
    } else if method == Method::PATCH {
        1 << 4
    } else if method == Method::HEAD {
        1 << 5
    } else if method == Method::OPTIONS {
        1 << 6
    } else if method == Method::CONNECT {
        1 << 7
    } else if method == Method::TRACE {
        1 << 8
    } else {
        0
    }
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
        let mut method_mask = 0u16;
        let mut custom_methods = Vec::new();
        for value in &spec.methods {
            let method: Method = value
                .parse()
                .map_err(|_| RouteError::InvalidRule(format!("invalid method {value:?}")))?;
            let bit = method_bit(&method);
            if bit == 0 {
                custom_methods.push(method);
            } else {
                method_mask |= bit;
            }
        }
        let mut rules = Self {
            priority: spec.priority,
            method_mask,
            extra: None,
        };
        if custom_methods.is_empty()
            && spec.entrypoints.is_empty()
            && spec.host_regex.is_none()
            && spec.path_regex.is_none()
            && spec.headers.is_empty()
            && spec.header_regex.is_empty()
            && spec.query.is_empty()
        {
            return Ok(rules);
        }
        let headers = spec
            .headers
            .iter()
            .map(|(name, value)| Ok((header_name(name)?, value.clone())))
            .collect::<Result<Vec<_>, RouteError>>()?
            .into_boxed_slice();
        let header_regex = spec
            .header_regex
            .iter()
            .map(|(name, pattern)| Ok((header_name(name)?, regex(pattern)?)))
            .collect::<Result<Vec<_>, RouteError>>()?
            .into_boxed_slice();
        rules.extra = Some(Box::new(Predicates {
            entrypoints: spec.entrypoints.clone().into_boxed_slice(),
            host: spec
                .host_regex
                .as_deref()
                .map(|pattern| regex(&format!("(?i:{pattern})")).map(Box::new))
                .transpose()?,
            path: spec
                .path_regex
                .as_deref()
                .map(|pattern| regex(pattern).map(Box::new))
                .transpose()?,
            custom_methods: custom_methods.into_boxed_slice(),
            headers,
            header_regex,
            query: spec
                .query
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        }));
        Ok(rules)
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
        let Some(extra) = &self.extra else {
            return self.method_mask == 0 || self.method_mask & method_bit(method) != 0;
        };
        ((self.method_mask == 0 && extra.custom_methods.is_empty())
            || self.method_mask & method_bit(method) != 0
            || extra.custom_methods.contains(method))
            && (extra.entrypoints.is_empty()
                || extra
                    .entrypoints
                    .iter()
                    .any(|entry| entry == entrypoint.as_str() || Some(entry.as_str()) == name))
            && extra
                .host
                .as_ref()
                .is_none_or(|pattern| host.is_some_and(|host| pattern.is_match(host)))
            && extra
                .path
                .as_ref()
                .is_none_or(|pattern| pattern.is_match(uri.path()))
            && extra.headers.iter().all(|(name, expected)| {
                headers
                    .get_all(name)
                    .iter()
                    .any(|value| value.as_bytes() == expected.as_bytes())
            })
            && extra.header_regex.iter().all(|(name, pattern)| {
                headers
                    .get_all(name)
                    .iter()
                    .any(|value| value.to_str().is_ok_and(|value| pattern.is_match(value)))
            })
            && extra.query.iter().all(|(name, value)| {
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
