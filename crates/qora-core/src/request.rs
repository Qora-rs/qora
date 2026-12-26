//! Transport-neutral request/response views used by middleware.

use std::net::SocketAddr;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};

/// Read-only header access shared by `http::HeaderMap`, Pingora header types
/// and any custom adapter.
pub trait HeaderView {
    /// Return the first value for `name`.
    fn header(&self, name: &str) -> Option<&HeaderValue>;

    /// True when the header exists.
    #[inline]
    fn has_header(&self, name: &str) -> bool {
        self.header(name).is_some()
    }
}

/// Mutable header access. Implementations must be cheap: this is on the
/// request hot path.
pub trait HeaderViewMut: HeaderView + Send {
    /// Insert `value`, replacing previous values.
    fn set_header(&mut self, name: HeaderName, value: HeaderValue) -> Option<HeaderValue>;
    /// Remove all values for `name`.
    fn remove_header(&mut self, name: &str);
}

impl HeaderView for HeaderMap {
    #[inline]
    fn header(&self, name: &str) -> Option<&HeaderValue> {
        self.get(name)
    }
}

impl HeaderViewMut for HeaderMap {
    #[inline]
    fn set_header(&mut self, name: HeaderName, value: HeaderValue) -> Option<HeaderValue> {
        self.insert(name, value)
    }

    #[inline]
    fn remove_header(&mut self, name: &str) {
        self.remove(name);
    }
}

/// Client protocol that delivered the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Http1,
    Http2,
    Http3,
}

impl Protocol {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http1 => "http/1.1",
            Self::Http2 => "h2",
            Self::Http3 => "h3",
        }
    }
}

/// Borrowed request view handed to request middleware.
pub struct RequestView<'a> {
    pub method: &'a Method,
    pub path: &'a str,
    pub headers: &'a mut dyn HeaderViewMut,
    pub peer: SocketAddr,
    pub protocol: Protocol,
}

/// Borrowed response view handed to response middleware.
pub struct ResponseView<'a> {
    pub status: &'a mut StatusCode,
    pub headers: &'a mut dyn HeaderViewMut,
    pub protocol: Protocol,
    /// Downstream `Origin` header, when present. Needed by CORS-style
    /// middleware which must echo the origin on the response.
    pub origin: Option<&'a HeaderValue>,
}

/// Response produced directly by a middleware, skipping the upstream call.
#[derive(Debug)]
pub struct ImmediateResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl ImmediateResponse {
    #[inline]
    pub fn new(status: StatusCode) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            body: Bytes::new(),
        }
    }

    #[inline]
    pub fn with_body(status: StatusCode, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            body: body.into(),
        }
    }
}

/// Result of a request middleware.
pub enum Decision {
    Rewrite(http::uri::PathAndQuery),
    Reroute(http::uri::PathAndQuery),
    /// Continue with the next middleware and finally the upstream.
    Continue,
    /// Send this response immediately.
    Respond(ImmediateResponse),
}
