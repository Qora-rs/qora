//! Header adapters bridging Pingora's case-preserving headers to the
//! transport-neutral middleware interface.

use qora_core::{HeaderView, HeaderViewMut};
use http::{HeaderName, HeaderValue};
use pingora::http::{RequestHeader, ResponseHeader};

pub struct PingoraRequestHeaders<'a>(pub &'a mut RequestHeader);

impl HeaderView for PingoraRequestHeaders<'_> {
    #[inline]
    fn header(&self, name: &str) -> Option<&HeaderValue> {
        self.0.headers.get(name)
    }
}

impl HeaderViewMut for PingoraRequestHeaders<'_> {
    #[inline]
    fn set_header(&mut self, name: HeaderName, value: HeaderValue) -> Option<HeaderValue> {
        let _ = self.0.insert_header(name, value);
        None
    }

    #[inline]
    fn remove_header(&mut self, name: &str) {
        self.0.remove_header(name);
    }
}

pub struct PingoraResponseHeaders<'a>(pub &'a mut ResponseHeader);

impl HeaderView for PingoraResponseHeaders<'_> {
    #[inline]
    fn header(&self, name: &str) -> Option<&HeaderValue> {
        self.0.headers.get(name)
    }
}

impl HeaderViewMut for PingoraResponseHeaders<'_> {
    #[inline]
    fn set_header(&mut self, name: HeaderName, value: HeaderValue) -> Option<HeaderValue> {
        let _ = self.0.insert_header(name, value);
        None
    }

    #[inline]
    fn remove_header(&mut self, name: &str) {
        self.0.remove_header(name);
    }
}
