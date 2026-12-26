//! Short browser cache for body-less GET responses, so identical requests are
//! not repeated right away. Upstream caching headers always win.

use http::{header, HeaderMap, HeaderValue, Method, StatusCode};

/// `Cache-Control` value for the configured lifetime; None when 0 (disabled).
pub fn header_value(secs: u64) -> Option<HeaderValue> {
    (secs > 0).then(|| HeaderValue::from_str(&format!("private, max-age={secs}")).ok())?
}

/// The cache key is the URL, so credentials must split cache entries.
pub const VARY: &str = "Authorization, Cookie";
pub const VARY_VALUE: HeaderValue = HeaderValue::from_static(VARY);

/// GET only; a GET carrying a body (Content-Length > 0 or Transfer-Encoding)
/// is never cached because the body is part of the request identity.
pub fn request_cacheable(method: &Method, headers: &HeaderMap) -> bool {
    if method != Method::GET || headers.contains_key(header::TRANSFER_ENCODING) {
        return false;
    }
    headers
        .get(header::CONTENT_LENGTH)
        .is_none_or(|value| value.as_bytes() == b"0")
}

/// A 200 response with no caching or per-user headers of its own.
pub fn response_eligible(status: StatusCode, headers: &HeaderMap) -> bool {
    status == StatusCode::OK
        && !headers.contains_key(header::CACHE_CONTROL)
        && !headers.contains_key(header::EXPIRES)
        && !headers.contains_key(header::SET_COOKIE)
}

/// Adds `Cache-Control` to an eligible response.
pub fn apply(status: StatusCode, headers: &mut HeaderMap, cache_control: &HeaderValue) {
    if response_eligible(status, headers) {
        headers.insert(header::CACHE_CONTROL, cache_control.clone());
        headers.append(header::VARY, VARY_VALUE.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(
                header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    #[test]
    fn request_rules() {
        assert!(request_cacheable(&Method::GET, &map(&[])));
        assert!(request_cacheable(
            &Method::GET,
            &map(&[("content-length", "0")])
        ));
        assert!(!request_cacheable(
            &Method::GET,
            &map(&[("content-length", "5")])
        ));
        assert!(!request_cacheable(
            &Method::GET,
            &map(&[("transfer-encoding", "chunked")])
        ));
        assert!(!request_cacheable(&Method::POST, &map(&[])));
    }

    #[test]
    fn response_rules() {
        let value = header_value(5).unwrap();
        let mut headers = map(&[]);
        apply(StatusCode::OK, &mut headers, &value);
        assert_eq!(headers[header::CACHE_CONTROL], "private, max-age=5");
        assert!(headers.contains_key(header::VARY));
        assert!(header_value(0).is_none());

        let mut headers = map(&[("cache-control", "no-store")]);
        apply(StatusCode::OK, &mut headers, &value);
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");

        let mut headers = map(&[("set-cookie", "a=b")]);
        apply(StatusCode::OK, &mut headers, &value);
        assert!(!headers.contains_key(header::CACHE_CONTROL));

        let mut headers = map(&[]);
        apply(StatusCode::NOT_FOUND, &mut headers, &value);
        assert!(headers.is_empty());
    }
}
