//! Response compression shared by the Pingora and H3 front-ends.
//!
//! The policy is resolved at config compile time. When it is absent, callers
//! skip this module entirely, so the optional feature has no hot-path cost for
//! routes that do not enable it.

use http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    TRAILER,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use pingora::http::RequestHeader;
use pingora::protocols::http::compression::{
    Algorithm as PingoraAlgorithm, ResponseCompressionCtx,
};
use qora_core::compression::{CompressionAlgorithm as PolicyAlgorithm, CompressionPolicy};

/// Build a per-response compression context from the route policy and the
/// client's `Accept-Encoding`.
pub fn build_ctx(
    policy: &CompressionPolicy,
    accept_encoding: Option<&HeaderValue>,
    method: &Method,
) -> Option<ResponseCompressionCtx> {
    if method == Method::HEAD {
        return None;
    }
    let filtered_accept_encoding = filter_accept_encoding(accept_encoding?, policy)?;
    let mut ctx = ResponseCompressionCtx::new(policy.level, false, false);
    for algorithm in [
        PingoraAlgorithm::Gzip,
        PingoraAlgorithm::Brotli,
        PingoraAlgorithm::Zstd,
    ] {
        let policy_algorithm = match algorithm {
            PingoraAlgorithm::Gzip => PolicyAlgorithm::Gzip,
            PingoraAlgorithm::Brotli => PolicyAlgorithm::Brotli,
            PingoraAlgorithm::Zstd => PolicyAlgorithm::Zstd,
            _ => continue,
        };
        let level = if policy.allows(policy_algorithm) {
            policy.level
        } else {
            0
        };
        ctx.adjust_algorithm_level(algorithm, level);
    }
    // The context only needs the request headers that affect negotiation.
    let mut request = RequestHeader::build(method.clone(), b"/", None).ok()?;
    request
        .insert_header(
            ACCEPT_ENCODING,
            HeaderValue::from_str(&filtered_accept_encoding).ok()?,
        )
        .ok()?;
    ctx.request_filter(&request);
    Some(ctx)
}

/// Keep only client-accepted encodings that this route allows. Pingora's
/// compressor picks the first entry in `Accept-Encoding` without checking
/// whether that algorithm has a nonzero level, so the header must be filtered
/// before it reaches the compression context.
fn filter_accept_encoding(value: &HeaderValue, policy: &CompressionPolicy) -> Option<String> {
    let text = value.to_str().ok()?;
    let mut out: Vec<&'static str> = Vec::new();
    for item in text.split(',') {
        let mut parts = item.split(';');
        let coding = parts.next()?.trim().to_ascii_lowercase();
        if coding.is_empty() {
            continue;
        }
        let mut allowed = true;
        for parameter in parts {
            let Some((name, value)) = parameter.split_once('=') else {
                continue;
            };
            if name.trim().eq_ignore_ascii_case("q")
                && value
                    .trim()
                    .parse::<f32>()
                    .is_ok_and(|quality| quality <= 0.0)
            {
                allowed = false;
            }
        }
        if !allowed {
            continue;
        }
        if coding == "*" {
            for algorithm in policy.algorithms.iter() {
                if !out.contains(&algorithm.as_str()) {
                    out.push(algorithm.as_str());
                }
            }
            continue;
        }
        let algorithm = match coding.as_str() {
            "gzip" | "x-gzip" => PolicyAlgorithm::Gzip,
            "br" => PolicyAlgorithm::Brotli,
            "zstd" => PolicyAlgorithm::Zstd,
            _ => continue,
        };
        if policy.allows(algorithm) && !out.contains(&algorithm.as_str()) {
            out.push(algorithm.as_str());
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out.join(", "))
    }
}

/// Whether this response may be transformed. The caller performs this check
/// before `response_header_filter`, because the context panics if fed a body
/// while still in the header phase.
pub fn response_eligible(
    policy: &CompressionPolicy,
    method: &Method,
    status: StatusCode,
    headers: &HeaderMap,
) -> bool {
    if method == Method::HEAD {
        return false;
    }
    if status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || status == StatusCode::PARTIAL_CONTENT
        || status == StatusCode::SWITCHING_PROTOCOLS
    {
        return false;
    }
    if headers.contains_key(CONTENT_ENCODING)
        || headers.contains_key(CONTENT_RANGE)
        || headers.contains_key(TRAILER)
        || headers.contains_key("accept-ranges")
    {
        return false;
    }
    if let Some(cache_control) = headers.get(CACHE_CONTROL) {
        if let Ok(value) = cache_control.to_str() {
            if value
                .split(',')
                .any(|directive| directive.trim().eq_ignore_ascii_case("no-transform"))
            {
                return false;
            }
        }
    }
    if let Some(content_type) = headers.get(CONTENT_TYPE) {
        if let Ok(value) = content_type.to_str() {
            let kind = value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            // Pingora's proxy path has no completion hook for pending encoder
            // bytes, so responses that may end with HTTP trailers must stay
            // uncompressed. gRPC always uses trailers.
            if kind == "text/event-stream" || kind.starts_with("application/grpc") {
                return false;
            }
        }
    }
    if let Some(content_length) = headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
    {
        if content_length == 0 || content_length < policy.min_size {
            return false;
        }
    }
    true
}

/// Copy ordinary HTTP headers into a Pingora response header.
pub fn pingora_response_header(
    status: StatusCode,
    headers: &HeaderMap,
) -> pingora::Result<pingora::http::ResponseHeader> {
    let mut response = pingora::http::ResponseHeader::build(status.as_u16(), Some(headers.len()))?;
    for (name, value) in headers.iter() {
        response.append_header(name.clone(), value.clone())?;
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qora_core::compression::parse_policy;

    fn make_policy(value: qora_core::config::ConfigValue) -> CompressionPolicy {
        parse_policy(&value).unwrap().unwrap()
    }

    #[test]
    fn filters_client_encodings_by_policy() {
        let policy = make_policy(qora_core::config::ConfigValue::map([(
            "algorithms",
            "gzip,br".into(),
        )]));
        let value = HeaderValue::from_static("deflate, gzip, br");
        assert_eq!(
            filter_accept_encoding(&value, &policy).as_deref(),
            Some("gzip, br")
        );

        let gzip_only = make_policy(qora_core::config::ConfigValue::map([(
            "algorithms",
            "gzip".into(),
        )]));
        assert_eq!(
            filter_accept_encoding(&HeaderValue::from_static("br, gzip"), &gzip_only).as_deref(),
            Some("gzip")
        );
    }

    #[test]
    fn honors_wildcard_and_zero_quality() {
        let policy = make_policy(qora_core::config::ConfigValue::map([(
            "algorithms",
            "br,gzip".into(),
        )]));
        assert_eq!(
            filter_accept_encoding(&HeaderValue::from_static("*"), &policy).as_deref(),
            Some("br, gzip")
        );
        assert_eq!(
            filter_accept_encoding(&HeaderValue::from_static("gzip;q=0, br;q=0.5"), &policy)
                .as_deref(),
            Some("br")
        );
        assert!(filter_accept_encoding(&HeaderValue::from_static("deflate"), &policy).is_none());
    }

    #[test]
    fn response_eligibility_checks_size_headers_and_method() {
        let policy = make_policy(qora_core::config::ConfigValue::map([(
            "min_size",
            1024u64.into(),
        )]));
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("2048"));
        assert!(response_eligible(
            &policy,
            &Method::GET,
            StatusCode::OK,
            &headers
        ));
        assert!(!response_eligible(
            &policy,
            &Method::HEAD,
            StatusCode::OK,
            &headers
        ));
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("512"));
        assert!(!response_eligible(
            &policy,
            &Method::GET,
            StatusCode::OK,
            &headers
        ));
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert!(!response_eligible(
            &policy,
            &Method::GET,
            StatusCode::OK,
            &headers
        ));
    }
}
