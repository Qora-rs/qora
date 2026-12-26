use http::{HeaderName, HeaderValue, Uri};
use qora_core::route::CompiledRoute;

pub const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
pub const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
pub const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
pub const X_FORWARDED_PREFIX: HeaderName = HeaderName::from_static("x-forwarded-prefix");
pub const X_REPLACED_PATH: HeaderName = HeaderName::from_static("x-replaced-path");

pub const INCOMING_FORWARDING: [&str; 8] = [
    "forwarded",
    "x-real-ip",
    "x-forwarded-for",
    "x-forwarded-port",
    "x-forwarded-prefix",
    "x-forwarded-server",
    "x-forwarded-uri",
    "x-forwarded-method",
];

pub fn has_incoming_forwarding(headers: &http::HeaderMap) -> bool {
    headers.keys().any(|name| {
        let name = name.as_str();
        name.starts_with("x-") && INCOMING_FORWARDING.contains(&name) || name == "forwarded"
    })
}

/// Preserve a trusted forwarding chain and move its formatted bytes into the header.
pub fn forwarded_for(headers: &http::HeaderMap, ip: std::net::IpAddr) -> HeaderValue {
    let value = match headers.get(&X_FORWARDED_FOR).and_then(|v| v.to_str().ok()) {
        Some(existing) if !existing.is_empty() => format!("{existing}, {ip}"),
        _ => ip.to_string(),
    };
    HeaderValue::from_maybe_shared(bytes::Bytes::from(value))
        .expect("visible ASCII and an IP address")
}

pub fn sticky_id<'a>(route: &CompiledRoute, headers: &'a http::HeaderMap) -> Option<&'a str> {
    let cookie = route.sticky_cookie.as_ref()?;
    headers
        .get_all(http::header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == cookie.name).then_some(value))
}

pub fn sticky_response(
    route: &CompiledRoute,
    endpoint: usize,
    request: &http::HeaderMap,
) -> Option<HeaderValue> {
    let cookie = route.sticky_cookie.as_ref()?;
    let id = &route.upstream.endpoints().get(endpoint)?.cookie_id;
    if sticky_id(route, request) == Some(id) {
        return None;
    }
    let secure = if cookie.secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{}={}; Path=/; HttpOnly; SameSite=Lax{secure}",
        cookie.name, id
    ))
    .ok()
}

pub fn rewritten_target(
    route: &CompiledRoute,
    uri: &Uri,
) -> Option<(String, Option<HeaderValue>, Option<HeaderValue>)> {
    let original = uri.path();
    let stripped = route.strip_prefix.as_ref().and_then(|prefix| {
        original
            .strip_prefix(prefix.as_ref())
            .map(|path| (prefix.as_ref(), path))
    });
    let path = stripped.map_or(
        original,
        |(_, path)| if path.is_empty() { "/" } else { path },
    );
    let rewritten = route.rewrite.as_ref().map(|rewrite| rewrite.apply(path));
    if rewritten.is_none() && stripped.is_none() {
        return None;
    }
    let path = rewritten.as_deref().unwrap_or(path);
    let mut target =
        String::with_capacity(path.len() + uri.query().map_or(0, |query| query.len() + 1) + 1);
    if !path.starts_with('/') {
        target.push('/');
    }
    target.push_str(path);
    if let Some(query) = uri.query() {
        target.push('?');
        target.push_str(query);
    }
    let prefix = stripped.and_then(|(prefix, _)| HeaderValue::from_str(prefix).ok());
    let replaced = rewritten
        .filter(|value| value.as_ref() != original)
        .and_then(|_| HeaderValue::from_str(original).ok());
    Some((target, prefix, replaced))
}
