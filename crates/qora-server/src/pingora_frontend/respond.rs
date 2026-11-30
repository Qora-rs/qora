use bytes::Bytes;
use qora_core::ImmediateResponse;
use http::{header, HeaderValue, StatusCode};
use pingora::http::ResponseHeader;
use pingora::proxy::Session;
use pingora::Result;

/// Send a middleware/short-circuit response.
pub async fn send(session: &mut Session, response: ImmediateResponse) -> Result<()> {
    let mut header =
        ResponseHeader::build(response.status.as_u16(), Some(response.headers.len() + 2))?;
    for (name, value) in response.headers.iter() {
        header.append_header(name.clone(), value.clone())?;
    }
    header.insert_header(header::CONTENT_LENGTH, response.body.len().to_string())?;
    let empty = response.body.is_empty();
    session
        .write_response_header(Box::new(header), empty)
        .await?;
    if !empty {
        session
            .write_response_body(Some(response.body), true)
            .await?;
    }
    Ok(())
}

/// Plain-text response helper used for qora-generated errors.
pub fn plain(status: StatusCode, body: &'static str) -> ImmediateResponse {
    let mut response = ImmediateResponse::with_body(status, Bytes::from_static(body.as_bytes()));
    response.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
        .headers
        .insert("x-qora", HeaderValue::from_static("qora"));
    response
}

/// Plain HTTP → HTTPS: 301 for GET/HEAD (SEO-friendly), 308 otherwise (method and body kept).
/// `host` may carry a port (dropped); `https_port` other than 443 is written into the location.
/// `None` when the host or target is not a valid header value.
pub fn https_redirect(
    method: &http::Method,
    host: &str,
    path_and_query: &str,
    https_port: u16,
) -> Option<ImmediateResponse> {
    let authority = host.parse::<http::uri::Authority>().ok()?;
    let name = authority.host();
    if name.is_empty() || host.contains('@') || !path_and_query.starts_with('/') {
        return None;
    }
    let port = if https_port == 443 {
        String::new()
    } else {
        format!(":{https_port}")
    };
    let location = HeaderValue::from_str(&format!("https://{name}{port}{path_and_query}")).ok()?;
    let status = if matches!(*method, http::Method::GET | http::Method::HEAD) {
        StatusCode::MOVED_PERMANENTLY
    } else {
        StatusCode::PERMANENT_REDIRECT
    };
    let mut response = ImmediateResponse::new(status);
    response.headers.insert(header::LOCATION, location);
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::https_redirect;
    use http::Method;

    fn location(method: Method, host: &str, path: &str, port: u16) -> Option<(u16, String)> {
        https_redirect(&method, host, path, port).map(|r| {
            (
                r.status.as_u16(),
                r.headers[http::header::LOCATION]
                    .to_str()
                    .unwrap()
                    .to_owned(),
            )
        })
    }

    #[test]
    fn redirects_to_https() {
        assert_eq!(
            location(Method::GET, "app.example.com", "/portal/?a=1", 443),
            Some((301, "https://app.example.com/portal/?a=1".into()))
        );
        assert_eq!(
            location(Method::HEAD, "app.example.com:80", "/", 443),
            Some((301, "https://app.example.com/".into()))
        );
        assert_eq!(
            location(Method::POST, "app.example.com", "/x", 8443),
            Some((308, "https://app.example.com:8443/x".into()))
        );
        assert_eq!(
            location(Method::GET, "[::1]:80", "/", 443),
            Some((301, "https://[::1]/".into()))
        );
        assert_eq!(location(Method::GET, "", "/", 443), None);
        assert_eq!(location(Method::GET, "a\nb", "/", 443), None);
    }
}
