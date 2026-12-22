use std::net::IpAddr;
use std::sync::OnceLock;

use base64::prelude::{Engine, BASE64_STANDARD};
use bytes::Bytes;
use http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::Empty;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use qora_core::route::{Access, ForwardAuth};
use qora_core::ImmediateResponse;
use tokio::sync::Semaphore;

type AuthClient = Client<HttpsConnector<HttpConnector>, Empty<Bytes>>;
static AUTH_CLIENT: OnceLock<Option<AuthClient>> = OnceLock::new();
static PASSWORD_WORKERS: Semaphore = Semaphore::const_new(8);

pub struct AuthHeaders {
    pub remove_credentials: bool,
    pub replacements: Vec<(HeaderName, Option<HeaderValue>)>,
}

pub async fn authorize(
    policy: &Access,
    peer: IpAddr,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    https: bool,
) -> Result<AuthHeaders, Box<ImmediateResponse>> {
    if !policy.allowed_ips.is_empty()
        && !policy
            .allowed_ips
            .iter()
            .any(|network| network.contains(&peer))
    {
        return Err(Box::new(ImmediateResponse::new(StatusCode::FORBIDDEN)));
    }
    if let Some(users) = &policy.basic {
        let unauthorized = || {
            let mut response = ImmediateResponse::new(StatusCode::UNAUTHORIZED);
            response.headers.insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"qora\", charset=\"UTF-8\""),
            );
            Box::new(response)
        };
        let (user, password) = credentials(headers).ok_or_else(unauthorized)?;
        let hash = users.get(user.as_str()).ok_or_else(unauthorized)?.clone();
        let permit = PASSWORD_WORKERS
            .try_acquire()
            .map_err(|_| Box::new(ImmediateResponse::new(StatusCode::SERVICE_UNAVAILABLE)))?;
        // A cancelled request must still hold its permit until bcrypt finishes.
        let valid = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            bcrypt::non_truncating_verify(password, &hash).unwrap_or(false)
        })
        .await
        .unwrap_or(false);
        if !valid {
            return Err(unauthorized());
        }
    }
    if let Some(digest) = &policy.digest {
        digest.authorize(method, uri, headers)?;
    }
    let replacements = match &policy.forward {
        Some(forward) => check_forward(forward, peer, method, uri, headers, https).await?,
        None => Vec::new(),
    };
    Ok(AuthHeaders {
        remove_credentials: policy.basic.is_some() || policy.digest.is_some(),
        replacements,
    })
}

fn credentials(headers: &HeaderMap) -> Option<(String, Vec<u8>)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") || encoded.len() > 2048 {
        return None;
    }
    let decoded = BASE64_STANDARD.decode(encoded).ok()?;
    let split = decoded.iter().position(|byte| *byte == b':')?;
    Some((
        std::str::from_utf8(&decoded[..split]).ok()?.into(),
        decoded[split + 1..].to_vec(),
    ))
}

async fn check_forward(
    forward: &ForwardAuth,
    peer: IpAddr,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    https: bool,
) -> Result<Vec<(HeaderName, Option<HeaderValue>)>, Box<ImmediateResponse>> {
    let unavailable = || Box::new(ImmediateResponse::new(StatusCode::BAD_GATEWAY));
    let client = AUTH_CLIENT
        .get_or_init(|| {
            let connector = HttpsConnectorBuilder::new()
                .with_native_roots()
                .ok()?
                .https_or_http()
                .enable_http1()
                .enable_http2()
                .build();
            Some(Client::builder(TokioExecutor::new()).build(connector))
        })
        .as_ref()
        .ok_or_else(unavailable)?;
    let mut request = Request::new(Empty::new());
    *request.uri_mut() = forward.uri.clone();
    let output = request.headers_mut();
    for name in [header::AUTHORIZATION, header::COOKIE] {
        for value in headers.get_all(&name).iter() {
            output.append(name.clone(), value.clone());
        }
    }
    for (name, value) in [
        ("x-forwarded-for", peer.to_string().parse().ok()),
        (
            "x-forwarded-proto",
            Some(HeaderValue::from_static(if https {
                "https"
            } else {
                "http"
            })),
        ),
        (
            "x-forwarded-host",
            headers.get(header::HOST).cloned().or_else(|| {
                uri.authority()
                    .and_then(|value| value.as_str().parse().ok())
            }),
        ),
        ("x-forwarded-method", method.as_str().parse().ok()),
        (
            "x-forwarded-uri",
            uri.path_and_query()
                .and_then(|value| value.as_str().parse().ok()),
        ),
    ] {
        if let Some(value) = value {
            output.insert(name, value);
        }
    }
    let response = tokio::time::timeout(forward.timeout, client.request(request))
        .await
        .map_err(|_| unavailable())?
        .map_err(|err| {
            log::warn!("forward auth request failed: {err}");
            unavailable()
        })?;
    let status = response.status();
    if status.is_success() {
        return Ok(forward
            .response_headers
            .iter()
            .map(|name| (name.clone(), response.headers().get(name).cloned()))
            .collect());
    }
    let mut denied = ImmediateResponse::new(status);
    for name in [
        header::WWW_AUTHENTICATE,
        header::LOCATION,
        header::SET_COOKIE,
    ] {
        for value in response.headers().get_all(&name).iter() {
            denied.headers.append(name.clone(), value.clone());
        }
    }
    Err(Box::new(denied))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn basic_auth_verifies_bcrypt_and_strips_credentials() {
        let hash = bcrypt::hash("test-only", 4).unwrap();
        let policy = Access {
            allowed_ips: Vec::new(),
            basic: Some([("smoke".into(), hash.into())].into()),
            digest: None,
            forward: None,
        };
        let uri = Uri::from_static("/");
        for (value, allowed) in [
            ("Basic c21va2U6dGVzdC1vbmx5", true),
            ("Basic c21va2U6d3Jvbmc=", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, HeaderValue::from_static(value));
            let result = authorize(
                &policy,
                "127.0.0.1".parse().unwrap(),
                &Method::GET,
                &uri,
                &headers,
                true,
            )
            .await;
            if allowed {
                assert!(result.unwrap().remove_credentials);
            } else {
                assert!(
                    matches!(result, Err(response) if response.status == StatusCode::UNAUTHORIZED)
                );
            }
        }
    }
}
