//! Shared HTTPS policy for periodic snapshots and executable artifacts.
use anyhow::ensure;
use std::io::Read;

pub fn checked_url(url: &str, hosts: &[String]) -> anyhow::Result<reqwest::Url> {
    let url = reqwest::Url::parse(url)?;
    ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.host_str().is_some_and(|host| hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(host))),
        "plugin URL requires HTTPS and an explicitly allowed host"
    );
    Ok(url)
}

pub fn bounded(reader: impl Read, max: usize) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "plugin resource too large");
    Ok(bytes)
}

pub fn fetch(url: reqwest::Url, max: usize) -> anyhow::Result<Vec<u8>> {
    let response = reqwest::blocking::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()?
        .get(url)
        .send()
        .map_err(|e| e.without_url())?;
    ensure!(
        response.status() == http::StatusCode::OK,
        "plugin download returned {}",
        response.status()
    );
    bounded(response, max)
}
