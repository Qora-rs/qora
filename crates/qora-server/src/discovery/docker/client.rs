use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use qora_core::config::DockerConfig;

use super::container::Container;
use super::labels::collect_routes;
use super::{DockerClient, DockerError, DockerRoutes};

impl DockerClient {
    pub fn new(cfg: &DockerConfig) -> Self {
        Self {
            socket: cfg.socket.clone(),
            api_version: cfg.api_version.clone(),
        }
    }

    /// List running containers and derive routes from labels.
    pub fn list_routes(&self, cfg: &DockerConfig) -> Result<DockerRoutes, DockerError> {
        if !cfg.snapshots.is_empty() {
            if cfg.swarm_mode {
                return Err(DockerError::Snapshot(
                    "swarm mode is incompatible with snapshots".into(),
                ));
            }
            let mut containers = Vec::new();
            for path in &cfg.snapshots {
                let batch: Vec<Container> = serde_json::from_slice(&std::fs::read(path)?)?;
                if batch.is_empty() {
                    return Err(DockerError::Snapshot(format!(
                        "{}: empty export",
                        path.display()
                    )));
                }
                for container in batch {
                    let parsed = collect_routes(std::slice::from_ref(&container), cfg);
                    if parsed.routes.is_empty() || !parsed.errors.is_empty() {
                        return Err(DockerError::Snapshot(format!(
                            "{}: no valid route set for {}: {}",
                            path.display(),
                            container.name(),
                            parsed.errors.join("; ")
                        )));
                    }
                    containers.push(container);
                }
            }
            let result = collect_routes(&containers, cfg);
            if !result.errors.is_empty() {
                return Err(DockerError::Snapshot(result.errors.join("; ")));
            }
            return Ok(result);
        }
        if cfg.swarm_mode {
            return self.list_swarm_routes(cfg);
        }
        let body = self.get("/containers/json")?;
        let containers: Vec<Container> = serde_json::from_slice(&body)?;
        Ok(collect_routes(&containers, cfg))
    }

    pub(super) fn get(&self, path: &str) -> Result<Vec<u8>, DockerError> {
        let mut stream = UnixStream::connect(&self.socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let full_path = match &self.api_version {
            Some(version) if !version.is_empty() => {
                format!("/{}{}", version.trim_matches('/'), path)
            }
            _ => path.to_string(),
        };
        write!(
            stream,
            "GET {full_path} HTTP/1.1\r\nHost: docker\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        )?;
        let mut response = Vec::with_capacity(16 * 1024);
        stream.read_to_end(&mut response)?;
        let (status, body) = parse_http_response(&response)?;
        if status != 200 {
            return Err(DockerError::Status {
                status,
                body: String::from_utf8_lossy(&body[..body.len().min(512)]).into_owned(),
            });
        }
        Ok(body)
    }
}

#[cfg(test)]
#[test]
fn snapshots_work_without_a_socket_and_reject_partial_publication() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("live.json");
    let cfg = DockerConfig {
        socket: dir.path().join("absent.sock"),
        snapshots: vec![path.clone()],
        ..Default::default()
    };
    let client = DockerClient::new(&cfg);
    assert!(client.list_routes(&cfg).is_err());
    std::fs::write(&path, r#"[{"Names":["/web"],"Labels":{"qora.host":"a.test","qora.upstream":"http://127.0.0.1:8000"}}]"#).unwrap();
    assert_eq!(client.list_routes(&cfg).unwrap().routes.len(), 1);
    std::fs::write(&path, r#"[{"Labels":{"qora.host":"a.test","qora.upstream":"http://127.0.0.1:8000"}},{"Labels":{"qora.host":"broken.test"}}]"#).unwrap();
    assert!(client.list_routes(&cfg).is_err());
}

fn parse_http_response(response: &[u8]) -> Result<(u16, Vec<u8>), DockerError> {
    let header_end = find_subslice(response, b"\r\n\r\n")
        .ok_or_else(|| DockerError::Http("missing header terminator".to_string()))?;
    let head = std::str::from_utf8(&response[..header_end])
        .map_err(|_| DockerError::Http("non-utf8 headers".to_string()))?;
    let body = &response[header_end + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| DockerError::Http("empty response".to_string()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| DockerError::Http("missing status code".to_string()))?
        .parse()
        .map_err(|_| DockerError::Http("invalid status code".to_string()))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.eq_ignore_ascii_case("chunked")
        {
            chunked = true;
        }
    }
    let body = if chunked {
        decode_chunked(body)?
    } else if let Some(len) = content_length {
        body[..body.len().min(len)].to_vec()
    } else {
        body.to_vec()
    };
    Ok((status, body))
}

fn decode_chunked(mut body: &[u8]) -> Result<Vec<u8>, DockerError> {
    let mut out = Vec::with_capacity(body.len());
    loop {
        let line_end = find_subslice(body, b"\r\n")
            .ok_or_else(|| DockerError::Http("truncated chunk size".to_string()))?;
        let line = std::str::from_utf8(&body[..line_end])
            .map_err(|_| DockerError::Http("invalid chunk size".to_string()))?;
        let size_field = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_field, 16)
            .map_err(|_| DockerError::Http("invalid chunk size".to_string()))?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if body.len() < size + 2 {
            return Err(DockerError::Http("truncated chunk body".to_string()));
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chunked_body() {
        let response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n[{\"\r\n2\r\n}]\r\n0\r\n\r\n";
        let (status, body) = parse_http_response(response).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"[{\"}]");
    }

    #[test]
    fn parses_content_length_body() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]extra";
        let (status, body) = parse_http_response(response).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"[]");
    }
}
