use std::collections::HashMap;
use std::time::Duration;

use http::{header, HeaderName, Uri};

use crate::config::AccessSpec;
use crate::error::RouteError;

#[derive(Debug)]
pub struct Access {
    pub allowed_ips: Vec<ipnet::IpNet>,
    pub basic: Option<HashMap<Box<str>, Box<str>>>,
    pub digest: Option<super::DigestAccess>,
    pub forward: Option<ForwardAuth>,
}

#[derive(Debug)]
pub struct ForwardAuth {
    pub uri: Uri,
    pub response_headers: Vec<HeaderName>,
    pub timeout: Duration,
}

impl Access {
    pub(super) fn compile(spec: &AccessSpec) -> Result<Self, RouteError> {
        if spec.basic_users_file.is_some() && spec.digest.is_some() {
            return Err(error(
                "configure either Basic or Digest authentication for a route",
            ));
        }
        let digest = spec
            .digest
            .as_ref()
            .map(super::DigestAccess::compile)
            .transpose()?;
        let basic = spec
            .basic_users_file
            .as_ref()
            .map(|path| {
                let input = std::fs::read_to_string(path).map_err(|err| {
                    error(format!(
                        "cannot load basic auth users {}: {err}",
                        path.display()
                    ))
                })?;
                let mut users = HashMap::new();
                for (index, line) in input.lines().enumerate() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let invalid = || {
                        error(format!(
                            "invalid basic auth user or bcrypt hash on line {}",
                            index + 1
                        ))
                    };
                    let (user, hash) = line.split_once(':').ok_or_else(invalid)?;
                    let parts = hash.parse::<bcrypt::HashParts>().map_err(|_| invalid())?;
                    if user.is_empty()
                        || !(4..=14).contains(&parts.get_cost())
                        || users.insert(user.into(), hash.into()).is_some()
                    {
                        return Err(invalid());
                    }
                }
                if users.is_empty() {
                    return Err(error("empty basic auth users file"));
                }
                Ok(users)
            })
            .transpose()?;
        let forward = spec
            .forward_auth
            .as_ref()
            .map(|spec| {
                let uri: Uri = spec
                    .url
                    .parse()
                    .map_err(|_| error("invalid forward auth URL"))?;
                if !matches!(uri.scheme_str(), Some("http" | "https"))
                    || uri
                        .authority()
                        .is_none_or(|authority| authority.as_str().contains('@'))
                    || spec.url.contains('#')
                    || !(1..=60_000).contains(&spec.timeout_ms)
                {
                    return Err(error(
                        "forward auth requires an HTTP(S) URL and a timeout of 1–60000ms",
                    ));
                }
                let response_headers = spec
                    .response_headers
                    .iter()
                    .map(|name| {
                        let name: HeaderName = name
                            .parse()
                            .map_err(|_| error("invalid forward auth response header"))?;
                        if matches!(
                            name,
                            header::HOST
                                | header::CONTENT_LENGTH
                                | header::TRANSFER_ENCODING
                                | header::CONNECTION
                                | header::UPGRADE
                                | header::TRAILER
                                | header::TE
                                | header::COOKIE
                                | header::SET_COOKIE
                        ) || name.as_str().starts_with("x-forwarded-")
                        {
                            return Err(error(
                                "forward auth response headers cannot change routing or framing",
                            ));
                        }
                        Ok(name)
                    })
                    .collect::<Result<_, _>>()?;
                Ok(ForwardAuth {
                    uri,
                    response_headers,
                    timeout: Duration::from_millis(spec.timeout_ms),
                })
            })
            .transpose()?;
        Ok(Self {
            allowed_ips: spec.allowed_ips.clone(),
            basic,
            digest,
            forward,
        })
    }
}

fn error(message: impl Into<String>) -> RouteError {
    RouteError::InvalidRule(message.into())
}
