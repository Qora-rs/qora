use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use digest_auth::{Algorithm, AlgorithmType, AuthorizationHeader, Qop};
use http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use ring::{digest, hmac, rand::SecureRandom};
use subtle::ConstantTimeEq;

use crate::config::DigestAuthSpec;
use crate::error::RouteError;
use crate::request::ImmediateResponse;

const NONCE_BYTES: usize = 24;
const NONCE_TTL: u64 = 300;
const MAX_USED_NONCES: usize = 8_192;

pub struct DigestAccess {
    realm: String,
    users: HashMap<String, String>,
    key: hmac::Key,
    used: Mutex<HashMap<[u8; NONCE_BYTES], ReplayWindow>>,
}

impl fmt::Debug for DigestAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DigestAccess")
            .field("realm", &self.realm)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct ReplayWindow {
    last: u32,
    seen: u64,
}

impl ReplayWindow {
    fn accept(&mut self, count: u32) -> bool {
        if count == 0 {
            return false;
        }
        if count > self.last {
            self.seen = self.seen.checked_shl(count - self.last).unwrap_or(0) | 1;
            self.last = count;
            return true;
        }
        let Some(bit) = 1u64.checked_shl(self.last - count) else {
            return false;
        };
        let fresh = self.seen & bit == 0;
        self.seen |= bit;
        fresh
    }
}

impl DigestAccess {
    pub(super) fn compile(spec: &DigestAuthSpec) -> Result<Self, RouteError> {
        let invalid = |message| RouteError::InvalidRule(message);
        if spec.realm.is_empty()
            || !spec
                .realm
                .bytes()
                .all(|byte| (b' '..=b'~').contains(&byte) && !matches!(byte, b':' | b'"' | b'\\'))
        {
            return Err(invalid(
                "Digest realm must contain only printable ASCII except colon, quote and backslash"
                    .into(),
            ));
        }
        let input = std::fs::read_to_string(&spec.users_file).map_err(|err| {
            invalid(format!(
                "cannot load Digest users {}: {err}",
                spec.users_file.display()
            ))
        })?;
        let mut users = HashMap::new();
        for (index, line) in input.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let invalid_user = || {
                invalid(format!(
                    "expected username:realm:SHA256 hash on line {}",
                    index + 1
                ))
            };
            let (user, rest) = line.split_once(':').ok_or_else(invalid_user)?;
            let (realm, hash) = rest.split_once(':').ok_or_else(invalid_user)?;
            if user.is_empty()
                || realm != spec.realm
                || hash.len() != 64
                || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                || users
                    .insert(user.into(), hash.to_ascii_lowercase())
                    .is_some()
            {
                return Err(invalid_user());
            }
        }
        if users.is_empty() {
            return Err(invalid("empty Digest users file".into()));
        }
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
            .map_err(|_| invalid("cannot initialize Digest nonce key".into()))?;
        Ok(Self {
            realm: spec.realm.clone(),
            users,
            key,
            used: Mutex::new(HashMap::new()),
        })
    }

    pub fn authorize(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Result<(), Box<ImmediateResponse>> {
        if self.verify(method, uri, headers) {
            return Ok(());
        }
        let mut nonce = [0u8; NONCE_BYTES + 32];
        nonce[..8].copy_from_slice(&seconds().to_be_bytes());
        ring::rand::SystemRandom::new()
            .fill(&mut nonce[8..NONCE_BYTES])
            .map_err(|_| Box::new(ImmediateResponse::new(StatusCode::SERVICE_UNAVAILABLE)))?;
        let mac = hmac::sign(&self.key, &nonce[..NONCE_BYTES]);
        nonce[NONCE_BYTES..].copy_from_slice(mac.as_ref());
        let nonce = URL_SAFE_NO_PAD.encode(nonce);
        let challenge = format!(
            r#"Digest realm="{}", nonce="{nonce}", algorithm=SHA-256, qop="auth", charset=UTF-8"#,
            self.realm
        );
        let mut response = ImmediateResponse::new(StatusCode::UNAUTHORIZED);
        response.headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_str(&challenge).expect("validated Digest realm"),
        );
        Err(Box::new(response))
    }

    fn verify(&self, method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
        let Some(value) = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .filter(|value| value.len() <= 8_192 && value.starts_with("Digest "))
        else {
            return false;
        };
        let Ok(auth) = AuthorizationHeader::parse(value) else {
            return false;
        };
        let target = uri.path_and_query().map_or("/", |part| part.as_str());
        if auth.algorithm != Algorithm::new(AlgorithmType::SHA2_256, false)
            || auth.qop != Some(Qop::AUTH)
            || auth.realm != self.realm
            || auth.userhash
            || auth.uri != target
        {
            return false;
        }
        let (Some(cnonce), Some(ha1)) = (auth.cnonce.as_ref(), self.users.get(&auth.username))
        else {
            return false;
        };
        let Ok(nonce) = URL_SAFE_NO_PAD.decode(&auth.nonce) else {
            return false;
        };
        if nonce.len() != NONCE_BYTES + 32 {
            return false;
        }
        let (nonce_bytes, mac) = nonce.split_at(NONCE_BYTES);
        let now = seconds();
        let issued_at = timestamp(nonce_bytes);
        if issued_at > now
            || now - issued_at > NONCE_TTL
            || hmac::verify(&self.key, nonce_bytes, mac).is_err()
        {
            return false;
        }
        let ha2 = digest::digest(&digest::SHA256, format!("{method}:{target}").as_bytes());
        let input = format!(
            "{ha1}:{}:{:08x}:{cnonce}:auth:{}",
            auth.nonce,
            auth.nc,
            hex::encode(ha2)
        );
        let expected = digest::digest(&digest::SHA256, input.as_bytes());
        let mut presented = [0u8; 32];
        if hex::decode_to_slice(&auth.response, &mut presented).is_err()
            || !bool::from(expected.as_ref().ct_eq(&presented))
        {
            return false;
        }
        let Ok(mut used) = self.used.lock() else {
            return false;
        };
        let nonce = nonce_bytes.try_into().expect("fixed nonce size");
        if let Some(window) = used.get_mut(&nonce) {
            return window.accept(auth.nc);
        }
        if used.len() == MAX_USED_NONCES {
            used.retain(|nonce, _| now.saturating_sub(timestamp(nonce)) <= NONCE_TTL);
            if used.len() == MAX_USED_NONCES {
                return false;
            }
        }
        used.entry(nonce).or_default().accept(auth.nc)
    }
}

fn timestamp(nonce: &[u8]) -> u64 {
    u64::from_be_bytes(nonce[..8].try_into().expect("nonce timestamp"))
}

fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
