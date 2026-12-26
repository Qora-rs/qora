use super::{Plugin, MAX_METADATA};
use anyhow::ensure;
use base64::prelude::{Engine, BASE64_STANDARD};
use http::{HeaderName, HeaderValue, StatusCode};
use qora_core::{middleware::v1::*, request::Protocol, HeaderView, HeaderViewMut};
use serde::{ser::SerializeMap, Deserialize, Serializer};
use std::collections::BTreeMap;

pub(super) fn body_input(
    event: &BodyEvent<'_>,
    ctx: &Context,
    contract: Option<&Contract>,
) -> anyhow::Result<Vec<u8>> {
    let mut encoded = Vec::new();
    let mut ser = serde_json::Serializer::new(&mut encoded);
    let mut map = ser.serialize_map(None)?;
    map.serialize_entry("version", &1)?;
    map.serialize_entry(
        "phase",
        if event.request {
            "request_body"
        } else {
            "response_body"
        },
    )?;
    map.serialize_entry("body", &BASE64_STANDARD.encode(event.bytes))?;
    map.serialize_entry("end", &event.end)?;
    if contract.is_some_and(|c| c.reads.contains(&Read::Context)) {
        map.serialize_entry("context", &ctx.get::<String>())?;
    }
    map.end()?;
    Ok(encoded)
}

impl Plugin {
    pub(super) fn input(
        &self,
        headers: &dyn HeaderView,
        protocol: Protocol,
        req: Option<&RequestView<'_>>,
        status: Option<StatusCode>,
        ctx: &Context,
    ) -> anyhow::Result<Vec<u8>> {
        let contract = if req.is_some() {
            &self.request
        } else {
            &self.response
        };
        let reads = |field| contract.as_ref().is_none_or(|c| c.reads.contains(&field));
        let mut encoded = Vec::new();
        let mut ser = serde_json::Serializer::new(&mut encoded);
        let mut map = ser.serialize_map(None)?;
        map.serialize_entry("version", &1)?;
        map.serialize_entry("phase", if req.is_some() { "request" } else { "response" })?;
        if reads(Read::Headers) {
            let mut selected = BTreeMap::new();
            let mut size = 0;
            for key in &self.headers {
                if let Some(value) = headers.header(key.as_str()) {
                    size += value.len();
                    ensure!(size <= MAX_METADATA, "plugin headers too large");
                    selected.insert(key.as_str(), value.to_str()?);
                }
            }
            map.serialize_entry("headers", &selected)?;
        }
        if reads(Read::Protocol) {
            map.serialize_entry("protocol", protocol.as_str())?;
        }
        if reads(Read::Method) {
            map.serialize_entry("method", &req.map(|r| r.method.as_str()))?;
        }
        if reads(Read::Path) {
            map.serialize_entry("path", &req.map(|r| r.path))?;
        }
        if reads(Read::Ip) {
            map.serialize_entry("ip", &req.map(|r| r.peer.ip()))?;
        }
        if reads(Read::Status) {
            map.serialize_entry("status", &status.map(|s| s.as_u16()))?;
        }
        if reads(Read::Config) {
            map.serialize_entry("config", &self.config)?;
        }
        if reads(Read::Data) {
            map.serialize_entry("data", &self.source.as_ref().map(|s| s.load()).as_deref())?;
        }
        if reads(Read::Context) {
            map.serialize_entry("context", &ctx.get::<String>())?;
        }
        if contract.is_some() && reads(Read::Route) {
            map.serialize_entry("route", &ctx.route())?;
        }
        if let (Some(counter), Some(_)) = (&self.counter, req) {
            let count = headers
                .header(counter.header.as_str())
                .map(|value| counter.increment(ctx.route(), value.as_bytes()))
                .transpose()?
                .unwrap_or(0);
            map.serialize_entry("counter", &count)?;
        }
        map.end()?;
        ensure!(encoded.len() <= MAX_METADATA, "plugin input too large");
        Ok(encoded)
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Output {
    rewrite: Option<String>,
    reroute: Option<String>,
    body: Option<String>,
    set: BTreeMap<String, String>,
    remove: Vec<String>,
    context: Option<String>,
    respond: Option<Reply>,
    status: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    status: u16,
    #[serde(default)]
    body: String,
}

pub(super) fn writable(key: &str) -> anyhow::Result<HeaderName> {
    let name: HeaderName = key.parse()?;
    ensure!(
        !matches!(
            name.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "keep-alive"
                | "upgrade"
                | "te"
                | "trailer"
                | "proxy-connection"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "content-encoding"
                | "expect"
        ),
        "reserved header"
    );
    Ok(name)
}

impl Output {
    pub(super) fn check(&self, c: Option<&Contract>) -> anyhow::Result<()> {
        let allows = |w| {
            c.map_or(
                !matches!(w, Write::Rewrite | Write::Reroute | Write::Body),
                |c| c.writes.contains(&w),
            )
        };
        ensure!(
            self.body.is_none()
                && (self.rewrite.is_none() || allows(Write::Rewrite))
                && (self.reroute.is_none() || allows(Write::Reroute))
                && (self.status.is_none() || allows(Write::Status))
                && (self.context.is_none() || allows(Write::Context))
                && (self.respond.is_none() || allows(Write::Respond))
                && ((self.remove.is_empty() && self.set.is_empty()) || allows(Write::Headers)),
            "undeclared middleware output"
        );
        Ok(())
    }
    pub(super) fn body(mut self) -> anyhow::Result<Option<bytes::Bytes>> {
        let body = self.body.take();
        self.check(Some(&Contract::default()))?;
        Ok(body
            .map(|s| BASE64_STANDARD.decode(s).map(bytes::Bytes::from))
            .transpose()?)
    }
    fn apply(self, headers: &mut dyn HeaderViewMut) -> anyhow::Result<()> {
        ensure!(
            self.set.len() + self.remove.len() <= 64,
            "too many header operations"
        );
        for key in self.remove {
            headers.remove_header(writable(&key)?.as_str());
        }
        for (key, value) in self.set {
            headers.set_header(writable(&key)?, HeaderValue::from_str(&value)?);
        }
        Ok(())
    }

    pub(super) fn request(
        mut self,
        req: &mut RequestView<'_>,
        ctx: &mut Context,
    ) -> anyhow::Result<Decision> {
        ensure!(self.status.is_none(), "use respond on request");
        ensure!(
            self.rewrite.is_some() as u8
                + self.reroute.is_some() as u8
                + self.respond.is_some() as u8
                <= 1,
            "conflicting decisions"
        );
        let decision = if let Some(path) = self.rewrite.take() {
            Decision::Rewrite(path.parse()?)
        } else if let Some(path) = self.reroute.take() {
            Decision::Reroute(path.parse()?)
        } else {
            Decision::Continue
        };
        if let Some(reply) = self.respond.take() {
            ensure!((200..=599).contains(&reply.status), "invalid final status");
            ensure!(
                reply.body.is_empty() || !matches!(reply.status, 204 | 205 | 304),
                "status forbids body"
            );
            let mut response =
                ImmediateResponse::with_body(StatusCode::from_u16(reply.status)?, reply.body);
            self.apply(&mut response.headers)?;
            if req.method == http::Method::HEAD {
                response.body = bytes::Bytes::new();
            }
            return Ok(Decision::Respond(response));
        }
        if let Some(value) = self.context.take() {
            ensure!(value.len() <= 4096, "context too large");
            ctx.set(value);
        }
        self.apply(req.headers)?;
        Ok(decision)
    }

    pub(super) fn response(self, resp: &mut ResponseView<'_>) -> anyhow::Result<()> {
        ensure!(
            self.respond.is_none()
                && self.context.is_none()
                && self.rewrite.is_none()
                && self.reroute.is_none(),
            "request-only field"
        );
        if let Some(status) = self.status {
            let old = resp.status.as_u16();
            let regular = |n| (200..=599).contains(&n) && !matches!(n, 204 | 205 | 304);
            ensure!(
                old == status || (regular(old) && regular(status)),
                "status would change framing"
            );
            *resp.status = StatusCode::from_u16(status)?;
        }
        self.apply(resp.headers)
    }
}
