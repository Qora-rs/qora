//! Configuration-time resource sharing and the v1 transport adapters.
pub(crate) mod body;
mod native;
mod resources;
mod rpc;
#[cfg(test)]
mod tests;
mod wasm;
mod wire;

use anyhow::{ensure, Context as _};
use http::{HeaderName, HeaderValue, StatusCode};
use qora_core::config::{ConfigValue, PluginPolicy};
use qora_core::middleware::v1::*;
use serde::Deserialize;
use std::{
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

const MAX_MESSAGE: usize = 2 * 1024 * 1024;
const MAX_METADATA: usize = 64 * 1024;
use resources::{download, preload, Data, Resources};

#[derive(Clone, Copy, Default, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Request,
    Response,
    #[default]
    Both,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Options {
    request: Option<Contract>,
    response: Option<Contract>,
    counter: Option<wasm::counter::Options>,
    phase: Phase,
    url: Option<String>,
    sha256: Option<String>,
    service: Option<String>,
    source: Option<String>,
    headers: Vec<String>,
    header: Option<String>,
    config: ConfigValue,
}

enum Backend {
    Wasm(Arc<wasm::Module>),
    External(Arc<rpc::Service>),
}

struct Plugin {
    request: Option<Contract>,
    response: Option<Contract>,
    counter: Option<Arc<wasm::counter::Counter>>,
    backend: Backend,
    phase: Phase,
    headers: Vec<HeaderName>,
    config: ConfigValue,
    source: Option<Arc<Data>>,
}

impl Resources {
    fn build(
        &mut self,
        policy: &PluginPolicy,
        name: &str,
        options: &ConfigValue,
    ) -> anyhow::Result<Arc<dyn Middleware>> {
        let mut opts: Options = parse_options(name, options)?;
        let mut counter = None;
        if opts.request.is_some() || opts.response.is_some() {
            let reads = |field| {
                [&opts.request, &opts.response]
                    .into_iter()
                    .flatten()
                    .any(|c| c.reads.contains(&field))
            };
            ensure!(
                opts.source.is_none() || reads(Read::Data),
                "source requires a data read"
            );
            ensure!(
                opts.headers.is_empty() || reads(Read::Headers),
                "header selection requires a headers read"
            );
            opts.phase = match (&opts.request, &opts.response) {
                (Some(_), None) if opts.phase != Phase::Response => Phase::Request,
                (None, Some(_)) if opts.phase != Phase::Request => Phase::Response,
                (Some(_), Some(_)) if opts.phase == Phase::Both => Phase::Both,
                _ => anyhow::bail!("phase conflicts with contract"),
            };
            for (request, c) in [(true, &opts.request), (false, &opts.response)] {
                if let Some(c) = c {
                    c.validate(request).map_err(anyhow::Error::msg)?;
                    ensure!(
                        !c.reads.contains(&Read::Origin),
                        "select origin via headers"
                    );
                    ensure!(
                        !c.reads.contains(&Read::Data) || opts.source.is_some(),
                        "missing source"
                    );
                }
            }
        }
        ensure!(
            opts.counter.is_some()
                == opts
                    .request
                    .as_ref()
                    .is_some_and(|c| c.reads.contains(&Read::Counter))
                && (opts.counter.is_none() || name == "wasm"),
            "counter requires a WASM counter read and settings"
        );
        let backend = match name {
            "snapshot_header" => {
                ensure!(
                    opts.request.is_none()
                        && opts.response.is_none()
                        && opts.url.is_none()
                        && opts.sha256.is_none()
                        && opts.service.is_none()
                        && opts.headers.is_empty()
                        && opts.config.is_null(),
                    "unexpected snapshot_header option"
                );
                let header = wire::writable(opts.header.as_deref().context("missing header")?)?;
                let data = preload(
                    policy,
                    opts.source.as_deref().context("missing source")?,
                    &mut self.headers,
                    |bytes| {
                        let value: String = serde_json::from_slice(bytes)?;
                        ensure!(value.len() <= 4096, "header value too large");
                        Ok(HeaderValue::from_str(&value)?)
                    },
                )?;
                return Ok(Arc::new(native::snapshot::SnapshotHeader {
                    header,
                    data,
                    phase: opts.phase,
                }));
            }
            "wasm" => {
                ensure!(opts.service.is_none(), "service only applies to external");
                let url = download::checked_url(
                    opts.url.as_deref().context("missing URL")?,
                    &policy.allowed_hosts,
                )?;
                let hash = opts.sha256.context("missing SHA-256")?.to_ascii_lowercase();
                if let Some(settings) = opts.counter {
                    counter = Some(self.groups.bind(hash.clone(), settings)?);
                }
                let module = if let Some(module) = self.modules.get(&hash).and_then(Weak::upgrade) {
                    module
                } else {
                    self.modules.retain(|_, v| v.strong_count() > 0);
                    ensure!(self.modules.len() < 64, "too many active modules");
                    let dir = policy
                        .cache_dir
                        .as_deref()
                        .context("set plugins.cache_dir")?;
                    let module = Arc::new(wasm::load(url, &hash, dir)?);
                    self.modules.insert(hash, Arc::downgrade(&module));
                    module
                };
                wasm::validate(&module, opts.phase)?;
                Backend::Wasm(module)
            }
            "external" => {
                ensure!(
                    opts.url.is_none() && opts.sha256.is_none() && opts.source.is_none(),
                    "external only accepts a named service"
                );
                let key = opts.service.context("missing service")?;
                let service = if let Some(service) = self.services.get(&key).and_then(Weak::upgrade)
                {
                    service
                } else {
                    let spec = policy
                        .services
                        .get(&key)
                        .context("unknown plugin service")?;
                    let service = Arc::new(rpc::Service::new(spec)?);
                    self.services.insert(key, Arc::downgrade(&service));
                    service
                };
                Backend::External(service)
            }
            _ => anyhow::bail!("unknown plugin type"),
        };
        ensure!(
            opts.header.is_none() && opts.headers.len() <= 64,
            "expected up to 64 headers"
        );
        let headers = opts
            .headers
            .iter()
            .map(|name| name.parse())
            .collect::<Result<_, _>>()?;
        let source = opts
            .source
            .map(|key| {
                preload(policy, &key, &mut self.sources, |bytes| {
                    Ok(serde_json::from_slice(bytes)?)
                })
            })
            .transpose()?;
        Ok(Arc::new(Plugin {
            request: opts.request,
            response: opts.response,
            counter,
            backend,
            phase: opts.phase,
            source,
            headers,
            config: opts.config,
        }))
    }
}

pub fn registry(policy: &PluginPolicy) -> anyhow::Result<MiddlewareRegistry> {
    for service in policy.services.values() {
        rpc::validate(service)?;
    }
    for spec in policy.sources.values() {
        download::checked_url(&spec.url, &policy.allowed_hosts)?;
        ensure!(
            (1..=31_536_000).contains(&spec.refresh_secs),
            "invalid refresh_secs"
        );
    }
    let mut registry = MiddlewareRegistry::default();
    native::usage::register(&mut registry);
    let resources = Arc::new(Mutex::new(Resources::default()));
    let policy = Arc::new(policy.clone());
    for name in ["wasm", "external", "snapshot_header"] {
        let resources = resources.clone();
        let policy = policy.clone();
        registry.register(
            name,
            Box::new(move |options| {
                resources
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .build(&policy, name, options)
                    .map_err(|e| MiddlewareError::InvalidConfig {
                        name: name.into(),
                        reason: format!("{e:#}"),
                    })
            }),
        );
    }
    Ok(registry)
}

impl Plugin {
    async fn call(
        &self,
        input: anyhow::Result<Vec<u8>>,
        request: bool,
        body: bool,
    ) -> anyhow::Result<wire::Output> {
        let input = input?;
        let output = match &self.backend {
            Backend::Wasm(module) => {
                tokio::time::timeout(
                    Duration::from_millis(250),
                    wasm::invoke(module.clone(), input, request),
                )
                .await??
            }
            Backend::External(service) => service.invoke(input).await?,
        };
        ensure!(
            output.len() <= if body { MAX_MESSAGE } else { MAX_METADATA },
            "plugin response too large"
        );
        Ok(serde_json::from_slice(&output)?)
    }
}

impl Middleware for Plugin {
    fn contract(&self, request: bool) -> Option<Contract> {
        if self.request.is_some() || self.response.is_some() {
            return if request {
                self.request.clone()
            } else {
                self.response.clone()
            };
        }
        if request {
            (self.phase != Phase::Response).then(|| {
                Contract::new(
                    &[
                        Read::Headers,
                        Read::Method,
                        Read::Path,
                        Read::Ip,
                        Read::Protocol,
                        Read::Config,
                        Read::Data,
                    ],
                    &[Write::Headers, Write::Respond, Write::Context],
                )
            })
        } else {
            (self.phase != Phase::Request).then(|| {
                Contract::new(
                    &[
                        Read::Headers,
                        Read::Status,
                        Read::Protocol,
                        Read::Context,
                        Read::Config,
                        Read::Data,
                    ],
                    &[Write::Headers, Write::Status],
                )
            })
        }
    }
    fn body<'a>(
        &'a self,
        event: BodyEvent<'a>,
        ctx: &'a mut Context,
    ) -> Hook<'a, Result<Option<bytes::Bytes>, MiddlewareError>> {
        Hook::pending(async move {
            let input = wire::body_input(
                &event,
                ctx,
                if event.request {
                    self.request.as_ref()
                } else {
                    self.response.as_ref()
                },
            );
            self.call(input, event.request, true)
                .await
                .and_then(|out| out.body())
                .map_err(|e| MiddlewareError::Runtime {
                    name: self.name().into(),
                    reason: e.to_string(),
                })
        })
    }
    fn name(&self) -> &'static str {
        match self.backend {
            Backend::Wasm(_) => "wasm",
            Backend::External(_) => "external",
        }
    }
    fn request<'a>(
        &'a self,
        req: &'a mut RequestView<'_>,
        ctx: &'a mut Context,
    ) -> Hook<'a, Decision> {
        if self.phase == Phase::Response {
            return Hook::Ready(Decision::Continue);
        }
        let input = self.input(req.headers, req.protocol, Some(req), None, ctx);
        Hook::pending(async move {
            self.call(input, true, false)
                .await
                .and_then(|out| {
                    out.check(self.request.as_ref())?;
                    out.request(req, ctx)
                })
                .unwrap_or_else(|_| {
                    Decision::Respond(ImmediateResponse::new(StatusCode::BAD_GATEWAY))
                })
        })
    }
    fn response<'a>(
        &'a self,
        resp: &'a mut ResponseView<'_>,
        ctx: &'a mut Context,
    ) -> Hook<'a, Result<(), MiddlewareError>> {
        if self.phase == Phase::Request {
            return Hook::Ready(Ok(()));
        }
        let input = self.input(resp.headers, resp.protocol, None, Some(*resp.status), ctx);
        Hook::pending(async move {
            self.call(input, false, false)
                .await
                .and_then(|out| {
                    out.check(self.response.as_ref())?;
                    out.response(resp)
                })
                .map_err(|e| MiddlewareError::Runtime {
                    name: self.name().into(),
                    reason: e.to_string(),
                })
        })
    }
}
