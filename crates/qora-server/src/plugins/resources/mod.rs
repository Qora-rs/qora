pub mod download;

use super::{rpc, wasm};
use anyhow::Context;
use http::HeaderValue;
use qora_core::{config::PluginPolicy, middleware::v1::Snapshot};
use std::{
    collections::HashMap,
    sync::{Arc, Weak},
    time::Duration,
};

// Keep only live routes subscribed. Dropping the last owner stops refresh.
pub type Data = Snapshot<Box<serde_json::value::RawValue>>;
#[derive(Default)]
pub(super) struct Resources {
    pub groups: wasm::counter::Groups,
    pub modules: HashMap<String, Weak<wasm::Module>>,
    pub services: HashMap<String, Weak<rpc::Service>>,
    pub sources: HashMap<String, Weak<Data>>,
    pub headers: HashMap<String, Weak<Snapshot<HeaderValue>>>,
}

pub(super) fn preload<T: Send + Sync + 'static>(
    policy: &PluginPolicy,
    name: &str,
    cache: &mut HashMap<String, Weak<Snapshot<T>>>,
    parse: fn(&[u8]) -> anyhow::Result<T>,
) -> anyhow::Result<Arc<Snapshot<T>>> {
    if let Some(snapshot) = cache.get(name).and_then(Weak::upgrade) {
        return Ok(snapshot);
    }
    let spec = policy.sources.get(name).context("unknown plugin source")?;
    let url = download::checked_url(&spec.url, &policy.allowed_hosts)?;
    let snapshot = Arc::new(Snapshot::preload(
        Duration::from_secs(spec.refresh_secs),
        move || parse(&download::fetch(url.clone(), 32 * 1024)?),
    )?);
    cache.insert(name.to_owned(), Arc::downgrade(&snapshot));
    Ok(snapshot)
}
