//! No WASI or host imports. Modules share code, never guest memory.
pub mod counter;
use super::resources::download::{bounded, fetch};
use anyhow::{ensure, Context};
use std::{path::Path, sync::Arc};
use wasmi::{Config, Engine, Linker, Memory, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};

use super::{Phase, MAX_MESSAGE};

const MAX_MODULE: usize = 4 * 1024 * 1024;
type Entry = TypedFunc<(i32, i32), i64>;

pub struct Module {
    code: wasmi::Module,
    small: bool,
}

pub fn digest(bytes: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, bytes))
}

pub fn load(url: reqwest::Url, hash: &str, dir: &Path) -> anyhow::Result<Module> {
    ensure!(
        hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected SHA-256 hex digest"
    );
    let hash = hash.to_ascii_lowercase();
    let path = dir.join(format!("{hash}.wasm"));
    if let Ok(file) = std::fs::File::open(&path) {
        let bytes = bounded(file, MAX_MODULE)?;
        if digest(&bytes) == hash {
            return compile(&bytes);
        }
    }
    let bytes = fetch(url, MAX_MODULE)?;
    ensure!(digest(&bytes) == hash, "WASM SHA-256 mismatch");
    let module = compile(&bytes)?;
    std::fs::create_dir_all(dir)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    std::io::Write::write_all(&mut file, &bytes)?;
    file.persist(path)?;
    Ok(module)
}

pub fn compile(bytes: &[u8]) -> anyhow::Result<Module> {
    let mut config = Config::default();
    config
        .consume_fuel(true)
        .compilation_mode(wasmi::CompilationMode::Eager);
    let engine = Engine::new(&config);
    let module = wasmi::Module::new(&engine, bytes)?;
    ensure!(
        module.imports().next().is_none(),
        "guest imports are disabled"
    );
    Ok(Module {
        code: module,
        small: bytes.len() <= 16 * 1024,
    })
}

struct Guest {
    store: Store<StoreLimits>,
    memory: Memory,
    alloc: TypedFunc<i32, i32>,
    entry: Entry,
}

impl Guest {
    fn new(module: &Module, request: bool, inline: bool) -> anyhow::Result<Self> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(if inline { 256 * 1024 } else { 8 * 1024 * 1024 })
            .trap_on_grow_failure(inline)
            .memories(1)
            .tables(1)
            .table_elements(4096)
            .instances(1)
            .build();
        let engine = module.code.engine();
        let mut store = Store::new(engine, limits);
        store.limiter(|state| state);
        store.set_fuel(if inline { 4096 } else { 500_000 })?;
        let instance = Linker::new(engine).instantiate_and_start(&mut store, &module.code)?;
        let memory = instance
            .get_memory(&store, "memory")
            .context("missing memory")?;
        let alloc = instance.get_typed_func(&store, "qora_alloc")?;
        let name = if request {
            "qora_request_v1"
        } else {
            "qora_response_v1"
        };
        let entry = instance
            .get_typed_func(&store, name)
            .with_context(|| format!("missing or invalid {name}"))?;
        Ok(Self {
            store,
            memory,
            alloc,
            entry,
        })
    }

    fn invoke(mut self, bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
        let len = i32::try_from(bytes.len())?;
        let ptr = self.alloc.call(&mut self.store, len)?;
        self.memory
            .write(&mut self.store, ptr as u32 as usize, bytes)?;
        let out = self.entry.call(&mut self.store, (ptr, len))? as u64;
        let size = out as u32 as usize;
        ensure!(size <= MAX_MESSAGE, "WASM result too large");
        let mut result = vec![0; size];
        self.memory
            .read(&self.store, (out >> 32) as usize, &mut result)?;
        Ok(result)
    }
}

pub fn validate(module: &Module, phase: Phase) -> anyhow::Result<()> {
    if phase != Phase::Response {
        Guest::new(module, true, false)?;
    }
    if phase != Phase::Request {
        Guest::new(module, false, false)?;
    }
    Ok(())
}

pub async fn invoke(module: Arc<Module>, input: Vec<u8>, request: bool) -> anyhow::Result<Vec<u8>> {
    // A timed-out job still holds its permit until fuel runs out.
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let permit = SLOTS.acquire().await?;
    // Avoid a thread handoff for short filters. The small budget also bounds
    // initialization. No imports or shared guest state: restarting an exhausted
    // instance on the blocking pool cannot repeat an external side effect.
    if module.small && input.len() <= 4096 {
        if let Ok(result) =
            Guest::new(&module, request, true).and_then(|guest| guest.invoke(&input))
        {
            return Ok(result);
        }
    }
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Guest::new(&module, request, false)?.invoke(&input)
    })
    .await?
}
