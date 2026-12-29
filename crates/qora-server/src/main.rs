mod app;
mod discovery;
mod h3_proxy;
mod metrics;
mod pingora_frontend;
mod plugins;
mod policy;
#[path = "plugins/rpc/generated/hook_capnp.rs"]
#[rustfmt::skip]
#[allow(clippy::all, dead_code)]
mod hook_capnp;
mod security;

use std::path::PathBuf;

use clap::Parser;

// Request and protocol state allocate frequently across worker threads.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Parser)]
#[command(
    name = "qora",
    version,
    about = "HTTP/1.1, HTTP/2 and HTTP/3 reverse proxy"
)]
struct Args {
    /// Configuration file (YAML or TOML). Defaults to qora.yaml, then qora.toml.
    #[arg(short, long, env = "QORA_CONFIG")]
    config: Option<PathBuf>,
    /// Validate configuration and exit.
    #[arg(long)]
    check: bool,
}

fn main() {
    // Workers touch small parts of mimalloc arenas. Avoid backing those pages
    // with 2 MiB each, but respect an explicit allocator setting.
    #[cfg(target_os = "linux")]
    if std::env::var_os("MIMALLOC_ALLOW_THP").is_none() {
        let _ = nix::sys::prctl::set_thp_disable(true);
    }
    let args = Args::parse();
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp_millis()
        .init();
    if let Err(err) = app::run(app::RunOptions {
        config: args.config.unwrap_or_else(|| {
            if !std::path::Path::new("qora.yaml").exists()
                && std::path::Path::new("qora.toml").exists()
            {
                "qora.toml".into()
            } else {
                "qora.yaml".into()
            }
        }),
        check: args.check,
    }) {
        eprintln!("qora: {err:#}");
        std::process::exit(1);
    }
}
