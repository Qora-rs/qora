mod access;
#[cfg(feature = "acme")]
mod acme;
mod app;
mod browser_cache;
mod certs;
mod compression;
mod config_loader;
mod docker;
mod h3_proxy;
mod health;
mod metrics;
mod pingora_frontend;
mod proxy_protocol;
mod reload;
mod request_policy;
mod shared;
mod tls;

use std::path::PathBuf;

use clap::Parser;

// Request and protocol state allocate frequently across worker threads.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Debug, Parser)]
#[command(name = "qora", version, about = "HTTP/1.1, HTTP/2 and HTTP/3 reverse proxy")]
struct Args {
    /// Configuration file (YAML).
    #[arg(short, long, env = "QORA_CONFIG", default_value = "qora.yaml")]
    config: PathBuf,
    /// Validate configuration and exit.
    #[arg(long)]
    check: bool,
}

fn main() {
    let args = Args::parse();
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp_millis()
        .init();
    if let Err(err) = app::run(app::RunOptions {
        config: args.config,
        check: args.check,
    }) {
        eprintln!("qora: {err:#}");
        std::process::exit(1);
    }
}
