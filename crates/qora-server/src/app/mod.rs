//! Process startup: load configuration, build the initial snapshot, start the
//! control/QUIC runtime and finally hand the TCP listeners to Pingora.

mod control;
pub(crate) mod health;
mod listeners;
pub(crate) mod shared;

use control::Control;
use listeners::start_pingora;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{bail, Context};
use arc_swap::ArcSwap;
use http::HeaderValue;
use log::{info, warn};
use qora_core::cert::CertStore;
use qora_core::config::FileConfig;
use qora_core::middleware::MiddlewareRegistry;
use qora_core::route::{compile, CompileOptions};

use crate::app::shared::SharedState;
use crate::discovery::config_loader;
use crate::discovery::docker::DockerClient;
use crate::security::certs;
use crate::security::tls;

pub struct RunOptions {
    pub config: PathBuf,
    pub check: bool,
}

pub fn run(options: RunOptions) -> anyhow::Result<()> {
    tls::install_crypto_provider();
    let exists = options.config.exists();
    let (mut config, mut route_errors) = match config_loader::load_file(&options.config) {
        Ok(loaded) => (loaded.config, loaded.route_errors),
        Err(err) if !exists && !options.check => {
            warn!(
                "configuration {} not found ({err}); starting with defaults",
                options.config.display()
            );
            (FileConfig::default(), Vec::new())
        }
        Err(err) => return Err(err).context("failed to load configuration"),
    };

    let mut listener_errors = Vec::new();
    let http_addrs =
        config_loader::validate_listeners("http", &config.listeners.http, &mut listener_errors);
    let https_addrs =
        config_loader::validate_listeners("https", &config.listeners.https, &mut listener_errors);
    let quic_addrs =
        config_loader::validate_listeners("quic", &config.listeners.quic, &mut listener_errors);
    let metrics_addrs = config_loader::validate_listeners(
        "metrics",
        config.metrics.listen.as_slice(),
        &mut listener_errors,
    );
    if metrics_addrs
        .iter()
        .any(|addr| http_addrs.contains(addr) || https_addrs.contains(addr))
    {
        bail!("metrics listener must use a different address from HTTP and HTTPS listeners");
    }
    for error in &listener_errors {
        warn!("{error}");
    }
    if http_addrs.is_empty() && https_addrs.is_empty() && quic_addrs.is_empty() {
        bail!("no valid listeners configured");
    }

    let registry = Arc::new(MiddlewareRegistry::default());
    let default_timeout = Duration::from_millis(config.runtime.route_timeout_ms.max(1));
    let static_routes = compile(
        &config.routes,
        &registry,
        CompileOptions {
            default_timeout,
            global_middlewares: config.middlewares.clone(),
        },
    );
    route_errors.extend(static_routes.errors.iter().map(ToString::to_string));
    route_errors.extend(config_loader::validate_pem(&config));
    if !options.check && !route_errors.is_empty() {
        bail!("invalid static configuration:\n{}", route_errors.join("\n"));
    }

    let mut docker_routes = Vec::new();
    if config.docker.enabled {
        match DockerClient::new(&config.docker).list_routes(&config.docker) {
            Ok(result) => {
                for error in &result.errors {
                    warn!("docker route skipped: {error}");
                }
                docker_routes = result.routes;
            }
            Err(err) => warn!("docker discovery unavailable at startup: {err}"),
        }
    }

    // Discoverable routes take precedence over matching static routes.
    let initial = if docker_routes.is_empty() {
        static_routes
    } else {
        drop(static_routes);
        let mut specs = docker_routes.clone();
        specs.extend(config.routes.iter().cloned());
        compile(
            &specs,
            &registry,
            CompileOptions {
                default_timeout,
                global_middlewares: config.middlewares.clone(),
            },
        )
    };
    for error in &initial.errors {
        warn!("route skipped: {error}");
    }
    if initial.route_count == 0 {
        warn!("no routes are configured; all requests will receive 404");
    }
    let initial_hosts = initial.hosts;

    if options.check {
        println!(
            "configuration: {} routes, {} hosts, {} route or certificate errors, {} listener errors",
            initial.route_count,
            initial_hosts.len(),
            route_errors.len(),
            listener_errors.len()
        );
        for error in route_errors.iter().chain(listener_errors.iter()) {
            eprintln!("{error}");
        }
        std::process::exit(if route_errors.is_empty() && listener_errors.is_empty() {
            0
        } else {
            1
        });
    }

    let cert_build = certs::build_map(&config.tls, &initial_hosts);
    for error in &cert_build.errors {
        warn!("certificate skipped: {error}");
    }
    let store = CertStore::new(cert_build.map);

    let alt_svc = if config.runtime.advertise_h3 && !quic_addrs.is_empty() {
        quic_addrs.first().and_then(|addr| {
            HeaderValue::from_str(&format!("h3=\":{}\"; ma=86400", addr.port())).ok()
        })
    } else {
        None
    };

    // The reloader owns the source specs; workers only use the compiled router.
    let file_routes = std::mem::take(&mut config.routes);
    let state = Arc::new(SharedState {
        router: ArcSwap::from_pointee(initial.router),
        certs: store,
        metrics: crate::metrics::Metrics::new(!metrics_addrs.is_empty()),
        alt_svc,
        browser_cache: crate::policy::browser_cache::header_value(
            config.runtime.browser_cache_secs,
        ),
        access_log: config.log.access_log,
        error_log: config.log.errors,
        config: Arc::new(config),
        challenges: Arc::new(RwLock::new(HashMap::new())),
        tls_challenges: CertStore::empty(),
    });

    let control = Control {
        state: state.clone(),
        registry,
        config_path: options.config,
        file_routes,
        docker_routes,
        initial_hosts,
        quic_addrs: quic_addrs.clone(),
    };
    let spawned = std::thread::Builder::new()
        .name("qora-control".to_string())
        .spawn(move || control.run());
    if let Err(err) = spawned {
        warn!("failed to start control/QUIC runtime: {err}");
    }

    info!(
        "starting qora: {} http, {} https, {} quic listeners, {} routes",
        http_addrs.len(),
        https_addrs.len(),
        quic_addrs.len(),
        state.router().host_count()
    );
    start_pingora(state, &http_addrs, &https_addrs, metrics_addrs.first())
}
