//! Process startup: load configuration, build the initial snapshot, start the
//! control/QUIC runtime and finally hand the TCP listeners to Pingora.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{bail, Context};
use arc_swap::ArcSwap;
use qora_core::cert::CertStore;
use qora_core::config::{FileConfig, RouteSpec};
use qora_core::middleware::MiddlewareRegistry;
use qora_core::route::{compile, CompileOptions};
use http::HeaderValue;
use log::{info, warn};
use pingora::server::configuration::{Opt, ServerConf};
use pingora::server::Server;
use tokio::sync::mpsc;

use crate::certs;
use crate::config_loader;
use crate::docker::DockerClient;
use crate::h3_proxy::H3Shared;
use crate::pingora_frontend::QoraProxy;
use crate::reload::{Reloader, ReloaderInit};
use crate::shared::SharedState;
use crate::tls;

pub struct RunOptions {
    pub config: PathBuf,
    pub check: bool,
}

pub fn run(options: RunOptions) -> anyhow::Result<()> {
    tls::install_crypto_provider();
    let exists = options.config.exists();
    let (config, mut route_errors) = match config_loader::load_file(&options.config) {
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
    let mut initial_specs = docker_routes.clone();
    initial_specs.extend(config.routes.iter().cloned());
    let initial = compile(
        &initial_specs,
        &registry,
        CompileOptions {
            default_timeout,
            global_middlewares: config.middlewares.clone(),
        },
    );
    for error in &initial.errors {
        warn!("route skipped: {error}");
    }
    if initial.route_count == 0 {
        warn!("no routes are configured; all requests will receive 404");
    }
    let initial_hosts = initial.hosts.clone();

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

    let state = Arc::new(SharedState {
        router: ArcSwap::from_pointee(initial.router),
        certs: store,
        config: Arc::new(config.clone()),
        metrics: crate::metrics::Metrics::new(!metrics_addrs.is_empty()),
        alt_svc,
        browser_cache: crate::browser_cache::header_value(config.runtime.browser_cache_secs),
        access_log: config.log.access_log,
        error_log: config.log.errors,
        challenges: Arc::new(RwLock::new(HashMap::new())),
        tls_challenges: CertStore::empty(),
    });

    let control = Control {
        state: state.clone(),
        registry: registry.clone(),
        config_path: options.config.clone(),
        config: config.clone(),
        file_routes: config.routes.clone(),
        docker_routes,
        initial_hosts: initial_hosts.clone(),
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

struct Control {
    state: Arc<SharedState>,
    registry: Arc<MiddlewareRegistry>,
    config_path: PathBuf,
    config: FileConfig,
    file_routes: Vec<RouteSpec>,
    docker_routes: Vec<RouteSpec>,
    initial_hosts: Vec<String>,
    quic_addrs: Vec<SocketAddr>,
}

impl Control {
    fn run(self) {
        let threads = if self.config.runtime.quic_threads == 0 {
            std::thread::available_parallelism()
                .map(|value| value.get())
                .unwrap_or(2)
        } else {
            self.config.runtime.quic_threads
        };
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads.max(1))
            .thread_name("qora-quic")
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(err) => {
                warn!("failed to start QUIC/control runtime: {err}");
                return;
            }
        };
        runtime.block_on(async move {
            let h3_shared = H3Shared::new(self.state.clone());
            tokio::spawn(crate::health::run(self.state.clone(), h3_shared.clone()));
            let mut endpoints = Vec::new();
            for addr in &self.quic_addrs {
                match crate::h3_proxy::start(*addr, threads, h3_shared.clone()) {
                    Ok(bound) => {
                        info!("quic/h3 listening on {addr} ({} endpoints)", bound.len());
                        endpoints.extend(bound);
                    }
                    Err(err) => warn!("failed to bind QUIC listener {addr}: {err}"),
                }
            }

            let (acme_tx, acme_rx) = mpsc::channel(8);
            let acme_enabled = self.state.config.tls.acme.enabled;
            #[cfg(feature = "acme")]
            if acme_enabled {
                let cfg = self.state.config.tls.acme.clone();
                let store = self.state.certs.clone();
                let challenges = self.state.challenges.clone();
                let tls_challenges = self.state.tls_challenges.clone();
                let hosts = self.initial_hosts.clone();
                tokio::spawn(crate::acme::run(cfg, store, challenges, tls_challenges, hosts, acme_rx));
            }
            #[cfg(not(feature = "acme"))]
            if acme_enabled {
                warn!("ACME is enabled in the config but this binary was built without the `acme` feature");
            }
            #[cfg(not(feature = "acme"))]
            let _ = acme_rx;

            let reloader = Reloader::new(ReloaderInit {
                state: self.state.clone(),
                registry: self.registry.clone(),
                config_path: self.config_path,
                file_routes: self.file_routes,
                docker_routes: self.docker_routes,
                tls: self.config.tls.clone(),
                global_middlewares: self.config.middlewares.clone(),
                default_timeout: Duration::from_millis(self.config.runtime.route_timeout_ms.max(1)),
                initial_hosts: self.initial_hosts,
                acme_tx: if acme_enabled {
                    Some(acme_tx)
                } else {
                    None
                },
            });
            reloader.run().await;
            drop(endpoints);
        });
    }
}

fn start_pingora(
    state: Arc<SharedState>,
    http_addrs: &[SocketAddr],
    https_addrs: &[SocketAddr],
    metrics_addr: Option<&SocketAddr>,
) -> anyhow::Result<()> {
    let opt = Opt {
        daemon: false,
        ..Opt::default()
    };
    let mut conf = ServerConf {
        threads: if state.config.runtime.threads == 0 {
            std::thread::available_parallelism()
                .map(|value| value.get())
                .unwrap_or(1)
        } else {
            state.config.runtime.threads
        },
        ..ServerConf::default()
    };
    conf.work_stealing = state.config.runtime.work_stealing;
    conf.upstream_keepalive_pool_size = state.config.runtime.upstream_keepalive_pool_size;
    let pid = std::process::id();
    conf.pid_file = format!("/tmp/qora-{pid}.pid");
    conf.upgrade_sock = format!("/tmp/qora-{pid}.upgrade");
    conf.grace_period_seconds = Some(2);
    conf.graceful_shutdown_timeout_seconds = Some(5);

    let mut server = Server::new_with_opt_and_conf(Some(opt), conf);
    server.bootstrap();

    use pingora::listeners::ListenerConfig;
    use pingora::protocols::l4::stream::L4BufferSettings;

    let mut listeners = pingora::listeners::Listeners::new();
    if !state.config.listeners.proxy_protocol.is_empty() {
        listeners.set_pre_tls_callback(Arc::new(crate::proxy_protocol::ProxyProtocol(
            state.config.listeners.proxy_protocol.clone(),
        )));
    }
    // The HTTP/1 parser already buffers reads. Retain the transport write
    // buffer to coalesce headers and short bodies on the same socket.
    for addr in http_addrs {
        listeners.add_listener(
            ListenerConfig::tcp(addr.to_string()).l4_buffer(L4BufferSettings::default().read(0)),
        );
    }
    let mut proxy = pingora::proxy::HttpProxy::new(
        QoraProxy {
            state: state.clone(),
            upstream_certs: std::sync::Mutex::new(std::collections::HashMap::new()),
            resolver: Default::default(),
        },
        server.configuration.clone(),
    );
    proxy.handle_init_modules();
    let mut service = pingora::services::listening::Service::with_listeners(
        "qora proxy".into(),
        listeners,
        proxy,
    );
    for addr in https_addrs {
        let settings = tls::pingora_tls(
            state.certs.clone(),
            state.tls_challenges.clone(),
            &state.config.tls,
        )
        .with_context(|| format!("TLS setup for {addr}"))?;
        service.add_tls_with_settings(&addr.to_string(), None, settings);
    }
    server.add_service(service);
    if let Some(addr) = metrics_addr {
        let mut service = pingora::services::listening::Service::new(
            "qora metrics".into(),
            crate::metrics::MetricsService(state),
        );
        service.threads = Some(1);
        service.add_tcp(&addr.to_string());
        server.add_service(service);
    }
    server.run_forever();
}
