use crate::app::shared::SharedState;
use crate::discovery::reload::{Reloader, ReloaderInit};
use crate::h3_proxy::H3Shared;
use log::{info, warn};
use qora_core::{config::RouteSpec, middleware::MiddlewareRegistry};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::mpsc;

pub(super) struct Control {
    pub(super) state: Arc<SharedState>,
    pub(super) registry: Arc<MiddlewareRegistry>,
    pub(super) config_path: PathBuf,
    pub(super) watch: crate::discovery::config_loader::Watch,
    pub(super) file_routes: Vec<RouteSpec>,
    pub(super) docker_routes: Vec<RouteSpec>,
    pub(super) initial_hosts: Vec<String>,
    pub(super) quic_addrs: Vec<SocketAddr>,
    pub(super) passthrough_binds: Vec<(std::net::TcpListener, SocketAddr)>,
}

impl Control {
    pub(super) fn run(self) {
        let threads = if self.state.config.runtime.quic_threads == 0 {
            std::thread::available_parallelism()
                .map(|value| value.get())
                .unwrap_or(2)
        } else {
            self.state.config.runtime.quic_threads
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
            for (listener, internal) in self.passthrough_binds {
                match tokio::net::TcpListener::from_std(listener) {
                    Ok(listener) => {
                        info!(
                            "tls passthrough listening on {} → {}",
                            listener.local_addr().map(|a| a.to_string()).unwrap_or_default(),
                            internal
                        );
                        tokio::spawn(crate::app::tls_passthrough::serve(
                            listener,
                            internal,
                            self.state.config.listeners.tls_passthrough.clone(),
                            self.state.clone(),
                        ));
                    }
                    Err(err) => warn!("tls passthrough listener failed: {err}"),
                }
            }
            let h3_shared = H3Shared::new(self.state.clone());
            tokio::spawn(crate::app::health::run(self.state.clone(), h3_shared.clone()));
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
                tokio::spawn(crate::security::acme::run(cfg, store, challenges, tls_challenges, hosts, acme_rx));
            }
            #[cfg(not(feature = "acme"))]
            if acme_enabled {
                warn!("ACME is enabled in the config but this binary was built without the `acme` feature");
            }
            #[cfg(not(feature = "acme"))]
            let _ = acme_rx;

            let reloader = Reloader::new(ReloaderInit {
                state: self.state.clone(),
                registry: self.registry,
                config_path: self.config_path,
                watch: self.watch,
                file_routes: self.file_routes,
                docker_routes: self.docker_routes,
                tls: self.state.config.tls.clone(),
                global_middlewares: self.state.config.middlewares.clone(),
                default_timeout: Duration::from_millis(self.state.config.runtime.route_timeout_ms.max(1)),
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
