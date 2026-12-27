//! Route reload loop: file provider + Docker label provider.
//!
//! Parsing/compilation happens off the request path and off the async workers
//! (`spawn_blocking`). A broken file or an unavailable Docker daemon keeps the
//! last good snapshot serving.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use log::{info, warn};
use qora_core::config::{DockerConfig, MiddlewareSpec, RouteSpec, TlsConfig};
use qora_core::middleware::MiddlewareRegistry;
use qora_core::route::{compile, CompileOptions};
use tokio::sync::mpsc;

use crate::app::shared::SharedState;
use crate::discovery::config_loader;
use crate::discovery::docker::{DockerClient, DockerRoutes};

pub struct Reloader {
    state: Arc<SharedState>,
    registry: Arc<MiddlewareRegistry>,
    config_path: PathBuf,
    file_routes: Vec<RouteSpec>,
    docker_routes: Vec<RouteSpec>,
    last_config_mtime: Option<SystemTime>,
    docker_cfg: DockerConfig,
    docker_client: DockerClient,
    tls: TlsConfig,
    global_middlewares: Vec<MiddlewareSpec>,
    default_timeout: Duration,
    last_docker_poll: Instant,
    last_docker_error: Option<Instant>,
    snapshot_versions: Vec<(u64, SystemTime)>,
    last_hosts: Option<Vec<String>>,
    certs_dirty: bool,
    acme_tx: Option<mpsc::Sender<Vec<String>>>,
}

pub struct ReloaderInit {
    pub state: Arc<SharedState>,
    pub registry: Arc<MiddlewareRegistry>,
    pub config_path: PathBuf,
    pub file_routes: Vec<RouteSpec>,
    pub docker_routes: Vec<RouteSpec>,
    pub tls: TlsConfig,
    pub global_middlewares: Vec<MiddlewareSpec>,
    pub default_timeout: Duration,
    pub initial_hosts: Vec<String>,
    pub acme_tx: Option<mpsc::Sender<Vec<String>>>,
}

impl Reloader {
    pub fn new(init: ReloaderInit) -> Self {
        let docker_cfg = init.state.config.docker.clone();
        let last_config_mtime = std::fs::metadata(&init.config_path)
            .and_then(|meta| meta.modified())
            .ok();
        Self {
            state: init.state,
            registry: init.registry,
            config_path: init.config_path,
            file_routes: init.file_routes,
            docker_routes: init.docker_routes,
            last_config_mtime,
            docker_client: DockerClient::new(&docker_cfg),
            docker_cfg,
            tls: init.tls,
            global_middlewares: init.global_middlewares,
            default_timeout: init.default_timeout,
            last_docker_poll: Instant::now(),
            last_docker_error: None,
            snapshot_versions: Vec::new(),
            last_hosts: Some(init.initial_hosts),
            certs_dirty: false,
            acme_tx: init.acme_tx,
        }
    }

    pub async fn run(mut self) {
        let mut ticker = tokio::time::interval(Duration::from_millis(500));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let mut changed = false;

            if self.file_changed().await {
                changed |= self.reload_file().await;
            }

            if self.docker_cfg.enabled
                && self.last_docker_poll.elapsed()
                    >= Duration::from_millis(self.docker_cfg.poll_interval_ms.max(500))
            {
                self.last_docker_poll = Instant::now();
                changed |= self.poll_docker().await;
            }

            if changed {
                self.recompute().await;
            }
        }
    }

    async fn file_changed(&self) -> bool {
        let Ok(meta) = tokio::fs::metadata(&self.config_path).await else {
            return false;
        };
        meta.modified().ok() != self.last_config_mtime
    }

    async fn reload_file(&mut self) -> bool {
        let path = self.config_path.clone();
        let before = tokio::fs::metadata(&path)
            .await
            .ok()
            .and_then(|meta| meta.modified().ok());
        let registry = self.registry.clone();
        let default_timeout = self.default_timeout;
        let result = tokio::task::spawn_blocking(move || {
            let mut loaded = config_loader::load_file(&path)?;
            let validation = compile(
                &loaded.config.routes,
                &registry,
                CompileOptions {
                    default_timeout,
                    global_middlewares: loaded.config.middlewares.clone(),
                },
            );
            loaded
                .route_errors
                .extend(validation.errors.iter().map(ToString::to_string));
            loaded
                .route_errors
                .extend(config_loader::validate_pem(&loaded.config));
            Ok::<_, qora_core::ConfigError>(loaded)
        })
        .await;
        self.last_config_mtime = before;
        match result {
            Ok(Ok(loaded)) => {
                if !loaded.route_errors.is_empty() {
                    for error in &loaded.route_errors {
                        warn!("configuration reload rejected, keeping previous settings: {error}");
                    }
                    self.state
                        .metrics
                        .reload_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return false;
                }
                if loaded.config.plugins != self.state.config.plugins {
                    warn!("configuration reload rejected: plugin trust policy changes require restart");
                    self.state
                        .metrics
                        .reload_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return false;
                }
                if loaded.config.listeners.named != self.state.config.listeners.named
                    || loaded.config.listeners.proxy_protocol
                        != self.state.config.listeners.proxy_protocol
                    || loaded.config.listeners.tls_passthrough
                        != self.state.config.listeners.tls_passthrough
                {
                    warn!(
                        "configuration reload rejected: listener names, PROXY protocol and TLS passthrough require a restart"
                    );
                    self.state
                        .metrics
                        .reload_errors
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return false;
                }
                if loaded.config.listeners.http != self.state.config.listeners.http
                    || loaded.config.listeners.https != self.state.config.listeners.https
                    || loaded.config.listeners.quic != self.state.config.listeners.quic
                    || loaded.config.metrics.listen != self.state.config.metrics.listen
                {
                    warn!("listener changes require a restart; keeping current listeners");
                }
                if loaded.config.runtime.route_timeout_ms
                    != self.state.config.runtime.route_timeout_ms
                    || loaded.config.runtime.forwarded != self.state.config.runtime.forwarded
                    || loaded.config.runtime.trusted_proxies
                        != self.state.config.runtime.trusted_proxies
                    || loaded.config.runtime.http_redirect
                        != self.state.config.runtime.http_redirect
                    || loaded.config.runtime.https_redirect_port
                        != self.state.config.runtime.https_redirect_port
                    || loaded.config.runtime.browser_cache_secs
                        != self.state.config.runtime.browser_cache_secs
                    || loaded.config.log.access_log != self.state.config.log.access_log
                {
                    warn!("runtime/logging changes require a restart; keeping current values");
                }
                let old_tls = &self.state.config.tls;
                let new_tls = &loaded.config.tls;
                if old_tls.http2 != new_tls.http2
                    || old_tls.tls12 != new_tls.tls12
                    || old_tls.strict_sni != new_tls.strict_sni
                    || old_tls.client_ca_files != new_tls.client_ca_files
                    || old_tls.client_cert_optional != new_tls.client_cert_optional
                    || old_tls.acme != new_tls.acme
                {
                    warn!(
                        "TLS handshake and ACME settings require a restart; keeping current values"
                    );
                }
                self.file_routes = loaded.config.routes;
                self.tls = loaded.config.tls;
                self.tls.acme = old_tls.acme.clone();
                self.global_middlewares = loaded.config.middlewares;
                // PEMs and self-signed settings can change without new hosts.
                self.certs_dirty = true;
                let new_docker = loaded.config.docker;
                self.snapshot_versions.clear();
                if new_docker.socket != self.docker_cfg.socket
                    || new_docker.api_version != self.docker_cfg.api_version
                    || new_docker.label_prefix != self.docker_cfg.label_prefix
                    || new_docker.enabled != self.docker_cfg.enabled
                {
                    self.docker_client = DockerClient::new(&new_docker);
                }
                if !new_docker.enabled {
                    self.docker_routes.clear();
                }
                self.docker_cfg = new_docker;
                info!(
                    "configuration reloaded: {} static routes",
                    self.file_routes.len()
                );
                true
            }
            Ok(Err(err)) => {
                self.state
                    .metrics
                    .reload_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                warn!("configuration reload failed, keeping previous routes: {err}");
                false
            }
            Err(err) => {
                self.state
                    .metrics
                    .reload_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                warn!("configuration reload task failed: {err}");
                false
            }
        }
    }

    async fn poll_docker(&mut self) -> bool {
        let client = self.docker_client.clone();
        let cfg = self.docker_cfg.clone();
        let previous = self.snapshot_versions.clone();
        match tokio::task::spawn_blocking(move || {
            use std::os::unix::fs::MetadataExt;
            let mut versions = Vec::new();
            for path in &cfg.snapshots {
                let meta = std::fs::metadata(path)?;
                versions.push((meta.ino(), meta.modified()?));
            }
            if !versions.is_empty() && versions == previous {
                return Ok(None);
            }
            client
                .list_routes(&cfg)
                .map(|result| Some((versions, result)))
        })
        .await
        {
            Ok(Ok(None)) => false,
            Ok(Ok(Some((
                versions,
                DockerRoutes {
                    routes,
                    errors,
                    containers,
                },
            )))) => {
                self.snapshot_versions = versions;
                self.last_docker_error = None;
                for error in &errors {
                    warn!("docker route skipped: {error}");
                }
                if routes == self.docker_routes {
                    return false;
                }
                info!(
                    "docker discovery: {} containers, {} routes",
                    containers,
                    routes.len()
                );
                self.docker_routes = routes;
                true
            }
            Ok(Err(err)) => {
                self.note_docker_error(&err.to_string());
                false
            }
            Err(err) => {
                self.note_docker_error(&err.to_string());
                false
            }
        }
    }

    fn note_docker_error(&mut self, message: &str) {
        let now = Instant::now();
        let should_log = self
            .last_docker_error
            .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(60));
        if should_log {
            warn!("docker discovery unavailable, keeping previous routes: {message}");
            self.last_docker_error = Some(now);
        }
    }

    async fn recompute(&mut self) {
        let mut specs = Vec::with_capacity(self.file_routes.len() + self.docker_routes.len());
        // Matching static routes serve as a fallback when discovery drops a route.
        specs.extend(self.docker_routes.iter().cloned());
        specs.extend(self.file_routes.iter().cloned());
        let registry = self.registry.clone();
        let options = CompileOptions {
            default_timeout: self.default_timeout,
            global_middlewares: self.global_middlewares.clone(),
        };
        let result = tokio::task::spawn_blocking(move || compile(&specs, &registry, options)).await;
        let result = match result {
            Ok(result) => result,
            Err(err) => {
                self.state
                    .metrics
                    .reload_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                warn!("route compilation task failed: {err}");
                return;
            }
        };

        let errors = result.errors.len();
        let route_count = result.route_count;
        for error in &result.errors {
            if !self.docker_cfg.snapshots.is_empty()
                || matches!(error.kind, qora_core::RouteError::Middleware(_))
            {
                warn!("route activation failed; retaining previous router: {error}");
                self.state
                    .metrics
                    .reload_errors
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return;
            }
            warn!("route skipped: {error}");
        }
        let hosts = result.hosts.clone();
        crate::app::health::inherit(&self.state.router(), &result.router);
        self.state.router.store(Arc::new(result.router));
        self.state
            .metrics
            .reloads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.state
            .metrics
            .reload_errors
            .fetch_add(errors as u64, std::sync::atomic::Ordering::Relaxed);
        info!(
            "routes applied: {route_count} routes, {} certificate names, {errors} invalid",
            hosts.len()
        );

        if self.certs_dirty || self.last_hosts.as_ref() != Some(&hosts) {
            let tls = self.tls.clone();
            let store = self.state.certs.clone();
            let hosts_for_certs = hosts.clone();
            match tokio::task::spawn_blocking(move || {
                crate::security::certs::refresh_store(&store, &tls, &hosts_for_certs)
            })
            .await
            {
                Ok(build) => {
                    for error in &build.errors {
                        warn!("certificate skipped: {error}");
                    }
                    if build.generated > 0 {
                        info!("generated {} self-signed certificates", build.generated);
                    }
                }
                Err(err) => warn!("certificate refresh task failed: {err}"),
            }
            self.last_hosts = Some(hosts.clone());
            self.certs_dirty = false;
        }

        if let Some(tx) = &self.acme_tx {
            let _ = tx.try_send(hosts);
        }
    }
}
