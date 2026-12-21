use crate::app::shared::SharedState;
use crate::pingora_frontend::QoraProxy;
use crate::security::tls;
use anyhow::Context;
use pingora::server::{
    configuration::{Opt, ServerConf},
    Server,
};
use std::{net::SocketAddr, sync::Arc};

pub(super) fn start_pingora(
    state: Arc<SharedState>,
    http_addrs: &[SocketAddr],
    https_addrs: &[SocketAddr],
    metrics_addr: Option<&SocketAddr>,
    proxy_protocol: &std::collections::BTreeMap<SocketAddr, Vec<ipnet::IpNet>>,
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
    if !proxy_protocol.is_empty() {
        listeners.set_pre_tls_callback(Arc::new(
            crate::pingora_frontend::proxy_protocol::ProxyProtocol(proxy_protocol.clone()),
        ));
    }
    // The HTTP/1 parser already buffers reads. Retain the transport write
    // buffer to coalesce headers and short bodies on the same socket.
    for addr in http_addrs {
        listeners.add_listener(
            ListenerConfig::tcp(addr.to_string()).l4_buffer(L4BufferSettings::default().read(0)),
        );
    }
    let mut proxy =
        pingora::proxy::HttpProxy::new(QoraProxy::new(state.clone()), server.configuration.clone());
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
