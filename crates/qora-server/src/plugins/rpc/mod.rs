use crate::hook_capnp::middleware;
use anyhow::{ensure, Context};
use capnp_rpc::{rpc_twoparty_capnp::Side, twoparty, RpcSystem};
use qora_core::config::PluginService;
use std::{net::SocketAddr, sync::OnceLock, time::Duration};
use tokio::{
    net::TcpStream,
    sync::{mpsc, oneshot},
    time::timeout,
};
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
use tonic::transport::{Channel, Endpoint};

use super::MAX_MESSAGE;

#[derive(Clone, prost::Message)]
struct Envelope {
    #[prost(bytes = "vec", tag = "1")]
    json: Vec<u8>,
}

struct Job {
    input: Vec<u8>,
    reply: oneshot::Sender<anyhow::Result<Vec<u8>>>,
}

pub struct Service {
    primary: Option<mpsc::Sender<Job>>,
    grpc: Option<Endpoint>,
    channel: OnceLock<Channel>,
    deadline: Duration,
    slots: tokio::sync::Semaphore,
}

pub fn validate(config: &PluginService) -> anyhow::Result<Duration> {
    let ms = config.timeout_ms.unwrap_or(200);
    ensure!((1..=5000).contains(&ms), "expected timeout_ms in 1..=5000");
    ensure!(
        config.capnp.is_some() || config.grpc.is_some(),
        "missing middleware service address"
    );
    for addr in [config.capnp, config.grpc].into_iter().flatten() {
        ensure!(
            addr.port() != 0 && !addr.ip().is_unspecified(),
            "invalid middleware service address"
        );
    }
    Ok(Duration::from_millis(ms))
}

impl Service {
    pub fn new(config: &PluginService) -> anyhow::Result<Self> {
        let deadline = validate(config)?;
        let grpc = config
            .grpc
            .map(|addr| Endpoint::from_shared(format!("http://{addr}")))
            .transpose()?;
        let primary = if let Some(addr) = config.capnp {
            // Cap'n Proto capabilities are !Send. Multiplex calls on a local
            // executor and pass only owned payloads across the thread boundary.
            let (tx, rx) = mpsc::channel(128);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            std::thread::Builder::new()
                .name("qora-capnp".into())
                .spawn(move || {
                    tokio::task::LocalSet::new().block_on(&runtime, serve(rx, addr, deadline));
                })?;
            Some(tx)
        } else {
            None
        };
        Ok(Self {
            primary,
            grpc,
            channel: OnceLock::new(),
            deadline,
            slots: tokio::sync::Semaphore::new(128),
        })
    }

    pub async fn invoke(&self, input: Vec<u8>) -> anyhow::Result<Vec<u8>> {
        let _slot = self.slots.try_acquire()?;
        if let Some(primary) = &self.primary {
            let (reply, result) = oneshot::channel();
            let job = Job {
                input: input.clone(),
                reply,
            };
            if primary.try_send(job).is_ok() {
                if let Ok(Ok(Ok(bytes))) = timeout(self.deadline, result).await {
                    return Ok(bytes);
                }
            }
        }
        let endpoint = self.grpc.as_ref().context("Cap'n Proto unavailable")?;
        timeout(self.deadline, async {
            let channel = self.channel.get_or_init(|| endpoint.connect_lazy());
            let mut client = tonic::client::Grpc::new(channel.clone())
                .max_decoding_message_size(MAX_MESSAGE + 8);
            client.ready().await?;
            let path = http::uri::PathAndQuery::from_static("/qora.v1.Middleware/Invoke");
            let response: tonic::Response<Envelope> = client
                .unary(
                    tonic::Request::new(Envelope { json: input }),
                    path,
                    tonic_prost::ProstCodec::default(),
                )
                .await?;
            Ok(response.into_inner().json)
        })
        .await?
    }
}

async fn serve(mut jobs: mpsc::Receiver<Job>, addr: SocketAddr, deadline: Duration) {
    while let Some(first) = jobs.recv().await {
        if first.reply.is_closed() {
            continue;
        }
        let Ok(Ok(stream)) = timeout(deadline, TcpStream::connect(addr)).await else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let (reader, writer) = stream.into_split();
        let mut options = capnp::message::ReaderOptions::new();
        options.traversal_limit_in_words(Some(MAX_MESSAGE / 4 + 1024));
        let network = twoparty::VatNetwork::new(
            reader.compat(),
            writer.compat_write(),
            Side::Client,
            options,
        );
        let mut rpc = RpcSystem::new(Box::new(network), None);
        let client: middleware::Client = rpc.bootstrap(Side::Server);
        dispatch(&client, first, deadline);
        loop {
            tokio::select! {
                _ = &mut rpc => break,
                job = jobs.recv() => match job {
                    Some(job) => dispatch(&client, job, deadline),
                    None => return,
                }
            }
        }
    }
}

fn dispatch(client: &middleware::Client, job: Job, deadline: Duration) {
    if job.reply.is_closed() {
        return;
    }
    let mut request = client.invoke_request();
    request.get().set_input(&job.input);
    let promise = request.send().promise;
    tokio::task::spawn_local(async move {
        let result = async {
            let response = timeout(deadline, promise).await??;
            let bytes = response.get()?.get_output()?;
            ensure!(bytes.len() <= MAX_MESSAGE, "Cap'n Proto result too large");
            Ok(bytes.to_vec())
        }
        .await;
        let _ = job.reply.send(result);
    });
}
