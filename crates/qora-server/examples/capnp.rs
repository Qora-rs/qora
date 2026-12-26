//! Run with cargo run -p qora-server --example capnp.
#[path = "../src/plugins/rpc/generated/hook_capnp.rs"]
#[allow(dead_code)] // Only the server half is used in this example.
mod hook_capnp;

use base64::prelude::{Engine, BASE64_STANDARD};
use capnp_rpc::{rpc_twoparty_capnp::Side, twoparty, RpcSystem};
use hook_capnp::middleware;
use std::rc::Rc;
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};

struct Policy;
impl middleware::Server for Policy {
    async fn invoke(
        self: Rc<Self>,
        params: middleware::InvokeParams,
        mut results: middleware::InvokeResults,
    ) -> capnp::Result<()> {
        let event: serde_json::Value = serde_json::from_slice(params.get()?.get_input()?)
            .map_err(|e| capnp::Error::failed(e.to_string()))?;
        let output: &[u8] = match event["phase"].as_str() {
            Some("request_body" | "response_body") => {
                let mut bytes = BASE64_STANDARD
                    .decode(event["body"].as_str().unwrap_or_default())
                    .map_err(|e| capnp::Error::failed(e.to_string()))?;
                bytes.make_ascii_uppercase();
                let reply = serde_json::json!({"body":BASE64_STANDARD.encode(bytes)}).to_string();
                results.get().set_output(reply.as_bytes());
                return Ok(());
            }
            Some("request") if event["headers"]["x-plan"] == "trial" => {
                br#"{"rewrite":"/trial","context":"trial"}"#
            }
            Some("response") if event["context"] == "trial" => br#"{"set":{"x-policy":"trial"}}"#,
            _ => b"{}",
        };
        results.get().set_output(output);
        Ok(())
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:9701").await?;
    tokio::task::LocalSet::new()
        .run_until(async {
            loop {
                let (socket, _) = listener.accept().await?;
                let (rx, tx) = socket.into_split();
                let network = twoparty::VatNetwork::new(
                    rx.compat(),
                    tx.compat_write(),
                    Side::Server,
                    Default::default(),
                );
                let client: middleware::Client = capnp_rpc::new_client(Policy);
                tokio::task::spawn_local(RpcSystem::new(Box::new(network), Some(client.client)));
            }
        })
        .await
}
