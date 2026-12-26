use super::*;
use http::{HeaderMap, Method};
use qora_core::request::Protocol;

#[test]
fn wire_contract_projects_fields_and_checks_effects() {
    let c = Contract::new(&[Read::Path], &[Write::Rewrite]);
    let plugin = Plugin {
        request: Some(c.clone()),
        response: None,
        counter: None,
        backend: Backend::Wasm(Arc::new(module("unreachable", "unreachable"))),
        phase: Phase::Request,
        headers: vec![HeaderName::from_static("authorization")],
        config: ConfigValue::Null,
        source: None,
    };
    let mut headers = HeaderMap::new();
    headers.insert("authorization", HeaderValue::from_bytes(&[0x90]).unwrap());
    let req = request(&mut headers);
    let bytes = plugin
        .input(
            req.headers,
            req.protocol,
            Some(&req),
            None,
            &Context::default(),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        serde_json::json!({"version":1,"phase":"request","path":"/foo"})
    );
    for denied in [
        r#"{"reroute":"/other"}"#,
        r#"{"set":{"x-secret":"yes"}}"#,
        r#"{"body":"AA=="}"#,
        r#"{"context":"x"}"#,
    ] {
        let out: wire::Output = serde_json::from_str(denied).unwrap();
        assert!(out.check(Some(&c)).is_err());
    }
    let out: wire::Output = serde_json::from_str(r#"{"rewrite":"/trial"}"#).unwrap();
    assert!(out.check(Some(&c)).is_ok());
    assert!(out.check(None).is_err());
}

#[test]
fn binary_events_and_contract_limits() {
    let mut c = Contract::new(&[Read::Body], &[Write::Body]);
    assert!(c.validate(true).is_err());
    c.body = BodyMode::Stream;
    assert!(c.validate(false).is_ok());
    c.limit = 0;
    assert!(c.validate(true).is_err());
    let bytes = bytes::Bytes::from_static(&[0, 255, 1]);
    let event = BodyEvent {
        request: true,
        bytes: &bytes,
        end: false,
    };
    let encoded = wire::body_input(&event, &Context::default(), None).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&encoded).unwrap(),
        serde_json::json!({"version":1,"phase":"request_body","end":false,"body":"AP8B"})
    );
    let out: wire::Output = serde_json::from_str(r#"{"body":"AP8B"}"#).unwrap();
    assert_eq!(out.body().unwrap().unwrap(), bytes);
    let invalid: wire::Output = serde_json::from_str(r#"{"body":"","status":200}"#).unwrap();
    assert!(invalid.body().is_err());
}

#[tokio::test]
async fn native_effects_must_be_declared() {
    struct Invalid;
    impl Middleware for Invalid {
        fn name(&self) -> &'static str {
            "invalid"
        }
        fn contract(&self, request: bool) -> Option<Contract> {
            request.then(|| Contract::new(&[Read::Path], &[Write::Rewrite]))
        }
        fn on_request(&self, req: &mut RequestView<'_>) -> Decision {
            req.headers.remove_header("authorization");
            Decision::Continue
        }
    }
    let mut headers = HeaderMap::new();
    headers.insert("authorization", HeaderValue::from_static("secret"));
    let result = Context::default()
        .run_request(&[Arc::new(Invalid)], &mut request(&mut headers))
        .await;
    assert!(matches!(result,Decision::Respond(r) if r.status==StatusCode::BAD_GATEWAY));
    assert_eq!(headers["authorization"], "secret");
}

fn module(request: &str, response: &str) -> wasm::Module {
    let bytes = wat::parse_str(format!(
        r#"
        (module
          (memory (export "memory") 2)
          (func (export "qora_alloc") (param i32) (result i32) i32.const 1024)
          (func (export "qora_request_v1") (param i32 i32) (result i64) {request})
          (func (export "qora_response_v1") (param i32 i32) (result i64) {response})
          (data (i32.const 0) "{{\"set\":{{\"x-wasm\":\"yes\"}},\"context\":\"first\"}}")
          (data (i32.const 128) "{{\"status\":201}}"))"#
    ))
    .unwrap();
    wasm::compile(&bytes).unwrap()
}

fn guest(module: wasm::Module) -> Arc<dyn Middleware> {
    Arc::new(Plugin {
        request: None,
        response: None,
        counter: None,
        backend: Backend::Wasm(Arc::new(module)),
        phase: Phase::Both,
        headers: vec![],
        config: ConfigValue::Null,
        source: None,
    })
}

fn request(headers: &mut HeaderMap) -> RequestView<'_> {
    RequestView {
        headers,
        method: &Method::GET,
        path: "/foo",
        peer: "127.0.0.1:1111".parse().unwrap(),
        protocol: Protocol::Http2,
    }
}

#[test]
fn v1_input_filters_headers_and_embeds_prevalidated_data() {
    let data = Snapshot::preload(Duration::from_secs(60), || {
        serde_json::from_str::<Box<serde_json::value::RawValue>>(r#"{"color":"blue"}"#)
    })
    .unwrap();
    let plugin = Plugin {
        request: None,
        response: None,
        counter: None,
        backend: Backend::Wasm(Arc::new(module("unreachable", "unreachable"))),
        phase: Phase::Both,
        headers: vec![HeaderName::from_static("x-tenant")],
        source: Some(Arc::new(data)),
        config: ConfigValue::Null,
    };
    let mut headers = HeaderMap::new();
    headers.insert("x-tenant", HeaderValue::from_static("shop"));
    headers.insert("authorization", HeaderValue::from_static("private"));
    let req = request(&mut headers);
    let bytes = plugin
        .input(
            req.headers,
            req.protocol,
            Some(&req),
            None,
            &Context::default(),
        )
        .unwrap();
    let event: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(event["version"], 1);
    assert_eq!(event["headers"], serde_json::json!({"x-tenant": "shop"}));
    assert_eq!(event["data"]["color"], "blue");
    assert_eq!(event["path"], "/foo");
}

#[test]
fn url_policy_is_exact_and_cache_is_verified() {
    let hosts = vec!["cdn.example".into()];
    for bad in [
        "http://cdn.example",
        "https://cdn.example.evil",
        "https://cdn.example@other",
        "https://a@cdn.example",
    ] {
        assert!(download::checked_url(bad, &hosts).is_err());
    }
    let dir = tempfile::tempdir().unwrap();
    let url = download::checked_url("https://cdn.example/plugin", &hosts).unwrap();
    assert!(wasm::load(url.clone(), "../file", dir.path()).is_err());
    let bytes = wat::parse_str("(module)").unwrap();
    let hash = wasm::digest(&bytes);
    std::fs::write(dir.path().join(format!("{hash}.wasm")), bytes).unwrap();
    let module = wasm::load(url, &hash, dir.path()).unwrap();
    assert!(wasm::validate(&module, Phase::Both).is_err());
}

#[tokio::test]
async fn wasm_both_hooks_and_context() {
    let request_json = r#"{"set":{"x-wasm":"yes"},"context":"first"}"#;
    let module = module(
        &format!("i64.const {}", request_json.len()),
        &format!("i64.const {}", (128u64 << 32) | 14),
    );
    let chain = [guest(module)];
    let mut ctx = Context::default();
    let mut headers = HeaderMap::new();
    assert!(matches!(
        ctx.run_request(&chain, &mut request(&mut headers)).await,
        Decision::Continue
    ));
    assert_eq!(headers["x-wasm"], "yes");
    assert_eq!(ctx.get::<String>().unwrap(), "first");
    let mut status = StatusCode::OK;
    ctx.run_response(
        &chain,
        &mut ResponseView {
            headers: &mut headers,
            status: &mut status,
            protocol: Protocol::Http2,
            origin: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn larger_guest_restarts_with_full_limits() {
    let guest = module(
        "i32.const 3 memory.grow i32.const 2 i32.ne if unreachable end i64.const 2",
        "unreachable",
    );
    let result = wasm::invoke(Arc::new(guest), vec![], true).await.unwrap();
    assert_eq!(result, b"{\"");
}

#[tokio::test]
async fn bad_guest_fails_closed_and_cannot_poison_next_call() {
    for code in [
        "loop br 0 end unreachable",
        "i64.const 65537",
        "i64.const -4294967294",
        "unreachable",
    ] {
        let chain = [guest(module(code, "unreachable"))];
        let mut ctx = Context::default();
        let mut headers = HeaderMap::new();
        let Decision::Respond(response) = ctx.run_request(&chain, &mut request(&mut headers)).await
        else {
            panic!()
        };
        assert_eq!(response.status, StatusCode::BAD_GATEWAY);
    }
    assert!(
        wasm::compile(&wat::parse_str(r#"(module (import "env" "read" (func)))"#).unwrap())
            .is_err()
    );
    assert!(wasm::validate(
        &wasm::compile(&wat::parse_str("(module (memory 129))").unwrap()).unwrap(),
        Phase::Request
    )
    .is_err());
}

#[test]
fn reject_framing_headers_and_illegal_decisions() {
    for text in [
        r#"{"set":{"Content-Length":"1"}}"#,
        r#"{"remove":["transfer-encoding"]}"#,
        r#"{"status":201}"#,
        r#"{"respond":{"status":204,"body":"oops"}}"#,
        r#"{"set":{"a":"b\r\nbad"}}"#,
    ] {
        let out: wire::Output = serde_json::from_str(text).unwrap();
        assert!(out
            .request(&mut request(&mut HeaderMap::new()), &mut Context::default())
            .is_err());
    }
}

#[tokio::test]
async fn context_is_private_to_the_chain_entry_and_request() {
    struct Marker(u16);
    impl Middleware for Marker {
        fn name(&self) -> &'static str {
            "marker"
        }
        fn request<'a>(
            &'a self,
            _: &'a mut RequestView<'_>,
            ctx: &'a mut Context,
        ) -> Hook<'a, Decision> {
            assert!(ctx.get::<u16>().is_none());
            ctx.set(self.0);
            Hook::Ready(Decision::Continue)
        }
        fn response<'a>(
            &'a self,
            _: &'a mut ResponseView<'_>,
            ctx: &'a mut Context,
        ) -> Hook<'a, Result<(), MiddlewareError>> {
            assert_eq!(ctx.get::<u16>(), Some(&self.0));
            Hook::Ready(Ok(()))
        }
    }
    let chain: [Arc<dyn Middleware>; 2] = [Arc::new(Marker(1)), Arc::new(Marker(2))];
    for _ in 0..2 {
        let mut ctx = Context::default();
        let mut headers = HeaderMap::new();
        let mut status = StatusCode::OK;
        ctx.run_request(&chain, &mut request(&mut headers)).await;
        ctx.run_response(
            &chain,
            &mut ResponseView {
                headers: &mut headers,
                status: &mut status,
                protocol: Protocol::Http2,
                origin: None,
            },
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn capnp_multiplexes_calls_over_one_connection() {
    use crate::hook_capnp::middleware;
    use capnp_rpc::{rpc_twoparty_capnp::Side, twoparty, RpcSystem};
    use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
    struct Echo;
    impl middleware::Server for Echo {
        async fn invoke(
            self: std::rc::Rc<Self>,
            params: middleware::InvokeParams,
            mut results: middleware::InvokeResults,
        ) -> capnp::Result<()> {
            results.get().set_output(params.get()?.get_input()?);
            Ok(())
        }
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let service = rpc::Service::new(&qora_core::config::PluginService {
        capnp: Some(listener.local_addr().unwrap()),
        grpc: None,
        timeout_ms: Some(2000),
    })
    .unwrap();
    let server = async {
        let (stream, _) = listener.accept().await.unwrap();
        let (rx, tx) = stream.into_split();
        let network = twoparty::VatNetwork::new(
            rx.compat(),
            tx.compat_write(),
            Side::Server,
            Default::default(),
        );
        let client: middleware::Client = capnp_rpc::new_client(Echo);
        RpcSystem::new(Box::new(network), Some(client.client)).await
    };
    let calls = async {
        let (a, b) = tokio::join!(service.invoke(vec![1]), service.invoke(vec![2]));
        assert_eq!(a.unwrap(), [1]);
        assert_eq!(b.unwrap(), [2]);
    };
    tokio::select! {
        error = server => panic!("premature disconnect: {error:?}"),
        () = calls => {}
    }
}

#[test]
fn preload_is_required_and_invalid_updates_keep_last_success() {
    let failed = Snapshot::preload(Duration::from_secs(1), || Err::<u8, _>("offline"));
    assert!(failed.is_err());
    let (tx, rx) = std::sync::mpsc::channel();
    let mut i = 0;
    let state = Snapshot::preload(Duration::from_secs(1), move || {
        i += 1;
        let _ = tx.send(i);
        match i {
            1 => Ok("one"),
            2 => Ok("two"),
            _ => Err("offline"),
        }
    })
    .unwrap();
    assert_eq!(*state.load(), "one");
    for i in 1..=4 {
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), i);
    }
    assert_eq!(*state.load(), "two");
    drop(state);
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(2)),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
    ));
}
