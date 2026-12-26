---
title: Write middleware
description: Run Rust, WebAssembly or external Cap’n Proto and gRPC hooks on requests and responses, with shared background data.
---

Qora runs the same v1 hooks on HTTP/1.1, HTTP/2 and HTTP/3. Use
[built-in middleware](../access/#middleware) for common rules. Choose an
extension when you need custom logic:

| Implementation | When to use it | Deployment |
| --- | --- | --- |
| Native Rust | Trusted code, typed state, low overhead | Rebuild Qora |
| WebAssembly | Self-contained request or response filters | Pin an HTTPS artifact by SHA-256 |
| External | Existing services, asynchronous I/O | Cap’n Proto RPC, gRPC or both |

Hooks run in declaration order in **both** phases. Request hooks run after
route selection and access checks, before forwarding and path rewriting.
A direct response stops the chain and skips the upstream. Response hooks
run on upstream response headers before the body is sent. Only routes with
an explicit body contract use the body adapter.

[Build three complete Rust handlers](../rust-middleware/) to try a native
counter, a stateful WASM guest and a Cap’n Proto service locally.

See [middleware cost](../../operate/benchmarks/#middleware-cost) for measurements
of native hooks, WASM and both RPC protocols.

## Declare inputs and outputs

Qora compiles each route into separate request, response and body hook
lists. A missing phase is skipped. This request hook sees only `version`,
`phase`, `route` (the compiled route ID) and the selected header. It can
return `{"rewrite":"/trial"}` or `{"reroute":"/quota"}`. An undeclared
output fails the call with 502.

```yaml
middlewares:
  - external:
      service: policy
      headers: [x-plan]
      request:
        reads: [route, headers]
        writes: [rewrite, reroute]
```

| Phase | `reads` | `writes` |
| --- | --- | --- |
| Either | `headers`, `route`, `protocol`, `config`, `context`, `body`; `data` for WASM | `headers` (`set`, `remove`), `body` |
| Request only | `method`, `path`, `ip`, `counter` (WASM) | `context`, `respond`, `rewrite`, `reroute` |
| Response only | `status`, `origin` (native only) | `status` |

Use the same keys in labels, for example
`qora.middleware.wasm.request.reads=route,headers` and
`qora.middleware.wasm.request.writes=rewrite,reroute`. Select header names
separately with `qora.middleware.wasm.headers=x-plan`. Without either
contract, `phase` preserves the [original metadata envelope](#json-contract-for-wasm-and-rpc).
Legacy filters cannot change paths or bodies. Native Rust implements
`Middleware::contract`; native code is trusted and runs inside Qora.

`rewrite` continues the current chain with the new path, keeping its
upstream and route rewrite rules. `reroute` abandons the current chain
and its context, resolves the new target on the same host and listener,
checks the destination access policy and starts its chain. Header changes
carry over, including removed credentials. The fifth transition returns
508. Use a single local path starting with `/`, including the desired query
string. The old query is replaced. Only one of `respond`, `rewrite` and
`reroute` may appear in a decision.

## Body events

```yaml
middlewares:
  - external:
      service: policy
      request: {reads: [body], writes: [body], body: buffered, limit: 65536}
      response: {reads: [body], writes: [body], body: stream}
```

The request example sends one `request_body` event before contacting the
origin. The response sends `response_body` events as data arrives. For
example, replace the bytes `abc` with `ABC`:

```json
{"version":1,"phase":"response_body","body":"YWJj","end":false}
```

```json
{"body":"QUJD"}
```

The wire encoding is standard padded Base64. `{}` forwards the original
bytes; `{"body":""}` drops them. Native Rust receives `BodyEvent` and
returns `Hook::Ready(Ok(Some(bytes)))` or `Ok(None)` for unchanged data.
WASM uses the existing export for that direction. Header hooks run before
body events if other fields were declared; body events can also read the
entry's `context` when selected. Only body replacement is legal in a body
event. A stream cannot reroute after sending bytes to the origin.

- `buffered`: one event with `end: true`, including an empty request. The
  smallest configured limit in the phase applies (default and maximum
  1 MiB). Oversized request input returns 413, oversized response input
  or invalid replacement returns 502. A process admits up to 64 concurrent
  buffered exchanges and returns 503 when all slots are occupied.
- `stream`: up to 32 KiB per input chunk, followed by an empty `end: true`
  event. `limit` bounds individual inputs and replacements. Chunk boundaries
  are arbitrary. A failure after headers have been sent interrupts the
  stream. Keep partial tokens in native `Context` when parsing across chunks.
- A phase uses one mode. Mixing modes within a phase fails configuration.
  Metadata messages are capped at 64 KiB, body envelopes at 2 MiB.
  The WASM guest still has its memory and fuel limits.

Body-enabled routes use a separate pooled Hyper forwarding path with a
whole-exchange route timeout. They skip automatic compression, browser
cache decoration and connection retries. Use identity encoding. Tunnels,
encoded or partial bodies in a filtered direction, and forwarding trailers
are unsupported. HEAD and bodyless response statuses skip response body
events. Other routes keep their normal forwarding path.

## Load data before serving

For example, have a deployment service return a JSON string such as `"blue"`.
Qora fetches it once and refreshes it every five minutes. The native
`snapshot_header` middleware inserts it into the upstream request and
downstream response. Set `phase` to `request`, `response` or `both` (default).

```yaml
plugins:
  allowed_hosts: [config.example.com, cdn.example.com]
  cache_dir: /var/lib/qora/plugins
  sources:
    release:
      url: https://config.example.com/release.json
      refresh_secs: 300
routes:
  - upstream: http://app:8080
    middlewares:
      - snapshot_header:
          source: release
          header: x-release
          phase: both
```

The first successful load is required before activation, including during
`--check`. Subsequent download or parsing errors keep the last valid value,
with no expiry. Updates run outside request workers. `snapshot_header`
pins the same value for both phases and accepts a JSON string up to 4 KiB
that is valid as an HTTP header value. WASM accepts any JSON value in `data`.
The source response limit is 32 KiB. Each source and parser pair shares a
refresh task across routes. External services manage their own snapshots.

`plugins` is an administrator-controlled startup policy. Restart Qora when
changing it. Route bindings can reload. Only allow trusted publishers and
services. Anyone who can set discovery labels can select allowed services,
sources and artifacts. Do not expose secrets through shared sources.

## Attach a WASM filter

From the repository root, build the sample with Clang and `wasm-ld`:

```sh
clang --target=wasm32 -O2 -nostdlib -Wl,--no-entry -Wl,--export-memory \
  -o filter.wasm examples/middleware/filter.c
sha256sum filter.wasm
```

Publish `filter.wasm` to your allowed HTTPS host. Set `FILTER_SHA256` in
Compose to the 64 hexadecimal digits printed above. Keep the `plugins`
policy from the previous example and mount a writable, private cache
directory. A service-level binding applies to both named routes:

```yaml
labels:
  qora.enable: "true"
  qora.port: "8080"
  qora.middlewares: wasm
  qora.middleware.wasm.url: https://cdn.example.com/filter.wasm
  qora.middleware.wasm.sha256: "${FILTER_SHA256:?set FILTER_SHA256}"
  qora.middleware.wasm.phase: both
  qora.middleware.wasm.headers: x-request-id,accept
  qora.middleware.wasm.source: release
  qora.routes.shop.host: shop.example.com
  qora.routes.api.host: api.example.com
  qora.routes.api.middleware.wasm.phase: request
```

For a single named route, move `qora.middlewares` and every
`qora.middleware.wasm.*` under `qora.routes.shop.*`. For static YAML,
use `middlewares: [{wasm: ...}]` with the same options. `headers`, `source`
and `config` are optional. `config` is passed to the guest as JSON.

Qora checks the exact URL hostname against `allowed_hosts`, disables
redirects and HTTP proxies, and verifies the digest even on cache hits.
Downloads have a 10-second timeout. Verified modules are written atomically
as `<sha256>.wasm`; active routes share compiled code. To deploy a new
version, change the digest and optionally the URL. Old files remain in the
cache until removed by the operator. A digest pins content; it does not
authenticate the person supplying a label.

### WASM ABI v1

Export `memory` and the functions below, using 32-bit linear memory. Only
the selected phases are required. No WASI or other imports are available.

| Export | Signature | Contract |
| --- | --- | --- |
| `qora_alloc` | `(i32) -> i32` | Reserve the requested byte count and return its offset |
| `qora_request_v1` | `(i32, i32) -> i64` | Read input at `(offset, length)` and return the output span |
| `qora_response_v1` | `(i32, i32) -> i64` | Same convention for the response phase |

The high 32 bits of the result contain the output byte offset; the low
32 bits contain its length. Input and output are UTF-8 JSON. Each call
uses a fresh instance; use `context` to carry state. Limits: 4 MiB module,
8 MiB linear memory, 4,096 table elements, 500,000 Wasmi fuel units per
full execution including initialization, 64 active modules and four simultaneous
executions per process. Qora waits up to 250 ms including queueing.

For modules up to 16 KiB with inputs up to 4 KiB, Qora first tries a
short execution on the worker (4,096 fuel, 256 KiB memory). If this attempt
fails, Qora starts a fresh instance with the full limits on a blocking
thread. Larger filters go directly to the blocking pool. The guest has no
external side effects; Qora applies only the final result.

## Use an external service

Use the schemas in `crates/qora-server/contracts/v1/hook.capnp` and
`hook.proto`. The example serves both protocols on loopback. With Python,
`pycapnp` and `grpcio-tools` installed, run from the repository root:

```sh
out=$(mktemp -d)
python -m grpc_tools.protoc -I crates/qora-server/contracts/v1 \
  --python_out="$out" --grpc_python_out="$out" hook.proto
PYTHONPATH="$out" python examples/middleware/service.py
```

```yaml
plugins:
  services:
    policy:
      capnp: "127.0.0.1:9701"
      grpc: "127.0.0.1:9702"
      timeout_ms: 200
routes:
  - upstream: http://127.0.0.1:9000
    middlewares:
      - external: {service: policy, phase: both}
```

In Compose use `qora.middlewares: external` and
`qora.middleware.external.service: policy`. Only administrator-defined
IP:port endpoints are accepted. Both protocols use plaintext TCP; keep them
on loopback or a protected network. The Cap’n Proto bootstrap interface is
`Middleware.invoke`. The gRPC path is `/qora.v1.Middleware/Invoke`.

Specify either endpoint alone, or both for Cap’n Proto first and gRPC on
RPC failure or timeout. A completed decision (including denial) is final.
Make handlers idempotent: a timed-out call may have reached the service.
Each attempt has its own timeout (default 200 ms, range 1–5,000 ms).
Each service allows 128 in-flight calls. An unavailable service, overload,
invalid result or trapped guest fails the affected request with 502.

## JSON contract for WASM and RPC

Each metadata message is limited to 64 KiB. This example shows a legacy request:

```json
{
  "version": 1, "phase": "request", "protocol": "h2",
  "method": "GET", "path": "/items", "ip": "192.0.2.1",
  "headers": {"x-request-id": "abc"}, "status": null,
  "config": null, "data": "blue", "context": null
}
```

`protocol` is `http/1.1`, `h2` or `h3`. `path` excludes the query string.
Only explicitly selected headers are sent, with lowercase names and the
first textual value. On response, `status` is the upstream status seen by
the hook, `headers` comes from the response, and `method`, `path` and `ip`
are null. Return a string in `context` (up to 4 KiB) from the request hook
to pass information to the same entry's response hook.

| Return value | Effect |
| --- | --- |
| `{}` | Continue unchanged |
| `{"set":{"x-tier":"gold"},"remove":["x-debug"],"context":"gold"}` | Remove then set headers and save request state |
| `{"respond":{"status":403,"body":"denied"},"set":{"content-type":"text/plain"}}` | Respond directly from a request hook |
| `{"status":201,"set":{"x-filter":"v1"}}` | Change upstream response status and headers |

Unknown output fields, invalid header values and more than 64 changes are
rejected. Framing, connection, encoding and host headers are reserved.
Status changes cannot switch to or from a bodyless status.

## Write native Rust middleware

Import `qora_core::middleware::v1`. Implement `Middleware` and register a
factory in `crates/qora-server/src/plugins/mod.rs` before returning the
registry. Rebuild Qora. The same registration handles YAML and Docker labels.

```rust
use qora_core::middleware::v1::*;
use std::sync::Arc;

struct Mark;

impl Middleware for Mark {
    fn name(&self) -> &'static str { "mark" }

    fn contract(&self, request: bool) -> Option<Contract> {
        Some(if request {
            Contract::new(&[Read::Method], &[Write::Context])
        } else {
            Contract::new(&[Read::Context], &[Write::Headers])
        })
    }

    fn request<'a>(&'a self, req: &'a mut RequestView<'_>, ctx: &'a mut Context)
        -> Hook<'a, Decision>
    {
        ctx.set(req.method.clone());
        Hook::Ready(Decision::Continue)
    }

    fn response<'a>(&'a self, resp: &'a mut ResponseView<'_>, ctx: &'a mut Context)
        -> Hook<'a, Result<(), MiddlewareError>>
    {
        if ctx.get::<http::Method>() == Some(&http::Method::GET) {
            resp.headers.set_header(http::HeaderName::from_static("x-mark"),
                                    http::HeaderValue::from_static("get"));
        }
        Hook::Ready(Ok(()))
    }
}

fn register(registry: &mut MiddlewareRegistry) {
    registry.register("mark", Box::new(|_| Ok(Arc::new(Mark))));
}
```

Call `register(&mut registry)` during registration. `Context` stores one
typed value per chain entry per request. Simple synchronous filters can
implement `on_request` and `on_response` directly. `Hook::pending(async
move { ... })` supports asynchronous work. Apply a timeout and avoid
blocking the proxy worker.

For a typed cache, construct `Snapshot::preload(interval, loader)` in the
factory. The loader returns `Result<T, E>` and runs synchronously once, then
on its own refresh thread. Read `snapshot.load()` for an `Arc<T>` without
waiting for network I/O. Share snapshots across routes and bound loader I/O.
See `SnapshotHeader` for a complete native implementation.
