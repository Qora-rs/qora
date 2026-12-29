---
title: Configuration reference
description: Qora YAML and TOML sections, defaults and reload behavior.
---

Pass `--config /path/to/qora.yaml` or set `QORA_CONFIG`. The binary defaults
to `qora.yaml`, falling back to `qora.toml` when only the latter exists.
Relative [file provider](../files/) paths start at the main file's directory.
Other relative paths start at the process working directory. Check before deployment:

```sh
qora --config /etc/qora/qora.yaml --check
```

## Top-level keys

| Key | Purpose |
| --- | --- |
| `listeners` | TCP HTTP/HTTPS binds, QUIC binds, listener aliases and PROXY protocol |
| `routes` | Static request matches, upstreams and policies |
| `providers.file` | [Additional routes](../files/) from `filename` or `directory` |
| `middlewares` | Default middleware chain; a route can override an entry by name |
| `plugins` | [Trusted hosts, data sources, module cache and RPC services](../plugins/); restart to change |
| `tls` | PEMs, self-signed certificates, ACME and downstream TLS policies |
| `docker` | Container or Swarm discovery and its label namespace |
| `runtime` | Workers, timeouts, forwarding and redirect behavior |
| `log` | Access and error logging |
| `metrics` | Separate HTTP listener for liveness, metrics and routes |

## Listeners

```yaml
listeners:
  http: ["0.0.0.0:80"]
  https: ["0.0.0.0:443"]
  quic: ["0.0.0.0:443"]
  named:
    public-tls: {protocol: https, address: "0.0.0.0:443"}
tls:
  http2: true
```

The default is `http: ["0.0.0.0:8080"]` with no HTTPS or QUIC binds. Use `[]`
to disable a listener type. A listener name aliases an existing nonzero bind;
use it in `routes[].rules.entrypoints`. `http`, `https` and `quic` are reserved
names for the protocol-wide matches.

For HAProxy PROXY protocol v1/v2, configure a bind and a list of trusted peers:

```yaml
listeners:
  http: ["10.0.0.20:8080"]
  proxy_protocol:
    "10.0.0.20:8080": ["10.0.0.5/32"]
```

This bind requires a PROXY header and accepts only the listed transport peers.
Use a separate bind for traffic that arrives without PROXY framing. PROXY
protocol applies to TCP listeners, including TLS, and does not apply to QUIC.

## Runtime and logging

`threads` controls TCP workers (HTTP/1.1 and HTTP/2). `quic_threads`
controls the runtime used for HTTP/3. These settings are independent and
require a restart. Neither limits the process to a particular set of CPUs.
See [how to choose worker counts](../../operate/runbook/#choose-worker-counts).

| Field | Default | Effect |
| --- | --- | --- |
| `runtime.threads` | `0` | Use available parallelism for Pingora workers (fallback: 1) |
| `runtime.work_stealing` | `true` | Enable work stealing in Pingora |
| `runtime.quic_threads` | `0` | Use available parallelism for the QUIC and control runtime (fallback: 2) |
| `runtime.upstream_keepalive_pool_size` | `128` | Pingora upstream pool size |
| `runtime.route_timeout_ms` | `30000` | Default timeout for routes |
| `runtime.advertise_h3` | `true` | Advertise HTTP/3 with `Alt-Svc` when a QUIC listener exists |
| `runtime.forwarded` | `true` | Supply forwarding headers to upstreams |
| `runtime.trusted_proxies` | `[]` | CIDRs permitted to supply incoming forwarding chains |
| `runtime.basic_auth` | Auto workers, 1,024 waiting requests, 3 s queue timeout, 60 s TTL, 10,000 entries | [Basic Auth concurrency and caching](../access/#basic-auth-concurrency-and-caching); restart to change |
| `runtime.http_redirect` | `issued` | Redirect HTTP for hosts with issued certificates; alternatives are `always` and `off` |
| `runtime.https_redirect_port` | unset | Override the external HTTPS redirect port |
| `runtime.browser_cache_secs` | `5` | Private browser TTL for eligible body-less GET requests with a `200` response; `0` disables it |
| `log.access_log` | `false` | Enable per-request logging |
| `log.errors` | `true` | Enable proxy error details |
| `metrics.listen` | `"127.0.0.1:9090"` | Metrics and liveness bind; use `false` to disable, or `null` in YAML |

`RUST_LOG` controls the log filter and defaults to `info`. See
[observability](../../operate/observability/) for the endpoint and metric
reference.

## Reload or restart?

Routes, global middleware, Docker discovery settings and certificate mappings
can reload when configuration files change. Invalid static routes or unreadable PEMs
prevent the new routing snapshot from being applied. For a running service,
restart after changing binds, listener aliases, PROXY policy, runtime options,
log settings, downstream handshake policy or ACME settings.

See [routing](../routing/), [Docker labels](../docker/), [access and middleware](../access/)
and [TLS](../tls/) for the fields on those sections.
