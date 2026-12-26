---
title: Operations runbook
description: Validate deployments, reload configuration, and diagnose common failures.
---

## Deploy or change configuration

1. Run `qora --config /etc/qora/qora.yaml --check` with the same mounted
   files and account as the service.
2. Apply the YAML and watch logs. Static routes, middleware, Docker discovery
   settings and certificate mappings can reload when the file changes.
   Listener, runtime, logging, ACME and TLS handshake changes require restart.
3. Check `/ping`, then inspect `/api/routes`. Send a request with the intended
   host and protocol. A live process can still have unavailable upstreams.
4. Watch `qora_reload_errors_total`, HTTP status classes and unhealthy endpoint
   gauges during the rollout.

Qora keeps the last valid routing snapshot when a reload is rejected. If you
rotate PEMs at the same path, update the YAML file's modification time so Qora
re-reads the certificate files.

## Choose worker counts

1. Record your CPU quota, typical response size, connection count and
   concurrent streams per connection. Keep the origin and traffic mix fixed.
2. Set `runtime.threads` for HTTP/1.1 and HTTP/2, then vary
   `runtime.quic_threads` for HTTP/3. Restart after each change. Test both a
   single busy QUIC connection and several independent connections.
3. Warm up each configuration. Compare successful requests per second, p99,
   CPU time per request and memory after sustained traffic. Pick the smallest
   setting that meets your latency and throughput targets.

On Linux, read `Pss:` from `/proc/PID/smaps_rollup` once per process.
Include every worker process when comparing multiprocess services. Reading
the same address space once per thread would overcount it. See the
[worker measurements](../worker-benchmark/#how-memory-was-counted) for an example.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| 404 from Qora | `Host`, `path`, `rules.entrypoints` and `/api/routes`; also check `require_header` middleware |
| 401 or 403 | Credentials, source CIDR and ForwardAuth result; check trusted peer and PROXY configuration |
| 429 | Route `max_in_flight` and the `rate_limit` middleware |
| 502, 503 or timeout | Origin reachability from Qora, TLS verification, `/api/routes`, health checks and circuit-breaker state |
| Labeled service is absent | Docker socket access, the `qora.*` namespace, label placement, container port and network |
| HTTPS serves a different certificate | Test with the intended SNI hostname and inspect PEM order, wildcard scope and default certificate |
| HTTP/3 is unavailable | UDP port publication, firewalls, `listeners.quic`, `Alt-Svc`, and client HTTP/3 support |
| Scrapes fail | Metrics bind address, namespace/firewall, scrape target and `/ping` |

Use `RUST_LOG=info` for ordinary operation. Enable `log.access_log` when
request-level visibility is needed. Restart to apply logging options and set
the log filter in the process environment.

## Verify a host before moving DNS

```sh
curl --resolve app.example.com:443:192.0.2.15 --http2 \
  https://app.example.com/
curl --resolve app.example.com:443:192.0.2.15 --http3-only \
  https://app.example.com/
```

Use a client that supports the requested protocol and a certificate it trusts.
The `--resolve` override keeps the hostname intact for both routing and SNI.
