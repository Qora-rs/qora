---
title: Health checks and overload
description: Configure origin probes, affinity, concurrency limits, retries and recovery from 429 or 503 responses.
---

## Choose the failure boundary

| Mechanism | Scope | What happens |
| --- | --- | --- |
| `health_check` | Endpoint | A failed probe removes the endpoint from normal selection until a successful probe. |
| `sticky_cookie` | Client and route | Prefer the previous healthy endpoint. |
| `max_in_flight` | Route | Reject excess simultaneous requests with 429. |
| `rate_limit` | Middleware instance or IP | Reject requests over the current second's allowance with 429. |
| `circuit_breaker` | Route | Temporarily return 503 after consecutive failures. |
| `timeout_ms` | Route | Override `runtime.route_timeout_ms` for this upstream policy. |

## Two origins with a readiness probe

```yaml
docker: {enabled: false}
listeners: {http: ["127.0.0.1:8080"]}
tls: {self_signed: {enabled: false}}
routes:
  - id: catalog
    path: /catalog
    upstreams: ["http://127.0.0.1:9000", "http://127.0.0.1:9001"]
    upstream_weights: [3, 1]
    load_balance: round_robin
    health_check:
      path: /ready
      interval_ms: 2000
      timeout_ms: 500
    timeout_ms: 5000
    max_in_flight: 80
    circuit_breaker: {consecutive_failures: 5, open_ms: 10000}
```

With the release workspace built, run `target/release/bench-backend
127.0.0.1:9000 128` and `target/release/bench-backend 127.0.0.1:9001 256`
in separate terminals. Start Qora with the example. Response length
identifies each origin in this test.

```sh
for i in 1 2 3 4 5 6 7 8; do
  curl -sS -o /dev/null -w '%{http_code} %{size_download}\n' http://127.0.0.1:8080/catalog
done
curl -fsS http://127.0.0.1:9090/api/routes
```

Stop one test origin. After a failed probe, the route list should show
`healthy: false` for its address. Repeat the requests and check that
only the surviving size appears. Restart the origin and wait for a
successful probe. Stop both only in an isolated test: expect 503 once
all endpoints are marked unhealthy.

## Probe semantics

Omit `health_check` to disable active checks. An empty `health_check: {}`
uses `/health`, 30,000 ms between scheduled checks and a 5,000 ms timeout.
The proxy sends a GET directly to each endpoint using the upstream
protocol and TLS settings. It evaluates response status: 2xx and 3xx
pass. A login redirect therefore counts as healthy. Prefer a dedicated,
cheap readiness path that returns 200 only when the instance can serve.

The scheduler checks due work every 250 ms and runs up to 32 probes
concurrently. Timeouts and large endpoint sets can delay the next round.
For 100 endpoints at a five-second interval, plan for roughly 20 checks
per second across the pool per Qora instance. A compatible reload can
inherit the health flag when route ID, check parameters, scheme, TLS
settings and endpoint authority still match.

## Affinity and weights

With `round_robin`, use one positive weight per endpoint. If both
`upstream` and `upstreams` are present, the single address comes first.
The example targets a 3:1 distribution among healthy origins. Adaptive
selection uses latency observations. Neither distribution is a client
quota. Affinity and unhealthy endpoints change the observed split.

For HTTPS clients add `sticky_cookie: {name: catalog_origin, secure: true}`.
Qora sets `Path=/`, `HttpOnly`, `SameSite=Lax` and, by default, `Secure`.
Choose a unique name when several routes share a hostname. A cookie
pins an endpoint only while usable. Keep application sessions recoverable
on another instance.

## Size limits and retries

If an origin sustains 500 requests/s and typical service time is 80 ms,
the mean in-flight count is about 40. Use measured tail latency, memory
and queue depth to choose headroom. Multiple Qora processes each apply
their own limits. An inherited `rate_limit` is shared across routes in a
process. `rps: 100, burst: 10` permits 110 in a fixed second. A new
second starts a new allowance; unused requests do not accumulate.

A connection failure can select one alternate endpoint. HTTP/3 retries
only eligible safe requests without a forwarded body. A returned 500
does not imply an automatic replay. Body-filter routes have a separate
[timeout and retry policy](../plugins/#body-events). Use application
idempotency keys for operations where a client retry might duplicate work.

After the configured circuit cooldown, one recovery request tests the
route. If requests still fail, compare the direct probe, client response
and active endpoint list using the [diagnostic guide](../../operate/diagnostics/).
