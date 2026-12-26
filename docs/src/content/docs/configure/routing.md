---
title: Routing and balancing
description: Match requests, rewrite URLs and balance across healthy upstreams.
---

## Route a host and path

```yaml
routes:
  - id: api
    host: ["api.example.com"]
    path: /v1
    match: prefix
    strip_prefix: true
    upstream: http://127.0.0.1:9001
  - id: fallback
    upstream: http://127.0.0.1:9002
```

- `host` accepts a name or list. A wildcard such as `*.example.com` matches a
  domain suffix. Omit `host` or use `*` for a default route.
- The default path is `/`. `match: prefix` matches segment boundaries, so
  `/v1` also matches `/v1/items`, but not `/v10`. Use `exact` for the whole path.
- `strip_prefix` removes the matched prefix and forwards `X-Forwarded-Prefix`.
  `rewrite` takes a fixed `replacement` or a `regex` and `replacement`. The
  query string is preserved.
- Give routes distinct `id` values for diagnostics and health metrics. Set
  `enabled: false` to omit a static route.

For ordinary routes, Qora tries the exact host first, then matching wildcard
suffixes from most to least specific, then the default host. A path miss
continues the search. For example, a request to `shop.eu.example.com/images`
can fall back from `*.eu.example.com` to `*.example.com` if only the latter
serves `/images`. The bare `example.com` needs its own entry. A wildcard TLS
certificate covers only one label, so `*.example.com` alone cannot secure
`shop.eu.example.com`.

See [wildcard lookup measurements](../../operate/scaling-benchmark/#wildcard-domains)
for the cost of adding domains.

## Add conditional matches

The fields in `rules` are additional constraints. Conditions support
`entrypoints`, `methods`, `host_regex`, `path_regex`, `headers`,
`header_regex` and raw `query` name/value pairs.

```yaml
routes:
  - id: preview
    host: api.example.com
    path: /preview
    rules:
      priority: 100
      entrypoints: [https, quic]
      methods: [GET]
      headers: {x-release: preview}
      query: {view: summary}
    rewrite: {regex: "^/preview(/.*)?$", replacement: "/v2$1"}
    upstream: https://preview.example.net
```

Conditional routes run in descending `rules.priority` order. Nonnegative
priorities are evaluated before ordinary routes; negative priorities are
fallbacks. `entrypoints` accepts protocol names or aliases from `listeners.named`.

## Balance and fail over

```yaml
routes:
  - id: inventory
    host: inventory.example.com
    upstreams:
      - http://inventory-a:8080
      - http://inventory-b:8080
    upstream_weights: [3, 1]
    load_balance: round_robin
    timeout_ms: 5000
    health_check: {path: /health, interval_ms: 1000, timeout_ms: 500}
    sticky_cookie: {name: qora_backend, secure: true}
    circuit_breaker: {consecutive_failures: 5, open_ms: 10000}
    max_in_flight: 100
```

`upstream` can be used alone or as the first endpoint before `upstreams`.
Weights are positive and correspond to that full list. All endpoints in one
route use the same scheme. `load_balance: adaptive` prefers endpoints with lower
measured latency and continues sampling alternatives.

Health checks remove failed endpoints from traffic until they recover. A
connection failure can retry once on another healthy endpoint. On HTTP/3,
retry is limited to safe requests without a forwarded body. An open circuit
rejects requests with 503 and admits one recovery probe after the cooldown.
`max_in_flight` rejects excess concurrent requests with 429. The default sticky
cookie is `qora_backend`; affinity is bypassed when its endpoint is unhealthy.

## Upstream protocols and Host

Use `http://` for HTTP, `h2c://` for prior-knowledge cleartext HTTP/2, and
`https://` for TLS. For HTTPS, `upstream_tls` accepts `sni`, `alpn` (`h1`, `h2`
or `h2h1`), client PEM fields `client_cert` and `client_key`, and verification
toggles `verify_cert` and `verify_hostname`. Verification is on by default.
For client-facing TLS, see [TLS and ACME](../tls/).

Set `pass_host_header: false` to send the upstream authority as `Host`. The
upstream changes; the downstream request match still uses the original host.
