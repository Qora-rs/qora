---
title: Metrics and health
description: Scrape Qora with Prometheus and inspect active routes.
---

```yaml
metrics:
  listen: "127.0.0.1:9090"
```

This is a separate HTTP listener. Bind it to a trusted interface; it exposes
internal route addresses and has no authentication. Set `listen: null` to
disable it. From another network namespace, bind inside the container to
`0.0.0.0:9090` and publish it with `-p 127.0.0.1:9090:9090` for host-only
access, or scrape it on a private container network.

| Endpoint | Meaning |
| --- | --- |
| `/ping` | `200 OK` if the metrics listener can respond; it does not verify origins |
| `/metrics` | Prometheus text exposition |
| `/api/routes` | JSON array with route IDs, source, upstream scheme, and endpoint addresses and health flags |

```yaml
scrape_configs:
  - job_name: qora
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

## Metric names

| Metric | Type and labels |
| --- | --- |
| `qora_http_requests_total` | Counter by `protocol` (`http1`, `http2`, `http3`) and `class` (`none`, `1xx`–`5xx`) |
| `qora_http_request_duration_seconds` | Histogram by `protocol` |
| `qora_no_route_total` | Counter for unmatched requests |
| `qora_upstream_errors_total` | Counter for upstream proxy errors |
| `qora_reloads_total` | Counter for published routing snapshots |
| `qora_reload_errors_total` | Counter for rejected or failed reloads |
| `qora_basic_auth_cache_hits_total` | Successful bcrypt results reused from memory |
| `qora_basic_auth_cache_misses_total` | Known-user requests without a cached result, including joins and rejections |
| `qora_basic_auth_joined_total` | Requests sharing an unfinished bcrypt check |
| `qora_basic_auth_queued` | Occupied waiting slots, including shared checks |
| `qora_basic_auth_rejected_total` | Queue overflow, timed-out jobs or jobs stopped without a verdict; excludes bad passwords |
| `qora_basic_auth_checks_total` | Completed bcrypt checks, including invalid passwords |
| `qora_basic_auth_bcrypt_seconds_total` | Cumulative elapsed seconds inside bcrypt, excluding queue time |
| `qora_tls_passthrough_total` | Counter by `decision` (`local`, `upstream`, `reject`, `error`); a tunnel error can follow an earlier routing decision |
| `qora_routes` | Gauge for active routing entries |
| `qora_upstream_healthy` | Gauge by `route` and `endpoint`; emitted for configured health checks |

Counters reset on process restart. Request-series labels do not include
client IPs, hostnames or paths. The route and endpoint gauge labels are
derived from configuration and discovery.

## PromQL examples

Requests per second by protocol:

```text
sum by (protocol) (rate(qora_http_requests_total[5m]))
```

99th-percentile request duration in seconds by protocol:

```text
histogram_quantile(
  0.99,
  sum by (le, protocol) (rate(qora_http_request_duration_seconds_bucket[5m]))
)
```

The histogram measures time inside Qora. A client benchmark can also include
network delays and time waiting for a scheduled request. Compare both when
[tuning worker counts](../runbook/#choose-worker-counts).

Server errors per second by protocol:

```text
sum by (protocol) (rate(qora_http_requests_total{class="5xx"}[5m]))
```

Checked endpoints currently unhealthy:

```text
qora_upstream_healthy == 0
```

Percentage of completed requests returning a 5xx, with a separate series
for each protocol that received traffic:

```text
100 * sum by (protocol) (rate(qora_http_requests_total{class="5xx"}[5m]))
  / sum by (protocol) (rate(qora_http_requests_total[5m]))
```

Check `up{job="qora"}` separately. A stopped proxy produces no fresh
application samples. Detect rejected configuration changes with
`increase(qora_reload_errors_total[10m]) > 0`. A single publication can
skip more than one discovered route, so the error count is not a count
of deploy attempts. Correlate with the [diagnostic procedure](../diagnostics/).
