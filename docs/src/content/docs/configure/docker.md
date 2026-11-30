---
title: Docker and Swarm discovery
description: Configure automatic discovery and the qora.* label namespace.
---

Qora polls a Docker Unix socket and turns labeled containers or services into
routes. The default prefix is `qora`; set `docker.label_prefix` to override
it. Qora must be able to reach the chosen container or task addresses. Access
to a Docker socket grants access to the Docker API; use a restricted socket
proxy where workloads are not equally trusted.

For copyable configurations, see [the label cookbook](../label-recipes/).

```yaml
docker:
  enabled: true
  socket: /var/run/docker.sock
  label_prefix: qora
  poll_interval_ms: 2000
  swarm_mode: false
```

`enabled` defaults to `true`. Specify `network` to select the upstream network
or `api_version` (for example `"v1.44"`) to prefix API requests. Without a
network override, Qora selects an available address.

## Docker Compose

```yaml
services:
  app:
    image: nginx:alpine
    labels:
      qora.host: app.example.com
      qora.port: "80"
```

Qora groups replicas by their Compose project and service labels. On standalone
containers, set `qora.backend` to group replicas explicitly. Identical routes
from the same backend share the discovered upstreams.

## Swarm

Set `docker.swarm_mode: true` and connect to the socket on a Swarm manager.
Put routing labels under `deploy.labels` on the service, then attach Qora to
the overlay network used by the tasks. Select that network with `qora.network`
if the service has several, and set the container-side port explicitly.

```yaml
services:
  app:
    image: nginx:alpine
    deploy:
      replicas: 3
      labels:
        qora.host: app.example.com
        qora.network: edge
        qora.port: "80"
    networks: [edge]
networks:
  edge:
    external: true
```

Qora targets running tasks by default. Use `qora.swarm_vip: "true"` to send
traffic to the service's overlay VIP and let Swarm distribute it.

## Label reference

| Label | Value |
| --- | --- |
| `qora.enable` | `"false"` skips the workload |
| `qora.host`, `qora.hosts` | Comma-separated hosts; `*` matches the default route |
| `qora.path`, `qora.match` | Path and `prefix` or `exact` |
| `qora.port` | Container port; standalone discovery can use the lowest exposed TCP port |
| `qora.upstream` | Explicit URL instead of the discovered address |
| `qora.scheme` | `http` (default), `https` or `h2c` for discovered addresses |
| `qora.network`, `qora.swarm_vip` | Network override and Swarm VIP mode |
| `qora.backend`, `qora.id` | Explicit replica group and route identifier; grouped routes get a generated ID |
| `qora.strip_prefix`, `qora.pass_host_header` | `"true"` or `"false"` |
| `qora.timeout_ms`, `qora.max_in_flight` | Numeric strings |
| `qora.load_balance` | `round_robin` or `adaptive` |
| `qora.health_check`, `qora.rules`, `qora.rewrite`, `qora.access` | JSON objects using the corresponding route fields |
| `qora.sticky_cookie`, `qora.circuit_breaker` | JSON objects using the corresponding route fields |
| `qora.middlewares` | Comma-separated middleware names |
| `qora.middleware.<name>` | JSON options for a middleware |
| `qora.routes` | JSON map of named routes, each containing unprefixed label keys and string values |

For example, two routes can share one workload:

```yaml
labels:
  qora.routes: >-
    {"web":{"host":"app.example.com","port":"8080"},
     "api":{"host":"api.example.com","port":"9000"}}
```

Malformed labels are logged and skipped. A live discovered route takes
precedence over a matching static route; the static route can serve as
fallback when the workload disappears. On Docker API failure Qora retains its
last valid discovery snapshot. Inspect the result with
[`/api/routes`](../../operate/observability/).
