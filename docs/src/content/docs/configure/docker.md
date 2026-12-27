---
title: Docker and Swarm discovery
description: Configure automatic discovery and the qora.* label namespace.
---

Qora polls a Docker Unix socket and turns labeled containers or services into
routes. The default prefix is `qora`; set `docker.label_prefix` to override
it. Qora must be able to reach the chosen container or task addresses. Access
to a Docker socket grants access to the Docker API; use a restricted socket
proxy where workloads are not equally trusted.

Labels use a Traefik-style hierarchical namespace. Every route field is a
separate key (`qora.host`, `qora.path`, `qora.rules.priority`, ...); lists are
comma-separated (or numbered keys such as `origins.0`), and nested maps use
dots (`qora.rules.headers.X-Env`). JSON values are not supported.

> **Migrating from 0.1.x:** JSON-valued labels (`qora.routes`,
> `qora.middleware.<name>`, `qora.rules`, `qora.rewrite`, `qora.health_check`,
> `qora.access`, `qora.sticky_cookie`, `qora.circuit_breaker`) are rejected.
> Split them into nested labels, for example
> `qora.middleware.cors.origins` and `qora.routes.web.host`.

For copyable configurations, see [the label cookbook](../label-recipes/).

## Atomic label snapshots

If the gateway should not have access to the engine socket, set
`docker.snapshots` to a list of read-only JSON exports instead. For example:

```yaml
docker:
  enabled: true
  snapshots: [/run/labels/sites.json, /run/labels/services.json]
  poll_interval_ms: 500
```

Each export is a nonempty array of Docker container-list entries. Include
`Names` and `Labels`; include `NetworkSettings` and `Ports` when relying on
container address discovery instead of explicit upstreams. Export only
running, labeled workloads. Do not copy the full inspect document or secrets.
For example, after checking the new version's readiness:

```sh
set -e
cd /run/labels
podman inspect --format '[{"Names":[{{json .Name}}],"Labels":{{json .Config.Labels}}}]' web > sites.tmp
mv sites.tmp sites.json
```

Mount the directory, not individual files. Qora polls inode and modification
time, parses changed snapshots using the same label parser as socket discovery,
and keeps the previous router on errors. Missing or invalid exports at startup
are fatal. Swarm mode and snapshots are mutually exclusive. Each file is an
independent publication unit; export related changes together. The publisher
must track workload lifecycle, confirm the new addresses via `/api/routes`,
and drain the previous containers before stopping them.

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
      qora.middlewares: request_id,cors
      qora.middleware.cors.origins: https://app.example.com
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

## Named routes

A service can publish several routes with `qora.routes.<name>.*`. Each named
route inherits top-level `qora.*` labels and overrides the ones it repeats.
Middleware options are merged the same way.

```yaml
labels:
  qora.network: edge
  qora.timeout_ms: "5000"

  qora.routes.web.host: app.example.com
  qora.routes.web.port: "8080"

  qora.routes.api.host: api.example.com
  qora.routes.api.port: "9000"
  qora.routes.api.health_check.path: /health
  qora.routes.api.health_check.interval_ms: "1000"
  qora.routes.api.health_check.timeout_ms: "500"
```

Set `qora.routes.<name>.enabled: "false"` to disable one named route. When any
named route is present, top-level route labels are inherited defaults only;
there is no implicit unnamed route, so each route needs its own
`qora.routes.<name>.host` (or `upstream`).

## Label reference

| Label | Value |
| --- | --- |
| `qora.enable` | `"false"` skips the workload |
| `qora.host`, `qora.hosts` | Comma-separated hosts; `*` matches the default route |
| `qora.path`, `qora.match` | Path and `prefix` or `exact` |
| `qora.port` | Container port; standalone discovery can use the lowest exposed TCP port |
| `qora.upstream` | Explicit URL instead of the discovered address |
| `qora.upstreams` | Comma-separated URLs; use with `qora.upstream_weights` |
| `qora.upstream_weights` | Comma-separated positive weights matching `upstreams` |
| `qora.scheme` | `http` (default), `https` or `h2c` for discovered addresses |
| `qora.network`, `qora.swarm_vip` | Network override and Swarm VIP mode |
| `qora.backend`, `qora.id` | Explicit replica group and route identifier |
| `qora.strip_prefix`, `qora.pass_host_header` | `"true"` or `"false"` |
| `qora.timeout_ms`, `qora.max_in_flight` | Numeric strings |
| `qora.load_balance` | `round_robin` or `adaptive` |
| `qora.rules.<field>` | `priority`, `entrypoints`, `methods`, `host_regex`, `path_regex`, `headers.<name>`, `header_regex.<name>`, `query.<name>` |
| `qora.rewrite.<field>` | `regex`, `replacement` |
| `qora.health_check.<field>` | `path`, `interval_ms`, `timeout_ms` |
| `qora.upstream_tls.<field>` | `sni`, `verify_cert`, `verify_hostname`, `client_cert`, `client_key`, `alpn` |
| `qora.access.<field>` | `allowed_ips`, `basic_users_file`, `digest.<field>`, `forward_auth.<field>` |
| `qora.sticky_cookie.<field>` | `name`, `secure` |
| `qora.circuit_breaker.<field>` | `consecutive_failures`, `open_ms` |
| `qora.middlewares` | Comma-separated middleware names |
| `qora.middleware.<name>.<option>` | Middleware option value |
| `qora.routes.<name>.<field>` | Named route; `<field>` accepts the same keys without `qora.` |

See [attach a WASM filter](../plugins/#attach-a-wasm-filter) for a shared
module with a per-route phase override and SHA-256 verification.

Lists may be comma-separated (`qora.rules.methods: GET,POST`) or indexed
(`qora.middleware.cors.origins.0: https://a.test`). Booleans accept
`true`/`false` (and `1`/`0`, `yes`/`no`, `on`/`off`).

Malformed labels are logged and skipped. A live discovered route takes
precedence over a matching static route; the static route can serve as
fallback when the workload disappears. On Docker API failure Qora retains its
last valid discovery snapshot. Inspect the result with
[`/api/routes`](../../operate/observability/).
