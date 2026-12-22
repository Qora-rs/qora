---
title: Proxy recipes with labels
description: Configure Qora routing, rewrites, middleware, authentication and load balancing with Compose labels.
---

Put the `qora.*` labels on the **origin service**. In Docker Compose, use
`services.<name>.labels`; in Swarm, use `services.<name>.deploy.labels`. The
labels are strings, even for ports, booleans and limits. Route policies and
middleware options use nested keys (`qora.rules.priority`, 
`qora.middleware.cors.origins`); show booleans and numbers as quoted strings.
Qora reads the labels from running containers or Swarm services as they appear
and disappear.

## Run a complete label-only setup

Save `qora.labels.yaml` in the repository root:

```yaml title="qora.labels.yaml"
listeners:
  http: ["0.0.0.0:8080"]
tls:
  self_signed:
    enabled: false
docker:
  enabled: true
  socket: /var/run/docker.sock
metrics:
  listen: "0.0.0.0:9090"
routes: []
```

Save this beside it as `compose.labels.yaml`. Both services join Compose's
default network. Only Qora publishes ports on the host.

```yaml title="compose.labels.yaml"
services:
  qora:
    build: .
    ports:
      - "127.0.0.1:18080:8080"
      - "127.0.0.1:19090:9090"
    volumes:
      - ./qora.labels.yaml:/etc/qora/qora.yaml:ro
      - /var/run/docker.sock:/var/run/docker.sock
  web:
    image: nginx:alpine
    labels:
      qora.host: docs.example.test
      qora.port: "80"
```

```sh
docker compose -f compose.labels.yaml up -d --build
curl -f -H 'Host: docs.example.test' http://127.0.0.1:18080/
curl -f http://127.0.0.1:19090/api/routes
docker compose -f compose.labels.yaml down
```

The route comes entirely from the `web` service's labels. The metrics port is
published to host loopback for inspection. The Docker socket mount gives Qora
Docker API access; omit it when using static routes only.

## Serve several names on one origin

Use `qora.hosts` with a comma-separated list. A wildcard can route subdomains
to the same origin; if the listener uses HTTPS, configure the corresponding
certificates separately.

```yaml
labels:
  qora.hosts: shop.example.com,www.shop.example.com,*.staging.example.com
  qora.port: "8080"
```

Set `qora.host: "*"` to make an origin a default route. Set
`qora.enable: "false"` to leave a labeled service running while removing its
routes from discovery.

## Route `/api` to an origin that serves `/`

With prefix matching, `/api/v1/items` reaches the origin as `/v1/items`.
`/apis` does not match. The upstream receives `X-Forwarded-Prefix: /api`.
Set `qora.match: exact` instead to match only the configured path.

```yaml
labels:
  qora.host: app.example.com
  qora.path: /api
  qora.match: prefix
  qora.strip_prefix: "true"
  qora.port: "8080"
```

## Send preview requests to another version

Put these labels on the preview origin. Use a regular `qora.host` and
`qora.path` match on the stable origin for requests without the preview header.
The configured entrypoint must already exist in Qora; omit `entrypoints` to
match on all listeners.

```yaml
labels:
  qora.host: app.example.com
  qora.path: /v1
  qora.port: "8080"
  qora.rules.priority: "100"
  qora.rules.entrypoints: https,quic
  qora.rules.methods: GET
  qora.rules.headers.x-release: preview
  qora.rewrite.regex: "^/v1(/.*)?$"
  qora.rewrite.replacement: "/v2$$1"
```

`$$1` in a Compose file sends a literal `$1` to Qora. Qora then expands the
regex capture when it rewrites the path and preserves the query string.

## Redirect a legacy path

Use the `redirect` middleware to send a response to the client instead of
forwarding the request. This example redirects `/legacy/guide` to
`/docs/guide`. A discovered route still needs an origin label.

```yaml
labels:
  qora.host: app.example.com
  qora.path: /legacy
  qora.port: "8080"
  qora.middlewares: redirect
  qora.middleware.redirect.regex: "^/legacy/(.*)$"
  qora.middleware.redirect.location: "/docs/$$1"
  qora.middleware.redirect.permanent: "true"
```

## Publish two routes from one service

Use `qora.routes.<name>.<field>` for named routes. A named route inherits
top-level labels and overrides the keys it repeats; nested fields use the same
dotted form as top-level labels. Disable one route with
`qora.routes.<name>.enabled: "false"`.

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

## Set origin protocol, network and Host

For a container attached to several networks, use the engine's actual network
name. If Compose names the network automatically, it commonly includes the
project prefix. `qora.scheme: h2c` selects cleartext HTTP/2 to the origin;
`https` selects TLS. `qora.pass_host_header: "false"` forwards the selected
upstream authority as `Host`.

```yaml
labels:
  qora.host: rpc.example.com
  qora.network: edge
  qora.port: "50051"
  qora.scheme: h2c
  qora.pass_host_header: "false"
```

Use `qora.upstream` instead of network, scheme and port when discovery should
register a route that points to an explicit URL reachable from Qora:

```yaml
labels:
  qora.host: legacy.example.com
  qora.upstream: http://legacy.internal.example.com:8080
  qora.timeout_ms: "2500"
```

## Balance replicas and limit failing traffic

Scale a Compose service with `docker compose up -d --scale api=2`. Do not
set `container_name` or bind its origin port to a fixed host port. Qora
groups replicas automatically by project and service. Use `qora.backend` to
group standalone containers explicitly; give all members the same route
match and policy labels. In Swarm, `qora.swarm_vip: "true"` delegates
endpoint selection to Swarm instead of giving Qora individual task addresses.

```yaml
labels:
  qora.host: api.example.com
  qora.port: "8080"
  qora.load_balance: adaptive
  qora.health_check.path: /health
  qora.health_check.interval_ms: "1000"
  qora.health_check.timeout_ms: "500"
  qora.sticky_cookie.name: api_backend
  qora.sticky_cookie.secure: "true"
  qora.circuit_breaker.consecutive_failures: "5"
  qora.circuit_breaker.open_ms: "10000"
  qora.max_in_flight: "100"
```

Test secure affinity cookies over HTTPS. Compare endpoint addresses and
health in `/api/routes` before and after scaling, and verify the origin serves
the configured health path.

## Add request IDs, CORS, headers and rate limits

Declare the chain in `qora.middlewares`. Use
`qora.middleware.<name>.<option>` for options. `compression` negotiates the
response encoding with the client.

```yaml
labels:
  qora.host: api.example.com
  qora.port: "8080"
  qora.middlewares: request_id,cors,headers,rate_limit,compression
  qora.middleware.cors.origins: https://app.example.com
  qora.middleware.cors.credentials: "true"
  qora.middleware.headers.response_set.X-Content-Type-Options: nosniff
  qora.middleware.rate_limit.rps: "100"
  qora.middleware.rate_limit.burst: "20"
  qora.middleware.rate_limit.per_ip: "true"
  qora.middleware.compression.algorithms: br,gzip
  qora.middleware.compression.level: "6"
  qora.middleware.compression.min_size: "1024"
```

## Restrict access by client network and Basic Auth

Mount the bcrypt htpasswd file into **Qora**, at the path in the label.
Serve this route over TLS. The CIDR check uses the connection peer or the
address supplied by a trusted PROXY protocol hop.

```yaml
labels:
  qora.host: admin.example.com
  qora.port: "8080"
  qora.access.allowed_ips: 192.0.2.0/24,2001:db8::/32
  qora.access.basic_users_file: /etc/qora/admin.htpasswd
```

For Digest authentication, use `digest` with `realm` and `users_file`
instead of `basic_users_file`. See [access and middleware](../access/) for
the SHA-256 file format.

## Delegate authentication to another service

Qora must be able to resolve and reach `auth` from its network. It forwards
the request to the origin after a successful auth check. Configured response
headers, such as `X-Auth-User`, come from the auth service.

```yaml
labels:
  qora.host: app.example.com
  qora.port: "8080"
  qora.access.forward_auth.url: http://auth:8080/verify
  qora.access.forward_auth.timeout_ms: "3000"
  qora.access.forward_auth.response_headers: X-Auth-User
```

## Check a label change

Run `docker compose config` to catch invalid Compose syntax, then run
`docker compose up -d` to recreate services whose labels changed. Check
Qora's logs for invalid labels, missing networks and conflicting replica
policies. Compare `/api/routes` with the expected backends and send a request
with the configured Host. A route can be discovered even when Qora cannot
connect to the selected origin.

Listener binds, TLS and upstream TLS verification options belong in Qora's
YAML. For the full supported label set, see the [label reference](../docker/#label-reference).
