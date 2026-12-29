---
title: Access and middleware
description: Configure route authentication, trusted forwarding, and request and response policies.
---

## Access policy

Add an `access` block to a route. `allowed_ips` is a list of client CIDRs;
requests outside it receive 403. The client address comes from the transport
peer or a validated PROXY header. An arbitrary `X-Forwarded-For` value cannot
grant access to an IP-restricted route.

```yaml
routes:
  - id: admin
    host: admin.example.com
    upstream: http://admin:8080
    access:
      allowed_ips: ["192.0.2.0/24", "2001:db8::/32"]
      basic_users_file: /etc/qora/users.htpasswd
```

Basic auth accepts `username:hash` records with bcrypt hashes. For example,
`htpasswd -B -c users.htpasswd operator` creates a new file and prompts for the
password. Use `htpasswd -B users.htpasswd another-user` to add an account
without replacing the file. Serve authenticated routes over TLS.

### Basic Auth concurrency and caching

These process-wide settings apply to HTTP/1.1, HTTP/2 and HTTP/3. Restart
Qora after changing them. The defaults in TOML are:

```toml
[runtime.basic_auth]
workers = 0
queue_size = 1024
queue_timeout_ms = 3000
cache_ttl_secs = 60
cache_capacity = 10000
```

In YAML the same settings live under `runtime.basic_auth`:

```yaml
runtime:
  basic_auth:
    workers: 2
    queue_size: 128
    queue_timeout_ms: 1000
    cache_ttl_secs: 60
    cache_capacity: 10000
```

- `workers` limits simultaneous bcrypt checks. Zero uses the available
  parallelism reported by the OS. Set a smaller number to reserve CPU
  for proxy work under heavy authentication load.
- `queue_size` limits additional waiting requests, including those
  sharing an identical check. Zero disables waiting. Cached successes
  need no worker. `queue_timeout_ms` limits the time a new job waits
  for a worker. It does not interrupt a running bcrypt check.
- Concurrent identical requests share a verdict. Only successful bcrypt
  checks enter the cache. Hits do not renew the TTL. At capacity Qora
  evicts the oldest entry. Set either cache setting to zero to disable
  reuse across completed checks.
- Each request still looks up the user and enforces the route's IP and
  forward-auth policies. The cache key is an HMAC-SHA-256 of the username,
  password and loaded bcrypt hash with a random per-process key. The
  cache stores no plaintext password. Protect process memory and dumps:
  disclosure of both the key and cache could allow fast password guessing.
- After editing `basic_users_file`, trigger a configuration reload by
  touching the main config or a watched route file. Confirm publication
  and test the old credentials. A removed user or changed hash stops
  matching immediately for requests using the new snapshot. A failed
  reload leaves the previous policy active.

Bad credentials return 401. Queue overflow or expiry returns 503.
Protect public endpoints with a rate limit before Qora or an IP allowlist.
Route `rate_limit` middleware runs after authorization. Different password
guesses for a known user can still consume all bcrypt workers.

### Digest and forward authentication

Digest auth is an alternative to Basic. Set
`access.digest: {realm: admin, users_file: /etc/qora/digest-users}`. The file
contains `username:realm:hash` records where `hash` is the lowercase hex SHA-256
of `username:realm:password`. The realm must match the configuration; Qora
supports SHA-256 with `qop=auth`.

To delegate authentication to an HTTP(S) service:

```yaml
access:
  forward_auth:
    url: http://auth:8080/verify
    timeout_ms: 3000
    response_headers: [X-Auth-User]
```

The auth service receives a GET with request metadata and the original
authorization and cookie headers. A 2xx response allows the request.
Each configured response header replaces any client-supplied value; an absent
header from the auth service removes the original value. Deploy the service
where Qora can reach it and configure it to trust only Qora's requests.

Set `runtime.trusted_proxies` only for peers permitted to supply forwarding
chains. For trusted L4 load balancers see
[PROXY protocol](../reference/#listeners).

## Middleware

For custom logic, see [Write middleware](../plugins/) for native Rust,
WASM, Cap’n Proto, gRPC and background data updates.

Declare middleware at the top level or on a route. A route entry with the
same name replaces its inherited entry. Middleware accepts an explicit
`name`/`options` mapping or the compact `{name: options}` form.

```yaml
middlewares:
  - name: request_id
  - name: rate_limit
    options: {rps: 1000, burst: 100, per_ip: true}
routes:
  - upstream: http://app:8080
    middlewares:
      - name: headers
        options:
          set: {X-Proxy: qora}
          response_set: {X-Content-Type-Options: nosniff}
      - name: compression
        options: {algorithms: [br, gzip, zstd], level: 6, min_size: 1024}
```

| Name | Options |
| --- | --- |
| `request_id` | `header` (default `x-request-id`) |
| `headers` | `set`, `remove`, `response_set`, `response_remove` |
| `require_header` | `name`, `value`; mismatches return 404 |
| `cors` | `origins`, `methods`, `headers`, `expose_headers`, `max_age`, `credentials`, `timing_allow_origin`, `cross_origin_resource_policy` |
| `rate_limit` | `rps`, `burst`, `per_ip`; exceeding the limit returns 429 |
| `redirect` | `location`, optional `regex` with captures, and `permanent` |
| `compression` | `enabled`, `algorithms`, `level` (1–9), `min_size` in bytes |

An inherited rate limiter is shared by all routes that use it; add a route
override for an independent limit. Redirects use 301/302 for GET and HEAD,
and 308/307 for other methods. `location` is an absolute path or HTTP(S) URL.

Compression negotiates gzip, Brotli or zstd with the client. It skips responses
that already have an encoding or are unsuitable for transformation, including
range responses, SSE, gRPC and `Cache-Control: no-transform`. Set
`compression: {enabled: false}` in a route's middleware list to disable inherited
compression there.
