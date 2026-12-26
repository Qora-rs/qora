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
