---
title: Request lifecycle
description: Follow a connection through TLS, matching, authentication, middleware, upstream selection and response delivery.
---

## Processes and sockets

One Qora process can listen on TCP and UDP at the same port number.
Pingora serves HTTP/1.1 and HTTP/2 on TCP. Quinn and `h3` serve HTTP/3
on UDP. The two paths share a compiled router, certificate state and
middleware contracts. They use separate executors and connection pools.

| Incoming traffic | First decision | Configuration |
| --- | --- | --- |
| HTTP over TCP | Optional PROXY header, HTTP challenge or HTTPS redirect | `listeners.http`, `runtime.http_redirect` |
| HTTPS over TCP | Optional SNI passthrough, certificate, client verification and ALPN | `listeners.https`, `tls` |
| HTTP/3 over QUIC | QUIC handshake with TLS 1.3 | `listeners.quic`, `tls` |
| Monitoring HTTP | Dedicated handler outside the application router | `metrics.listen` |

`runtime.threads` controls TCP workers. `runtime.quic_threads` controls
the runtime that also runs control tasks. A setting of two for each
creates work on both pools. Measure process CPU and memory once per
process. See [worker sizing](../../operate/runbook/#choose-worker-counts).

## From request to origin

1. Identify the peer, protocol and local listener. A validated PROXY
   header can supply the client address on a configured TCP bind.
2. On cleartext TCP, handle local ACME HTTP challenges and applicable
   redirects before selecting an application route.
3. Resolve the host, path, method, headers and query against a routing
   snapshot. A miss returns 404. See [match order](../../configure/routing/).
4. Evaluate the route's [access policy](../../configure/access/). Disallowed
   requests stop here. Successful forward authentication can replace
   client headers before middleware reads them.
5. Dispatch request hooks in declaration order. An immediate response
   skips the origin. A reroute starts selection again with the destination
   path. A rewrite keeps the current route.
6. Apply forwarding headers and static path transformations. Enforce
   the route's concurrency and circuit limits. Select a healthy endpoint,
   taking an eligible sticky cookie into account.
7. Obtain an upstream connection. Origin protocol and certificate
   verification are configured independently of the client protocol.
   For example, an HTTP/3 client can reach an HTTP/1.1 service.
8. Apply response hooks in declaration order. Eligible ordinary responses
   can receive browser cache headers and compression. Record the outcome
   and release the concurrency slot.

### Worked example

For `GET /api/orders?page=2` with host `shop.example.com`, this route
forwards `/orders?page=2` and sets `X-Forwarded-Prefix: /api`:

```yaml
routes:
  - id: orders
    host: shop.example.com
    path: /api
    strip_prefix: true
    upstream: http://127.0.0.1:9000
    middlewares:
      - request_id
      - headers:
          response_set: {x-served-by: orders}
```

With the [local test origin](../quickstart/) running, send
`curl -i -H 'Host: shop.example.com' 'http://127.0.0.1:8080/api/orders?page=2'`.
Look for `x-served-by: orders`. Try `/apix` to check the segment boundary.
Use an echo origin to inspect the forwarded path and request headers.

## When Qora reads a body

Ordinary routes forward data without building a complete message for a
filter. An explicit [body contract](../../configure/plugins/#body-events)
selects the pooled Hyper adapter. Buffered requests finish filtering
before origin dispatch. A streaming filter can have sent earlier bytes
when a later chunk fails. Use buffering for all-or-nothing validation.

## State and reloads

Route compilation resolves factories, validates contracts, preloads
required data and prepares match structures. A request holding an old
route can finish while another request uses the new snapshot. A
background refresh swaps the current value only after successful
validation. Removing the last route using a snapshot allows its refresher
to stop. Reloading can reset middleware counters. Separate processes
do not share counters, circuit state or connection pools.

For configuration changes see the [operations runbook](../../operate/runbook/).
