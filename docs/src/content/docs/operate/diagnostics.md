---
title: Diagnose a failed request
description: Isolate listener, routing, authentication, origin, plugin and reload failures with curl, jq and Prometheus.
---

## Capture one reproducible request

Record UTC time, Qora version, hostname, protocol, method, path, status
and whether the origin observed the request. Avoid recording real cookies
or tokens. Start with one known test route and one failing route.

```sh
qora --version
curl -fsS http://127.0.0.1:9090/ping
curl -fsS http://127.0.0.1:9090/api/routes | jq '.[] | {id, source, scheme, upstreams}'
curl -sS -o /dev/null -D - -H 'Host: app.example.com' \
  -w 'protocol=%{http_version} status=%{http_code} total=%{time_total}\n' \
  http://127.0.0.1:8080/health
```

The monitoring API accepts GET and HEAD. Other methods on these endpoints
return 405. A sample `/api/routes` response for one static route:

```json
[
  {
    "id": "local",
    "source": "static",
    "scheme": "http",
    "upstreams": [{"address": "127.0.0.1:9000", "healthy": true}]
  }
]
```

`healthy` is the current selection flag. Without active checks it is
insufficient evidence that the origin accepts requests. Test the actual
endpoint from the proxy's network namespace. A successful `/ping` only
checks the monitoring listener.

## Trace a 404

1. Look for an increase in `qora_no_route_total`. If it rises, compare
   the hostname, segment boundaries, listener alias, method, headers and
   raw query conditions. For HTTPS use `--resolve` to preserve SNI.
2. If the route is absent, inspect the YAML path, Docker context, label
   prefix and network. Swarm service labels belong under `deploy.labels`.
3. If the route is present and the origin received nothing, check
   `require_header`, early plugin responses and reroute targets.
4. If the origin returned the 404, inspect `strip_prefix`, `rewrite`,
   `pass_host_header` and the path actually received.

## Identify a denial or overload

| Result | Next check |
| --- | --- |
| 401 | Look for `WWW-Authenticate`. Check Basic or Digest user files, realm and forward-auth result. |
| 403 | Compare the effective client address with `access.allowed_ips`. Check the destination ACL after `reroute`. |
| 413 | Check the smallest buffered request limit across the chain and the actual byte count. |
| 415 | Check encoding, partial-body headers and upgrades on a body-enabled route. |
| 429 | Compare the fixed-second allowance with `max_in_flight`. Test once after the next second and again with lower concurrency. |
| 508 | Follow each `reroute` result. Limit source rules to paths that exclude their own destinations. |

## Separate a gateway failure from a slow origin

- **502:** connect to the origin from the same namespace. Verify DNS,
  port, scheme and SNI. Check forward-auth availability and both RPC
  transports. A trapped WASM module, invalid JSON, undeclared output or
  oversized buffered response can also fail here.
- **503:** on a Basic Auth route check `qora_basic_auth_rejected_total`
  and `qora_basic_auth_queued` for [authentication overload](../../configure/access/#basic-auth-concurrency-and-caching).
  Also inspect every health flag, the circuit cooldown and the
  process-wide buffered exchange limit. Confirm discovery published at
  least one usable endpoint.
- **504 or timeout:** measure connect time, time to first byte and
  total time separately. For body routes the deadline covers the exchange,
  including downstream data transfer. Check RPC timeout and fallback
  latency as well as `timeout_ms`.
- **Truncated 200:** after headers are sent, a failed stream cannot be
  replaced by a new HTTP status. Compare byte counts, upstream resets
  and client cancellations. Repeat without streaming filters in staging.

## Confirm a configuration change

The control loop checks the main configuration and [route files](../../configure/files/) every 500 ms. Docker
polling defaults to 2,000 ms and has a 500 ms lower bound. Compilation,
network I/O and certificate work can extend the observed delay.

```sh
curl -fsS http://127.0.0.1:9090/metrics | grep -E '^qora_(reloads|reload_errors|routes|upstream_healthy)'
curl -fsS http://127.0.0.1:9090/api/routes | jq '.[] | select(.id == "catalog")'
```

If publication failed, inspect the first compilation or preload error.
Restore the missing data or credentials and reapply the file with a new
modification time. Confirm the expected route and retry the request.
If the change includes `plugins`, named listeners, PROXY policy or
TLS passthrough, plan a restart. See [reload behavior](../../configure/reference/#reload-or-restart).
