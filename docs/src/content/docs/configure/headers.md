---
title: Headers, authentication and caching
description: Trace forwarded identity, configure an authorization service and control caching and compression.
---

## Identify the request at each hop

| Value | Meaning |
| --- | --- |
| `Host` or `:authority` | Incoming virtual host. `pass_host_header: false` changes the Host sent to the origin. |
| `X-Forwarded-For` | Client address with an existing chain retained only from trusted peers when forwarding is enabled. |
| `X-Forwarded-Proto` | Downstream HTTP scheme as seen by Qora. |
| `X-Forwarded-Host` | Host used for forwarding before replacing the upstream Host. |
| `X-Forwarded-Prefix` | Prefix removed by `strip_prefix`. |
| `X-Replaced-Path` | Original path recorded by static path replacement. |

For IP access rules use the transport address or a validated
[PROXY header](../edge/). If the application trusts a custom identity
header, remove or replace it before the origin sees it. Restrict direct
access to the origin as well.

## Forward authentication exchange

```yaml
routes:
  - id: dashboard
    host: dashboard.example.com
    upstream: http://dashboard:8080
    access:
      forward_auth:
        url: https://identity.example.net/check
        timeout_ms: 1500
        response_headers: [x-user-id, x-user-groups]
```

For `POST /reports?format=csv`, Qora calls the configured URL with GET.
The authentication service receives `Authorization` and `Cookie` when
present, plus `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`,
`X-Forwarded-Method: POST` and `X-Forwarded-Uri: /reports?format=csv`.
The original request body stays out of the auth call.

| Auth response | Effect |
| --- | --- |
| 2xx with `x-user-id` | Replace any client value with the auth result. |
| 2xx missing `x-user-groups` | Remove that header even if the client supplied one. |
| Non-2xx | Stop and return its status, forwarding `WWW-Authenticate`, `Location` and `Set-Cookie` if supplied. |
| Deadline or connection failure | Return 502. |

Use an echo origin in staging. Send a request with an invented
`x-user-id` and verify the backend sees only the authenticated value.
Repeat with expired credentials and confirm the origin receives no call.
Avoid logging the auth request: cookies and query strings can be sensitive.

## Browser cache policy

`runtime.browser_cache_secs` defaults to 5. Qora can add
`Cache-Control: private, max-age=5` and `Vary: Authorization, Cookie`.
The browser stores eligible responses. Qora does not store a reusable
copy of the response body for this feature.

Eligibility requires GET, no transfer encoding, absent or zero
`Content-Length` on the request, a route without `access`, and status
200. Origin `Cache-Control`, `Expires` or `Set-Cookie` suppresses the
automatic policy. For personalized output varying on a custom header,
set explicit `Vary` and `Cache-Control` at the origin. Disable the
automatic policy globally with `runtime.browser_cache_secs: 0`.

## Verify compression and cache headers

```sh
curl -sS -D - -o /dev/null -H 'Accept-Encoding: gzip' https://app.example.com/assets/app.js
curl -sS -D - -o /dev/null -H 'Accept-Encoding: identity' https://app.example.com/assets/app.js
```

Compare status, `Content-Encoding`, `Vary` and `Cache-Control` on the
same resource. Use GET here because HEAD has different semantics.
Check the response size against `min_size`, the content type, existing
encoding, ranges and `no-transform`. Streaming event and gRPC responses
are excluded. For body-enabled routes see [body events](../plugins/#body-events).
