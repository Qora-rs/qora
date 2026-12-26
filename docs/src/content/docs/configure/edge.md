---
title: Edge listeners and SNI passthrough
description: Put Qora behind a load balancer, bind separate entry points, or tunnel unknown TLS names to another server.
---

## Separate public and internal routes

Use distinct addresses or ports when an internal service must never
match a public request. Aliases identify an existing bind. They do not
open a socket or restrict another route automatically.

```yaml
listeners:
  http: ["127.0.0.1:8080", "127.0.0.1:8081"]
  named:
    public: {protocol: http, address: "127.0.0.1:8080"}
    internal: {protocol: http, address: "127.0.0.1:8081"}
docker: {enabled: false}
tls: {self_signed: {enabled: false}}
routes:
  - id: diagnostics
    path: /status
    rules: {entrypoints: [internal]}
    upstream: http://127.0.0.1:9000
  - id: public-api
    path: /api
    rules: {entrypoints: [public]}
    upstream: http://127.0.0.1:9001
```

With the test origins running, `/status` should return 404 on port 8080
and 200 on 8081. Verify both. A catch-all route on the public bind can
still forward `/status` elsewhere. Restrict the network interface and
firewall independently of HTTP routing.

## Select a source address policy

| What connects to Qora? | Recommended setup |
| --- | --- |
| Browser or API client | Leave `trusted_proxies` empty; match `access.allowed_ips` against the connection peer. |
| HTTP reverse proxy | Restrict direct access to that proxy and list its CIDRs in `runtime.trusted_proxies` for forwarding chains. |
| TCP balancer emitting PROXY v1/v2 | Set `listeners.proxy_protocol` for the specific bind and list only the balancer addresses. |
| QUIC client | Use a UDP-capable path. TCP PROXY frames do not apply. |

```yaml
listeners:
  http: ["10.0.0.20:8080", "127.0.0.1:8082"]
  proxy_protocol:
    "10.0.0.20:8080": ["10.0.0.5/32", "10.0.0.6/32"]
```

Configure the load balancer to send a PROXY header on **every**
connection to port 8080, including checks. A plain curl probe on that
bind fails before routing. Use the other bind or `/ping` for local checks.
Do not treat incoming `X-Forwarded-For` as proof of identity.

## Share a TCP port with an existing TLS gateway

Use SNI passthrough when Qora should terminate TLS for known names while
an existing gateway continues serving the remaining names. Configure a
valid `host:port` target without a scheme. Avoid pointing it back to
the public listener through DNS or NAT.

```yaml
listeners:
  http: []
  https: ["0.0.0.0:443"]
  quic: []
  tls_passthrough:
    enabled: true
    upstream: "legacy-gateway.internal:443"
    unknown_sni: passthrough
    hello_timeout_ms: 5000
tls:
  http2: true
  self_signed: {enabled: false}
  certs:
    - hosts: [shop.example.com]
      cert: /etc/qora/shop-chain.pem
      key: /etc/qora/shop-key.pem
routes:
  - host: shop.example.com
    upstream: http://shop:8080
```

Qora reads the ClientHello. It checks route names, configured certificate
names, certificate mappings and active TLS challenges. Known names go to
a loopback TLS listener with the original peer conveyed internally. An
unknown or missing SNI goes to the TCP target unchanged. That target
serves its own certificate and sees Qora as its TCP peer. HTTP access
policies, route middleware and HTTP metrics cannot inspect the tunnel.

`unknown_sni: reject` sends an unrecognized-name alert instead of opening
a tunnel. The ClientHello deadline accepts 1–60,000 ms. Passthrough
requires an HTTPS bind, excludes QUIC listeners and cannot share that
HTTPS bind with incoming PROXY protocol. Restart after changing this policy.

## Verify the split

```sh
openssl s_client -connect 192.0.2.15:443 -servername shop.example.com -brief </dev/null
openssl s_client -connect 192.0.2.15:443 -servername legacy.example.com -brief </dev/null
openssl s_client -connect 192.0.2.15:443 -noservername -brief </dev/null
curl -fsS http://127.0.0.1:9090/metrics | grep '^qora_tls_passthrough_total'
```

Check the peer certificate in each case. `decision="local"` indicates
local handling. `upstream` counts forwarding decisions; `error` can also
increase when a selected tunnel fails. For HTTP routes verify Host and
SNI together using [curl with `--resolve`](../tls/#verify-the-negotiated-protocol).
