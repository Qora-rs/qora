---
title: TLS and ACME
description: Enable client-facing HTTPS, HTTP/3, ACME and mutual TLS.
---

## Enable HTTPS and HTTP/3

```yaml
listeners:
  http: ["0.0.0.0:80"]
  https: ["0.0.0.0:443"]
  quic: ["0.0.0.0:443"]
tls:
  http2: true
  certs:
    - hosts: [app.example.com, "*.app.example.com"]
      cert: /etc/qora/tls/fullchain.pem
      key: /etc/qora/tls/key.pem
```

Publish TCP 443 for HTTPS and UDP 443 for HTTP/3. With a QUIC listener and
`runtime.advertise_h3: true`, Qora advertises HTTP/3 with `Alt-Svc`. TCP
uses TLS 1.3 by default; set `tls.tls12: true` to allow TLS 1.2 as well.
QUIC uses TLS 1.3.

Certificate selection uses SNI: explicit PEMs take priority, followed by
cached ACME certificates and generated self-signed certificates. The default
self-signed policy is enabled, stores material in `certs`, and issues
90-day certificates. Set `tls.self_signed.enabled: false` if using only
provided or issued certificates. A certificate wildcard matches one label.

Set `tls.default_certificate: {cert: /path/to/fullchain.pem, key: /path/to/key.pem}`
for clients without a matching name. When `tls.strict_sni: true`, absent or
unmatched SNI is rejected instead.

## Verify the negotiated protocol

With a trusted certificate and a curl build that supports HTTP/3, test the
same route over TCP and UDP. Replace the hostname and address with yours.
`--resolve` keeps the intended hostname for SNI and HTTP routing.

```sh
curl --http2 --resolve app.example.com:443:127.0.0.1 \
  -sS -o /dev/null -w 'HTTP/%{http_version} %{http_code}\n' https://app.example.com/
curl --http3-only --resolve app.example.com:443:127.0.0.1 \
  -sS -o /dev/null -w 'HTTP/%{http_version} %{http_code}\n' https://app.example.com/
```

Check for `HTTP/2` and `HTTP/3` respectively. If only TCP works, check the
UDP port mapping and firewall. `Alt-Svc` alone cannot confirm UDP reachability.

## Issue certificates with ACME

```yaml
tls:
  acme:
    enabled: true
    directory: https://acme-staging-v02.api.letsencrypt.org/directory
    email: operator@example.com
    state_dir: /var/lib/qora/acme
    challenge: http-01
    renew_before_days: 30
    hosts: [app.example.com]
```

The staging directory is useful for testing; its certificates are not trusted
by public clients. Remove `directory` to use the Let's Encrypt production
directory. Keep `state_dir` writable and persistent. It holds ACME state and
issued certificates. Qora renews certificates based on their expiry date.

| Challenge | Requirements |
| --- | --- |
| `http-01` (default) | Public TCP port 80 must reach Qora's plain HTTP listener |
| `tls-alpn-01` | Public TCP port 443 must reach Qora's HTTPS listener; downstream client authentication must be disabled |
| `dns-01` | An absolute path to a `dns_hook` executable; supports wildcard names |

For DNS-01 the hook receives `present` or `cleanup`, the full TXT record name
and its value. Use `dns_wait_secs` to allow propagation after publishing the
record (default 30, maximum 600). The Docker image is `scratch`; a hook that
depends on a shell or interpreter needs a different runtime image or a
self-contained executable.

## Require client certificates

Use `tls.client_ca_files` to supply PEM trust roots for downstream mTLS on
TCP and QUIC. By default clients must present a trusted certificate. Set
`tls.client_cert_optional: true` to allow clients without a certificate.
For authentication *to* an origin, configure `upstream_tls` on the route.

## Redirect cleartext requests

`runtime.http_redirect: issued` is the default. It redirects hosts with an
issued certificate to HTTPS and serves ACME HTTP-01 challenges before redirecting.
Use `always` to force redirects or `off` to disable them. Set
`runtime.https_redirect_port` if the public HTTPS port differs from the
listener port. Use the `redirect` middleware for route-specific redirects.
