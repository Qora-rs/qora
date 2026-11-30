---
title: Migration
description: Translate Traefik 1.7 configuration and validate a Qora cutover.
---

## From Traefik 1.7

| Traefik 1.7 | Qora |
| --- | --- |
| Entrypoints | `listeners.http`, `listeners.https`, `listeners.quic`, `listeners.named` |
| Frontends and frontend rules | `routes`, `host`, `path`, `rules`, `middlewares` and `access` |
| Backend URLs and policies | `upstream` or `upstreams`, plus route-level health and balancing options |
| Docker or Swarm labels | `qora.*` labels on the container or Swarm service |
| TLS issuance or PEMs | `tls.acme` or `tls.certs` |
| Stats or monitoring | The dedicated Prometheus listener |

Translate TOML and `traefik.*` labels to Qora YAML and labels. Swarm discovery
uses a manager's Unix socket, and Qora must reach the task IPs or overlay VIP.
ACME state is local to the instance; Qora does not coordinate issuance across
replicas or read routes from a distributed KV store.

## Cutover

Run `qora --check` on the converted configuration and start it on separate
ports. For each public host, compare request routing, redirects, headers and
auth behavior; exercise origin failure and recovery where health checks are
used. Check TLS using the real host name so SNI and certificate selection are
tested. Verify `/api/routes` and `/metrics` before switching traffic. Keep the
previous proxy configuration and certificate state available for rollback.
