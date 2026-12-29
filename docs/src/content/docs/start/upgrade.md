---
title: Upgrade to Qora 0.3.1
description: Review Basic Auth caching, file discovery, middleware contracts and rollback from earlier releases.
---

## Changes since 0.3.0

- [Basic Auth](../../configure/access/#basic-auth-concurrency-and-caching)
  replaces the fixed eight-check limit with a bounded queue and shared
  checks. Successful checks are cached for 60 seconds by default. Set
  `runtime.basic_auth.cache_ttl_secs` to `0` before startup to disable caching.
- Existing YAML deployments can opt into [TOML and separate route files](../../configure/files/).
  Keep the original YAML for rollback to 0.3.0.
- [Docker discovery](../../configure/docker/) can consume exported container
  labels without mounting the Docker socket.

## Changes since 0.2.x

| Area | Operator action |
| --- | --- |
| Routing | Test exact names, wildcard suffixes, conditional priorities and fallback paths against your real route table. |
| HTTP/1.1, HTTP/2 and HTTP/3 | Recheck CPU, p99, response sizes and connection reuse with your traffic mix. [Published measurements](../../operate/benchmarks/) include build identifiers. |
| Native extensions | Existing synchronous hooks have defaults. Add phase contracts for selective dispatch. Update exhaustive Rust matches on `Decision` for `Rewrite` and `Reroute`. |
| WASM and RPC | Configure administrator trust settings before enabling plugin routes. Review [message fields and limits](../../configure/plugins/). |
| Bodies | Explicit buffering and streaming opt into another forwarding path. Review compression, retry, trailer and timeout constraints before enabling either. |
| Documentation | Each build publishes [Markdown and a searchable index](../ai/). Schema version, middleware ABI version and Qora release version are independent. |

## Prepare a canary

1. Save the previous binary or image digest, YAML, active Docker labels
   and a protected backup of certificate and ACME state. Record
   `qora --version`, `/api/routes` and representative latency and error rates.
2. Build from the release tag or select a verified image digest.
   Check for the `0.3.1` version string. For a source build use
   `cargo build --workspace --release --locked` from the checkout.
3. Run `qora --config /etc/qora/qora.yaml --check` with the service's
   working directory, mounted paths and network policy. Validation may
   access Docker, fetch a missing module or preload a data source.
4. Give the canary separate ports and state directories. Reuse an
   existing certificate for testing when authorized. Avoid concurrent
   writers to the same ACME account state. Test SNI and Host together
   using `curl --resolve`.
5. Verify the monitoring listener, one public route, one protected
   route, an unmatched path and an actual origin outage in staging.
   Check every exposed protocol. For middleware changes test both a
   successful call and a denial, including the upstream request count.

## Roll out or revert

Move a fraction of traffic first. Compare error rate, p99 and process
memory over the same interval. Keep the previous instance available
while long-lived connections drain. Monitor certificate expiry and
`qora_reload_errors_total` after changing discovery or routes.

To revert, restore the previous labels and YAML together with the old
executable. Remove new plugin bindings before directing requests at an
older binary. Verify the earlier route list and a real request again.
If only a dynamic routing change failed, inspect the active snapshot
before restarting: Qora may still be serving the last valid configuration.
