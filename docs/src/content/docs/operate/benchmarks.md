---
title: Benchmarks and tests
description: Reproduce performance comparisons and exercise live proxy paths.
---

## Smoke tests

```sh
cargo test --workspace --locked
cargo build --workspace --release --locked
python3 scripts/qora-smoke.py target/release/qora
python3 scripts/acme-smoke.py target/release/qora
bash scripts/docker-labels-smoke.sh
```

The integration smoke test uses Python 3, OpenSSL and curl with HTTP/2.
It additionally exercises HTTP/3 if curl supports it and h2c if Node.js is
available. The ACME test runs local Pebble in Docker and exercises HTTP-01,
TLS-ALPN-01 and DNS-01, including a wildcard. The label test also uses Docker.

## Performance comparisons

See [Qora vs. nginx and Traefik](../traefik-benchmark/) for the four-proxy load
sweep, and [Route and CPU scaling](../scaling-benchmark/) for the path-count
test and the 1-, 2- and 4-core results.

Install `oha` and curl with HTTP/2 and HTTP/3. Build the workspace in release
mode. Keep the load generator, origin, CPU allocation and connection counts
constant; build both candidates before measuring.

```sh
bash bench/compare.sh /path/to/baseline/target/release target/release 3
```

The comparison alternates builds across repetitions. It reports median
HTTP/1.1, HTTP/2 and HTTP/3 throughput, HTTP/1.1 and HTTP/2 p99 latency,
loaded RSS, and peak RSS through the HTTP/1.1 workload. It fails on request
errors and prints the results directory.
`BENCH_BASELINE_BIN` overrides the baseline executable when comparing a build
that used a different binary name.

To compare the same binary with metrics disabled versus enabled and scraped
once per second:

```sh
BENCH_BASELINE_METRICS=off BENCH_SCRAPE_INTERVAL=1 \
  bash bench/compare.sh target/release target/release 3
```

To run an nginx comparison on a host with Docker:

```sh
bash bench/bench.sh all 10 3
```

That script writes logs and raw samples under `bench/results/`. The HTTP/3
load generator uses multiple QUIC connections to exercise multiple workers;
one connection primarily measures a single driver. Use
`bash scripts/build-pgo.sh` with LLVM's `llvm-profdata` for a separate
machine-tuned build.

The published [JSON dataset](../traefik-benchmark/#reproduce-and-inspect)
also includes the direct nginx comparison, release build A/B, metrics scrape
test, and Pingora's HTTP/1.1 pipelining microbenchmark. The release build A/B
uses the local binary captured before the refactor; the dataset identifies it
by SHA-256. These native runs report RSS rather than the container working set
reported in the fixed-rate charts. The pipelining bench uses in-memory I/O
and exercises bodyless, content-length and chunked requests; its timings
exclude TCP and any upstream.

In the release build A/B, HTTP/1.1 rose from **50.2k to 52.2k req/s** and
peak RSS through HTTP/1.1 fell from **47.1 to 28.2 MiB**. HTTP/2 stayed at
**38.7k req/s** and HTTP/3 went from **55.5k to 55.0k req/s**. These are
medians of three alternating runs with two proxy threads and 128 connections.
