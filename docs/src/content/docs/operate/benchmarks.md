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
HTTP/1.1, HTTP/2 and HTTP/3 throughput, HTTP/1.1 and HTTP/2 p99 latency and
loaded RSS. It fails on request errors and prints the results directory.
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
