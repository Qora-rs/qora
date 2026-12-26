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

To exercise the [middleware examples](../../configure/plugins/), install Clang
with `wasm-ld` and run the following from the repository root. This checks a
cached WASM module, request and response hooks, Cap’n Proto, a refused primary
connection with gRPC fallback, and an early 403. It uses loopback ports
9701, 9702, 49180 and 49181.

```sh
uv run --no-project --with grpcio-tools --with pycapnp python scripts/middleware-smoke.py
```

## Performance comparisons

| Question | Experiment |
| --- | --- |
| How many workers should I run? | [Qora vs. nginx by worker count](../worker-benchmark/): 1–16 workers, p99, CPU per request and process-tree PSS. |
| What happens as traffic rises? | [Qora vs. nginx and Traefik](../traefik-benchmark/): five offered rates with a fixed CPU budget. |
| How much does a larger route table cost? | [Route and CPU scaling](../scaling-benchmark/): lookup, compilation, wildcard domains and a separate pinned-core comparison. |

Compare numbers within each experiment. Container working set, summed RSS
and proportional set size (PSS) account for shared memory differently.

## Compare local builds

Install `oha` and curl with HTTP/2 and HTTP/3. Build the workspace in release
mode. Keep the load generator, origin, CPU allocation and connection counts
constant; build both candidates before measuring.

```sh
BENCH_THREADS=2 BENCH_SECS=3 \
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
BENCH_THREADS=2 BENCH_SECS=3 BENCH_BASELINE_METRICS=off BENCH_SCRAPE_INTERVAL=1 \
  bash bench/compare.sh target/release target/release 3
```

To run an nginx comparison on a host with Docker:

```sh
bash bench/bench.sh all 10 3
```

That script writes logs and raw samples under `bench/results/`. Its HTTP/3
run checks the 128-byte response length and reports p50, p95 and p99 in
microseconds. The load generator uses multiple QUIC connections to exercise
multiple workers; one connection primarily measures a single driver.

To measure an already running local listener with the same backend:

```sh
target/release/h3load --latency --expect-bytes 128 \
  -n 300000 -c 128 -C 16 https://127.0.0.1:8443/
```

`--latency` times successful requests through the final body read, excluding
connection setup. Percentiles use the nearest rank across all workers.
`--expect-bytes` makes the command fail on stream errors, non-2xx statuses
or a size mismatch. Use the same client binary and flags for both proxies.

The [route benchmark](../scaling-benchmark/#reproduce) records `hit_ns` and
`miss_ns` per lookup. Each `compile_ns` sample measures one complete routing
snapshot from parsed specs, excluding destruction of the previous snapshot.
The separate `wildcard_hosts` series varies the number of wildcard domains
from 1 to 10,000 while keeping a single `/` route per domain. Hits rotate
among configured domains; misses use unconfigured names of the same length.

Use `bash scripts/build-pgo.sh` with LLVM's `llvm-profdata` for a separate
machine-tuned build.

## Local results, December 26

The [downloadable comparison](../traefik-benchmark/#reproduce-and-inspect)
includes individual runs under `localComparisons`. The two A/B tests used
three alternating repeats, both worker settings at 2, and concurrency 128.
HTTP/1.1 and HTTP/2 ran for three seconds each. HTTP/3 used 200,000 requests
over 16 connections. All rates below are medians in requests per second.

| Test | HTTP/1.1 | HTTP/2 | HTTP/3 | Final RSS (KiB) |
| --- | ---: | ---: | ---: | ---: |
| Previous build `b2b0c3ae` | 58,116 | 48,611 | 63,217 | 51,332 |
| Updated build `07e8e728` | 61,458 | 48,578 | 64,027 | 50,440 |
| Updated build, metrics off | 60,419 | 48,121 | 64,045 | 50,128 |
| Updated build, scraped every second | 59,784 | 48,579 | 63,787 | 51,304 |

HTTP/1.1 p99 fell from 3.29 to 3.12 ms between builds. HTTP/2 p99
stayed at 4.09 ms. Peak RSS through HTTP/1.1 was 29,144 and 29,128 KiB;
the final RSS above was sampled after all three protocols.

### Direct nginx run

`bench.sh all 10 3` used automatic worker counts and three consecutive
repeats per proxy. TCP used 128 connections for ten seconds. HTTP/3 used
400,000 requests, concurrency 256 and 16 QUIC connections.

| Proxy | HTTP/1.1 | HTTP/2 | HTTP/3 | Idle / final RSS (KiB) |
| --- | ---: | ---: | ---: | ---: |
| Qora | 141,118 | 106,636 | 144,988 | 21,548 / 104,592 |
| nginx | 138,685 | 22,182 | 151,206 | 506,696 / 559,848 |

nginx ranged from 113,253 to 178,028 req/s on HTTP/1.1, so the small median
gap is inconclusive. RSS includes all nginx processes and counts shared pages
multiple times. See [worker scaling](../worker-benchmark/) for PSS.

### Pingora HTTP/1.1 pipelining

Criterion measured in-memory I/O on CPU 0 with a one-second warm-up,
two-second measurement and 20 samples. The standalone Pingora build resolved
dependencies separately from the Qora workspace. The estimates cover the
whole batch and exclude TCP and upstream work.

| Request body | One request | 1,024 pipelined requests |
| --- | ---: | ---: |
| Empty | 752 ns | 579.7 µs |
| Content-Length | 953 ns | 781.0 µs |
| Chunked | 1.047 µs | 855.6 µs |

## Middleware cost

### Explicit contracts

The final release (`14a26c52`) served 7,680,033 requests without errors
in 45 runs. The WASM guest sets `x-test: yes` and declares only
`request: {writes: [headers]}`. The table shows median requests per second
over three repetitions, with the CPU layout and load described below.

| Route | HTTP/1.1 | HTTP/2 | HTTP/3 |
| --- | ---: | ---: | ---: |
| Plain | 61,591 | 50,506 | 83,788 |
| Native `headers` | 60,380 | 49,918 | 80,896 |
| Plain with idle `/wasm` | 61,682 | 50,411 | 82,591 |
| WASM | 47,993 | 40,899 | 66,414 |
| Mixed | 52,122 | 44,366 | 67,235 |

Within this build, adding an idle WASM route changed plain throughput by
+0.15%, −0.19% and −1.43% respectively. Executing the guest added
8.26, 8.63 and 5.85 µs of proxy CPU per request. These measurements cover
metadata only. They do not measure body buffering or streaming filters.

The archive contains `mw-final-contracts` and an earlier alternating run
`mw-contracts-ab` against `2aa7dee8`. That run used an intermediate build
(`11c80562`). The final release was measured separately, so differences
between builds can also reflect host conditions.

### Earlier middleware builds

The [v1 middleware](../../configure/plugins/) comparison used the native
release binary `2aa7dee8`, with both worker settings at 2. Qora ran on
CPU 0–1, the 128-byte HTTP/1.1 origin on 2–3 and clients on 4–7. The
baseline `07e8e728` predates the plugin API. The following are medians of
three repetitions, in requests per second.

| Route under test | HTTP/1.1 | HTTP/2 | HTTP/3 |
| --- | ---: | ---: | ---: |
| Baseline, no middleware | 61,588 | 47,745 | 79,481 |
| Baseline, native `headers` | 58,496 | 47,552 | 78,707 |
| v1, no middleware | 57,720 | 48,887 | 79,378 |
| v1, native `headers` | 58,465 | 48,420 | 75,978 |
| v1, plain `/` with `/wasm` configured but idle | 58,771 | 47,458 | 76,092 |
| v1, only `/wasm` | 47,707 | 39,143 | 63,810 |
| v1, mixed `/` and `/wasm` | 52,430 | 44,321 | 60,879 |

`oha` ran for three seconds with 128 connections. HTTP/3 used 200,000
requests at concurrency 128 over 16 QUIC connections. The mixed HTTP/3
test split the work between two clients and recorded the higher of their
p99s. Mixed throughput covers both routes; it cannot establish the latency
of the plain route alone under contention.

The 128-byte guest set `x-test: yes` on requests. A separate origin rejected
requests missing that header; all 3,000 checks per protocol passed. For this
small module the short execution path increased HTTP/3 throughput from
41,963 to 63,810 req/s compared with the first implementation, which sent
every call to the blocking pool. Larger plugins can cost substantially more.

### HTTP/1.1 repeatability check

Seven alternating runs per case produced 6,281,066 successful requests
and zero errors. CPU time is in microseconds per successful request.

| Route | Median req/s | Min–max | CPU | p99 (ms) |
| --- | ---: | ---: | ---: | ---: |
| Baseline, plain | 61,499 | 55,662–63,318 | 25.33 | 3.170 |
| v1, plain | 58,860 | 57,019–61,268 | 26.70 | 3.202 |
| Baseline, `headers` | 60,406 | 58,253–63,125 | 25.74 | 3.069 |
| v1, `headers` | 60,410 | 53,609–61,204 | 25.96 | 3.172 |
| v1, plain with idle `/wasm` | 60,959 | 58,286–62,298 | 25.65 | 3.203 |

The plain route remained 4.3% below baseline by median throughput, with
5.4% more CPU per request. The ranges overlap and the other configurations
showed smaller differences. A regression on the plain path remains possible.
The archive includes these runs under `results/mw-h1-check/`.

### Native snapshot and external service

This separate HTTP/1.1 test used 32 connections, three one-second repeats,
client CPUs 4–5 and the Python example service on 6–7. Each route ran a
request hook only. CPU columns measure microseconds per successful request.

| Hook | Req/s | p99 (ms) | Proxy CPU | Service CPU |
| --- | ---: | ---: | ---: | ---: |
| None | 56,827 | 1.002 | 27.39 | — |
| `snapshot_header` | 54,207 | 1.071 | 29.00 | — |
| WASM | 41,282 | 1.339 | 38.93 | — |
| Cap’n Proto | 23,876 | 2.272 | 48.46 | 34.67 |
| gRPC | 7,004 | 6.386 | 107.33 | 177.09 |

The RPC numbers include the behavior of `examples/middleware/service.py`.
For slowly changing values, loading a shared snapshot avoids an RPC per
request. Measure your own handler before choosing a service capacity.

[Download middleware samples, configurations, checks and runners (ZIP)](../../middleware-2026-12-26.zip)

To repeat the candidate runs, use Linux with eight physical cores, `taskset`,
OpenSSL, Python 3, `uv`, `oha` and HTTP/3-capable curl. Start at the repository
root after building the release workspace. Extract into a fresh directory:
the scripts reset their own test certificates and module cache.

```sh
stand=$(mktemp -d)
unzip -q docs/public/middleware-2026-12-26.zip -d "$stand"
mkdir "$stand/bin" "$stand/certs"
cp target/release/bench-backend target/release/h3load "$stand/bin/"
bash "$stand/gen_certs.sh"
python3 "$stand/make_wasm.py"
python3 "$stand/bench.py" --candidate "$PWD/target/release/qora" --skip-baseline --contract-candidate
python3 "$stand/overhead.py" --binary "$PWD/target/release/qora" --tag replay
```

For an alternating A/B comparison, replace `--skip-baseline` with
`--baseline /absolute/path/to/earlier/qora`. The archive contains the
original binary hashes; it excludes executables and private keys.
