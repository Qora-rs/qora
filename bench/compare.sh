#!/usr/bin/env bash
# Compare two Qora release builds on the same host and workload.
set -euo pipefail

BASELINE=$(realpath "${1:?usage: compare.sh BASELINE_BIN_DIR CANDIDATE_BIN_DIR [REPS]}")
CANDIDATE=$(realpath "${2:?missing candidate binary directory}")
REPS=${3:-3}
SECS=${BENCH_SECS:-5}
REQUESTS=${H3_REQUESTS:-200000}
CONCURRENCY=${BENCH_CONCURRENCY:-128}
THREADS=${BENCH_THREADS:-4}
HTTP_PORT=${HTTP_PORT:-28080}
HTTPS_PORT=${HTTPS_PORT:-28443}
METRICS_PORT=${METRICS_PORT:-29090}
BACKEND_PORT=${BACKEND_PORT:-29000}
RESULTS=$(mktemp -d "${BENCH_TMPDIR:-${TMPDIR:-/tmp}}/qora-compare.XXXXXX")
QORA_PID=
BACKEND_PID=
SCRAPE_PID=
cleanup() {
    local pid
    for pid in "$SCRAPE_PID" "$QORA_PID" "$BACKEND_PID"; do
        if [[ -n "$pid" ]]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
}
trap cleanup EXIT

write_config() {
    local metrics_address=$1
    cat > "$RESULTS/qora.yaml" <<EOF
listeners:
  http: ["127.0.0.1:$HTTP_PORT"]
  https: ["127.0.0.1:$HTTPS_PORT"]
  quic: ["127.0.0.1:$HTTPS_PORT"]
metrics:
  listen: $metrics_address
tls:
  http2: true
  self_signed:
    dir: "$RESULTS/certs"
docker: {enabled: false}
runtime: {threads: $THREADS, quic_threads: $THREADS}
routes:
  - upstream: http://127.0.0.1:$BACKEND_PORT
EOF
}

"$BASELINE/bench-backend" "127.0.0.1:$BACKEND_PORT" 128 >"$RESULTS/backend.log" 2>&1 &
BACKEND_PID=$!
printf 'Results: %s\n' "$RESULTS"

wait_for_qora() {
    local attempt
    for attempt in {1..100}; do
        kill -0 "$QORA_PID"
        if curl -fsS --max-time 1 "http://127.0.0.1:$HTTP_PORT/" >/dev/null 2>&1; then
            return
        fi
        sleep 0.05
    done
    return 1
}

run_sample() {
    local name=$1 binaries=$2 rep=$3
    local binary="$binaries/qora"
    local mode="${BENCH_METRICS:-on}"
    if [[ "$name" == baseline ]]; then
        binary="${BENCH_BASELINE_BIN:-$binary}"
        mode="${BENCH_BASELINE_METRICS:-$mode}"
    fi
    local metrics_address=null
    if [[ "$mode" == on ]]; then
        metrics_address="\"127.0.0.1:$METRICS_PORT\""
    fi
    write_config "$metrics_address"
    RUST_LOG=warn "$binary" --config "$RESULTS/qora.yaml" \
        >"$RESULTS/$name-$rep.log" 2>&1 &
    QORA_PID=$!
    wait_for_qora
    curl -fsk --http2 "https://127.0.0.1:$HTTPS_PORT/" >/dev/null
    curl -fsk --http3-only "https://127.0.0.1:$HTTPS_PORT/" >/dev/null
    if [[ "$metrics_address" != null && -n "${BENCH_SCRAPE_INTERVAL:-}" ]] &&
        curl -fsS --max-time 1 "http://127.0.0.1:$METRICS_PORT/ping" >/dev/null 2>&1; then
        (
            while curl -fsS --max-time 1 "http://127.0.0.1:$METRICS_PORT/metrics" >/dev/null; do
                sleep "$BENCH_SCRAPE_INTERVAL"
            done
        ) >"$RESULTS/$name-scrape-$rep.log" 2>&1 &
        SCRAPE_PID=$!
    fi

    oha -z 1s -c "$CONCURRENCY" --no-tui "http://127.0.0.1:$HTTP_PORT/" >/dev/null
    oha -z "${SECS}s" -c "$CONCURRENCY" --no-tui "http://127.0.0.1:$HTTP_PORT/" \
        >"$RESULTS/$name-h1-$rep.txt"
    awk '/^VmHWM:/ {print $2}' "/proc/$QORA_PID/status" >"$RESULTS/$name-peak-h1-$rep.txt"
    oha -z "${SECS}s" -c "$CONCURRENCY" -p 1 --http-version 2 --insecure --no-tui \
        "https://127.0.0.1:$HTTPS_PORT/" >"$RESULTS/$name-h2-$rep.txt"
    "$BASELINE/h3load" --connect "127.0.0.1:$HTTPS_PORT" -n "$REQUESTS" \
        -c "$CONCURRENCY" -C 16 "https://127.0.0.1:$HTTPS_PORT/" \
        >"$RESULTS/$name-h3-$rep.txt" 2>&1
    grep -Eq 'Success rate:[[:space:]]*100\.00%' "$RESULTS/$name-h1-$rep.txt"
    grep -Eq 'Success rate:[[:space:]]*100\.00%' "$RESULTS/$name-h2-$rep.txt"
    grep -q "($REQUESTS ok, 0 errors)" "$RESULTS/$name-h3-$rep.txt"

    if [[ -n "$SCRAPE_PID" ]]; then
        kill "$SCRAPE_PID" 2>/dev/null || true
        wait "$SCRAPE_PID" 2>/dev/null || true
        SCRAPE_PID=
    fi
    if [[ "$name" == candidate && "$metrics_address" != null ]]; then
        curl -fsS "http://127.0.0.1:$METRICS_PORT/ping" >/dev/null
        curl -fsS "http://127.0.0.1:$METRICS_PORT/metrics" >"$RESULTS/$name-metrics-$rep.txt"
    fi
    awk '/VmRSS/ {print $2}' "/proc/$QORA_PID/status" >"$RESULTS/$name-rss-$rep.txt"
    kill "$QORA_PID"
    wait "$QORA_PID" || true
    QORA_PID=
    printf '%s run %s completed\n' "$name" "$rep"
}

for ((rep = 1; rep <= REPS; rep++)); do
    if ((rep % 2)); then
        run_sample baseline "$BASELINE" "$rep"
        run_sample candidate "$CANDIDATE" "$rep"
    else
        run_sample candidate "$CANDIDATE" "$rep"
        run_sample baseline "$BASELINE" "$rep"
    fi
done

median() {
    sort -n | awk '{ values[NR] = $1 } END {
        if (!NR) exit 1
        if (NR % 2) print values[(NR + 1) / 2]
        else print (values[NR / 2] + values[NR / 2 + 1]) / 2
    }'
}

p99_ms() {
    awk '/^ *99\.00% in/ {
        if ($4 == "ms") print $3
        else if ($4 == "s") print $3 * 1000
        else if ($4 == "µs" || $4 == "us") print $3 / 1000
        else if ($4 == "ns") print $3 / 1000000
        else exit 1
    }' "$@" | median
}

printf 'Build\tHTTP/1.1 req/s\tHTTP/2 req/s\tHTTP/3 req/s\tHTTP/1.1 p99 ms\tHTTP/2 p99 ms\tLoaded RSS KiB\tPeak RSS through HTTP/1.1 KiB\n'
for name in baseline candidate; do
    h1=$(awk '/Requests\/sec:/ {print $2}' "$RESULTS/$name"-h1-*.txt | median)
    h2=$(awk '/Requests\/sec:/ {print $2}' "$RESULTS/$name"-h2-*.txt | median)
    h3=$(sed -n 's/.* = \([0-9]*\) req\/s.*/\1/p' "$RESULTS/$name"-h3-*.txt | median)
    p99_h1=$(p99_ms "$RESULTS/$name"-h1-*.txt)
    p99_h2=$(p99_ms "$RESULTS/$name"-h2-*.txt)
    rss=$(cat "$RESULTS/$name"-rss-*.txt | median)
    peak_h1=$(cat "$RESULTS/$name"-peak-h1-*.txt | median)
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$h1" "$h2" "$h3" "$p99_h1" "$p99_h2" "$rss" "$peak_h1"
done
