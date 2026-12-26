#!/usr/bin/env bash
# Benchmark qora (Pingora TCP + quinn/h3) against nginx with HTTP/3.
# Usage: bench/bench.sh [h1|h2|h3|all] [seconds] [repetitions]
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="$ROOT/target/release"
MODE=${1:-all}
SECS=${2:-10}
REPS=${3:-1}
RESULTS="$ROOT/bench/results"
mkdir -p "$RESULTS" "$ROOT/bench/certs"
rm -f "$RESULTS"/h1-*.txt "$RESULTS"/h2-*.txt "$RESULTS"/h3-*.txt "$RESULTS"/h1.txt "$RESULTS"/h2.txt "$RESULTS"/h3.txt

BACKEND_PID=""
QORA_PID=""
NGINX_NAME="qora-bench-nginx"

cleanup() {
  set +e
  [ -n "$QORA_PID" ] && kill -9 "$QORA_PID" 2>/dev/null
  [ -n "$BACKEND_PID" ] && kill -9 "$BACKEND_PID" 2>/dev/null
  docker rm -f "$NGINX_NAME" >/dev/null 2>&1
}
trap cleanup EXIT

wait_http() {
  local url=$1
  for _ in $(seq 1 100); do
    if curl -sf -o /dev/null "$url"; then return 0; fi
    sleep 0.1
  done
  echo "timeout waiting for $url" >&2
  return 1
}

rss_kb() {
  awk '/VmRSS/ {print $2}' "/proc/$1/status" 2>/dev/null || echo 0
}

nginx_rss_kb() {
  docker exec "$NGINX_NAME" sh -c '
    for p in /proc/[0-9]*; do
      [ "$(cat "$p/comm" 2>/dev/null)" = nginx ] || continue
      awk "/VmRSS/{print \$2}" "$p/status" 2>/dev/null
    done' 2>/dev/null | awk '{sum += $1} END {print sum + 0}'
}

median() {
  sort -n | awk '{a[NR]=$1} END {if (NR==0) print 0; else if (NR%2) print a[(NR+1)/2]; else print (a[NR/2]+a[NR/2+1])/2}'
}

echo "== starting backend =="
"$BIN/bench-backend" 127.0.0.1:9000 128 >/dev/null 2>&1 &
BACKEND_PID=$!

echo "== starting qora =="
RUST_LOG=warn "$BIN/qora" --config "$ROOT/bench/qora.yaml" >"$RESULTS/qora.log" 2>&1 &
QORA_PID=$!
wait_http "http://127.0.0.1:8080/"

# The qora generates bench/certs/localhost.{crt,key} at startup.
if [ ! -f "$ROOT/bench/certs/localhost.crt" ]; then
  echo "certificate not generated" >&2
  exit 1
fi

echo "== starting nginx:alpine (http3) =="
docker rm -f "$NGINX_NAME" >/dev/null 2>&1 || true
docker run -d --name "$NGINX_NAME" --network host \
  -v "$ROOT/bench/nginx.conf:/etc/nginx/nginx.conf:ro" \
  -v "$ROOT/bench/certs:/certs:ro" \
  nginx:alpine >/dev/null
NGINX_READY=0
for _ in $(seq 1 100); do
  if curl -sf -o /dev/null http://127.0.0.1:8081/; then NGINX_READY=1; break; fi
  sleep 0.1
done
if [ "$NGINX_READY" != 1 ]; then
  echo "nginx did not become ready" >&2
  docker logs "$NGINX_NAME" 2>&1 | tail -20 >&2
  exit 1
fi

echo "== functional checks =="
curl -sf http://127.0.0.1:8080/ -o /dev/null
curl -sfk --http2 https://127.0.0.1:8443/ -o /dev/null
curl -sfk --http3-only https://127.0.0.1:8443/ -o /dev/null
curl -sf http://127.0.0.1:8081/ -o /dev/null
curl -sfk --http3-only https://127.0.0.1:8444/ -o /dev/null
echo "ok"

QORA_IDLE=$(rss_kb "$QORA_PID")
NGINX_IDLE=$(nginx_rss_kb)
echo "rss idle: qora=${QORA_IDLE}kB nginx=${NGINX_IDLE}kB (sum of nginx processes)"

run_h1() {
  local name=$1 url=$2
  echo "-- HTTP/1.1 $name $url" | tee -a "$RESULTS/h1.txt"
  for rep in $(seq 1 "$REPS"); do
    oha -z "${SECS}s" -c 128 --no-tui "$url" 2>&1 | tee "$RESULTS/h1-$name-$rep.txt" >/dev/null
    grep -E 'Requests/sec|Success rate|Average' "$RESULTS/h1-$name-$rep.txt" | tr '\n' ' ' | sed "s/^/  rep $rep: /" | tee -a "$RESULTS/h1.txt"
    echo
  done
  echo -n "  median requests/sec: "
  grep -h 'Requests/sec' "$RESULTS/h1-$name-"*.txt | awk '{print $2}' | median | tee -a "$RESULTS/h1.txt"
}

run_h2() {
  local name=$1 url=$2
  echo "-- HTTP/2 $name $url" | tee -a "$RESULTS/h2.txt"
  for rep in $(seq 1 "$REPS"); do
    oha -z "${SECS}s" -c 128 -p 1 --http-version 2 --insecure --no-tui "$url" 2>&1 | tee "$RESULTS/h2-$name-$rep.txt" >/dev/null
    grep -E 'Requests/sec|Success rate|Average' "$RESULTS/h2-$name-$rep.txt" | tr '\n' ' ' | sed "s/^/  rep $rep: /" | tee -a "$RESULTS/h2.txt"
    echo
  done
  echo -n "  median requests/sec: "
  grep -h 'Requests/sec' "$RESULTS/h2-$name-"*.txt | awk '{print $2}' | median | tee -a "$RESULTS/h2.txt"
}

run_h3() {
  local name=$1 url=$2 port=$3
  echo "-- HTTP/3 $name $url" | tee -a "$RESULTS/h3.txt"
  for rep in $(seq 1 "$REPS"); do
    "$BIN/h3load" --connect "127.0.0.1:$port" --latency --expect-bytes 128 \
      -n 400000 -c 256 -C "${H3_CONNS:-16}" "$url" 2>&1 | tee "$RESULTS/h3-$name-$rep.txt" | tee -a "$RESULTS/h3.txt"
  done
  echo -n "  median requests/sec: "
  sed -n 's/.* = \([0-9]*\) req\/s.*/\1/p' "$RESULTS"/h3-$name-*.txt | median | tee -a "$RESULTS/h3.txt"
}

if [ "$MODE" = "h1" ] || [ "$MODE" = "all" ]; then
  oha -z 2s -c 128 --no-tui http://127.0.0.1:8080/ >/dev/null 2>&1
  run_h1 qora http://127.0.0.1:8080/
  run_h1 nginx http://127.0.0.1:8081/
fi

if [ "$MODE" = "h2" ] || [ "$MODE" = "all" ]; then
  run_h2 qora https://127.0.0.1:8443/
  run_h2 nginx https://127.0.0.1:8444/
fi

if [ "$MODE" = "h3" ] || [ "$MODE" = "all" ]; then
  "$BIN/h3load" --connect 127.0.0.1:8443 -n 20000 -c 128 -C 16 https://127.0.0.1:8443/ >/dev/null 2>&1 || true
  run_h3 qora https://127.0.0.1:8443/ 8443
  run_h3 nginx https://127.0.0.1:8444/ 8444
fi

echo "rss loaded: qora=$(rss_kb "$QORA_PID")kB nginx=$(nginx_rss_kb)kB"
echo "results in $RESULTS"
