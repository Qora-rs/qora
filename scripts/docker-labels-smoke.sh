#!/usr/bin/env bash
# Docker-label discovery smoke test.
#
# Starts a backend, a labeled container, an invalidly-labeled container and the
# qora with Docker discovery enabled. Verifies:
#   * the labeled container becomes a route and serves traffic;
#   * the invalid container is skipped while Qora continues serving;
#   * removing the container removes the route after the poll interval.
#
# Requires: docker (unix socket), cargo build --release.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="$ROOT/target/release"
HTTP_PORT=${HTTP_PORT:-18080}
BACKEND_PORT=${BACKEND_PORT:-19000}
CONFIG=$(mktemp)
BACKEND_PID=""
QORA_PID=""
GOOD="qora-label-smoke-ok"
BAD="qora-label-smoke-bad"
FAIL=0

cleanup() {
  set +e
  [ -n "$QORA_PID" ] && kill -9 "$QORA_PID" 2>/dev/null
  [ -n "$BACKEND_PID" ] && kill -9 "$BACKEND_PID" 2>/dev/null
  docker rm -f "$GOOD" "$BAD" >/dev/null 2>&1
  rm -f "$CONFIG"
}
trap cleanup EXIT

wait_status() {
  # wait_status <url> <host> <expected> <seconds>
  local url=$1 host=$2 expected=$3 seconds=$4
  for _ in $(seq 1 $((seconds * 10))); do
    local code
    code=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: $host" "$url" || true)
    if [ "$code" = "$expected" ]; then return 0; fi
    sleep 0.1
  done
  echo "expected HTTP $expected from $url (Host: $host), last=$code" >&2
  return 1
}

cat >"$CONFIG" <<YAML
listeners:
  http: ["127.0.0.1:$HTTP_PORT"]
tls:
  self_signed:
    enabled: false
docker:
  enabled: true
  socket: /var/run/docker.sock
  poll_interval_ms: 300
runtime:
  forwarded: false
log:
  access_log: false
  errors: true
routes: []
YAML

"$BIN/bench-backend" "127.0.0.1:$BACKEND_PORT" 64 >/dev/null 2>&1 &
BACKEND_PID=$!

docker rm -f "$GOOD" "$BAD" >/dev/null 2>&1 || true
docker run -d --name "$GOOD" \
  --label qora.enable=true \
  --label qora.host=label.test \
  --label qora.upstream="http://127.0.0.1:$BACKEND_PORT" \
  alpine:3.22 sleep 300 >/dev/null
docker run -d --name "$BAD" \
  --label qora.enable=true \
  --label qora.host=bad.test \
  --label qora.port=not-a-port \
  alpine:3.22 sleep 300 >/dev/null

RUST_LOG=warn "$BIN/qora" --config "$CONFIG" >/tmp/qora-docker-smoke.log 2>&1 &
QORA_PID=$!

wait_status "http://127.0.0.1:$HTTP_PORT/" label.test 200 10 ||
  { echo "FAIL: labeled route did not appear" >&2; FAIL=1; }
wait_status "http://127.0.0.1:$HTTP_PORT/" bad.test 404 2 ||
  { echo "FAIL: invalid container should not create a route" >&2; FAIL=1; }

docker rm -f "$GOOD" >/dev/null
wait_status "http://127.0.0.1:$HTTP_PORT/" label.test 404 10 ||
  { echo "FAIL: route was not removed with the container" >&2; FAIL=1; }

if [ "$FAIL" -ne 0 ]; then
  echo "--- qora log" >&2
  cat /tmp/qora-docker-smoke.log >&2
  exit 1
fi
echo "docker label discovery: ok"
