#!/usr/bin/env bash
# Build a profile-guided-optimized qora.
#
# Trains on the same HTTP/1.1, HTTP/2 and HTTP/3 paths used by bench/bench.sh,
# then installs the optimized binary as target/release/qora.
#
# Requires: rustc's LLVM tools (llvm-profdata), ports 8080/8443/9000 free.
# The resulting binary is tuned for the build machine (-C target-cpu=native).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

if ! command -v llvm-profdata >/dev/null; then
  echo "llvm-profdata not found (install LLVM tools)" >&2
  exit 1
fi

PROF_DIR="$ROOT/target/pgo-data"
INST_TARGET="$ROOT/target/pgo-instrument"
PGO_TARGET="$ROOT/target/pgo"
BACKEND_PID=""
QORA_PID=""

cleanup() {
  set +e
  [ -n "$QORA_PID" ] && kill -9 "$QORA_PID" 2>/dev/null || true
  [ -n "$BACKEND_PID" ] && kill -9 "$BACKEND_PID" 2>/dev/null || true
}
trap cleanup EXIT

rm -rf "$PROF_DIR" "$INST_TARGET" "$PGO_TARGET"
mkdir -p "$PROF_DIR"

echo "== instrumented build =="
CARGO_TARGET_DIR="$INST_TARGET" \
  RUSTFLAGS="-C profile-generate=$PROF_DIR -C target-cpu=native" \
  cargo build --release -p qora-server --bin qora
cargo build --release -p qora-backend -p qora-bench

echo "== training =="
"$ROOT/target/release/bench-backend" 127.0.0.1:9000 128 >/dev/null 2>&1 &
BACKEND_PID=$!
LLVM_PROFILE_FILE="$PROF_DIR/qora-%p.profraw" \
  "$INST_TARGET/release/qora" --config "$ROOT/bench/qora.yaml" \
  >"$PROF_DIR/train.log" 2>&1 &
QORA_PID=$!
for _ in $(seq 1 100); do
  if curl -sf -o /dev/null http://127.0.0.1:8080/; then break; fi
  sleep 0.1
done

oha -z 10s -c 128 --no-tui http://127.0.0.1:8080/ >/dev/null
oha -z 10s -c 128 -p 1 --http-version 2 --insecure --no-tui https://127.0.0.1:8443/ >/dev/null
"$ROOT/target/release/h3load" --connect 127.0.0.1:8443 -n 200000 -c 128 -C 16 \
  https://127.0.0.1:8443/ >/dev/null

# SIGTERM lets the LLVM profile runtime flush; do not SIGKILL here.
kill -TERM "$QORA_PID" 2>/dev/null || true
for _ in $(seq 1 100); do
  kill -0 "$QORA_PID" 2>/dev/null || break
  sleep 0.1
done
QORA_PID=""
kill -9 "$BACKEND_PID" 2>/dev/null || true
BACKEND_PID=""

if ! compgen -G "$PROF_DIR/*.profraw" >/dev/null; then
  echo "no profile data was written" >&2
  exit 1
fi

echo "== merging profiles =="
llvm-profdata merge -o "$PROF_DIR/merged.profdata" "$PROF_DIR"/*.profraw

echo "== PGO build =="
CARGO_TARGET_DIR="$PGO_TARGET" \
  RUSTFLAGS="-C profile-use=$PROF_DIR/merged.profdata -C target-cpu=native" \
  cargo build --release -p qora-server --bin qora

cp "$PGO_TARGET/release/qora" "$ROOT/target/release/qora"
echo "installed target/release/qora (PGO)"
