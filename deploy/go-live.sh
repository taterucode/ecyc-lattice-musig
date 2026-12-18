#!/usr/bin/env bash
# ECyc-SIS one-command native go-live.
#
#   deploy/go-live.sh [--keep] [--skip-cycle] [PORT]
#
#     --keep        leave the node running after the smoke test
#     --skip-cycle  skip the CPU-heavy /v1/cycle/prove -> /v1/cycle/verify
#                   round trip (seconds of real rejection sampling)
#
# Does: preflight checks -> release build -> launch -> wait for health ->
# live API smoke test (all routes) -> clean shutdown (unless --keep).
# Exit code 0 only if every step passed. Log: verification-logs/go-live.log
# (relative to the repo root) and stdout.
set -u

KEEP=0
SKIP_CYCLE=0
PORT="${ECYC_PORT:-8080}"
while [ $# -gt 0 ]; do
  case "$1" in
    --keep)       KEEP=1 ;;
    --skip-cycle) SKIP_CYCLE=1 ;;
    [0-9]*)       PORT="$1" ;;
    *) echo "usage: $0 [--keep] [--skip-cycle] [PORT]"; exit 2 ;;
  esac
  shift
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOGDIR="$ROOT/verification-logs"
LOG="$LOGDIR/go-live.log"
mkdir -p "$LOGDIR"
: > "$LOG"

say() { printf '%s\n' "$*"; }
log() { printf '%s\n' "$*" >> "$LOG"; }
both() { say "$*"; log "$*"; }
die() { both "FAIL: $*"; exit 1; }

cd "$ROOT"

# ------------------------------------------------------------- preflight
both "== ECyc-SIS go-live: preflight =="
both "repo root : $ROOT"
both "port      : $PORT"
both "started   : $(date -u +%Y-%m-%dT%H:%M:%SZ)"

command -v cargo >/dev/null 2>&1 || die "cargo not found (install a Rust toolchain)"
command -v curl   >/dev/null 2>&1 || die "curl not found"
RUSTC_V="$(rustc --version 2>/dev/null || cargo --version)" || true
both "toolchain : $RUSTC_V"
if [ -d "rust" ]; then :; else die "rust/ workspace not found under $ROOT"; fi

if curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$PORT/health"; then
  die "something is already listening on port $PORT"
fi

# ---------------------------------------------------------------- build
both "== building release node (cargo build --release -p ecyc-node) =="
( cd rust && cargo build --release -p ecyc-node ) >> "$LOG" 2>&1 \
  || die "release build failed (see $LOG)"
BIN="rust/target/release/ecyc-node"
[ -x "$BIN" ] || die "binary not found at $BIN"
both "binary    : $BIN ($(du -h "$BIN" | cut -f1))"

# --------------------------------------------------------------- launch
both "== launching node on port $PORT =="
ECYC_PORT="$PORT" ECYC_WEB_DIR="$ROOT/deploy/web-demo" "$BIN" >> "$LOG" 2>&1 &
NODE_PID=$!
cleanup() {
  if [ "$KEEP" -eq 1 ]; then
    both "node left running (pid $NODE_PID) at http://localhost:$PORT"
  else
    kill "$NODE_PID" 2>/dev/null
    wait "$NODE_PID" 2>/dev/null
    both "node stopped (pid $NODE_PID)"
  fi
}
trap cleanup EXIT INT TERM

# wait for health: probe with the binary's own --healthcheck mode
for i in $(seq 1 60); do
  if ECYC_PORT="$PORT" "$BIN" --healthcheck; then break; fi
  if ! kill -0 "$NODE_PID" 2>/dev/null; then die "node exited during startup"; fi
  sleep 0.5
done
ECYC_PORT="$PORT" "$BIN" --healthcheck || die "node did not become healthy within 30 s"
both "healthy   : GET /health -> 200 (after ~$((i/2)) s)"

# ----------------------------------------------------------- smoke tests
BASE="http://127.0.0.1:$PORT"
pass=0; fail=0
check() { # name, expected, actual
  if [ "$2" = "$3" ]; then pass=$((pass+1)); both "  ok    $1 ($3)"
  else fail=$((fail+1)); both "  FAIL  $1 (expected $2, got $3)"; fi
}

both "== smoke test: routes =="
H="$(curl -s -o /tmp/ecyc_health.json -w '%{http_code}' "$BASE/health")"
check "GET /health" 200 "$H"
grep -q '"status":"ok"' /tmp/ecyc_health.json \
  && { pass=$((pass+1)); both "  ok    /health status ok"; } \
  || { fail=$((fail+1)); both "  FAIL  /health body"; }
grep -q '"q1":2146959361' /tmp/ecyc_health.json \
  && { pass=$((pass+1)); both "  ok    /health locked q1"; } \
  || { fail=$((fail+1)); both "  FAIL  /health locked q1"; }

check "GET / (demo page)" 200 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/")"
check "GET /metrics" 200 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/metrics")"
if [ -f deploy/web-demo/pkg/ecyc_wasm.js ]; then
  check "GET /pkg/ecyc_wasm.js (gate 4 WASM)" 200 \
    "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/pkg/ecyc_wasm.js")"
else
  both "  skip  /pkg/* (wasm package not built)"
fi

both "== smoke test: obfuscator =="
OBF_ID="$(curl -s -X POST "$BASE/v1/obf/compile" \
  -H 'content-type: application/json' \
  -d '{"gate_thresholds":[10,10,10],"top_threshold":2}' \
  | sed -n 's/.*"policy_id":"\([^"]*\)".*/\1/p')"
[ -n "$OBF_ID" ] && { pass=$((pass+1)); both "  ok    /v1/obf/compile ($OBF_ID)"; } \
  || { fail=$((fail+1)); both "  FAIL  /v1/obf/compile"; }
INPUT="$(python3 -c 'print("["+",".join(["1"]*256)+"]")')"
E="$(curl -s -X POST "$BASE/v1/obf/eval" -H 'content-type: application/json' \
  -d "{\"policy_id\":\"$OBF_ID\",\"input\":$INPUT}")"
  echo "$E" | grep -q '"verify_us"' \
    && { pass=$((pass+1)); both "  ok    /v1/obf/eval ($(echo "$E" | sed -n 's/.*"fired_count":\([0-9]*\).*/fired \1\/3 gates/p'))"; } \
    || { fail=$((fail+1)); both "  FAIL  /v1/obf/eval"; }

if [ "$SKIP_CYCLE" -eq 1 ]; then
  both "== skip: cycle round trip (--skip-cycle) =="
else
  both "== smoke test: separate prove -> verify endpoints (real rejection sampling) =="
  T0=$(date +%s)
  PROVE="$(curl -s -X POST "$BASE/v1/cycle/prove" -H 'content-type: application/json' \
    -d '{"context":"go-live smoke","ring":1}')" \
    || die "prove request failed"
  echo "$PROVE" | grep -q '"ok":true' \
    && { pass=$((pass+1)); both "  ok    /v1/cycle/prove (ring 1, $(echo "$PROVE" | sed -n 's/.*"sign_tries":\([0-9]*\).*/\1 tries/p'))"; } \
    || { fail=$((fail+1)); both "  FAIL  /v1/cycle/prove"; }
  VERIFY="$(echo "$PROVE" | curl -s -X POST "$BASE/v1/cycle/verify" \
    -H 'content-type: application/json' -d @-)"
  echo "$VERIFY" | grep -q '"ok":true' \
    && { pass=$((pass+1)); both "  ok    /v1/cycle/verify (same-ring + CRT companion)"; } \
    || { fail=$((fail+1)); both "  FAIL  /v1/cycle/verify"; }
  # tampered transcript must be rejected with 400 (out-of-box z)
  BAD="$(echo "$PROVE" | python3 -c 'import json,sys; d=json.load(sys.stdin); d["z"][0][0]=40000; print(json.dumps(d))')"
  check "tampered z -> 400" 400 "$(echo "$BAD" | curl -s -o /dev/null -w '%{http_code}' \
    -X POST "$BASE/v1/cycle/verify" -H 'content-type: application/json' -d @-)"
  both "  cycle round trip wall time: $(( $(date +%s) - T0 )) s"
fi

both "== result: $pass passed, $fail failed =="
both "finished  : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
[ "$fail" -eq 0 ] || exit 1
exit 0
