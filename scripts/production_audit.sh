#!/usr/bin/env bash
# production_audit.sh — the full re-verification battery for the ECyc-SIS
# production package. Each step appends to the day's audit log:
#
#   verification-logs/production-audit-<UTC-today>.log
#
# Steps (run individually or "all"):
#   tests     cargo test --release --workspace   (33 tests expected green)
#   clippy    cargo clippy --release --workspace (static analysis)
#   estimator upstream lattice-estimator re-run (v3 + v2 instances)
#   cpp       C++ port: selftest + live-transcript verify + tamper fuzz
#   lean      lake build re-certification (v2 theorems + v3 decides)
#   go-live   full go-live smoke (build -> launch -> all routes -> stop)
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOGDIR="$ROOT/verification-logs"
LOG="$LOGDIR/production-audit-$(date -u +%Y%m%d).log"
mkdir -p "$LOGDIR"

# toolchains are self-contained in the workspace sandbox layout
export RUSTUP_HOME=/home/z/my-project/.rustup
export CARGO_HOME=/home/z/my-project/.cargo-fresh
export PATH="/home/z/my-project/.cargo-fresh/bin:$PATH"
export ELAN_HOME=/home/z/my-project/.elan
export RUST_MIN_STACK=33554432

step="${1:-all}"
say()  { printf '\n===== [%s] %s =====\n' "$(date -u +%H:%M:%SZ)" "$*" | tee -a "$LOG"; }
run()  { "$@" 2>&1 | tee -a "$LOG"; }

case "$step" in
tests|all)
  say "cargo test --release --workspace"
  (cd "$ROOT/rust" && run cargo test --release --workspace \
     | grep -E "test result|^error|FAILED" ) \
    && echo "[tests] section ok" >> "$LOG" || echo "[tests] SECTION FAILED" >> "$LOG"
  [ "$step" = tests ] && exit 0 ;;&
clippy|all)
  say "cargo clippy --release --workspace"
  if cargo clippy --version >/dev/null 2>&1; then
    (cd "$ROOT/rust" && run cargo clippy --release --workspace 2>&1 \
       | grep -cE "^warning|^error") | tail -1 | \
       awk -v s="$(date -u +%H:%M:%SZ)" '{print s" [clippy] warnings+errors: "$1}' | tee -a "$LOG"
  else
    echo "[clippy] SKIPPED — component not installed and offline install unavailable" | tee -a "$LOG"
  fi
  [ "$step" = clippy ] && exit 0 ;;&
estimator|all)
  say "upstream lattice-estimator re-run"
  if [ ! -d /tmp/lattice-estimator/.git ]; then
    echo "[estimator] cloning upstream malb/lattice-estimator..." | tee -a "$LOG"
    git clone --depth 1 https://github.com/malb/lattice-estimator \
      /tmp/lattice-estimator >> "$LOG" 2>&1 \
      || { echo "[estimator] clone FAILED (no network?)" | tee -a "$LOG"; }
  fi
  if [ -d /tmp/lattice-estimator ]; then
    (cd "$ROOT" && run python3 scripts/ecyc_estimator_audit.py) \
      > "$LOGDIR/lattice-estimator-audit-$(date -u +%Y%m%d).txt" 2>&1 || true
    grep -E "lgsa|quantum|infeasible" "$LOGDIR/lattice-estimator-audit-$(date -u +%Y%m%d).txt" \
      | tee -a "$LOG" | tail -8
  fi
  [ "$step" = estimator ] && exit 0 ;;&
cpp|all)
  say "C++ Bitcoin-Core-style port: selftest + live transcript + tamper fuzz"
  (cd "$ROOT/btc-port" && run ./ecyc_sis_verify selftest | tail -2)
  (cd "$ROOT/btc-port" && run ./ecyc_sis_verify verify v3_live_deploy.json)
  (cd "$ROOT" && run python3 scripts/tamper_fuzz.py 100 | tail -6)
  [ "$step" = cpp ] && exit 0 ;;&
lean|all)
  say "Lean 4 re-certification (lake build)"
  (cd "$ROOT/lean4" && run env PATH="/home/z/my-project/.elan/bin:$PATH" lake build \
     | tail -2)
  [ "$step" = lean ] && exit 0 ;;&
go-live|all)
  say "go-live smoke (all routes)"
  (cd "$ROOT" && run bash deploy/go-live.sh | tail -4)
  [ "$step" = go-live ] && exit 0 ;;&
*)
  echo "usage: $0 [tests|clippy|estimator|cpp|lean|go-live|all]" >&2
  echo "audit log: $LOG" >&2
  exit 2 ;;
esac

echo | tee -a "$LOG"
echo "audit log written: $LOG" | tee -a "$LOG"
