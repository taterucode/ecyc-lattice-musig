#!/usr/bin/env bash
# Run the five cargo-fuzz campaigns (libFuzzer, nightly, ASan,
# debug-assertions + overflow checks on by cargo-fuzz default).
# Usage: bash run_campaign.sh <seconds_per_target>
set -u
source /home/z/my-project/scripts/rust-env.sh
cd "$(dirname "$0")"
T="${1:-90}"
LOGDIR=../../verification-logs/fuzz-rust
mkdir -p "$LOGDIR"

for t in http_frame hex_parsers raw_tx_varints tx_block_json l2_merkle; do
  echo "=== target: $t (${T}s) ==="
  cargo +nightly fuzz run "$t" "corpus/$t" -- \
    -max_total_time="$T" -timeout=5 -rss_limit_mb=4096 -print_final_stats=1 \
    2>&1 | tee "$LOGDIR/${t}.log" | tail -4
  if ls artifacts/"$t"/crash-* >/dev/null 2>&1; then
    echo "!!! CRASHES FOUND in $t"
    ls artifacts/"$t"/crash-*
    exit 2
  fi
done
echo "ALL TARGETS CLEAN"
