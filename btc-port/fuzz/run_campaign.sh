#!/bin/bash
# ECyc-SIS btc-port — real AFL++ campaign driver (no sudo required).
#
# Toolchain notes (why the build looks the way it does):
#   * afl-cc's link-side wrapper hangs on this VM, so each TU is
#     compiled with afl-gcc-fast (gcc-plugin instrumentation) and the
#     final link is done with plain g++ + the AFL runtime object.
#   * ASan/UBSan are passed directly (-fsanitize=address,undefined,
#     -fno-sanitize-recover) — the AFL_USE_ASAN conftest is bypassed;
#     afl-fuzz runs with -m none (ASan shadow reservation).
#
#   fuzz/run_campaign.sh <seconds>       # build + run + report
#
# Outputs: fuzz/out/<TS>/ (AFL artifacts), fuzz/findings/ (triaged
# crashes + stats), verification-logs/afl-campaign-<TS>.md (report).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PORT="$(cd "$HERE/.." && pwd)"
AFL="${AFL:-/tmp/AFLplusplus-4.31c}"
SECONDS_BUDGET="${1:-150}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="$HERE/out/$TS"

echo "[campaign] compiling TUs with afl-gcc-fast + ASan + UBSan"
cd "$PORT"
export AFL_QUIET=1 AFL_PATH="$AFL" AFL_CC=/tmp/bin/mygcc
FLAGS=(-x c++ -O1 -g -std=c++17 -I. -fsanitize=address,undefined -fno-sanitize-recover=all -Dmain=ecyc_sis_main)
"$AFL/afl-gcc-fast" "${FLAGS[@]}" -c src/ecyc_sis.cpp -o /tmp/ecyc_sis_fu.o
"$AFL/afl-gcc-fast" -x c++ -O1 -g -std=c++17 -I. -fsanitize=address,undefined -fno-sanitize-recover=all -c fuzz/harness_verify.cpp -o /tmp/harness_fu.o
# blake3 objects are hash primitives (self-tested, KAT'd); the shipped
# Makefile's plain -O2 objects are reused unmodified.
g++ -fsanitize=address,undefined -fno-sanitize-recover=all /tmp/ecyc_sis_fu.o /tmp/harness_fu.o \
    blake3.o blake3_dispatch.o blake3_portable.o blake3_sse2.o blake3_sse41.o blake3_avx2.o blake3_avx512.o \
    "$AFL/afl-compiler-rt.o" -o fuzz/harness_verify
echo "[campaign] harness built: fuzz/harness_verify (afl-instrumented + ASan + UBSan)"

echo "[campaign] afl-fuzz for ${SECONDS_BUDGET}s"
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=0
export AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_AFFINITY=1 AFL_FAST_CAL=1
mkdir -p "$RUN_DIR"
timeout --signal=INT "${SECONDS_BUDGET}s" "$AFL/afl-fuzz" -i "$HERE/corpus" -o "$RUN_DIR" \
    -m none -t 3000+ -- "$PORT/fuzz/harness_verify" @@ > "$HERE/out/console-$TS.log" 2>&1 || true
sleep 2

echo "[campaign] triaging crashes"
mkdir -p "$HERE/findings"
nc=0
shopt -s nullglob
for c in "$RUN_DIR"/default/crashes/id:*; do
  nc=$((nc+1))
  base="$HERE/findings/crash-$(basename "$c" | tr ':' '-')"
  cp "$c" "$base"
  { echo "=== crash file: $base ($(stat -c%s "$c") bytes)"; echo "--- repro (ASan/UBSan):";
    ASAN_OPTIONS=detect_leaks=0 "$PORT/fuzz/harness_verify" "$c" 2>&1 | head -25;
    echo "--- first bytes:"; head -c 160 "$c" | od -c | head -6; } > "$base.txt"
done
shopt -u nullglob

stats="$RUN_DIR/default/fuzzer_stats"
report="$PORT/../verification-logs/afl-campaign-$TS.md"
{
  echo "# AFL++ campaign $TS"
  echo ""
  echo "harness: btc-port fuzz/harness_verify (afl-gcc-fast gcc-plugin + ASan + UBSan, -m none -t 3000+)"
  echo "seeds: $(ls "$HERE/corpus" | wc -l) (v3 live transcripts + tampered + v2-era wrong-shape parser negatives)"
  echo ""
  grep -E "execs_done|execs_per_sec|paths_total|saved_crashes|saved_hangs|edges_found|cycles_done|corpus_count|unique_crashes" "$stats" 2>/dev/null || echo "(no fuzzer_stats — see console log)"
  echo ""
  echo "triaged crash files: $nc (details in fuzz/findings/)"
} | tee "$report"
echo "[campaign] done. report: $report"
