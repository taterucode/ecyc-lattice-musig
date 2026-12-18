# Fuzzing the btc-port (AFL++ campaign — run of record 2026-12-11)

## What is fuzzed

The REAL shipped code path of `ecyc_sis_verify`, end to end:
testcase bytes → tmpfs transcript file → the `verify` subcommand →
file read → the hand-rolled JSON parser → transcript decode → full
ECyc-SIS same-ring verification (NTT, challenge fold, chamber check).
No stubs, no logic copies. `harness_verify.cpp` renames the shipped
`main` (`-Dmain=ecyc_sis_main`) and calls it — the fuzzer's input file
IS the transcript file the CLI would read.

Instrumentation: **AFL++ 4.31c** built from source with gcc-14
(afl-gcc-fast, gcc-plugin mode) + **ASan + UBSan**
(`-fno-sanitize-recover`). Coverage-guided (`afl-fuzz -i corpus -o out
-m none -t 3000+`).

## Run of record

| Run | Execs | Corpus | Edges | Crashes | Note |
|---|---|---|---|---|---|
| 20261211T153439Z (pre-fix, 240 s) | 56,843 | 126 | 644 | **15 (all SIGABRT)** | found the parser assert class in 6.6 s |
| 20261211T154026Z (post-fix, 300 s) | 67,458 | 213 | 710 | **0** | same seeds + the 15 crash regressions |
| both | 124,301 execs total | — | — | — | 0 hangs |

Full stats: `verification-logs/afl-campaign-*.md`; raw artifacts in
`fuzz/out/`, triage texts in `fuzz/findings/`.

## What the campaign found (and what was fixed)

**15 SIGABRTs, one root cause class:** the hand-rolled JSON parser
used `assert(*p == '}')` / `assert(*p == ':')` / `assert(*p == ']')`
/ `assert(*p == '"')` as INPUT VALIDATION — any malformed or truncated
transcript aborted the whole verifier process. Attack surface: the
differential-duel pipeline feeds transcripts through this binary; a
crafted transcript = remote-ish DoS on the oracle/duel process.

**Fixes in `src/ecyc_sis.cpp`** (all covered by re-run + KATs):

1. The parser now carries `const char* end`; every dereference and
   advance is bounds-checked. Malformed input throws `ParseError`
   → `load_transcript` returns false → clean exit 2. No aborts.
2. Recursion depth capped at 100 (a `[[[[…` testcase would otherwise
   exhaust the stack — prevented before the fuzzer had to find it).
3. `\\uXXXX` escapes validated (`sscanf` return checked, bounds before
   `p += 6`); bare `\\X` escapes handled within bounds.
4. Double→int64/uint32 casts range-checked in `get_i64` and the
   `sign_us` / `sign_tries` loads (UBSan-visible float-cast-overflow
   class — fixed proactively; out-of-range numbers like `1e999` now
   parse-fail instead of being UB).

**Behavior preserved (the KAT record):** after the fix, `make check`
selftest passes (Barrett/NTT/schoolbook), `v3_r1.json`,
`v3_r1_recovered.json`, `v3_live_deploy.json` verify **ACCEPT**,
`v3_r1_tampered.json` verifies **REJECT**, the v2-era wrong-shape
transcripts fail parsing cleanly (exit 2), and all 15 crash inputs run
through the fixed release binary with clean exits (0/1/2), no
aborts, no sanitizer reports.

## Corpus policy

* `fuzz/corpus/` — the seed set: the real v3 live transcripts, the
  tampered siblings, the v2-era wrong-shape transcripts (graceful
  parse-fail negatives), and the 15 minimized crash regressions from
  the first campaign. 26 files, all committed.
* New campaigns start from this corpus, so every past crash is
  re-tested on every run by construction.

## How to re-run

    bash fuzz/run_campaign.sh <seconds>

Requires: AFL++ built at `/tmp/AFLplusplus-4.31c` (or pass `AFL=…`),
`afl-gcc-fast` (gcc-plugin mode; on hosts without
`gcc-plugin-dev`, `apt-get download gcc-14-plugin-dev && dpkg -x …`
— the script's header documents the no-sudo path used here), and a
gcc wrapper if the plugin headers are not in the default search path.
Notes baked into the script: this VM's `afl-cc` link-side wrapper
hangs, so each TU is compiled with `afl-gcc-fast` and linked with
plain `g++` + the AFL runtime object — same instrumentation, no
wrapper.

## Honest scope statement

This campaign covers the C++ btc-port CLI path (the duel-oracle
verifier — the component that processes externally-supplied
transcript bytes). The Rust node's RPC JSON surface remains covered
by `tests/fuzz_parsers.rs` (10 in-process property/fuzz tests, seeded
random, never-panic invariants) — a libFuzzer/AFL campaign against
the Rust node itself needs the nightly toolchain + `cargo fuzz`
and is the documented next step; the parser hardening lessons from
this C++ campaign (no assert-as-validation, bounds-checked UTF-8,
depth caps, checked numeric casts) have been checked against the
Rust side: serde_json (the Rust parser) is a maintained third-party
parser with none of these hand-rolled failure classes.
