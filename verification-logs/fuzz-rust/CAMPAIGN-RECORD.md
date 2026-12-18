# ECyc-L1 Rust fuzz campaign record — 2026-12-11

cargo-fuzz 0.15 (libFuzzer) · nightly rustc 1.102 · debug-assertions +
overflow checks on (cargo-fuzz default) · corpora committed under
`rust/fuzz/corpus/` · full per-target logs in this directory.

## The campaign

Five targets = every attacker-facing input surface of the Rust L1 node
(harness: `rust/fuzz/run_campaign.sh`; each target 150 s):

| target | surface | execs | exec/s | coverage (edges) | corpus |
|---|---|---:|---:|---:|---:|
| http_frame | HTTP/1.1 framing (`rpc::read_request`) | 4,643,877 | 30,754 | 278 | 607 units / 151 Kb |
| hex_parsers | unhex + BTC header + merkle + nBits | 8,775,345 | 58,114 | 281 | 85 / 6.1 Kb |
| raw_tx_varints | `parse_raw_tx` (varints; `pegin_claim` entry) | 2,570,770 | 17,024 | 304 | 142 / 47 Kb |
| tx_block_json | JSON tx/block dispatch + ECyc-SIS author verify | 571,484 | 3,784 | 2,110 | 1,149 / 1.87 Mb |
| l2_merkle | forced-exit merkle proofs | 6,894,066 | 45,656 | 940 | 1,481 / 205 Kb |
| **total** | | **23,255,542** | | | |

## Findings

### FZ-R1 — `compress_bits` zero encoding (real defect, fixed)

`hex_parsers` crashed on bits `0x01000000` (exp 1, mant 0 → target
zero): `compress_bits(0)` returned `0x010100` — exponent ZERO — which
`decompress_bits` itself rejects (exp=0 guard). The encoder did not
round-trip through its own decoder. Consensus impact: none today
(retarget targets are clamped to ≥ pow limit, so zero is never
encoded), but the encoding is now canonical (`0x0100_0000`).
Regression: `spv::tests::compress_zero_round_trips_through_decompress`;
corpus input `hex_parsers/fz-r1-regression`.

### FZ-R2 — `parse_raw_tx` witness-length add overflow (real defect, fixed — the auditors' class)

`raw_tx_varints` crashed with `attempt to add with overflow` at
`spv.rs` `take`: the bounds check `*i + n > raw.len()` overflowed when
the segwit witness section declared an item length of u64-max (cast to
usize). Under overflow checks: panic. On release builds: the wrapped
sum can be ≤ `raw.len()`, defeating the check and reaching a slice
panic. **Attacker-reachable**: any tx submitter via `pegin_claim`'s
`tx_hex` on every validator — precisely the "varints" surface the
third-party auditors named. Fixed with the overflow-free subtraction
form (`*i > raw.len() || n > raw.len() - *i`). Regression:
`spv::tests::parse_raw_tx_rejects_overflowing_witness_length`
(the exact fuzzer bytes); corpus input `raw_tx_varints/fz-r2-regression`.

### Harness lesson (not a product defect)

The initial nBits property asserted `decompress (compress t) = t` —
FALSE: Bitcoin's compact form is intentionally lossy when mantissa bit
23 is set (Core's `GetCompact` semantics, which `compress_bits`
matches exactly). The asserted property is now canonicalization
idempotence (canonicalize once == canonicalize twice). Bitcoin Core
accepts the same lossiness — consensus needs determinism, not
invertibility.

## Verdict

Post-fix campaign: **all five targets clean, 23.26M executions, zero
crash artifacts**. The two defects found and fixed are the first
Rust-side memory/panic-safety findings of the project — both now
carry regression tests and committed corpus inputs. Recommended
before mainnet: run `run_campaign.sh` in CI (hours per target, not
minutes) and add the gateway/bridge HTTP surfaces (python ops
tooling).
