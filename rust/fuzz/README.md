# ecyc-l1 fuzz harness (cargo-fuzz / libFuzzer)

The Rust node's five attacker-facing input surfaces, fuzzed with the
real parsers (coverage-guided, nightly toolchain, debug-assertions +
overflow checks on by cargo-fuzz default):

| target | surface | entry point |
|---|---|---|
| `http_frame` | HTTP/1.1 request framing — every RPC connection | `rpc::read_request` (extracted verbatim from the socket path) |
| `hex_parsers` | hex decode + 80-byte BTC headers + merkle proofs + nBits (BIP-94 DAA) | `sha256d::unhex`, `spv::{parse_header, merkle_root_from_proof, decompress_bits, compress_bits}` |
| `raw_tx_varints` | Bitcoin varints + raw transaction parsing (the `pegin_claim` entry) | `spv::parse_raw_tx` |
| `tx_block_json` | the submit path's JSON dispatch + txid + author verification | `Tx::from_value`, `SigJson::from_value`, `Block` serde, `Verifier` |
| `l2_merkle` | forced-exit proofs | `merkle::{proof_from_body, l2_root_from_proof}` |

## Run

    source ../../scripts/rust-env.sh   # or: PATH=…/cargo/bin, CARGO_HOME=… (a fresh cargo home — see repo notes)
    bash run_campaign.sh <seconds-per-target>   # default 90

Corpora live in `corpus/<target>/` (committed — includes the
regression inputs below). Crash artifacts land in `artifacts/`.

## Findings (2026-12-11 campaign)

* **FZ-R1** (`hex_parsers`): `compress_bits(0)` returned `0x010100`
  (exponent zero), which `decompress_bits` itself rejects. Consensus
  never encodes zero today (retarget targets are clamped ≥ pow
  limit) — fixed to the canonical `0x0100_0000`; regression:
  `spv::tests::compress_zero_round_trips_through_decompress`;
  corpus input `corpus/hex_parsers/fz-r1-regression`.
* **FZ-R2** (`raw_tx_varints`): `parse_raw_tx`'s `take` bounds check
  `*i + n > raw.len()` OVERFLOWED on a crafted segwit witness varint
  (item length u64-max as usize) — a reachable panic from
  `pegin_claim`'s attacker-supplied `tx_hex` on every validator
  (panic under overflow checks; on release the wrap could defeat the
  check and reach a slice panic). Fixed with the subtraction form;
  regression: `spv::tests::parse_raw_tx_rejects_overflowing_witness_length`;
  corpus input `corpus/raw_tx_varints/fz-r2-regression`.
* **Harness lesson**: `decompress (compress t) = t` is FALSE for
  Bitcoin's compact form (it is intentionally lossy when mantissa
  bit 23 is set — Core's `GetCompact` semantics, which `compress_bits`
  matches). The asserted property is canonicalization idempotence.

Post-fix campaigns run clean; full stats are logged to
`verification-logs/fuzz-rust/<target>.log`.
