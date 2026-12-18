# ECyc-L1 + LatticeMuSig fuzz campaign record — R6 (2026-12-15)

cargo-fuzz 0.13.2 (libFuzzer) · nightly rustc 1.102.0-nightly
(995a63205 2026-12-14) · debug-assertions + overflow checks on
(cargo-fuzz default) · corpora under `rust/fuzz/corpus/` + the L2
harness `scripts/fuzz_l2_options.py`.

## Targets (6 libFuzzer + 1 Python)

| target | surface | execs | cov (edges) | verdict |
|---|---|---:|---:|---|
| musig_verify (NEW R6) | lattice-musig v5.2: verify / subset_pk_from_bitmap / pop_verify / masks_from_seed / hd_derive consistency | 1,387 + crash-replay | 586 | CLEAN |
| http_frame | RPC HTTP/1.1 framing | 4,833 | 278 | CLEAN |
| hex_parsers | unhex + BTC header + merkle + nBits | 5,256,222 | 281 | CLEAN |
| raw_tx_varints | parse_raw_tx (pegin entry) | 1,172,568 | 304 | CLEAN |
| tx_block_json | JSON tx/block + ECyc-SIS author verify | 196,457 | 2,148 | CLEAN |
| l2_merkle | forced-exit merkle proofs | 1,834,350 | 945 | CLEAN |
| fuzz_l2_options.py (NEW R6) | Options L2 engine: 300 runs x 200 random/malformed ops, invariants I1-I4 after every op | 60,000 attempted | I1 supply-tracking, I2 vault cap, I3 non-negativity, I4 TWAP sanity | CLEAN |

## Real defects found by the R6 fuzzing (all fixed + regression-tested)

1. **L2 malformed-op crashes**: `int(None)` TypeError, missing-key
   KeyError on `to`/`series`/`samples` — a sequencer crash class on
   attacker-controlled RPC JSON. Fixed: central type-validation at
   `apply_op` entry (`l1ops/ecyc_l2d.py`); all failures raise
   ValueError (the designed rejection path). Negative amounts were
   also ACCEPTED across deposit/transfer/withdraw/spot/vault ops —
   now rejected at entry.
2. **L2 spot market minted unbacked supply** (`total_supply` counted
   spot 1:1 while `spot_buy` charged index-priced sats — the fuzzer's
   I1 supply-tracking caught it at seed 0). Fixed: vault-mediated spot
   (`vault_spot_seed` operator op for peg-in mirroring; buys draw from
   vault inventory, sales return to it) — supply conserves exactly.
3. **MM vault insolvency**: the vault shorted options bounded only by
   gamma_cap (count) and premium-cash, not by STRESS LIABILITY — a
   deep-ITM short call paid out 1.67x its premium and drove vault
   cash to −46,616,663 sats. Fixed: `_stress_payout_per` /
   `_vault_stress_payout` caps every fill so the SPAN-grid worst-case
   payout across ALL vault shorts ≤ vault cash (self-test updated:
   at twap 100k / K 105k the vault shorts at most 1 contract per
   14.3M sats of stress coverage).
4. **Non-atomic expiry settlement**: the settle loop applied legs
   account-by-account and RAISED mid-way on an uncovered short,
   leaving a half-settled state. Fixed: compute all payoff deltas,
   verify coverability, then apply atomically (abort = no legs).
5. **Zero/negative index ticks accepted**: `commit_index` allowed
   tick=0 (all priced ops become free). Fixed: positive-tick guard.

## Harness defects (fixed in-harness, no product impact)

- `musig_verify` initial build: key-image slice stretched 6144 B but
  indexed to 24576 B → range panic; fixed allocation. Keygen in-loop
  was too slow (exec/s 8 → timeout at 5 s): replaced with direct
  mask-derived images (keygen is not part of the verify surface).
