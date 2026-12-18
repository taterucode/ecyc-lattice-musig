# SYSTEM_EVIDENCE — ECyc One v2 + LatticeMuSig v5.2 + Options L2 (R6 pass, 2026-12-16)

Dry factual record of the Round-6 engineering pass. Every command below
was executed in this session; logs live under
`/tmp/my-project/ecyc-one/verification-logs/` and mirrored under
`download/ecyc-one-v2/`. Where work is NOT finished, that is stated.

## Toolchains (installed fresh this session; sandbox had none)

- Lean 4.14.0 via elan (`~/.elan/bin/lake`) — commit 410fab728470, Release.
- Rust stable 1.100.1 + nightly 1.102.0-nightly (995a63205 2026-12-14)
  via rustup; cargo-fuzz 0.13.2.
- Python 3.12.16 (/home/z/.venv).

## 1. LatticeMuSig v5.2 (crate `rust/crates/lattice-musig`)

- `cargo test -p lattice-musig`: **18/18 passed** (123.26 s).
- Attack driver (15 attacks, `src/bin/r5_attack_driver.rs`): **15/15 ok**
  (`zeroed_pop, wrong_pk_pop, altered_opening, swapped_index, ge_forgery,
  dkg_norm_probe, m_mode_cap, hd_public, cross_subset, mask_range,
  coalition_subset_leak_test, suite_replay, commit_open_mismatch,
  ct_small_mul, ntt_diff`).
  Key result — `coalition_subset_leak_test`: new by-role scheme pins
  **0** honest keys from a t−1 coalition view; the legacy slot-pick
  simulation pins **0.9873** (>0.90 asserted, union model 80/81).
- `ecyc-l1`: 26/26; `ecyc-ring`: 8/8.
- Estimator `scripts/params_and_security.py` v5.2: ALL BARS PASS
  (B1 233.1 cl / 211.5 qu, −30 cushion = 203.1; B2 258.4/234.5;
  B6 quorum p_session = 1 − 1.4e−28, fixed-key 0.9941 at ν=512 — the
  ν=128 variant 0.724 printed as INSUFFICIENT, no clamps; B4 55.4/
  55.4/62.4; A1 2^−41480; B7 13,856 B; B8 bijection 0 bad).
- Constants cross-check script: 28/28 PASS.

## 2. Lean 4 verification (`lean4/ECycSIS/`, zero Mathlib)

- `lake build`: **Build completed successfully** (Lean 4.14.0).
- Code-level `sorry` count: **0** (three comment mentions only).
- `lake env lean axcheck.lean` (#print axioms): all theorems depend
  only on `[propext, Quot.sound]` or `[propext, Classical.choice,
  Quot.sound]`; `upgradeCheck_toy_rejected`,
  `upgradeCheck_shipped_accepted` depend on NO axioms.
- Constants v5.2 in the files: BETA=24, BETA_FIXED=120, NU=512.
- Axiom log: `verification-logs/lean-axioms-r6.txt`.

## 3. SPEC.md v5.2 rewrite — DONE this session

`specs/latticemusig/SPEC.md` (449 lines): header v5.2; §1.1 rewritten
BY ROLE (quorum independent ternary keys, zero DKG; fixed-key
contributory shares with pairwise zero-sum blinding; the 98.77% union
post-mortem with the executable measurement 98.73%); §1.2 symmetric
closed interval [−(box+β), +(box+β)] everywhere; §1.2a SUITE_ID
v5.2 threading + bounded HD depth; §1.3 p_session split; §1.5a NTT
constants (ψ=876,356,853, ψ^256=−1, NTT_N_INV differential catch);
§2 bars updated. Consistency audit vs live estimator/code output:
**22/22 checks**. Stale β=72/β=96/412.8/0.9613/slot-pick text purged
(retained only inside the historical post-mortem).

## 4. Gateway + acceptance Phase C rewire — DONE this session

- `ecyc_gateway.py`: swap/perp_open/perp_close/shield/unshield
  wrappers REMOVED; new surface: place_order, cancel_order,
  vault_deposit, vault_withdraw, spot_buy, spot_sell, commit_index,
  settle_expiry, margin, options_status (HTTP handlers too).
  Static check: every gw_call/l2_call method the battery uses exists.
- `ecyc_l2d.py`: `options_status` RPC + engine method added.
- `acceptance_l1l2.py` Phase C rewritten to the options surface:
  19 positive + 3 negative checks (index-commit determinism, vault
  round-trip, gamma cap, SPAN refusal, spot SPAN leg, TWAP settlement,
  reserve invariants, bogus-committee settle, overspend).

## 5. Item 6a — fuzzing — DONE, 0 crashes after fixes

- cargo-fuzz 0.13.2 + nightly installed; NEW target `musig_verify`
  (verify / subset_pk_from_bitmap / pop_verify / masks / hd_derive):
  150 s campaign DONE, cov 586 edges, no crashes.
- Original 5 targets re-run 90 s each: http_frame 4,833 execs cov 278;
  hex_parsers 5,256,222 cov 281; raw_tx_varints 1,172,568 cov 304;
  tx_block_json 196,457 cov 2,148; l2_merkle 1,834,350 cov 945 —
  all DONE clean.
- NEW Python fuzzer `scripts/fuzz_l2_options.py` over the REAL options
  engine: **300 runs × 200 ops = 60,000 random/malformed ops, CLEAN**,
  invariants I1 (supply), I2 (vault cap), I3 (non-negativity),
  I4 (TWAP) re-checked after every op.
- **4 real engine defects found by the fuzzer and fixed:**
  1. malformed op dicts crashed with TypeError/KeyError (sequencer
     crash on attacker JSON) → central type validation, ValueError only;
     negative amounts were ACCEPTED across all ops → rejected.
  2. `spot_buy` minted unbacked supply (index-priced cost vs 1:1 spot
     in total_supply) → vault-mediated spot + `vault_spot_seed`;
     `total_supply` now includes unsold vault spot (reserve-correct).
  3. MM-vault insolvency: shorts bounded by gamma count and premium
     cash, not STRESS liability — deep-ITM short drove vault cash to
     −46,616,663 sats → `_stress_payout_per`/`_vault_stress_payout`
     caps fills so SPAN-grid worst-case payout ≤ cash.
  4. expiry settlement was non-atomic (raised mid-loop on an uncovered
     short, leaving half-settled state) → compute-all-deltas-then-apply.
- Also fixed: commit_index accepted tick ≤ 0 → positive-tick guard.
- Self-test `l1ops/test_l2_options.py` updated to the corrected
  semantics: **SELF-TEST PASSED** (orderbook, SPAN, gamma vault, TWAP
  settlement, exit proofs, all exact-integer).
- Campaign record: `verification-logs/fuzz-rust/CAMPAIGN-RECORD-R6.md`.
- After all fixes: lattice-musig 18/18, ecyc-l1 26/26 re-verified green.

## 6. Item 6b — red_round_6 — DONE, RED_SCORE = 0 × 2 consecutive

`tests/red_round_6.py` (22 attacks, behavioral only):
- 15 crate attacks via the compiled v5.2 driver — all rejected.
- 5 L2 engine attacks (malformed-op crash, negative amounts, vault
  insolvency, settle atomicity, 400-op supply conservation) — all
  rejected/conserved.
- 4 chain/oracle checks against the LIVE devnet — oracle VERDICT: PASS
  (reports 20261215T235833Z / 20261216T000356Z; mutation matrix 12/12
  at the young chain age, every listed mutant rejected), malformed tx
  rejected, tip advanced under attack.
- Round 1: RED_SCORE = 0. Round 2 (minutes later): RED_SCORE = 0.
- JSON verdicts: `verification-logs/red-round-6-round{1,2}.json`.

## 7. Live devnet — bootstrapped this session

- Live testnet4 tip fetched via blockstream.info/testnet4 API:
  **h166,658, hash 0000000009863ae23fc333011ba9b1bf3450edcb9e0fd5905cb976a5cf82a9e5**
  (genesis checkpoint; outbound network verified working).
- `bootstrap_devnet.py`: genesis validators=4 quorum=3, 4 validator
  processes up (ports 19701-19704), L2 sequencer :19900 up
  (seq 0 after boot-sync), gateway :19999 up reporting the live anchor.
- PoA oracle against the fresh chain: **VERDICT: PASS** (both runs).

## 8. Item 6c — full acceptance A–H — NOT FINISHED (two attempts)

- Attempt 1 died in phase A on a cwd-relative path
  (`open("logs/val3.log")`); the battery must run from `l1ops/`.
- Attempt 2 (correct cwd): phase A progressed, then crashed with
  Connection refused on 127.0.0.1:19704 — the battery spawns its own
  val3 while the bootstrap's val3 already holds the port
  (logs/val3.log shows the double-bind). Known fix, not yet applied:
  stop the bootstrap validators (or make the battery reuse them) and
  rerun from `l1ops/`. The battery itself takes 30–60 min (settlement
  waits) and did not fit in this session after the debugging above.
- The 091416Z run on the prior chain passed 83/83, but Phase C then
  tested the OLD AMM ops; the REWRITTEN Phase C has NOT yet completed
  an end-to-end pass. Treat the L2 Phase-C battery as unverified until
  that run completes.

## 9. Mainnet bundle — NOT GENERATED (explicitly gated)

`deploy/mainnet/` generation is gated on Item 6c passing end-to-end.
Per the directive it stays unbuilt.

## 10. Paper (separate deliverable, earlier this session)

`download/latticemusig-eprint/LatticeMuSig_ePrint_9p.pdf` — 9-page
ePrint, clean compile, all figures from the live estimator/Lean runs.
Author line is a placeholder ("ECyc One Project") — swap real names
before submitting.
