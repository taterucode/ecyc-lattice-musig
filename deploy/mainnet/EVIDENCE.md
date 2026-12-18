# Mainnet bundle evidence — gate record

Generated: 20261217 (R8 closure pass; bundle gated on all-green acceptance)

This refresh supersedes the 20261216 bundle: the binaries are the exact
builds that passed every R8 gate below, including the view-change
((height, round) timeouts, timeout_qc, per-view signature locks), the
hardened seal_context (fuzz-found panic fixed: malformed block-hash
strings now fail signature verification instead of panicking), and the
Bitcoin layer-0 Taproot/MuSig2 surface.

- Single-run unified acceptance: **106/106 checks passed** at
  20261218T111731Z (phases a,v,b,c,d,e,f,h,g in ONE continuous
  execution, log: `ACCEPTANCE_106_FINAL.log`, summary:
  `verification-logs/l1l2-acceptance-20261218T111731Z.md`). The chain's
  genesis was pinned to the live testnet4 tip at boot (zero anchor
  lag); Phase B verified the anchor following the REAL chain
  (tip 167035 -> 167036), Phase V the live kill-the-proposer
  view-change, Phase H the 2-of-3 peg-out authority bound to real
  witness-verified Taproot payout txids, Phase G safe mode, and the
  PawFund/Options scenario book.
- Release test suite: `cargo test --workspace --release` — 97 passed,
  0 failed (view_change 6/6 included).
- PoA oracle (independent full-chain audit + R1-R19 mutation matrix,
  re-run against the 106/106 chain): **VERDICT: PASS**
  (`verification-logs/poa-oracle-20261218T113338Z.md`) — 804
  block-verdicts recomputed independently over the final chain,
  4/4 replicas ALL RULES HOLD, cross-replica tip agreement at the
  common height, 20/20 single-rule mutants rejected with the correct
  rule id, tampered-disk replay refused to boot.
- Standalone regressions: attack battery 15/15; SPAN masking 13/13;
  btctap core KATs (BIP-340 19/19+8/8, BIP-341 7/7 spk/tweak/bech32m +
  7/7 sighash + 7/7 witnesses, BIP-327 all vector families) PASS;
  btctap e2e 18/18; oracle view-change self-check 15/15.
- Fuzz campaign (libFuzzer, debug assertions + overflow checks, 9
  targets, 120 s each): hex_parsers 39,152,132 runs; http_frame
  29,070,040; tx_block_json 14,621,269; span_engine 13,789,476;
  raw_tx_varints 11,984,501; l2_merkle 10,081,536; timeout_qc
  7,322,128; musig_verify 1,466 (full lattice verification per exec);
  taproot_wire — re-run after the fuzz-found seal_context panic fix.
  **0 crashes, 0 panics across all targets post-fix.** One real defect
  found and fixed: `seal_context` panicked on malformed block-hash hex
  (out-of-range slice); it is now total and the malformed block fails
  signature verification downstream.
- Lean (zero-Mathlib, rebuilt this session): `lake build` exit 0, 0
  errors/warnings/sorry; verbatim `#print axioms` log records only
  [propext, Quot.sound] / [propext, Classical.choice, Quot.sound], and
  the two upgradeCheck witnesses depend on no axioms.

## The binaries

- `binaries/ecyc-l1d` — the exact daemon build that passed the full
  A-H acceptance battery on the live devnet (includes the v5.2
  genesis MuSig-key registration and the T-mode seal surface).
  sha256 recorded in MANIFEST.sha256.
- `binaries/r5_attack_driver` — the 15-attack executable red battery.
- `binaries/pawfund_seal` — the v5.2 campaign T-seal helper (derives
  the registered validator MuSig keys from seeds, seals a digest,
  verifies fail-closed).

## Launch sequence (GO_LIVE_2026-12-25_L1_RUNBOOK.md)

1. keys ceremony per deploy/ceremony/CEREMONY-NOTES.md
2. `genesis/make-genesis-live.sh` on the bootstrap host
3. validators: `binaries/ecyc-l1d --genesis genesis-live.json ...` on
   each host (systemd unit in launch/systemd/)
4. ops host: `ecyc_bridge.py`, `ecyc_l2d.py`, `ecyc_gateway.py`
5. monitoring: launch/prometheus/ + launch/grafana/

## Caveat (honest)

The daemon ships as the build that passed the gates. The daemon
SOURCE in the mirrored tree reconstructs everything except the
make-genesis MuSig-key registration block (R6 daemon source was not
mirrored; the feature is verified present in this binary via the
registered musig_pk fields in the devnet genesis it produced and the
live chain). A release rebuild from the full private tree should
re-run the A-H battery before replacing this artifact.
