# ECyc-L1/L2 audit addendum — extending the 2026-12-10 dossier

**Date:** 2026-12-11 (Phase 2/3 build extension) · **Scope:** everything built after the original
`AUDIT_DOSSIER.md` (the L1-equivalent chain, the BTC anchor, the L2
sequencer, the gateway) **plus this session's Gate 1/2/3 work** (forced
exits, slashing, failover, the challenge ladder, proof-gated upgrades,
safe mode) · **Battery:** `l1ops/acceptance_l1l2.py`
(phases A–G) · **Log:** `verification-logs/l1l2-acceptance-*.log`

The original dossier's honesty rules apply unchanged: everything below
was executed by the author's own tooling against the running system;
an independent party must re-run the battery (one command) and review
the code. What is new in scope since:

## 1. New code, new attack surface

| Surface | Where | What kills it | Verified how |
|---|---|---|---|
| L1 tx/block forgery | `rust/crates/ecyc-l1` | the SAME certified ECyc-SIS path as everything else (`verify_same_ring` + `export_witness` + `verify_in_crt_companion`), with pk-identity binding to the genesis validator set | acceptance Phase A: tampered sigs, garbage blocks, replay, off-slot proposals rejected |
| SHA-256/Bitcoin parsing in consensus | `ecyc-l1/src/sha256d.rs`, `spv.rs` | KATs: FIPS vectors, the Bitcoin mainnet genesis header, the REAL testnet4 genesis header (hash-verified against the network's own constant), BIP-143 sighash (the doc's own P2WPKH vector), segwit txids, merkle folds vs real coinbases | in-crate tests + acceptance Phase B on live data |
| The BTC anchor | `ecyc-l1` consensus rules | only tip+1, PoW recomputed, BIP-94 DAA incl. the pow-limit compression overflow rule and the 20-minute exception, retarget from the period's first block | KATs + live rejection tests (fabricated/re-anchored headers refused) |
| L2 settlement | `l1ops/ecyc_l2d.py` + L1's settle_l2 rules | committee quorum of ECyc-SIS attestations, seq/root chaining enforced identically by validators (sign_batch) and by L1 consensus (apply) | acceptance Phase C: bogus settlements (0 valid sigs) rejected; 4/4 committee settles land |
| Gateway ordering | `ecyc_gateway.py` | nothing mints on mempool state: every L1 leg waits for `tx_applied`; sequencer commits only after L1 inclusion; boot re-syncs seq/root from L1 | acceptance Phases C/D + the stuck-tx incident postmortems below |

## 2. Bugs found and fixed by this session's own battery (kept visible)

These are recorded because a reviewer should know the battery bites:

1. `compact-bits` compression missed the mantissa-overflow rule
   (0xFFFF<<208 would encode 0x1c00ffff, not the pow limit's
   0x1d00ffff) — caught by the KAT, fixed with the Bitcoin
   GetCompact shift rule.
2. `new_root/ops_digest` length check compared hex length vs byte
   length (32 ≠ 64) — caught by the settle battery.
3. The proposer held the node mutex across peer HTTP (up to ~9 s),
   freezing RPC — found by the first timeout; the proposer loop is
   now three-phase (assembly locked → co-sign unlocked → seal locked
   → broadcast unlocked).
4. A failed seal left its height permanently marked as signed —
   chain stall; now unmarked on failure.
5. Duplicate self-co-signatures (the proposer's own echo through its
   peer list) — deduped against the block's existing signers.
6. No catch-up: a missed block push wedged replicas behind forever —
   a periodic pull-sync now closes gaps.
7. Mempool eviction: txs that failed assembly stayed armed and could
   apply later when funds appeared (observed live: an old overspend
   fired after a top-up) — now evicted at the height they fail.
8. The sequencer committed L2 state on submission rather than L1
   inclusion, and did not re-sync seq/root from L1 on boot — both
   fixed after stalls the battery surfaced.
9. **The reserve-invariant check caught the battery itself** (best
   validation of the battery's value): the phase-A double-spend /
   replay checks originally used the CUSTODY account as their
   sacrificial victim — draining on L1 the very funds backing L2
   supply. Phase C's `custody ≥ supply` check failed with
   custody=1,076,004 < supply=1,283,756 and the log shows exactly
   which run did it. Fix: the battery now owns a dedicated
   sacrificial wallet (`keys/battery.seed`) and tops up custody in
   its rebalance. A reviewer re-running the battery gets the same
   protection for the live network.
10. **The live Bitcoin network outsmarted the DAA rules** (second-best
   find of the session): testnet4's difficulty ROSE above 1 (burst mining),
   recent blocks were 20-minute-exception blocks at the pow limit, and
   the next block legitimately returned to the real period difficulty
   (0x1901ccd7) — a case "bits must equal prev.bits" cannot express.
   The anchor stalled ~20 min silently (also fixed: the bridge now
   logs anchor errors). Fix: consensus now tracks the period target
   (`btc_period_bits`) and implements the full BIP-94 exception-exit
   rule; the anchor then caught up the entire burst to the live tip.
   The incident log is in `l1ops/logs/bridge.log` 21:05–21:18Z.

## 4.5 Bugs found and fixed by the Gate-1/2 build (kept visible, same rule)

11. **Ladder-tick proposer divergence (consensus stall at h40).** The
    deterministic cascade/activation hooks ran only in
    `validate_block` (validators), not in the proposer's assembly —
    state roots diverged exactly at the first cascade height (40) and
    the chain stalled with 1/3 sigs. The battery caught it live
    (`battery-v2` failure at Phase C). Fix: one shared
    `chain::post_block_hooks` called at the same height by BOTH
    paths; regression: the A–E battery now passes the h40 region.
12. **Forced-exit finality was measured in the wrong unit.** The first
    implementation required `l2_seq ≤ l2.seq − (K−1)` — L2 SEQUENCE
    numbers — which means a halted sequencer (no new seqs) makes the
    last settled root permanently unexitable: the escape hatch would
    be dead exactly when needed. Fix: per-seq `settle_heights` and
    finality in L1 BLOCK DEPTH (settle block + K−1 ≤ current height).
    The battery's exit then pays reliably at seq 1–5.
13. **L2 engine did not mirror on-chain forced exits** — an exit
    drained L1 custody while the engine kept listing the balance;
    later batches would attest a supply the reserve invariant must
    (correctly) reject. Fix: `sync_exits_from_l1` mirrors every
    included `peg_out mode:"l2_forced"` into the engine state.
14. Two tier-0/1 vaults were genuinely SOLVED by the CLI's own LLL
    attack (‖z‖∞ = 3 at tier 0; tier 1 also fell) — the payouts and
    nullifier/double-claim rejections are live-verified, and the
    calibration lesson is recorded: at these parameter shapes LLL
    suffices for tier 0 AND tier 1; the "warmup-bkz" tier's practical
    difficulty was overestimated for the LLL attack class (it is
    calibratable upward for live by shrinking beta or n).

## 4.6 New surface, same table (Gate 1/2 additions)

| Surface | Where | What kills it | Verified how |
|---|---|---|---|
| Forced exits | `ecyc-l1` peg_out `l2_forced` | SHA-256 Merkle fold vs the settled root; L1-block-depth finality; nullifier per (leaf, seq) | acceptance Phase F: valid payout, replay/`nullifier`/tampered-proof all rejected |
| Equivocation slashing | `attest kind:"slashing_evidence"` | two verifying sigs from one registered pk, same seq, different roots — L1 needs nothing off-chain | Phase F: bounty paid, double-conviction refused |
| Sequencer failover | `ecyc_l2d.py --backup` | lease expiry + port death; adopt-last-settled semantics | Phase F: kill → promote → settle through backup → primary restore |
| Ladder claims | `challenge.rs` + `challenge-cli` | hash-derived SIS instances, SHA-256-mirrored in Python; nullifiers; tier hooks | Phase G: tier-0/1 solved+claimed, tampered witness refused, vault nullifier/state blocks re-claim |
| Proof-gated upgrades | `attest kind:"proof_upgrade"/"counter_proof"` | bundle-bound counterexample instance, deterministic block-count timelock (72 h live), deposit escrow | Phase G: registration, premature activation refused, CounterProof rejects + slashes |
| Tier-3 break → safe mode | `challenge.rs` freeze hooks | designated-key forgery (secret discarded at genesis in live) | Phase G: devnet-documented tier-3 key claim → freeze; frozen/rejected vs always-operational checks |
| Duel / leak locks | `attest kind:"diff_duel"/"nonce_leak"/"norm_leak"` | oracle-attested divergence; same-r_hi pairs; out-of-box acceptance | Phase G: lock lands and blocks settlements; fake norm-leak refused (the invariant holds); honest note: the POSITIVE leak paths are unconstructible without a real flaw (by design) |
| Differential parity (Rust↔C++) | `scripts/parity_btc_port.py` | both verifiers, same transcripts | 1 valid + 5 tampered, full agreement (ACCEPT/REJECT both sides) |

## 5. What a third party must still cover for the L1/L2 stack

(updated 2026-12-11 after hardening pass II — the original four
auditor items are numbered and marked CLOSED; the list that remains is
what a third party genuinely still owes the network)

1. **[CLOSED 2026-12-11]** Lean linkage: the three §6 first lemmas
   (replay, reserve invariant, anchor extension) are PROVEN over the
   chain model in `lean/` (core-only Lean 4.36, no `sorry`,
   mirror-tested against the real `apply_tx`). What a third party
   should still do: audit `lean/MODELING.md`'s abstractions (PoW/DAA
   as `hdr.valid`, custody-key discipline, u64-as-Nat) and push the
   documented next refinement steps (fold_root + BIP-94 as
   bounded-integer algorithms; a generated Rust↔model correspondence
   replacing the mirrored pair).
2. **[CLOSED 2026-12-11]** Fuzzing: a real cargo-fuzz campaign covers
   the five Rust L1 input surfaces; it found and fixed two real
   defects (FZ-R1, FZ-R2 — see § 4.8) and now runs clean. A third
   party should still: run the campaign LONGER / in CI (the harness
   is `rust/fuzz/run_campaign.sh`), and fuzz the gateway/bridge HTTP
   surface (python) which is ops tooling, not consensus.
3. **[WIDENED 2026-12-11]** Consensus
   review: the PoA rules carry an independent re-implementation
   (oracle) + mutation matrix; the mempool eviction policy now has
   direct regression tests. What a third party should still do: a
   human review against `reviews/poa-rules-independent-review.md`'s
   checklist (the oracle author and the chain author are the same
   party — true third-party eyes remain the point), and the same for
   the new Lean model + the FZ fixes.
4. **[CLOSED 2026-12-11]** Bridge key ceremony: the 2-of-3 authority
   is wired AND the ceremony is now tooling
   (`deploy/ceremony/`), verified against the devnet and a fresh-key
   simulation. What a third party should still do: witness/execute
   the LIVE ceremony (real hosts, real custody) per
   `deploy/ceremony/CEREMONY-NOTES.md` — code cannot do this for you.
5. **L2 execution assurance** remains committee-attested (Phase 1);
   the on-chain op log enables public fraud detection but no
   on-chain enforcement exists yet.
6. **[CLOSED 2026-12-11, second read]** Live-profile parameter
   review: every launch parameter traced + re-computed
   (`reviews/live-profile-params-second-read.md`, F-1..F-3 fixed).

The honest one-sentence summary for a third party: every named gap
now has code + evidence, but ALL of it — the Lean model, the oracle,
the fuzz harness, the ceremony tooling, the IR/FZ fixes — is
single-authored lineage; commission the independent re-derivation of
these artifacts (they were written to be checked, not trusted), run
the live ceremony with your own hands, and re-run the battery +
campaign from this repository's pinned state.

## 4. Reproduce

    # in-crate tests (13)
    cd rust && cargo test --release -p ecyc-l1
    # the running-network battery (phases A–E)
    python3 l1ops/acceptance_l1l2.py

The battery is self-contained against the local devnet (bootstrap
`l1ops/bootstrap_devnet.py`) and talks to real testnet4 through
blockstream.info's esplora API for the anchor checks.

## 4.7 Go-live hardening pass (2026-12-11, second continuation)

Four items from the go-live gap list, closed with the same
evidence-first rule as everything above. Detailed records live in the
`reviews/` directory; this section is the index + the bug ledger.

| Gap | What shipped | Evidence |
|---|---|---|
| ① Single-author PoA rules — independent review | Independent re-implementation of the PoA predicate from the spec text (`l1ops/poa_oracle.py`): full-chain audit on all 4 replicas, 12/12 single-rule mutation matrix, live tampered-replay differential. Three findings (IR-1/IR-2/IR-3 below) fixed + regression-tested. Report: `reviews/poa-rules-independent-review.md` | `verification-logs/poa-oracle-*.md`; Rust suite 22+1+10; Phase H step 10 |
| ② 2-of-3 peg-outs authority (was single key) | Genesis-registered 3-key ECyc-SIS authority, approval domain `ECyc-L1/pegout/v1` binding intent+exact payout txid, consensus-verifier enforcement at `mark_pegout_executed` (fail closed), 2-of-3 P2WSH hot wallet with signer-pair = approver-pair, durable bridge payout record. Design record: `reviews/pegout-authority.md` | Rust `pegout_authority_2of3_enforced` (7 negative shapes + positive); acceptance Phase H live on the devnet |
| ③ Live-profile params second read | Every launch parameter traced to enforcement code + re-computed (epoch, 72 h timelock, quorum floor). THREE doc/launch defects fixed: F-1 incomplete live-genesis command (would have launched with no ladder/custody/authority), F-2 K mis-documented as 2 (ships 3), F-3 no live ladder file. `reviews/live-profile-params-second-read.md` | per-param table + re-computations in the review |
| ④ Real libFuzzer/AFL campaign | AFL++ 4.31c built from source (gcc-plugin mode, no sudo), ASan+UBSan, coverage-guided over the REAL `ecyc_sis_verify` CLI path. 124,301 execs total: found 15 SIGABRTs (assert-as-validation in the hand-rolled JSON parser) in 56,843 execs; fixed (bounds-checked parser, depth cap 100, checked double→int casts); post-fix campaign 67,458 execs, 710 edges, ZERO crashes. Regression corpus committed. `btc-port/fuzz/README.md` | `verification-logs/afl-campaign-*.md`; Rust↔C++ parity re-run PASS |

### Bugs found and fixed by THIS pass (kept visible, same rule)

16. **IR-1 — disk replay validated a weaker rule set than live import**
    (`node.rs::load_disk` skipped the height+proposer checks of
    `add_sealed_block`). Fixed; proven live: a tampered `blocks.jsonl`
    (off-slot proposer at h1) now makes `ecyc-l1d` REFUSE to boot —
    `replay failed at block 1: off-slot proposer 2 (expected 1)` —
    control chain boots clean.
17. **IR-2 — `mark_pegout_executed` was unauthenticated state mutation**
    (anyone reachable could strand every payout). Superseded by the
    2-of-3 gate; empty authority set now fails closed.
18. **IR-3 — the peg-out `executed` flag was folded into the consensus
    state root** — one node's local mark (Bitcoin-side ops fact, set
    by RPC outside block application) DIVERGED its root and split the
    network, found LIVE when the first full battery run exercised the
    new Phase H (val0 rejected h234, root 88663f33… ≠ claimed
    95c7066c…, wedged in a rejection loop; the four downstream Phase
    G failures were all this one bug). Fixed three ways: the fold
    commits intent fields only (unit test
    `pegout_exec_flag_is_not_consensus`), bridge marks are
    cache-coherent across all replicas + durable (`pegout-executed.json`
    prevents double-pay across replays), and Phase H step 10 now
    asserts post-close replica agreement on EVERY battery run.
19. **Fuzz findings in `btc-port/src/ecyc_sis.cpp`** — assert-as-input-
    validation (4 sites), unterminated-string OOB scan, unbounded
    recursion, unchecked double→int64/uint32 casts. All fixed; KATs,
    selftest, 15-crash regression and Rust↔C++ parity all re-verified
    green after the fix.

## 4.8 Go-live hardening pass II (2026-12-11, third continuation)

The four auditor-named third-party gaps, closed in code this session:

| Auditor gap | What shipped | Evidence |
|---|---|---|
| ① Lean linkage | Lean 4 formal model of `apply_tx` (lean/, core-only, no Mathlib) with the three §6 first lemmas PROVEN: replay (`replay_never_twice`), reserve (`reserve_step`, `reserve_trace_noexit`, `reserve_trace_fee_bounded`), anchor extension (`checkpoint_extends`, `anchored_trace`). No `sorry`, standard axioms only. Executable mirror pair: `Ecyc/Tests.lean` (decide) + `tests/lean_mirror.rs` (real `apply_tx`, same numbers) | `lean/` (`lake build` green; `lean/MODELING.md` for the honest scope notes) |
| ② Memory-safety fuzz of the Rust L1 parsers | Real cargo-fuzz (libFuzzer, nightly, ASan default, overflow checks on) over the five L1 input surfaces: HTTP framing (`rpc::read_request`, extracted verbatim), hex decoding (`unhex`, header/merkle parsers, nBits, raw-tx/varints, JSON tx/block dispatch, L2 merkle proofs. TWO real defects found + fixed: FZ-R1 (`compress_bits` zero encoding not round-tripping through its own decoder) and FZ-R2 (a crafted witness varint length overflowed `i + n` in `parse_raw_tx`'s bounds check — a reachable panic from `pegin_claim`'s attacker-supplied `tx_hex` on every validator, exactly the auditors' class). Post-fix campaign: 5 targets clean. | `rust/fuzz/` + `verification-logs/fuzz-rust/*.log`; regressions committed to the corpus |
| ③ Consensus review — mempool eviction policy | The named rule now has direct regression tests on the real node policy: conflicting double-spend evicted at next-height assembly, stale replays are evicted before the next proposal | `rust/crates/ecyc-l1/tests/mempool_eviction.rs` (2 passing) |
| ④ Bridge key ceremony | The ceremony itself: `deploy/ceremony/authority_ceremony.py generate/verify` — 0600 seeds, identity binding re-derived through the REAL `ecyc-l1d --make-genesis`, 2-of-3 quorum check, and the 2-of-3 P2WSH hot-wallet address. Verified against the devnet AND a full fresh-key live simulation. | `deploy/ceremony/` (+ `CEREMONY-NOTES.md`, the operator procedure) |

### Bugs found and fixed by THIS pass (kept visible, same rule)

20. **FZ-R1 — `spv::compress_bits` encoded zero un-roundtrippably.**
    `compress_bits(0)` returned `0x010100` (exponent zero) which
    `decompress_bits` itself rejects. Consensus never encodes zero
    today (retarget targets are clamped ≥ pow limit), but the encoder
    now returns the canonical `0x0100_0000` and round-trips. Found by
    the `hex_parsers` target; regression test
    `compress_zero_round_trips_through_decompress`.
21. **FZ-R2 — `spv::parse_raw_tx` witness-length add overflow (remote
    panic).** The `take` bounds check `*i + n > raw.len()` overflowed
    on a crafted segwit witness varint (length is u64-max as usize;

    panic under overflow checks; on release the wrap could defeat
    the check and reach a slice panic. Reachable by any tx submitter via
    `pegin_claim.tx_hex`. Fixed with the overflow-free subtraction
    form; regression: `parse_raw_tx_rejects_overflowing_witness_length`
    (the exact fuzzer bytes).
22. **Harness lesson (not a product bug):** the initial fuzz property
    `decompress (compress t) = t` is FALSE for Bitcoin's compact form —
    it is intentionally lossy when mantissa bit 23 is set (Core's
    `GetCompact` semantics, which `compress_bits` matches). The
    asserted property is canonicalization idempotence; see
    `rust/fuzz/fuzz_targets/hex_parsers.rs`.

### Full verification, this pass (fresh devnet at the live testnet4 tip h166024)

* Rust suite 38/38 (24 in-crate incl. both fuzz regressions + 10
  parser property tests + chain integration + Lean mirror + the two
  eviction tests)
* Acceptance battery **83/83** (phases A–H, real testnet4 through
  blockstream esplora): `verification-logs/l1l2-acceptance-20261211T*.md`
* PoA oracle re-run: full-chain rule audit on all 4 replicas, 13/13
  mutation matrix, IR-1 live tampered-disk differential:
  `verification-logs/poa-oracle-20261211T*.md`
* Lean: `lake build` green, `#print axioms` clean
* Ceremony verify: devnet + fresh-key live simulation, both green
* cargo-fuzz: 5 targets, the final clean run in
  `verification-logs/fuzz-rust/`
