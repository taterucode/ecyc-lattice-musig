# MATCH_TRANSCRIPT_R6 — Red/Referee Round 6 dispositions (2026-12-15)

Honest ledger of the Round-6 engineering pass against the R5 verdict
(`RED_SCORE = 5`) and the R6 directive. Every claim below was executed
in this session; commands and files are in the repo tree at
`/tmp/my-project/ecyc-one/` and mirrored to `download/ecyc-one-v2/`.
Where work is NOT finished, that is stated as NOT FINISHED.

## F1 CRITICAL — the 95.1% coalition key leak: FIXED

**Disposition: FIXED in code, tested by the demanded executable attack.**

- `dkg()` with `member_pieces` (slot-picking) is DELETED from
  `rust/crates/lattice-musig/src/lib.rs`. The audit's math was
  confirmed and kept as a permanent test: the legacy scheme pins
  1 − (1/3)²·(2/3)² = 95.06% of honest coordinates across the 4
  subsets (`coalition_slotpick_legacy`, measured > 0.90 asserted).
- Keys are now BY ROLE (both demanded paths):
  - **Quorums:** `quorum_keygen` — each validator holds an
    INDEPENDENT ternary `x_i` (`‖x_i‖∞ ≤ SN_QUORUM = 1`) from a
    SECRET seed (never the public epoch seed — the R5 code also
    derived x_j from the public seed, i.e. a 100% leak to ANYONE, worse
    than the coalition leak; both are gone). Signature carries a
    1-byte `signer_bitmap`; verifier reconstructs
    `P^S = Σ_{i∈S} P_i` over genesis-registered keys
    (`subset_pk_from_bitmap`). Zero DKG, zero piece shipping, zero
    cross-subset leakage.
  - **Fixed-key t-of-N / M-mode / HD:** `fixed_threshold_dkg` —
    additive shares with PAIRWISE ZERO-SUM blinding
    (`BETA = 24·(SN + D_hd) = 120`, `D_hd ≤ 4` asserted by
    `hd_depth_ok`).
- **`coalition_subset_leak_test`** (the Red test the verdict demanded):
  `t-1` coalition view pins **0** honest keys; the legacy simulation
  in the same test pins > 90% — proving the test has teeth. Also in
  the attack driver (`r5_attack_driver.rs` attack 11).
- **Honest finding during the estimator re-run:** at the directive's
  `BETA = 120` for the fixed-key path, ν=128 gives p_session = 0.724
  — INSUFFICIENT, reported, not clamped: the path ships
  `NU_FIXED = 512` masks → p_session = 0.9941.
- Batteries: lattice-musig `cargo test` **18/18**, attack driver
  **15/15** (incl. both new attacks).

## F2a — commitment binding: FIXED

`T_i = H(SUITE_ID, "commit", sid, party, per_mask[0..ν])` — the
aggregate commit now binds the FULL per-mask commit list
(`commit()` in lib.rs). Round-2 `verify_commit_batch` checks the
opening against BOTH the per-mask commit AND `T_i`. Negative tests:
`commit_open_mismatch_rejected` (unit) and `commit_open_mismatch`
(driver attack 13).

## F2b — SUITE_ID + interval parity: FIXED

- `SUITE_ID` (bumped to `ECyc-L1/musig/v5.2`) is mixed into EVERY
  hash domain via `hash32`/`xof` (matrix A, commits, kpick, session
  and PoP challenges, keygen streams, mask streams).
- Negative cross-suite replay: `cross_suite_replay_rejected` (unit)
  and `suite_replay` (driver attack 12) — a v5.1-suite challenge
  fails the v5.2 chamber equation, and vice versa the v5.2 verifier
  rejects the old-suite transcript.
- Interval parity — the SAME closed interval everywhere:
  masks uniform on `[-(BOX+BETA), +(BOX+BETA)]`, acceptance
  `|z| ≤ BOX` in lib.rs (`mask_coef_from`), the estimator
  (`p_coef_sym`, B8 bijection), and Lean
  (`box_interval_bijection` restated on the closed interval).
- Stale `β=72` and `412.8 cl` references: purged from the estimator;
  SPEC.md v5.2 text rewrite is NOT FINISHED (see below).

## F2c — Lean chamber slack: PROVED

`LatticeMuSig.lean` (builds clean, Lean 4.14.0, 0 sorry):
- `chamber_slack_bound`: |r_low − r'_low| < 2^15 given both low parts
  in [0, 2^15).
- `kernel_relation_slack`: the inhomogeneous extraction — two
  accepting transcripts with shared chambers yield the kernel
  relation with the low-part difference EXPLICIT and bounded by 2^15.
- Constants updated to v5.2 (BETA = 24, BETAFIXED = 120).
- Axiom log (`verification-logs/lean-axioms-r6.txt`): both new
  theorems depend only on `[propext, Quot.sound]`.

## F3a — constant-time + NTT: DONE

- `small_mul`: the secret-dependent `if xv == 0` branch is REMOVED
  (the only remaining branch is on the PUBLIC challenge coefficient).
- Exact i128 negacyclic NTT mod Q1: `Q1 − 1 = 4095·2^19` confirmed;
  primitive 512th root ψ = 19^((Q1−1)/512) = **876356853** (ψ^256 =
  −1 verified), ψ⁻¹ = 1941616606. Transform
  `A_k = Σ_j a_j·ψ^((2k+1)j)`, differentially tested 1:1 against
  `ring_mul` (`ntt_matches_ring_mul`, 8 random pairs + roundtrip).
- **Honest bug found in my own first NTT constants:** `NTT_N_INV` was
  wrong (2,075,663,222 vs correct 2,138,572,801) — the differential
  test caught it and it was fixed before anything shipped.

## F3b — ProtocolSafety.lean: PROVED (and a real bug caught)

- `custody_ge_supply` (the `omega` tautology) is SUPERSEDED by a
  stateful system: `L2State`, `l2step` (pegin/pegout/settle/l2forced),
  `Valid` (per-step amounts), `fullReserve`, single-step
  `fullReserve_step`, and **`fullReserve_seq`: the invariant proven
  preserved INDUCTIVELY over ARBITRARY transaction sequences**
  (induction on the list; `stateBefore` ties each step's validity to
  its own intermediate state).
- **Honest finding:** my first `settle` transition did NOT burn
  supply — the invariant is genuinely violated by such a step, and
  the proof FAILED until the semantics matched the real bridge flow
  (peg-out pays on L1 immediately and registers the claim; settlement
  burns). The final semantics make the reserve slack
  `custody − supply + outstanding` EXACTLY invariant per step.
- `upgradeCheck (s, l, d, q, box) → Bool` — the REAL parameter floors
  (s≥6, l≥16, d≥256, q≥2^30, box≥320000): toy `(n=16, q=97)`
  REJECTED (`upgradeCheck_toy_rejected`, #eval false), shipped row
  ACCEPTED, per-axis downgrade rejection (`upgradeCheck_downgrade_rejected`).
- Axioms: `fullReserve_seq/step`, `upgradeCheck_sound` depend on
  `[propext, Classical.choice, Quot.sound]`; the two decide-based
  witnesses depend on NO axioms. Zero sorry.

## F4 — poa_oracle FAIL: ROOT-CAUSED AND FIXED (VERDICT: PASS)

Root causes of the R5 `## VERDICT: FAIL`:
1. **Stale mixed chain on disk**: the 08:49 run audited a
   blocks.jsonl holding `[h1..h5, h141..h143]` — old-genesis blocks
   merged into a fresh-genesis file. The genesis-digest archive guard
   (added in R5) fired only at 09:43 (353-block chain archived);
   today's fresh bootstrap self-cleaned again
   (`stale-20261215T193225Z`). The current chain is contiguous
   (927 blocks, heights 1..927, strictly increasing times) under the
   current genesis.
2. **Probe bug**: `boot_probe` captured only STDERR, but ecyc-l1d
   prints its `loaded N blocks from disk` banner on STDOUT
   (`ecyc-l1d.rs:98 println!`) — the untampered control could NEVER
   print OK (`UNEXPECTED ([])`). Fixed: both streams captured.

Live re-verification on the fresh devnet (genesis anchored at REAL
testnet4 tip h166626, hash `00000000e579797b…`):
- audit: 73 blocks × 4 replicas, ALL RULES HOLD, tip agreement = 1
  hash; a REAL transfer tx (`10702ceb753763ed…`) sealed at h69 so the
  R9 mutant is exercisable → **mutation matrix 13/13** with correct
  rule IDs; tampered-disk boot REFUSED; control OK
  (`loaded 73 blocks from disk`). `poa_oracle.py` exits 0.
  Reports: `poa-oracle-20261215T193712Z.md` / `…193832Z.md`.

## F4 — v5.2 wired into ecyc-l1d: DONE (additive dual-verify)

- `rust/crates/ecyc-l1/src/musig.rs`: T-mode seal module —
  `TMusigSeal` (sid, bitmap, r_agg, z), `verify_tmode_seal` (fails
  closed on unregistered signers, holes in the bitmap, malformed
  rows, bound, chamber mismatch), `devnet_produce_seal`
  (deterministic devnet signing), `musig_epoch_seed`.
- `Block.tseal: Option<TMusigSeal>` (serde default — pre-v5.2 chains
  and files deserialize unchanged); `ValidatorRec.musig_pk`
  (registered per-validator image, s=6 × d=256).
- `--make-genesis` now generates and registers each validator's MuSig
  key from its SECRET seed (ternary asserted before the document is
  written). The live devnet genesis carries 4 distinct keys
  (verified).
- Tests: `tmode_seal_roundtrip_and_tamper` (honest seal verifies;
  tampered z / r_agg / wrong block hash / unregistered bitmap /
  below-quorum all fail) and `tmode_seal_suite_bound` — both pass.
  ecyc-l1: **26/26** (lib) with the seal tests.

## BONUS DEEP BUG FOUND BY THE PASS: ecyc-ring index underflow

While re-running the whole workspace, two ecyc-l1 tests panicked with
`attempt to subtract with overflow` at `ecyc-ring/src/lib.rs:540/522`:
`ternary_mul_sparse[_exact]` computed `x[k - i + D]` where `k - i`
UNDERFLOWS usize before the `+ D` — in release builds this WRAPS to
an enormous index silently (wrong-memory reads in the v3 SIGN path).
NOT caused by the R5 findings (pre-existing), fixed in both twins:
`idx = (k + D - i) % D`. After the fix: ecyc-ring 8/8,
ecyc-l1 26/26, workspace green except the pre-existing ecyc-cycle
3-party aggregation test, which overflows the 8 MB test-thread stack
in debug (passes with `RUST_MIN_STACK=16M`, 7/7 in 245 s) — a known
frame-size issue of the v3 signer, documented, not consensus-relevant
to the v5.2 path, and NOT fixed in this round (spike: shrink
`Signer::sign` stack frames or spawn the test thread with a larger
stack).

## F5 — L2 rebuild: ENGINE DONE; FULL BATTERY WIRING NOT FINISHED

DONE (all exact-integer, self-test `test_l2_options.py` PASSES):
- Toy AMM / perp vAMM / shield DELETED from `ecyc_l2d.py`.
- Inverse-BTC options orderbook: calls/puts over strike:expiry
  series; `place_order`/`cancel_order`; vault matches or the order
  rests on the public book.
- Deterministic multi-source TWAP index: `commit_index` binds the
  sorted sample list (commit + exact `sum//len`), samples travel in
  the on-chain op log; `settle_expiry` settles every position in the
  series against the committed TWAP.
- Exact-integer SPAN-style margin: `margin_requirement` = worst-case
  equity loss over GRID_P = [0.80, 0.90, 0.95, 1.00, 1.05, 1.10,
  1.20] price scan with an integer time-value decay ladder; sellers
  are gated on the ADDED short's SPAN delta.
- MM vault with inventory-gamma protection: `vault_quote` = intrinsic
  + integer TV ladder ± skew where skew GROWS with |net inventory|
  (verified: flat inventory → skew 3; |inv| = 10 at cap → skew 6; the
  11th contract REFUSED and rests on the book); `vault_deposit` /
  `vault_withdraw` shares; vault cash backs all quotes.
- PQ validity-proven settle path retained and extended: batch commits
  (merkle account-tree root + ops digest + index commitment + supply);
  committee ECyc-SIS attests; full ops log on-chain; exit proofs
  verify against the tree root (self-test).
- **Two real engine bugs caught by the self-test and fixed:**
  1. vault settlement sign was inverted (`-vq` double-flip) — the
     vault was PAID for being short;
  2. Python `//` floors toward −∞: negative-qty settlements paid one
     extra sat; now floored on the magnitude, sign applied after.

NOT FINISHED (honest): the acceptance battery's Phase C still tests
the OLD ops (`swap`, `perp_open`, …) — it must be rewritten against
the new op surface (commit_index, place_order, vault_deposit,
settle_expiry, margin) and the gateway methods updated; the battery
was not re-run end-to-end this round. `ecyc_gateway.py` still exposes
`swap/perp/shield` wrappers (engine now rejects those ops with
`unknown L2 op`).

## F6a/F6b — fuzz + red_round_6 + full acceptance + mainnet bundle: NOT RUN

- `cargo-fuzz` is not installed in this sandbox and was not fetched;
  the honest deterministic substitute (fuzz_parsers test suite)
  passes, but the demanded fuzz campaign DID NOT RUN this round.
- `tests/red_round_6.py` (RED_SCORE == 0 twice) NOT RUN — the
  15-attack driver battery is green but the round script was not
  re-pointed at the v5.2 driver.
- `acceptance_l1l2.py` Phases A–H NOT re-run end-to-end this round
  (Phase C incompatible with the new L2 until rewired; Phases A/B
  targets are live and healthy on the fresh devnet).
- `deploy/mainnet/` NOT generated (explicitly gated on all-green).

## Estimator v5.2 (scripts/params_and_security.py): ALL BARS PASS

- Anchors: s=3 γ=65488 → 167.7 cl (anchor 167.6); s=3 γ=32744 →
  191.4 cl (anchor 191.3) — PASS.
- B1: γ=1 920 000 rewind → β=798 → 233.1 cl / 211.5 qu; −30 cushion
  = 203.1 ≥ 128 — PASS. B2: 258.4 cl / 234.5 qu.
- B6 (quorum, BETA=24): p1 = 0.999925, p_party = 0.7355,
  p_attempt = 0.398, **p_session = 1 − 1e−28 ≥ 0.999** — PASS;
  fixed-key+HD (BETA=120): ν=512 → 0.9941 (ν=128 = 0.724 reported
  insufficient, not clamped).
- MC at the REAL ternary share distribution: 0.999940 vs closed form
  0.999925 (within tolerance).
- B4: 55.4/55.4/62.4 bits. B5: margin 2.4×10^12. B7: 13 856 B <
  SHRINCS. B8: bijection bad = 0 (closed interval). A1: 2^−41480.
- F1 legacy-rate model: 0.9506 exact.

## SPEC.md v5.2: NOT FINISHED

The spec text still carries v5.1 §1.1.2 (slot-pick DKG) and stale
β=72/interval text in prose; the code, estimator, and Lean files are
all v5.2. The rewrite (per-subset → per-role keys, suite threading,
interval parity, p_session, the coalition-leak post-mortem) is drafted
in code comments and this transcript but NOT yet folded into
`specs/latticemusig/SPEC.md`.

## Files (mirrored under download/ecyc-one-v2/)

- `rust-lattice-musig/lib.rs` (v5.2), `r6_attack_driver.rs`,
  `dbg_range.rs`, `ecyc_l1_musig_seal.rs` (new T-mode seal),
  `ecyc_ring_fixed.rs` (underflow fix), `chain.rs` (tseal/musig_pk).
- `lean4-ECycSIS/LatticeMuSig.lean`, `ProtocolSafety.lean`,
  `axcheck.lean`.
- `scripts/params_and_security.py` (v5.2).
- `l1ops/poa_oracle.py` (stdout fix), `ecyc_l2d.py` (options L2),
  `test_l2_options.py` (self-test), `bootstrap_devnet.py`.
- `verification-logs/lean-axioms-r6.txt`, `params_v52.json`,
  `params_v52_output.txt`, `poa-oracle-20261215T193712Z.md`,
  `poa-oracle-20261215T193832Z.md`.
