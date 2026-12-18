# Live-profile parameters — second-reader pass

**Scope:** every parameter that governs the 2026-12-25T00:00:00Z go-live,
re-read from the launch documents and traced to its enforcement location in
code. Written as the second reader the single author owes the network
before mainnet; follows the BIP-PR-#2407 discipline of exact operator
semantics + security requirements with estimator references.
**Verdict up front:** parameters are consistent and enforced where they
matter, with THREE documentation/launch-command defects found and fixed
in this pass (F-1, F-2, F-3 below). No consensus-code parameter was
wrong.

## The parameter table

| # | Parameter | Live value | Where enforced (code) | Second-read verdict |
|---|---|---|---|---|
| 1 | `go_live_unix` | `2026-12-25T00:00:00Z` = **1798156800** | `chain.rs::validate_block` — `strict_go_live && core.time < go_live_unix` → reject; genesis block time = `go_live_unix.max(1)` (`node.rs::Node::new`) | **KEEP.** Epoch re-computed independently in this pass: 1798156800 ✓. Strict rule makes the date a consensus rule, not a social post. Block 0 carries time = go-live, so the first VALID block timestamp is strictly later (time must increase) — intended. |
| 2 | `block_interval` | **60 s** | `node.rs::prepare_proposal` — `now < tip_time + interval` → no proposal | **KEEP.** 1440 blocks/day; anchor catch-up vs testnet4 (diff-1 ≈ minutes) is bounded by the 20-min exception at worst; the bridge streams one header per tick. |
| 3 | `finality_k` | **3** (180 s) | `node.rs::finalized_height` = tip − (K−1); forced exits: `state.rs` — settle height + (K−1) before a leaf is exitable; peg-outs: `finalized_pegouts` filters `l1_height <= finalized_height` | **KEEP — and F-2 fixed the two documents that said K=2.** 3 blocks = 180 s to settlement finality; with N=4 and quorum=3, a single offline validator still finalizes, and one proposer fault window cannot finalize a short-conflict chain. |
| 4 | `quorum` (block/L2 committee) | **3 of 4** | `verify_genesis` (≥ 2N/3+1 floor), `validate_block` (distinct valid sigs ≥ quorum), `apply_tx` settle_l2 (`l2_committee_quorum`) | **KEEP.** BFT floor for N=4 is 3; 2-of-4 would be < 2/3+1 and is rejected at genesis (`verify_genesis`: `quorum < (2*N)/3+1`). Both quorums share the floor check. |
| 5 | `max_txs_per_block` | **128** | `validate_block` — `block.txs.len() > max_txs_per_block` → reject | **KEEP.** Worst-case tx (8,192 B v3 sig body) bounds a full block to ≈ 0.31 s of quorum re-verification (128 × 2.4 ms) — negligible vs 60 s. |
| 6 | `tx_fee` | **500 sat, burned** | `state.rs::apply_tx` — `debit(from, amount + fee)`; receipt `fee_burned` | **KEEP.** Fee is burned (not collected) — no MEV incentive under fixed proposer rotation; high enough to shed spam, low enough not to price out real settlement (L2 carries high-frequency traffic by design). |
| 7 | `upgrade_timelock_blocks` | **4320 = 72 h** (at 60 s) | `chain.rs::default_upgrade_timelock`; activation at `height + timelock` in `challenge.rs` | **KEEP.** Re-computed: 4320 × 60 s = 72.0 h ✓. 72 h > the 48 h CounterProof drilling window calibrated for tier-2 BKZ (SECURITY_ESTIMATES §7–8) — a counterexample has more than a full weekend of estimator budget. Devnet uses 12 to exercise the machine. |
| 8 | `upgrade_min_bits` | **128** | `challenge.rs` — proof upgrade must claim ≥ 128 estimator bits | **KEEP.** Matches NIST category-1 classical bar; anything lower would be an admitted downgrade path. |
| 9 | Block time future bound | **≤ now + 120 s** | `validate_block` — `core.time > unix_now + 120` → reject | **KEEP.** 2× block interval; standard NTP-drift headroom. Clock-discipline requirement (chrony, ±100 ms) moves to the ops checklist — see F-4. |
| 10 | Peg-out dust | **10,000 sat** | `state.rs::apply_tx` — `amount < 10_000` → reject | **KEEP.** Above testnet4 dust; blocks griefing the 2-of-3 authority with micro-payouts (each payout consumes an authority approval cycle). |
| 11 | TVL staged caps | 2.0 → 10 → 50 BTC (30-day steps) | `ecyc_gateway.py::deposit_l2` — `ECYC_TVL_CAP_SATS` env; reserve invariant independently enforced per batch in consensus (`settle_l2` custody ≥ supply) | **KEEP, now defense-in-depth.** The caps bound the exposure window; since the 2-of-3 authority landed (this pass) a single operator can no longer MOVE funds even within the cap. The cap is ops-config (gateway env), NOT consensus — documented as such; consensus-side protection is the reserve invariant + fail-closed payouts. |
| 12 | Ladder vault amounts (live) | 0.05 / 0.2 / 1 / 5 BTC | genesis ladder table (lives in the genesis document, not user accounts); `verify_genesis` sanity-checks shapes | **F-3 FIXED: the live ladder file did not exist.** `deploy/launch/genesis.ladder.live.json` now mirrors production.json exactly (4320 / 21600 / 43200 / 0 expiry-blocks) and the runbook live-genesis command now passes it. |
| 13 | Peg-out authority | **2-of-3, fail closed** | `chain.rs::verify_pegout_approvals` (identity binding, distinct indices, quorum); `rpc.rs::mark_pegout_executed` refuses with no authority set; funds plane = 2-of-3 P2WSH (`common.py::build_pegout_multisig`) | **WIRED THIS PASS** (was "documented for go-live"). Devnet proves the full negative matrix live (acceptance Phase H). |
| 14 | L1 tx replay | global applied-txid set | `state.rs::apply_tx` — `applied_txids` membership check; `state_root` folds the set | **KEEP.** A txid may apply once, ever; tested live in Phase A. |

## Findings (all fixed in this pass)

* **F-1 — runbook live-genesis command was incomplete (launch-blocking).**
  The documented command built a genesis with NO ladder, NO custody
  address, NO slashing deposit, NO peg-out authority — i.e. the runbook
  as written would have launched a chain without the reserve invariant,
  forced exits, or the challenge ladder. Fixed: the command now carries
  `--custody-addr`, `--deposit-sats`, `--ladder
  deploy/launch/genesis.ladder.live.json`, `--pegout-authority-keys`,
  `--pegout-quorum 2`, mirroring `bootstrap_devnet.py` with live-profile
  substitutions. The genesis sanity check (`verify_genesis`) would have
  caught a ladder-less genesis only at node boot — the command was the
  defect.
* **F-2 — K was documented as 2 in two places; code and launch config are K=3.**
  `specs/ecyc-l1.md` §2.5 ("Finality: deterministic, K = 2 blocks") and
  the runbook ("K=2 finality (2 minutes)", "K=2 L1 finality") vs
  `production.json` `finality_k: 3` and both code profiles (dev =
  (5 s, K=3, 64, 0), live = (60 s, K=3, 128, 500)). The conservative
  value 3 is what ships; documents now say 3 (180 s at 60 s blocks).
* **F-3 — no live ladder file existed** (see parameter 12). Created
  `deploy/launch/genesis.ladder.live.json`; amounts cross-checked against
  `deploy/launch/production.json` line by line.
* **F-4 (advisory, not a code defect) — past clock skew can stall block
  production.** The future bound is +120 s, but there is no symmetric
  allowance against the PARENT's time: a proposer whose clock trails the
  previous proposer's by any amount cannot produce a block until its
  clock catches up (one-interval worst-case stall per skewed proposer,
  self-healing but user-visible). Consensus stays correct — strictly a
  liveness wart. Ops mitigation (now in the runbook): chrony with
  ±100 ms discipline on all four validators; changing the consensus rule
  two weeks before go-live is rejected as unnecessary risk.
* **F-5 (note) — TVL caps are ops-layer, not consensus.** The deposit
  cap lives in the gateway environment; consensus-level protection is the
  per-batch reserve invariant (`settle_l2` custody ≥ attested supply — a
  hard reject) plus fail-closed payouts. Kept deliberately: caps are
  launch policy ops will raise; a mutable policy number in consensus
  would be worse.

## What this pass verified by re-computation (not by reading)

* go-live epoch 1798156800 = 2026-12-25T00:00:00Z (independent datetime
  computation).
* 4320 blocks × 60 s = 72.0 h timelock.
* Quorum floor: (2×4)/3+1 = 3 — the genesis sanity check's exact
  arithmetic.
* The 2-of-3 authority quorum arithmetic (below-quorum rejection,
  duplicate-index rejection, identity-binding rejection) verified live
  on the devnet in acceptance Phase H, not by inspection.
* The oracle re-derived every block hash and txid commitment on all 4
  replicas — the canonicalization behind these parameters is
  cross-checked, not assumed.
