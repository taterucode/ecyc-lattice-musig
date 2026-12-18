# Independent review — the single-authored PoA rules

**Reviewer's position:** every consensus rule in ECyc-L1 was written by
one author. This review is the second set of eyes the go-live list
demanded. It is NOT a re-reading of the author's reasoning — it is (a)
a re-implementation of the PoA predicate from the specification text
(`l1ops/poa_oracle.py`), run against the live chain and against a
single-rule mutation matrix, (b) an adversarial pass over each rule
with the attack it must survive, and (c) findings — three real defects
found, fixed, and regression-tested inside this review cycle.

**Method note (scope, stated plainly):** the oracle re-checks every
PoA RULE — chain id, linkage, height sequence, time monotonicity,
future bound, proposer rotation, txid commitments, block-size cap,
quorum count, signer distinctness, identity binding of signer keys,
signature-row shape, and (via cross-replica hashing) canonicalization.
It does NOT re-verify ECyc-SIS signature validity: that is the ONE
crypto path, held to a higher bar than a second implementation (Lean
structure theorems + the C++ btc-port differential + the on-chain
duel lock). It does not re-execute the state machine (20 unit tests +
chain integration test + four independent replicas co-signing every
accepted block hold that).

## The rules inventory (spec → code → oracle)

| # | Rule (spec §2.5) | Enforcement (code) | Oracle check | Live proof |
|---|---|---|---|---|
| R1 | chain id equals genesis | `chain.rs::validate_block` | ✓ R1 | audit + mutation |
| R2 | height == parent + 1 | `node.rs::add_sealed_block` + (IR-1 fix) `load_disk` | ✓ R2 | audit + mutation + replay differential |
| R3 | prev == parent hash | `validate_block` | ✓ R3 | audit + mutation |
| R4 | time strictly increases | `validate_block` | ✓ R4 | audit + mutation |
| R5 | time ≤ now+120 s | `validate_block` | ✓ R5 | audit + mutation |
| R6 | strict go-live floor | `validate_block` | ✓ R6 (live profile) | unit-testable; devnet runs unstrict |
| R7 | proposer id in range | `validate_block` | ✓ R7 | audit + mutation |
| R8 | proposer = height mod N | `add_sealed_block`, `co_sign` refusal, (IR-1) `load_disk` | ✓ R8 | audit + mutation + replay differential |
| R9 | every txid = sha256d(canonical body) | `validate_block` zip check | ✓ R9 | mutation (tx-carrying blocks) |
| R10 | txids/txs length match | `validate_block` | ✓ R10 | audit + mutation |
| R11 | ≤ max_txs_per_block | `validate_block` | ✓ R11 | mutation |
| R12 | signer val_ids distinct | `validate_block` BTreeSet | ✓ R12 | mutation |
| R13 | signer pk EQUALS registered pk (identity binding, never self-declared) | `validate_block` `rows_equal` | ✓ R13 | audit + mutation |
| R14 | signature rows well-shaped (3×256 / 3×256 / 16×256) | `SigJson::pk_rows` etc. | ✓ R14 | mutation |
| R15 | quorum: distinct valid signers ≥ 3 (of 4) | `validate_block`, floor in `verify_genesis` | ✓ R15 | audit + mutation |
| R16 | replay: global applied-txid set | `state.rs::apply_tx` | (state machine — out of oracle scope) | live Phase A negative |

## Oracle results (the machine-executed part of this review)

* **Audit:** all four replicas' full recorded chains replayed through
  the independent re-implementation — every block verdict agrees, 1
  distinct tip hash across 4 replicas (see
  `verification-logs/poa-oracle-*.md` for the run of record).
* **Mutation matrix:** 12/12 single-rule mutants (wrong chain, height
  gap, broken linkage, time regression, future time, proposer out of
  range, off-slot proposer, phantom txids, duplicate signer, forged
  signer pk, malformed rows, stripped quorum) rejected with the correct
  rule id. Not one mutant slipped through as ACCEPT, and not one
  crashed the oracle.
* **Live replay differential (the IR-1 proof):** a tampered
  `blocks.jsonl` (off-slot proposer at h1) makes the real `ecyc-l1d`
  **refuse to boot** — `disk load failed: replay failed at block 1:
  off-slot proposer 2 (expected 1)` — while the untampered control
  chain boots and replays cleanly.

## Findings

### IR-1 (fixed + regression-proven) — disk replay validated a weaker rule set than live import

`node.rs::load_disk` replayed `blocks.jsonl` through
`chain::validate_block` only — skipping the `height == tip+1` and
`proposer == height mod N` checks that `add_sealed_block` enforces on
every network-imported block. Two import paths, two rule sets: a
tampered local block log could validate on boot that consensus would
refuse over the wire. Threat model is the local-disk trust boundary
(disk write access is already operator compromise), so this is a
consistency hole, not a remote exploit — but a replay must never
accept what the network never would.

**Fix:** `load_disk` now enforces the same height + proposer-rotation
rules before `validate_block` (node.rs, "IR-1 fix" comment). **Proof:**
the live replay differential above — tampered replay refuses to boot,
control boots. The snapshot-restore path (blocks at or below the
snapshot height) remains documented local trust.

### IR-2 (superseded by the 2-of-3 wiring) — `mark_pegout_executed` was unauthenticated state mutation

Before this review cycle, the RPC flipped a peg-out intent to
`executed` with NO signature, NO approval, NO caller identity: anyone
who could reach the RPC port could mark every pending payout executed,
silently disabling all bridge payouts (a pure liveness attack — no
theft, but a silent one). TVL caps never bounded this.

**Fix (as part of go-live item ②):** the RPC now requires a 2-of-3
authority approval bundle over `ECyc-L1/pegout/v1 ‖
sha256d(intent+btc_txid)`, identity-bound to genesis-registered keys,
verified by the consensus verifier — and fails closed when genesis
carries no authority set. The full negative matrix is exercised live
in acceptance Phase H on every battery run.

### IR-3 (found LIVE by the new Phase H, fixed + double regression-tested) — the `executed` flag was consensus state

The deepest finding of this review, found the way reviews are supposed
to find things: the FIRST full acceptance battery run that exercised
`mark_pegout_executed` (Phase H's positive 2-of-3 close) **split the
network** — `state.rs` folded the `executed` flag into the consensus
state root, so one node's local mark (val0, where the battery's RPC
landed) made its root diverge from all peers: val0 rejected block h234
(`state root 88663f33… != claimed 95c7066c…`) and wedged in a
rejection loop, silently stalling every subsequent battery phase that
talked to it (the four Phase G failures downstream of the fork).

The `executed` flag records a **Bitcoin-side ops fact** (the payout
broadcast). Consensus truth ends at the debited intent; whether the
bridge has paid is bookkeeping. Folding bookkeeping into the root made
the root a function of who you asked.

**Fix (three layers):**
1. `state.rs`: the fold commits `id|to_script|amount|l1_height` only —
   the intent (consensus) without the execution mark (ops).
   Regression unit test: `pegout_exec_flag_is_not_consensus` proves
   the root is invariant under the local mark AND still reacts to
   consensus fields.
2. `ecyc_bridge.py`: marks are now cache-coherent across ALL four
   replicas (the flag is node-local, so every node that serves
   `finalized_pegouts` must agree locally), plus a durable
   bridge-side `pegout-executed.json` record — the node-side cache
   resets on disk replay (blocks don't carry RPC marks, correctly
   so), so the BRIDGE keeps the durable truth and can never double-pay
   after a restart.
3. `acceptance_l1l2.py` Phase H step 10: after every 2-of-3 close,
   the battery now asserts all four replicas still agree (tip spread
   ≤ 2 blocks). The exact bug that produced this finding is now a
   permanent live invariant check.

### Notes (no action; documented limits)

* **`signed_heights` is in-memory only.** The once-per-height co-sign
  lock resets on restart; a restarted validator could co-sign a second
  conflicting block at the in-flight height. Bounded: the window is a
  single height and L2-attestation equivocation is slashable
  on-chain; block-sig equivocation is refused per-height but has no
  on-chain evidence type yet (Phase 2 — spec §4 states it).
* **Past clock skew stalls a proposer's own slot** (no symmetric
  allowance against the parent time). Liveness wart, ops-mitigated
  (chrony requirement now in the runbook) — see the params second-read
  F-4.
* **A replica that rejects its peers' chain has no automated
  resync** (it correctly refuses to follow a chain its rules reject;
  recovery is operator re-provisioning from a peer's data dir). The
  IR-3 fork made val0 a concrete example. Phase 2: snapshot download
  + replay verification.
* **Mempool eviction is one-strike:** a tx that cannot apply at the
  next height is evicted (spec'd policy; clients resubmit). Transient
  dependency chains get evicted and must be resubmitted — by design,
  but worth knowing operationally.

## Verdict

The PoA rule set itself survived the adversarial pass and the
independent re-implementation without a single acceptance rule broken
by design — 12/12 mutation classes rejected with the correct rule id.
The defects this review found were all at the rule SET'S EDGES where
consensus state met non-consensus code (disk replay, an ops RPC, an
ops flag in the root): exactly the blind spots a single author cannot
see alone. All three are fixed with regression tests that run in CI
(`cargo test`) and in the live battery (Phase H). The rule inventory
table above is the checklist for the external reviewer when one is
retained — every row points at the file, the oracle check id, and the
live proof that already exists.
