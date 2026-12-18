# MODELING.md — what the Lean model claims, and what it does not

The Lean 4 development in this directory (built by `lake build`, no
dependencies beyond Lean core 4.36) proves the three "intended first
lemmas" that `specs/ecyc-l1.md §6` flagged for the Rust L1:

| §6 target | Theorem | Statement |
|---|---|---|
| (1) applied-txid replay | `Ecyc.Replay.replay_never_twice` | along any valid trace, `txs.map txid` is duplicate-free |
| (2) reserve invariant | `Ecyc.Reserve.reserve_step` (+ `reserve_trace_noexit`, `reserve_trace_fee_bounded`) | `custody ≥ l2_supply` is inductive over the transfer/settle rules; exits erode the margin by exactly one fee |
| (3) anchor chain extension | `Ecyc.Anchor.checkpoint_extends` (+ `anchored_trace`, `Anchored`) | an accepted checkpoint extends the anchored store by exactly one header at `tip+1`; the store stays a gapless prefix `0..tip` |

All proofs depend only on Lean's three standard logical axioms
(`propext`, `Classical.choice`, `Quot.sound`) — verified via
`#print axioms`; there is no `sorry` anywhere in the build.

## The Rust correspondence

`Ecyc/Model.lean` mirrors `rust/crates/ecyc-l1/src/state.rs` rule for
rule: `applyCore` is the `match` of `apply_tx` (same guards, same
order), `apply` adds the replay refusal (state.rs:320) and the
applied-txid insert (state.rs:894) exactly where the Rust function has
them. The executable mirror of both sides on the same scenario is
`Ecyc/Tests.lean` (this file, `decide`-checked) and
`rust/crates/ecyc-l1/tests/lean_mirror.rs` (the real chain, same
numbers, same assertions).

## Modeling decisions (each one honest about its direction)

1. **Identifiers are `Nat`.** Addresses, txids and header hashes are
   opaque injective numbers; their concrete hex forms cannot affect
   the three lemmas (only equality matters, and distinctness of
   hashes is inherited from the sha256d/blake3 collision assumptions
   of the underlying scheme).

2. **`u64` is `Nat`** — no wrap-around. The Rust code's `checked_add`
   rejections make it STRICTER than the model, so the theorems hold
   a fortiori in the code.

3. **Authorized transactions.** `apply` receives an
   already-authorized tx; `verify_author` (the ECyc-SIS signature
   path) is upstream and is Lean-certified separately by the ECyc-SIS
   v3 dossier.

4. **PoW + BIP-94 DAA are abstracted** as `BtcHeader.valid` (a
   boolean carried per header). Linkage is modeled concretely
   (`hdr.prev = parent.hash`), as is the height rule (`claimed = tip +
   1`, parent must be anchored) — these are the parts the §6.3 lemma
   is about. The sha256d/u256 computations themselves are a separate
   (mechanical, decidability-friendly) refinement target.

5. **Custody-key discipline.** The model refuses plain
   `transfer`/`pegOut` debits of the custody account and forced exits
   that pay the custody account itself: on the real chain the custody
   key is exclusively the bridge gateway's (runbook § Peg-out
   authority ops), and the gateway never moves backing funds except
   through the modeled protocol steps. Consensus does NOT enforce
   this — it is key-custody discipline, and this is the honest place
   the reserve invariant's trust model rests.

6. **The exit-fee finding.** `apply_tx` charges the forced-exit fee
   to the custody pool (`debit(cust, amount + fee)` while the user's
   L2 supply drops by exactly `amount`). Consequently `custody ≥
   supply` is NOT preserved by exits — each exit erodes the margin by
   at most one `TxFee`. The theorems state exactly this:
   exit-free traces preserve the invariant (`reserve_trace_noexit`),
   arbitrary traces preserve the fee-allowed form
   (`custody + n·TxFee ≥ supply` for n the trace length,
   `reserve_trace_fee_bounded`). The gateway tops the pool up on
   peg-ins; the settle rule hard-rejects any attested supply above
   backing, so the margin is re-established at every settlement.

7. **Fees.** `TxFee = 500`, `DustSats = 10_000`, matching the live
   profile params (`reviews/live-profile-params-second-read.md`).

8. **Not modeled (out of scope for the first lemmas, by §6's own
   scoping):** the committee-quorum verification of `settle_l2`
   (signatures — upstream ECyc-SIS certification), `attest`, ladder /
   challenge state, safe mode, the mempool (a node-local concern),
   and time (none of the three lemmas depends on it — time enters
   `apply_tx` only as a parameter).

## What "linkage" means here — and what it does not

This is a proof about a faithful MODEL of the Rust rules, plus an
executable mirror pair (same scenario, same numbers, checked on both
sides by `decide` in Lean and by real `apply_tx` calls in Rust). It
is not a verified extraction or a refinement proof linking the Rust
binary to the Lean terms by construction; that is the documented
next step (spec §6's "directly decidable-friendly" roadmap: the
fold_root commitments and BIP-94 DAA as bounded-integer algorithms,
then a generated correspondence). What it buys today: the three
consensus properties the auditors called "intended first lemmas" now
have machine-checked proofs over the written-down semantics, with
every modeling assumption explicit in this file.
