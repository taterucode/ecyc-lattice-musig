# ECyc-L1 formal model (Lean 4)

The three first lemmas of `specs/ecyc-l1.md §6`, proven:

* `Ecyc.Replay.replay_refused` / `replay_never_twice` — the
  applied-txid replay lemma (trace form: duplicate-free txid lists).
* `Ecyc.Reserve.reserve_step` / `reserve_trace_noexit` /
  `reserve_trace_fee_bounded` — the reserve invariant
  (`custody ≥ l2_supply`), inductive over the transfer/settle rules,
  with the exact exit-fee erosion bound (`custody + n·TxFee ≥ supply`
  after a trace of length n).
* `Ecyc.Anchor.checkpoint_extends` / `anchored_trace` — the BTC anchor
  chain-extension lemma (an accepted checkpoint extends the anchored
  store by exactly one header at tip+1; the store stays a gapless
  prefix 0..tip).

## Build & verify

    # Lean 4.36 via the pinned lean-toolchain (elan installs it)
    lake build                       # must end: Build completed successfully
    lake env lean /tmp/axioms.lean    # optional: #print axioms checks (see MODELING.md)

No dependencies (pure Lean core — no Mathlib), builds offline.

## Layout

* `Ecyc/Model.lean` — types + the small-step semantics (`applyCore`
  mirrors `state.rs::apply_tx`'s match arm-for-arm; `apply` adds the
  replay refusal and the applied-txid insert where the Rust has them)
* `Ecyc/Replay.lean` — lemma 1 + the `core_*_inv` inversion lemmas
  shared by the other two proofs
* `Ecyc/Reserve.lean` — lemma 2
* `Ecyc/Anchor.lean` — lemma 3
* `Ecyc/Tests.lean` — the executable mirror scenario (`decide`-checked)
* `MODELING.md` — the honest scope: what is modeled, every
  abstraction, and what "linkage" does and does not mean here

The Rust twin of `Tests.lean` is
`rust/crates/ecyc-l1/tests/lean_mirror.rs` (the real `apply_tx`,
same scenario, same numbers).
