import Ecyc.Model
import Ecyc.Replay
import Ecyc.Reserve
import Ecyc.Anchor
import Ecyc.Tests

/-!
# ECyc-L1 formal model of the chain (Lean 4, core-only)

The three §6 first lemmas of `specs/ecyc-l1.md`:

* `Ecyc.Replay.replay_never_twice` — the applied-txid replay lemma
* `Ecyc.Reserve.reserve_step` / `reserve_trace_*` — the reserve
  invariant (`custody ≥ l2_supply`) as an inductive invariant
* `Ecyc.Anchor.checkpoint_extends` / `anchored_trace` — the BTC
  anchor chain-extension lemma

Build: `lake build` (Lean 4.36, no dependencies).
Scope and honest caveats: `MODELING.md`.
-/
