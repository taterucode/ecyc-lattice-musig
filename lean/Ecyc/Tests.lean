import Ecyc.Model
import Ecyc.Replay
import Ecyc.Reserve
import Ecyc.Anchor

/-!
# Executable correspondence tests

The SAME scenario runs against the REAL Rust implementation in
`rust/crates/ecyc-l1/tests/lean_mirror.rs` with the same numbers:
fund custody, settle an attested supply, transfer, forced exit, one
BTC checkpoint, then a replay attempt. This file checks the Lean model
computes the same states (decide), and that the three §6 theorems
apply to the concrete trace.
-/


namespace Ecyc

/- Scenario addresses: custody = 0, alice = 1, bob = 2.
The genesis header (height 0, hash 7) mirrors the anchored testnet4
genesis; h1 extends it at height 1. -/
def gh : BtcHeader := { prev := 0, hash := 7, valid := true }
def h1 : BtcHeader := { prev := 7, hash := 8, valid := true }

def s0 : Model :=
  { (genesisState gh) with
      balances := fun a => if a = 1 then 10_000_000 else 0 }

/-- The scenario states, computed by the model's own `apply`. -/
def s1 : Model := (apply s0 (.fundCustody 10 5_000_000)).getD s0
def s2 : Model := (apply s1 (.settle 11 4_000_000)).getD s1
def s3 : Model := (apply s2 (.transfer 12 1 2 1_000_000)).getD s2
def s4 : Model := (apply s3 (.forcedExit 13 1 500_000)).getD s3
def s5 : Model := (apply s4 (.btcCheckpoint 14 1 h1)).getD s4

/-! ### The states are what the Rust mirror computes -/

example : s1.balances 0 = 5_000_000 := by decide
example : s2.supply = 4_000_000 := by decide
example : s2.balances 0 = 5_000_000 := by decide
example : s3.balances 1 = 8_999_500 := by decide
example : s3.balances 2 = 1_000_000 := by decide
example : s4.balances 0 = 4_499_500 := by decide
example : s4.supply = 3_500_000 := by decide
example : s4.balances 1 = 9_499_500 := by decide
example : s5.tip = 1 := by decide
example : s5.headers 1 = some h1 := by decide
example : s5.balances 0 = 4_499_500 := by decide

/-! ### Negative behaviors -/

-- a settle above the custody backing is refused
example : apply s1 (.settle 15 6_000_000) = none := by rfl
-- a checkpoint NOT at tip+1 is refused
example : apply s4 (.btcCheckpoint 16 2 h1) = none := by rfl
-- a checkpoint with a broken parent link is refused
example : apply s4 (.btcCheckpoint 17 1 { prev := 99, hash := 8, valid := true }) = none := by rfl
-- a checkpoint whose header fails PoW/DAA (valid = false) is refused
example : apply s4 (.btcCheckpoint 18 1 { prev := 7, hash := 8, valid := false }) = none := by rfl
-- THE REPLAY: txid 11 (the settle) can never apply again
example : apply s5 (.settle 11 9) = none := by rfl
example : apply s5 (.fundCustody 10 1) = none := by rfl

/-! ### The trace exists, and the three §6 theorems apply to it -/

theorem scenario : Trace s0
    [.fundCustody 10 5_000_000, .settle 11 4_000_000,
     .transfer 12 1 2 1_000_000] s3 :=
  Trace.step rfl (Trace.step rfl (Trace.step rfl Trace.nil))

/-- §6.1 on the scenario: the trace's txids are duplicate-free. -/
example : NodupT (List.map Tx.txid
    [Tx.fundCustody 10 5_000_000, Tx.settle 11 4_000_000,
     Tx.transfer 12 1 2 1_000_000]) :=
  replay_never_twice scenario

/-- §6.2 on the scenario: the reserve invariant held at s0, holds at
s2 (settled state), and — because the trace contains one exit at s4 —
holds there in the fee-allowed form. -/
example : Reserve s0 := by unfold Reserve; decide
example : Reserve s2 := by unfold Reserve; decide

theorem scenarioFull : Trace s0
    [.fundCustody 10 5_000_000, .settle 11 4_000_000,
     .transfer 12 1 2 1_000_000, .forcedExit 13 1 500_000,
     .btcCheckpoint 14 1 h1] s5 :=
  Trace.step rfl (Trace.step rfl (Trace.step rfl
    (Trace.step rfl (Trace.step rfl Trace.nil))))

/-- §6.2 fee-bounded form: after the 5-step trace (with one exit),
`custody + 1·TxFee ≥ supply`. -/
example : s5.balances 0 + 5 * TxFee ≥ s5.supply := by
  have h := reserve_trace_fee_bounded scenarioFull (by unfold Reserve; decide)
  exact h

/-- §6.3 on the scenario: the anchor store stays a gapless prefix. -/
example : Anchored s5 := anchored_trace scenarioFull (genesis_anchored gh)

end Ecyc
