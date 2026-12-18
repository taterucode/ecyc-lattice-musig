/-!
# ECyc-L1 chain fragment — the small-step model

A faithful functional model of `rust/crates/ecyc-l1/src/state.rs::apply_tx`
covering exactly the rule set behind the three intended first lemmas of
`specs/ecyc-l1.md §6` (replay, reserve invariant, anchor extension).

Rust correspondence map:

| Lean                     | Rust                                              |
|--------------------------|---------------------------------------------------|
| `Model.applied`          | `ChainState.applied_txids` (BTreeSet)             |
| `Model.balances`         | `ChainState.accounts`                             |
| `Model.custody`          | `ChainParams.custody_addr`                        |
| `Model.supply`           | `L2State.supply[seq]` (latest attested supply)    |
| `Model.headers`          | `ChainState.btc_headers` (height → header)         |
| `Model.tip`              | `ChainState.btc_tip_height`                       |
| `Tx` constructors        | the tx-type match arms of `apply_tx`              |
| `apply`                  | `apply_tx` (replay check first, insert on success) |
| `Trace`                  | a block's tx sequence / the chain history         |

Modeling decisions (the honest caveats — see `MODELING.md`):

* identifiers (addresses, txids, header hashes) are `Nat` — opaque
  injective numbers; their concrete hex forms are irrelevant to the
  three lemmas;
* `apply` takes an ALREADY-AUTHORIZED transaction — `verify_author`
  is upstream and orthogonal to these lemmas;
* PoW + BIP-94 DAA validity is an abstract boolean on the header
  (`BtcHeader.valid`); linkage is modeled concretely (`hdr.prev =
  parent.hash`); sha256d/u256 correctness is a separate refinement
  target;
* time, the go-live gate and the L1 including height do not appear:
  none of the three lemmas depends on them;
* fees: `TxFee` is charged exactly where `apply_tx` charges it;
* custody-key discipline: plain `transfer`/`pegOut` debits of the
  custody account are refused by the model (`src ≠ custody`); the
  custody account moves only through the protocol steps
  (`fundCustody`, `forcedExit`) — mirroring the bridge's exclusive
  control of that key;
* `u64` is modeled by `Nat` (no wrap-around; the Rust code's
  `checked_add` rejections make the model's unbounded arithmetic
  strictly more permissive, which makes these theorems STRONGER).
-/

namespace Ecyc

/-! `Nat` plays every identifier role: sats amounts, addresses, txids,
header hashes (see the module doc for the abstraction). -/

/-- Abstract Bitcoin header: parent hash, own hash, and the result of
the (abstracted) PoW + BIP-94 validity computation. -/
structure BtcHeader where
  prev : Nat
  hash : Nat
  valid : Bool
  deriving DecidableEq

/-- The modeled transaction types (a subset of the seven, exactly the
ones the three lemmas need; the constructor's first field is always
the txid, as every L1 tx has one). -/
inductive Tx where
  /-- user-to-user transfer (`src ≠ custody` — custody-key discipline) -/
  | transfer      : Nat → Nat → Nat → Nat → Tx
  /-- gateway funding of the custody backing pool -/
  | fundCustody   : Nat → Nat → Tx
  /-- L2 settlement attesting a new supply (hard reserve check) -/
  | settle        : Nat → Nat → Tx
  /-- trustless forced exit: custody → user; supply drops by `amt` -/
  | forcedExit    : Nat → Nat → Nat → Tx
  /-- user peg-out intent: debit user, file intent; no custody move -/
  | pegOut        : Nat → Nat → Nat → Tx
  /-- BTC anchor checkpoint: (txid, claimed height, header) -/
  | btcCheckpoint : Nat → Nat → BtcHeader → Tx
  deriving DecidableEq

/-- `state.rs`: burned fee per transaction (live profile). -/
def TxFee : Nat := 500

/-- `state.rs`: peg-out dust floor (live profile). -/
def DustSats : Nat := 10_000

def Tx.txid : Tx → Nat
  | .transfer i _ _ _ => i
  | .fundCustody i _ => i
  | .settle i _ => i
  | .forcedExit i _ _ => i
  | .pegOut i _ _ => i
  | .btcCheckpoint i _ _ => i

/-- The consensus state — only the tables the three lemmas talk about. -/
structure Model where
  balances : Nat → Nat
  applied : List Nat
  custody : Nat
  supply : Nat
  headers : Nat → Option BtcHeader
  tip : Nat

/-- Point update of the balance table (BTreeMap insert semantics). -/
def updBal (m : Nat → Nat) (a : Nat) (v : Nat) : Nat → Nat :=
  fun x => if x = a then v else m x

/-! ## The per-rule transition function

`applyCore` is the body of `apply_tx`'s `match`: every arm's guards are
the code's guards, in the code's order. It does NOT touch `applied` —
`apply` below performs the replay refusal (first line of `apply_tx`,
state.rs:320) and the applied-txid insert on success (state.rs:894),
exactly like the Rust function.
-/

/-- The anchor-validation half of the checkpoint rule. Linkage is
concrete (`hdr.prev = parent.hash`); PoW + BIP-94 DAA validity is the
abstract `hdr.valid` (see MODELING.md). -/
def anchorValid (s : Model) (claimed : Nat) (hdr parent : BtcHeader) : Option Model :=
  if hdr.prev ≠ parent.hash then none
  else if ¬ hdr.valid then none
  else some { s with
      headers := fun k => if k = claimed then some hdr else s.headers k,
      tip := claimed }

/-- The btc_checkpoint rule with the parent lookup explicit — the
claimed height must be exactly tip+1 and the parent header must be
already anchored (state.rs:513–572). -/
def checkAnchor (s : Model) (claimed : Nat) (hdr : BtcHeader) : Option Model :=
  match s.headers (claimed - 1) with
  | none => none
  | some parent => anchorValid s claimed hdr parent

def applyCore : Model → Tx → Option Model
  | s, .transfer _ src dst amt =>
      if src = s.custody then none
      else if amt = 0 then none
      else if s.balances src < amt + TxFee then none
      else some { s with
          balances := updBal
              (updBal s.balances src (s.balances src - (amt + TxFee)))
              dst (s.balances dst + amt) }
  | s, .fundCustody _ amt =>
      some { s with
          balances := updBal s.balances s.custody (s.balances s.custody + amt) }
  | s, .settle _ newSupply =>
      if s.balances s.custody < newSupply then none
      else some { s with supply := newSupply }
  | s, .forcedExit _ who amt =>
      if amt = 0 then none
      else if who = s.custody then none
      else if s.balances s.custody < amt + TxFee then none
      else some { s with
          balances := updBal
              (updBal s.balances s.custody
                (s.balances s.custody - (amt + TxFee)))
              who (s.balances who + amt),
          supply := s.supply - amt }
  | s, .pegOut _ src amt =>
      if src = s.custody then none
      else if amt < DustSats then none
      else if s.balances src < amt + TxFee then none
      else some { s with
          balances := updBal s.balances src (s.balances src - (amt + TxFee)) }
  | s, .btcCheckpoint _ claimed hdr =>
      if claimed ≠ s.tip + 1 then none
      else checkAnchor s claimed hdr

/-- `apply_tx`, structurally: the global applied-txid replay refusal
comes FIRST; on success the txid is inserted (a txid may apply once,
ever — spec §2.5). -/
def apply (s : Model) (tx : Tx) : Option Model :=
  if tx.txid ∈ s.applied then none
  else
    match applyCore s tx with
    | none => none
    | some s2 => some { s2 with applied := s.applied ++ [tx.txid] }

/-! ## Traces

A trace is any sequence of successful steps — the tx list of a block
(or the concatenation over the chain history).
-/

inductive Trace : Model → List Tx → Model → Prop
  | nil {s} : Trace s [] s
  | step {s s' s'' tx txs} :
      apply s tx = some s' → Trace s' txs s'' → Trace s (tx :: txs) s''

/-! ## The boot state

The live genesis anchors the real testnet4 header at height 0
(`btc_tip_height = 0` with block 0 stored) — the model's boot state
does the same with an abstract genesis header.
-/

def genesisState (g : BtcHeader) : Model :=
  { balances := fun _ => 0
    applied := []
    custody := 0
    supply := 0
    headers := fun k => if k = 0 then some g else none
    tip := 0 }

end Ecyc
