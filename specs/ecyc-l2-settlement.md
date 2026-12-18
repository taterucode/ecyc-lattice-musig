# ECyc L2 settlement — the programmable layer, secured on the L1-equivalent

**Status:** Draft · **Companion to:** `specs/ecyc-l1.md` · **Reference implementation:** `l1ops/ecyc_l2d.py` (engine + sequencer), `rust/crates/ecyc-l1` (verification) · **Tests:** acceptance Phase C (11 checks)

## 1. Abstract

All complexity — AMM swaps, perp vAMM positions, shielded commitments,
instant transfers — lives on L2. The L2 is a deterministic state
machine whose batches settle onto the L1-equivalent via
`settle_l2` transactions, each carrying the full operation log and a
quorum of ECyc-SIS committee attestations that L1 consensus verifies
with the certified path. A full-reserve invariant ties L2 supply to
L1 custody balances; exits are L1 transfers executed only after the
batch settles.

## 2. Formal types

```
Op         = { op: tag, user: Addr, amount: Sats, ... }   -- deterministic
Engine     = { accounts: Addr→Sats, syn: Addr→Sats, amm: {x,y},
              perp: {margin, positions}, notes: Cm→{amount,to}, nf: Set }
Root       = hex32   -- hash-chain fold over canonical engine items
Batch      = { seq, prev_root, root, ops_digest, ops: [Op], sigs: [CommitteeSig] }
```

## 3. Operation semantics (deterministic)

| op | rule |
|---|---|
| `deposit` | accounts[u] += amount (after the custody leg is APPLIED on L1 — the gateway enforces this ordering) |
| `withdraw` | accounts[u] ≥ amount; accounts[u] −= amount; L1 exit executed post-settlement |
| `transfer` | accounts[u] ≥ amount; move |
| `swap buy_syn` | y′ = x·y/(x+amt); accounts −= amt; syn += (y−y′) |
| `swap sell_syn` | x′ = x·y/(y+amt); syn −= amt; accounts += (x−x′) |
| `perp_open` | mark = y·1e6/x; margin = ⌈|qty|·mark/(lev·1e6)⌉ (min 500); escrow margin |
| `perp_close` | qty sign must oppose the position; pnl = (mark−entry)·closed·dir/1e6; release margin ∝ closed |
| `shield` | commitment = sha256(blinding‖amount‖addr); accounts −= amount; notes[cm] = {amount, to} |
| `unshield` | nf unseen; pop note; accounts[to] += amount |

State root: `Root = fold(sha256, sorted canonical items)` over
accounts, syn, amm, perp, notes — a hash chain, cheap and
deterministic; the batch commits to it.

## 4. Settlement protocol

1. Sequencer applies pending ops to a copy of the engine.
2. `ops_digest = sha256(canonical ops)`; `new_root = engine' root`.
3. Every validator signs
   `"ECyc-L1/l2/v1" ‖ sha256d(seq‖prev_root‖new_root‖ops_digest)`
   via `sign_batch` (they enforce `seq = l1.seq+1` and
   `prev_root = l1.root` — the same objective rules the L1 enforces).
4. `settle_l2` submitted with the quorum (≥3) of signatures; L1
   verifies each attestation cryptographically, then applies the
   settlement.
5. The sequencer commits its engine ONLY after the L1 tx is applied
   (a stalled batch is retried, never assumed).

## 5. State-management guide

* The sequencer persists engine + pending to `l2-state.json` after
  every mutation and settlement (atomic tmp+rename).
* On boot the sequencer ADOPTS the L1-settled `(seq, root)`
  (`sync_from_l1`); a stale or missing local state resets balances to
  the settled truth. Production bootstrap re-executes the on-chain
  op log (settle_l2 stores the full ops array; see specs/ecyc-l1.md §2.7).
* Liveness: single sequencer (Phase 1); the deterministic engine and
  the on-chain op log make the sequencer replaceable by anyone who can
  re-execute.

## 6. Security requirements and honest limits

* Reserve invariant (checked every batch and in the acceptance):
  `L1 balance(custody) ≥ L2 total supply` (accounts + perp margin +
  shielded notes). Exits can only reduce L2 supply — the invariant is
  inductive.
* Signature reuse across different batches is impossible: the
  commitment includes seq, roots and the ops digest.
* **Phase 1 model is committee attestation, not validity proofs.** The
  sequencer could propose an invalid transition that honest validators
  would still attest (they check seq/root chaining, not execution).
  Mitigations: the full op log is on-chain (anyone can detect and
  publish fraud), the engine is deterministic, the reserve invariant
  bounds capital flight to the custody model. Fraud/validity proofs
  (the ECyc-SIS obfuscator's circuit path or an execution trace
  proof) are the documented Phase 2 — stated plainly, not hand-waved.

## 7. Live evidence (acceptance Phase C)

Deposits, transfers, swaps (both directions at constant-product),
perp open/close with realized PnL, shield/unshield via nullifiers,
settlement on L1 with a 4-of-4 committee, full-reserve exit to L1,
bogus settlements (no committee sigs) rejected, L2 overspend rejected
deterministically.
