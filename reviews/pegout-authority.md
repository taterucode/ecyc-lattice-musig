# The 2-of-3 peg-out authority (wired — the design record)

Go-live gap ② closed on 2026-12-11: "wire the 2-of-3 peg-outs authority
(currently single key — TVL caps only bound it)". This is the design
record; the runbook § "Peg-out authority ops" is the operator view;
acceptance Phase H is the live evidence.

## Before (the honest state)

* `peg_out` debits the user on L1 and files the intent (consensus ✓).
* The bridge pulled finalized intents and paid from a SINGLE secp key
  (`bridge-hot.secp`): one key authorized, built and broadcast every
  Bitcoin payout.
* `mark_pegout_executed` closed the intent with NO authentication
  (see IR-2 in the PoA review).
* TVL caps (gateway env) bounded how much could be AT RISK, not who
  could MOVE it.

## After (what is enforced now, and where)

Two quorums, one ceremony — the control plane drives the funds plane:

### Control plane (L1, consensus verifier)

* **Keys:** 3 ECyc-SIS seeds (`auth{0,1,2}.seed`), pks registered in
  the genesis document exactly like validator keys
  (`--pegout-authority-keys <dir> --pegout-quorum 2` at make-genesis;
  shape + quorum-bounds sanity in `verify_genesis`).
* **Statement:** an approval is a signature over
  `ECyc-L1/pegout/v1 ‖ sha256d(canonical{amount, btc_txid, id,
  l1_height, to_script})` — 49 bytes, domain-separated from every
  other context (an approval can never replay as a tx, block sig, or
  committee attestation). The `btc_txid` binds the approval to the
  EXACT payout transaction — an approval cannot be reused for a
  different (e.g. redirected) spend of the same intent.
* **Verification:** `chain.rs::verify_pegout_approvals` — per approval:
  index in range, pk EQUALS the registered authority pk (identity
  binding, the validator rule), distinct indices (BTreeSet), certified
  ECyc-SIS verify. Below quorum → refuse. No authority set in
  genesis → refuse ("fail closed").
* **Enforcement point:** `mark_pegout_executed` (rpc.rs). The intent
  cannot be closed — and the bridge will never broadcast before
  closing — without the quorum.

### Funds plane (testnet4)

* **Wallet:** 2-of-3 P2WSH over `bridge-hot-{0,1,2}.secp`
  (`common.py::build_pegout_multisig`; witness
  `OP_2 pk0 pk1 pk2 OP_3 CHECKMULTISIG`; BIP-143 P2WSH sighash). No
  single secp key can move bridge funds.
* **Signing indices = approving indices:** the two lowest approving
  authority members' hot keys sign the witness. The txid is
  witness-independent, so members approve the txid BEFORE the witness
  pair is chosen — no chicken-and-egg.
* **Idempotency:** the candidate tx is deterministic (utxo set + fee +
  change rule); if the utxo set drifts before execution, the txid
  changes and the approvals are DISCARDED (they bind the old payout —
  never reused). In-flight raw txs are retried byte-identically (a
  re-broadcast is a no-op), and a durable `pegout-executed.json`
  bridge record prevents double payment across node replays/bridge
  restarts (node-side `executed` is a local cache that resets on
  replay — by design, it is not consensus state: see IR-3).

## Test evidence (all live on the devnet, re-run every battery)

* Rust unit test `pegout_authority_2of3_enforced`: 2-of-3 accepts;
  1 approval, duplicate index, foreign pk, forged/tampered sig,
  wrong-payout binding, and empty-authority fail-closed all reject.
* Acceptance Phase H: the intent lands and finalizes; zero-approval,
  single-approval, foreign-key, duplicate-member and wrong-payout
  execution attempts all REFUSED by the consensus verifier; the bridge
  endpoint refuses forged pks, tracks 0/2 → 1/2 → 2/2; the positive
  2-of-3 close executes — python-signed, rust-verified (a
  cross-implementation mirror proof); and the local mark does NOT
  fork the replicas (the IR-3 regression check).

## What is deliberately NOT claimed

* The end-to-end testnet4 broadcast with real funds requires a funded
  hot wallet — the sandbox cannot obtain tBTC (faucet attempts are
  recorded honestly in every Phase B run). The mainnet day-1 smoke
  test is a faucet-funded payout through the full 2-of-3. Everything
  short of the broadcast is exercised live.
* Key-loss bounds: one lost authority host removes one approval and
  one hot key — both quorums still function (2-of-3 tolerates one
  loss). Two lost hosts = payouts halt (fail closed) while funds
  remain in the multisig; recovery is a proof-gated upgrade path
  (72 h timelock), not an emergency key.
