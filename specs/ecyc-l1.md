# ECyc-L1 — the minimal post-quantum settlement layer (L1-equivalent)

**Status:** Draft · **Layer:** ECyc-L1 consensus · **Title:** ECyc-L1: minimal PQ settlement with Bitcoin SPV anchoring · **Author:** William Ashioya · **Discussion:** this repo / bitcoin-dev · **Reference implementation:** `rust/crates/ecyc-l1` (`ecyc-l1d`, `ecyc-wallet`) · **Tests:** 22 in-crate + 1 chain-integration + 10 fuzz-loop (`cargo test --release -p ecyc-l1`) + the `l1ops/acceptance_l1l2.py` battery (phases A–H) + the spec-derived PoA oracle (`l1ops/poa_oracle.py`)

> Form factor follows BIP-SHRINCS (bitcoin/bips PR #2407): formal
> types, exact operator semantics, a state-management guide, security
> requirements with estimator references, an in-tree reference
> implementation, and tests — written to be translatable to Lean 4.

## 1. Abstract

ECyc-L1 is a deliberately minimal, post-quantum settlement layer
("L1-equivalent"). Its consensus verifies **exactly one** signature
scheme — ECyc-SIS v3 (s = 3, ℓ = 16, Module-SIS over coupled 2-cycle
rings; the certified path `verify_same_ring` + sound CRT companion) —
and **exactly seven** transaction types. It anchors the real Bitcoin
testnet4 header chain by SPV (PoW + linkage + BIP-94 DAA, all
recomputed in consensus), settles a programmable L2 by committee
attestation, and records curve-continuation bindings between existing
secp256k1 keys and post-quantum accounts. Everything more complex
than a settlement primitive lives on L2 by design.

## 2. Specification

### 2.1 Formal types

```
Seed32        = bytes(32)                          -- matrix / key seeds
Coeff         = i64                                  -- ring coefficient
Poly          = Coeff[256]                           -- R_q element (d = 256)
PublicKey     = Poly[3]                              -- pk (s = 3)
Response      = Poly[16]                            -- z (ℓ = 16)
Chamber       = Coeff[3][256]                       -- r_hi commitment
Sig           = { pk: PublicKey, r_hi: Chamber, z: Response }
Addr          = hex20                               -- blake3("ECyc-L1/addr/v1" ‖ A_seed ‖ pk)[0..20]
Sats          = u64                                  -- pegged BTC, 1e8 per BTC
Txid          = hex32                                -- sha256d(canonical body), natural order
BlockHash     = hex32                                -- sha256d(canonical core)
Script        = hex                                  -- Bitcoin scriptPubKey
BtcHeader     = { version:i32, prev:hex32, merkle:hex32, time:u32, bits:u32, nonce:u32 }
```

### 2.2 Transactions (the only seven)

| # | type | fields | authority |
|---|---|---|---|
| 1 | `transfer` | from, to, amount | `from` |
| 2 | `register_deposit` | from, script | `from` |
| 3 | `pegin_claim` | depositor, tx_hex, vout, block_height, merkle[], pos | `depositor` |
| 4 | `peg_out` | from, to_script, amount — **or** `mode:"l2_forced"` (see §2.2.1) | `from` |
| 5 | `btc_checkpoint` | height, header(160 hex) | any account |
| 6 | `settle_l2` | seq, prev_root, new_root, ops_digest, sigs[], ops[] + optional merkle_root, supply_sats (§2.2.2) | submitter + committee |
| 7 | `attest` | tagged payload union (§2.2.3) | `declarer` |

Any other type is refused with:
`unknown tx type '<t>' — L1 is minimal by design; complex operations belong to L2`.
That refusal string is a design invariant, not an error message.

#### 2.2.1 `peg_out mode:"l2_forced"` — the trustless exit (typed payload)

`from` (== author), `mode:"l2_forced"`, `amount`, `l2_seq`, `pos`,
`merkle[]` (sibling path, hex digests). Consensus: leaf item
`"acc|{from}|{amount}"`, leaf hash
`SHA-256("ECyc-L1/l2leaf/v1" ‖ item)`, fold
`SHA-256("ECyc-L1/l2m" ‖ a ‖ b)` (duplicate-last-odd) must reach
`l2.merkle[l2_seq]` of a FINAL root (`l2_seq ≤ l2.seq − (finality_k−1)`),
nullifier `SHA-256("ECyc-L1/l2exit/v1" ‖ item ‖ l2_seq_be)` unspent,
custody debits `amount+fee`, exiter credits `amount`. Never frozen by
safe mode — the no-deadlock promise.

#### 2.2.2 `settle_l2` payload extension (exit tree + reserve witness)

Optional `merkle_root` (32-byte hex) — the account-tree root for that
batch (stored per-seq in `l2.merkle`); optional `supply_sats` — the
attested L2 supply: consensus REQUIRES
`balance(custody_addr) ≥ supply_sats` (the on-chain reserve
invariant; a violating batch is rejected outright).

#### 2.2.3 `attest` — the tagged payload union (one slot, seven kinds)

All signed by `declarer` (the ONE ECyc-SIS v3 path, TX_DOMAIN ‖ txid):

| kind | payload | consensus effect |
|---|---|---|
| `curve_cont` (default) | secp_pubkey, msg, ecdsa_der | PQ↔secp binding record |
| `slashing_evidence` | val_id, sig_a{seq,prev_root,new_root,ops_digest,sig}, sig_b{...} | two verifying sigs from one registered pk, same seq, different roots → slash up to the deposit cap, bounty to declarer |
| `challenge_claim` | tier, witness{z[] \| msg_index,sig} | tier 0–2: SIS kernel check vs the deterministic instance; tier 3: designated-key forgery → payout + (tier 2: alert / tier 3: safe-mode freeze) |
| `nonce_leak` | tier, msg_a, msg_b, sig_a, sig_b | same-r_hi different-z verifying pair → lock "signer" + tier bounty |
| `norm_leak` | tier, msg_index, sig | verifying sig with out-of-box z → lock "verifier" + tier bounty |
| `diff_duel` | tier, msg_index, sig, cpp_verdict, oracle_sig | Rust verdict recomputed on-chain; oracle-attested C++ divergence → lock affected path |
| `proof_upgrade` | bundle_hash, acceptance_root, estimator_bits (≥128), params{n,k,q,beta}, deposit | escrowed deposit, deterministic activation at `height + upgrade_timelock_blocks` (live: 4320 = 72 h) |
| `counter_proof` | witness{z[]} | solved SIS instance at the upgrade's OWN params, bound to the bundle hash → upgrade rejected, deposit slashed to the counter |

Domain separation (BLAKE3/SHA-256 tags, defined once in
`tx.rs`/`challenge.rs`/`merkle.rs`):
`ECyc-L1/tx/v1`, `ECyc-L1/blk/v1`, `ECyc-L1/l2/v1`,
`ECyc-L1/l2leaf/v1`, `ECyc-L1/l2m`, `ECyc-L1/l2exit/v1`,
`ECyc-L1/chal/v1`, `ECyc-L1/leak/v1`, `ECyc-L1/duel/v1`,
`ECyc-L1/upg/v1`, `ECyc-L1/addr/v1`, `ECyc-L1/pop/v1`.
Challenge-ladder keys derive ONLY under the chal domain — never
colliding with validator/bridge/sequencer/user spaces.

#### 2.2.4 Safe mode (freeze semantics)

Triggered in consensus by: a valid tier-3 challenge claim, or a
reserve-invariant break (any peg-out exit that finds custody
underfunded is also a hard reject + the freeze event).
Frozen: `peg_out` (bridge mode), `register_deposit`, `pegin_claim`,
`settle_l2`, `proof_upgrade`. Always operational: `transfer`,
`peg_out mode:"l2_forced"`, all challenge/counterproof/slashing
claims. The lock table (`challenge.locks`) freezes `settle_l2` while a
"signer" lock is present (nonce leak / duel) — cleared only by an
activated proof upgrade.

### 2.3 Canonical encoding & identifiers

Bodies are JSON objects with **sorted keys** and compact separators;
`Txid = sha256d(canonical(body))` in natural byte order. Bitcoin-side
hashes (headers, txids, merkle) use Bitcoin's little-endian display
convention.

### 2.4 Signature binding (the ONE crypto path)

Every transaction is authorized by ECyc-SIS over
`"ECyc-L1/tx/v1" ‖ Txid_bytes`; every block by
`"ECYC-L1/blk/v1" ‖ BlockHash_bytes`; every L2 attestation by
`"ECyc-L1/l2/v1" ‖ sha256d(seq‖prev_root‖new_root‖ops_digest)`.
Verification is `verify_same_ring` **and** `export_witness` +
`verify_in_crt_companion` (the Lean-certified sound path); a block
signature's public key must EQUAL the genesis-registered validator key
(identity binding, not self-declaration).

### 2.5 Consensus

* PoA, validator set fixed in genesis (4 validators, quorum 3 of
  distinct ECyc-SIS block signatures).
* Proposer: `validator[height mod N]`; off-slot proposals are never
  co-signed (validators refuse) and never imported.
* Block validity: parent = finalized tip; time strictly increasing and
  ≤ now+120s; all txs apply cleanly to the parent state; the resulting
  state root equals `core.state_root`; quorum of valid signatures.
* Finality: deterministic, K = 3 blocks (live profile: 3 minutes
  at 60 s; the devnet profile also runs K = 3 so both paths test the
  same rule — F-2 in the params second-read fixed two documents that
  said K = 2).
* Mempool policy: a transaction that fails assembly at the next height
  is **evicted** (no armed transactions linger for future balances).
* Replay protection: global applied-txid set (a txid may apply once,
  ever).

### 2.6 Bitcoin anchor (SPV, in consensus)

`btc_checkpoint` accepts only the tip+1 header; consensus recomputes
linkage, PoW (`hash < target(bits)`, target within the testnet4 pow
limit), and BIP-94 difficulty: constant bits off-boundary, the
20-minute exception (bits = 0x1d00ffff), and boundary retargets from
the FIRST block of the previous period with the factor clamped to
[1/4, 4x]. Peg-in claims verify the full raw Bitcoin transaction
(txid recomputed, witness-stripped), its merkle fold against an
anchored header, and the output script against the depositor's
registered script. Nothing is trusted from the submitter.

### 2.7 L2 settlement (committee attestation, Phase 1)

`settle_l2` carries the full op log; consensus verifies the committee
quorum over the batch commitment and enforces `seq = l1.seq + 1`,
`prev_root = l1.root`. The execution engine is deterministic and the
op log is on-chain, so any party can re-execute and compare roots.
Phase 2 (fraud/validity proofs) is the documented upgrade; no claim of
trustless execution is made for Phase 1.

## 3. State-management guide (docs/state.md equivalent)

* Validator identity: 32-byte seed file, `--val-seed-file`; devnets
  may use deterministic seeds; the live profile REQUIRES out-of-band
  seed files (never generated on the launch host without ceremony).
* Rejection-sampled signing mutates no signer state (the nonce stream
  is a pure function of key_seed ⊕ context) — signers are re-entrant
  and stateless.
* Node persistence: `blocks.jsonl` (append-only, full blocks) +
  `snapshot.json` every 20 blocks (validated replay on boot); the
  mempool is NOT persisted (clients resubmit; the gateway re-submits
  and waits for `tx_applied` before crediting L2).
* The sequencer syncs `(seq, root)` from the L1 chain on boot — the
  L1 is the settlement truth (production bootstrap re-executes the
  on-chain op log).
* Peg-outs execute only after L1 finality (K blocks) and are marked
  `executed` on L1 after the Bitcoin broadcast.

## 4. Security requirements

| Property | Mechanism | Bar |
|---|---|---|
| Block/tx forgery | ECyc-SIS v3 (Module-SIS, coupled 2-cycle) | estimator: ≥2^167.6 cl rewind (SECURITY_ESTIMATES §8) |
| Signature soundness | same-ring + CRT companion (Lean machine-checked structure theorems; zero-wrap coupling ×4.0 margin) | see v3 audit |
| BTC anchor forgery | SPV in consensus (PoW + DAA + merkle), no submitter trust | Bitcoin testnet4 PoW |
| L2 settlement | committee quorum (3-of-4 ECyc-SIS), seq/root chaining | same as block forgery |
| Curve continuation | on-chain ECDSA is DATA (re-verifiable by anyone); L1 consensus stays single-scheme | — |

**Honest limits** (Phase 1, stated plainly): the PoA validator set is
fixed (no on-chain rotation); proposer liveness assumes
an online validator (view-change is Phase 2); peg-out execution
requires a **2-of-3 authority quorum** (genesis-registered ECyc-SIS
keys, approvals verified by the consensus verifier — wired, not
merely documented: `chain.rs::verify_pegout_approvals` + fail-closed
`mark_pegout_executed` + a 2-of-3 P2WSH hot wallet); block-equivocation
slashing covers L2 attestations (block co-sign equivocation is
refused per-height but carries no on-chain slashing evidence type
yet — Phase 2); L2 execution is committee-attested, not
validity-proven; no Fiat–Shamir ROM proof exists for the composed
scheme (inherited from the v3 dossier).

## 5. Reference implementation & tests

`rust/crates/ecyc-l1` — std-only networking (no async runtime), the
`ecyc-sig`/`ecyc-ring` crates for crypto, `blake3` for addressing.
Tests: SHA-256 KATs (incl. the Bitcoin mainnet genesis header), REAL
testnet4 genesis + live fixture headers (hash/PoW/linkage), BIP-94
bits round-trip (with the pow-limit overflow rule), merkle folds,
segwit txid computation, tx signing/tamper, the 3-validator mini-chain
with the negative battery (replay, no-quorum, wrong root, unknown
type, off-slot proposer), and the ops acceptance battery (phases A–E)
against the running network.

## 6. Lean 4 translation notes

The consensus state machine (§2.2–§2.7) is a small-step relation over
`ChainState`; every rule is a pure function of (state, tx) — no
ambient authority, no clocks inside `apply` (time enters as a
parameter). The `fold_root` commitments and the BIP-94 DAA are
bounded-integer algorithms over u64/u128/u256 — directly
`decidable`-friendly.

The intended first targets are PROVEN (2026-12-11, `lean/`, Lean 4.36
core-only, `lake build` green, no `sorry`, standard axioms only —
see `lean/MODELING.md` for the full correspondence and the honest
scope notes):

1. **Applied-txid replay** — `Ecyc.Replay.replay_refused` (the
   refusal verbatim) and `replay_never_twice` (trace form: the
   mapped txid list of any valid trace is duplicate-free).
2. **Reserve invariant** — `Ecyc.Reserve.reserve_step` /
   `reserve_trace_noexit`: `custody ≥ l2_supply` is inductive over
   the transfer/settle rules. The model also made the exit semantics
   exact: a forced exit erodes the margin by one `TxFee` (the exit
   fee is paid by the backing pool), giving the uniform trace form
   `custody + n·TxFee ≥ supply` after a trace of length n
   (`reserveK_trace` / `reserve_trace_fee_bounded`).
3. **Anchor chain extension** — `Ecyc.Anchor.checkpoint_extends`
   (an accepted checkpoint extends the anchored store by exactly
   one header at tip+1, everything else untouched) and
   `Anchored` / `anchored_trace` (the store stays a gapless prefix
   0..tip).

The executable correspondence pair is `lean/Ecyc/Tests.lean`
(`decide`-checked on the model) and
`rust/crates/ecyc-l1/tests/lean_mirror.rs` (the real `apply_tx`,
same scenario, same numbers). Next refinement steps: the fold_root
commitments and BIP-94 DAA as bounded-integer algorithms (replacing
the model's `hdr.valid` abstraction), then a generated Rust↔model
correspondence in place of the mirrored pair.
