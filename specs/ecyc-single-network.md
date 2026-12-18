# ECyc One — the single-network surface

**Status:** Draft · **Companion to:** `specs/ecyc-l1.md` · **Reference implementation:** `l1ops/ecyc_gateway.py` (+ `ecyc_cli.py`, dashboard) · **Tests:** acceptance Phase D

## 1. Abstract

Bitcoin testnet4, the L1-equivalent settlement layer and the
programmable L2 present as ONE network: one JSON-RPC endpoint, one
CLI, one dashboard. Every response states WHICH layer finalized what.
Simple transfers settle on L1 (slow, safe, PQ); complex operations
run on L2 (instant) and are secured by committee-attested settlement
on L1; BTC deposits/withdraws bridge to the real testnet4 chain.

## 2. Routing rules (the "single network" contract)

| user intent | route | finality |
|---|---|---|
| `send` (transfer) | L1 | quorum ECyc-SIS, ~2 L1 blocks (K=2) |
| `send_l2` / `swap` / `perp_*` / `shield` | L2 | instant; batch settles to L1 (seq/root on-chain) |
| `deposit_btc` / `claim_pegin` | bridge → L1 | SPV-verified claim on anchored real PoW |
| `withdraw_btc` | L1 → bridge | pays on testnet4 after L1 finality |
| `deposit_l2` / `withdraw_l2` | L1 custody leg + L2 credit | reserve-checked at every batch |
| `attest` (curve continuation) | L1 | on-chain, ECDSA re-verifiable by anyone |

**Invariants of the surface:**
1. No operation is ever reported as final before its layer actually
   finalized it (the gateway waits for `tx_applied` on every L1 leg —
   a mempool-only transaction mints nothing).
2. Unified balances are decomposed, never blended:
   `l1_final / l2_instant / btc_on_testnet4` are always labeled.
3. The dashboard shows the three layers as one network with the
   reserve invariant live.

## 3. Curve continuation (existing keys keep working)

An existing secp256k1 key (any wallet) can bind itself to a
post-quantum L1 account with an on-chain `attest`: the L1 account
PQ-signs a declaration carrying the secp public key, the binding
message, and the ECDSA signature over that message. L1 consensus
verifies only the PQ signature (the chain stays single-scheme); the
ECDSA evidence is stored verbatim so ANY third party can re-verify it
against the secp key — the acceptance battery does exactly this
(Phase D: both bindings re-verified from on-chain data with the
`cryptography` library). Coins on Bitcoin continue to work untouched;
depositing them brings them under PQ authority; the binding record
proves the two keys belong to one custodian.

## 4. API

POST `/rpc {method, params}`: `status`, `balance{name}`, `send`,
`send_l2`, `deposit_btc{name}`, `claim_pegin{name}`,
`withdraw_btc{name,amount,to_script?}`, `deposit_l2{name,amount}`,
`withdraw_l2{name,amount}`, `swap{name,amount,direction}`,
`perp_open{name,qty,leverage}`, `perp_close{name,qty}`,
`shield{name,amount}`, `unshield{name,commitment}`, `attest{name}`,
`attests`, `settle_l2_now`. GET `/` returns the live dashboard.

## 5. Live evidence (acceptance Phase D)

Unified status (BTC tip 165864 + L1 tip + L2 seq in one JSON),
decomposed balances across layers, dashboard serving, curve-continuation
bindings on-chain and independently re-verified, CLI end-to-end.
