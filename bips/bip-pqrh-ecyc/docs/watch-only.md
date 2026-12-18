# P2QRH-ECyc watch-only & curve continuation (docs/watch-only.md)

How a watcher (a read-only copy of a wallet — hardware-backed, air-gapped
signer, or a merchant server) tracks and verifies an ECyc-SIS account
without ever holding spending keys, and how EXISTING secp256k1
watch-only setups (xpubs) continue to work through the PQ transition.

## 1. The watch-only descriptor (xpub-equivalent)

An ECyc-SIS account is `(a_seed, pk)` where `pk = A·x` and the chain
`a_seed` is a PUBLIC genesis constant. The account address is a pure
function of public data:

    addr = BLAKE3("ECyc-L1/addr/v1" ‖ a_seed ‖ pk_bytes)[0..20]

so the watch-only descriptor is simply:

    ecyc1:<chain-id>:<a_seed-hex>:<pk-hex>

Anyone holding the descriptor (and NOT the key seed `x`):

- derives the address (no server round-trip, no chain data needed);
- verifies every incoming transaction's signature (verification is
  public-key-only by construction — `verify_same_ring` +
  `verify_in_crt_companion` never touch the secret);
- watches balances on L1, the L2 tree (via the account-tree inclusion
  proofs committed in `settle_l2`), and the BTC anchor.

What the descriptor deliberately does NOT allow: signing. That needs
`key_seed` (the ternary `x`), which never appears in any descriptor,
export, or backup of a watch-only wallet. There is no counter to sync,
no index window to pre-generate, no OTS leaf list to ship — the
stateless design means the descriptor is complete the day it is
created and never goes stale.

## 2. No state, no traps (the failure-mode SHRINCS must manage)

Semi-stateful hash-based schemes (XMSS/FXMSS lineage, e.g. the SHRINCS
BIP) sign with one-time tree leaves; the signer must persist a
monotonic counter, and a watch-only copy of such a wallet must mirror
that counter exactly. Roll back the signer (restored backup, VM
snapshot, two devices sharing a seed) and the SAME leaf is signed twice
— for an OTS scheme that is typically a full key compromise, the exact
catastrophe `docs/state.md` describes. A watcher cannot even verify
safely without counter synchronization, and "share an xpub" turns into
"share a mutable, order-dependent state machine".

ECyc-SIS has none of this: signatures are rejection-sampled from
`(key_seed, context, attempt)`; the wallet can fork, clone, roll back
and re-derive freely. The cost is paid in bytes and assumptions (see
`specs/pq-scheme-matrix.md`), not in operational fragility.

## 3. Curve continuation: existing secp256k1 watch-only wallets keep working

The L1 `attest` transaction (kind `curve_cont`) binds an EXISTING
secp256k1 key to its ECyc-SIS successor account, on-chain:

    attest(declarer=PQ_addr, secp_pubkey, msg, ecdsa_der)

- the secp side is verified OFF-chain by any watcher (pubkey, message
  and DER signature are all on-chain; L1 itself stays single-scheme —
  it only verifies the PQ signature that authorizes the declaration);
- once attested, an existing xpub-based watch-only wallet can display
  the PQ account too: it already derives the secp key, sees the on-chain
  attest that maps it to the PQ address, and from then on watches both
  from one descriptor set.

Practical flow for a hardware wallet user:

1. Device derives (or already holds) the secp key; xpub exported as today.
2. Device derives the ECyc-SIS key from the same BIP-32 seed via the
   P2QRH-ECyc derivation path (BIP §Definition); exports ONLY the pk.
3. One `attest` on L1 binds them. Watchers see the binding on-chain;
   signers never co-mingle the two key streams (distinct BLAKE3
   domains: secp ECDSA never enters L1 consensus, ECyc-SIS never
   derives from the secp path).

## 4. No artificial delays

Starknet L1's security posture includes deliberately delayed
transfers (hours, by design). ECyc One's answer to the same threat
(silent key compromise) is the PQ signature itself plus the reserve
invariant — NOT delayed UX. In this network:

- L1 transfers finalize in K=2 blocks behind the tip (devnet 5 s
  blocks ≈ 15 s; live 60 s blocks ≈ minutes);
- L2 operations are instant with committee-attested settlement a block
  later;
- the forced-exit escape hatch (`peg_out mode:"l2_forced"`) lets a
  user exit against a finalized L2 root with a Merkle proof — no
  sequencer, no committee, no delay, available even in safe mode.

Watch-only clients therefore never wait hours to see value move, and
the delay-based UX cannot be used to mask a censorship incident.
