# Post-quantum signature schemes for Bitcoin-adjacent use — comparative matrix

Scope: what a chain designer actually trades on when picking the
transaction-authorization scheme for a Bitcoin-adjacent network:
wire bytes, CPU cost, signer-state failure modes, and watch-only UX.
Rows are ECDSA (today's baseline), the NIST stateless hash-based
standard, the semi-stateful Bitcoin BIP proposal, and ECyc-SIS v3.

**Provenance of every number is marked**: `[M]` = measured in this
workspace (logs under `verification-logs/`), `[F]` = public standard
constant (FIPS 205), `[P]` = claimed in the SHRINCS BIP PR #2407
(not re-measured here — its parameter tables are shape-dependent).

| Property | ECDSA secp256k1 (baseline) | SLH-DSA-128s (FIPS 205) | SHRINCS (BIP PR #2407, draft) | **ECyc-SIS v3** (this work) |
|---|---|---|---|---|
| Family | elliptic curve | hash-based, stateless | hash-based, **semi-stateful** (XMSS/FORS + WOTS+C) | lattice (Module-SIS, 2-cycle rings) |
| Public key | 33 B `[F]` | 32 B `[F]` | 48 B `[P]` | ~6 KB (3×256×8 B canonical rows; address = 20 B BLAKE3 digest) `[M]` |
| Signature / response | 64–72 B `[F]` | **7,856 B** `[F]` | claimed compact vs SLH-DSA; exact size depends on the chosen FXMSS shape `[P]` | **8,192 B** response `z` (16×256×2 B) `[M]` |
| Sign cost | ~µs-class `[M: OpenSSL]` | slower side (thousands of hash calls; not measured here) `[F/qual]` | OTS leaf derivation per signature `[P/qual]` | **~8 ms** (v3 node, 9 rejection tries typical) `[M]` |
| Verify cost | 309 µs OpenSSL (upper bound in Core's favor) `[M]` | fast (pure hashing; not measured here) `[qual]` | fast (pure hashing) `[qual]` | **2,402.5 µs** C++ -O2 port (7.8× the OpenSSL ECDSA upper bound) `[M]` |
| Quantum-safe | **no** (Shor) | yes | yes | yes (no group structure for Shor; SIS/estimator-audited) |
| Weakest published attack surface | discrete log ≈ 128-bit classical, **broken by Shor** | hash collision/preimage security | hash + tree, state-fragility caveat | **2^167.6 classical / 2^158 quantum** (attacker-favorable ADPS16 LGSA, weakest forgery surface, re-audit 2026-12-10) `[M]` |
| Signer state | none | **none** | **monotonic OTS counter — state loss = key compromise** (their own `docs/state.md` exists to manage this) | **none** (rejection-sampled; wallets fork/clone/roll back freely) `[M]` |
| Watch-only descriptor | xpub (stateless, mature) | pk only (stateless) | must mirror counter state — watcher/signer divergence is dangerous | `ecyc1:<chain>:<a_seed>:<pk>` — complete at creation, never goes stale `[M]` |
| Determinism / re-derive | yes | yes | no (counter advances) | yes (same context → same signature) `[M]` |
| Standardization | everywhere | **NIST FIPS 205** | BIP draft (open PR) | none (estimator-audited, Lean-certified structure, single-author) |
| Maturity in Bitcoin context | native | candidate for PQ transition | proposed for Tapscript via CHECKSIGMUX companion | measured port + BIP draft (this repo) |

## What the numbers say, honestly

1. **Bytes**: all PQ candidates land in the same order of magnitude
   (7.8–8.2 KB for the stateless pair). A ~3 KB semi-stateful scheme
   (SHRINCS's target) buys a 2.5× size win by RE-INTRODUCING the
   failure mode Bitcoin's UX (xpubs, hardware wallets, backup
   restore) is least able to manage: a monotonic counter that must
   survive every fork/restore/snapshot. At L2-settlement scale (batches
   of thousands of ops, one signature per batch) the marginal KB is
   noise; at user-device scale the state trap is not.
2. **Verify cost** is the consensus-critical number: our measured
   2.4 ms vs ECDSA's 0.3 ms sets the L1 block budget (a 128-tx block
   with one PQ sig each ≈ 0.3 s of verify per block on one core —
   bounded by design). Hash-based verify is cheaper per signature
   but pays it back in per-INPUT size at the user layer.
3. **Assumption risk** runs the other way: hash-based needs only a
   hash function; ECyc-SIS needs Module-SIS on coupled rings (younger,
   Dilithium-adjacent, non-standardized). That is the honest price of
   statelessness + speed + 8 KB, and it is why the challenge ladder
   (Phase 2) exists: the assumption is tested continuously with real
   money, not assumed.
4. **Watch-only UX**: only the stateless rows give the "export a
   descriptor, never touch it again" property Bitcoin users already
   have with xpubs. The curve-continuation attestation
   (`docs/watch-only.md` §3) carries existing xpub setups across the
   transition without any counter synchronization.

## Sources

- `[M]` measurements: `verification-logs/` (v3 node sign timings,
  C++ port report, estimator audit re-runs 2026-12-10/11)
- `[F]` FIPS 205 (SLH-DSA) parameter sets; secp256k1 standard sizes
- `[P]` bitcoin/bips PR #2407 (SHRINCS BIP draft, authored by
  conduition/Brink) — overview fetched 2026-12-11; exact
  shape-dependent sizes not re-measured in this workspace
