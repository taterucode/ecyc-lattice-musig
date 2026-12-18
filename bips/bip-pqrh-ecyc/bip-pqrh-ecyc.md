# BIP: P2QRH-ECyc — committed post-quantum outputs with ECyc-SIS (v3 profile)

```
Layer: Consensus (soft fork)
Title: P2QRH-ECyc: committed post-quantum outputs with the ECyc-SIS
       noise-free 2-cycle Ring-SIS signature (v3 profile)
Status: Draft (engineering proposal accompanying the ECyc-SIS port to
        Bitcoin Core; follows the committed-output philosophy of
        BIP-360. NOT a BIP number.)
Type: Standards Track
Created: 2026-12-10 · restructured into the SHRINCS form 2026-12-11
License: MIT
```

> Document form factor follows BIP-SHRINCS (bitcoin/bips PR #2407):
> formal types, exact operator semantics, a state-management guide,
> security requirements with estimator references, a reference
> implementation, and tests designed for translation to Lean 4 / Rocq.

## Abstract

This draft specifies a committed post-quantum output type for Bitcoin
using the ECyc-SIS signature — noise-free Ring-SIS over the coupled
rings `R_{q1} ↔ R_{q2}` with CRT-companion soundness over
`Q = q1·q2` and machine-verified structure theorems in Lean 4 — at the
**v3 security-revised parameters** (s = 3, ℓ = 16; SECURITY_ESTIMATES
§8). The v3 per-input witness is **8,192 fixed bytes of response plus
public-key/commitment fields**; the Core-style verification TU
measures **2,402.5 µs** at `-O2` on the build machine (7.8× OpenSSL
ECDSA verify — an upper bound); at block-979,522 fee rates the
measured migration capacity is **44,496 input-migrations/day at full
blockspace, $1.08–$2.16 per input**. The v2 audit's material finding
(the 2^88.5 classical rewind surface) is FIXED at v3: the maintained
lattice-estimator, run under attacker-favorable models (ADPS16 LGSA),
now measures the weakest forgery surface at **2^167.6 classical /
2^152 quantum**, with the CRT companion showing no feasible attack
point in-model. Honest boundaries are carried in §8.

## Motivation

The December 2026 panel (Lopp / Smith / Ali, "Can Bitcoin Upgrade Its
Cryptography Before AI or Quantum Computers Break It?") framed the
problem: the scheme is the easy part; migration is the hard part, and
every number above is a migration parameter. ECyc-SIS is offered as the
representative lattice construction this project has fully
implemented, estimator-audited, and ported — not as a claim that it
beats hash-based schemes (SLH-DSA) today. What it adds to the
conversation: measured migration economics, a Lean-certified
verification structure, and a coupling law (the CRT zero-wrap margin,
×4.0 at v3) that is executable in the TU itself.

## Definition

### Formal types

```
Seed32   = bytes(32)                   -- matrix seed A / key seed
Coeff    = i64                         -- ring coefficient in [0, q)
Poly     = Coeff[256]                  -- R_q element, d = 256
Matrix   = Poly[3][16]                -- A ∈ R_q^{s×ℓ} (v3: s=3, ℓ=16)
Pk       = Poly[3]                     -- public key P = A·x
Response = Poly[16]                    -- z, exact-integer, ‖z‖∞ ≤ B−w
Chamber  = Coeff[3][256]               -- r_hi = HighBits_α(A·y)
Challenge= Poly                        -- ternary, weight W = 24, from C(256,24)
Q1 = 2^31−952193, Q2 = 2^31−1755761    -- coupled rings; Q = Q1·Q2 ≈ 2^62
Wit      = { a_seed, pk, r_hi, z }     -- per-input witness
```

### Exact semantics (operator contract)

* Arithmetic on `Coeff` is Euclidean mod q; `Poly` multiplication is
  the negacyclic convolution over R_q (NTT-accelerated in impl, exact
  integer in the witness lifter).
* `HighBits_α`: canonical centered decomposition with chamber width α
  and representative `r_0 ∈ (−α/2, α/2]`.
* `derive_challenge(DOMAIN, a_seed, pk, r_hi, ctx)`: BLAKE3 Fiat–Shamir
  transcript producing a weight-24 ternary polynomial in C(256,24) —
  deterministic, domain-separated (PROVE / POP / AGGREGATE and this
  BIP's own Bitcoin domain tag).
* Response box: `‖z‖∞ ≤ B − w` where `B − w = 32,744` at v3; the check
  is constant-time in the shipped TU.
* Sound companion rule (the coupling law): a valid witness must
  satisfy, in Z,
  `T − (R_hi·α + r_0) − k·q ≡ 0 (mod Q)` with range-checked
  `r_0 ∈ (−α/2, α/2]` and `|k| ≤ K_MAX`; the zero-wrap margin
  `crt_zero_wrap_margin(ℓ) = 4.00` at v3 — machine-checked by `decide`
  instantiations of the Lean theorem, executable in the TU.

## Specification

### Output type

Committed PQ outputs follow the P2QRH philosophy (BIP-360 lineage): a
new witness version commits to the verification program; senders who
never opt in are never affected. The witness program verifies exactly
one thing: an ECyc-SIS v3 transcript over the spending input's
`SIGHASH` digest as `ctx`.

### Witness layout

Canonical byte encoding, fixed widths: `a_seed (32B) ‖ pk (s·d·4B
canonical-le signed) ‖ r_hi (s·d·2B unsigned) ‖ z (ℓ·d·4B
canonical-le signed)` — response payload 8,192 B at v3 (z_bytes),
plus pk 3,072 B and commitment fields; total per-input witness
8,192 B response + 3,200 B commitment/key material ≈ 11.4 KB, against
SLH-DSA-SHA2-128s's 7,856 B (+4.3%) and ECDSA's 64 B.

### Verification program (the ported TU)

`src/script/ecyc_sis.{cpp,h}` — a Bitcoin-Core-style translation unit
(vendored BLAKE3, Barrett reduction, NTT/schoolbook cross-checks).
It ACCEPTS the Rust reference transcripts (incl. live v3 deployment
records) and REJECTS 100/100 deterministic tamper mutations
(`scripts/tamper_fuzz.py`, classes: z-coeff, z-overflow, z-zero-row,
r_hi, pk, context). Measured: sign 8,038 µs (9 rejection attempts),
verify 2,402.5 µs.

### Cost accounting and block-budget

At block 979,522 (live snapshot): 44,496 input-migrations/day at full
blockspace; $1.08–$2.16 per input; 90% of supply is NOT movable "in a
couple of days" at these costs — the honest constraint any PQ
migration plan must plan around (the panel's migration-first framing).

### Activation (companion integration)

Analogously to SHRINCS's companion CHECKSIGMUX BIP (decoupled into its
own document), the activation path for P2QRH-ECyc is a SEPARATE
tapscript extension BIP: a new opcode class that dispatches the
witness version to the verification TU. This document specifies ONLY
the witness program and its semantics; no opcode or soft-fork
mechanism is proposed here (deliberately — see Rationale).

## State management (see docs/state.md)

Signing is rejection-sampled (p_acc ≈ 4.97e-2, ~14 attempts at v3 —
~190× faster than the legacy shape). The nonce stream is a pure
function of `key_seed ⊕ context` — stateless signers, no
FSM-style state to manage (unlike stateful hash-based schemes);
the rejection count is visible in transcripts by design (telemetry —
the side-channel audit shows per-attempt acceptance is key-independent;
see the v3 SCA test).

## Security requirements

| surface (attacker-favorable LGSA, maintained estimator) | v3 (3×16) |
|---|---|
| rewind forgery (γ = 65,488) | **≥ 2^167.6 cl / 2^152 qu** (BDGL16 2^199.0; MATZOV 2^193.8) |
| direct forgery (γ = 32,744) | **2^191.3 cl / 2^174 qu** |
| CRT companion forgery | no feasible attack point in-model |
| key recovery (ternary, γ=1) | infeasible in-model; MITM 3^(ℓd/2) = 2^3246 |
| ternary kernel fiber | **empty** (3^(ℓd)/q^(sd) = 2^−17316) |

Bars: ≥2^128 classical, ≥2^64 quantum. Reproduce: the estimator
audit is one command (`bash scripts/production_audit.sh all`).

## Rationale and honest boundaries

* The v2→v3 revision exists BECAUSE the self-audit found the 2^88.5
  rewind surface below bar; v3 lowers the module column-to-row ratio
  21:1 → 5:1 and the response box accordingly. A mainnet proposal
  re-runs both shape models against fresh estimator revisions.
* 8,192 B witnesses are ~45× a P2TR input at current parameters — the
  draft wins no size argument against SLH-DSA; it argues structure:
  no signer state to brick, Lean-certified verification, executable
  coupling law, fast verify.
* Not standardized: measured against FIPS 204/205 in any serious
  review (correctly so).
* The inhomogeneous-BDD key-recovery surface (λ₁/‖x‖₂ ≈ 17) is an
  analyst note outside the audit's instance set — stated, not hidden.
* Fiat–Shamir in the ROM: heuristic, no composed-scheme proof.
* Single author, no third-party audit yet (the dossier says so in
  those words).

## Reference implementation

* Rust: `rust/crates/ecyc-sig` (sign/verify/aggregate, the v3
  profile), `ecyc-ring` (rings, NTT, Barrett).
* Bitcoin-Core-style TU: `btc-port/src/ecyc_sis.cpp` + the standalone
  `btc-port/ecyc_sis_verify`; patch `bip-ecyc-integration.patch`
  (9 files, applies cleanly at Core pin 75d50cb2).
* Lean 4: `lean4/` (v2 structure theorems re-certified + the v3
  zero-wrap coupling `decide` instantiations).

## Tests

`cargo test --release --workspace` (33 tests incl. 6 sig); TU
selftest (Barrett/NTT/schoolbook); 100/100 tamper rejection; the TU
accepts the recorded cross-verified transcripts
(`recon_r{1,2}.json`, `v3_r*.json`, `v3_live_deploy.json`); the
acceptance battery for the L1 deployment that already runs this
signature in production-style consensus is `l1ops/acceptance_l1l2.py`.

## Lean 4 / Rocq translation notes

The reference code was written to be translatable: fixed-width
integer towers (i64 → i128 → exact Z in the witness lifter), no
allocation-dependent semantics, typed errors (Rust-like Result
enums), and the chamber/high-bits algebra already mirrored in Lean
definitions — the remaining formal gap is the extraction/refinement
link, which the audit dossier states plainly.
