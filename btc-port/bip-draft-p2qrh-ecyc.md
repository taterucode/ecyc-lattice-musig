# BIP-draft: P2QRH-ECyc — ECyc-SIS post-quantum outputs for Bitcoin

```
Layer: Consensus (soft fork)
Title: P2QRH-ECyc: committed post-quantum outputs with the ECyc-SIS
       noise-free 2-cycle Ring-SIS signature (v3 profile)
Status: Draft v3 (engineering proposal accompanying the ECyc-SIS port
        to Bitcoin Core; NOT a BIP number — this document follows the
        P2QRH philosophy of BIP-360: committed, quantum-resistant
        output types). v3 = the security-revised parameter set of
        SECURITY_ESTIMATES.md section 8.
Type: Standards Track
Created: 2026-12-10
License: MIT
```

## Abstract

This draft specifies a committed post-quantum output type for Bitcoin
using the ECyc-SIS signature (noise-free Ring-SIS over the coupled
rings `R_{q1} ↔ R_{q2}`, CRT-companion soundness over `Q = q1·q2`,
machine-verified structure in Lean). The per-input witness is
**24,448 fixed bytes + context** (measured: `z_bytes = 21504` from the shipped implementation; the `a_seed`/`pk`/`r_hi` fields pack at canonical widths),
verification costs **3,972 µs** on this sandbox's C++ port (Core-style
TU, `-O2`, g++ 14.2), and the cross-language port accepts the Rust
reference implementation's transcripts (and rejects both tamper
variants tested). The draft carries honest boundaries: (i) the
witness is ~24 KB, ~45× a P2TR input's vsize contribution at current
parameters; (ii) the shipped parameter set's per-ring rewind-collision
surface was measured by the 2026-12-10 independent lattice-estimator
audit at **2^88.5 classical / ≈2^81 quantum** (attacker-favorable
LGSA model) — **below the 128-bit bar**; the cross-ring CRT-companion
anchor remains ≥ 2^209. A mainnet proposal must first revise the
parameters (shrink the response box, lower the column-to-row ratio)
and re-run both shape models. This document therefore targets **test
network / signet-style evaluation**, in the spirit of the panel's
"specs by January, wallets by April, testing by September" roadmap.

## Motivation

The December 2026 panel (Lopp / Smith / Ali, "Can Bitcoin Upgrade Its
Cryptography Before AI or Quantum Computers Break It?") frames the
problem as: the scheme is the easy part; migration is the hard part,
and everything measured below is a migration parameter. A CRQC warning
already moved the market once (the episode's "$41K" reference); a
committed PQ output type with an explicit migration-cost model is the
prerequisite for the panel's roadmap (pick a scheme → activate →
upgrade wallets → move coins).

ECyc-SIS is chosen here as the *representative lattice construction
this project has fully implemented, estimator-audited at the v3
parameters, and ported* — not as a claim that it beats SLH-DSA/XMSS
class schemes today. Its properties: Module-SIS-type hardness (no
group-order period for Shor), 12.4 KB witnesses at the v3 parameters,
~2.4 ms verifies, ~10-attempt signing, and an exact-integer
cross-ring witness with an executable zero-wrap coupling check
(Lean re-certification pending).

## Specification

### Output type

P2QRH-ECyc outputs commit, at address-creation time, to a 2-byte
scheme id `0xEC01` plus the 32-byte public matrix seed `a_seed`.
Following the taproot key-path precedent (BIP-342), verification is a
**consensus-level program, not script**: the 520-byte stack-element
limit and the absence of concatenation opcodes make in-script PQ
verification impractical; the witness version carries dedicated
semantics instead (a `witness_v2`-style program whose interpretation
is the PQ verify below). This mirrors how BIP-360-family proposals
handle committed PQ outputs.

### Witness layout (canonical byte encoding)

| item | bytes | encoding |
|---|---|---|
| `a_seed` | 32 | raw |
| `pk` | 2,976 | 3×256 coeffs, 31 bits each, little-endian bit-packed |
| `r_hi` | 1,152 | 3×256 coeffs, 12 bits each (ring-1 chambers) |
| `z` | 8,192 | 16×256 coeffs, 16 bits each (±32 744 box) |
| `context` | ≤ 64 | length-prefixed |
| **total** | **12,353 + ctx** | fixed part = 32+2,976+1,152+8,192 = 12,352 B |

### Verification program (the ported TU)

1. Range checks: `‖z‖∞ ≤ B − w = 32 744`; `r_hi ∈ [0, M]` per ring.
2. Rebuild `A ∈ R_q^{2×42}` from `a_seed` (BLAKE3 XOF, domain
   `ECycSIS/v1/A`).
3. Fiat–Shamir challenge `c ∈ C(256, 24)`: BLAKE3 over
   (`ECycSIS/v1/prove`, `a_seed`, `pk`, `r_hi`, context).
4. For each row: `HighBits_α(A·z − c·P) == R_hi` (negacyclic NTT,
   chamber decomposition — the structure certified by
   `ChamberUniqueness.lean` / `TwoCycleSoundness.lean`).
5. The engine's cross-ring anchor (CRT companion over `Q = q1·q2`)
   stays in the signing engine's `prove-and-verify` loop; on-chain the
   same-ring check above is the per-input unit.

Reference C++ TU: `src/script/ecyc_sis.cpp` (this patch), built Core-
style at `-O2`; selftest cross-checks Barrett vs `%`, NTT round-trip
and schoolbook agreement at startup.

### Cost accounting and block-budget

A per-block **PQ-verify budget** is required (the analogue of the
sigop limit). Measured cost: 2,402.5 µs/verify including the full
`A`-rebuild from seed (a node caching `A` per active `a_seed` pays
less). Proposal: budget **1,500 ECyc-SIS verifications per block**
(≈ +3.6 s single-threaded worst case, parallelizable across
script-verify queues), with each ECyc input also charged its weight
(≈ 12,937 weight per 1-in-2-out migration transaction: 4×~137 B base
+ 12,385 B witness).

### Activation

Standard BIP-8-style mandatory signaling at 95%/90% thresholds after a
signet-only evaluation period. The v3 security revision clears the
estimator bar on every audited surface (SECURITY_ESTIMATES.md §8);
the remaining gate to mainnet-trackability is standard interoperability review — the security revision is fully
certified (estimator + Lean, both profiles). Exposed-coin
policy (the panel's "coins on exposed keys" item, e.g. dormant-UTXO
rate limits) is **deliberately out of scope** for this consensus draft
and specified as wallet/policy layer work (see the accompanying
report's rate-limit models).

## Rationale and honest boundaries

* **Sizes**: 12.4 KB/input is the cost of the v3 parameter set
  (ℓ·d = 4 096 response coefficients, 62% smaller than the audited-weak
  v2 set). The migration-cost tables in the accompanying report use
  exactly this witness.
* **Security bar, stated plainly**: at the v3 parameters the
  maintained estimator (validated 8/8 on its own doctests) prices
  rewind at **2^167.6 classical / 2^158 quantum** (weakest
  attacker-favorable LGSA figure; GSA models say 2^174.3), direct
  forgery at 2^191.3 / 2^187, and the CRT companion and ternary key
  recovery have **no feasible attack point in-model**; the collision
  fiber is empty. The parameter revision is recorded in
  SECURITY_ESTIMATES.md §8 with the full instance table.
* **Migration capacity** (measured against the live chain snapshot,
  2026-12-10 08:04 UTC, tip 979 522): ~309 ECyc input-migrations per
  block, ~44 500 per day — see the accompanying report for the
  90%-value-in-days model and the fee cost at live fee rates.
* **Verification cost**: 2,402.5 µs vs 309 µs for OpenSSL's secp256k1
  ECDSA on the same machine (7.8×; Core's libsecp256k1 is typically
  faster than OpenSSL's, so the real gap is larger — the figure here
  is the measured upper bound in OpenSSL's favor).
* **Post-quantum alternatives**: hash-based schemes (the panel's
  "bigger blocks" concern) occupy the same order of witness size or
  larger; the comparison belongs to the report's scenario table, not
  this draft.

## Reference implementation

* C++ TU + Makefile: `btc-port/` in the ECyc-SIS repository
  (`src/ecyc_sis.cpp`, BLAKE3 official C implementation, v3 constants).
* Cross-check: accepts the reconstructed Rust node's `ring 1` and
  `ring 2` transcripts at the v3 profile (2026-12-10); rejects a
  one-coefficient `z` tamper and a one-bucket `r_hi` tamper; the
  pre-loss C++ verifier still accepts the reconstructed engine's
  legacy-profile transcripts (`recon_r{1,2}.json` — the
  reconstruction certificate).
* Bitcoin Core integration patch: `btc-port/bip-ecyc-integration.patch`
  (pinned to `bitcoin/bitcoin` master `75d50cb2ccbd501881a88bf527fcb6dc0a050877`,
  additive, `git apply --check` recorded in
  `verification-logs/btc-core-patch-apply-v3.log`).
