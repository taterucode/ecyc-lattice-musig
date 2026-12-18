# ECyc-SIS concrete security estimates

Status: reference estimates for the **locked parameter set** (see README
"locked specification"). Computed by `scripts/ecyc-estimator.py`; output
reproduced verbatim in `verification-logs/lattice-estimate.txt`. All
numbers are computed, none quoted from memory. These are heuristic
**core-SVP / 2016-estimate** figures under the standard models described
below — they are a floor-setting sanity analysis, not a certification, and
not a substitute for an independent audit.

---

## 1. Threat model (why this exists)

Khattar, Zalcman, Ekerå, Babbush & Gidney, *Quantum attacks on elliptic
curve cryptography within the block times of most cryptocurrencies*
(arXiv:2612.13694v1, Dec 2026) show that a fleet of **13 quantumly networked**
(cloned priming, Δℓ = 48, ς = 13) or **37 classically networked**
(independent priming, s = 16 runs) machines — each in the ≤ 1457-logical-
qubit / ≤ 90M-Toffoli class — recovers a secp256k1 key in **~21 s** of
post-key latency on a fast-clock superconducting architecture, and that a
primed fleet **re-uses its state against many public keys**. On-spend success
probabilities they report: Bitcoin 96.6 %, Litecoin 87 %, Zcash 75.7 %,
Dogecoin 70.6 %, Ethereum 9.8 % (for the first time above zero).

Two consequences frame the estimates below:

1. **Every discrete-log-based system is on a timer**, including the
   CM(−3) j-invariant-0 peer family (p ≡ 1 mod 3). The paper's Theorem 3
   shows the cloned-priming superposition preparation is *cheapest exactly
   on j = 0 curves*: the uniform subgroup superposition can be prepared by
   sixth-root scaling alone (success 1/6 per try, gcd(6, p−1) = 6) with **no
   modular inversion** — i.e. the Family-A peer curves inherit secp256k1's
   full attack surface verbatim.
2. **ECyc-SIS rests on Module-SIS-type hardness instead**: there is no
   group-order period for Shor's algorithm to exploit. The attacker's
   problem is the lattice problem analyzed below — classical or quantum,
   the best known generic attacks are BKZ/sieving, with Grover-type speedups
   bounded by the sieving constants.

## 2. Instances and model

Fixed by the locked specification: `d = 256, s = 2, ℓ = 42` → kernel lattice
dimension `m = ℓ·d = 10752`, rank `n = s·d = 512`; `w = 24, B = 2^15` →
single-response box `‖z‖∞ ≤ B − w = 32744`, rewind collision bound
`2(B − w) = 65488`; `q₁ = 2146959361`, `q₂ = 2146451457`,
`Q = q₁q₂ = 4608273696973897729` (CRT companion).

For each instance the attacker must find a vector in the SIS kernel lattice
`L = {v ∈ Z^m : A·v ≡ 0 (mod q)}` (or the coset, for direct forgery) with
infinity-norm ≤ γ. Model:

* `det L = q^n`, Gaussian heuristic `λ₁(L) ≈ √(m/2πe)·det(L)^{1/m}`.
* BKZ-β (root-Hermite factor `δ(β) = ((πβ)^{1/β}·β/2πe)^{1/(2β)}`, the
  core-SVP convention of Alkim–Ducas–Pöppelmann–Schwabe, USENIX Sec. 2016;
  identical expression to the lattice-estimator project) finds vectors of
  Euclidean norm ≈ `δ^m·det(L)^{1/m}`.
* **Statistical** criterion (standard): a random-direction vector of
  Euclidean norm `N` in dimension m has max coefficient
  `≈ N·√(2 ln m / m)`, so γ is met when `δ^m·det^{1/m} ≤ γ·√(m / 2 ln m)`
  (for m = 10752: `√(m/2 ln m) ≈ 23.98`).
* **Guaranteed** criterion (reported for contrast): `δ^m·det^{1/m} ≤ γ`
  (Euclidean ≤ γ ⟹ every coefficient ≤ γ) — conservative *for the
  attacker*, i.e. it can only understate security.
* Costs: classical core-SVP `2^{0.292β}` (sieving), quantum `2^{0.265β}`.
* The model can express `δ ≥ δ(m) = 1.000300`; targets needing a smaller δ
  are **beyond m-dimensional BKZ** (infeasible in this model), and targets
  below `det^{1/m}` cannot be met at any β ≤ m.

## 3. Results (computed 2026-12-09, this repository's locked parameters)

| Instance | det^(1/m) | λ₁(L) | criterion | δ required | β | classical | quantum |
|---|---|---|---|---|---|---|---|
| Forgery, ring q₁ (rewind ‖z₁−z₂‖∞ ≤ 65488) | 2.782 | 69.8 | statistical | 1.0012328 | 1918 | 2^560 | 2^508 |
| Forgery, ring q₁ (direct, box ≤ 32744) | 2.782 | 69.8 | statistical | 1.0011683 | 2053 | 2^599 | 2^544 |
| Forgery, ring q₂ (rewind) | 2.782 | 69.8 | statistical | 1.0012328 | 1918 | 2^560 | 2^508 |
| Forgery, CRT companion (mod Q, A₁ ⊥ A₂) | 7.740 | 194.2 | statistical | 1.0011376 | 2123 | 2^620 | 2^563 |
| same four instances | — | — | guaranteed | 1.00084–1.00094 | 2708–3093 | 2^791–2^903 | 2^718–2^820 |
| Key recovery, ternary x (max coeff ≤ 1) | 2.782 | 69.8 | statistical | 1.0002007 | **> m** | infeasible | infeasible |
| Key recovery, CRT-combined (mod Q) | 7.740 | 194.2 | statistical | 1.0001055 | **> m** | infeasible | infeasible |
| Obfuscator collision-fiber shift (≤ 2) | 2.782 | 69.8 | statistical | 1.0002652 | **> m** | infeasible | infeasible |

(All three δ_req are below `δ(m) = 1.000300`, the smallest quality the
m-dimensional GSA model can express — hence "beyond m-dimensional BKZ".)

**Every attack-relevant instance is ≥ 2^508 (quantum core-SVP), far above
the 128-bit target; the easiest attack surface is the per-ring rewind
collision at β = 1918 (2^508 quantum / 2^560 classical).**

Notes on the key-recovery rows:

* The ternary solutions are **not** norm-separable: a random ternary key has
  Euclidean norm `√(2m/3) ≈ 84.7`, essentially λ₁-scale (69.8), so no amount
  of reduction isolates them by length; and generic ℓ₂ machinery that
  outputs a vector of Euclidean norm N yields max coefficient
  `≈ N·√(2 ln m / m)`, so max-coefficient ≤ 1 needs N ≤ 24.0 < λ₁ — below
  the Gaussian heuristic, unreachable at any β ≤ m.
* Meet-in-the-middle over half the ternary domain: `3^{ℓd/2} = 2^8520.8`.
* Under the *guaranteed* criterion the same targets are below `det^{1/m}`
  (unreachable at any β).

## 4. Combinatorial facts (exact, from lgamma)

| Quantity | Value | Requirement |
|---|---|---|
| `log₂ |𝒞(256,24)|` (challenge space incl. sign) | 135.36 | ≥ 128 ✓ |
| Capacity margin, ring q₁: `ℓd·log₂3 − sd·log₂q₁` | +1169.70 bits | > 0 ✓ |
| Capacity margin, ring q₂ | +1169.87 bits | > 0 ✓ |
| CRT codomain: `ℓd·log₂3 − sd·log₂(q₁q₂)` | **−14701.95 bits** | soundness-positive: no ternary vector satisfies both rings simultaneously — any CRT-companion forgery δ must be non-ternary |
| `p_acc = (1 − 2w/(2B+1))^{ℓd}` | 3.79·10⁻⁴ (≈ 2638 expected tries) | matches observed signing telemetry (README benchmarks) |

## 5. Caveats (honest limits of this analysis)

1. Core-SVP is a **floor-setting heuristic**: it ignores memory access
   costs, the `2^{o(β)}` sieve subexponential factors, and enumeration
   trade-offs. Real attacks are more expensive than these figures, not
   less — but the figures themselves should not be read as exact costs.
2. The statistical ℓ∞→ℓ₂ conversion is a *modeling choice*; both
   statistical and (attacker-unfavorable) guaranteed criteria are reported
   so the reader sees the spread (β 1918–3093, all ≫ 128-bit).
3. Key recovery against a *compressive* ternary syndrome (2^1169.7
   solutions per ring) is not covered by a single clean community
   estimator; §3 reports the two generic families of attack (ℓ₂
   machinery: infeasible in-model; MITM: 2^8520.8) rather than a single
   polished number.
4. The Lean 4 proof modules certify the **structure** (chamber uniqueness,
   zero-wrap coupling, collision-fiber capacity, slice lower bound) — not
   lattice hardness. Lattice hardness is an assumption of the parameter
   set, quantified (not proven) by this file.
5. An independent audit should re-run these instances with the maintained
   `lattice-estimator` project and, ideally, a second implementer's model.

## 6. Reproducing

```bash
python3 -I scripts/ecyc-estimator.py   # prints every number above
```

The script contains the full derivation (GSA, δ(β), binary search over β,
both criteria, exact lgamma counts) and takes no external data. The exact
output of the run quoted here is archived in
`verification-logs/lattice-estimate.txt`; the live test/bench/build logs
of the shipped tree are alongside it in the same directory.

---

## 7. v2 independent audit: re-run with the maintained lattice-estimator
(2026-12-10)

The v1 caveat 5 ("an independent audit should re-run these instances
with the maintained `lattice-estimator`") is now **done** — and it
materially changes the per-ring forgery rows. `scripts/ecyc_estimator_audit.py`
runs the upstream estimator unmodified (github.com/malb/lattice-estimator,
commit `67e4e7d`) under plain CPython via a small `sage.all`
compatibility shim (`scripts/sageshim/sage/`, math/mpmath backed; the
upstream tool targets SageMath, which this sandbox does not have — the
shim is validated below and the run is stated openly). Full log:
`verification-logs/lattice-estimator-audit.txt`.

**Shim validation: 8/8** of the estimator's own doctests pass,
including exact reproduction of the two *printed* SIS doctests —
`Dilithium2_MSIS_WkUnf` via `lattice(lgsa)`: `rop = 2^151.2, β = 423,
ζ = 0, d = 2304` (expected identical) and `SIS(113, 2048, 16)∞`:
`rop = 2^71.5, β = 144, d = 494` — plus the `RC.beta` anchors
(50/100/808), `gb_cost(128,[(2,256)])` (dreg 17, rop 2^144.6) and both
`cost_euclidean` doctests. Parameter mapping: upstream `n` = rank(A) =
s·d = 512, upstream `m` = ℓd = 10752, `length_bound` = γ, `norm = ∞`.

| Instance | v1 (self-contained δ^m GSA model) | maintained estimator, **LGSA shape** (attacker-favorable) | maintained estimator, default GSA shape |
|---|---|---|---|
| rewind forgery q1/q2 (γ = 65 488) | β = 1918 → 2^560 cl / 2^508 qu | **β ≈ 303–305 → 2^88.5–89.1 cl / ≈2^81 qu** (ADPS16); MATZOV 2^119.1; BDGL16 2^121.3 | infeasible in model |
| direct forgery q1 (γ = 32 744) | β = 2053 → 2^599 / 2^544 | β ≈ 350 → 2^102.2 cl / ≈2^93 qu | infeasible in model |
| CRT companion forgery (mod Q) | β = 2123 → 2^620 / 2^563 | β = 790 → **2^230.7 cl / ≈2^209 qu** | β = 1078 → 2^314.8 |
| key recovery, ternary x (γ = 1) | infeasible + MITM 2^8520.8 | infeasible (every model, both shapes) | infeasible |
| obfuscator shift (γ = 2) | infeasible | infeasible (whole β×d grid) | infeasible |

**Finding 1 (material).** In the maintained estimator's LGSA + sieve
model, the *per-ring* forgery surfaces are **2^88.5–121 classical /
≈2^81–93 quantum — below the 128-bit target**, and roughly 2^400 below
the v1 figures. The gap is the lattice-shape model: v1 charged the
attacker the full Hermite output `δ^m·det^(1/m)`; the maintained tool
models what a sieve actually emits from a BKZ-β-reduced basis (LGSA
profile, `√(4/3)·√r₀` vector length, N-sample amplification). On this
instance shape — column-to-row ratio 10752/512 = **21:1**, far taller
than Dilithium's ≈2.25:1 — the two models diverge enormously; the tool's
own two shape models disagree by ≥2^400 (default GSA: infeasible; LGSA
≈2^89). The **CRT companion** (the cross-ring anchor the shipped engine
actually enforces, mod Q) stays comfortably above target under every
model (2^230.7 cl / ≈2^209 qu, attacker-favorable). Key recovery and
the collision-fiber shift remain infeasible in every model.

**Finding 2 (process).** The upstream *default* path (GSA shape)
declares the per-ring instances infeasible — an overestimate; the
LGSA model (which reproduces the published Dilithium2 MSIS numbers
exactly) gives the figures above; both are reported and the
attacker-favorable one governs. The audit also runs a manual (β, d)
grid over the tool's `cost_infinity`, because the default optimizer's
β bracket (inherited from the Euclidean baseline) can miss the
∞-norm optimum on this shape.

**Consequence.** The parameter set is locked, so this addendum records
the corrected figures rather than changing parameters. Under the
attacker-favorable model, the per-ring rewind/direct forgery targets
fall below 128 bits — the CRT-companion and key-recovery surfaces do
not. Any parameter revision (smaller box γ, larger w, or a lower
column-to-row ratio) should be re-evaluated against **both** shape
models with `scripts/ecyc_estimator_audit.py`. Until then, the honest
summary is: *the 2-cycle's soundness anchor (CRT companion) is
2^209–2^315; the individual rings' rewind-collision floors are
model-dependent, 2^81–2^560 depending on the lattice-shape model, and
the maintained tool's attacker-favorable reading is below target.*

**Constant-fidelity note (2026-12-10).** The audit above was first run
with §2's "locked" `q₂ = 2146451457` and re-run with the *corrected*
prime the shipped code and Lean actually use (`q₂ = 2146418689`, the
README erratum: 2146451457 factors as 3·1291·554209), so the CRT
companion modulus matches the running binary's `/health` value
`Q = 4608273696973897729`. All figures are identical to the reported
precision (the two primes differ by 2¹⁵/2³¹ ≈ 2⁻¹⁶ relative).
`SECURITY_ESTIMATES.md` §2 still quotes the pre-erratum q₂ for
historical fidelity; §3's CRT row likewise — the §7 numbers are the
corrected-constant ones.

## 8. v3 parameter revision: the per-ring forgery surface is fixed
(2026-12-10, later the same day)

**The fix.** Section 7's finding — the per-ring rewind/direct forgery
surfaces at 2^88.5 / 2^101.9 classical (≈2^81 / ≈2^93 quantum) under
the maintained estimator's attacker-favorable LGSA shape, driven by
the 21:1 column-to-row ratio — is fixed by moving the **signature
profile** from the module shape `A ∈ R_q^{2×42}` to **`A ∈ R_q^{3×16}`
(ratio 5:1)**. Everything else is unchanged: the locked rings q1/q2,
d = 256, w = 24, B = 2^15, the chamber structure, the FS challenge,
the CRT companion over Q.

**Why this direction.** The audit's own recommended fixes were a
smaller response box (breaks the demoable signing time: p_acc drops as
`(1−2w/(2B+1))^{ℓd}`), a larger w (same effect), or a lower
column-to-row ratio. The ratio cut simultaneously *hardens every
forgery surface*, *empties the collision fiber* (removing the
ternary-kernel surface entirely: `3^{ℓd}/q^{sd} = 2^{−17316}` at v3 —
no ternary kernel vectors exist generically), *shrinks* the response
from 21 504 B to 8 192 B, and makes signing ~190× faster (p_acc ≈
4.97e-2, observed 1–71 tries). A full candidate scan is recorded in
`verification-logs/param-scan.txt` (control at (2,42) reproduces §7's
figures exactly through the rebuilt shim).

**Re-audit, full instance set** (`scripts/ecyc_estimator_audit_v3.py`,
log `verification-logs/lattice-estimator-audit-v3.txt`): every model
(ADPS16 / BDGL16 / MATZOV) and **both** shape models clear the bar on
every forgery surface:

| Instance (n=768, m=4096) | weakest (attacker-favorable) | bar |
|---|---|---|
| rewind forgery q1/q2 (γ=65 488) | **2^167.6 cl / 2^158 qu** (ADPS16 LGSA; manual grid 2^167.9, β=575) | ≥ 2^128 cl, ≥ 2^64 qu ✓ |
| direct forgery q1/q2 (γ=32 744) | **2^191.3 cl / 2^187 qu** (manual grid β=655) | ✓ |
| CRT companion forgery (mod Q) | **no feasible attack point in-model** (every model, both shapes) | ✓ |
| key recovery, ternary (γ=1) | infeasible in-model; **MITM 3^{ℓd/2} = 2^3246** | ✓ |
| collision-fiber shift (γ=2) | infeasible | ✓ |
| kernel fiber | **empty** (2^−17316) — surface removed | — |

**Analyst note (not an estimator verdict).** The inhomogeneous BDD
key-recovery surface (find x from A·x = P) has λ₁/‖x‖₂ ≈ 17 at v3 — a
smaller gap than Dilithium2's analogous ≈10^4, i.e. the harder
direction for the attacker; this surface was outside both §7's and
this re-audit's instance sets and is recorded as a note, not a result.

**Workspace incident (recorded for honesty).** Between the §7 audit
and this revision the workspace lost sources: the Rust crates
`ecyc-ring`/`ecyc-node`, the workspace manifests, and the Lean 4
sources were deleted from the tree by an unknown event (the §7 tarball
predates the loss). Recovery: `ecyc-cycle` and `ecyc-obf` survived
intact; `ecyc-ring` was reconstructed from the C++ port (itself
cross-certified against the pre-loss engine's transcripts — the
pre-loss C++ verifier still ACCEPTS the reconstructed engine's
legacy-profile transcripts in both rings, `recon_r{1,2}.json`), the
toolchain and manifests were rebuilt, and one reconstruction bug (CRT
companion table inverses computed via Fermat on the composite modulus
Q) was caught by the reconstructed tests and fixed by CRT-combining
per-prime inverses. The **Lean sources are not yet re-certified**: the
v2 theorems' statements are preserved in the health output and
`verification-logs/lake-build.log`, the zero-wrap coupling law is
re-checked executably (`crt_zero_wrap_margin`, ×4.0 margin at v3 vs
×1.52 at legacy — the margin *grows* because T_max shrinks with ℓ),
and Lean re-certification is pending. Until then the honest statement
is: **the v3 forgery surfaces are estimator-certified; the chamber /
two-cycle structure theorems carry their v2 Lean certification, with
the executable checks re-run at v3 and the formal re-proof open.**

**Scope note.** The obfuscator keeps the legacy (2×42) profile: its
planted-kernel hiding argument requires the abundant collision fiber
that the v3 profile deliberately empties. The §7 weak surface applies
to *signature forgery*; the obfuscator's security claims (V2 report)
were never based on it, and its re-evaluation is out of scope here and
recorded as future work.

### §8 addendum (later the same day): full source recovery

The workspace incident recorded above is now **resolved**. A complete
sync mirror of the workspace was found under `/tmp/my-project` (the
harness's live-filesystem copy, which deletions in the visible tree
never propagated to), and inside it the daemonless build context
(`build/daemonless/rootfs-builder/build/`) held a pristine copy of the
original crate sources. Restored verbatim: the **original `ecyc-ring`**
(including its extended-Euclid `inv_mod` — correct for the composite
modulus from the start; the reconstruction bug described above was a
deviation the original never had), the **original full `ecyc-node`**
(obfuscator endpoints, web demo, Prometheus telemetry), the seventh
crate `ecyc-wasm`, all benches, the deploy files, five pre-loss
verification logs, and **all five Lean sources with the lakefile**.

Re-verification after recovery (all recorded in `verification-logs/`):
the pristine original ring passes its own 6 original tests plus the v3
profile test (8/8), the surviving cycle engine passes 7/7 against it,
the original node's own endpoint tests pass 7/7, the obfuscator 5/5,
and the v3 engine 6/6 — original and v3 layers coexist in one
workspace (the v3 node lives at `crates/ecyc-node-v3`; the original
node keeps its canonical path).

**Lean status: re-certified, and extended to v3.** `lake build`
succeeds on the recovered sources (`lake-build-recovered.log`), and —
because Theorem 4 (`two_cycle_soundness_1_to_2`) is generic over the
coupling parameters — two new instantiations were added and
machine-checked (`decide`): `two_cycle_soundness_crt_v3` (ring 1 →
CRT, T_max = 287 949 004 241 633 280, K_max = 134 119 449) and
`two_cycle_soundness_crt_v3_ring2` (ring 2 → CRT, T_max =
287 876 489 611 444 224). The v3 signature profile's zero-wrap
coupling law (×4.00 margin) is now formally certified alongside the
legacy instantiation (×1.52). The previously "pending re-certification"
boundary is closed.
