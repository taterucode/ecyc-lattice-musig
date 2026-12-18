import ECycSIS.ChamberUniqueness

/-!
# ECycSIS.TwoCycleSoundness

Zero-wrap 2-cycle soundness for the coupled rings
`R_{q_1} = Z_{q_1}[X]/(X^256+1)` and `R_{q_2} = Z_{q_2}[X]/(X^256+1)`.

A companion-ring verifier over `R_{q_other}` checks the native identity

  `T - (R_hi · α_self + r_0) - k · q_self ≡ 0  (mod q_other)`

with range-checked operands.  `zero_wrap_integer_lift` (Theorem 3) shows that
a congruence mod `q_other` of an integer `E` with `|E| < q_other / 2` forces
`E = 0` exactly over `Z`.  `two_cycle_soundness_1_to_2` (Theorem 4) combines
this with the chamber no-wrap bound (`ChamberUniqueness.chamber_value_no_wrap`)
and the **coupling inequality**

  `q_other > 2 · (T_max + q_self + K_max · q_self)`

to prove: the companion check implies the exact same-ring identity
`T ≡ R_hi · α_self + r_0 (mod q_self)` with zero foreign-field carry
emulation.

**Shipped instantiation.**  For the shipped primes the *per-prime* companion
reading (`q_other` = the other ~2^31 prime) cannot satisfy the coupling
inequality (2·q_self > q_other for both directions of any near-equal pair).
The instantiation that DOES satisfy it — with real margin — is the CRT
companion modulus `Q = q_1 · q_2 ≈ 2^62`; `two_cycle_soundness_crt_locked`
instantiates Theorem 4 with the exact shipped constants, so the CRT-companion
verifier in `ecyc-cycle` is machine-certified end to end.  The numeric proof
obligation `Q > 2·(T_max + q_1 + K_max·q_1)` reduces to ground integer
arithmetic and is closed by `decide`.

Constants (see the repo README, "Parameter errata"):
* `q_1 = 2146959361 = 2^31 - 2^19 + 1` (prime, `≡ 1 mod 512`), `α_1 = 2^19`.
* `q_2 = 2146418689` — corrected prime (the locked 2146451457 factors as
  `3 · 1291 · 554209`), `≡ 1 mod 2^14`, same 2^31 scale, `α_2 = 2^14`.
* `Q = q_1 · q_2 = 4608273696973897729`.
* `T_max = 755866052402872320` = exact bound on a coefficient of
  `A·z - c·P` over `Z` for `ℓ = 42, d = 256, w = 24, B = 2^15`.
* `K_max = 352063513` = exact bound on the integer quotient `k`.

**Shipped Rust extension (documented deviation).**  The Rust
`decompose_chamber` additionally accepts one extended bucket
`R_hi = M = (q-1)/α` for the residues `x ∈ (q-1-α/2, q-1]` that have no
representation with `R_hi ≤ M-1` (probability `α/(2q) ≈ 2^-13` per
coefficient).  That bucket carries `r_0 ∈ (-α/2, 0]`, reconstructs exactly
to `x < q` (the same no-wrap bound as `chamber_value_no_wrap`), and
uniqueness holds by the same window argument that
`chamber_decomposition_unique` uses (that proof only depends on the
`r_0` windows, not on the `R_hi` range).  The `ValidChamber` certified
here covers the core range `[0, M-1]`.
-/
namespace ECycSIS

/-- Coupled 2-cycle ring parameters (`R_{q_1} ↔ R_{q_2}`). -/
structure TwoCycleParams where
  p1 : ChamberParams
  p2 : ChamberParams
  T_max : Int
  K_max : Int
  hT_nonneg : T_max ≥ 0
  hK_nonneg : K_max ≥ 0
  /-- Coupling inequality (self → other): `q_other` strictly exceeds twice the
      maximum residual magnitude `T_max + q_self + K_max · q_self`. -/
  hcouple_1_to_2 : p2.q > 2 * (T_max + p1.q + K_max * p1.q)

/-- **Theorem 3 (Zero-Wrap Integer Lifting).**
    If `E ≡ 0 (mod q2)` and `|E| ≤ q2/2` (with the strict lower bound), then
    `E = 0` identically over `Z`. -/
theorem zero_wrap_integer_lift (q2 E : Int) (hq2 : q2 > 1)
    (hmod : E % q2 = 0)
    (hbound_lo : -(q2 / 2) < E)
    (hbound_hi : E ≤ q2 / 2) :
    E = 0 := by
  obtain ⟨m, hm⟩ := Int.dvd_of_emod_eq_zero hmod
  rcases Int.lt_trichotomy m 0 with hneg | hzero | hpos
  · have hm_le : m ≤ (-1 : Int) := by omega
    have hmul : q2 * m ≤ q2 * (-1 : Int) :=
      Int.mul_le_mul_of_nonneg_left hm_le (by omega)
    have hnq : q2 * (-1 : Int) = -q2 := by rw [Int.mul_neg, Int.mul_one]
    omega
  · -- m = 0: substitute INSIDE the product atom (omega abstracts q2*m
    -- opaquely, so the connection must be fed to it explicitly)
    have hz2 : q2 * m = 0 := by rw [hzero, Int.mul_zero]
    omega
  · have hm_ge : (1 : Int) ≤ m := by omega
    have hmul : q2 * (1 : Int) ≤ q2 * m :=
      Int.mul_le_mul_of_nonneg_left hm_ge (by omega)
    have hq2 : q2 * (1 : Int) = q2 := Int.mul_one _
    omega

/-- **Theorem 4 (2-Cycle Verification Soundness, `R_{q_1} → R_{q_2}`).**
    Any witness `(T, R_hi, r_0, k)` passing the native mod-`q_other` check
    with bounded operands satisfies the exact same-ring identity
    `T ≡ R_hi · α_1 + r_0 (mod q_1)`. -/
theorem two_cycle_soundness_1_to_2
    (cp : TwoCycleParams) (T_1 R_hi r_0 k_1 : Int)
    (hT_bound : -cp.T_max ≤ T_1 ∧ T_1 ≤ cp.T_max)
    (hk_bound : -cp.K_max ≤ k_1 ∧ k_1 ≤ cp.K_max)
    (hv_chamber : ValidChamber cp.p1 R_hi r_0)
    (hcheck_q2 : (T_1 - (R_hi * cp.p1.alpha + r_0) - k_1 * cp.p1.q) % cp.p2.q = 0) :
    T_1 % cp.p1.q = (R_hi * cp.p1.alpha + r_0) % cp.p1.q := by
  have hC_wrap := chamber_value_no_wrap cp.p1 R_hi r_0 hv_chamber
  have hq1 := cp.p1.hq
  have hq2 := cp.p2.hq
  have halpha_pos := cp.p1.halpha_pos
  have halpha_even := cp.p1.halpha_even
  have hcouple := cp.hcouple_1_to_2
  have hhalf1 : cp.p1.alpha / 2 * 2 = cp.p1.alpha := by omega
  have halpha_lt : cp.p1.alpha < cp.p1.q := cp.p1.halpha_lt
  -- bounds on the quotient atom k·q_self
  have hk_hi : k_1 * cp.p1.q ≤ cp.K_max * cp.p1.q :=
    Int.mul_le_mul_of_nonneg_right hk_bound.2 (by omega)
  have hk_lo : (-cp.K_max) * cp.p1.q ≤ k_1 * cp.p1.q :=
    Int.mul_le_mul_of_nonneg_right hk_bound.1 (by omega)
  have hnegmul : (-cp.K_max) * cp.p1.q = -(cp.K_max * cp.p1.q) := by
    rw [Int.neg_mul]
  -- the residual E := T - C - k·q_1 lies inside (-(q_other/2), q_other/2]
  have hE_hi : T_1 - (R_hi * cp.p1.alpha + r_0) - k_1 * cp.p1.q
      ≤ cp.p2.q / 2 := by omega
  have hE_lo : -(cp.p2.q / 2)
      < T_1 - (R_hi * cp.p1.alpha + r_0) - k_1 * cp.p1.q := by omega
  have hE_zero : T_1 - (R_hi * cp.p1.alpha + r_0) - k_1 * cp.p1.q = 0 :=
    zero_wrap_integer_lift cp.p2.q _ hq2 hcheck_q2 hE_lo hE_hi
  have hT_eq : T_1 = R_hi * cp.p1.alpha + r_0 + k_1 * cp.p1.q := by omega
  -- reduce mod q_self
  have hmod : T_1 % cp.p1.q
      = (R_hi * cp.p1.alpha + r_0 + k_1 * cp.p1.q) % cp.p1.q := by
    rw [hT_eq]
  have hstep : (R_hi * cp.p1.alpha + r_0 + k_1 * cp.p1.q) % cp.p1.q
      = (R_hi * cp.p1.alpha + r_0) % cp.p1.q := by
    have hcomm : k_1 * cp.p1.q = cp.p1.q * k_1 := Int.mul_comm _ _
    rw [hcomm]
    exact Int.add_mul_emod_self_left _ _ _
  omega

/-! ## Shipped instantiation: the CRT companion -/

/-- Chamber parameters of the shipped ring 1: `q_1 = 2^31 - 2^19 + 1`,
`α_1 = 2^19` (both divisibility facts are ground arithmetic). -/
def paramsQ1 : ChamberParams where
  q := 2146959361
  alpha := 524288
  hq := by decide
  halpha_pos := by decide
  halpha_even := by decide
  hdiv := by decide
  halpha_lt := by decide

/-- Chamber parameters of the CRT companion modulus
`Q = q_1 · q_2 = 4608273696973897729` (odd, so `2 ∣ Q - 1`). -/
def paramsQCRT : ChamberParams where
  q := 4608273696973897729
  alpha := 2
  hq := by decide
  halpha_pos := by decide
  halpha_even := by decide
  hdiv := by decide
  halpha_lt := by decide

/-- **Corollary (shipped build, machine-checked).**
    For the exact constants of the shipped Rust engine — `q_1 = 2146959361`,
    CRT companion `Q = q_1 · q_2 = 4608273696973897729`,
    `T_max = 755866052402872320`, `K_max = 352063513` — the coupling
    inequality holds, so any witness passing the CRT-companion check with
    range-checked operands satisfies the exact `R_{q_1}` same-ring identity.
    The coupling obligation is ground integer arithmetic, closed by
    `decide`. -/
theorem two_cycle_soundness_crt_locked (T_1 R_hi r_0 k_1 : Int)
    (hT_bound : -755866052402872320 ≤ T_1 ∧ T_1 ≤ 755866052402872320)
    (hk_bound : -352063513 ≤ k_1 ∧ k_1 ≤ 352063513)
    (hv_chamber : ValidChamber paramsQ1 R_hi r_0)
    (hcheck : (T_1 - (R_hi * paramsQ1.alpha + r_0) - k_1 * paramsQ1.q)
      % paramsQCRT.q = 0) :
    T_1 % paramsQ1.q
      = (R_hi * paramsQ1.alpha + r_0) % paramsQ1.q := by
  refine two_cycle_soundness_1_to_2
    { p1 := paramsQ1
      p2 := paramsQCRT
      T_max := 755866052402872320
      K_max := 352063513
      hT_nonneg := by decide
      hK_nonneg := by decide
      hcouple_1_to_2 := by
        -- reduce the def projections to literals first: omega abstracts
        -- paramsQ1.q / paramsQCRT.q as opaque atoms unless they are
        -- unfolded explicitly
        have hq1 : paramsQ1.q = 2146959361 := rfl
        have hqcrt : paramsQCRT.q = 4608273696973897729 := rfl
        have hground : (4608273696973897729 : Int)
            > 2 * (755866052402872320 + 2146959361
                   + 352063513 * 2146959361) := by decide
        omega }
    T_1 R_hi r_0 k_1 hT_bound hk_bound hv_chamber hcheck

/-! ## v3 signature profile (added 2026-12-10, SECURITY_ESTIMATES.md §8)

The generic Theorem 4 above carries any profile whose constants satisfy
the coupling inequality.  The security-revised signature profile
(s = 3, ℓ = 16) has the tighter bounds

* `T_max(v3, ring 1) = 287949004241633280` (ℓ₃·d·(q-1)·(B-w) + w·(q-1)),
* `K_max(v3) = 134119449`,
* `T_max(v3, ring 2) = 287876489611444224`, same `K_max` bound,

and the coupling obligation holds with ×4.00 margin (vs ×1.52 at the
legacy ℓ = 42 instantiation above), because `T_max` shrinks with ℓ.
Both corollaries below are closed by `decide` on ground arithmetic.
-/

/-- Chamber parameters of the shipped ring 2: `q_2 = 2146418689`
(corrected prime), `α_2 = 2^14`. -/
def paramsQ2 : ChamberParams where
  q := 2146418689
  alpha := 16384
  hq := by decide
  halpha_pos := by decide
  halpha_even := by decide
  hdiv := by decide
  halpha_lt := by decide

/-- **Corollary (v3 signature profile, ring 1 → CRT, machine-checked).**
For the security-revised parameters (s = 3, ℓ = 16) the coupling
inequality holds with ×4.00 margin, so any witness passing the
CRT-companion check with the v3 range-checked operands satisfies the
exact `R_{q_1}` same-ring identity. -/
theorem two_cycle_soundness_crt_v3 (T_1 R_hi r_0 k_1 : Int)
    (hT_bound : -287949004241633280 ≤ T_1 ∧ T_1 ≤ 287949004241633280)
    (hk_bound : -134119449 ≤ k_1 ∧ k_1 ≤ 134119449)
    (hv_chamber : ValidChamber paramsQ1 R_hi r_0)
    (hcheck : (T_1 - (R_hi * paramsQ1.alpha + r_0) - k_1 * paramsQ1.q)
      % paramsQCRT.q = 0) :
    T_1 % paramsQ1.q
      = (R_hi * paramsQ1.alpha + r_0) % paramsQ1.q := by
  refine two_cycle_soundness_1_to_2
    { p1 := paramsQ1
      p2 := paramsQCRT
      T_max := 287949004241633280
      K_max := 134119449
      hT_nonneg := by decide
      hK_nonneg := by decide
      hcouple_1_to_2 := by
        have hq1 : paramsQ1.q = 2146959361 := rfl
        have hqcrt : paramsQCRT.q = 4608273696973897729 := rfl
        have hground : (4608273696973897729 : Int)
            > 2 * (287949004241633280 + 2146959361
                   + 134119449 * 2146959361) := by decide
        omega }
    T_1 R_hi r_0 k_1 hT_bound hk_bound hv_chamber hcheck

/-- **Corollary (v3 signature profile, ring 2 → CRT, machine-checked).**
The symmetric instantiation for the corrected ring-2 prime. -/
theorem two_cycle_soundness_crt_v3_ring2 (T_2 R_hi r_0 k_2 : Int)
    (hT_bound : -287876489611444224 ≤ T_2 ∧ T_2 ≤ 287876489611444224)
    (hk_bound : -134119449 ≤ k_2 ∧ k_2 ≤ 134119449)
    (hv_chamber : ValidChamber paramsQ2 R_hi r_0)
    (hcheck : (T_2 - (R_hi * paramsQ2.alpha + r_0) - k_2 * paramsQ2.q)
      % paramsQCRT.q = 0) :
    T_2 % paramsQ2.q
      = (R_hi * paramsQ2.alpha + r_0) % paramsQ2.q := by
  refine two_cycle_soundness_1_to_2
    { p1 := paramsQ2
      p2 := paramsQCRT
      T_max := 287876489611444224
      K_max := 134119449
      hT_nonneg := by decide
      hK_nonneg := by decide
      hcouple_1_to_2 := by
        have hq2 : paramsQ2.q = 2146418689 := rfl
        have hqcrt : paramsQCRT.q = 4608273696973897729 := rfl
        have hground : (4608273696973897729 : Int)
            > 2 * (287876489611444224 + 2146418689
                   + 134119449 * 2146418689) := by decide
        omega }
    T_2 R_hi r_0 k_2 hT_bound hk_bound hv_chamber hcheck

end ECycSIS
