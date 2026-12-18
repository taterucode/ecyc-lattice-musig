/-!
# ECycSIS.ChamberUniqueness

Canonical uniqueness of the `HighBits_α` chamber decomposition used by the
ECyc-SIS 2-cycle engine.  For `α > 0`, `α` even, and `α ∣ (q - 1)`, every
chamber pair `(R_hi, r_0)` with

* `R_hi ∈ [0, (q-1)/α - 1]`  (the chamber index, `M = (q-1)/α` buckets), and
* `r_0 ∈ (-α/2, α/2]`        (the centered chamber remainder)

is *uniquely* determined by the integer value `R_hi * α + r_0` it represents
(Theorem 1: `chamber_decomposition_unique`), and every such value lies in
`(-α/2, q - α/2] ⊂ (-α/2, q)`, i.e. it never wraps around `q`
(Theorem 2: `chamber_value_no_wrap`).

These two facts rule out quotient/remainder malleability inside
`HighBits_α` verification: a verifier that range-checks `R_hi` and `r_0` and
checks the reconstructed integer cannot be fooled by a different, also-valid
decomposition of the same value — none exists.

Dependency-free core Lean 4 (no Mathlib): the proofs use `omega`, which
abstracts the nonlinear monomials as opaque atoms; every cross-atom fact is
supplied explicitly through core `Int` lemmas.
-/
namespace ECycSIS

/-- Canonical chamber condition: `α > 0`, `α` even, and `α ∣ (q - 1)`. -/
structure ChamberParams where
  q : Int
  alpha : Int
  hq : q > 1
  halpha_pos : alpha > 0
  halpha_even : alpha % 2 = 0
  hdiv : (q - 1) % alpha = 0
  /-- Derivable from `hdiv` (`(q-1) % alpha = 0` with `q - 1 ≥ 1` forces
  `alpha ≤ q - 1`); carried explicitly so the downstream zero-wrap proofs
  stay inside core `omega`'s fragment (no variable-modulus reasoning). -/
  halpha_lt : alpha < q

/-- A valid chamber pair `(r_hi, r_0)` for the given chamber parameters. -/
def ValidChamber (p : ChamberParams) (r_hi r_0 : Int) : Prop :=
  0 ≤ r_hi ∧ r_hi < (p.q - 1) / p.alpha ∧ -(p.alpha / 2) < r_0 ∧ r_0 ≤ p.alpha / 2

/-- **Theorem 1 (Canonical Uniqueness).**
    If two valid chamber pairs represent the same integer value
    `r_hi * α + r_0`, they are strictly identical.  This rules out
    quotient/remainder malleability inside `HighBits_α` verification. -/
theorem chamber_decomposition_unique
    (p : ChamberParams) (r_hi1 r_01 r_hi2 r_02 : Int)
    (hv1 : ValidChamber p r_hi1 r_01)
    (hv2 : ValidChamber p r_hi2 r_02)
    (heq : r_hi1 * p.alpha + r_01 = r_hi2 * p.alpha + r_02) :
    r_hi1 = r_hi2 ∧ r_01 = r_02 := by
  obtain ⟨h1_lo, h1_hi, hr1_lo, hr1_hi⟩ := hv1
  obtain ⟨h2_lo, h2_hi, hr2_lo, hr2_hi⟩ := hv2
  have halpha_pos := p.halpha_pos
  have halpha_even := p.halpha_even
  have hhalf : p.alpha / 2 * 2 = p.alpha := by omega
  have hsplit : (r_hi1 - r_hi2) * p.alpha
      = r_hi1 * p.alpha - r_hi2 * p.alpha := Int.sub_mul _ _ _
  rcases Int.lt_trichotomy (r_hi1 - r_hi2) 0 with hneg | hzero | hpos
  · have hle : r_hi1 - r_hi2 ≤ (-1 : Int) := by omega
    have hmul : (r_hi1 - r_hi2) * p.alpha ≤ (-1 : Int) * p.alpha :=
      Int.mul_le_mul_of_nonneg_right hle (by omega)
    have hnegmul : (-1 : Int) * p.alpha = -p.alpha := by omega
    omega
  · -- the difference is zero: multiply through by α explicitly
    have hz : (r_hi1 - r_hi2) * p.alpha = 0 := by
      have h : (r_hi1 - r_hi2) * p.alpha = 0 * p.alpha := by rw [hzero]
      rw [Int.zero_mul] at h
      exact h
    omega
  · have hle : (1 : Int) ≤ r_hi1 - r_hi2 := by omega
    have hmul : (1 : Int) * p.alpha ≤ (r_hi1 - r_hi2) * p.alpha :=
      Int.mul_le_mul_of_nonneg_right hle (by omega)
    have honemul : (1 : Int) * p.alpha = p.alpha := by omega
    omega

/-- **Theorem 2 (Exact Range Containment / No Wrap).**
    Any valid chamber pair reconstructs an integer strictly inside
    `(-α/2, q)`: chamber values never wrap around the modulus `q`. -/
theorem chamber_value_no_wrap
    (p : ChamberParams) (r_hi r_0 : Int)
    (hv : ValidChamber p r_hi r_0) :
    -(p.alpha / 2) < r_hi * p.alpha + r_0 ∧ r_hi * p.alpha + r_0 < p.q := by
  obtain ⟨hhi_lo, hhi_hi, hr_lo, hr_hi⟩ := hv
  have hq := p.hq
  have halpha_pos := p.halpha_pos
  have halpha_even := p.halpha_even
  have hhalf : p.alpha / 2 * 2 = p.alpha := by omega
  have hdvd : p.alpha ∣ p.q - 1 := Int.dvd_of_emod_eq_zero p.hdiv
  have hdiv_exact : (p.q - 1) / p.alpha * p.alpha = p.q - 1 :=
    Int.ediv_mul_cancel hdvd
  have hP_nonneg : (0 : Int) ≤ r_hi * p.alpha :=
    Int.mul_nonneg hhi_lo (by omega)
  have hP_le : r_hi * p.alpha ≤ (p.q - 1) / p.alpha * p.alpha - p.alpha := by
    have h1 : r_hi ≤ (p.q - 1) / p.alpha - 1 := by omega
    have h2 : r_hi * p.alpha ≤ ((p.q - 1) / p.alpha - 1) * p.alpha :=
      Int.mul_le_mul_of_nonneg_right h1 (by omega)
    have h3 : ((p.q - 1) / p.alpha - 1) * p.alpha
        = (p.q - 1) / p.alpha * p.alpha - p.alpha := by
      have hone : (1 : Int) * p.alpha = p.alpha := by omega
      rw [Int.sub_mul, hone]
    omega
  constructor
  · omega
  · omega

end ECycSIS
