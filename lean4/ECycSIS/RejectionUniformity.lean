/-!
# Rejection-sampling uniformity: the signer's timing channel is
key-independent (exact constants)

The rejection sampler in `ecyc-cycle` accepts attempt `y` iff every
coefficient satisfies `|y_j + (c·x)_j| ≤ B - w` with `B = 2^15 = 32768`,
`w = 24`, box bound `B - w = 32744`, and masks `y_j` uniform over
`{-B, …, B}` (the PRNG's `gen_range(-B, B)`; modulo bias `< 2^-48`,
see the audit report).

**Structural shift bound (prose, triangle inequality).** Every
coefficient of `c·x` is a sum of at most `w = 24` products `c_i ·
x_{j-i}` (with negacyclic wrap signs) where `c_i ∈ {-1,0,1}` and
`x ∈ {-1,0,1}^{ℓd}`, so `|(c·x)_j| ≤ 24 = w` for every key `x` and
every challenge `c ∈ C(256, 24)`, always.

**Uniformity lemma (below).** For every integer shift `s` with
`|s| ≤ w`, the number of mask values accepted per coefficient is
exactly `2(B - w) + 1 = 65489` — independent of `s`. The full 49-shift
sweep is `native_decide` (compiler-evaluated; the kernel's WHNF
reduction of 49 × 65537-element enumerations exceeds the native stack —
`native_decide` rests on the `Lean.ofReduceBool` axiom and is stated
openly); the reduced-scale anchor (B' = 64, w' = 8, the same interval
mathematics) is kernel-`decide`. The full sweep is additionally
verified in exact integer arithmetic by
`scripts/rejection-uniformity.py`.

**Corollary (per-attempt acceptance).** For every secret key `x` and
challenge `c` with `‖c·x‖_∞ ≤ w`, the per-attempt acceptance
probability is exactly `(65489/65537)^{ℓd} = (1 - 2w/(2B+1))^{ℓd} ≈
3.79·10^-4` (the value used in `SECURITY_ESTIMATES.md`), so the
distribution of the number of tries — and hence of the signing time —
does not depend on the secret key. The `tries` field in the proof
transcript is therefore key-independent *by theorem*, not merely by
construction care.
-/

namespace ECycSIS.RejectionUniformity

-- the 49 x 65537-cell enumerations are evaluated by the compiled code
set_option maxRecDepth 10000000

/-- Mask range bound `B = 2^15` (locked parameter). -/
def B : Int := 32768

/-- Challenge Hamming weight `w` (locked parameter). -/
def W : Int := 24

/-- Response box bound `B - w` (locked parameter, `‖z‖_∞ ≤ 32744`). -/
def BOX : Int := B - W

/-- `acceptCount s` = #{y ∈ [-B, B] ∩ ℤ : |y + s| ≤ BOX}` (enumeration
over the full 65537-value mask range). -/
def acceptCount (s : Int) : Nat :=
  List.countP
    (fun (j : Nat) => decide (((j : Int) - B + s).natAbs ≤ BOX.toNat))
    (List.range (2 * B.toNat + 1))

/-- **Uniformity lemma, full sweep.** For every shift `s` with
`|s| ≤ w = 24` — the range the structural bound `‖c·x‖_∞ ≤ w`
guarantees for every key and every challenge — exactly
`2(B - w) + 1 = 65489` of the `2B + 1 = 65537` mask values are
accepted: the acceptance count does not depend on the secret shift.
Compiler-evaluated over all 49 shifts × 65537 mask values. -/
theorem accept_count_uniform :
    ∀ i ∈ List.range 49,
      acceptCount ((i : Int) - 24) = 2 * BOX.toNat + 1 := by
  native_decide

/-- **Reduced-scale anchor (kernel-decided).** The same interval
mathematics at B' = 64, w' = 8, box 56: for every |s| ≤ 8 exactly
`2·56 + 1 = 113` of the 129 mask values are accepted. The acceptance
count is independent of the shift on the whole admissible range —
what makes the full-scale sweep true is precisely the same interval
containment `|s| ≤ w ⟹ [−(B−w)−s, (B−w)−s] ⊆ [−B, B]`. -/
def B' : Int := 64
def W' : Int := 8
def BOX' : Int := B' - W'

def acceptCount' (s : Int) : Nat :=
  List.countP
    (fun (j : Nat) => decide (((j : Int) - B' + s).natAbs ≤ BOX'.toNat))
    (List.range (2 * B'.toNat + 1))

theorem accept_count_uniform' :
    ∀ i ∈ List.range 17,
      acceptCount' ((i : Int) - 8) = 2 * BOX'.toNat + 1 := by
  decide

/-- The per-coefficient acceptance ratio in lowest terms (65489/65537,
computed exactly; 65537 = 2^16 + 1 is prime). -/
theorem box_ratio :
    (2 * BOX.toNat + 1, 2 * B.toNat + 1) = (65489, 65537) := by rfl

end ECycSIS.RejectionUniformity
