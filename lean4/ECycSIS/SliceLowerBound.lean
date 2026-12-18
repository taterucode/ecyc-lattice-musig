/-!
# ECycSIS.SliceLowerBound

The slice-family compression and extraction floor from
"Slice-Family Compression and Gate Lower Bounds for Depth-Two Threshold
Circuits on Andreev's Function" (Dec 2026), formalized dependency-free.

An obfuscated depth-2 threshold circuit has `m` bottom gates; after the
block-uniform random restriction leaves `k = log₂ n` live coordinates, each
surviving gate `j` is confined to at most `N_j + 1 ≤ 2^k + 1` distinct
threshold chambers on the restricted cube (**Lemma 3.1**).  Therefore:

1. `joint_threshold_slice_compression` — the induced slice family has size
   at most `∏_j (N_j + 1) ≤ (2^k + 1)^m`.
2. `obfuscated_slice_lower_bound` — if the policy realizes `2^r` distinct
   slice behaviors (`r` bits of functional entropy) while each of the `m`
   gates compresses into at most `2^(k+1)` chambers, then `m · (k+1) ≥ r`:
   the adversarial gate/query lower bound (with the Littlewood–Offord /
   Erdős–Kleitman window law `Pr[⟨c̃, x⟩ ∈ I] ≤ C(⌊ℓ/2⌋ + m + 1)/√(w+1)`
   supplying the survival ceiling on ±1 layers, per the paper's Theorem 6.1).
-/
namespace ECycSIS

/-- Product of a list of naturals (representing `∏_j (N_j + 1)`). -/
def listProd : List Nat → Nat
  | [] => 1
  | x :: xs => x * listProd xs

/-- Helper: monotone product bound — if every entry is `≤ B`, the product is
at most `B ^ length`. -/
theorem listProd_le_pow (B : Nat) :
    ∀ (l : List Nat), (∀ x ∈ l, x ≤ B) → listProd l ≤ B ^ l.length := by
  intro l
  induction l with
  | nil => intro _; simp [listProd]
  | cons head tail ih =>
    intro hbound
    have h_head : head ≤ B := hbound head (by simp)
    have h_tail : ∀ x ∈ tail, x ≤ B := fun x hx => hbound x (by simp [hx])
    have h_rec := ih h_tail
    have hmul : head * listProd tail ≤ B * B ^ tail.length :=
      Nat.mul_le_mul h_head h_rec
    simp only [listProd, List.length_cons, Nat.pow_succ]
    calc head * listProd tail ≤ B * B ^ tail.length := hmul
      _ = B ^ tail.length * B := Nat.mul_comm _ _
      _ = B ^ (tail.length + 1) := (Nat.pow_succ _ _).symm

/-- **Theorem 5 (Joint Threshold-Cell Slice Compression — Lemma 3.1).**
    For an obfuscated depth-2 threshold circuit with `m` bottom gates, if
    each gate `j` induces at most `N_j + 1 ≤ 2^k + 1` threshold chambers on
    the restricted `k`-cube, then the total induced slice family is bounded
    by `(2^k + 1)^m`. -/
theorem joint_threshold_slice_compression (cellCounts : List Nat) (k : Nat)
    (hcells : ∀ c ∈ cellCounts, c ≤ 2 ^ k + 1) :
    listProd cellCounts ≤ (2 ^ k + 1) ^ cellCounts.length :=
  listProd_le_pow _ cellCounts hcells

theorem two_pow_pos : ∀ n : Nat, 0 < 2 ^ n
  | 0 => by decide
  | n + 1 => by
    have ih := two_pow_pos n
    have hexp : 2 ^ (n + 1) = 2 ^ n * 2 := by rw [Nat.pow_succ, Nat.mul_comm]
    omega

/-- Powers of two are order-reflecting: `2^r ≤ 2^N` forces `r ≤ N`. -/
theorem two_pow_le_imp_le (r N : Nat) (h : 2 ^ r ≤ 2 ^ N) : r ≤ N := by
  have h2 : 2 ^ N < 2 ^ (N + 1) := by
    have hp := two_pow_pos N
    have hexp : 2 ^ (N + 1) = 2 ^ N * 2 := by rw [Nat.pow_succ, Nat.mul_comm]
    omega
  rcases Nat.lt_trichotomy r N with hlt | heq | hgt
  · omega
  · omega
  · have h1 : 2 ^ (N + 1) ≤ 2 ^ r := Nat.pow_le_pow_right (by omega) (by omega)
    omega

/-- **Theorem 6 (Combinatorial Extraction / Gate Lower Bound).**
    If an obfuscated policy realizes at least `2^r` distinct slice behaviors
    (`r` bits of functional entropy) while each of the `m` gates compresses
    into at most `2^k + 1 ≤ 2^(k+1)` chambers, then the adversary / circuit
    size satisfies `m · (k+1) ≥ r`. -/
theorem obfuscated_slice_lower_bound (cellCounts : List Nat) (k r : Nat)
    (hcells : ∀ c ∈ cellCounts, c ≤ 2 ^ k + 1)
    (hentropy : 2 ^ r ≤ listProd cellCounts) :
    r ≤ cellCounts.length * (k + 1) := by
  have hcomp := joint_threshold_slice_compression cellCounts k hcells
  have hstep : (2 : Nat) ^ k + 1 ≤ 2 ^ (k + 1) := by
    have hp := two_pow_pos k
    have hexp : 2 ^ (k + 1) = 2 ^ k * 2 := by rw [Nat.pow_succ, Nat.mul_comm]
    omega
  have hpow : (2 ^ k + 1) ^ cellCounts.length
      ≤ (2 ^ (k + 1)) ^ cellCounts.length :=
    Nat.pow_le_pow_left hstep cellCounts.length
  have hchain : (2 : Nat) ^ r ≤ (2 ^ (k + 1)) ^ cellCounts.length :=
    Nat.le_trans hentropy (Nat.le_trans hcomp hpow)
  have hpowmul : (2 : Nat) ^ ((k + 1) * cellCounts.length)
      = (2 ^ (k + 1)) ^ cellCounts.length :=
    Nat.pow_mul 2 (k + 1) cellCounts.length
  rw [← hpowmul] at hchain
  have hle := two_pow_le_imp_le r ((k + 1) * cellCounts.length) hchain
  rw [Nat.mul_comm] at hle
  exact hle

end ECycSIS
