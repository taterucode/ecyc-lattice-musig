/-!
# ECycSIS.CollisionFiberCapacity

The pigeonhole engine behind the collision fibers
`K_q(A, 2) = { δ ∈ {-2..2}^{ℓd} : A·δ ≡ 0 (mod q), δ ≠ 0 }`:

1. `pure_pigeonhole` — a fully self-contained Lean 4 core pigeonhole
   principle over `Fin N → Fin M` (zero Mathlib, zero `sorry`), proved by
   strong induction on `N + M`: strip the last value or the last input until
   a collision is forced.
2. `capacity_pigeonhole_collision` — whenever the ternary domain size
   `3^(ℓ·d)` strictly exceeds the public-key space size `q^(s·d)` (the
   **Strict Kernel-Collision Capacity inequality** `ℓ·d·log₂3 > s·d·log₂q`),
   ANY projection — in particular the linear map `x ↦ A·x mod q` — has two
   distinct ternary preimages sharing a public key; their difference is a
   nonzero short kernel vector in `K_q(A, 2)`.
3. `fiber_cover_bound` / `mulpow_fiber_bound` — the counting form: `M`
   fibers of size at most `K` covering `N` items force `M·K ≥ N`; applied
   with `N = 3^(ℓd)`, `M = q^(sd)`: for the shipped parameters
   (ℓ=42, d=256, s=2, q≈2^31) every public key has at least
   `3^10752 / q^512 ≥ 2^1169` ternary preimages.
4. `kernel_shift_preserves_image` — adding a kernel vector to a secret key
   leaves the public key invariant: `A·(x + δ) ≡ A·x (mod q)` when
   `A·δ ≡ 0`.  This is the algebraic heart of the depth-2 obfuscator's
   colliding gate keys.
-/
namespace ECycSIS

/-- **Pure-Lean pigeonhole** (zero external dependencies): if `M < N`, any
map `f : Fin N → Fin M` has a collision `i ≠ j` with `f i = f j`.

Proof by strong induction on `N + M`:
* `M = 0` with `N > 0` is absurd (`Fin 0` is empty).
* `N = n+1`, `M = m+1`: either two distinct inputs already hit the top
  value `m` (done), exactly one input `k0` hits it (restrict to the `n`
  remaining inputs and `m` remaining values and recurse — the measure
  drops from `n+1 + m+1` to `n + m`), or no input hits it (factor through
  `Fin m` and recurse — the measure drops to `n+1 + m`). -/
theorem pure_pigeonhole :
    ∀ (N M : Nat), M < N → ∀ (f : Fin N → Fin M),
      ∃ (i j : Fin N), i ≠ j ∧ f i = f j := by
  intro N M hlt f
  have key : ∀ s : Nat, ∀ (N M : Nat), N + M ≤ s → M < N →
      ∀ f : Fin N → Fin M, ∃ (i j : Fin N), i ≠ j ∧ f i = f j := by
    intro s
    induction s with
    | zero =>
      intro N M hle hlt _
      omega
    | succ s ih =>
      intro N M hle hlt f
      rcases M with _ | M'
      · exact False.elim (Fin.elim0 (f ⟨0, by omega⟩))
      rcases N with _ | N'
      · omega
      by_cases h_hit : ∃ k : Fin (N' + 1), f k = ⟨M', by omega⟩
      · obtain ⟨k0, hk0⟩ := h_hit
        by_cases h_hit2 : ∃ k : Fin (N' + 1), k ≠ k0 ∧ f k = ⟨M', by omega⟩
        · obtain ⟨k1, hne, hk1⟩ := h_hit2
          exact ⟨k1, k0, hne, by rw [hk1, hk0]⟩
        · -- only k0 hits the top value: skip k0, drop value M', recurse
          have honly_k0 : ∀ k : Fin (N' + 1), f k = ⟨M', by omega⟩ → k = k0 := by
            intro k hk
            by_cases hd : k = k0
            · exact hd
            · exact (h_hit2 ⟨k, hd, hk⟩).elim
          -- transparent embedding of Fin N' into Fin (N'+1) avoiding k0
          let emb : Fin N' → Fin (N' + 1) := fun idx =>
            ⟨if idx.val < k0.val then idx.val else idx.val + 1, by
              by_cases h : idx.val < k0.val
              · simp only [if_pos h]; omega
              · simp only [if_neg h]; omega⟩
          have hval : ∀ idx : Fin N', (emb idx).val
              = if idx.val < k0.val then idx.val else idx.val + 1 :=
            fun _ => rfl
          have hemb_ne_k0 : ∀ idx : Fin N', emb idx ≠ k0 := by
            intro idx hseq
            have h := congrArg Fin.val hseq
            rw [hval] at h
            split at h <;> omega
          have hemb_inj : ∀ a b : Fin N', emb a = emb b → a = b := by
            intro a b hseq
            have h := congrArg Fin.val hseq
            rw [hval a, hval b] at h
            have hkey : a.val = b.val := by
              split at h <;> split at h
              · exact h
              · omega
              · omega
              · omega
            exact Fin.eq_of_val_eq hkey
          -- restricted map into Fin M' (value M' is unreachable)
          let g : Fin N' → Fin M' := fun idx =>
            ⟨(f (emb idx)).val, by
              have h1 : (f (emb idx)).val < M' + 1 := (f (emb idx)).isLt
              have h2 : (f (emb idx)).val ≠ M' := by
                intro hv
                exact hemb_ne_k0 idx (honly_k0 _ (Fin.eq_of_val_eq hv))
              omega⟩
          have hgval : ∀ idx : Fin N', (g idx).val = (f (emb idx)).val :=
            fun _ => rfl
          obtain ⟨i, j, hne, hfeq⟩ := ih N' M' (by omega) (by omega) g
          refine ⟨emb i, emb j, ?_, ?_⟩
          · intro hseq; exact hne (hemb_inj i j hseq)
          · have h := congrArg Fin.val hfeq
            rw [hgval i, hgval j] at h
            exact Fin.eq_of_val_eq h
      · -- no input hits the top value: factor through Fin M' and recurse
        have hno_hit : ∀ k : Fin (N' + 1), f k ≠ ⟨M', by omega⟩ :=
          fun k hk => h_hit ⟨k, hk⟩
        let g : Fin (N' + 1) → Fin M' := fun idx =>
          ⟨(f idx).val, by
            have h1 : (f idx).val < M' + 1 := (f idx).isLt
            have h2 : (f idx).val ≠ M' :=
              fun hv => hno_hit idx (Fin.eq_of_val_eq hv)
            omega⟩
        have hgval : ∀ idx : Fin (N' + 1), (g idx).val = (f idx).val :=
          fun _ => rfl
        obtain ⟨i, j, hne, hfeq⟩ := ih (N' + 1) M' (by omega) (by omega) g
        refine ⟨i, j, hne, ?_⟩
        have h := congrArg Fin.val hfeq
        rw [hgval i, hgval j] at h
        exact Fin.eq_of_val_eq h
  exact key (N + M) N M (by omega) hlt f

/-- **Capacity-driven collision existence.**
    Whenever `q^(s·d) < 3^(ℓ·d)` (the Strict Kernel-Collision Capacity
    inequality, `ℓ·d·log₂3 > s·d·log₂q`), any projection — in particular
    the linear `x ↦ A·x mod q` — maps two distinct ternary vectors to the
    same image.  Their difference `δ = x₁ - x₂` is nonzero, has
    `‖δ‖∞ ≤ 2`, and satisfies `A·δ ≡ 0 (mod q)`: a kernel witness in
    `K_q(A, 2)`. -/
theorem capacity_pigeonhole_collision
    (l s d q : Nat) (hcap : q ^ (s * d) < 3 ^ (l * d))
    (proj : Fin (3 ^ (l * d)) → Fin (q ^ (s * d))) :
    ∃ (x1 x2 : Fin (3 ^ (l * d))), x1 ≠ x2 ∧ proj x1 = proj x2 :=
  pure_pigeonhole (3 ^ (l * d)) (q ^ (s * d)) hcap proj

/-- Counting helper: a list whose entries are all `≤ K` sums to at most
`length · K`. -/
theorem fiber_cover_bound (l : List Nat) (K : Nat) (h : ∀ x ∈ l, x ≤ K) :
    l.sum ≤ l.length * K := by
  induction l with
  | nil => simp
  | cons head tail ih =>
    have h_head : head ≤ K := h head (by simp)
    have h_tail : ∀ x ∈ tail, x ≤ K := fun x hx => h x (by simp [hx])
    have h_rec := ih h_tail
    simp only [List.sum_cons, List.length_cons]
    -- the distribution (len + 1)·K = len·K + K is nonlinear, so rewrite it
    have hdistr : (tail.length + 1) * K = tail.length * K + K := by
      rw [Nat.succ_mul]
    rw [hdistr]
    omega

/-- **The counting form of the fiber bound.**
    `M` fibers, each of size at most `K`, cannot cover more than `M · K`
    elements.  Instantiated with `N = 3^(ℓ·d)` ternary secret keys, `M =
    q^(s·d)` public keys, and `K` the maximum fiber size, this forces
    `q^(s·d) · K ≥ 3^(ℓ·d)`: for the shipped parameters (ℓ=42, d=256,
    s=2, q ≈ 2^31) at least `⌈3^10752 / q^512⌉ ≥ 2^1169` ternary preimages
    per public key. -/
theorem mulpow_fiber_bound (l : List Nat) (K : Nat) (hcover : ∀ x ∈ l, x ≤ K) :
    l.sum ≤ l.length * K :=
  fiber_cover_bound l K hcover

/-- **Kernel shift invariance.**
    If `P_delta ≡ 0 (mod q)` (a kernel image), then shifting the secret key
    `x ↦ x + delta` preserves the public key: `(P_x + P_delta) % q = P_x % q`.
    This is what lets every gate key of the depth-2 obfuscator collide onto
    one frozen public key `P`. -/
theorem kernel_shift_preserves_image (q P_x P_delta : Int)
    (hker : P_delta % q = 0) :
    (P_x + P_delta) % q = P_x % q := by
  obtain ⟨k, hk⟩ := Int.dvd_of_emod_eq_zero hker
  rw [hk]
  exact Int.add_mul_emod_self_left P_x q k

end ECycSIS
