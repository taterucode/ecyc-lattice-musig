import Ecyc.Model

/-!
# §6 lemma 1 — the applied-txid replay lemma

**Rust:** `state.rs::apply_tx` refuses any tx whose txid is in the
global `applied_txids` set (state.rs:320) and inserts the txid only
on success (state.rs:894).

**What is proven here:**

* `replay_refused` — the refusal itself, verbatim;
* `apply_inv` / `applied_of_some` — a successful step appends exactly
  the txid (structural lemmas reused by the other §6 lemmas);
* `applied_mono` — the applied set only grows;
* `replay_never_twice` — over ANY valid trace, no txid occurs twice.
-/

namespace Ecyc

/-- Duplicate-freeness for lists of txids (Mathlib-free). -/
def NodupT : List Nat → Prop
  | [] => True
  | a :: as => a ∉ as ∧ NodupT as

/-- Constructor lemma: cons preserves duplicate-freeness. -/
theorem nodupT_cons {a : Nat} {as : List Nat}
    (h : a ∉ as) (hd : NodupT as) : NodupT (a :: as) :=
  ⟨h, hd⟩

/-! ### The refusal, verbatim -/

theorem replay_refused (s : Model) (tx : Tx) (h : tx.txid ∈ s.applied) :
    apply s tx = none := by
  simp [apply, h]

/-! ### Structural inversion of a successful step -/

theorem apply_inv {s s' : Model} {tx : Tx} (h : apply s tx = some s') :
    tx.txid ∉ s.applied ∧
    ∃ s2, applyCore s tx = some s2 ∧
      s' = { s2 with applied := s.applied ++ [tx.txid] } := by
  unfold apply at h
  split at h
  · simp at h
  · rename_i hmem
    cases hc : applyCore s tx with
    | none => rw [hc] at h; simp at h
    | some s2 =>
        rw [hc] at h
        dsimp only at h
        simp only [Option.some.injEq] at h
        exact ⟨hmem, s2, rfl, h.symm⟩

/-- A successful step appends exactly its txid to the applied set. -/
theorem applied_of_some {s s' : Model} {tx : Tx} (h : apply s tx = some s') :
    s'.applied = s.applied ++ [tx.txid] := by
  cases apply_inv h with
  | intro hmem hrest =>
      cases hrest with
      | intro s2 hrest =>
          cases hrest with
          | intro _ heq =>
              subst heq
              rfl

/-- The applied-txid set only grows. -/
theorem applied_mono {s s' : Model} {tx : Tx} (h : apply s tx = some s') :
    ∀ t, t ∈ s.applied → t ∈ s'.applied := by
  rw [applied_of_some h]
  intro t ht
  simp [ht]

/-! ### Map-membership helper (Mathlib-free `List.mem_map`) -/

theorem mem_map_txid {t : Nat} : ∀ {txs : List Tx},
    t ∈ txs.map Tx.txid → ∃ tx', tx' ∈ txs ∧ tx'.txid = t
  | [], h => by cases h
  | tx :: txs, h => by
      have hmap : (tx :: txs).map Tx.txid = tx.txid :: txs.map Tx.txid := rfl
      rw [hmap] at h
      cases h with
      | head => exact ⟨tx, List.Mem.head _, rfl⟩
      | tail =>
          rename_i hmt
          cases mem_map_txid hmt with
          | intro w hw => exact ⟨w, List.Mem.tail _ hw.1, hw.2⟩

/-! ### Traces: monotonicity of the applied set -/

theorem trace_applied_mono {s s'' : Model} {txs : List Tx}
    (h : Trace s txs s'') : ∀ t, t ∈ s.applied → t ∈ s''.applied := by
  induction h with
  | nil => intro t ht; exact ht
  | step hstep _ ih =>
      intro t ht
      exact ih t (applied_mono hstep t ht)

/-- Every tx of a trace has its txid in the final applied set. -/
theorem trace_txid_mem {s s'' : Model} {txs : List Tx}
    (h : Trace s txs s'') : ∀ tx ∈ txs, tx.txid ∈ s''.applied := by
  induction h with
  | nil => intro tx hm; cases hm
  | step hstep hrest ih =>
      intro tx hm
      cases hm with
      | head =>
          apply trace_applied_mono hrest
          rw [applied_of_some hstep]
          simp
      | tail =>
          rename_i hmt
          exact ih tx hmt

/-! ### Decomposition: any member of a trace applies inside it -/

theorem trace_split {so sf : Model} {txs : List Tx} {tx' : Tx}
    (h : Trace so txs sf) :
    tx' ∈ txs →
    ∃ pre suf s2 s3,
      txs = pre ++ tx' :: suf ∧
      Trace so pre s2 ∧
      apply s2 tx' = some s3 ∧
      Trace s3 suf sf := by
  induction h with
  | nil => intro hm; cases hm
  | step hstep hrest ih =>
      intro hm
      cases hm with
      | head => exact ⟨[], _, _, _, rfl, Trace.nil, hstep, hrest⟩
      | tail =>
          rename_i hmt
          cases ih hmt with
          | intro pre h1 =>
              cases h1 with
              | intro suf h2 =>
                  cases h2 with
                  | intro s2 h3 =>
                      cases h3 with
                      | intro s3 h4 =>
                          cases h4 with
                          | intro heqs h5 =>
                              cases h5 with
                              | intro hpre h6 =>
                                  cases h6 with
                                  | intro hap hfinal =>
                                      rename_i a b c tx txs
                                      exact ⟨tx :: pre, suf, s2, s3, by simp [heqs],
                                        Trace.step hstep hpre, hap, hfinal⟩

/-! ### The head's txid cannot reappear in the tail -/

theorem head_not_in_tail {s s' s'' : Model} {tx : Tx} {txs : List Tx}
    (hstep : apply s tx = some s') (hrest : Trace s' txs s'')
    (hmem : tx.txid ∈ txs.map Tx.txid) : False := by
  cases mem_map_txid hmem with
  | intro tx' hx =>
      cases hx with
      | intro hm' heq =>
      have hins : tx.txid ∈ s'.applied := by
        rw [applied_of_some hstep]
        simp
      cases trace_split hrest hm' with
      | intro pre h1 =>
          cases h1 with
          | intro suf h2 =>
              cases h2 with
              | intro s2 h3 =>
                  cases h3 with
                  | intro s3 h4 =>
                      cases h4 with
                      | intro heqs h5 =>
                          cases h5 with
                          | intro hpre h6 =>
                              cases h6 with
                              | intro hap _ =>
          have hcontain : tx.txid ∈ s2.applied :=
            trace_applied_mono hpre tx.txid hins
          rw [← heq] at hcontain
          rw [replay_refused s2 tx' hcontain] at hap
          simp at hap

/-! ### The §6 lemma -/

/-- **The applied-txid replay lemma, trace form:** along any valid
trace, no txid applies twice — the mapped txid list of the trace is
duplicate-free. The single-step refusal is `replay_refused`; this is
its lift to whole histories. -/
theorem replay_never_twice {s s'' : Model} {txs : List Tx}
    (h : Trace s txs s'') : NodupT (txs.map Tx.txid) := by
  induction h with
  | nil => exact True.intro
  | step hstep hrest ih =>
      exact nodupT_cons (fun hmem => head_not_in_tail hstep hrest hmem) ih

theorem core_transfer_inv {s s2 : Model} {i : Nat} {src dst : Nat} {amt : Nat}
    (h : applyCore s (.transfer i src dst amt) = some s2) :
    src ≠ s.custody ∧ amt ≠ 0 ∧ s.balances src ≥ amt + TxFee ∧
    s2 = { s with
        balances := updBal
          (updBal s.balances src (s.balances src - (amt + TxFee)))
          dst (s.balances dst + amt) } := by
  simp only [applyCore] at h
  split at h
  · simp at h
  · rename_i h1
    split at h
    · simp at h
    · rename_i h2
      split at h
      · simp at h
      · rename_i h3
        simp only [Option.some.injEq] at h
        subst h
        exact ⟨h1, h2, by omega, rfl⟩

theorem core_fundCustody_inv {s s2 : Model} {i : Nat} {amt : Nat}
    (h : applyCore s (.fundCustody i amt) = some s2) :
    s2 = { s with
        balances := updBal s.balances s.custody
          (s.balances s.custody + amt) } := by
  simp only [applyCore, Option.some.injEq] at h
  exact h.symm

theorem core_settle_inv {s s2 : Model} {i : Nat} {newSupply : Nat}
    (h : applyCore s (.settle i newSupply) = some s2) :
    s.balances s.custody ≥ newSupply ∧ s2 = { s with supply := newSupply } := by
  simp only [applyCore] at h
  split at h
  · simp at h
  · rename_i hguard
    simp only [Option.some.injEq] at h
    subst h
    exact ⟨by omega, rfl⟩

theorem core_forcedExit_inv {s s2 : Model} {i : Nat} {who : Nat} {amt : Nat}
    (h : applyCore s (.forcedExit i who amt) = some s2) :
    amt ≠ 0 ∧ who ≠ s.custody ∧ s.balances s.custody ≥ amt + TxFee ∧
    s2 = { s with
        balances := updBal
          (updBal s.balances s.custody (s.balances s.custody - (amt + TxFee)))
          who (s.balances who + amt),
        supply := s.supply - amt } := by
  simp only [applyCore] at h
  split at h
  · simp at h
  · rename_i h1
    split at h
    · simp at h
    · rename_i h2
      split at h
      · simp at h
      · rename_i h3
        simp only [Option.some.injEq] at h
        subst h
        exact ⟨h1, h2, by omega, rfl⟩

theorem core_pegOut_inv {s s2 : Model} {i : Nat} {src : Nat} {amt : Nat}
    (h : applyCore s (.pegOut i src amt) = some s2) :
    src ≠ s.custody ∧ amt ≥ DustSats ∧ s.balances src ≥ amt + TxFee ∧
    s2 = { s with
        balances := updBal s.balances src
          (s.balances src - (amt + TxFee)) } := by
  simp only [applyCore] at h
  split at h
  · simp at h
  · rename_i h1
    split at h
    · simp at h
    · rename_i h2
      split at h
      · simp at h
      · rename_i h3
        simp only [Option.some.injEq] at h
        subst h
        exact ⟨h1, by omega, by omega, rfl⟩


end Ecyc
