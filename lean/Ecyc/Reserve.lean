import Ecyc.Anchor

/-!
# §6 lemma 2 — the reserve invariant (`custody ≥ l2_supply`)

**Rust:** `settle_l2` hard-rejects any attested supply above the
custody balance (state.rs:658); a forced exit pays out from custody
under the same check (state.rs:474) with the exit fee charged to the
backing pool; plain transfers and peg-outs never touch the custody
account (`from ≠ custody` — the custody key is exclusively the bridge
gateway's, modeled as a rule; see MODELING.md).

**What is proven here:**

* `reserve_step_nonexit` — every accepted non-exit step preserves
  the invariant exactly;
* `reserve_step` — the §6 statement: a step preserves the invariant,
  OR it is a forced exit;
* `forced_exit_fee_bound` — the precise exit truth the model surfaced:
  an accepted exit erodes the margin by exactly one exit fee —
  `custody + TxFee ≥ supply` survives;
* `reserveK_step` / `reserveK_trace` — the uniform form: after any
  trace of length n, `custody + n·TxFee ≥ supply`;
* `reserve_trace_noexit` — exit-free traces preserve the invariant
  exactly (the spec §6 statement over the transfer/settle rules).
-/


set_option maxRecDepth 20000

namespace Ecyc

/-- The reserve invariant: the custody account backs the attested L2
supply. -/
def Reserve (s : Model) : Prop := s.balances s.custody ≥ s.supply

/-- The k-fee-allowed form: custody plus k exit-fee allowances. -/
def ReserveK (s : Model) (k : Nat) : Prop :=
  s.balances s.custody + k * TxFee ≥ s.supply

/-! ### updBal helpers -/

theorem updBal_apply {m : Nat → Nat} {a : Nat} {v : Nat} :
    updBal m a v a = v := by
  simp [updBal]

theorem updBal_other {m : Nat → Nat} {a : Nat} {v : Nat} {x : Nat}
    (h : x ≠ a) : updBal m a v x = m x := by
  simp [updBal, h]

theorem updBal_two {m : Nat → Nat} {x a1 a2 : Nat} {v1 v2 : Nat}
    (h1 : x ≠ a1) (h2 : x ≠ a2) :
    updBal (updBal m a1 v1) a2 v2 x = m x := by
  rw [updBal_other h2, updBal_other h1]

theorem updBal_hit_second {m : Nat → Nat} {x a1 a2 : Nat} {v1 v2 : Nat}
    (_h1 : x ≠ a1) (h2 : x = a2) :
    updBal (updBal m a1 v1) a2 v2 x = v2 := by
  rw [← h2, updBal_apply]

theorem apply_shape {s s' : Model} {tx : Tx} (h : apply s tx = some s') :
    ∃ s2, applyCore s tx = some s2 ∧
      s' = { s2 with applied := s.applied ++ [tx.txid] } :=
  (apply_inv h).2

/-! ### applyCore inversion lemmas (one per rule) -/

/-! ### The step theorems -/

/-- Every accepted non-exit step preserves the reserve invariant. -/
theorem reserve_step_nonexit {s s' : Model} {tx : Tx}
    (h : apply s tx = some s') (hr : Reserve s)
    (hne : ∀ i w a, tx ≠ .forcedExit i w a) : Reserve s' := by
  cases tx with
  | transfer i src dst amt =>
      cases apply_shape h with
      | intro s2 hrest =>
          cases hrest with
          | intro hc heq =>
              subst heq
              cases core_transfer_inv hc with
              | intro h1 hrest2 =>
                  cases hrest2 with
                  | intro h2 hrest2 =>
                      cases hrest2 with
                      | intro h3 hs2 =>
                          subst hs2
                          show updBal
                            (updBal s.balances src
                              (s.balances src - (amt + TxFee)))
                            dst (s.balances dst + amt) s.custody ≥ s.supply
                          by_cases hto : s.custody = dst
                          · rw [updBal_hit_second (Ne.symm h1) hto]
                            unfold Reserve at hr
                            rw [hto] at hr
                            omega
                          · rw [updBal_two (Ne.symm h1) hto]
                            exact hr
  | fundCustody i amt =>
      cases apply_shape h with
      | intro s2 hrest =>
          cases hrest with
          | intro hc heq =>
              subst heq
              have hs2 := core_fundCustody_inv hc
              subst hs2
              show updBal s.balances s.custody
                (s.balances s.custody + amt) s.custody ≥ s.supply
              rw [updBal_apply]
              unfold Reserve at hr
              omega
  | settle i newSupply =>
      cases apply_shape h with
      | intro s2 hrest =>
          cases hrest with
          | intro hc heq =>
              subst heq
              cases core_settle_inv hc with
              | intro hguard hs2 =>
                  subst hs2
                  exact hguard
  | forcedExit i w a =>
      exact absurd rfl (hne i w a)
  | pegOut i src amt =>
      cases apply_shape h with
      | intro s2 hrest =>
          cases hrest with
          | intro hc heq =>
              subst heq
              cases core_pegOut_inv hc with
              | intro h1 hrest2 =>
                  cases hrest2 with
                  | intro h2 hrest2 =>
                      cases hrest2 with
                      | intro h3 hs2 =>
                              subst hs2
                              show updBal s.balances src
                                (s.balances src - (amt + TxFee)) s.custody
                                ≥ s.supply
                              rw [updBal_other (Ne.symm h1)]
                              exact hr
  | btcCheckpoint i c hdr =>
      cases apply_shape h with
      | intro s2 hrest =>
          cases hrest with
          | intro hc heq =>
              subst heq
              cases core_btcCheckpoint_inv hc with
              | intro hheight hrest2 =>
                  cases hrest2 with
                  | intro parent hrest2 =>
                      cases hrest2 with
                      | intro hparent hvalid =>
                          cases anchorValid_inv hvalid with
                          | intro hlink hrest3 =>
                              cases hrest3 with
                              | intro hvalidb hs2 =>
                                  subst hs2
                                  exact hr

/-- **The §6 reserve lemma, step form:** every accepted step preserves
`custody ≥ supply` — unless it is a forced exit, which erodes the
margin by exactly one exit fee (see `forced_exit_fee_bound`). -/
theorem reserve_step {s s' : Model} {tx : Tx}
    (h : apply s tx = some s') (hr : Reserve s) :
    Reserve s' ∨ ∃ i w a, tx = .forcedExit i w a := by
  cases tx with
  | transfer i src dst amt =>
      exact Or.inl (reserve_step_nonexit h hr
        (fun _ _ _ heq => by simp at heq))
  | fundCustody i amt =>
      exact Or.inl (reserve_step_nonexit h hr
        (fun _ _ _ heq => by simp at heq))
  | settle i newSupply =>
      exact Or.inl (reserve_step_nonexit h hr
        (fun _ _ _ heq => by simp at heq))
  | forcedExit i w a => exact Or.inr ⟨i, w, a, rfl⟩
  | pegOut i src amt =>
      exact Or.inl (reserve_step_nonexit h hr
        (fun _ _ _ heq => by simp at heq))
  | btcCheckpoint i c hdr =>
      exact Or.inl (reserve_step_nonexit h hr
        (fun _ _ _ heq => by simp at heq))

/-- An accepted forced exit erodes the reserve margin by at most one
`TxFee`: `custody + TxFee ≥ supply` survives. -/
theorem forced_exit_fee_bound {s s' : Model} {i : Nat} {w : Nat} {a : Nat}
    (h : apply s (.forcedExit i w a) = some s') (hr : Reserve s) :
    s'.balances s'.custody + TxFee ≥ s'.supply := by
  cases apply_shape h with
  | intro s2 hrest =>
      cases hrest with
      | intro hc heq =>
          subst heq
          cases core_forcedExit_inv hc with
          | intro h1 hrest2 =>
              cases hrest2 with
              | intro h2 hrest2 =>
                  cases hrest2 with
                  | intro h3 hs2 =>
                      subst hs2
                      show updBal
                        (updBal s.balances s.custody
                          (s.balances s.custody - (a + TxFee)))
                        w (s.balances w + a) s.custody + TxFee
                        ≥ s.supply - a
                      rw [updBal_other (Ne.symm h2), updBal_apply]
                      unfold Reserve at hr
                      omega

/-! ### The uniform fee-allowed form -/

/-- The k-fee-allowed invariant survives EVERY step (an exit consumes
one allowance; every other rule needs none). -/
theorem reserveK_step {s s' : Model} {tx : Tx}
    (h : apply s tx = some s') {k : Nat} (hr : ReserveK s k) :
    ReserveK s' (k + 1) := by
  cases tx with
  | transfer i src dst amt =>
      cases apply_shape h with
      | intro s2 hrest =>
          cases hrest with
          | intro hc heq =>
              subst heq
              cases core_transfer_inv hc with
              | intro h1 hrest2 =>
                  cases hrest2 with
                  | intro h2 hrest2 =>
                      cases hrest2 with
                      | intro h3 hs2 =>
                          subst hs2
                          show updBal
                            (updBal s.balances src
                              (s.balances src - (amt + TxFee)))
                            dst (s.balances dst + amt) s.custody
                            + (k + 1) * TxFee ≥ s.supply
                          by_cases hto : s.custody = dst
                          · rw [updBal_hit_second (Ne.symm h1) hto]
                            unfold ReserveK at hr
                            rw [hto] at hr
                            have hT : TxFee = 500 := rfl
                            rw [hT] at hr ⊢
                            omega
                          · rw [updBal_two (Ne.symm h1) hto]
                            unfold ReserveK at hr
                            have hT : TxFee = 500 := rfl
                            rw [hT] at hr ⊢
                            omega
  | fundCustody i amt =>
      cases apply_shape h with
      | intro s2 hrest =>
          cases hrest with
          | intro hc heq =>
              subst heq
              have hs2 := core_fundCustody_inv hc
              subst hs2
              show updBal s.balances s.custody
                (s.balances s.custody + amt) s.custody
                + (k + 1) * TxFee ≥ s.supply
              rw [updBal_apply]
              unfold ReserveK at hr
              have hT : TxFee = 500 := rfl
              rw [hT] at hr ⊢
              omega
  | settle i newSupply =>
      cases apply_shape h with
      | intro s2 hrest =>
          cases hrest with
          | intro hc heq =>
              subst heq
              cases core_settle_inv hc with
              | intro hguard hs2 =>
                  subst hs2
                  show s.balances s.custody + (k + 1) * TxFee ≥ newSupply
                  unfold ReserveK at hr
                  have hT : TxFee = 500 := rfl
                  rw [hT] at hr ⊢
                  omega
  | forcedExit i w a =>
      cases apply_shape h with
      | intro s2 hrest =>
          cases hrest with
          | intro hc heq =>
              subst heq
              cases core_forcedExit_inv hc with
              | intro h1 hrest2 =>
                  cases hrest2 with
                  | intro h2 hrest2 =>
                      cases hrest2 with
                      | intro h3 hs2 =>
                          subst hs2
                          show updBal
                            (updBal s.balances s.custody
                              (s.balances s.custody - (a + TxFee)))
                            w (s.balances w + a) s.custody
                            + (k + 1) * TxFee ≥ s.supply - a
                          rw [updBal_other (Ne.symm h2), updBal_apply]
                          unfold ReserveK at hr
                          have hT : TxFee = 500 := rfl
                          rw [hT] at hr h3 ⊢
                          omega
  | pegOut i src amt =>
      cases apply_shape h with
      | intro s2 hrest =>
          cases hrest with
          | intro hc heq =>
              subst heq
              cases core_pegOut_inv hc with
              | intro h1 hrest2 =>
                  cases hrest2 with
                  | intro h2 hrest2 =>
                      cases hrest2 with
                      | intro h3 hs2 =>
                          subst hs2
                          show updBal s.balances src
                            (s.balances src - (amt + TxFee)) s.custody
                            + (k + 1) * TxFee ≥ s.supply
                          rw [updBal_other (Ne.symm h1)]
                          unfold ReserveK at hr
                          have hT : TxFee = 500 := rfl
                          rw [hT] at hr ⊢
                          omega
  | btcCheckpoint i c hdr =>
      cases apply_shape h with
      | intro s2 hrest =>
          cases hrest with
          | intro hc heq =>
              subst heq
              cases core_btcCheckpoint_inv hc with
              | intro hheight hrest2 =>
                  cases hrest2 with
                  | intro parent hrest2 =>
                      cases hrest2 with
                      | intro hparent hvalid =>
                          cases anchorValid_inv hvalid with
                          | intro hlink hrest3 =>
                              cases hrest3 with
                              | intro hvalidb hs2 =>
                                  subst hs2
                                  show s.balances s.custody
                                    + (k + 1) * TxFee ≥ s.supply
                                  unfold ReserveK at hr
                                  have hT : TxFee = 500 := rfl
                                  rw [hT] at hr ⊢
                                  omega

/-- After any valid trace of length n, `custody + n·TxFee ≥ supply`. -/
theorem reserveK_trace {s s'' : Model} {txs : List Tx}
    (h : Trace s txs s'') :
    ∀ k, ReserveK s k → ReserveK s'' (k + txs.length) := by
  induction h with
  | nil => intro k hr; exact hr
  | step hstep hrest ih =>
      rename_i s s' s'' tx txs
      intro k hr
      have h2 := ih (k + 1) (reserveK_step hstep hr)
      have hlen : (tx :: txs).length = txs.length + 1 := rfl
      unfold ReserveK at h2 ⊢
      rw [hlen]
      have hT : TxFee = 500 := rfl
      rw [hT] at h2 ⊢
      omega

/-- The fee-allowed trace bound, in its clean form. -/
theorem reserve_trace_fee_bounded {s s'' : Model} {txs : List Tx}
    (h : Trace s txs s'') (hr : Reserve s) :
    ReserveK s'' txs.length := by
  have hb := reserveK_trace h 0 hr
  rw [Nat.zero_add] at hb
  exact hb

/-! ### The exact form on exit-free traces -/

/-- A trace contains a forced exit. -/
def HasExit (txs : List Tx) : Prop :=
  ∃ i w a, (.forcedExit i w a : Tx) ∈ txs

theorem hasExit_tail {tx : Tx} {txs : List Tx} (h : HasExit txs) :
    HasExit (tx :: txs) := by
  cases h with
  | intro i hw => cases hw with
    | intro w ha => cases ha with
      | intro a hm => exact ⟨i, w, a, List.Mem.tail _ hm⟩

/-- Exit-free traces preserve the invariant exactly — the spec §6
statement over the transfer/settle rules. -/
theorem reserve_trace_noexit {s s'' : Model} {txs : List Tx}
    (h : Trace s txs s'') :
    Reserve s → ¬ HasExit txs → Reserve s'' := by
  induction h with
  | nil => intro hr _; exact hr
  | step hstep hrest ih =>
      intro hr hne
      refine ih ?_ ?_
      · refine (reserve_step hstep hr).resolve_right ?_
        intro hex
        cases hex with
        | intro i hw =>
            cases hw with
            | intro w ha =>
                cases ha with
                | intro a heq =>
                    exact hne ⟨i, w, a, by rw [heq]; exact List.Mem.head _⟩
      · intro htail
        exact hne (hasExit_tail htail)

end Ecyc
