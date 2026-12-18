import Ecyc.Replay

/-!
# §6 lemma 3 — the anchor chain-extension lemma

**Rust:** `btc_checkpoint` accepts only the header at exactly
`tip + 1`, requires the parent header to be already anchored
(`state.rs` `apply_tx` "btc_checkpoint" arm: `claimed_height as i32 !=
self.btc_tip_height + 1` → reject; `parent header not anchored` →
reject), and recomputes linkage + PoW + BIP-94 (`spv::valid_child`,
abstracted here as `hdr.valid` — see MODELING.md).

**What is proven here:**

* `checkpoint_extends` — an accepted checkpoint extends the anchored
  store by EXACTLY one header at `tip + 1`, leaving every other
  height untouched;
* `Anchored` — the anchored store is always a gapless prefix
  `0..tip` (the bootstrap state anchors the real testnet4 genesis at
  height 0);
* `anchored_step` / `anchored_trace` — `Anchored` is inductive over
  every rule: checkpoint steps extend by one, all other rules leave
  the anchor store unchanged.
-/


namespace Ecyc

/-! ### Inversion of the anchor rules -/

theorem checkAnchor_inv {s s2 : Model} {claimed : Nat} {hdr : BtcHeader}
    (h : checkAnchor s claimed hdr = some s2) :
    ∃ parent, s.headers (claimed - 1) = some parent ∧
      anchorValid s claimed hdr parent = some s2 := by
  unfold checkAnchor at h
  have key : ∀ (o : Option BtcHeader),
      (match o with
        | none => none
        | some parent => anchorValid s claimed hdr parent) = some s2 →
      ∃ parent, o = some parent ∧ anchorValid s claimed hdr parent = some s2 := by
    intro o
    cases o with
    | none => intro h; simp at h
    | some parent => intro h; exact ⟨parent, rfl, h⟩
  exact key (s.headers (claimed - 1)) h

theorem anchorValid_inv {s s2 : Model} {claimed : Nat} {hdr parent : BtcHeader}
    (h : anchorValid s claimed hdr parent = some s2) :
    hdr.prev = parent.hash ∧ hdr.valid = true ∧
    s2 = { s with
        headers := fun k => if k = claimed then some hdr else s.headers k,
        tip := claimed } := by
  unfold anchorValid at h
  split at h
  · simp at h
  · rename_i hlink
    split at h
    · simp at h
    · rename_i hvalid
      simp only [Option.some.injEq] at h
      subst h
      refine ⟨by simpa using hlink, by simpa using hvalid, rfl⟩

theorem core_btcCheckpoint_inv {s s2 : Model} {i : Nat} {claimed : Nat}
    {hdr : BtcHeader}
    (h : applyCore s (.btcCheckpoint i claimed hdr) = some s2) :
    claimed = s.tip + 1 ∧
    ∃ parent, s.headers (claimed - 1) = some parent ∧
      anchorValid s claimed hdr parent = some s2 := by
  simp only [applyCore] at h
  split at h
  · simp at h
  · rename_i hheight
    cases checkAnchor_inv h with
    | intro parent hrest =>
        cases hrest with
        | intro hparent hvalid =>
            exact ⟨by simpa using hheight, parent, hparent, hvalid⟩

/-! ### The extension lemma -/

/-- **The anchor chain-extension lemma:** an accepted `btc_checkpoint`
extends the anchored header store by exactly one header at
`s.tip + 1` and leaves every other height untouched. -/
theorem checkpoint_extends {s s' : Model} {i : Nat} {claimed : Nat} {hdr : BtcHeader}
    (h : apply s (.btcCheckpoint i claimed hdr) = some s') :
    claimed = s.tip + 1 ∧ s'.tip = claimed ∧
    s'.headers claimed = some hdr ∧
    (∀ k, k ≠ claimed → s'.headers k = s.headers k) := by
  cases apply_inv h with
  | intro hmem hrest =>
      cases hrest with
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
                                  refine ⟨hheight, rfl, ?_, ?_⟩
                                  · simp
                                  · intro k hk; simp [hk]

/-! ### Contiguity of the anchored store -/

/-- The anchored store is a gapless prefix `0..tip`: every height up
to the tip is anchored, nothing beyond it. -/
def Anchored (s : Model) : Prop :=
  (∀ k, k ≤ s.tip → s.headers k ≠ none) ∧
  (∀ k, s.tip < k → s.headers k = none)

/-- The live bootstrap anchors the real testnet4 genesis at height 0;
`genesis_anchored` mirrors that state. -/
theorem genesis_anchored (g : BtcHeader) : Anchored (genesisState g) := by
  have htip : (genesisState g).tip = 0 := rfl
  constructor
  · intro k hk
    have hk0 : k = 0 := by omega
    subst hk0
    simp [genesisState]
  · intro k hk
    have hk0 : k ≠ 0 := by omega
    simp [genesisState, hk0]

/-! ### Non-checkpoint rules leave the anchor store alone -/

theorem noncheckpoint_unchanged {s s' : Model} {tx : Tx}
    (h : apply s tx = some s')
    (hne : ∀ i c hdr, tx ≠ .btcCheckpoint i c hdr) :
    s'.tip = s.tip ∧ ∀ k, s'.headers k = s.headers k := by
  cases tx with
  | transfer i src dst amt =>
      cases (apply_inv h).2 with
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
                          exact ⟨rfl, fun k => rfl⟩
  | fundCustody i amt =>
      cases (apply_inv h).2 with
      | intro s2 hrest =>
          cases hrest with
          | intro hc heq =>
              subst heq
              have hs2 := core_fundCustody_inv hc
              subst hs2
              exact ⟨rfl, fun k => rfl⟩
  | settle i newSupply =>
      cases (apply_inv h).2 with
      | intro s2 hrest =>
          cases hrest with
          | intro hc heq =>
              subst heq
              cases core_settle_inv hc with
              | intro hguard hs2 =>
                  subst hs2
                  exact ⟨rfl, fun k => rfl⟩
  | forcedExit i w a =>
      cases (apply_inv h).2 with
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
                          exact ⟨rfl, fun k => rfl⟩
  | pegOut i src amt =>
      cases (apply_inv h).2 with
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
                          exact ⟨rfl, fun k => rfl⟩
  | btcCheckpoint i c hdr =>
      exact absurd rfl (hne i c hdr)

/-! ### The inductive anchor theorems -/

theorem anchored_step {s s' : Model} {tx : Tx}
    (h : apply s tx = some s') (ha : Anchored s) : Anchored s' := by
  by_cases hchk : ∃ i c hdr, tx = .btcCheckpoint i c hdr
  · cases hchk with
    | intro i hi => cases hi with
      | intro c hi => cases hi with
        | intro hdr heq =>
            subst heq
            cases checkpoint_extends h with
            | intro hclaimed hrest =>
                cases hrest with
                | intro htip hrest =>
                    cases hrest with
                    | intro hhdr hother =>
                        constructor
                        · intro k hk
                          by_cases hkc : k = c
                          · rw [hkc, hhdr]; simp
                          · rw [hother k hkc]
                            exact ha.1 k (by omega)
                        · intro k hk
                          have hkc : k ≠ c := by omega
                          rw [hother k hkc]
                          exact ha.2 k (by omega)
  · cases noncheckpoint_unchanged h (fun i c hdr heq => hchk ⟨i, c, hdr, heq⟩) with
    | intro htip hhdr =>
        constructor
        · intro k hk
          rw [hhdr k]
          exact ha.1 k (by rw [← htip]; exact hk)
        · intro k hk
          rw [hhdr k]
          rw [htip] at hk
          exact ha.2 k hk

/-- `Anchored` is inductive over whole histories. -/
theorem anchored_trace {s s'' : Model} {txs : List Tx}
    (h : Trace s txs s'') : Anchored s → Anchored s'' := by
  induction h with
  | nil => intro ha; exact ha
  | step hstep hrest ih =>
      intro ha
      exact ih (anchored_step hstep ha)

end Ecyc
