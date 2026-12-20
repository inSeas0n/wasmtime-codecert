import Spec.SecuritySpec

/-!
# Pillar 1 Proofs: Cranelift `SpillSlot` 24-Bit Injectivity & Half-Space Disjointness
-/

namespace WasmtimeCodeCert.Proofs

open WasmtimeCodeCert.Spec

theorem spillSlotEncode24_eq_self {s : Nat} (hs : s < SPILLSLOT_MOD24) :
    spillSlotEncode24 s = s := by
  unfold spillSlotEncode24
  exact Nat.mod_eq_of_lt hs

theorem spillslots_24bit_injective : S1_SpillSlot24BitInjective checkSpillSlots := by
  intro n hn
  have hle : n ≤ SPILLSLOT_HALF_MAX := of_decide_eq_true hn
  unfold SPILLSLOT_HALF_MAX SPILLSLOT_MAX_24 at hle
  refine ⟨?_, ?_⟩
  · unfold SPILLSLOT_MAX_24
    omega
  · intro s1 s2 hs1 hs2 heq
    have h1 : s1 < SPILLSLOT_MOD24 := by
      unfold SPILLSLOT_MOD24
      omega
    have h2 : s2 < SPILLSLOT_MOD24 := by
      unfold SPILLSLOT_MOD24
      omega
    rw [spillSlotEncode24_eq_self h1, spillSlotEncode24_eq_self h2] at heq
    exact heq

theorem spillslots_halfspace_disjoint : S2_SpillSlotHalfSpaceDisjoint checkSpillSlots := by
  intro n hn s t hs ht _
  have hle : n ≤ SPILLSLOT_HALF_MAX := of_decide_eq_true hn
  omega

theorem spillslots_exact_boundary_8388607 :
    checkSpillSlots 8388607 = true ∧
    checkSpillSlots 8388608 = false ∧
    SPILLSLOT_HALF_MAX = 8388607 ∧
    SPILLSLOT_MAX_24 = 16777215 := by
  decide

theorem computeTotalStackSize_sound
    (spillslots wordBytes stackslotsSize stackAlign aligned : Nat)
    (h : computeTotalStackSize spillslots wordBytes stackslotsSize stackAlign = some aligned) :
    spillslots ≤ SPILLSLOT_HALF_MAX ∧
    stackAlign > 0 ∧
    aligned ≤ ABI_U32_MAX ∧
    stackslotsSize + spillslots * wordBytes ≤ aligned ∧
    aligned % stackAlign = 0 := by
  unfold computeTotalStackSize at h
  split at h
  · cases h
  · rename_i hcheck
    have hchkTrue : checkSpillSlots spillslots = true := by
      cases hval : checkSpillSlots spillslots with
      | false => simp [hval] at hcheck
      | true => rfl
    have hsp : spillslots ≤ SPILLSLOT_HALF_MAX := of_decide_eq_true hchkTrue
    split at h
    · cases h
    · rename_i hAlignNe
      have hAlignPos : stackAlign > 0 := by
        cases stackAlign with
        | zero => simp at hAlignNe
        | succ k => omega
      split at h
      · cases h
      · dsimp only at h
        split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · split at h
              · cases h
              · injection h with heq
                subst heq
                rename_i _ _ _ _ hAlignedLe
                have hAlignedBound :
                    ((stackslotsSize + spillslots * wordBytes + (stackAlign - 1)) / stackAlign) *
                      stackAlign ≤ ABI_U32_MAX := by omega
                have hMod :
                    (((stackslotsSize + spillslots * wordBytes + (stackAlign - 1)) / stackAlign) *
                      stackAlign) % stackAlign = 0 := Nat.mul_mod_left _ _
                have hGe :
                    stackslotsSize + spillslots * wordBytes ≤
                    ((stackslotsSize + spillslots * wordBytes + (stackAlign - 1)) / stackAlign) *
                      stackAlign := by
                  have hdiv := Nat.div_add_mod
                    (stackslotsSize + spillslots * wordBytes + (stackAlign - 1)) stackAlign
                  have hmodLt := Nat.mod_lt
                    (stackslotsSize + spillslots * wordBytes + (stackAlign - 1)) hAlignPos
                  rw [Nat.mul_comm stackAlign] at hdiv
                  omega
                exact ⟨hsp, hAlignPos, hAlignedBound, hGe, hMod⟩

end WasmtimeCodeCert.Proofs
