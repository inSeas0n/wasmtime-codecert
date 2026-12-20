import Spec.SecuritySpec

/-!
# Pillar 4 Proofs: Cranelift SSA `Value` Checked `u32` Entity Bijection
-/

namespace WasmtimeCodeCert.Proofs

open WasmtimeCodeCert.Spec

theorem ssa_value_checked_bijection : S7_SSAValueCheckedBijection allocEntityChecked := by
  refine ⟨?_, ?_⟩
  · intro idx h halloc
    unfold allocEntityChecked at halloc
    split at halloc
    · rename_i hlt
      injection halloc with heq
      subst heq
      unfold PACKED_OPTION_NONE
      exact ⟨hlt, Nat.ne_of_lt hlt⟩
    · cases halloc
  · intro i1 i2 h1 h2 ha1 ha2 heq
    unfold allocEntityChecked at ha1 ha2
    split at ha1 <;> split at ha2
    · injection ha1 with e1
      injection ha2 with e2
      omega
    · cases ha2
    · cases ha1
    · cases ha1

theorem ssa_packed_option_roundtrip (idx h : Nat)
    (halloc : allocEntityChecked idx = some h) :
    expandOption (packOption (some h)) = some h ∧
    expandOption (packOption none) = none := by
  have hlt : h < ENTITY_U32_MAX := (ssa_value_checked_bijection.1 idx h halloc).1
  have hne : h ≠ PACKED_OPTION_NONE := (ssa_value_checked_bijection.1 idx h halloc).2
  unfold packOption expandOption
  refine ⟨?_, ?_⟩
  · simp [hne]
  · simp

theorem ssa_value_parser_subset (n h : Nat)
    (hp : allocValueParser n = some h) :
    allocEntityChecked n = some h ∧ h < VALUE_PARSER_MAX := by
  unfold allocValueParser at hp
  split at hp
  · rename_i hlt
    injection hp with heq
    subst heq
    have hltMax : n < ENTITY_U32_MAX := by
      unfold VALUE_PARSER_MAX ENTITY_U32_MAX at hlt
      unfold ENTITY_U32_MAX
      omega
    unfold allocEntityChecked
    simp [hltMax, hlt]
  · cases hp

end WasmtimeCodeCert.Proofs
