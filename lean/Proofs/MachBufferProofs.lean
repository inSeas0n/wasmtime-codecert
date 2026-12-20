import Spec.SecuritySpec

/-!
# Pillar 2 Proofs: `MachBuffer` Multi-ISA Ranges, Addends & Veneer Ordering
-/

namespace WasmtimeCodeCert.Proofs

open WasmtimeCodeCert.Spec

theorem x64_jmprel32_range_sound : S3_X64JmpRel32Sound x64JmpRel32InRange := by
  intro useOff labelOff h
  unfold x64JmpRel32InRange labelInRange pcRelDisp X64_JMPREL32_MAX_POS X64_JMPREL32_MAX_NEG at h
  have hbounds : -(2147483644 : Int) ≤ (labelOff : Int) - (useOff : Int) ∧
      (labelOff : Int) - (useOff : Int) ≤ (2147483647 : Int) := of_decide_eq_true h
  unfold x64JmpRel32Disp pcRelDisp I32_MIN I32_MAX
  omega

theorem x64_jmprel32_exact_neg_cliff :
    x64JmpRel32InRange 2147483644 0 = true ∧
    x64JmpRel32Patch 2147483644 0 0 = some (-2147483648) ∧
    x64JmpRel32InRange 2147483645 0 = false ∧
    x64JmpRel32Patch 2147483645 0 0 = none := by
  decide

theorem addend_inclusive_i32_sound : S4_AddendInclusiveI32Sound addendCheckedPatch := by
  intro pcRel addend v h
  unfold addendCheckedPatch at h
  dsimp only at h
  split at h
  · rename_i hrange
    injection h with heq
    subst heq
    exact ⟨rfl, hrange.1, hrange.2⟩
  · cases h

theorem x64_jmprel32_patch_sound (useOff labelOff : Nat) (addend v : Int)
    (h : x64JmpRel32Patch useOff labelOff addend = some v) :
    v = x64JmpRel32Disp useOff labelOff addend ∧ I32_MIN ≤ v ∧ v ≤ I32_MAX := by
  unfold x64JmpRel32Patch at h
  dsimp only at h
  split at h
  · rename_i hrange
    injection h with heq
    subst heq
    exact ⟨rfl, hrange.1, hrange.2⟩
  · cases h

theorem machbuf_curoff_and_veneer_sound :
    S5_MachBufCurOffAndVeneerSound curOffsetChecked finishVeneersBeforeConstants := by
  refine ⟨?_, ?_⟩
  · intro dataLen off h
    unfold curOffsetChecked at h
    split at h
    · rename_i hle
      injection h with heq
      subst heq
      exact ⟨rfl, hle⟩
    · cases h
  · intro codeLen veneersLen constLen
    unfold finishVeneersBeforeConstants
    exact ⟨Nat.le_refl _, rfl⟩

theorem riscv64_pcrel32_imm_bounds_sound (useOff labelOff : Nat)
    (h : labelInRange RISCV64_PCREL32_MAX_POS RISCV64_PCREL32_MAX_NEG useOff labelOff = true) :
    RISCV64_IMM_MIN ≤ pcRelDisp useOff labelOff ∧
    pcRelDisp useOff labelOff ≤ RISCV64_IMM_MAX := by
  unfold labelInRange RISCV64_PCREL32_MAX_POS RISCV64_PCREL32_MAX_NEG at h
  have hbounds := of_decide_eq_true h
  unfold RISCV64_IMM_MIN RISCV64_IMM_MAX
  omega

end WasmtimeCodeCert.Proofs
