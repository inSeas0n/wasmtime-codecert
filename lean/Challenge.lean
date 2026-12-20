import WasmtimeCodeCert

/-!
# The Theorems of WasmtimeCodeCert, Restated, and Their Axioms (`lean/Challenge.lean`)

Structured after the Palomar minimal-import `Challenge.lean` convention
(Pure-`Init` Lean 4.37.0, `0` external libraries):
- Each definitional `example` verifies by `rfl` how the Tier-1 security predicates
  (`Spec/SecuritySpec.lean`, `S1`–`S9`) unfold into primitive Lean `Init` types.
- Each theorem `example` restates all **37** curated headline theorems (**26** positive
  soundness, exact-boundary, BitVec-64 address-equivalence, and live-audit theorems across
  the 5 Cranelift sandbox pillars of `bytecodealliance/wasmtime` pinned at `150776ea0b`,
  plus **11** machine-checked `BugInjection/` disproofs covering `6` Historical CVEs
  `H1`–`H6`, `3` Mutants `M1`–`M3`, and `2` combined bundles).
- Every `#guard_msgs` block fails `lake build` unless every audited theorem matches
  its exact live axiom footprint strictly within `{propext, Classical.choice, Quot.sound}`
  (`13` zero-axiom, `4` `[propext]`, `20` `[propext, Classical.choice, Quot.sound]`;
  `0 sorryAx`, `0 Lean.ofReduceBool`, `0 Lean.trustCompiler`, `0` custom axioms).
-/

open WasmtimeCodeCert.Spec
open WasmtimeCodeCert.Proofs

namespace WasmtimeCodeCert.Challenge

/-! ## Tier-1 `SecuritySpec.lean` Definitional Unfolding Checks (`S1`–`S9`) -/

example (acceptFn : Nat → Bool) :
    S1_SpillSlot24BitInjective acceptFn =
      (∀ n : Nat, acceptFn n = true →
        n ≤ SPILLSLOT_MAX_24 ∧
        ∀ s1 s2 : Nat, s1 < n → s2 < n → spillSlotEncode24 s1 = spillSlotEncode24 s2 → s1 = s2) := rfl

example (acceptFn : Nat → Bool) :
    S2_SpillSlotHalfSpaceDisjoint acceptFn =
      (∀ n : Nat, acceptFn n = true →
        ∀ s t : Nat, s < n → SPILLSLOT_HALF_MAX < t → t ≤ SPILLSLOT_MAX_24 → s ≠ t) := rfl

example (inRangeFn : Nat → Nat → Bool) :
    S3_X64JmpRel32Sound inRangeFn =
      (∀ useOff labelOff : Nat, inRangeFn useOff labelOff = true →
        I32_MIN ≤ x64JmpRel32Disp useOff labelOff 0 ∧
        x64JmpRel32Disp useOff labelOff 0 ≤ I32_MAX) := rfl

example (patchFn : Int → Int → Option Int) :
    S4_AddendInclusiveI32Sound patchFn =
      (∀ pcRel addend v : Int, patchFn pcRel addend = some v →
        v = pcRel + addend ∧ I32_MIN ≤ v ∧ v ≤ I32_MAX) := rfl

example (curOffFn : Nat → Option Nat) (finishFn : Nat → Nat → Nat → SectionLayout) :
    S5_MachBufCurOffAndVeneerSound curOffFn finishFn =
      ((∀ dataLen off : Nat, curOffFn dataLen = some off → off = dataLen ∧ dataLen ≤ U32_MAX) ∧
       (∀ codeLen veneersLen constLen : Nat,
         let lay := finishFn codeLen veneersLen constLen
         lay.veneerEnd ≤ lay.constStart ∧ lay.constEnd = lay.totalLen)) := rfl

example (guardFn : ClifIntTy → ClifIntTy → Nat → Bool) :
    S6_AArch64RegScaledEquiv guardFn =
      (∀ (loadTy shiftTy : ClifIntTy) (n : Nat) (base y : BitVec 64),
        guardFn loadTy shiftTy n = true →
        hwRegScaledAddr base y loadTy = irEffectiveAddr base y shiftTy n) := rfl

example (allocFn : Nat → Option Nat) :
    S7_SSAValueCheckedBijection allocFn =
      ((∀ idx h : Nat, allocFn idx = some h → h < ENTITY_U32_MAX ∧ h ≠ PACKED_OPTION_NONE) ∧
       (∀ i1 i2 h1 h2 : Nat,
         allocFn i1 = some h1 → allocFn i2 = some h2 → h1 = h2 → i1 = i2)) := rfl

example (depthFn : Bool → Bool → Nat → Nat) :
    S8_LicmFuelNonAmplify depthFn =
      (∀ (isCold : Bool) (loopDepth workCost : Nat),
        depthFn true isCold loopDepth = 0 ∧
        hoistedUnbilledWork (depthFn true isCold loopDepth) 0 workCost = 0) := rfl

example (guardFn : Nat → Nat → Nat → Nat × Nat) :
    S9_BulkMemSpectreContainment guardFn =
      (∀ idx len memBound : Nat,
        transientAccessEnd (guardFn idx len memBound) ≤ memBound ∧
        (bulkMemInBounds idx len memBound = false → guardFn idx len memBound = (0, 0))) := rfl

/-! ## Curated Positive Soundness & Boundary Theorems (26 Headline Results) -/

example : ∀ {s : Nat}, s < SPILLSLOT_MOD24 → spillSlotEncode24 s = s :=
  @WasmtimeCodeCert.Proofs.spillSlotEncode24_eq_self

example : S1_SpillSlot24BitInjective checkSpillSlots :=
  WasmtimeCodeCert.Proofs.spillslots_24bit_injective

example : S2_SpillSlotHalfSpaceDisjoint checkSpillSlots :=
  WasmtimeCodeCert.Proofs.spillslots_halfspace_disjoint

example :
    checkSpillSlots 8388607 = true ∧
    checkSpillSlots 8388608 = false ∧
    SPILLSLOT_HALF_MAX = 8388607 ∧
    SPILLSLOT_MAX_24 = 16777215 :=
  WasmtimeCodeCert.Proofs.spillslots_exact_boundary_8388607

example : ∀ spillslots wordBytes stackslotsSize stackAlign aligned : Nat,
    computeTotalStackSize spillslots wordBytes stackslotsSize stackAlign = some aligned →
    spillslots ≤ SPILLSLOT_HALF_MAX ∧
    stackAlign > 0 ∧
    aligned ≤ ABI_U32_MAX ∧
    stackslotsSize + spillslots * wordBytes ≤ aligned ∧
    aligned % stackAlign = 0 :=
  @WasmtimeCodeCert.Proofs.computeTotalStackSize_sound

example : S3_X64JmpRel32Sound x64JmpRel32InRange :=
  WasmtimeCodeCert.Proofs.x64_jmprel32_range_sound

example :
    x64JmpRel32InRange 2147483644 0 = true ∧
    x64JmpRel32Patch 2147483644 0 0 = some (-2147483648) ∧
    x64JmpRel32InRange 2147483645 0 = false ∧
    x64JmpRel32Patch 2147483645 0 0 = none :=
  WasmtimeCodeCert.Proofs.x64_jmprel32_exact_neg_cliff

example : S4_AddendInclusiveI32Sound addendCheckedPatch :=
  WasmtimeCodeCert.Proofs.addend_inclusive_i32_sound

example : ∀ (useOff labelOff : Nat) (addend v : Int),
    x64JmpRel32Patch useOff labelOff addend = some v →
    v = x64JmpRel32Disp useOff labelOff addend ∧ I32_MIN ≤ v ∧ v ≤ I32_MAX :=
  @WasmtimeCodeCert.Proofs.x64_jmprel32_patch_sound

example : S5_MachBufCurOffAndVeneerSound curOffsetChecked finishVeneersBeforeConstants :=
  WasmtimeCodeCert.Proofs.machbuf_curoff_and_veneer_sound

example : ∀ useOff labelOff : Nat,
    labelInRange RISCV64_PCREL32_MAX_POS RISCV64_PCREL32_MAX_NEG useOff labelOff = true →
    RISCV64_IMM_MIN ≤ pcRelDisp useOff labelOff ∧
    pcRelDisp useOff labelOff ≤ RISCV64_IMM_MAX :=
  @WasmtimeCodeCert.Proofs.riscv64_pcrel32_imm_bounds_sound

example : ∀ (shiftTy : ClifIntTy) (n : Nat), shiftMaskedImm shiftTy n < 64 :=
  @WasmtimeCodeCert.Proofs.shiftMaskedImm_lt_64

example : ∀ {s : Nat}, s < 64 → 2 ^ s < 2 ^ 64 :=
  @WasmtimeCodeCert.Proofs.two_pow_lt_two_pow_64

example : ∀ {s : Nat}, s < 64 → u64WrappingShl1 s = 2 ^ s :=
  @WasmtimeCodeCert.Proofs.u64WrappingShl1_eq_pow

example : ∀ loadTy : ClifIntTy, loadTy.bytes < 2 ^ 64 :=
  @WasmtimeCodeCert.Proofs.loadTy_bytes_lt_two_pow_64

example : ∀ (y : BitVec 64) (s : Nat), s < 64 → y <<< s = y * BitVec.ofNat 64 (2 ^ s) :=
  @WasmtimeCodeCert.Proofs.bitvec64_shiftLeft_eq_mul_pow

example : S6_AArch64RegScaledEquiv regScaledGuard :=
  WasmtimeCodeCert.Proofs.aarch64_regscaled_addr_equiv

example :
    regScaledGuard .i8 .i64 56 = false ∧
    shiftMaskedImm .i64 56 = 56 ∧
    shiftMaskedImm .i8 56 = 0 :=
  WasmtimeCodeCert.Proofs.aarch64_load_i8_ishl_i64_56_rejected

example : S7_SSAValueCheckedBijection allocEntityChecked :=
  WasmtimeCodeCert.Proofs.ssa_value_checked_bijection

example : ∀ idx h : Nat,
    allocEntityChecked idx = some h →
    expandOption (packOption (some h)) = some h ∧ expandOption (packOption none) = none :=
  @WasmtimeCodeCert.Proofs.ssa_packed_option_roundtrip

example : ∀ n h : Nat,
    allocValueParser n = some h →
    allocEntityChecked n = some h ∧ h < VALUE_PARSER_MAX :=
  @WasmtimeCodeCert.Proofs.ssa_value_parser_subset

example : S8_LicmFuelNonAmplify activeLoopDepth :=
  WasmtimeCodeCert.Proofs.licm_fuel_non_amplify

example : ∀ (enableFuel : Bool) (loopDepth : Nat),
    activeLoopDepth enableFuel true loopDepth = 0 :=
  @WasmtimeCodeCert.Proofs.licm_cold_block_never_hoists

example : S9_BulkMemSpectreContainment spectreGuardBulkMem :=
  WasmtimeCodeCert.Proofs.bulkmem_spectre_containment

example : ∀ idx len memBound : Nat,
    idx + len ≤ memBound → spectreGuardBulkMem idx len memBound = (idx, len) :=
  @WasmtimeCodeCert.Proofs.bulkmem_spectre_inbounds_preserves

example : ∀ idx len memBound : Nat,
    memBound < idx + len → spectreGuardBulkMem idx len memBound = (0, 0) :=
  @WasmtimeCodeCert.Proofs.bulkmem_spectre_oob_squashes_to_zero

/-! ## BugInjection Disproofs (11 Curated Refutation Results: H1–H6 + M1–M3 + 2 Combined) -/

example : ¬ S1_SpillSlot24BitInjective BugInjection.Historical.H1.checkSpillSlotsMutant :=
  BugInjection.Historical.H1.disproof

example : ¬ S3_X64JmpRel32Sound BugInjection.Historical.H2.x64JmpRel32InRangeMutant :=
  BugInjection.Historical.H2.disproof

example : ¬ S6_AArch64RegScaledEquiv BugInjection.Historical.H3.regScaledGuardMutant :=
  BugInjection.Historical.H3.disproof

example : ¬ S7_SSAValueCheckedBijection BugInjection.Historical.H4.allocEntityMutant :=
  BugInjection.Historical.H4.disproof

example : ¬ S8_LicmFuelNonAmplify BugInjection.Historical.H5.activeLoopDepthMutant :=
  BugInjection.Historical.H5.disproof

example : ¬ S9_BulkMemSpectreContainment BugInjection.Historical.H6.spectreGuardBulkMemMutant :=
  BugInjection.Historical.H6.disproof

example :
    ¬ S5_MachBufCurOffAndVeneerSound
        BugInjection.Mutants.M1.curOffsetMutant
        BugInjection.Mutants.M1.finishVeneersAfterConstantsMutant :=
  BugInjection.Mutants.M1.disproof

example : ¬ S4_AddendInclusiveI32Sound BugInjection.Mutants.M2.addendWrappingPatchMutant :=
  BugInjection.Mutants.M2.disproof

example : ¬ S2_SpillSlotHalfSpaceDisjoint BugInjection.Mutants.M3.checkSpillSlotsFullCapMutant :=
  BugInjection.Mutants.M3.disproof

example :
    ¬ S1_SpillSlot24BitInjective BugInjection.Historical.H1.checkSpillSlotsMutant ∧
    ¬ S3_X64JmpRel32Sound BugInjection.Historical.H2.x64JmpRel32InRangeMutant ∧
    ¬ S6_AArch64RegScaledEquiv BugInjection.Historical.H3.regScaledGuardMutant ∧
    ¬ S7_SSAValueCheckedBijection BugInjection.Historical.H4.allocEntityMutant ∧
    ¬ S8_LicmFuelNonAmplify BugInjection.Historical.H5.activeLoopDepthMutant ∧
    ¬ S9_BulkMemSpectreContainment BugInjection.Historical.H6.spectreGuardBulkMemMutant :=
  BugInjection.Proofs.all_historical_disproofs

example :
    ¬ S5_MachBufCurOffAndVeneerSound
        BugInjection.Mutants.M1.curOffsetMutant
        BugInjection.Mutants.M1.finishVeneersAfterConstantsMutant ∧
    ¬ S4_AddendInclusiveI32Sound BugInjection.Mutants.M2.addendWrappingPatchMutant ∧
    ¬ S2_SpillSlotHalfSpaceDisjoint BugInjection.Mutants.M3.checkSpillSlotsFullCapMutant :=
  BugInjection.Proofs.all_mutant_disproofs

/-! ## Axiom Footprint Pins (`#guard_msgs`) -/

/-- info: 'WasmtimeCodeCert.Proofs.spillSlotEncode24_eq_self' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.spillSlotEncode24_eq_self

/-- info: 'WasmtimeCodeCert.Proofs.spillslots_24bit_injective' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.spillslots_24bit_injective

/-- info: 'WasmtimeCodeCert.Proofs.spillslots_halfspace_disjoint' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.spillslots_halfspace_disjoint

/-- info: 'WasmtimeCodeCert.Proofs.spillslots_exact_boundary_8388607' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.spillslots_exact_boundary_8388607

/-- info: 'WasmtimeCodeCert.Proofs.computeTotalStackSize_sound' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.computeTotalStackSize_sound

/-- info: 'WasmtimeCodeCert.Proofs.x64_jmprel32_range_sound' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.x64_jmprel32_range_sound

/-- info: 'WasmtimeCodeCert.Proofs.x64_jmprel32_exact_neg_cliff' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.x64_jmprel32_exact_neg_cliff

/-- info: 'WasmtimeCodeCert.Proofs.addend_inclusive_i32_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.addend_inclusive_i32_sound

/-- info: 'WasmtimeCodeCert.Proofs.x64_jmprel32_patch_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.x64_jmprel32_patch_sound

/-- info: 'WasmtimeCodeCert.Proofs.machbuf_curoff_and_veneer_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.machbuf_curoff_and_veneer_sound

/-- info: 'WasmtimeCodeCert.Proofs.riscv64_pcrel32_imm_bounds_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.riscv64_pcrel32_imm_bounds_sound

/-- info: 'WasmtimeCodeCert.Proofs.shiftMaskedImm_lt_64' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.shiftMaskedImm_lt_64

/-- info: 'WasmtimeCodeCert.Proofs.two_pow_lt_two_pow_64' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.two_pow_lt_two_pow_64

/-- info: 'WasmtimeCodeCert.Proofs.u64WrappingShl1_eq_pow' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.u64WrappingShl1_eq_pow

/-- info: 'WasmtimeCodeCert.Proofs.loadTy_bytes_lt_two_pow_64' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.loadTy_bytes_lt_two_pow_64

/-- info: 'WasmtimeCodeCert.Proofs.bitvec64_shiftLeft_eq_mul_pow' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.bitvec64_shiftLeft_eq_mul_pow

/-- info: 'WasmtimeCodeCert.Proofs.aarch64_regscaled_addr_equiv' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.aarch64_regscaled_addr_equiv

/-- info: 'WasmtimeCodeCert.Proofs.aarch64_load_i8_ishl_i64_56_rejected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.aarch64_load_i8_ishl_i64_56_rejected

/-- info: 'WasmtimeCodeCert.Proofs.ssa_value_checked_bijection' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.ssa_value_checked_bijection

/-- info: 'WasmtimeCodeCert.Proofs.ssa_packed_option_roundtrip' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.ssa_packed_option_roundtrip

/-- info: 'WasmtimeCodeCert.Proofs.ssa_value_parser_subset' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.ssa_value_parser_subset

/-- info: 'WasmtimeCodeCert.Proofs.licm_fuel_non_amplify' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.licm_fuel_non_amplify

/-- info: 'WasmtimeCodeCert.Proofs.licm_cold_block_never_hoists' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.licm_cold_block_never_hoists

/-- info: 'WasmtimeCodeCert.Proofs.bulkmem_spectre_containment' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.bulkmem_spectre_containment

/-- info: 'WasmtimeCodeCert.Proofs.bulkmem_spectre_inbounds_preserves' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.bulkmem_spectre_inbounds_preserves

/-- info: 'WasmtimeCodeCert.Proofs.bulkmem_spectre_oob_squashes_to_zero' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms WasmtimeCodeCert.Proofs.bulkmem_spectre_oob_squashes_to_zero

/-- info: 'BugInjection.Historical.H1.disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H1.disproof

/-- info: 'BugInjection.Historical.H2.disproof' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H2.disproof

/-- info: 'BugInjection.Historical.H3.disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H3.disproof

/-- info: 'BugInjection.Historical.H4.disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H4.disproof

/-- info: 'BugInjection.Historical.H5.disproof' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H5.disproof

/-- info: 'BugInjection.Historical.H6.disproof' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H6.disproof

/-- info: 'BugInjection.Mutants.M1.disproof' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Mutants.M1.disproof

/-- info: 'BugInjection.Mutants.M2.disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Mutants.M2.disproof

/-- info: 'BugInjection.Mutants.M3.disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Mutants.M3.disproof

/-- info: 'BugInjection.Proofs.all_historical_disproofs' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Proofs.all_historical_disproofs

/-- info: 'BugInjection.Proofs.all_mutant_disproofs' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Proofs.all_mutant_disproofs

end WasmtimeCodeCert.Challenge
