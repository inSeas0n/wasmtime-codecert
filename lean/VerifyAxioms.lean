import WasmtimeCodeCert

/-!
# Strict Pure-`Init` Axiom Allowlist Verifier (`lean/VerifyAxioms.lean`)

Pins the exact axiom footprint of all **46** public theorems in `WasmtimeCodeCert`
(`26` positive soundness/boundary theorems + `9` `nonvacuous` theorems + `9` `disproof`
theorems + `2` combined `BugInjection.Proofs.*` bundles) using Pure-`Init`
`#guard_msgs (whitespace := lax) in #print axioms`. Fails compilation immediately if
`sorryAx`, `Lean.ofReduceBool`, `Lean.trustCompiler`, or any custom axiom enters any
transitive proof term.
-/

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

/-- info: 'BugInjection.Historical.H1.nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H1.nonvacuous

/-- info: 'BugInjection.Historical.H1.disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H1.disproof

/-- info: 'BugInjection.Historical.H2.nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H2.nonvacuous

/-- info: 'BugInjection.Historical.H2.disproof' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H2.disproof

/-- info: 'BugInjection.Historical.H3.nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H3.nonvacuous

/-- info: 'BugInjection.Historical.H3.disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H3.disproof

/-- info: 'BugInjection.Historical.H4.nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H4.nonvacuous

/-- info: 'BugInjection.Historical.H4.disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H4.disproof

/-- info: 'BugInjection.Historical.H5.nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H5.nonvacuous

/-- info: 'BugInjection.Historical.H5.disproof' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H5.disproof

/-- info: 'BugInjection.Historical.H6.nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H6.nonvacuous

/-- info: 'BugInjection.Historical.H6.disproof' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Historical.H6.disproof

/-- info: 'BugInjection.Mutants.M1.nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Mutants.M1.nonvacuous

/-- info: 'BugInjection.Mutants.M1.disproof' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Mutants.M1.disproof

/-- info: 'BugInjection.Mutants.M2.nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Mutants.M2.nonvacuous

/-- info: 'BugInjection.Mutants.M2.disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Mutants.M2.disproof

/-- info: 'BugInjection.Mutants.M3.nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Mutants.M3.nonvacuous

/-- info: 'BugInjection.Mutants.M3.disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Mutants.M3.disproof

/-- info: 'BugInjection.Proofs.all_historical_disproofs' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Proofs.all_historical_disproofs

/-- info: 'BugInjection.Proofs.all_mutant_disproofs' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs (whitespace := lax) in
#print axioms BugInjection.Proofs.all_mutant_disproofs
