# M2: AArch64 LabelUse::PCRel32 drops addend-inclusive i32::try_from check allowing wrapping_add overflow

- **Category:** `Mutants`
- **Upstream Reference:** `5ecf29854a (aarch64/s390x/pulley addend check mutant)`
- **Source Location:** `cranelift/codegen/src/isa/aarch64/inst/mod.rs:3372-3378`
- **Target Tier-1 Predicate:** `S4_AddendInclusiveI32Sound`
- **Lean Disproof (`0 sorry`):** `BugInjection.Mutants.M2.disproof` (`Disproof.lean`)
- **Lean Non-Vacuity:** `BugInjection.Mutants.M2.nonvacuous` (`NonVacuity.lean`)
- **Canonical Rust Token:** `WITNESS_M2_ADDEND_WRAPPING_OVERFLOW` (`harness/tests/bug_injection_witnesses.rs::test_witness_m2_addend_wrapping_overflow`)
- **Unified Rust Patch:** [`patches/mutants/m2_drop_5ecf29854a_aarch64_addend_check.diff`](../../../../patches/mutants/m2_drop_5ecf29854a_aarch64_addend_check.diff) (`sha256:a297c681d8cc7d4407b7f3c8c6abfb80f6fece80c08f6dc31f9889ad51f51d72`)
