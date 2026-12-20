# H3: AArch64 ISLE amode_no_more_iconst masks shift immediate by load type instead of ishl type

- **Category:** `Historical`
- **Upstream Reference:** `GHSA-jhxm-h53p-jm7w / CVE-2026-34971 (fix 32e92403cb)`
- **Source Location:** `cranelift/codegen/src/isa/aarch64/inst.isle:4243-4248`
- **Target Tier-1 Predicate:** `S6_AArch64RegScaledEquiv`
- **Lean Disproof (`0 sorry`):** `BugInjection.Historical.H3.disproof` (`Disproof.lean`)
- **Lean Non-Vacuity:** `BugInjection.Historical.H3.nonvacuous` (`NonVacuity.lean`)
- **Canonical Rust Token:** `WITNESS_H3_AARCH64_REGSCALED_SHIFT_TY` (`harness/tests/bug_injection_witnesses.rs::test_witness_h3_aarch64_regscaled_shift_ty`)
- **Unified Rust Patch:** [`patches/historical/h3_revert_32e92403cb_aarch64_regscaled.diff`](../../../../patches/historical/h3_revert_32e92403cb_aarch64_regscaled.diff) (`sha256:d66d0ee9da124f1da9b9dbb2e04d63d550e2b82840c1d3038fb346027fb94c33`)
