# H4: Cranelift SSA Value bit-packing truncation aliases distinct values modulo 2^28

- **Category:** `Historical`
- **Upstream Reference:** `GHSA-897f-g5gm-fmxm / CVE-2026-115889 (Wasmtime v43 fix)`
- **Source Location:** `cranelift/entity/src/lib.rs:123-126`
- **Target Tier-1 Predicate:** `S7_SSAValueCheckedBijection`
- **Lean Disproof (`0 sorry`):** `BugInjection.Historical.H4.disproof` (`Disproof.lean`)
- **Lean Non-Vacuity:** `BugInjection.Historical.H4.nonvacuous` (`NonVacuity.lean`)
- **Canonical Rust Token:** `WITNESS_H4_SSA_VALUE_BITPACK_OVERFLOW` (`harness/tests/bug_injection_witnesses.rs::test_witness_h4_ssa_value_bitpack_overflow`)
- **Unified Rust Patch:** [`patches/historical/h4_revert_v43_ssa_value_bitpack.diff`](../../../../patches/historical/h4_revert_v43_ssa_value_bitpack.diff) (`sha256:c68558def5c45200ef1b1eac5694ec89893e92c7d8dbf731ffa62d765b5310e5`)
