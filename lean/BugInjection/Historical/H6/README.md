# H6: Bulk-memory bounds check omits select_spectre_guard enabling transient OOB memory access

- **Category:** `Historical`
- **Upstream Reference:** `GHSA-2w65-gj86-pqc2 (fix 6a523e52ec)`
- **Source Location:** `crates/cranelift/src/func_environ.rs:4802-4813,5003-5006`
- **Target Tier-1 Predicate:** `S9_BulkMemSpectreContainment`
- **Lean Disproof (`0 sorry`):** `BugInjection.Historical.H6.disproof` (`Disproof.lean`)
- **Lean Non-Vacuity:** `BugInjection.Historical.H6.nonvacuous` (`NonVacuity.lean`)
- **Canonical Rust Token:** `WITNESS_H6_BULKMEM_SPECTRE_BYPASS` (`harness/tests/bug_injection_witnesses.rs::test_witness_h6_bulkmem_spectre_bypass`)
- **Unified Rust Patch:** [`patches/historical/h6_revert_6a523e52ec_bulkmem_spectre.diff`](../../../../patches/historical/h6_revert_6a523e52ec_bulkmem_spectre.diff) (`sha256:05a90abe95b9dd05a487e55c3334fbb27877a369492beb6381c885c58f68314a`)
