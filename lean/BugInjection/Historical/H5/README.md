# H5: egraph Elaborator::start_block ignores enable_licm=false allowing unbilled fuel amplification

- **Category:** `Historical`
- **Upstream Reference:** `GHSA-pv4f-cfmc-gph7 (fix df2f54e27a)`
- **Source Location:** `cranelift/codegen/src/egraph/elaborate.rs:258`
- **Target Tier-1 Predicate:** `S8_LicmFuelNonAmplify`
- **Lean Disproof (`0 sorry`):** `BugInjection.Historical.H5.disproof` (`Disproof.lean`)
- **Lean Non-Vacuity:** `BugInjection.Historical.H5.nonvacuous` (`NonVacuity.lean`)
- **Canonical Rust Token:** `WITNESS_H5_LICM_FUEL_AMPLIFICATION` (`harness/tests/bug_injection_witnesses.rs::test_witness_h5_licm_fuel_amplification`)
- **Unified Rust Patch:** [`patches/historical/h5_revert_df2f54e27a_licm_fuel.diff`](../../../../patches/historical/h5_revert_df2f54e27a_licm_fuel.diff) (`sha256:5b9e7cde0e603944593d80049fb3bea273e5703ce8e86fd81583c9943b795c7e`)
