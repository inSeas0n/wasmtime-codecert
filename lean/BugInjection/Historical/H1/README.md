# H1: Callee::compute_frame_layout omits SpillSlot::MAX / 2 guard enabling 24-bit spillslot wraparound aliasing

- **Category:** `Historical`
- **Upstream Reference:** `GHSA-grwg-pjfq-cww7 / CVE-2026-147383 (fix 5463b7087e)`
- **Source Location:** `cranelift/codegen/src/machinst/abi.rs:2379-2381`
- **Target Tier-1 Predicate:** `S1_SpillSlot24BitInjective`
- **Lean Disproof (`0 sorry`):** `BugInjection.Historical.H1.disproof` (`Disproof.lean`)
- **Lean Non-Vacuity:** `BugInjection.Historical.H1.nonvacuous` (`NonVacuity.lean`)
- **Canonical Rust Token:** `WITNESS_H1_SPILLSLOT_24BIT_ALIAS` (`harness/tests/bug_injection_witnesses.rs::test_witness_h1_spillslot_24bit_alias`)
- **Unified Rust Patch:** [`patches/historical/h1_revert_5463b7087e_spillslot_24bit.diff`](../../../../patches/historical/h1_revert_5463b7087e_spillslot_24bit.diff) (`sha256:605d2de583d6f77e1b324ee5f0b50661444c5b6a744bea9e99b9786f5980b83d`)
