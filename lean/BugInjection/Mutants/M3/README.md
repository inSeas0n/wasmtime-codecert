# M3: Callee::compute_frame_layout raises cap from SpillSlot::MAX / 2 to SpillSlot::MAX colliding with RA2 temps

- **Category:** `Mutants`
- **Upstream Reference:** `5463b7087e (RA2 half-space cyclic-move reserve mutant)`
- **Source Location:** `cranelift/codegen/src/machinst/abi.rs:2379`
- **Target Tier-1 Predicate:** `S2_SpillSlotHalfSpaceDisjoint`
- **Lean Disproof (`0 sorry`):** `BugInjection.Mutants.M3.disproof` (`Disproof.lean`)
- **Lean Non-Vacuity:** `BugInjection.Mutants.M3.nonvacuous` (`NonVacuity.lean`)
- **Canonical Rust Token:** `WITNESS_M3_SPILLSLOT_HALFSPACE_COLLISION` (`harness/tests/bug_injection_witnesses.rs::test_witness_m3_spillslot_halfspace_collision`)
- **Unified Rust Patch:** [`patches/mutants/m3_raise_5463b7087e_spillslot_halfspace.diff`](../../../../patches/mutants/m3_raise_5463b7087e_spillslot_halfspace.diff) (`sha256:a36d76157135b6aeb058730110ed17284e4569b0c3093c7ce196d94d68d4a2cd`)
