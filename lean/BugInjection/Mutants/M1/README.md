# M1: MachBuffer drops 4 GiB cur_offset check and skips emit_pending_veneers before constants

- **Category:** `Mutants`
- **Upstream Reference:** `5ecf29854a + #15614 (a634bd2ce0) security mutant`
- **Source Location:** `cranelift/codegen/src/machinst/buffer.rs:595,2580-2583`
- **Target Tier-1 Predicate:** `S5_MachBufCurOffAndVeneerSound`
- **Lean Disproof (`0 sorry`):** `BugInjection.Mutants.M1.disproof` (`Disproof.lean`)
- **Lean Non-Vacuity:** `BugInjection.Mutants.M1.nonvacuous` (`NonVacuity.lean`)
- **Canonical Rust Token:** `WITNESS_M1_MACHBUF_CUROFF_VENEER_ORDER` (`harness/tests/bug_injection_witnesses.rs::test_witness_m1_machbuf_curoff_veneer_order`)
- **Unified Rust Patch:** [`patches/mutants/m1_drop_5ecf29854a_machbuf_curoff_veneer.diff`](../../../../patches/mutants/m1_drop_5ecf29854a_machbuf_curoff_veneer.diff) (`sha256:6c8e389a2fbc7fd5fd895468cf92a3278edcc64861651e49fb7fd74da756b917`)
