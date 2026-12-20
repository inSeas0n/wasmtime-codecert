# Mutants BugInjection Registry (`WasmtimeCodeCert`)

| ID | Upstream Reference | Target Spec | Lean Disproof | Rust Witness Token |
| :--- | :--- | :--- | :--- | :--- |
| [`M1`](./M1/README.md) | `5ecf29854a + #15614 (a634bd2ce0) security mutant` | `S5_MachBufCurOffAndVeneerSound` | `BugInjection.Mutants.M1.disproof` | `WITNESS_M1_MACHBUF_CUROFF_VENEER_ORDER` |
| [`M2`](./M2/README.md) | `5ecf29854a (aarch64/s390x/pulley addend check mutant)` | `S4_AddendInclusiveI32Sound` | `BugInjection.Mutants.M2.disproof` | `WITNESS_M2_ADDEND_WRAPPING_OVERFLOW` |
| [`M3`](./M3/README.md) | `5463b7087e (RA2 half-space cyclic-move reserve mutant)` | `S2_SpillSlotHalfSpaceDisjoint` | `BugInjection.Mutants.M3.disproof` | `WITNESS_M3_SPILLSLOT_HALFSPACE_COLLISION` |
