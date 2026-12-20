# Human-Audit Trust Boundary Review Packet (`wasmtime-codecert`)

- **Verdict:** `PASS_TRUST_BOUNDARY`
- **Tier-1 Baumol Review Fraction (`beta_audit`):** `1.3791%` (`43` / `3118` code LOC; threshold `<= 5.00%`)
- **Tier-2 Manual Rust-to-Lean Models (`lean/Spec/*Model.lean`):** `141` code LOC (Combined Tier-1 + Tier-2: `184` / `3118` = `5.90%`)
- **Disjoint Machine-Verified Lean Proofs (`Proofs/`, `BugInjection/`, `Challenge.lean`, `VerifyAxioms.lean`, `EmitGoldenVectors.lean`, `WasmtimeCodeCert.lean`):** `1120` code LOC (`0 sorry`, `0 axiom`, `0 native_decide`)
- **Safe Host Surface (`#![forbid(unsafe_code)]` Rust `863` + Python `951`):** `1814` code LOC
- **Exact Disjoint 4-Strata Sum:** `43 + 141 + 1120 + 1814 = 3118` (`100.00%`)
- **Audited Rust `unsafe` / Forbidden Lean / C FFI:** `0` / `0` / `0` LOC

## Prioritized Human Review Checklist

| Priority | Location | Category | Declaration / Code |
|---|---|---|---|
| `AUDIT_TIER1` | `lean/Spec/SecuritySpec.lean:23` | `tier1_security_spec` | `def S1_SpillSlot24BitInjective (acceptFn : Nat → Bool) : Prop :=` |
| `AUDIT_TIER1` | `lean/Spec/SecuritySpec.lean:30` | `tier1_security_spec` | `def S2_SpillSlotHalfSpaceDisjoint (acceptFn : Nat → Bool) : Prop :=` |
| `AUDIT_TIER1` | `lean/Spec/SecuritySpec.lean:37` | `tier1_security_spec` | `def S3_X64JmpRel32Sound (inRangeFn : Nat → Nat → Bool) : Prop :=` |
| `AUDIT_TIER1` | `lean/Spec/SecuritySpec.lean:43` | `tier1_security_spec` | `def S4_AddendInclusiveI32Sound (patchFn : Int → Int → Option Int) : Prop :=` |
| `AUDIT_TIER1` | `lean/Spec/SecuritySpec.lean:49` | `tier1_security_spec` | `def S5_MachBufCurOffAndVeneerSound` |
| `AUDIT_TIER1` | `lean/Spec/SecuritySpec.lean:59` | `tier1_security_spec` | `def S6_AArch64RegScaledEquiv (guardFn : ClifIntTy → ClifIntTy → Nat → Bool) : Prop :=` |
| `AUDIT_TIER1` | `lean/Spec/SecuritySpec.lean:66` | `tier1_security_spec` | `def S7_SSAValueCheckedBijection (allocFn : Nat → Option Nat) : Prop :=` |
| `AUDIT_TIER1` | `lean/Spec/SecuritySpec.lean:74` | `tier1_security_spec` | `def S8_LicmFuelNonAmplify (depthFn : Bool → Bool → Nat → Nat) : Prop :=` |
| `AUDIT_TIER1` | `lean/Spec/SecuritySpec.lean:82` | `tier1_security_spec` | `def S9_BulkMemSpectreContainment (guardFn : Nat → Nat → Nat → Nat × Nat) : Prop :=` |
