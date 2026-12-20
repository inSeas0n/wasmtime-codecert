# Trusted Computing Base & Disjoint 4-Strata Audit Guide (`docs/TRUSTED_BASE.md`)

`WasmtimeCodeCert` adopts an AlphaProof-style transparent trust boundary separating the tiny
human-audited specification surface (**Tier-1**, `<= 5.0%` LOC) from the manual Rust-to-Lean
modeling layer (**Tier-2**), disjoint machine-checked Lean 4.37.0 proofs, and `#![forbid(unsafe_code)]`
host harness/audit code. All LOC numbers below were computed **post-freeze** from
[`artifacts/trust_boundary_report.json`](../artifacts/trust_boundary_report.json) after every
`.lean`, `.rs`, and `.py` file was finalized (`52` source files, `3,118` total non-comment code LOC).

## Disjoint 4-Strata TCB Partition (`100.00%` Exact Accounting)

| Stratum | Scope | Code LOC | Share of Total | Verification Mechanism |
| :--- | :--- | :---: | :---: | :--- |
| **1. Tier-1 Security Specs (`beta_audit`)** | `lean/Spec/SecuritySpec.lean` (`S1`–`S9`) + `0` unsafe Rust + `0` forbidden Lean + `0` C FFI | **43** | **1.3791%** | Direct human line-by-line audit (`2,314 B <= 8 KiB` review packet) |
| **2. Tier-2 Manual Models** | `lean/Spec/*Model.lean` (5 Cranelift sandbox models) | **141** | **4.5221%** | Manual Rust/ISLE correspondence audit + `57/57` golden-vector differential parity + `9/9` CVE-reintro |
| **3. Disjoint Lean Proofs** | `lean/Proofs/`, `lean/BugInjection/`, `Challenge.lean`, `VerifyAxioms.lean`, `EmitGoldenVectors.lean`, `WasmtimeCodeCert.lean` | **1,120** | **35.9205%** | Machine-checked by **5 / 5** Lean 4 kernels (`0 sorry`, `0 axiom`, `0 native_decide`, `0 grind`) |
| **4. Safe Host Surface** | `harness/` (`#![forbid(unsafe_code)]` Rust: `863` LOC) + `scripts/` & `tests/` (Python: `951` LOC) | **1,814** | **58.1783%** | Rust `#![forbid(unsafe_code)]` + `pytest` + hard-negative `self-test` |
| **Exact Total (`1 + 2 + 3 + 4`)** | All frozen `.lean`, `.rs`, `.py` source files (excl. `third_party/`, `lean/neg/`) | **3,118** | **100.0000%** | `43 + 141 + 1,120 + 1,814 = 3,118` |

- **Combined Manual Audit Surface (Tier-1 + Tier-2):** `43 + 141 = 184` LOC (**`5.9012%`** of `3,118` LOC).
- **Scanner Accounting Note (`rc trust-audit boundary` vs. `scripts/trust_audit.py`):** `rc trust-audit boundary` (`artifacts/rc_trust_boundary_receipt.json`) strips triple-quoted Python docstrings (`30` LOC, yielding `3,088` total LOC and `1,784` safe host LOC) and counts only unsafe Rust / C FFI / forbidden Lean primitives in `boundary_loc = 0` (`beta_audit = 0.0`, `PASS_BOUNDARY_WITHIN_BUDGET`). `scripts/trust_audit.py boundary` additionally classifies the `43` LOC of `TRUST_BOUNDARY_SPEC_FILE` (`lean/Spec/SecuritySpec.lean`) into Tier-1 `boundary_loc = 43` (`1.3791% <= 5.00%`).
- **Host Safety Enforcement:** Every `.rs` file in `harness/` begins with `#![forbid(unsafe_code)]`, yielding `0` unsafe Rust LOC and `0` C FFI LOC.
- **Forbidden Lean Primitives:** `0` `sorry`, `0` custom `axiom`, `0` `native_decide`, `0` `bv_decide`, `0` `grind`, `0` `@[implemented_by]` / `@[extern]`.

## Per-File Tier-1 & Tier-2 Manual Audit Map

Populated verbatim from `artifacts/trust_boundary_report.json["per_file"]`:

| File | Stratum | Code LOC | Upstream Cranelift Correspondence |
| :--- | :--- | :---: | :--- |
| [`lean/Spec/SecuritySpec.lean`](../lean/Spec/SecuritySpec.lean) | Tier-1 Security Spec (`S1`–`S9`) | `43` | Top-level sandbox-isolation predicates (`S1`–`S9`) |
| [`lean/Spec/SpillSlotModel.lean`](../lean/Spec/SpillSlotModel.lean) | Tier-2 Model (Pillar 1) | `33` | `cranelift/codegen/src/machinst/abi.rs:2364-2390` |
| [`lean/Spec/MachBufferModel.lean`](../lean/Spec/MachBufferModel.lean) | Tier-2 Model (Pillar 2) | `46` | `isa/{x64,aarch64,s390x,pulley_shared,riscv64}/inst/mod.rs`, `machinst/buffer.rs:594,1975,2580`, `crates/cranelift/src/obj.rs:280-307` |
| [`lean/Spec/AArch64AmodeModel.lean`](../lean/Spec/AArch64AmodeModel.lean) | Tier-2 Model (Pillar 3) | `28` | `cranelift/codegen/src/isa/aarch64/inst.isle:4243-4248`, `lower/isle.rs:887-889` |
| [`lean/Spec/SSAEntityModel.lean`](../lean/Spec/SSAEntityModel.lean) | Tier-2 Model (Pillar 4) | `15` | `cranelift/entity/src/{lib.rs,packed_option.rs}`, `cranelift/codegen/src/ir/entities.rs:66-81` |
| [`lean/Spec/FuelSpectreModel.lean`](../lean/Spec/FuelSpectreModel.lean) | Tier-2 Model (Pillar 5) | `19` | `cranelift/codegen/src/egraph/elaborate.rs:255-263`, `crates/cranelift/src/func_environ.rs:4802-4813,5003-5006` |

## Explicit Trust Assumptions & Residual Non-Formalized Boundary

1. **Lean 4 Kernel & Multi-Kernel Replay:** Proof checking trusts the Lean 4.37.0 kernel and is independently cross-checked across 5 kernels (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`) with axioms strictly `<= {propext, Classical.choice, Quot.sound}`.
2. **Tier-2 Semantic Fidelity Bridge:** Lean models are hand-authored from pinned Rust/ISLE sources rather than mechanically extracted via a verified Rust compiler. Semantic fidelity is empirically falsified against live `cranelift-codegen` + `cranelift-entity` via `57/57` golden vectors (`EmitGoldenVectors.lean` -> `golden_vectors_parity.rs`) and `9/9` isolated `TemporaryDirectory()` CVE-reintroduction diffs (`H2`, `H3`, `H4`, `H5`, `M1`, `M2` caught by live compiled runtime failures; `H1`, `H6`, `M3` caught by targeted source-guard checks paired with live compilation). Note also that `EntityRef::new` guards `index < u32::MAX` via `debug_assert!` (whereas `Value::with_number` returns `Option<Self>`), and `H4` injects a 28-bit truncation surrogate in `cranelift/entity/src/lib.rs::EntityRef::new` modeling the pre-v43 `dfg.rs::ValueDataPacked` bitfield overflow.
3. **Out-of-Scope Runtime Layers:** Operating-system signal handlers, host CPU microarchitectural side channels beyond `select_spectre_guard`, full Wasmtime CLI/WASI runtime crates, and `regalloc2`'s internal graph-coloring implementation lie outside the verified boundary.
