<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="WasmtimeCodeCert v1.0.0: Real-Code Formal Verification and BugInjection Suite for bytecodealliance/wasmtime Cranelift" src="assets/hero-light.svg" width="100%">
  </picture>
</p>

<!-- fleet:constellation:start -->
> **[@inSeas0n Research Constellation](https://github.com/inSeas0n)** · [Pillar III · Formal Verification & Silicon](https://jordanendres.com/systems) · Related: [`libcrux-codecert`](https://github.com/inSeas0n/libcrux-codecert) · [`constellation-core`](https://github.com/inSeas0n/constellation-core) · [`systems`](https://jordanendres.com/systems) · [Agent Index](llms.txt)
<!-- fleet:constellation:end -->

# WasmtimeCodeCert: Real-Code Formal Verification & Bug-Injection Disproof Suite for `bytecodealliance/wasmtime` (Cranelift)

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25448868.svg)](https://doi.org/10.5281/zenodo.25448868) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Pure-`Init` Lean 4 (`v4.37.0`, `0` Mathlib, `0 sorry`) real-code formal verification of the
deployed Rust Cranelift compiler sandbox core in **`bytecodealliance/wasmtime`** (`main@150776ea0b44aca413f97aa259968c9c7da83649`,
`53.0.0-dev`, post-`v51.0.2` security baseline; `cranelift-codegen` + `cranelift-entity`,
`Apache-2.0 WITH LLVM-exception`), modeled on the
`BugInjection/` and `comparator/` non-vacuity pattern of `google-deepmind/code-verification`
and aligned with the Palomar minimal-import `Challenge.lean` convention.

> **Live Audit & Release Status (`CLEAR FOR MANUAL PUBLIC RELEASE`):** All nine deployed
> sandbox-isolation invariants (`S1`–`S9`) hold on `wasmtime@150776ea0b`. Our defensive live
> audit of `riscv64` `MachInstLabelUse`, remaining `aarch64` `shift_masked_imm` rules (`12/12`
> clean), and `machinst` `CodeOffset` casts (`live_cranelift_audit.rs`) confirmed **0 unpatched
> exploitable sandbox defects** and documented three non-exploitable defense-in-depth hardening
> observations in [`docs/REPORT.md`](docs/REPORT.md). Strictly honors Bytecode Alliance AI Tool
> Use Policy (zero upstream PRs, issues, or comments).

## Key Verified Results

| Gate | Measured Result | Artifact / Command |
|---|---|---|
| **Lean 4.37.0 Positive + Disproof Build (`lean/`)** | **104 / 104** Lake jobs (`46` positive `.lean` modules, `46` audited public theorems, `0` warnings, `0 sorry`, `0 native_decide`, `0 bv_decide`, `0 grind`) | `cd lean && lake build` |
| **Palomar `Challenge.lean` 5-Kernel Replay** | **5 / 5 kernels** (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), **37 / 37** curated theorems (`13` zero-axiom, `4` `[propext]`, `20` standard) | [`comparator.json`](comparator.json) · [`lean/Challenge.lean`](lean/Challenge.lean) |
| **Executable Golden-Vector Parity & Rust Harness** | **57 / 57** Lean-emitted vectors verified against live `cranelift-codegen` + `cranelift-entity`; **17 / 17** `#![forbid(unsafe_code)]` offline tests pass (`5` parity + `9` clean witnesses + `3` live audit) | [`artifacts/golden_vectors.json`](artifacts/golden_vectors.json) · `cargo test --offline` |
| **Machine-Checked `BugInjection/` & Isolated CVE-Reintro** | **9 / 9** vulnerabilities (`6` Historical CVEs `H1`–`H6` + `3` Mutants `M1`–`M3`) disproved (`0 sorry`) and **9 / 9 `PASS_BUG_CAUGHT`** in isolated `TemporaryDirectory()` (`live_repo_unchanged = true`) | [`lean/BugInjection/README.md`](lean/BugInjection/README.md) · [`artifacts/rc_cve_reintro_receipt.json`](artifacts/rc_cve_reintro_receipt.json) |
| **Post-Freeze Disjoint 4-Strata TCB (`3,118` LOC)** | **Tier-1:** `43` LOC (**`1.3791%`** `<= 5.00%`; `0` unsafe Rust, `0` forbidden Lean; `2,314 B <= 8 KiB` packet) · **Tier-2:** `141` LOC (`4.52%`; combined `5.90%`) · **Disjoint Proofs:** `1,120` LOC (`35.92%`) · **Safe Host:** `1,814` LOC (`58.18%`) | [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md) · [`artifacts/human_review_packet.md`](artifacts/human_review_packet.md) |
| **Negative Controls, Notebook & Harbor 1.3 Seeds** | **10 / 10** `lean/neg/` kernel refutations (`rc = 1`); **38** verified conference deposits (`2/2` unverified rejected); **4** Harbor `1.3` `R1`–`R4` Compiler-Sandbox seeds | [`lean/neg/README.md`](lean/neg/README.md) · [`artifacts/codecert_bench_seeds.json`](artifacts/codecert_bench_seeds.json) |

## `9 / 9` `BugInjection/` Registry (`H1`–`H6` Historical CVEs + `M1`–`M3` Mutants)

| ID | Upstream Ref | Target Predicate | Lean Disproof (`0 sorry`) | Canonical `WITNESS_*` Token |
| :---: | :--- | :--- | :--- | :--- |
| `H1` | `GHSA-grwg-pjfq-cww7` / `CVE-2026-147383` (`5463b7087e`) | `S1_SpillSlot24BitInjective` | `BugInjection.Historical.H1.disproof` | `WITNESS_H1_SPILLSLOT_24BIT_ALIAS` |
| `H2` | `GHSA-wpp4-fx5c-2pjv` / `CVE-2026-147386` (`5ecf29854a`) | `S3_X64JmpRel32Sound` | `BugInjection.Historical.H2.disproof` | `WITNESS_H2_X64_JMPREL32_NEG_WRAP` |
| `H3` | `GHSA-jhxm-h53p-jm7w` / `CVE-2026-34971` (`32e92403cb`) | `S6_AArch64RegScaledEquiv` | `BugInjection.Historical.H3.disproof` | `WITNESS_H3_AARCH64_REGSCALED_SHIFT_TY` |
| `H4` | `GHSA-897f-g5gm-fmxm` / `CVE-2026-115889` (`v43`) | `S7_SSAValueCheckedBijection` | `BugInjection.Historical.H4.disproof` | `WITNESS_H4_SSA_VALUE_BITPACK_OVERFLOW` |
| `H5` | `GHSA-pv4f-cfmc-gph7` (`df2f54e27a`) | `S8_LicmFuelNonAmplify` | `BugInjection.Historical.H5.disproof` | `WITNESS_H5_LICM_FUEL_AMPLIFICATION` |
| `H6` | `GHSA-2w65-gj86-pqc2` (`6a523e52ec`) | `S9_BulkMemSpectreContainment` | `BugInjection.Historical.H6.disproof` | `WITNESS_H6_BULKMEM_SPECTRE_BYPASS` |
| `M1` | `5ecf29854a` + `#15614` (`a634bd2ce0`) | `S5_MachBufCurOffAndVeneerSound` | `BugInjection.Mutants.M1.disproof` | `WITNESS_M1_MACHBUF_CUROFF_VENEER_ORDER` |
| `M2` | `5ecf29854a` (`aarch64` `PCRel32` addend) | `S4_AddendInclusiveI32Sound` | `BugInjection.Mutants.M2.disproof` | `WITNESS_M2_ADDEND_WRAPPING_OVERFLOW` |
| `M3` | `5463b7087e` (RA2 `MAX / 2` temp reserve) | `S2_SpillSlotHalfSpaceDisjoint` | `BugInjection.Mutants.M3.disproof` | `WITNESS_M3_SPILLSLOT_HALFSPACE_COLLISION` |

## Quick Local Verification

```powershell
# Run from the repository root (`wasmtime-codecert/`)
$env:CUDA_VISIBLE_DEVICES = '-1'; $env:HIPPO_TELEMETRY = '0'; $env:ELAN_NO_UPDATE = '1'; $env:PYTHONUTF8 = '1'
Push-Location lean; lake build; Pop-Location
cargo test --manifest-path harness/Cargo.toml --offline
python scripts/trust_audit.py boundary . --max-unverified-ratio 0.05
python scripts/trust_audit.py self-test . --json
python scripts/trust_audit.py cve-reintro . --spec artifacts/cve_reintro_spec.json --timeout 240
pytest tests/test_wasmtime_codecert.py -v
agy-verify publish-audit --repos wasmtime-codecert --check-staging-meta --paranoid --palomar-ready --pretty
```

## Attribution, Licensing & Non-Affiliation

- **Author:** Jordan D. Endres (Independent Researcher, ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X), [`jordanendres.com`](https://jordanendres.com))
- **AI Assistance:** Developed with AI assistance from **Gemini 4 Neon xHigh**; all Lean proofs, disproofs, negative controls, Rust parity checks, and 5-kernel replays were independently machine-verified.
- **License:** [`MIT`](LICENSE). Pinned read-only upstream `bytecodealliance/wasmtime` remains under `Apache-2.0 WITH LLVM-exception`.
- **Affiliation Disclaimer:** This work is independent research by Jordan D. Endres and is not affiliated with, endorsed by, sponsored by, or officially connected to Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio. Preprints are self-published independent technical reports; any references to Gemini or Google products denote third-party tools used or evaluated, and all trademarks belong to their respective owners.
