# Historical BugInjection Registry (`WasmtimeCodeCert`)

| ID | Upstream Reference | Target Spec | Lean Disproof | Rust Witness Token |
| :--- | :--- | :--- | :--- | :--- |
| [`H1`](./H1/README.md) | `GHSA-grwg-pjfq-cww7 / CVE-2026-147383 (fix 5463b7087e)` | `S1_SpillSlot24BitInjective` | `BugInjection.Historical.H1.disproof` | `WITNESS_H1_SPILLSLOT_24BIT_ALIAS` |
| [`H2`](./H2/README.md) | `GHSA-wpp4-fx5c-2pjv / CVE-2026-147386 (fix 5ecf29854a)` | `S3_X64JmpRel32Sound` | `BugInjection.Historical.H2.disproof` | `WITNESS_H2_X64_JMPREL32_NEG_WRAP` |
| [`H3`](./H3/README.md) | `GHSA-jhxm-h53p-jm7w / CVE-2026-34971 (fix 32e92403cb)` | `S6_AArch64RegScaledEquiv` | `BugInjection.Historical.H3.disproof` | `WITNESS_H3_AARCH64_REGSCALED_SHIFT_TY` |
| [`H4`](./H4/README.md) | `GHSA-897f-g5gm-fmxm / CVE-2026-115889 (Wasmtime v43 fix)` | `S7_SSAValueCheckedBijection` | `BugInjection.Historical.H4.disproof` | `WITNESS_H4_SSA_VALUE_BITPACK_OVERFLOW` |
| [`H5`](./H5/README.md) | `GHSA-pv4f-cfmc-gph7 (fix df2f54e27a)` | `S8_LicmFuelNonAmplify` | `BugInjection.Historical.H5.disproof` | `WITNESS_H5_LICM_FUEL_AMPLIFICATION` |
| [`H6`](./H6/README.md) | `GHSA-2w65-gj86-pqc2 (fix 6a523e52ec)` | `S9_BulkMemSpectreContainment` | `BugInjection.Historical.H6.disproof` | `WITNESS_H6_BULKMEM_SPECTRE_BYPASS` |
