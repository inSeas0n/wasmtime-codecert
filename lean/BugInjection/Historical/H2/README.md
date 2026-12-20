# H2: x64 LabelUse::JmpRel32 max_neg_range omits 4-byte PC-end offset causing i32 displacement wrap

- **Category:** `Historical`
- **Upstream Reference:** `GHSA-wpp4-fx5c-2pjv / CVE-2026-147386 (fix 5ecf29854a)`
- **Source Location:** `cranelift/codegen/src/isa/x64/inst/mod.rs:1735,1750-1766`
- **Target Tier-1 Predicate:** `S3_X64JmpRel32Sound`
- **Lean Disproof (`0 sorry`):** `BugInjection.Historical.H2.disproof` (`Disproof.lean`)
- **Lean Non-Vacuity:** `BugInjection.Historical.H2.nonvacuous` (`NonVacuity.lean`)
- **Canonical Rust Token:** `WITNESS_H2_X64_JMPREL32_NEG_WRAP` (`harness/tests/bug_injection_witnesses.rs::test_witness_h2_x64_jmprel32_neg_wrap`)
- **Unified Rust Patch:** [`patches/historical/h2_revert_5ecf29854a_x64_jmprel32_neg.diff`](../../../../patches/historical/h2_revert_5ecf29854a_x64_jmprel32_neg.diff) (`sha256:863e408b4163f8f1cf84a1daa17d14a3d03eb38d501786d24cf496b8a92f5555`)
