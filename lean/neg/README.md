# Kernel-Refutation Negative Controls (`lean/neg/`)

All **10** `.lean` files in this directory import `WasmtimeCodeCert` and attempt to prove
genuinely false security claims or mutated invariants covering Pillars 1–5 (`S1`–`S9`).
Every file MUST exit with `rc = 1` under `lake env lean -D warningAsError=true -D warn.sorry=true`
due to a genuine kernel/tactic refutation (never missing imports or syntax errors).
