# BugInjection Non-Vacuity & Disproof Suite (`lean/BugInjection/`)

Modeled on `google-deepmind/code-verification` (`BugInjection/`). Contains **9** machine-checked
`0 sorry` disproofs (**6** real Critical/High Historical CVEs `H1`–`H6` + **3** single-guard
security mutants `M1`–`M3`) paired 1-to-1 with `git apply --check`-verified unified `.diff`
patches under `patches/{historical,mutants}/` and deterministic `WITNESS_*` Rust tests.

- **Historical CVEs (`H1`–`H6`):** [`Historical/README.md`](Historical/README.md) · [`Historical/bugs.toml`](Historical/bugs.toml)
- **Security Mutants (`M1`–`M3`):** [`Mutants/README.md`](Mutants/README.md) · [`Mutants/bugs.toml`](Mutants/bugs.toml)
- **Umbrella Module:** [`All.lean`](All.lean) (re-exported by root [`../WasmtimeCodeCert.lean`](../WasmtimeCodeCert.lean))
