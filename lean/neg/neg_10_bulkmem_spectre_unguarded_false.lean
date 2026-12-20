import WasmtimeCodeCert
open WasmtimeCodeCert.Spec

-- Negative control 10: H6 unguarded bulk-memory access MUST NOT stay within memBound=1.
theorem neg_10_should_fail :
    transientAccessEnd (BugInjection.Historical.H6.spectreGuardBulkMemMutant 1 1 1) ≤ 1 := by
  decide
