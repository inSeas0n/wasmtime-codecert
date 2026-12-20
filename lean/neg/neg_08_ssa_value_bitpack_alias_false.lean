import WasmtimeCodeCert
open WasmtimeCodeCert.Spec

-- Negative control 08: H4 28-bit truncated allocator MUST NOT distinguish 0 and 2^28.
theorem neg_08_should_fail :
    BugInjection.Historical.H4.allocEntityMutant 0 ≠
      BugInjection.Historical.H4.allocEntityMutant 268435456 := by
  decide
