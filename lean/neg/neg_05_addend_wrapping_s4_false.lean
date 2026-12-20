import WasmtimeCodeCert
open WasmtimeCodeCert.Spec

-- Negative control 05: M2 wrapping_add mutant MUST NOT satisfy S4.
theorem neg_05_should_fail :
    BugInjection.Mutants.M2.addendWrappingPatchMutant (-2147483648) (-1) = some (-2147483649) := by
  decide
