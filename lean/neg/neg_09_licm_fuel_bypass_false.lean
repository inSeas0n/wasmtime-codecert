import WasmtimeCodeCert
open WasmtimeCodeCert.Spec

-- Negative control 09: H5 mutant ignoring enable_licm=false MUST NOT satisfy S8.
theorem neg_09_should_fail :
    hoistedUnbilledWork (BugInjection.Historical.H5.activeLoopDepthMutant true false 1) 0 1 = 0 := by
  decide
