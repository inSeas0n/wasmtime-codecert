import BugInjection.Historical.H4.Witness

namespace BugInjection.Historical.H4

open WasmtimeCodeCert.Spec

theorem nonvacuous :
    allocEntityMutant witnessI1 = some 0 ∧
    allocEntityMutant witnessI2 = some 0 ∧
    witnessI1 ≠ witnessI2 := by
  decide

end BugInjection.Historical.H4
