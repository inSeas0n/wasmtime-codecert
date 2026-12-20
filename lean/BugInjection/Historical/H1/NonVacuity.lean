import BugInjection.Historical.H1.Witness

namespace BugInjection.Historical.H1

open WasmtimeCodeCert.Spec

theorem nonvacuous :
    checkSpillSlotsMutant witnessCount = true ∧
    witnessS1 < witnessCount ∧
    witnessS2 < witnessCount ∧
    witnessS1 ≠ witnessS2 ∧
    spillSlotEncode24 witnessS1 = spillSlotEncode24 witnessS2 := by
  decide

end BugInjection.Historical.H1
