import BugInjection.Mutants.M3.Witness

namespace BugInjection.Mutants.M3

open WasmtimeCodeCert.Spec

theorem nonvacuous :
    checkSpillSlotsFullCapMutant witnessCount = true ∧
    witnessSlot < witnessCount ∧
    SPILLSLOT_HALF_MAX < witnessSlot ∧
    witnessSlot ≤ SPILLSLOT_MAX_24 := by
  decide

end BugInjection.Mutants.M3
