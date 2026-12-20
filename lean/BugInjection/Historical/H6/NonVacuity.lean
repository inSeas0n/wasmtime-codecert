import BugInjection.Historical.H6.Witness

namespace BugInjection.Historical.H6

open WasmtimeCodeCert.Spec

theorem nonvacuous :
    bulkMemInBounds witnessIdx witnessLen witnessBound = false ∧
    transientAccessEnd (spectreGuardBulkMemMutant witnessIdx witnessLen witnessBound) = 2 ∧
    witnessBound < transientAccessEnd (spectreGuardBulkMemMutant witnessIdx witnessLen witnessBound) := by
  decide

end BugInjection.Historical.H6
