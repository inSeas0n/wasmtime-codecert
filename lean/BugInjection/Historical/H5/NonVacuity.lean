import BugInjection.Historical.H5.Witness

namespace BugInjection.Historical.H5

open WasmtimeCodeCert.Spec

theorem nonvacuous :
    activeLoopDepthMutant true false witnessLoopDepth = 1 ∧
    hoistedUnbilledWork (activeLoopDepthMutant true false witnessLoopDepth) 0 witnessWorkCost = 1 := by
  decide

end BugInjection.Historical.H5
