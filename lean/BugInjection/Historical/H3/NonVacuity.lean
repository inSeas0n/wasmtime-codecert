import BugInjection.Historical.H3.Witness

namespace BugInjection.Historical.H3

open WasmtimeCodeCert.Spec

theorem nonvacuous :
    regScaledGuardMutant witnessLoadTy witnessShiftTy witnessN = true ∧
    hwRegScaledAddr witnessBase witnessY witnessLoadTy ≠
      irEffectiveAddr witnessBase witnessY witnessShiftTy witnessN := by
  decide

end BugInjection.Historical.H3
