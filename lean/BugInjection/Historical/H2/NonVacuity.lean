import BugInjection.Historical.H2.Witness

namespace BugInjection.Historical.H2

open WasmtimeCodeCert.Spec

theorem nonvacuous :
    x64JmpRel32InRangeMutant witnessUseOff witnessLabelOff = true ∧
    x64JmpRel32Disp witnessUseOff witnessLabelOff 0 = -2147483649 ∧
    x64JmpRel32Disp witnessUseOff witnessLabelOff 0 < I32_MIN := by
  decide

end BugInjection.Historical.H2
