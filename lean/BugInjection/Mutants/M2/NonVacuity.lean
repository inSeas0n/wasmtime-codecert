import BugInjection.Mutants.M2.Witness

namespace BugInjection.Mutants.M2

open WasmtimeCodeCert.Spec

theorem nonvacuous :
    addendWrappingPatchMutant witnessPcRel witnessAddend = some 2147483647 ∧
    (2147483647 : Int) ≠ witnessPcRel + witnessAddend := by
  decide

end BugInjection.Mutants.M2
