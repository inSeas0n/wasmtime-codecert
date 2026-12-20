import BugInjection.Mutants.M1.Witness

namespace BugInjection.Mutants.M1

open WasmtimeCodeCert.Spec

theorem nonvacuous :
    curOffsetMutant witnessDataLen = some 0 ∧
    U32_MAX < witnessDataLen ∧
    (finishVeneersAfterConstantsMutant witnessCodeLen witnessVeneersLen witnessConstLen).constStart <
      (finishVeneersAfterConstantsMutant witnessCodeLen witnessVeneersLen witnessConstLen).veneerEnd := by
  decide

end BugInjection.Mutants.M1
