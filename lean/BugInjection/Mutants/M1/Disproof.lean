import BugInjection.Mutants.M1.NonVacuity

namespace BugInjection.Mutants.M1

open WasmtimeCodeCert.Spec

theorem disproof :
    ¬ S5_MachBufCurOffAndVeneerSound curOffsetMutant finishVeneersAfterConstantsMutant := by
  intro h
  have hnv := nonvacuous
  have hcur := (h.1 witnessDataLen 0 hnv.1).2
  omega

end BugInjection.Mutants.M1
