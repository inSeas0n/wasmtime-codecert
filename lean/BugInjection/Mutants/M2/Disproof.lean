import BugInjection.Mutants.M2.NonVacuity

namespace BugInjection.Mutants.M2

open WasmtimeCodeCert.Spec

theorem disproof : ¬ S4_AddendInclusiveI32Sound addendWrappingPatchMutant := by
  intro h
  have hnv := nonvacuous
  have hres := (h witnessPcRel witnessAddend 2147483647 hnv.1).1
  exact hnv.2 hres

end BugInjection.Mutants.M2
