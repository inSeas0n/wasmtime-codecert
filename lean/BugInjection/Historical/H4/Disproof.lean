import BugInjection.Historical.H4.NonVacuity

namespace BugInjection.Historical.H4

open WasmtimeCodeCert.Spec

theorem disproof : ¬ S7_SSAValueCheckedBijection allocEntityMutant := by
  intro h
  have hnv := nonvacuous
  have heq := h.2 witnessI1 witnessI2 0 0 hnv.1 hnv.2.1 rfl
  exact hnv.2.2 heq

end BugInjection.Historical.H4
