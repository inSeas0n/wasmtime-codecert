import BugInjection.Mutants.M3.NonVacuity

namespace BugInjection.Mutants.M3

open WasmtimeCodeCert.Spec

theorem disproof : ¬ S2_SpillSlotHalfSpaceDisjoint checkSpillSlotsFullCapMutant := by
  intro h
  have hnv := nonvacuous
  have hne := h witnessCount hnv.1 witnessSlot witnessSlot hnv.2.1 hnv.2.2.1 hnv.2.2.2
  exact hne rfl

end BugInjection.Mutants.M3
