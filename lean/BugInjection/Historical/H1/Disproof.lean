import BugInjection.Historical.H1.NonVacuity

namespace BugInjection.Historical.H1

open WasmtimeCodeCert.Spec

theorem disproof : ¬ S1_SpillSlot24BitInjective checkSpillSlotsMutant := by
  intro h
  have hnv := nonvacuous
  have hres := (h witnessCount hnv.1).2 witnessS1 witnessS2 hnv.2.1 hnv.2.2.1 hnv.2.2.2.2
  exact hnv.2.2.2.1 hres

end BugInjection.Historical.H1
