import BugInjection.Historical.H3.NonVacuity

namespace BugInjection.Historical.H3

open WasmtimeCodeCert.Spec

theorem disproof : ¬ S6_AArch64RegScaledEquiv regScaledGuardMutant := by
  intro h
  have hnv := nonvacuous
  have heq := h witnessLoadTy witnessShiftTy witnessN witnessBase witnessY hnv.1
  exact hnv.2 heq

end BugInjection.Historical.H3
