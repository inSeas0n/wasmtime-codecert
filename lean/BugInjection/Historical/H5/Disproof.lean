import BugInjection.Historical.H5.NonVacuity

namespace BugInjection.Historical.H5

open WasmtimeCodeCert.Spec

theorem disproof : ¬ S8_LicmFuelNonAmplify activeLoopDepthMutant := by
  intro h
  have hnv := nonvacuous
  have hres := (h false witnessLoopDepth witnessWorkCost).2
  rw [hnv.2] at hres
  omega

end BugInjection.Historical.H5
