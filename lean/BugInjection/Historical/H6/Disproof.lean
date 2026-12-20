import BugInjection.Historical.H6.NonVacuity

namespace BugInjection.Historical.H6

open WasmtimeCodeCert.Spec

theorem disproof : ¬ S9_BulkMemSpectreContainment spectreGuardBulkMemMutant := by
  intro h
  have hnv := nonvacuous
  have hres := (h witnessIdx witnessLen witnessBound).1
  omega

end BugInjection.Historical.H6
