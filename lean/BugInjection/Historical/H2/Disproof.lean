import BugInjection.Historical.H2.NonVacuity

namespace BugInjection.Historical.H2

open WasmtimeCodeCert.Spec

theorem disproof : ¬ S3_X64JmpRel32Sound x64JmpRel32InRangeMutant := by
  intro h
  have hnv := nonvacuous
  have hres := (h witnessUseOff witnessLabelOff hnv.1).1
  omega

end BugInjection.Historical.H2
