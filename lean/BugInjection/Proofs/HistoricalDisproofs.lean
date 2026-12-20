import BugInjection.Historical.H1.Disproof
import BugInjection.Historical.H2.Disproof
import BugInjection.Historical.H3.Disproof
import BugInjection.Historical.H4.Disproof
import BugInjection.Historical.H5.Disproof
import BugInjection.Historical.H6.Disproof

namespace BugInjection.Proofs

open WasmtimeCodeCert.Spec

/-- Conjunction of all 6 machine-checked Historical CVE disproofs (`H1`–`H6`). -/
theorem all_historical_disproofs :
    ¬ S1_SpillSlot24BitInjective BugInjection.Historical.H1.checkSpillSlotsMutant ∧
    ¬ S3_X64JmpRel32Sound BugInjection.Historical.H2.x64JmpRel32InRangeMutant ∧
    ¬ S6_AArch64RegScaledEquiv BugInjection.Historical.H3.regScaledGuardMutant ∧
    ¬ S7_SSAValueCheckedBijection BugInjection.Historical.H4.allocEntityMutant ∧
    ¬ S8_LicmFuelNonAmplify BugInjection.Historical.H5.activeLoopDepthMutant ∧
    ¬ S9_BulkMemSpectreContainment BugInjection.Historical.H6.spectreGuardBulkMemMutant :=
  ⟨BugInjection.Historical.H1.disproof,
   BugInjection.Historical.H2.disproof,
   BugInjection.Historical.H3.disproof,
   BugInjection.Historical.H4.disproof,
   BugInjection.Historical.H5.disproof,
   BugInjection.Historical.H6.disproof⟩

end BugInjection.Proofs
