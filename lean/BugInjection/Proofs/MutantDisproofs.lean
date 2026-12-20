import BugInjection.Mutants.M1.Disproof
import BugInjection.Mutants.M2.Disproof
import BugInjection.Mutants.M3.Disproof

namespace BugInjection.Proofs

open WasmtimeCodeCert.Spec

/-- Conjunction of all 3 machine-checked security-mutant disproofs (`M1`–`M3`). -/
theorem all_mutant_disproofs :
    ¬ S5_MachBufCurOffAndVeneerSound
        BugInjection.Mutants.M1.curOffsetMutant
        BugInjection.Mutants.M1.finishVeneersAfterConstantsMutant ∧
    ¬ S4_AddendInclusiveI32Sound BugInjection.Mutants.M2.addendWrappingPatchMutant ∧
    ¬ S2_SpillSlotHalfSpaceDisjoint BugInjection.Mutants.M3.checkSpillSlotsFullCapMutant :=
  ⟨BugInjection.Mutants.M1.disproof,
   BugInjection.Mutants.M2.disproof,
   BugInjection.Mutants.M3.disproof⟩

end BugInjection.Proofs
