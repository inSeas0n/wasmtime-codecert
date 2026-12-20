import Spec.SecuritySpec

/-!
# M3 Witness (Mutant raising `abi.rs:2379` cap from `SpillSlot::MAX / 2` to `SpillSlot::MAX`)

Allowing `spillslots ≤ SPILLSLOT_MAX_24` preserves 24-bit injectivity (`S1`), yet
violates `S2_SpillSlotHalfSpaceDisjoint` because live slot `8,388,608` collides with
`regalloc2`'s cyclic-move temporary space `(8,388,607, 16,777,215]`.
-/

namespace BugInjection.Mutants.M3

open WasmtimeCodeCert.Spec

/-- Weakened spillslot cap omitting `/ 2`. -/
def checkSpillSlotsFullCapMutant (n : Nat) : Bool :=
  decide (n ≤ SPILLSLOT_MAX_24)

def witnessCount : Nat := 8388609
def witnessSlot : Nat := 8388608

end BugInjection.Mutants.M3
