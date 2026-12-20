import WasmtimeCodeCert
open WasmtimeCodeCert.Spec

-- Negative control 02: M3 SpillSlot::MAX (without / 2) MUST NOT satisfy S2.
theorem neg_02_should_fail :
    S2_SpillSlotHalfSpaceDisjoint BugInjection.Mutants.M3.checkSpillSlotsFullCapMutant := by
  intro n hn s t hs ht hle
  have : n ≤ SPILLSLOT_HALF_MAX := by omega
  omega
