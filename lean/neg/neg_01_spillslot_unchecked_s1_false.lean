import WasmtimeCodeCert
open WasmtimeCodeCert.Spec

-- Negative control 01: H1 unchecked spillslot acceptor MUST NOT satisfy S1.
theorem neg_01_should_fail :
    S1_SpillSlot24BitInjective BugInjection.Historical.H1.checkSpillSlotsMutant := by
  intro n _
  exact ⟨by decide, by decide⟩
