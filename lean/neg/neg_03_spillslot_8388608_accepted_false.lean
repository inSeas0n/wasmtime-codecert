import WasmtimeCodeCert
open WasmtimeCodeCert.Spec

-- Negative control 03: Exact off-by-one boundary 8,388,608 is rejected, not accepted.
theorem neg_03_should_fail : checkSpillSlots 8388608 = true := by
  decide
