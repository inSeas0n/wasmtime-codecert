import WasmtimeCodeCert
open WasmtimeCodeCert.Spec

-- Negative control 06: 4 GiB data_len = 2^32 MUST NOT yield some curOffset.
theorem neg_06_should_fail : curOffsetChecked 4294967296 = some 0 := by
  decide
