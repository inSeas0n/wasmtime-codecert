import WasmtimeCodeCert
open WasmtimeCodeCert.Spec

-- Negative control 07: H3 load.i8 + ishl.i64 56 MUST NOT have coinciding BitVec 64 addresses.
theorem neg_07_should_fail :
    hwRegScaledAddr (BitVec.ofNat 64 0) (BitVec.ofNat 64 1) .i8 =
      irEffectiveAddr (BitVec.ofNat 64 0) (BitVec.ofNat 64 1) .i64 56 := by
  decide
