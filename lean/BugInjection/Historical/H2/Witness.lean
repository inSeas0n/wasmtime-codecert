import Spec.SecuritySpec

/-!
# H2 Witness (`GHSA-wpp4-fx5c-2pjv` / `CVE-2026-147386`, revert `5ecf29854a`)

Setting `JmpRel32.max_neg_range = 0x8000_0000` (ignoring the 4-byte PC-end subtraction)
accepts `(use_offset = 2147483645, label_offset = 0)`, producing displacement `-2147483649 < I32_MIN`.
-/

namespace BugInjection.Historical.H2

open WasmtimeCodeCert.Spec

/-- Pre-`5ecf29854a` `x64` `JmpRel32` range check using `0x8000_0000` instead of `0x8000_0000 - 4`. -/
def x64JmpRel32InRangeMutant (useOff labelOff : Nat) : Bool :=
  labelInRange X64_JMPREL32_MAX_POS X64_PCREL32_MAX_NEG useOff labelOff

def witnessUseOff : Nat := 2147483645
def witnessLabelOff : Nat := 0

end BugInjection.Historical.H2
