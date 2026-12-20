import Spec.SecuritySpec

/-!
# M2 Witness (Mutant reverting `5ecf29854a` AArch64 `PCRel32` addend-inclusive `i32::try_from`)

Replacing `i32::try_from(i64::from(addend) + i64::from(pc_rel))` with 32-bit wrapping
addition silently wraps `(-2147483648) + (-1)` to `+2147483647` (`≠ pc_rel + addend`).
-/

namespace BugInjection.Mutants.M2

open WasmtimeCodeCert.Spec

/-- 32-bit two's-complement wrapping addition modeling `insn_word.wrapping_add(pc_rel)`. -/
def wrapI32 (x : Int) : Int :=
  let m : Int := 4294967296
  let r := ((x % m) + m) % m
  if r ≥ 2147483648 then r - m else r

def addendWrappingPatchMutant (pcRel addend : Int) : Option Int :=
  some (wrapI32 (pcRel + addend))

def witnessPcRel : Int := -2147483648
def witnessAddend : Int := -1

end BugInjection.Mutants.M2
