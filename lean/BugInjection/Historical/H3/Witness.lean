import Spec.SecuritySpec

/-!
# H3 Witness (`GHSA-jhxm-h53p-jm7w` / `CVE-2026-34971`, revert `32e92403cb`)

Masking `n = 56` by load type `I8` (`56 % 8 = 0`) instead of `ishl` type `I64`
(`56 % 64 = 56`) folds `load.i8(base + (y << 56))` into `ldrb [base, y]`,
breaking `BitVec 64` address equivalence (`base + 1 ≠ base + 2^56`).
-/

namespace BugInjection.Historical.H3

open WasmtimeCodeCert.Spec

/-- Pre-`32e92403cb` buggy ISLE guard using `loadTy` instead of `shiftTy`. -/
def regScaledGuardMutant (loadTy _shiftTy : ClifIntTy) (n : Nat) : Bool :=
  decide (loadTy.bytes = u64WrappingShl1 (shiftMaskedImm loadTy n))

def witnessLoadTy : ClifIntTy := .i8
def witnessShiftTy : ClifIntTy := .i64
def witnessN : Nat := 56
def witnessBase : BitVec 64 := BitVec.ofNat 64 0
def witnessY : BitVec 64 := BitVec.ofNat 64 1

end BugInjection.Historical.H3
