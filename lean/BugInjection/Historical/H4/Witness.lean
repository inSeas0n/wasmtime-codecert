import Spec.SecuritySpec

/-!
# H4 Witness (`GHSA-897f-g5gm-fmxm` / `CVE-2026-115889`, pre-v43 SSA Value bit-pack overflow)

Truncating entity indices to 28 bits (`idx % 2^28`) silently aliases `Value(2^28)`
with `Value(0)` while both return `some 0`.
-/

namespace BugInjection.Historical.H4

open WasmtimeCodeCert.Spec

def BITPACK_MOD28 : Nat := 268435456

/-- Pre-v43 narrow bit-packed entity allocator truncating indices modulo `2^28`. -/
def allocEntityMutant (idx : Nat) : Option Nat :=
  some (idx % BITPACK_MOD28)

def witnessI1 : Nat := 0
def witnessI2 : Nat := 268435456

end BugInjection.Historical.H4
