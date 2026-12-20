import Spec.SecuritySpec

/-!
# H6 Witness (`GHSA-2w65-gj86-pqc2`, revert `6a523e52ec`)

Omitting `select_spectre_guard` on bulk-memory `addr` and `len` leaves out-of-bounds
operands `(idx = 1, len = 1)` unmasked along mispredicted trap paths (`memBound = 1`).
-/

namespace BugInjection.Historical.H6

open WasmtimeCodeCert.Spec

/-- Pre-`6a523e52ec` unguarded bulk-memory operands along speculative execution paths. -/
def spectreGuardBulkMemMutant (idx len _memBound : Nat) : Nat × Nat :=
  (idx, len)

def witnessIdx : Nat := 1
def witnessLen : Nat := 1
def witnessBound : Nat := 1

end BugInjection.Historical.H6
