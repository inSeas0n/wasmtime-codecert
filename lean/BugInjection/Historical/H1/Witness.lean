import Spec.SecuritySpec

/-!
# H1 Witness (`GHSA-grwg-pjfq-cww7` / `CVE-2026-147383`, revert `5463b7087e`)

Omitting `if spillslots > SpillSlot::MAX / 2` in `abi.rs:2379` allows `n = 2^24 + 1`
live spillslots, causing `s1 = 0` and `s2 = 2^24` to alias identically in 24-bit encoding.
-/

namespace BugInjection.Historical.H1

open WasmtimeCodeCert.Spec

/-- Unchecked spillslot acceptor modeling removal of `abi.rs:2379-2381`. -/
def checkSpillSlotsMutant (_n : Nat) : Bool := true

def witnessCount : Nat := 16777217
def witnessS1 : Nat := 0
def witnessS2 : Nat := 16777216

end BugInjection.Historical.H1
