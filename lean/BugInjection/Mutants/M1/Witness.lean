import Spec.SecuritySpec

/-!
# M1 Witness (Mutant reverting `5ecf29854a` `cur_offset` guard + `#15614` `emit_pending_veneers`)

Truncating `dataLen` modulo `2^32` wraps `4,294,967,296` to `0`, and omitting
`emit_pending_veneers` emits veneers AFTER the constants pool (`veneerEnd > constStart`).
-/

namespace BugInjection.Mutants.M1

open WasmtimeCodeCert.Spec

/-- Truncating `data.len() as u32` `cur_offset` mutant. -/
def curOffsetMutant (dataLen : Nat) : Option Nat :=
  some (dataLen % (U32_MAX + 1))

/-- Post-constants veneer emission mutant (skipping `emit_pending_veneers`). -/
def finishVeneersAfterConstantsMutant (codeLen veneersLen constLen : Nat) : SectionLayout :=
  let cStart := codeLen
  let cEnd := cStart + constLen
  let vStart := cEnd
  let vEnd := vStart + veneersLen
  { veneerStart := vStart
    veneerEnd   := vEnd
    constStart  := cStart
    constEnd    := cEnd
    totalLen    := vEnd }

def witnessDataLen : Nat := 4294967296
def witnessCodeLen : Nat := 4
def witnessVeneersLen : Nat := 20
def witnessConstLen : Nat := 8

end BugInjection.Mutants.M1
