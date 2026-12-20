/-!
# Pillar 1 Model: Cranelift SpillSlot 24-Bit Packing & RA2 Half-Space (`abi.rs`)

Models `cranelift/codegen/src/machinst/abi.rs:2364-2390` (pinned at Wasmtime
`150776ea0b44aca413f97aa259968c9c7da83649`), encoding `regalloc2::SpillSlot::MAX = 2^24 - 1`
and the `spillslots > SpillSlot::MAX / 2` guard introduced in commit `5463b7087e`
(`GHSA-grwg-pjfq-cww7` / `CVE-2026-147383`).
-/

namespace WasmtimeCodeCert.Spec

/-- `regalloc2::SpillSlot::MAX = (1 << 24) - 1 = 16,777,215`. -/
def SPILLSLOT_MOD24 : Nat := 16777216
def SPILLSLOT_MAX_24 : Nat := 16777215

/-- `SpillSlot::MAX / 2 = 8,388,607`: upper bound for live spillslots so that
    `(SPILLSLOT_MAX_24 / 2, SPILLSLOT_MAX_24]` remains reserved for `regalloc2`
    cyclic-move resolution temporaries (`abi.rs:2376-2379`). -/
def SPILLSLOT_HALF_MAX : Nat := SPILLSLOT_MAX_24 / 2

/-- `u32::MAX = 4,294,967,295`. -/
def ABI_U32_MAX : Nat := 4294967295

/-- 24-bit raw index encoding used by `regalloc2::SpillSlot` / `machinst/reg.rs`. -/
def spillSlotEncode24 (s : Nat) : Nat :=
  s % SPILLSLOT_MOD24

/-- Deployed upstream spillslot count guard (`abi.rs:2379-2381`).
    Returns `true` iff `spillslots ≤ SpillSlot::MAX / 2`. -/
def checkSpillSlots (spillslots : Nat) : Bool :=
  decide (spillslots ≤ SPILLSLOT_HALF_MAX)

/-- Checked stack-frame alignment rounding (`abi.rs:2384-2390`, `checked_round_up`).
    Returns `some alignedSize` iff all intermediate arithmetic stays within `u32::MAX`. -/
def computeTotalStackSize (spillslots wordBytes stackslotsSize stackAlign : Nat) : Option Nat :=
  if !checkSpillSlots spillslots then
    none
  else if stackAlign == 0 then
    none
  else if spillslots > ABI_U32_MAX then
    none
  else
    let spillBytes := spillslots * wordBytes
    if spillBytes > ABI_U32_MAX then
      none
    else
      let rawSize := stackslotsSize + spillBytes
      if rawSize > ABI_U32_MAX then
        none
      else
        let mask := stackAlign - 1
        let padded := rawSize + mask
        if padded > ABI_U32_MAX then
          none
        else
          let aligned := (padded / stackAlign) * stackAlign
          if aligned > ABI_U32_MAX then none else some aligned

end WasmtimeCodeCert.Spec
