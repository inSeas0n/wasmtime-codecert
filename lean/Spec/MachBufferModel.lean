/-!
# Pillar 2 Model: `MachBuffer` Multi-ISA Label Ranges, Addends & Veneer Ordering

Models:
- `cranelift/codegen/src/isa/x64/inst/mod.rs:1720-1767` (`JmpRel32` / `PCRel32`, `GHSA-wpp4-fx5c-2pjv` / `CVE-2026-147386`, commit `5ecf29854a`),
- `cranelift/codegen/src/isa/{aarch64,s390x,pulley_shared}/inst/mod.rs` (addend-inclusive `i32::try_from`),
- `cranelift/codegen/src/machinst/buffer.rs:594,1975,2580` & `crates/cranelift/src/obj.rs:280-307` (`CodeOffset::try_from` & veneer-before-rodata ordering, `#15614` `a634bd2ce0`),
- `cranelift/codegen/src/isa/riscv64/inst/{mod,imms}.rs` (`LabelUse` bounds modeled for defensive live audit).
-/

namespace WasmtimeCodeCert.Spec

def U32_MAX : Nat := 4294967295
def I32_MIN : Int := -2147483648
def I32_MAX : Int := 2147483647

/-- `x64::LabelUse::JmpRel32.max_pos_range() = 0x7fff_ffff`. -/
def X64_JMPREL32_MAX_POS : Nat := 2147483647

/-- `x64::LabelUse::JmpRel32.max_neg_range() = 0x8000_0000 - 4 = 0x7fff_fffc` (`5ecf29854a`). -/
def X64_JMPREL32_MAX_NEG : Nat := 2147483644

/-- `x64::LabelUse::PCRel32.max_neg_range() = 0x8000_0000`. -/
def X64_PCREL32_MAX_NEG : Nat := 2147483648

/-- Signed `pc_rel = label_offset - use_offset`. -/
def pcRelDisp (useOff labelOff : Nat) : Int :=
  (labelOff : Int) - (useOff : Int)

/-- `x64` `JmpRel32` PC-end displacement (`pc_rel + addend - 4`, `x64/inst/mod.rs:1754`). -/
def x64JmpRel32Disp (useOff labelOff : Nat) (addend : Int) : Int :=
  pcRelDisp useOff labelOff + addend - 4

/-- `MachBuffer` range predicate using `(maxPos, maxNeg)` (`buffer.rs:1584-1589`). -/
def labelInRange (maxPos maxNeg useOff labelOff : Nat) : Bool :=
  let disp := pcRelDisp useOff labelOff
  decide (-(maxNeg : Int) ≤ disp ∧ disp ≤ (maxPos : Int))

/-- Deployed `x64::LabelUse::JmpRel32` range acceptance predicate. -/
def x64JmpRel32InRange (useOff labelOff : Nat) : Bool :=
  labelInRange X64_JMPREL32_MAX_POS X64_JMPREL32_MAX_NEG useOff labelOff

/-- Checked `i32::try_from(pc_rel + addend)` patch (`aarch64/inst/mod.rs:3372`,
    `s390x/inst/mod.rs:3828`, `pulley_shared/inst/mod.rs:930`). -/
def addendCheckedPatch (pcRel addend : Int) : Option Int :=
  let total := pcRel + addend
  if I32_MIN ≤ total ∧ total ≤ I32_MAX then some total else none

/-- Deployed `x64::LabelUse::JmpRel32.patch` checked displacement (`x64/inst/mod.rs:1754-1765`). -/
def x64JmpRel32Patch (useOff labelOff : Nat) (addend : Int) : Option Int :=
  let total := x64JmpRel32Disp useOff labelOff addend
  if I32_MIN ≤ total ∧ total ≤ I32_MAX then some total else none

/-- Deployed `MachBuffer::cur_offset` / `total_size` 4 GiB check (`buffer.rs:595,1976`). -/
def curOffsetChecked (dataLen : Nat) : Option Nat :=
  if dataLen ≤ U32_MAX then some dataLen else none

/-- Layout produced when finalizing a text section containing functions, pending veneers,
    and a separate `.wasmtime.constants` pool (`obj.rs:280-307`). -/
structure SectionLayout where
  veneerStart : Nat
  veneerEnd   : Nat
  constStart  : Nat
  constEnd    : Nat
  totalLen    : Nat
  deriving Repr, DecidableEq

/-- Deployed veneer-before-constants ordering (`obj.rs:285-303`, `#15614` `a634bd2ce0`):
    calls `emit_pending_veneers()` before appending constants, leaving zero veneers after constants. -/
def finishVeneersBeforeConstants (codeLen veneersLen constLen : Nat) : SectionLayout :=
  let vStart := codeLen
  let vEnd := codeLen + veneersLen
  let cStart := vEnd
  let cEnd := cStart + constLen
  { veneerStart := vStart
    veneerEnd   := vEnd
    constStart  := cStart
    constEnd    := cEnd
    totalLen    := cEnd }

/-- `riscv64::Inst::imm_min()` and `imm_max()` (`riscv64/inst/imms.rs:302-311`). -/
def RISCV64_IMM_MIN : Int := -2147485696
def RISCV64_IMM_MAX : Int := 2147481599

/-- `riscv64::LabelUse::PCRel32` bounds (`riscv64/inst/mod.rs:1747-1759`). -/
def RISCV64_PCREL32_MAX_POS : Nat := 2147481599
def RISCV64_PCREL32_MAX_NEG : Nat := 2147485696

end WasmtimeCodeCert.Spec
