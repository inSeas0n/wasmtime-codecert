/-!
# Pillar 3 Model: AArch64 ISLE `RegScaled` `shift_masked_imm` Address Equivalence

Models `cranelift/codegen/src/isa/aarch64/inst.isle:4243-4248` and
`cranelift/codegen/src/isa/aarch64/lower/isle.rs:887-889` (commit `32e92403cb`,
`GHSA-jhxm-h53p-jm7w` / `CVE-2026-34971`).
-/

namespace WasmtimeCodeCert.Spec

/-- Scalar integer CLIF types relevant to AArch64 loads and `ishl` index shifts. -/
inductive ClifIntTy where
  | i8
  | i16
  | i32
  | i64
  deriving Repr, DecidableEq

/-- Bit width `ty.lane_bits()` (`8, 16, 32, 64`). -/
def ClifIntTy.bits : ClifIntTy → Nat
  | .i8  => 8
  | .i16 => 16
  | .i32 => 32
  | .i64 => 64

/-- Byte width `ty_bytes(ty)` (`1, 2, 4, 8`). -/
def ClifIntTy.bytes : ClifIntTy → Nat
  | .i8  => 1
  | .i16 => 2
  | .i32 => 4
  | .i64 => 8

/-- `shift_masked_imm(ty, n) = (n as u8) & ((ty.lane_bits() - 1) as u8)`
    (`aarch64/lower/isle.rs:887-889`), equal to `n % ty.bits` for power-of-two `bits ∈ {8,16,32,64}`. -/
def shiftMaskedImm (ty : ClifIntTy) (n : Nat) : Nat :=
  n % ty.bits

/-- `u64_wrapping_shl(1, s) = 1 <<< (s % 64)` (`aarch64/inst.isle:4244,4247`). -/
def u64WrappingShl1 (s : Nat) : Nat :=
  (1 <<< (s % 64)) % (2 ^ 64)

/-- Deployed AArch64 ISLE `amode_no_more_iconst` rules 6–7 guard (`inst.isle:4244,4247`):
    masks `n` using the **`ishl` operand type `shiftTy`** (not the load type `loadTy`). -/
def regScaledGuard (loadTy shiftTy : ClifIntTy) (n : Nat) : Bool :=
  decide (loadTy.bytes = u64WrappingShl1 (shiftMaskedImm shiftTy n))

/-- Exact 64-bit IR bounds-checked effective address `base + (y <<< shiftMaskedImm shiftTy n)`. -/
def irEffectiveAddr (base y : BitVec 64) (shiftTy : ClifIntTy) (n : Nat) : BitVec 64 :=
  base + (y <<< shiftMaskedImm shiftTy n)

/-- Hardware AArch64 `AMode.RegScaled` effective address `base + y * ty_bytes(loadTy)`. -/
def hwRegScaledAddr (base y : BitVec 64) (loadTy : ClifIntTy) : BitVec 64 :=
  base + y * BitVec.ofNat 64 loadTy.bytes

end WasmtimeCodeCert.Spec
