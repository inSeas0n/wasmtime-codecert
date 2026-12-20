import Spec.SecuritySpec

/-!
# Pillar 3 Proofs: AArch64 ISLE `RegScaled` `shift_masked_imm` Address Equivalence

Proves bit-for-bit `BitVec 64` coincidence between the IR bounds-checked address
`base + (y <<< shiftMaskedImm shiftTy n)` and the lowered hardware `AMode.RegScaled`
address `base + y * tyBytes(loadTy)` whenever `regScaledGuard loadTy shiftTy n = true`.
-/

namespace WasmtimeCodeCert.Proofs

open WasmtimeCodeCert.Spec

theorem shiftMaskedImm_lt_64 (shiftTy : ClifIntTy) (n : Nat) :
    shiftMaskedImm shiftTy n < 64 := by
  unfold shiftMaskedImm
  cases shiftTy with
  | i8  => have := Nat.mod_lt n (by omega : 0 < 8);  simp [ClifIntTy.bits] at *; omega
  | i16 => have := Nat.mod_lt n (by omega : 0 < 16); simp [ClifIntTy.bits] at *; omega
  | i32 => have := Nat.mod_lt n (by omega : 0 < 32); simp [ClifIntTy.bits] at *; omega
  | i64 => exact Nat.mod_lt n (by omega : 0 < 64)

theorem two_pow_lt_two_pow_64 {s : Nat} (hs : s < 64) : 2 ^ s < 2 ^ 64 :=
  Nat.pow_lt_pow_right (by omega) hs

theorem u64WrappingShl1_eq_pow {s : Nat} (hs : s < 64) :
    u64WrappingShl1 s = 2 ^ s := by
  unfold u64WrappingShl1
  rw [Nat.mod_eq_of_lt hs, Nat.shiftLeft_eq, Nat.one_mul]
  exact Nat.mod_eq_of_lt (two_pow_lt_two_pow_64 hs)

theorem loadTy_bytes_lt_two_pow_64 (loadTy : ClifIntTy) :
    loadTy.bytes < 2 ^ 64 := by
  cases loadTy <;> decide

theorem bitvec64_shiftLeft_eq_mul_pow (y : BitVec 64) (s : Nat) (hs : s < 64) :
    y <<< s = y * BitVec.ofNat 64 (2 ^ s) := by
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_shiftLeft, BitVec.toNat_mul, BitVec.toNat_ofNat]
  rw [Nat.shiftLeft_eq, Nat.mod_eq_of_lt (two_pow_lt_two_pow_64 hs)]

theorem aarch64_regscaled_addr_equiv : S6_AArch64RegScaledEquiv regScaledGuard := by
  intro loadTy shiftTy n base y hguard
  unfold regScaledGuard at hguard
  have heq : loadTy.bytes = u64WrappingShl1 (shiftMaskedImm shiftTy n) :=
    of_decide_eq_true hguard
  have hs : shiftMaskedImm shiftTy n < 64 := shiftMaskedImm_lt_64 shiftTy n
  rw [u64WrappingShl1_eq_pow hs] at heq
  unfold hwRegScaledAddr irEffectiveAddr
  rw [heq, bitvec64_shiftLeft_eq_mul_pow y (shiftMaskedImm shiftTy n) hs]

theorem aarch64_load_i8_ishl_i64_56_rejected :
    regScaledGuard .i8 .i64 56 = false ∧
    shiftMaskedImm .i64 56 = 56 ∧
    shiftMaskedImm .i8 56 = 0 := by
  decide

end WasmtimeCodeCert.Proofs
