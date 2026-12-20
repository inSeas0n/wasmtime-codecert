import Spec.SpillSlotModel
import Spec.MachBufferModel
import Spec.AArch64AmodeModel
import Spec.SSAEntityModel
import Spec.FuelSpectreModel

/-!
# Tier-1 Human-Audited Security Specifications (`S1`–`S9`)

TRUST_BOUNDARY_SPEC_FILE

This file is the **sole Tier-1 formal specification surface** audited directly by humans
(targeting `<= 5.0%` of frozen repository source LOC). Every theorem in `lean/Proofs/`
proves that the deployed Cranelift sandbox model satisfies `S1`–`S9`, and every disproof
in `lean/BugInjection/` exhibits a concrete counterexample refuting one of `S1`–`S9` when
a real historical CVE or security mutant is reintroduced.
-/

namespace WasmtimeCodeCert.Spec

/-- `S1`: Every accepted spillslot count `n` keeps all live indices `< n` injective mod `2^24`
    (`GHSA-grwg-pjfq-cww7` / `CVE-2026-147383`, `abi.rs:2379`). -/
def S1_SpillSlot24BitInjective (acceptFn : Nat → Bool) : Prop :=
  ∀ n : Nat, acceptFn n = true →
    n ≤ SPILLSLOT_MAX_24 ∧
    ∀ s1 s2 : Nat, s1 < n → s2 < n → spillSlotEncode24 s1 = spillSlotEncode24 s2 → s1 = s2

/-- `S2`: Every accepted spillslot count `n` keeps all live slots disjoint from `regalloc2`'s
    top-half cyclic-move temporary range `(SPILLSLOT_MAX_24 / 2, SPILLSLOT_MAX_24]` (`M3`). -/
def S2_SpillSlotHalfSpaceDisjoint (acceptFn : Nat → Bool) : Prop :=
  ∀ n : Nat, acceptFn n = true →
    ∀ s t : Nat, s < n → SPILLSLOT_HALF_MAX < t → t ≤ SPILLSLOT_MAX_24 → s ≠ t

/-- `S3`: Every accepted `x64` `JmpRel32` `(useOff, labelOff)` yields a 4-byte PC-end
    displacement `(labelOff - useOff) - 4` strictly inside `[I32_MIN, I32_MAX]`
    (`GHSA-wpp4-fx5c-2pjv` / `CVE-2026-147386`, `x64/inst/mod.rs:1735`). -/
def S3_X64JmpRel32Sound (inRangeFn : Nat → Nat → Bool) : Prop :=
  ∀ useOff labelOff : Nat, inRangeFn useOff labelOff = true →
    I32_MIN ≤ x64JmpRel32Disp useOff labelOff 0 ∧
    x64JmpRel32Disp useOff labelOff 0 ≤ I32_MAX

/-- `S4`: Addend-inclusive relocation patching never silently wraps `i32` (`M2`, `5ecf29854a`). -/
def S4_AddendInclusiveI32Sound (patchFn : Int → Int → Option Int) : Prop :=
  ∀ pcRel addend v : Int, patchFn pcRel addend = some v →
    v = pcRel + addend ∧ I32_MIN ≤ v ∧ v ≤ I32_MAX

/-- `S5`: `MachBuffer` enforces 4 GiB `CodeOffset` non-truncation and emits all pending
    veneers strictly before the separate constants range (`M1`, `#15614`). -/
def S5_MachBufCurOffAndVeneerSound
    (curOffFn : Nat → Option Nat) (finishFn : Nat → Nat → Nat → SectionLayout) : Prop :=
  (∀ dataLen off : Nat, curOffFn dataLen = some off → off = dataLen ∧ dataLen ≤ U32_MAX) ∧
  (∀ codeLen veneersLen constLen : Nat,
    let lay := finishFn codeLen veneersLen constLen
    lay.veneerEnd ≤ lay.constStart ∧ lay.constEnd = lay.totalLen)

/-- `S6`: Whenever AArch64 ISLE folds `base + (y << n)` into `AMode.RegScaled`, the hardware
    effective address equals the IR bounds-checked address bit-for-bit in `BitVec 64`
    (`GHSA-jhxm-h53p-jm7w` / `CVE-2026-34971`, `aarch64/inst.isle:4243-4248`). -/
def S6_AArch64RegScaledEquiv (guardFn : ClifIntTy → ClifIntTy → Nat → Bool) : Prop :=
  ∀ (loadTy shiftTy : ClifIntTy) (n : Nat) (base y : BitVec 64),
    guardFn loadTy shiftTy n = true →
    hwRegScaledAddr base y loadTy = irEffectiveAddr base y shiftTy n

/-- `S7`: Checked `u32` SSA `Value` allocation is injective and never collides with
    `PackedOption::NONE` (`GHSA-897f-g5gm-fmxm` / `CVE-2026-115889`, `entity/src/lib.rs`). -/
def S7_SSAValueCheckedBijection (allocFn : Nat → Option Nat) : Prop :=
  (∀ idx h : Nat, allocFn idx = some h → h < ENTITY_U32_MAX ∧ h ≠ PACKED_OPTION_NONE) ∧
  (∀ i1 i2 h1 h2 : Nat,
    allocFn i1 = some h1 → allocFn i2 = some h2 → h1 = h2 → i1 = i2)

/-- `S8`: Under fuel metering (`enableFuel = true`), active LICM depth is `0` and
    conditionally executed loop blocks incur `0` unbilled hoisted work
    (`GHSA-pv4f-cfmc-gph7`, `egraph/elaborate.rs:258`). -/
def S8_LicmFuelNonAmplify (depthFn : Bool → Bool → Nat → Nat) : Prop :=
  ∀ (isCold : Bool) (loopDepth workCost : Nat),
    depthFn true isCold loopDepth = 0 ∧
    hoistedUnbilledWork (depthFn true isCold loopDepth) 0 workCost = 0

/-- `S9`: Bulk-memory Spectre `select_spectre_guard` guarantees that every transient
    access (even along mispredicted OOB paths) stays strictly within `[0, memBound]`
    (`GHSA-2w65-gj86-pqc2`, `func_environ.rs:4802-4813,5003-5006`). -/
def S9_BulkMemSpectreContainment (guardFn : Nat → Nat → Nat → Nat × Nat) : Prop :=
  ∀ idx len memBound : Nat,
    transientAccessEnd (guardFn idx len memBound) ≤ memBound ∧
    (bulkMemInBounds idx len memBound = false → guardFn idx len memBound = (0, 0))

end WasmtimeCodeCert.Spec
