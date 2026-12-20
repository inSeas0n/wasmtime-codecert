import WasmtimeCodeCert

/-!
# Executable Lean-to-Rust Golden-Vector JSON Emitter (`lean/EmitGoldenVectors.lean`)

Runs under `lake env lean --run EmitGoldenVectors.lean` (from `lean/`) to emit
deterministic `../artifacts/golden_vectors.json` directly from the formally verified
Pure-`Init` Lean 4.37.0 models across all 5 Cranelift sandbox pillars.
The `#![forbid(unsafe_code)]` Rust harness (`harness/tests/golden_vectors_parity.rs`)
replays every emitted vector against live pinned `cranelift-codegen` + `cranelift-entity`.
-/

namespace WasmtimeCodeCert.GoldenVectors

open WasmtimeCodeCert.Spec

private def jsonBool (b : Bool) : String := if b then "true" else "false"

private def jsonOptNat : Option Nat → String
  | none => "null"
  | some v => toString v

private def jsonOptInt : Option Int → String
  | none => "null"
  | some v => toString v

private def tyName : ClifIntTy → String
  | .i8  => "I8"
  | .i16 => "I16"
  | .i32 => "I32"
  | .i64 => "I64"

private def renderSpillSlotVectors : String :=
  let cases : List (Nat × Nat × Nat × Nat) := [
    (0, 8, 0, 16),
    (1, 8, 0, 16),
    (16, 8, 32, 16),
    (1024, 8, 64, 16),
    (8388607, 8, 0, 16),
    (8388608, 8, 0, 16),
    (16777215, 8, 0, 16),
    (16777216, 8, 0, 16)
  ]
  let rows := cases.map fun (n, wb, ss, al) =>
    let ok := checkSpillSlots n
    let enc := spillSlotEncode24 n
    let tot := computeTotalStackSize n wb ss al
    "    {\"spillslots\": " ++ toString n ++
    ", \"word_bytes\": " ++ toString wb ++
    ", \"stackslots_size\": " ++ toString ss ++
    ", \"stack_align\": " ++ toString al ++
    ", \"accepted\": " ++ jsonBool ok ++
    ", \"encode24\": " ++ toString enc ++
    ", \"total_stacksize\": " ++ jsonOptNat tot ++ "}"
  "[\n" ++ String.intercalate ",\n" rows ++ "\n  ]"

private def renderMachBufferVectors : String :=
  let jmpCases : List (Nat × Nat × Int) := [
    (0, 0, 0),
    (4, 100, 0),
    (100, 4, 0),
    (0, 2147483647, 0),
    (2147483644, 0, 0),
    (2147483645, 0, 0),
    (2147483648, 0, 0),
    (2, 0, -2147483643)
  ]
  let jmpRows := jmpCases.map fun (u, l, addend) =>
    let inR := x64JmpRel32InRange u l
    let patched := x64JmpRel32Patch u l addend
    "    {\"use_offset\": " ++ toString u ++
    ", \"label_offset\": " ++ toString l ++
    ", \"addend\": " ++ toString addend ++
    ", \"in_range\": " ++ jsonBool inR ++
    ", \"patched_i32\": " ++ jsonOptInt patched ++ "}"
  let addCases : List (Int × Int) := [
    (0, 0),
    (-20, 0),
    (-20, -2147483628),
    (-20, -2147483638),
    (-2147483648, 0),
    (-2147483648, -1),
    (2147483647, 1)
  ]
  let addRows := addCases.map fun (p, a) =>
    "    {\"pc_rel\": " ++ toString p ++
    ", \"addend\": " ++ toString a ++
    ", \"patched_i32\": " ++ jsonOptInt (addendCheckedPatch p a) ++ "}"
  let curCases : List Nat := [0, 64, 4294967295, 4294967296]
  let curRows := curCases.map fun dl =>
    "    {\"data_len\": " ++ toString dl ++
    ", \"cur_offset\": " ++ jsonOptNat (curOffsetChecked dl) ++ "}"
  let venCases : List (Nat × Nat × Nat) := [(8, 20, 4), (128, 40, 16), (64, 0, 32)]
  let venRows := venCases.map fun (c, v, k) =>
    let lay := finishVeneersBeforeConstants c v k
    "    {\"code_len\": " ++ toString c ++
    ", \"veneers_len\": " ++ toString v ++
    ", \"const_len\": " ++ toString k ++
    ", \"veneer_end\": " ++ toString lay.veneerEnd ++
    ", \"const_start\": " ++ toString lay.constStart ++
    ", \"const_end\": " ++ toString lay.constEnd ++
    ", \"total_len\": " ++ toString lay.totalLen ++ "}"
  "{\n" ++
  "    \"x64_jmprel32\": [\n" ++ String.intercalate ",\n" jmpRows ++ "\n    ],\n" ++
  "    \"addend_checked\": [\n" ++ String.intercalate ",\n" addRows ++ "\n    ],\n" ++
  "    \"cur_offset\": [\n" ++ String.intercalate ",\n" curRows ++ "\n    ],\n" ++
  "    \"veneer_order\": [\n" ++ String.intercalate ",\n" venRows ++ "\n    ]\n" ++
  "  }"

private def renderAArch64AmodeVectors : String :=
  let cases : List (ClifIntTy × ClifIntTy × Nat × Nat × Nat) := [
    (.i8,  .i64, 0,  4096, 7),
    (.i8,  .i64, 56, 4096, 1),
    (.i16, .i64, 1,  4096, 5),
    (.i16, .i64, 17, 4096, 3),
    (.i32, .i64, 2,  4096, 9),
    (.i32, .i64, 34, 4096, 2),
    (.i64, .i64, 3,  4096, 11),
    (.i64, .i32, 35, 4096, 4)
  ]
  let rows := cases.map fun (lt, st, n, b, y) =>
    let g := regScaledGuard lt st n
    let sm := shiftMaskedImm st n
    let irA := (irEffectiveAddr (BitVec.ofNat 64 b) (BitVec.ofNat 64 y) st n).toNat
    let hwA := (hwRegScaledAddr (BitVec.ofNat 64 b) (BitVec.ofNat 64 y) lt).toNat
    "    {\"load_ty\": \"" ++ tyName lt ++ "\"" ++
    ", \"shift_ty\": \"" ++ tyName st ++ "\"" ++
    ", \"shift_imm\": " ++ toString n ++
    ", \"base\": " ++ toString b ++
    ", \"index\": " ++ toString y ++
    ", \"masked_imm\": " ++ toString sm ++
    ", \"fold_allowed\": " ++ jsonBool g ++
    ", \"ir_addr\": " ++ toString irA ++
    ", \"hw_regscaled_addr\": " ++ toString hwA ++ "}"
  "[\n" ++ String.intercalate ",\n" rows ++ "\n  ]"

private def renderSSAEntityVectors : String :=
  let cases : List Nat := [0, 1, 255, 268435456, 2147483646, 2147483647, 4294967294, 4294967295]
  let rows := cases.map fun idx =>
    let alloc := allocEntityChecked idx
    let parser := allocValueParser idx
    let packed := packOption alloc
    let exp := expandOption packed
    "    {\"idx\": " ++ toString idx ++
    ", \"entity_alloc\": " ++ jsonOptNat alloc ++
    ", \"value_with_number\": " ++ jsonOptNat parser ++
    ", \"packed_raw\": " ++ toString packed ++
    ", \"expanded\": " ++ jsonOptNat exp ++ "}"
  "[\n" ++ String.intercalate ",\n" rows ++ "\n  ]"

private def renderFuelSpectreVectors : String :=
  let licmCases : List (Bool × Bool × Nat × Nat) := [
    (true,  false, 1, 10),
    (true,  false, 3, 25),
    (true,  true,  2, 5),
    (false, false, 2, 10),
    (false, true,  2, 10)
  ]
  let licmRows := licmCases.map fun (fuel, cold, d, cost) =>
    let ad := activeLoopDepth fuel cold d
    let uw := hoistedUnbilledWork ad 0 cost
    "    {\"enable_fuel\": " ++ jsonBool fuel ++
    ", \"is_cold\": " ++ jsonBool cold ++
    ", \"loop_depth\": " ++ toString d ++
    ", \"work_cost\": " ++ toString cost ++
    ", \"active_loop_depth\": " ++ toString ad ++
    ", \"unbilled_work\": " ++ toString uw ++ "}"
  let specCases : List (Nat × Nat × Nat) := [
    (0, 16, 64),
    (48, 16, 64),
    (49, 16, 64),
    (1, 1, 1),
    (100, 0, 64),
    (64, 0, 64)
  ]
  let specRows := specCases.map fun (i, l, b) =>
    let ib := bulkMemInBounds i l b
    let (gi, gl) := spectreGuardBulkMem i l b
    let te := transientAccessEnd (gi, gl)
    "    {\"idx\": " ++ toString i ++
    ", \"len\": " ++ toString l ++
    ", \"mem_bound\": " ++ toString b ++
    ", \"in_bounds\": " ++ jsonBool ib ++
    ", \"guarded_idx\": " ++ toString gi ++
    ", \"guarded_len\": " ++ toString gl ++
    ", \"transient_end\": " ++ toString te ++ "}"
  "{\n" ++
  "    \"licm_fuel\": [\n" ++ String.intercalate ",\n" licmRows ++ "\n    ],\n" ++
  "    \"bulkmem_spectre\": [\n" ++ String.intercalate ",\n" specRows ++ "\n    ]\n" ++
  "  }"

def renderGoldenVectorsJson : String :=
  "{\n" ++
  "  \"schema_version\": \"wasmtime-codecert-golden-vectors-v1\",\n" ++
  "  \"lean_toolchain\": \"leanprover/lean4:v4.37.0\",\n" ++
  "  \"upstream_commit\": \"150776ea0b44aca413f97aa259968c9c7da83649\",\n" ++
  "  \"pillar1_spillslots\": " ++ renderSpillSlotVectors ++ ",\n" ++
  "  \"pillar2_machbuffer\": " ++ renderMachBufferVectors ++ ",\n" ++
  "  \"pillar3_aarch64_amode\": " ++ renderAArch64AmodeVectors ++ ",\n" ++
  "  \"pillar4_ssa_entity\": " ++ renderSSAEntityVectors ++ ",\n" ++
  "  \"pillar5_fuel_spectre\": " ++ renderFuelSpectreVectors ++ "\n" ++
  "}\n"

end WasmtimeCodeCert.GoldenVectors

def main : IO Unit := do
  let outPath : System.FilePath := "../artifacts/golden_vectors.json"
  IO.FS.writeFile outPath WasmtimeCodeCert.GoldenVectors.renderGoldenVectorsJson
  IO.println s!"Wrote {outPath}"
