/-!
# Pillar 4 Model: Cranelift SSA `Value` Checked `u32` Entity Bijection

Models `cranelift/entity/src/lib.rs:118-188` (`entity_impl!`),
`cranelift/entity/src/packed_option.rs:17-124` (`PackedOption<T>`), and
`cranelift/codegen/src/ir/entities.rs:66-81` (`Value::with_number`), fixing
`GHSA-897f-g5gm-fmxm` / `CVE-2026-115889` (Wasmtime `v43`).
-/

namespace WasmtimeCodeCert.Spec

/-- `u32::MAX = 4,294,967,295`, reserved exclusively for `PackedOption::NONE`. -/
def ENTITY_U32_MAX : Nat := 4294967295
def PACKED_OPTION_NONE : Nat := ENTITY_U32_MAX

/-- Parser upper limit in `Value::with_number` (`entities.rs:75`, `u32::MAX / 2 = 2,147,483,647`). -/
def VALUE_PARSER_MAX : Nat := ENTITY_U32_MAX / 2

/-- Checked `u32` entity allocation (`EntityRef::new` / `Value::from_u32`, `entity/src/lib.rs:124,151`):
    accepts `idx` strictly below `u32::MAX` without bitfield truncation. -/
def allocEntityChecked (idx : Nat) : Option Nat :=
  if idx < ENTITY_U32_MAX then some idx else none

/-- Deployed parser constructor `Value::with_number(n)` (`entities.rs:74-80`). -/
def allocValueParser (n : Nat) : Option Nat :=
  if n < VALUE_PARSER_MAX then some n else none

/-- `PackedOption<Value>` encoding (`packed_option.rs:47-64,94-118`). -/
def packOption (o : Option Nat) : Nat :=
  match o with
  | none   => PACKED_OPTION_NONE
  | some h => h

/-- `PackedOption<Value>::expand` (`packed_option.rs:62-64`). -/
def expandOption (raw : Nat) : Option Nat :=
  if raw == PACKED_OPTION_NONE then none else some raw

end WasmtimeCodeCert.Spec
