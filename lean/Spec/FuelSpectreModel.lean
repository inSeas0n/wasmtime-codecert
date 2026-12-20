/-!
# Pillar 5 Model: Fuel-Gated LICM Non-Amplification & Bulk-Memory Spectre Guard

Models:
- `cranelift/codegen/src/egraph/elaborate.rs:255-263` & `cranelift/codegen/src/context.rs:418`
  (`GHSA-pv4f-cfmc-gph7`, commit `df2f54e27a`: disabling LICM when fuel metering is enabled),
- `crates/cranelift/src/func_environ.rs:4802-4813,4903-5008`
  (`GHSA-2w65-gj86-pqc2`, commit `6a523e52ec`: `select_spectre_guard` on bulk-memory `addr` and `len`).
-/

namespace WasmtimeCodeCert.Spec

/-- Effective `enable_licm` flag passed into Cranelift when Wasmtime fuel consumption is active
    (`GHSA-pv4f-cfmc-gph7`, `df2f54e27a`). -/
def effectiveEnableLicm (enableFuel : Bool) : Bool :=
  !enableFuel

/-- Deployed `Elaborator::start_block` active loop depth calculation (`elaborate.rs:258-262`). -/
def activeLoopDepth (enableFuel isCold : Bool) (loopDepth : Nat) : Nat :=
  if !effectiveEnableLicm enableFuel || isCold then 0 else loopDepth

/-- Unbilled speculative work hoisted into a loop preheader for a conditionally executed block
    (`condRuns = 0` means the guarded block never executes dynamically, yet hoisted instructions
    with `depth > 0` execute `workCost` unbilled units in the preheader). -/
def hoistedUnbilledWork (depth condRuns workCost : Nat) : Nat :=
  if depth > 0 && condRuns == 0 then workCost else 0

/-- Architectural bounds check `idx + len ≤ memBound` (`func_environ.rs:4883-4909`). -/
def bulkMemInBounds (idx len memBound : Nat) : Bool :=
  decide (idx + len ≤ memBound)

/-- Cranelift `select_spectre_guard(oob, zero, val)` squash semantics (`func_environ.rs:4810,5005`). -/
def selectSpectreGuard (oob : Bool) (whenOob whenOk : Nat) : Nat :=
  if oob then whenOob else whenOk

/-- Deployed bulk-memory Spectre hardening (`func_environ.rs:4802-4813,5002-5007`):
    under explicit bounds checks, mispredicted OOB paths (`oob = true`) squash BOTH
    the base offset `idx` and copy length `len` to `0` via non-speculative `csel`/`cmov`. -/
def spectreGuardBulkMem (idx len memBound : Nat) : Nat × Nat :=
  let oob := !bulkMemInBounds idx len memBound
  let gIdx := selectSpectreGuard oob 0 idx
  let gLen := selectSpectreGuard oob 0 len
  (gIdx, gLen)

/-- Maximum transient byte address touched during speculative bulk-memory execution. -/
def transientAccessEnd (guarded : Nat × Nat) : Nat :=
  guarded.1 + guarded.2

end WasmtimeCodeCert.Spec
