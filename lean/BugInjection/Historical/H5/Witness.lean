import Spec.SecuritySpec

/-!
# H5 Witness (`GHSA-pv4f-cfmc-gph7`, revert `df2f54e27a`)

Ignoring `!self.enable_licm` in `egraph/elaborate.rs:258` keeps `active_loop_depth = 1`
under fuel metering, hoisting conditionally unexecuted loop work into the preheader.
-/

namespace BugInjection.Historical.H5

open WasmtimeCodeCert.Spec

/-- Pre-`df2f54e27a` `activeLoopDepth` ignoring `enableFuel` / `enable_licm`. -/
def activeLoopDepthMutant (_enableFuel isCold : Bool) (loopDepth : Nat) : Nat :=
  if isCold then 0 else loopDepth

def witnessLoopDepth : Nat := 1
def witnessWorkCost : Nat := 1

end BugInjection.Historical.H5
