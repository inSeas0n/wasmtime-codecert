import Spec.SecuritySpec

/-!
# Pillar 5 Proofs: Fuel-Gated LICM Non-Amplification & Bulk-Memory Spectre Guard
-/

namespace WasmtimeCodeCert.Proofs

open WasmtimeCodeCert.Spec

theorem licm_fuel_non_amplify : S8_LicmFuelNonAmplify activeLoopDepth := by
  intro isCold loopDepth workCost
  unfold activeLoopDepth effectiveEnableLicm hoistedUnbilledWork
  simp

theorem licm_cold_block_never_hoists (enableFuel : Bool) (loopDepth : Nat) :
    activeLoopDepth enableFuel true loopDepth = 0 := by
  unfold activeLoopDepth
  simp

theorem bulkmem_spectre_containment : S9_BulkMemSpectreContainment spectreGuardBulkMem := by
  intro idx len memBound
  unfold spectreGuardBulkMem selectSpectreGuard transientAccessEnd
  cases hIb : bulkMemInBounds idx len memBound with
  | true =>
    have hle : idx + len ≤ memBound := of_decide_eq_true hIb
    refine ⟨?_, ?_⟩
    · simpa using hle
    · intro hFalse
      cases hFalse
  | false =>
    simp

theorem bulkmem_spectre_inbounds_preserves (idx len memBound : Nat)
    (h : idx + len ≤ memBound) :
    spectreGuardBulkMem idx len memBound = (idx, len) := by
  unfold spectreGuardBulkMem bulkMemInBounds selectSpectreGuard
  have hd : decide (idx + len ≤ memBound) = true := decide_eq_true h
  simp [hd]

theorem bulkmem_spectre_oob_squashes_to_zero (idx len memBound : Nat)
    (h : memBound < idx + len) :
    spectreGuardBulkMem idx len memBound = (0, 0) := by
  unfold spectreGuardBulkMem bulkMemInBounds selectSpectreGuard
  have hnot : ¬ (idx + len ≤ memBound) := by omega
  have hd : decide (idx + len ≤ memBound) = false := decide_eq_false hnot
  simp [hd]

end WasmtimeCodeCert.Proofs
