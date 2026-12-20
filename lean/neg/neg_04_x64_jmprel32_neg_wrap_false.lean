import WasmtimeCodeCert
open WasmtimeCodeCert.Spec

-- Negative control 04: H2 pre-5ecf29854a JmpRel32 max_neg_range MUST NOT satisfy S3.
theorem neg_04_should_fail :
    S3_X64JmpRel32Sound BugInjection.Historical.H2.x64JmpRel32InRangeMutant := by
  intro u l h
  unfold BugInjection.Historical.H2.x64JmpRel32InRangeMutant labelInRange at h
  have := of_decide_eq_true h
  unfold x64JmpRel32Disp pcRelDisp I32_MIN I32_MAX X64_JMPREL32_MAX_POS X64_PCREL32_MAX_NEG at *
  omega
