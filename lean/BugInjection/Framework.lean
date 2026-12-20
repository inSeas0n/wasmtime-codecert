import Spec.SecuritySpec

/-!
# BugInjection Non-Vacuity & Disproof Framework (`BugInjection/Framework.lean`)

Modeled on `google-deepmind/code-verification` (`BugInjection/Framework.lean`).
Each historical CVE (`H1`–`H6`) or single-guard security mutant (`M1`–`M3`) provides:
1. `Witness.lean` — concrete mutant operator and minimal trigger input.
2. `NonVacuity.lean` — machine-checked proof that the witness satisfies every
   domain precondition while violating the target security postcondition.
3. `Disproof.lean` — machine-checked `0 sorry` refutation `¬ S_k mutant`.
-/

namespace BugInjection

inductive BugKind where
  | historical
  | mutant
  deriving DecidableEq, Repr

structure BugRecord where
  id : String
  kind : BugKind
  upstreamRef : String
  sourceLocation : String
  specPredicate : String
  witnessToken : String
  deriving DecidableEq, Repr

end BugInjection
