# MPL profile appendix: domain
Short context for the Material Providers Library (MPL) verification dashboard. Read with `.kiro/mpl-verification-profile/verification-profile.yaml`. This file holds no score and no count. Every statement below comes from a doc named on the line.

## What is in scope
Source: `docs/mpl-threat-model.md` (header and section 1).
- `mpl/` (crate `aws-crypto-mpl`): keyrings, the default cryptographic materials manager (CMM), the branch-key store, the cryptographic materials cache (CMC) and the material types.
- `prim/` (crate `aws-mpl-primitives`): safe wrappers over aws-lc-rs.
- `esdk/shims/aws-esdk-cpp/`: only the raw-handle boundary (threat TM-MPL-024, target T25).
- Out of scope: ESDK message-format concerns, the behavior of AWS KMS and Amazon DynamoDB, aws-lc-rs internals, and user-supplied components. The ESDK in `esdk/` and the C++ shim appear only as callers.

## What the MPL relies on
Source: `docs/mpl-threat-model.md` section 1.
- AES-GCM wrapping in the raw-AES and hierarchical keyrings.
- KBKDF branch-key derivation.
- AWS KMS as the root of trust for branch and beacon keys.
- DynamoDB as KMS-authenticated storage for branch-key records. The records are tamper-evident but not fresh (TM-MPL-005).
- An in-process cache that reduces KMS calls.
- Commitment-policy and algorithm-suite selection in the CMM, and materials-transition checks on every `send()`.

## Threat model basics
Source: `docs/mpl-threat-model.md` sections 3 to 7 and the Appendix.
- Assets A1 to A14, threat actors TA1 to TA9 and trust boundaries TB1 to TB9.
- 26 threats, TM-MPL-001 to TM-MPL-026, in STRIDE order. A threat id is never renumbered or deleted.
- The rating of a threat is the one in the Appendix risk matrix, column "Risk (851977d)". It is a likelihood by severity rule. It is not a result of a proof.
- Three threats (TM-MPL-019, TM-MPL-020, TM-MPL-026) have no verification target. The docs say they are not Verus-provable (`docs/mpl-verification-targets.md` section 6).
- The threat model has no attack trees. `mpl/` and `prim/` contain no `unsafe` code.

## Honesty ladder
Source: `dashboard/plain-english.json` (`honesty_levels`), used in place.
1. Proved in the shipped code. No target is at this level on this branch.
2. Partly proved in the shipped code, on another branch only (target C03, branch Mahnush_Verus).
3. Model proof, no failing check.
4. Model proof, with an intentional failing check.
5. No proof yet.

## Evidence labels
Source: `dashboard/plain-english.json` (`evidence_labels`).
- proved: checked by Verus on a model. Here it always means model level.
- assumed: taken as true by the proof. Verus does not check it.
- code reading: a person read the shipped code and judged that it matches the model. Nothing checks this.

## What a model proof says
Source: `verus-proofs/README.md`.
- Each proof file is a hand-written model of the Rust code. It does not import the shipped code, it is not part of a cargo build, and a later edit to `mpl/` or `prim/` is not detected by it.
- A proof holds under the hypotheses it lists (names such as A_KMS, A_DDB, A_RNG, H_MODEL_MATCH).
- A failing check that is marked as expected is intentional. It states a rule that the code does not follow, so the failure is the evidence of a bug, a spec gap or a difference from the spec text.
- A passing model proof does not mean a threat is handled and does not mean the code is safe. It means only what the card of the target says it checks.

## Bugs
Source: `docs/mpl-bug-reports/README.md`. BUG-01 to BUG-10. Each report names its related threats and targets. A bug is open unless its status on main starts with "Fixed".
