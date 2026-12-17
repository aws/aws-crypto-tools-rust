# Threat-Driven Verus Verification Targets — AWS MPL (native Rust)

> Pipeline artifact — Stage 3, Step 1 of 4 (threat-driven entry path). **Refreshed for HEAD `9955ecd`** (branch `MPL-Verus`; `mpl/` and `prim/` identical to `origin/main` `620771c`; `esdk/` differs from `620771c` only by #188 and #189). The refresh for main `620771c` (previous version analyzed `a1e23d7`) is kept in section 0.
> Inputs: `docs/mpl-threat-model.md` (TM-MPL-001..026, second pass at `851977d`), `docs/mpl-spec-security-analysis.md`, `docs/mpl-completeness-audit.md`, `docs/mpl-bug-reports/RECHECK-main-620771c.md`, `.agents/tasks/pipeline-rerun-620771c/scope.md`, `mpl/src`, `prim/src`, `mpl/tests`, `prim/tests`, `esdk/shims/aws-esdk-cpp/src`.
> Methodology: `.kiro/agents/mpl-verification-recommender.md`, `.kiro/agents/mpl-ai-verification-pipeline.md`, `.kiro/agents/mpl-verus-capabilities.md`.
> Every target has `origin: threat-driven`. At `620771c` every `file:line` was re-checked (see `.agents/tasks/pipeline-rerun-620771c/stage3-notes.md`). In the `9955ecd` refresh every `file:line` that was added or moved was re-checked on HEAD with `sed` / `grep` (see `.agents/tasks/docs-sync-9955ecd/notes-targets-threat-driven.md`). Older `mpl/` and `prim/` citations still hold because those trees are unchanged.

## Refresh (HEAD 9955ecd)

This refresh applies the "Impact on verification targets" list of `docs/mpl-threat-model.md` (second pass, TM-MPL-001..026) and the results of `docs/mpl-completeness-audit.md` (no missed threat; one gap G1; editorial item G4-1). No threat rating changed and `mpl/`, `prim/` did not change, so no score moved because of code. Scores moved only where the evidence for a property changed. Target IDs are stable; T08 and C06 stay retired.

### What changed

| ID | Threat refs | Kind | Old score | New score | Change |
|---|---|---|---|---|---|
| T27 | TM-MPL-025 | **New target** | — | **3.78** | Bound on key-store calls and loop work per decrypt, given the EDK list. Provisional until a reproducer exists (section 3, T27) |
| T21 | TM-MPL-018 | **Re-scored** | 1.96 | **2.24** | Properties (g) stale in-flight mark, (h) waiter with no deadline, (i) panic under the state lock added. Coverage gap 0.7 → 0.8 |
| T25 | TM-MPL-024 | Citations and scope | 1.44 | 1.44 | `lib.rs:1564-1565` → `:1570-1571`, `:1655` → `:1661`, `into_keyring_handle` `:2054` → `:2059` (at main `ffed590`: `:1640-1641`, `:1732`, `:2130`). Scope now includes the type-erased `Keyring::adopt` path; the Rust-provable part and the part outside the proof are stated. Score unchanged |
| T26 | TM-MPL-015 | Scope | 3.20 | 3.20 | Two residual sites added: expired `LocalCmc` entries resident until read (F4) and the un-wiped private-key `Vec` on `ecdsa_generate_keypair`'s error path (F5). Score unchanged |
| T02 | TM-MPL-005 | Property (G1) | 6.72 | 6.72 | Spec clause "a branch key record MUST include `create-time` and `hierarchy-version`; otherwise the operation MUST fail" added to the property and formal spec; expected FAIL. No new target. Score unchanged |
| T06 | TM-MPL-018, 022, 023 | Note | 4.20 | 4.20 | Consequence for the two `storm_tracking.rs` sites is a persistent `Internal` error after the lock is poisoned, not one panic |
| T14 | TM-MPL-010 | Note | 3.78 | 3.78 | Property (b) now states that a creation time in the future counts as fresh (`hierarchical_keyring.rs:991-994`) |
| T19 | TM-MPL-003 | Note | 1.92 | 1.92 | Scope note: on decrypt the supplier's input is the unauthenticated message EC |
| T22 | TM-MPL-021 | Note | 1.60 | 1.60 | `NoMatchingDataKey` exposes provider info through `Debug` and `encrypted_data_keys()`; ciphertext stays excluded. `Debug` citations moved to the `impl` lines |
| T09 | TM-MPL-006, 008 | Note | 2.56 | 2.56 | `SharedCmm::send()` checks completeness only, not the policy; cited |
| T01, T02, T03 | TM-MPL-005, 002 | Note | — | unchanged | Rollback of an authentic older record recorded as a non-goal; T03 scope note for Discovery on the encrypt path |

Other edits: section 2 ranks and counts (26 active targets; T27 is inserted at rank 10, and T26 and every target ranked below it move down by one); section 4 gains a "fully excluded" row for TM-MPL-026 and a row for TM-MPL-025, and the TM-MPL-005, 015 and 024 rows are updated and the TM-MPL-018 rows name T27 (it cites TM-MPL-018 as a secondary threat); section 5 gains C3 to C5; section 6 now accounts for TM-MPL-001..026. Every place that said "TM-MPL-001..024" now says "001..026". Quick wins are unchanged (T02 only).

### Arithmetic for every re-scored or new target

`Priority = Severity × Coverage_Gap × Feasibility × Blast_Radius`, with the conventions of section 1.

**T21 (re-scored).** Severity 2 (TM-MPL-018 Medium, kept in the second pass). Feasibility 0.7 (Likelihood Medium). Blast radius 2 (storm-tracking cache, unchanged). Coverage gap 0.7 → 0.8. Evidence from `mpl/tests/test_storm_tracking_cmc.rs` (33 tests) and a search of `mpl/src` and `mpl/tests`: of the nine properties now listed, (b) to (e) have direct tests including negative cases, (a) has tests that encode the regressed contract (`test_durations_are_stored_exactly` :388 accepts `grace_period = 0`), (g) has no test (`test_get_miss_inflight_exceeds_ttl_fails` :761 pre-marks the key and never tests recovery after a failed refresh), (h) has tests that pass with the defect (`test_get_miss_blocks_when_fanout_saturated_until_key_appears` :699 and `test_block_miss_not_inflight_prunes_stale_entries_in_loop` :1021 end the wait by a `put` or a prune, so a missing deadline is not detectable), and (i) and (f) have no test (`grep poison` in `mpl/tests` finds nothing). That is "some unit tests", the 0.8 level of section 1. It is not 0.9 because (b) to (e) are still directly tested, and not 0.7 because three added properties have no detecting test. `2 × 0.8 × 0.7 × 2 = 2.24`. The value equals an earlier draft's, but it was recomputed from the test list above. T21 now ties T16 (2.24, severity 2); the tie is broken by ID, so T16 is rank 16 and T21 rank 17 (both one lower than before, because T27 was inserted above them).

**T27 (new).** Severity 2 (TM-MPL-025 Risk Medium: Severity Medium × Likelihood Medium, provisional). Feasibility 0.7 (Likelihood Medium). Coverage gap 0.9: `mpl/tests/test_keyring_memory.rs:100` and `:113` decrypt with many EDKs but check memory only, and the hierarchical case is built so that "decrypt never calls the key store" (the keys are for another keyring). `FakeKeyStore` counts `get_version` calls (`test_aws_kms_hierarchical_keyring.rs:1306`), but the only test with several matching EDKs (`on_decrypt_with_several_failing_edks_aggregates_without_a_single_cause` :1998) uses two ciphertexts that are too short, so they fail before any key-store call, and it asserts error aggregation, not a call count. No test asserts a bound. These tests exist and cannot detect the defect, which is the 0.9 level. Blast radius 3: the loop runs in every `HierarchicalKeyring::on_decrypt`, but it is exploitable only in a service that decrypts ciphertext from a third party and uses a key-store-backed hierarchical keyring, a deployment condition like the shared-cache condition behind T13 and T14 (both 3). It is not 4 because services that decrypt only their own ciphertext are not reachable by TA8. `2 × 0.9 × 0.7 × 3 = 3.78`. T27 ties T14 (3.78); T14 has the higher severity (3 against 2), so T14 stays at rank 9 and T27 takes rank 10.

**Unchanged scores (stated so that no one re-derives them).** T25: gap stays 0.6 because the added `adopt` scope has no Rust-side check to test and its provable slice (non-null result of `into_keyring_handle`) is covered by `tests.rs:1658`; `3 × 0.6 × 0.4 × 2 = 1.44`. T26: gap stays 1.0 (no test checks that any transient, error-path or expired-entry buffer is wiped; `test_pruning_does_not_evict_outside_tail` :465 pins the residency of F4 but does not test wiping); `2 × 1.0 × 0.4 × 4 = 3.20`. T02: gap stays 0.6 because the 23 tests still cover most branches and the G1 clause adds one untested branch pair (the audit says to re-score only if the gap changes); `4 × 0.6 × 0.7 × 4 = 6.72`.

**Not provable or not confirmed (read before using T27 and T21).** TM-MPL-025 is unconfirmed until a reproducer exists: a test that sends N EDKs with distinct unknown versions through a `DefaultCmc` and counts key-store calls and elapsed time, and one with duplicate versions. The wedge and the no-deadline waiter in T21 (g) and (h) are also static reasoning and need a concurrency reproducer. Rankings that include T27 and T21 are provisional on these.

## Proofs written (HEAD d288750)

This file covers T01, T02, T03, T04, T05, T06, T07, T09, T10, T11, T12, T13, T14, T15, T16, T17, T18, T19, T20, T22, T24, T25, T26 and T27; C01, C02, C04, C05, C07 and C08 are in `02-capability-driven.md`. Thirty targets have a Verus proof in `verus-proofs/` (T02, C01, C02, T03 and T05 at HEAD `d288750`; T01 and T13 at HEAD `4964d66`; T04 at HEAD `d6e42d8`; T06 at HEAD `19deef7`; C05, T24, C08 and C04 at HEAD `ad3522b`; C07, T10 and T12 at HEAD `cff28df`; T20, T18 and T17 at HEAD `0756760`; T07, T14 and T09 at HEAD `6dbbf90`; T19, T15 and T11 at HEAD `8ab6f59`; T22, T27 and T25 at HEAD `f85c419` (T25 refreshed after main's C++ shim changes: shim re-read at main `ffed590`, merge `3d8f5b8`); T16 at HEAD `8a77d10`; T26 on base HEAD `e79119b` (the commit that adds its proof file); run again with `~/verus/verus verus-proofs/<file>.rs` from the repo root, Verus 0.2026.07.12.0b42f4c). Each is a proof about a hand-written, re-typed model of the shipped Rust. None verifies the shipped code: the code is not inside `verus!`, is not compiled by Verus, and nothing detects a later edit to `mpl/` or `prim/`. The link between model and code is a correspondence table in each file header, reviewed by a human. Read every status as: the logic of the model is machine-checked; the model's fidelity to the code is audited, not checked. Sources: `verus-proofs/README.md` (T02, C01, C02, T01, T13, T04, T06, C05, T24, C08, C04, C07, T10, T12, T20, T18, T17, T07, T14, T09, T19, T15, T11, T22, T27, T25, T16, T26) and `verus-proofs/README-t03-t05.md` (T03, T05). C03 is recorded in `02-capability-driven.md` and the merged document: it is partly proved in-crate on branch `Mahnush_Verus` (not on this branch), a different kind of status from the model-level proofs here. For T26 this file records BUG-10 and the BUG-07(a) caller impact (T26 YAML and section 7) and, now, the T26 proof (partly proved at model level, 48 verified, 7 errors; the duplicate check against `Mahnush_Verus` and the overlap check against the 29 earlier proofs are in `docs/mpl-verification-targets.md`, sections "T26 against Mahnush_Verus" and "T26 against the 29 earlier MPL proofs"). The duplicate check of T01, T04, T06, T07, T09, T10, T11, T12, T13, T14, T15, T17, T18, T19, T20 and T24 against branch `Mahnush_Verus` (no duplicate) and the statement of what T01 adds to C01 are in the cross-branch section of `docs/mpl-verification-targets.md`. Scores are unchanged.

| Target | Proof file | Result line (re-run) | Status | Assumptions |
|---|---|---|---|---|
| T02 | [`t02_record_reconstruction.rs`](../../verus-proofs/t02_record_reconstruction.rs) | `verification results:: 21 verified, 1 errors` | Partly proved (model level, not the shipped code, under stated hypotheses). The one error is the intentional G1 obligation `lemma_g1_spec_soundness_FAILS`. | Verus, Z3, vstd `Seq`/`Map`/`Set` axioms; A_STR (`String` is `Seq<char>`); nine hand-copied string constants. |
| T03 | [`t03_resolve_pinned_arn.rs`](../../verus-proofs/t03_resolve_pinned_arn.rs) | `verification results:: 39 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). Discovery and MrDiscovery arms are out of scope (BUG-04, T17). | H_ORACLE, H_BUILD, H_CALLER, A_STR, A_MR. |
| T05 | [`t05_kbkdf_fixed_info.rs`](../../verus-proofs/t05_kbkdf_fixed_info.rs) | `verification results:: 33 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). The KBKDF output is uninterpreted, so this shows which arguments the primitive receives, not that the derived key is correct. | A_KDF (uninterpreted `kbkdf_spec`), A_STD, A_LBL. |
| T01 | [`t01_keystore_auth_ec.rs`](../../verus-proofs/t01_keystore_auth_ec.rs) | `verification results:: 52 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). KMS and DynamoDB are modeled by assumptions, so the KMS leg is proved relative to A_KMS and A_DDB, not checked. Not a duplicate of C01 (see the cross-branch section of `docs/mpl-verification-targets.md`). | Assumed: A_KMS, A_DDB, A_NUM, A_NAME, A_ITER, A_ARN, A_STR, A_BLD. Premises: H_WF, H_ENUM. Code reading: H_SAME_EC. The C01 and T02 models are copied into the file. |
| T13 | [`t13_cache_identifier.rs`](../../verus-proofs/t13_cache_identifier.rs) | `verification results:: 42 verified, 1 errors` | Partly proved (model level, not the shipped code, under stated hypotheses). The one error is the intentional BUG-06 obligation `lemma_bug06_injectivity_without_nul_precondition_EXPECTED_FAIL`. | Assumed: A_DIGEST_CR (SHA-384 modeled as an injective function), H_LEN_FITS (length-prefixed fix only). Code reading: H_MODEL_MATCH, H_BYTES, H_SCOPE_PAIRING, H_VERSION_NO_NUL, H_NO_DIGEST_ERROR. |
| T04 | [`t04_branch_key_wrap.rs`](../../verus-proofs/t04_branch_key_wrap.rs) | `verification results:: 45 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). What is proved is the structure around the draws: on every call that returns Ok, two separate generator calls (salt 16 bytes, then IV 12 bytes); the salt feeds the KDF and the IV feeds AES-GCM; the output is salt, IV, version, ciphertext and tag, with 60 + n bytes (the 16 + n tail rests on A_AES). It does NOT prove that the salt or the IV is fresh, random or unique: that comes from the aws-lc-rs generator, which the model assumes only as A_RNG. Not a duplicate of anything on `Mahnush_Verus`: see "T04 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_RNG (each call fills the whole buffer or fails; nothing about the values), A_KDF, A_AES, A_STD, A_VSTD, A_TYP, A_ALLOC. Premise only: H_RNG_DIFFERS. Not assumed, not used, not proved: A_RNG_FRESH. Code reading: H_MODEL_MATCH, H_AAD_PURE, H_NO_STATE, H_WIPE. |
| T06 | [`t06_systemtime_add_overflow.rs`](../../verus-proofs/t06_systemtime_add_overflow.rs) | `verification results:: 28 verified, 4 errors` | Partly proved (model level, not the shipped code, under stated hypotheses). The four errors are the intentional BUG-01 obligations, one per addition site: `lemma_bug01_site_702_no_overflow_for_any_accepted_ttl_EXPECTED_FAIL`, `lemma_bug01_site_945_no_overflow_for_any_accepted_ttl_EXPECTED_FAIL`, `lemma_bug01_site_333_no_overflow_for_any_accepted_in_flight_ttl_EXPECTED_FAIL` and `lemma_bug01_site_680_no_overflow_for_any_accepted_grace_interval_EXPECTED_FAIL`. Proved: below a stated safe bound the addition does not overflow; accepted configurations (for example `Duration::MAX`) make each of the four additions panic; after a panic at `storm_tracking.rs:333` or `:680` the state mutex is poisoned and every later `get_cache_entry` and `put_cache_entry` that gets past the local cache returns Internal (relative to A_MUTEX); two proposed fixes hold at model level. Not proved: the platform range of `SystemTime` (A_TIME_RANGE) and anything about the shipped code. Not a duplicate of anything on `Mahnush_Verus`: see "T06 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_TIME_RANGE (representable `SystemTime` seconds; the instance used is the 64-bit Unix `i64` range), A_NOW, A_NOW_CAP (fix B only), A_MUTEX. Code reading: H_STD_ADD, H_STD_UNIX, H_MODEL_MATCH, H_REACH, H_STATE_LOCKED_SITES, H_NO_LOCK_KEYRING, H_NO_CLEAR, H_LOCAL_SEPARATE, H_UNWIND, H_CLOCK. |
| T24 | [`t24_raw_aes_namespace.rs`](../../verus-proofs/t24_raw_aes_namespace.rs) | `verification results:: 19 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). The model is a byte-wise prefix test against the seven bytes `61 77 73 2d 6b 6d 73` (`aws-kms`) and `build` as "first failing check wins". Proved for all byte strings: every namespace that starts with `aws-kms` is rejected (`aws-kms`, `aws-kms-hierarchy`, `aws-kms-rsa`, `aws-kms-ecdh`, `aws-kms-anything`); `build` is Ok exactly when the four fields are set, the namespace is not reserved and the key length equals the algorithm's; the provider ID of every EDK a built keyring emits has no `aws-kms` prefix (relative to H_EDK_ID); a built keyring never tries an EDK whose provider ID has that prefix (relative to H_DECRYPT_FILTER). `theorem_matches_s1` is a consistency check: the model predicate is the spec sentence written as a predicate, true by construction. The accepted set is also proved: case variants such as `AWS-KMS`, padded strings, lookalikes and the empty string are accepted. It does NOT show that the shipped code has these properties, that no consumer treats a case variant or lookalike as an AWS KMS provider ID (the in-crate consumers compare exactly, code reading; a downstream case-insensitive consumer is the documented TM-MPL-001 exclusion), or that TM-MPL-001 is mitigated: one check, at one constructor, of one keyring type. The tests in `mpl/tests/test_raw_aes_keyring.rs` (:769 and below) cover the same facts on examples. No gap found, no EXPECTED_FAIL. Not a duplicate of anything on `Mahnush_Verus`: see "T24 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_BYTES, A_SPEC_IDS (copied by hand), A_VSTD. Code reading: H_STD_STARTS, H_CONST, H_BUILD_ORDER, H_ONLY_BUILD, H_NS_UNCHANGED, H_EDK_ID, H_DECRYPT_FILTER, H_CONSUMERS, H_MODEL_MATCH. |
| T10 | [`t10_compute_aad_uuid.rs`](../../verus-proofs/t10_compute_aad_uuid.rs) | `verification results:: 55 verified, 1 errors` | Partly proved (model level, not the shipped code, under stated hypotheses). The one error is the intentional obligation `lemma_aad_injective_all_inputs_EXPECTED_FAIL` (finding F1). Proved: `compute_aad` is Ok exactly when the version is a canonical 36-byte hyphenated string and the encryption context serializes, version error first; an Ok result is `label(17) || id || version(16) || serialized context`; `to_bytes` is injective on the lists it can serialize; for a fixed branch key id, or for ids of equal length, the AAD is injective; the exact condition for a collision (`lemma_collision_iff`) needs ids of different length; the UUID round trip bytes to string to bytes is the identity for every 16-byte input; the gate accepts exactly the canonical strings (either hex case), so the string round trip holds only on lowercase strings; wrap and unwrap give the same AAD when the unwrap-side string parses to the bytes `wrap` wrote (relative to H_VERSION_FLOW). Executable models of the two codec functions, `to_bytes` and `compute_aad` are checked against the specs with no overflow or out-of-range index. The layout theorem (R1) is a consistency check: `aad_bytes` is written as the concatenation, so it reads the offsets back and checks the 17 and 16 byte sizes against the spec table. **Finding F1 (cross-id collision).** The AAD has no length or separator before the branch key id, so id `b` with version `41424344-4546-4748-494a-4b4c4d4e4f50` and context `{"k": "v"}` gives the same 42 bytes as id `bABCDEFGH` with version `494a4b4c-4d4e-4f50-0001-00016b000176` and an empty context. Proved for the model. Also run once through the shipped `compute_aad` in a scratch crate outside the repo: the two outputs are byte-equal (one input pair, one build, not a proof). The spec table fixes this layout (`aws-kms-hierarchical-keyring.md` :337-342 lists the id as "Variable" with no prefix), so it is not a code versus spec mismatch. No severity is assigned and no exploit is claimed; whether it matters depends on H_KEY_SEPARATION (different ids and versions give different AES-GCM keys), which is not used and not proved. It does NOT show that the shipped code has these properties, that TM-MPL-013 is mitigated, `EncryptionContext::from_bytes` (T15), AES-GCM or the KDF, panic freedom, or that the 17 label bytes spell `aws-kms-hierarchy` (typed twice, checked against each other only). Not a duplicate of anything on `Mahnush_Verus`: see "T10 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_ALLOC, A_VSTD. No `assume`, no uninterpreted function. Code reading: H_MODEL_MATCH, H_AAD_PURE, H_BYTES, H_EC_LIST, H_UUID_PARSE (the transcription of the `uuid` 1.27.0 parser; the accept test itself is proved), H_UUID_FMT, H_VERSION_FLOW. Not used, not proved: H_KEY_SEPARATION. |
| T12 | [`t12_merge_reproduced_ec.rs`](../../verus-proofs/t12_merge_reproduced_ec.rs) | `verification results:: 20 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). The model is spec-level (no executable function) and covers `merge_reproduced_encryption_context` (`default_cmm.rs:273-304`). Proved: the merge is Ok exactly when the two contexts agree on every shared key; any conflicting key, at any position in the iteration order, makes it fail, and the error names the first real conflict; on Ok the result domain is the union of both domains, no message entry is lost or changed, every reproduced entry is present with its value, and the result equals `m.union_prefer_right(r)` and `r.union_prefer_right(m)`; the required keys are exactly the reproduced keys that are not message keys, all of them keys of the result; the verdict, the merged context and the required keys do not depend on the iteration order, but the key named in the error does; a second merge with the same reproduced context changes nothing; the check in `DecryptionMaterials::build` that every required key is in the context cannot fire on the merge output (model of that check). Partly a consistency check against the spec text: the union and required-keys statements restate `cmm-interface.md` :157-159, :172-174 and :178-182 without the loop, and the proof shows the loop model equals them. The induction over the loop is short. The code does not claim order independence; that property is of the model. Observations, not gaps: O1 the named error key follows the iteration order (the shipped code names the smallest conflicting key); O2 the signing-suite branch of `decrypt_materials` reads the public key from the merged context, so when the message context lacks `aws-crypto-public-key` and the reproduced context carries it, the verification key comes from the reproduced context (a consequence of the union, no exploit claimed). No EXPECTED_FAIL. It does NOT show that the shipped code has these properties, or that TM-MPL-017 is mitigated: the model of the merge loses nothing of either input, which does not show that the decrypt AAD equals the encrypt AAD (encrypt side, keyring AAD, T15 and the C07 transition checks are not modeled). Not a duplicate of anything on `Mahnush_Verus`: see "T12 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_STR (strings as `Seq<char>`), A_MAP (`BTreeMap` get, insert and clone, `BTreeSet` insert), A_ITER (the iterator yields every reproduced key at least once). `Str`, `Ec` and `get` are copied from C01. Code reading: H_MODEL_MATCH, H_LOOKUP_ORIGINAL, H_ONE_ERROR_SITE, H_WIRING, H_BUILD_CHECK, H_ASC. |
| T20 | [`t20_raw_aes_provider_info.rs`](../../verus-proofs/t20_raw_aes_provider_info.rs) | `verification results:: 45 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). The model covers `RawAesKeyring::serialize_provider_info` (`raw_aes_keyring.rs:129-142`) and `decryptable_edk_iv` (`:191-219`). The layout is `key_name || be32(128) || be32(12) || iv`. Proved: the layout matches the spec table (`lemma_layout`); `decode` returns `Some(iv)` exactly when the provider id equals the namespace, the IV has 12 bytes and the info is `name || be32(128) || be32(12) || iv`, and returns `None` exactly for five named reasons (wrong provider id, wrong total length, wrong key name, wrong tag-length field, wrong IV-length field); `decode(encode(iv)) == Some(iv)` for a 12-byte IV, at spec level and for the executable models (`roundtrip_exec`); for 12-byte IVs, equal info means equal name and equal IV, and a keyring accepts another keyring's EDK exactly when namespace and key name both match (names of different lengths and names that are prefixes of each other are covered); every `u32` field value other than 128 and 12 is rejected, including values larger than the buffer, because the decoder compares the field with 12 and never uses it to size a read; an IV of any length other than 12, serialized the way the code does it, is never accepted by any keyring; the executable decode takes any provider id and any info, and Verus checks for that model that every slice range is in bounds, no addition overflows and the two `try_into().ok()?` calls cannot fail. Partly a consistency check against the spec text: `lemma_layout` and `theorem_decode_iff` restate the table (`raw-aes-keyring.md` :99-107) and the attempt conditions (:207-216) and show the code-shaped model equals them; they would not catch a wrong spec. Four witnesses show the premises are satisfiable. No gap found, no EXPECTED_FAIL. Observations, not gaps: O1 the code requires the total length to be exactly name + 20, which is stricter than the spec text (silent about trailing bytes); O2 the IV length is checked in `serialize_provider_info` only by `debug_assert!` (`:130-134`, compiled out in release), so a non-12-byte IV would be written with the constant 12 and no keyring would accept it, and the only caller passes 12 bytes; O3 an empty key name is accepted and works; O4 a malformed info with a matching provider id is recorded as "did not match the keyring" (`:451-454`), diagnostic text only. It does NOT show that the shipped code has these properties (the functions are not inside `verus!`; `std` behavior is assumed), that TM-MPL-023, TM-MPL-011 or TM-MPL-001 is mitigated, that the IV is random or unique (T07 assumes this as A_RNG and does not prove it), the rest of `on_decrypt` (ciphertext split, AES-GCM, plaintext key length, error text), or how other components treat provider ids. The ESDK header writes provider info with a 2-byte length; that is another function. Not a duplicate of anything on `Mahnush_Verus`: see "T20 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_BYTES (key names, ids and info are arbitrary byte sequences), A_STD (`split_at`, `try_into`, `to_be_bytes`, `from_be_bytes`, slice equality), A_NONCE (a wrong-length IV is an Err in `aes_decrypt`, not a panic; used only in a comment). Code reading: H_MODEL_MATCH, H_NO_OVERFLOW, H_CALLER_IV, H_ONLY_CALLER_DECODE, H_IV_FLOW, H_ALG_CONSTANTS, H_NO_OTHER_READER. |
| T18 | [`t18_version_key_ec.rs`](../../verus-proofs/t18_version_key_ec.rs) | `verification results:: 40 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). The model covers the inline derivation of the two new encryption contexts in `version_key` (`branch_key_store.rs:706-721`). It rewrites exactly three keys. DECRYPT_ONLY: `type` becomes `branch:version:` + v, `create-time` becomes ts, and `version` is removed. ACTIVE: the DECRYPT_ONLY context, then `version` becomes `branch:version:` + v (the value DECRYPT_ONLY holds in `type`) and `type` becomes `branch:ACTIVE`. Proved for any old context, v and ts (no premise on the old context): that exact rewrite, and the frame (every other key keeps its presence and value: `branch-key-id`, `kms-arn`, `hierarchy-version`, `tablename`, every `aws-crypto-ec:` entry and any attribute the format does not name; the read of `type` at :719 cannot panic in the model); the two contexts differ only at `type` and `version`, so the two Put items have different primary keys; each rewrite is real (for an old ACTIVE context, DECRYPT_ONLY differs at `type`, and the new ACTIVE keeps `type` and differs only at `create-time` and `version`; relative to H_SORT_KEY); for any custom name, including `type`, `version`, `kms-arn`, `tablename` and `enc`, the stored key `aws-crypto-ec:` + name is not a rewritten key and is kept; the new ACTIVE context has the same (`branch-key-id`, `type`) as the old one, so the conditional Put targets the item that was read (relative to H_SORT_KEY); both contexts carry `tablename` equal to the logical name, and the written attribute maps have no `tablename` or `enc` (relative to H_NO_ENC and H_ITEM); if the old context was built by `active_encryption_context`, the derivation equals the builders' output on the same input with the new ts and v, and this still holds after repeated rotations (relative to H_OLD_BUILT and A_ITER); the YAML `formal_spec`, written in its own operation order, is the same map as the model. Partly a consistency check: T18-A to T18-F and T18-J partly restate the spec item lists, and T18-L restates the YAML. The two `rotate_*` definitions and the builders are copied from T01 and C01; a script compares each copied block with its source (14 checks, 0 failures; a text comparison, not a Verus proof). No gap found, no EXPECTED_FAIL. Observations, not gaps: O2 attributes the format does not name are carried verbatim into both new records (the spec is silent); O3 `hierarchy-version` is the stored value, not the spec's literal 1 (equal for every record `create_key` writes); O4 the spec's `kms-arn` item line says "configured KMS Key" while an earlier sentence says the stored ARN MUST NOT change, and the two differ only for a mismatched MRK; the code follows the MUST NOT sentence; O5 `version_key` never runs the reconstruction, so a malformed old record is rotated. The old `version` value is in neither new context; it lives on in its own DECRYPT_ONLY record, which this function does not touch. It does NOT show that the shipped code has these properties, or that TM-MPL-016 is mitigated: DynamoDB conditional writes, the race, the self-authentication ReEncrypt and the KMS binding are not modeled. Authenticity of the old record is T01's subject. The format of v and ts is opaque. BUG-08 and T01 O3 are not repeated. Not a duplicate of anything on `Mahnush_Verus`: see "T18 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_STR (strings as `Seq<char>`), A_MAP (`BTreeMap` insert, remove, clone and Index behave as `Map` operations), A_ITER (a `BTreeMap` iteration yields every key once; used only by T18-J and T18-K), A_COPY (the copied blocks equal the T01 and C01 text; checked by a script, not by Verus), H_OLD_BUILT (premise of T18-J and T18-K; assumed, not read from the code; T01-C shows it for records written by `create_key`), H_ITEM (`item_from_ec_and_enc` plus `record_from_ddb_item` behave as the set operation `stored_attrs`; from T01 and C01). Code reading: H_MODEL_MATCH, H_ONLY_THESE_OPS, H_OLD_EC, H_NO_ENC, H_SORT_KEY. H_SAME_EC is named from T01 and not used. A_DDB, A_NUM and A_KMS are the T01 assumptions behind H_ITEM and H_OLD_BUILT. |
| T17 | [`t17_discovery_arn_region.rs`](../../verus-proofs/t17_discovery_arn_region.rs) | `verification results:: 47 verified, 1 errors` | Partly proved (model level, not the shipped code, under stated hypotheses). The one error is the intentional obligation `lemma_bug04_region_rewritten_only_for_mrk_EXPECTED_FAIL` (finding F1, BUG-04, open). The model copies and extends the T03 model (the split model, `is_mr_arn` and six lemmas; T03 is not edited) and covers the Discovery and MrDiscovery arms of `resolve_key_store_arn` (`kms_ops.rs:96-103`), `reject_alias_arn` (`:118`) and `rewrite_arn_region` (`:144`). Proved: Discovery returns the record verbatim exactly when the ARN parses and its resource type is not `alias` (partly a consistency check, because the model is written as that case split); MrDiscovery accepts and rejects exactly the same records; for every accepted record and a colon-free configured region, MrDiscovery returns the record's parts with only the region replaced, including for a single-Region key (the BUG-04 behavior), resting on proved parse and format round trips; on every ARN that `parse_arn` accepts, the code's MRK test `is_mr_arn` holds exactly when the spec text calls the ARN an MRK (service `kms`, resource type `key`, id starting `mrk-`) and the resource id has no `:` (`lemma_is_mr_arn_iff`). **Finding F1 (BUG-04).** The claim "a record that parses, is not an alias and is not an MRK ARN comes back unchanged from MrDiscovery" is false for the model. Counterexample: configured region `us-west-2` and record `arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab` give `arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab` (`lemma_bug04_counterexample`, `lemma_bug04_claim_is_false`; `lemma_witness_strings` checks the strings against the BUG-04 reproducer text character by character). `lemma_nonmrk_unchanged_iff_same_region` gives the exact failing set: a non-MRK record comes back unchanged only when its region already equals the configured one. A model of the BUG-04 option 1 fix (A_FIX_MODEL, not code) proves the same claim (`lemma_bug04_fix_region_rewritten_only_for_mrk`), accepts and rejects exactly the records the shipped arm does, agrees with it where the code's MRK test holds, and still rewrites a real MRK ARN whose id has no `:`. The shipped code has no prefix test on this arm: `rewrite_arn_region` rebuilds the ARN with the new region for every ARN that passes the alias check. The only `starts_with("key/mrk-")` is in `is_multi_region_arn` (`mrk_match.rs:57`), which the key store does not call for Discovery or MrDiscovery. BUG-04 says the same, and the model follows the code. Spec conflict: the property comes from non-normative text (`branch-key-store.md` :168, :204) and from Dafny parity; the one normative sentence (:669) has no MRK qualifier, and the shipped arm follows it literally. BUG-04 rates it Low and fail-closed. Observations, proved with witnesses: the fix gate `is_multi_region_arn` needs six `:`-separated pieces, so it misses an MRK id that contains `:` (the shipped arm rewrites such a record and the fix model would not; whether a real KMS key id can look like that was not examined); neither arm tests the service, so an `s3` ARN is accepted by Discovery and rewritten by MrDiscovery. It does NOT show that the shipped code has these properties, that TM-MPL-007 is mitigated (record authenticity and KMS-side behavior are not modeled), that the fix is the right fix or exists as code, or that the returned value is the KMS `KeyId` (H_CALLER, code reading, not used by any theorem). There is no executable model. Not a duplicate of anything on `Mahnush_Verus`: see "T17 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_STR (a `String` is `Seq<char>`; byte and char splitting agree because `:` and `/` are ASCII), A_STD (the `splitn`, `split`, `split_once` and `format!` models follow Rust's documented behavior; vstd has no specs for them), A_MRK_SPEC (`mrk_by_spec_text` is the author's reading of `aws-kms-key-arn.md` :41 and :72-83), A_FIX_MODEL (the fix is BUG-04 option 1 as written, not code), A_ALLOC, A_VSTD. Code reading: H_MODEL_MATCH, H_REGION_CFG (the configured region has no `:`; `MrDiscoveryBuilder::build` checks only that a region was set; a premise of the region-rewrite theorems), H_CALLER (not used by any theorem). |
| T07 | [`t07_raw_aes_wrap.rs`](../../verus-proofs/t07_raw_aes_wrap.rs) | `verification results:: 53 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). The model covers `RawAesKeyring::wrap_data_key` (`raw_aes_keyring.rs:146`; draw `:151-158`, AES call `:162-175`, EDK `:179-183`), the generator calls of `on_encrypt` around it (`:399-416`, `generate_random_data_key` `:535-545`), the key-length gate of `RawAesKeyringBuilder::build` (`:350-390`), the EDK body of `on_decrypt` (`:449-495`) and the provider-info codec (copied from T20). `generate_random_bytes`, `aes_encrypt` and `aes_decrypt` are contracts (A_RNG, A_AES, A_AESD), not proved. Proved: on Ok, `wrap_data_key` makes exactly one 12-byte generator call, and the bytes logged by that call are both the IV given to AES-GCM and the IV written into the provider info (the same keyring's `decode` accepts the EDK and returns exactly those bytes); with no data key supplied, `on_encrypt` makes two draws in order, as two separate log entries (the data key, then the IV); the length preconditions of `aes_encrypt` (key length, IV 12) and of `aes_decrypt` (key length, IV 12, tag 16, plaintext buffer equal in length to the ciphertext) hold at the call sites on every modeled path; the model of `build` is Ok exactly when the key has the algorithm's length (16, 24 or 32), and the composition `build_then_wrap` shows that a wrong-length key makes no draw and never reaches the AES call (for the shipped `build`, which has other Err sources, only "Ok implies the length matches" carries over); the EDK ciphertext has the plaintext length plus 16 bytes and the info has name length plus 20 bytes; `unwrap_edk` reads the layout the wrap wrote: for the EDK just built it never ends in NotForKeyring or CiphertextTooShort, and it reaches `aes_decrypt` with the wrap's IV, key, ciphertext and tag (layout and call arguments only, not the plaintext round trip); two calls make two log entries, one per call, and IF the two draws differ (A_RNG_DIFFERS, assumed, never established) THEN the two provider infos differ. **IV freshness is assumed (A_RNG), not proved.** A_RNG says only that the buffer keeps its length and that an Ok call is logged once. It says nothing about the values. A_RNG_FRESH (random, independent draws) is neither assumed nor used. So the proof does not show that two real wraps use different IVs, the birthday bound and the 2^32 usage bound of TM-MPL-011 are not touched, and the keyring keeps no wrap counter (H_NO_STATE, code reading). No gap found, no EXPECTED_FAIL. Observations, not gaps: O1 the BUG-07(a) caller impact and O2 BUG-10 are not modeled (the model has no memory contents; T26 owns them and models them at path level as F2a and F1); O3 prim does not guard the tag length or the plaintext buffer length of `aes_decrypt` (it checks only `plain < cipher`, `prim/src/lib.rs:215-221`), and the keyring meets both by construction, so a second caller would have to do the same; O4 the key length is checked once, in `build`, and relied on at both AES call sites. It does NOT show that the shipped code has these properties (the functions are not inside `verus!`), that TM-MPL-011 is mitigated, that no other code draws from the generator inside the two AES calls (H_NO_DRAW_PRIM, code reading; "exactly one call" counts the call sites of the model), AES-GCM correctness or the plaintext round trip (A_AEAD_RT is not assumed), that every shipped keyring came through `build` (H_BUILD_ONLY and H_KEY_IMMUTABLE, code reading; Verus checks the composition for the model only), the `on_decrypt` loop and its error choice, the AAD serialization, zeroization, or that `wrap_data_key` returns Ok. Not a duplicate of anything on `Mahnush_Verus`: VR-013(d) and VR-014 prove the prim functions that T07 takes as contracts; see "T07 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_RNG (copied from T04), A_AES (copied from T04), A_AESD (new: Ok fills the plaintext buffer with `open_spec(..)` and keeps its length; `requires` key length, IV 12, tag 16 and a plaintext buffer as long as the ciphertext, the aws-lc-rs 1.18.1 check), A_RNG_DIFFERS (premise of one conditional `ensures`), A_STD, A_VSTD, A_BYTES, A_ALLOC. Code reading: H_MODEL_MATCH, H_KEY_IMMUTABLE, H_BUILD_ONLY, H_NO_STATE, H_NO_DRAW_DECRYPT, H_NO_DRAW_PRIM, H_EDK_BUILD, H_PDK_BYTES, H_MATERIALS, H_AAD, H_NO_OVERFLOW, H_ALG_CONSTANTS. Not assumed and not used: A_RNG_FRESH, A_AEAD_RT. |
| T14 | [`t14_hierarchical_cache_gates.rs`](../../verus-proofs/t14_hierarchical_cache_gates.rs) | `verification results:: 48 verified, 1 errors` | Partly proved (model level, not the shipped code, under stated hypotheses). The one error is the intentional obligation `lemma_future_creation_rejected_EXPECTED_FAIL` (finding F1, below). The model covers `cache_entry_within_limits` (`hierarchical_keyring.rs:989-995`), `as_branch_key_materials` (`:1000-1008`), the lookup `match` and the entry the keyring puts at the encrypt and decrypt call sites (`:683-702`, `:926-945`), and `generate_partition_id` (`:626-639`) with the `uuid` 1.27.0 bit rewrite it calls. The model functions take the clock reading as a parameter (A_ONE_READING); the shipped gate and each put read `SystemTime::now()` themselves. Proved: the gate accepts exactly when `now <= creation + ttl`, compared in nanoseconds, for every representable instant, creation time and TTL; an age equal to the TTL is accepted and one nanosecond more is rejected; a longer reader TTL accepts whatever a shorter one accepts; a rejected entry stays rejected at later readings; the entry the keyring writes is `BranchKey` with `creation = now` and `expiry = now + ttl`; the kind gate returns the materials exactly for `BranchKey`; a `UseKey` outcome needs a present, in-TTL, `BranchKey` entry; under A_DIGEST_CR, A_FOREIGN_RESOURCE_ID and the writer model (H_WRITERS), for any sequence of keyring and foreign puts, a lookup at a keyring identifier never fails the kind check (without A_FOREIGN_RESOURCE_ID the invariant fails, `lemma_foreign_hypothesis_is_needed`); two BUG-06 configurations share an entry and the kind gate passes it; given H_UUID_BUILDER and A_RNG_FILL, the default partition id has 16 bytes, version nibble 4 and variant bits 10, an entropy failure gives an Err and no id, and the id can contain 0x00 (so T13's NUL-free premise does not hold for it in general). **What it adds beyond the BUG-09 regression test** (`on_encrypt_ttl_compares_the_full_duration`, `mpl/tests/test_aws_kms_hierarchical_keyring.rs:1547`, which runs the shipped code at two points on the encrypt path, age 1.0 s and 1.8 s with TTL 1.5 s): the answer for every instant, TTL and creation time; the inclusive boundary to one nanosecond, which the test does not probe; for a whole-second TTL, the exact window `(ttl, ttl + 1 s)` on which the a1e23d7 check (`elapsed.as_secs() <= ttl_seconds`) and the current check differ, with the original reproducer as a proved witness (the 1.5 s test case is not an old-versus-new comparison); monotonicity in the reader's TTL; the future-creation case below; and the decrypt call site, by H_SAME_FN (code reading: both sites call the same two functions in the same order). The test adds what the proof cannot: it runs the shipped code and the real clock, and it detects a later edit. The proof does not replace it. **Finding F1 (a creation time in the future counts as fresh).** `duration_since` returns `Err` when the creation time is later than `now`, `unwrap_or(Duration::ZERO)` makes the elapsed time zero (`:991-993`), and `0 <= ttl` holds for every TTL (`:994`). `theorem_future_creation_is_fresh` proves it for every TTL, and `lemma_future_creation_example` gives a concrete case (clock 1_700_000_000 s, creation one hour later, TTL 1 s, accepted). The obligation `lemma_future_creation_rejected_EXPECTED_FAIL` states the claim that would hold if the owner decides to reject such an entry: accepted implies creation not after now. Verus rejects it, and the example shows the claim is false for the model, not only unproved. It is not a violation of a spec sentence: the spec formula is `time.now() - cacheEntryCreationTime <= ttlSeconds`, which a negative difference satisfies, and the spec is silent on a creation time in the future. It is not shown to be exploitable: the keyring never writes a future creation time against its own clock (`theorem_keyring_entry_shape`). It needs a wall-clock step back after the write (`theorem_clock_set_back_extends_window`: after a step back of `delta` an entry is accepted for `ttl + delta` of real time), or an entry put by other code with cache access (the TM-MPL-010 residual). Whether it should be rejected is an owner decision, as the target text says; the obligation records the claim and does not decide it. It does NOT show that the shipped code has these properties, that TM-MPL-010 is mitigated or open (A_FOREIGN_RESOURCE_ID is a premise; a user `Cmc` that returns anything, and an operator who shares a cache, stay), that the gate and the put read one clock value (A_ONE_READING), anything about the early `Err` returns at the two call sites (the cache read, the key store call, `CacheEntry::build()` and the put), concurrent interleavings of the cache read and the put, the cache's own expiry and eviction, which `BranchKey` entry a keyring gets (BUG-06, T13), entropy quality or that two keyrings get different ids, that the clock is monotone, or panic freedom of `now + ttl` (BUG-01, T06, open; the model treats an overflowing add as a put that does not happen). That cached entries carry no suite or commitment state is code reading of `CacheEntryInner` (`mpl/src/cmc/entry.rs`), not in the model. Not a duplicate of anything on `Mahnush_Verus`: see "T14 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_TIME_RANGE (representable instants, as in T06), A_ELAPSED_FITS (a difference of two instants fits a `Duration`; holds for the instance used), A_NOW, A_ONE_READING, A_RNG_FILL (the generator errs or writes all 16 bytes; the value is arbitrary), A_FOREIGN_RESOURCE_ID (another writer's preimage starts with a byte other than 0x02), A_DIGEST_CR (copied from T13). Code reading: H_MODEL_MATCH, H_STD_UNIX, H_STD_SUB, H_STD_ADD, H_UNWRAP_OR, H_DUR_WF, H_DUR_ORD, H_UUID_BUILDER, H_CACHE_GET, H_SAME_FN, H_WRITERS, H_BYTES. |
| T09 | [`t09_commitment_policy_gates.rs`](../../verus-proofs/t09_commitment_policy_gates.rs) | `verification results:: 29 verified, 1 errors` | Partly proved (model level, not the shipped code, under stated hypotheses). The one error is the intentional obligation `lemma_default_suite_equals_spec_default_EXPECTED_FAIL` (finding F1, below). **Partly a consistency check of two hand-typed tables.** The model covers the three functions of `commitment_policy.rs` (`default_algorithm_suite_id`, `allows_for_encrypt`, `allows_for_decrypt`, `:43-87`) through a copy of the C05 suite table (the key commitment flag and the id), the two policy gates of `DefaultCmm` and the order of their steps in `get_encryption_materials` (`default_cmm.rs:85-175`, gate `:97`) and `decrypt_materials` (`:177-253`, gate `:184`), and the spec sentences of `commitment-policy.md` (:79-101) for the three ESDK policies. Proved: the code's key commitment flag equals the spec's Key Commitment column for all 11 suites (True only for `04 78` and `05 78`); for all 3 policies and all 11 suites the model of `allows_for_encrypt` and of `allows_for_decrypt` equals the typed spec statements (the typed Require-Require sentence reads "MUST only support" as exact equality, which is the author's reading and is named in the header as A_ONLY_EXACT); the allowed and rejected sets by id; each policy's default suite passes that policy's encrypt and decrypt gate, so the missing gate on the default in the CMM is harmless for these defaults; `get_encryption_materials` fails at the gate exactly when a requested suite is not encrypt-allowed, whatever the other steps do, the gate cannot fire with no requested suite, and an Ok result has an allowed suite; `decrypt_materials` fails at the gate exactly when the suite is not decrypt-allowed, a rejected suite never reaches the keyring, and the keyring is called only after the gate and the other steps; every outcome occurs (witnesses). **What the table part is worth.** The code table and the spec column are typed twice, and a third typing holds the id lists. Verus checks that the typings agree. It does not check them against the files; a script run once (`t09-copy-check.py`, 41 checks) did that. A consistent error typed into both sides would survive. The repository tests check the same facts on 4 of the 11 suites (`test_commitment_policy.rs:25-43`); the 33-pair check here is wider, and equally dependent on the typing. The part that is more than a table comparison is the order and exactness of the two gates, the boundary facts below, and F1. **Boundary with `SharedCmm::send()` and C07.** `send()` calls the CMM and then the completeness checks on the output alone (`cmm/fluent_builders.rs:168-174`, `:316-322`; `materials_checks.rs:157-190`). It does not read the request's policy, and the materials have no policy field (H_NO_POLICY_IN_MATERIALS, code reading). The model of `send()` is a retyped copy of C07's `cmm_send_enc` and `cmm_send_dec`, over T09's result type; it is not counted as new, and the completeness checks are an abstract boolean here (C07 proves them). In that model an Ok result of the DefaultCmm has an allowed suite, because the gate sits inside the DefaultCmm. A custom CMM (the `Cmm` trait is public) can return a complete result with a disallowed suite, and `send()` passes it. The ESDK refuses it with its own re-check (`esdk/src/materials.rs:202`, `:130`; H_ESDK_REGATE, code reading), but a caller of the MPL alone gets no policy check from `send()`. This is an observation, not a failing obligation. C07 owns the keyring transition check, including "suite unchanged", and the completeness checks; T09 uses the suite rule as one line of its keyring step (H_KEYRING_FRAME) and does not prove the predicate. **Finding F1 (EXPECTED_FAIL, a documented difference between code and spec text).** Under `ESDK.FORBID_ENCRYPT_ALLOW_DECRYPT` the code's default suite is `03 78` (`commitment_policy.rs:48-50`), and `commitment-policy.md:83` names `ESDK.ALG_AES_256_GCM_IV12_TAG16_NO_KDF`, id `00 78`. The code comment (`:45-47`) says the spec text is out of date, and a test pins `03 78` (`test_commitment_policy.rs:89`). The claim "the code's default equals the spec default" fails for Forbid and for no other policy (`lemma_default_equals_typed_spec_iff_not_forbid`), and it is false for the model, not only unproved (`lemma_default_claim_is_false`). The code default signs with ECDSA P-384 and derives with HKDF-SHA384; the spec default has no signature and the identity KDF. Both are non-committing and pass the Forbid encrypt gate, so the allow-table is unaffected. No severity is assigned and no exploit is claimed. Open for the owner: change the spec text or the code. The two Require defaults agree with the spec. It does NOT show that the shipped code has these properties, that TM-MPL-006 or TM-MPL-008 is mitigated (equality of the allow-tables with the spec sentences at model level does not show message authenticity, that the configured policy is the right one, the cryptography of key commitment, the ESDK message checks, or the future caching CMM of the CVE-2026-6550 class), that the spec is right, the DBE policy, the S3EC and DBE suites or unknown suite ids, the ESDK's own gate on the requested or parsed suite before the CMM is called (`esdk/src/encrypt.rs:340`, `decrypt.rs:413`, code reading), or that every call path reaches the gates (a custom CMM does not). Not a duplicate of anything on `Mahnush_Verus`: see "T09 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_CODE_COPY and A_SPEC_COPY (the C05 code and spec tables, copied by hand), A_ID_LISTS (nine plus two ids, typed by hand), A_SPEC_DEFAULTS (the three spec defaults, typed by hand), A_ONLY_EXACT ("MUST only support" read as an exact set), A_NAME_MAP, A_ABSTRACT_STEPS (every other step of the two functions, including a keyring failure, is a boolean the theorems quantify over), A_COMPLETE_ABSTRACT, A_VSTD. Code reading: H_MODEL_MATCH, H_ONE_FORMAT, H_TOTAL_MATCH, H_SINGLE_PREDICATE, H_INPUT_POLICY, H_BUILD_SUITE, H_KEYRING_FRAME, H_SEND_BODY, H_NO_POLICY_IN_MATERIALS, H_ESDK_REGATE, H_ONLY_DEFAULT_CMM. |
| T19 | [`t19_hierarchical_branch_key_binding.rs`](../../verus-proofs/t19_hierarchical_branch_key_binding.rs) | `verification results:: 34 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). The model covers the EDK filter and loop of `HierarchicalKeyring::on_decrypt` (`hierarchical_keyring.rs:734-802`, filter `:752-762`), `resolve_branch_key_id` (`:831-856`), the request one attempt makes in `try_decrypt_edk` and `decrypt_edk_at_version` (`:867-959`) and the EDK that `on_encrypt` writes (`:720-724`). Proved: the filter keeps exactly the EDKs whose provider id is `aws-kms-hierarchy` and whose provider info decodes to the id that `resolve_branch_key_id` returned; every attempted EDK passes it, and an EDK that fails it is not attempted; inserting an EDK that fails the filter anywhere in the list changes nothing (attempted list, requests, winner); every request carries the resolved id and 16 version bytes taken from `ct[28..44]` of an attempted EDK of at least 44 bytes; with no matching EDK nothing is attempted, no request is made and the outcome is `NoMatch`; the resolved id is the static id for every encryption context, or the supplier's answer; given A_UTF8_ROUNDTRIP, a keyring accepts the EDK another keyring emitted exactly when both ids resolved and are equal; under A_CACHE_ECHO and A_KS_ECHO the materials that `unwrap` receives carry the resolved id in the AAD; given A_DDB_KEY the DynamoDB reconstruction echoes the requested id and version. **What this is worth.** In the model, no EDK that names another id is attempted or makes a request. That the shipped loop skips such an EDK before any cache, key store or unwrap call is code reading (H_FILTER_BEFORE_CALLS: the three `continue`s at `:753`, `:757` and `:761` precede the only call at `:764`). The outcome of one attempt is an arbitrary predicate of the EDK alone (A_ORACLE_PER_EDK); the cache contents, the clock, the key store state and the encryption context are not inputs of it. The filter compares the EDK with the supplier's own answer, so the proof shows that the id is used consistently. It does not show that the id is one the application should serve. On decrypt the supplier's input is the message's encryption context, which is not authenticated until a data key is recovered (`default_cmm.rs:198-201`, `:237`). **Stated limits.** The keyring does not compare the materials it gets back with the request (`:926-956`). For `DynamoDbKeyStore` the id and version echo follows from A_DDB_KEY. For a cache hit it is the assumption A_CACHE_ECHO, and T13's BUG-06 pair (witness W6) shows that the cache identifier alone does not give it. W7 shows only that, with no cache hit, materials of another id reach the AAD id when nothing checks the echo (key store arm only). That decrypt fails closed for an EDK relabeled with another id is not shown: the provider info is not in the AAD, and what the AAD binds is T10's F1. The number of key store calls per decrypt is T27, not proved. No gap found, no EXPECTED_FAIL. Observation: no test in `test_aws_kms_hierarchical_keyring.rs` fails when one of the three skip conditions is removed (each removed alone in a copy of `mpl/` under `/tmp`; 58 tests passed each time). It does NOT show that the shipped code has these properties or that TM-MPL-003 is mitigated. Not a duplicate of anything on `Mahnush_Verus`: see "T19 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_STR, A_UTF8 (`dec` and `enc` are arbitrary functions), A_UTF8_ROUNDTRIP (a premise of R8, R9, R10 and R11b, one id at a time), A_SUPPLIER (any function), A_ORACLE_PER_EDK, A_DDB_KEY, A_KS_ECHO, A_CACHE_ECHO. Code reading: H_MODEL_MATCH, H_FILTER_BEFORE_CALLS, H_RESOLVE_ONCE, H_SAME_ARGS, H_ONLY_CALLERS, H_SAME_MATERIALS, H_AAD_SOURCE, H_VER_TEXT, H_KS_PATH. The T01 and T13 definitions are copied (the T19 header lists the blocks and the copied items it does not use); T14 and T20 are not copied. |
| T15 | [`t15_encryption_context_codec.rs`](../../verus-proofs/t15_encryption_context_codec.rs) | `verification results:: 84 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). The model covers `EncryptionContext::to_bytes` (`encryption_context.rs:91-137`) and `from_bytes` (`:145-226`, `utf8` at `:230-239`). Proved: `from_bytes` as a specification and as an executable model with loops takes any byte string, and Verus checks for that model that there is no panic, no out-of-range index and no overflow or underflow, and that the result equals the specification; the decoder returns a context exactly when the context is well-formed (every key and value passes the UTF-8 hook, keys strictly ascending), `to_bytes` can write it (count, key and value lengths below 2^16) and the input is what `to_bytes` writes (`theorem_dec_iff`); decode then encode is the identity on accepted bytes, encode then decode is the identity on well-formed encodable contexts, and one context has one accepted byte string; each kind of non-canonical input is rejected by name (a repeated key at any two positions, a key below an earlier key, a key or value that fails the hook, trailing bytes, every proper non-empty prefix, a count of 0, one byte, a count too large or too small, a length field larger than the bytes left); comparing each key with the previous key only equals strict ascent over all keys (`lemma_chain_iff`). **Partly a consistency check against the spec text.** `ser` is the layout of `structures.md` :137-146 and :165-170, typed once (by T10) and used on both sides, so a wrongly typed layout would survive except where witnesses fix concrete bytes, among them the two BUG-03 byte strings. The UTF-8 test is a hook (A_UTF8_HOOK): the theorems hold for every pure test and UTF-8 itself is not defined. BUG-03 is fixed on main (`e9bde48`) and the model has the fixed behavior. A differential run of the shipped `from_bytes` and `to_bytes` against a Rust transliteration of the specification, on 31,936,244 inputs, found no difference (evidence, not a proof). No gap found, no EXPECTED_FAIL. Observations: the empty key and the empty value are accepted (open for the spec owner; each has one encoding); `to_bytes` has three production callers and `from_bytes` one (the ESDK header reader), and the ESDK writes its header context with its own `write_aad`, which is not modeled. It does NOT show that the shipped code has these properties, panic freedom of the shipped functions, or that TM-MPL-013 or TM-MPL-017 is mitigated: that wrap and unwrap get the same context, that AES-GCM binds it, and that the reproduced context or the ESDK header equals the encrypt-side context are not shown. Not a duplicate of anything on `Mahnush_Verus`: see "T15 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_BYTES, A_UTF8_HOOK, A_STR_ORD, A_STD, A_ALLOC, A_VSTD, A_SPEC_STRICT (no theorem depends on it). Code reading: H_MODEL_MATCH, H_BTREE_LIST, H_STRING_VALID, H_SLICE_LEN, H_PURE, H_ERR_ONE_KIND. The T10 encoding model (11 items) and T20's `bytes_eq` are copied. |
| T11 | [`t11_mrk_match_for_decrypt.rs`](../../verus-proofs/t11_mrk_match_for_decrypt.rs) | `verification results:: 56 verified, 2 errors` | Partly proved (model level, not the shipped code, under stated hypotheses and readings). The two errors are the intentional obligations `lemma_spec_identical_returns_true_EXPECTED_FAIL` (finding F1) and `lemma_code_no_looser_than_spec_text_EXPECTED_FAIL` (finding F2), below. **Partly a consistency check of the code against the spec text.** The target function is 25 lines and the spec text for it is four sentences (`aws-kms-mrk-match-for-decrypt.md` :42-48). The spec side is a second definition written from that text and from `aws-kms-key-arn.md` :35-47 and :72-83, so Verus compares two readings of the same behavior; it is not an independent oracle. The readings are named in the header: A_SPEC_RESOURCE, A_SPEC_INVALID_NOT_MRK, A_SPEC_ARN_ONLY, A_SPEC_LINK, A_SPEC_FIVE_COLONS. The model covers `aws_kms_mrk_match_for_decrypt` (`mrk_match.rs:24-48`), `is_multi_region_arn` (`:52-58`), `is_alias_arn` (`:62-68`) and `is_arn_compatible` (`kms_config.rs:86-94`), and what `parse_arn` accepts. It copies T03's model (36 items, checked by a script) and T17's `Parts`; T03's `spec_mrk_match`, validity model, resolve model and exec model are not copied. Proved without any spec reading: the code returns true exactly when neither input is an alias ARN and either they are byte-equal or both are code-MRK ARNs (six `:` pieces, `arn`, `kms`, a sixth piece starting `key/mrk-`) equal on every piece except the region; the match is symmetric and transitive, an equivalence relation on the strings that are not alias ARNs; every region replica of a code-MRK ARN matches; a string that is not a code-MRK ARN matches only itself; over built ARNs the region is the only free part; `is_arn_compatible` has the four arms, and a `KmsMrKeyArn` configuration accepts, for a code-MRK ARN `c`, exactly the code-MRK ARNs equal to `c` outside the region (a replica is rejected under `KmsKeyArn` and accepted under `KmsMrKeyArn`); on two code-MRK ARNs the match equals "the `ArnParts` from `parse_arn` agree except the region". Proved under the readings (the results for a seven-piece ARN depend on A_SPEC_FIVE_COLONS: R3 to R6, R13, R13b and O2; F1 and F2 name `spec_*` functions but hold under either reading of the colons): the exact set where code and spec text differ, which is D1 (identical alias ARNs, code false and spec true) and D2 (an empty partition, region or account, code true and spec false); on two valid KMS ARNs that are not an identical alias pair the code equals the spec text. **Finding F1 (EXPECTED_FAIL, documented deviation).** The spec says identical identifiers MUST return true (:42); the code returns false for two byte-equal alias ARNs (`mrk_match.rs:25-27`; deviation doc `:14-23`; test `identical_aliases_return_false`, `test_aws_kms_mrk_match.rs:32`). It fails closed. T03 recorded it as O1. **Finding F2 (EXPECTED_FAIL, reading-dependent, no exposure shown).** `is_multi_region_arn` does not require a non-empty partition, region or account, and the spec text requires all three of a valid ARN (`aws-kms-key-arn.md` :40, :42, :43) and does not identify an invalid ARN as an MRK (:76). `arn:aws:kms:us-east-1:111122223333:key/mrk-x` and `arn:aws:kms::111122223333:key/mrk-x` match in the code and not in the spec text read with A_SPEC_INVALID_NOT_MRK. The stored `kms-arn` comes from a DynamoDB record, so the stored side can be malformed without a malformed configuration. T03 shows the KMS `KeyId` is the configured ARN in the pinned modes. T03 recorded it as O2. **Seven-piece ARNs (O2).** `split(':')` needs exactly six pieces and `splitn(6, ':')` in `parse_arn` does not, so an MRK ARN whose resource id holds `:` parses and does not match; the code rejects the pair either way, which is the fail-closed direction. Under A_SPEC_FIVE_COLONS ("a string with 5 `:`" read as exactly five) the spec text rejects it too. Under the other reading the spec accepts it, the code and spec text disagree on a third class (code false, spec true), and the claims that name a `spec_*` function change; the model does not carry that reading. **Not pinned by any claim:** three clauses of `spec_valid_arn` (`aws-kms-key-arn.md` :44, :46, :47) and the reject conditions of `parse_arn` (the `arn` test and the `/` test, `kms_config.rs:33`, `:41`); dropping any of them leaves every claim true. It does NOT show that the shipped code has these properties, that the spec is right, that an alias cannot reach the function on the ESDK decrypt path, or that TM-MPL-004 is mitigated (the stored `kms-arn` being authentic and KMS treating two Region replicas as one key are outside it). Not a duplicate of anything on `Mahnush_Verus`: see "T11 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_STR, A_STD (`split`, `split_once`, `splitn` follow their documented behavior), A_ALLOC, A_VSTD. Readings of the spec: A_SPEC_RESOURCE, A_SPEC_INVALID_NOT_MRK, A_SPEC_ARN_ONLY, A_SPEC_LINK, A_SPEC_FIVE_COLONS. Code reading: H_MODEL_MATCH, H_PURE, H_CALLERS (scope only, no theorem uses it). |
| T22 | [`t22_debug_error_no_secret.rs`](../../verus-proofs/t22_debug_error_no_secret.rs) | `verification results:: 47 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). **Structural.** A Verus model of `Debug` can say only which fields each formatter reads, which types derive or hand-write `Debug`, and what a few hand-written formatters and the `DataKeyInfo` copy do as functions of their inputs. It does not run a shipped formatter. The model has 55 nodes that stand for 143 types of `mpl/src` and `prim/src`. 62 more types with a `Debug` impl are not nodes, because their fields are text, numbers, fieldless enums, `EncryptionContext` or the 2-byte suite id (listed in the run record). Proved, relative to the table, to the labels of which fields are secret and to the foreign reads named in the header: no formatter reads a secret field verbatim, at any delegation depth, including through the cycles of the error types (S1); no type with a secret field derives `Debug` (S2). Of 13 secret fields, 12 sit in types with a hand-written `Debug` (11 are read and print a length, a count, the presence of the value or a fixed text, V1 and V2; the raw AES builder's wrapping key is not read) and one sits in `RawAesKeyringInner`, which has no `Debug`. The key length is printed (W1). For the error payload: `DataKeyInfo::from` copies the provider id and the provider info and never the ciphertext (E1, E2); `Debug` shows id and info (E3); `Display` prints only the distinct provider ids (E4); only `NoMatchingDataKey` keeps the EDK list (E5). **What `NoMatchingDataKey` exposes** (code reading): the provider id and provider info of every EDK of the message, through `Debug` (`error/generated.rs:270-272`) and `encrypted_data_keys()` (`:1591-1593`), and not the ciphertext (`encrypted_data_key.rs:147-151`). The spec marks as secret the plaintext data key, the signing key and the symmetric signing keys (`structures.md` :232, :246, :276, :328, :370) and the raw AES wrapping key (`raw-aes-keyring.md` :75). It does not mark provider info and has no sentence that calls it public, so "provider info is not secret" is a reading (A_SPEC_READ). No secret field reaches a formatter or an error payload in the code read, so there is no EXPECTED_FAIL. It does NOT show that the shipped formatters match the model (the table is a human-reviewed copy), what the `Debug` of a dependency prints (the AWS SDK clients are not examined, A_SDK_CLIENT), that no `format!` message carries a secret (code reading over 101 `format!` and `write!` sites, H_MESSAGES), which bytes are secret (A_SECRET_SET is an input), `Clone` (the MPL secret types derive it), or that TM-MPL-021 is mitigated. The wire types of `mpl/test-server` and `prim/test-server` derive `Debug` over raw key bytes; they are outside the model and no formatter in those crates prints them (code reading, header D11). Mutation checks: model 88 of 88 rejected, claim 29 of 29 rejected, 11 equivalence probes of which 8 survive and are explained (record `.agents/tasks/mpl-batch6-proofs/t22-mutation-run.txt`, not part of the commit). No type is covered by both this proof and ESDK VR-011: see "T22 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_SECRET_SET (which fields are secret), A_CLASS, A_CLASS_GRANT, A_EC_PUBLIC, A_SPEC_READ, A_INFO_PRINT, A_TOKENS, A_SOURCE_DISPLAY. Not examined: A_SDK_CLIENT. Code reading: H_MODEL_MATCH, H_INVENTORY, H_FAMILY_UNION, H_FIELD_COUNTS, H_SECRET_COUNTS, H_STD_DEBUG, H_DERIVE, H_MESSAGES, H_PANIC_MSGS, H_TEST_SERVERS, H_SOURCES, H_DKI_CALLERS, H_BUILDER_CALLERS, H_CACHE_ID, H_DEP_PRK, H_DEP_ALG, H_SHARED_DEBUG, H_TABLE_MATCH. |
| T27 | [`t27_hierarchical_decrypt_call_bound.rs`](../../verus-proofs/t27_hierarchical_decrypt_call_bound.rs) | `verification results:: 51 verified, 1 errors` | Partly proved (model level, not the shipped code, under stated hypotheses) and **provisional**: TM-MPL-025 is unconfirmed (static reasoning, no reproducer), so this result and the rank stay provisional. The one error is the intentional obligation `lemma_constant_bound_on_key_store_calls_EXPECTED_FAIL` (finding F1, R7). The model covers the EDK loop of `HierarchicalKeyring::on_decrypt` (`hierarchical_keyring.rs:734-802`, filter `:752-762`), `try_decrypt_edk` (`:867-898`) and `decrypt_edk_at_version` (`:901-959`). Let n be the number of EDKs in the list, F the EDKs that pass the filter and M the EDKs of F with a ciphertext of at least 44 bytes. Proved for every list, every key store answer and every starting cache: loop iterations are at most n; `try_decrypt_edk` calls are at most |F|, which is at most n; cache reads are at most |M|; key store calls are at most the cache reads, so at most |M|, and at most one per attempt (R1, R2). The cache can only lower the count: a usable or wrong-kind entry makes no call, a repeated request after a successful read and put makes none, and a failed key store call or put leaves the cache unchanged, so the same request calls again (R4a to R4d). If the key store and the put always work, the calls are at most the number of distinct cache identifiers among the requests of M (R4e, R4f). **No constant bound** (the failing obligation, R7): for every K, K+1 copies of one EDK whose version the key store does not know make K+1 calls (R6, R6b), and n EDKs that name n different versions make n calls (R5; W1 for n up to 65535, the largest count the ESDK message format carries). R5 needs three premises: no entry for those versions in the starting cache, an injective cache identifier (A_CID_INJ) and no unwrap that succeeds. The obligation is not weakened, assumed or commented out. T19's loop and request model and T14's cache and time model are copied, not imported (7 blocks, checked line by line by a script). The model counts calls. It does not count time, DynamoDB capacity or KMS cost, and it has no eviction, storm-tracking cache, moving clock or concurrency (dropped branches D1 to D17 in the header). **What the ESDK side does to the claim** (code reading of `Mahnush_Verus`): for a decrypt through the Rust ESDK or its C++ shim, the list is parsed from the message header first. It has at most 65535 entries (a `u16` count) and at most `max_encrypted_data_keys` when the caller sets that optional value; its default is no limit. Direct MPL callers get no check, and the AWS Database Encryption SDK and the Amazon S3 Encryption Client are not covered by an ESDK check (their code is in neither tree, and whether they limit the count was not checked). So "no constant bound" is a statement about the MPL API. The result does not show that TM-MPL-025 is real, exploitable or mitigated, and it does not judge whether 65535 reads per decrypt is acceptable. Mutation checks: 116 mutants (58 model, 58 claim) all rejected, 11 equivalence probes survive and are explained (record `.agents/tasks/mpl-batch6-proofs/t27-mutation-run.txt`, not part of the commit). Not a duplicate of anything on `Mahnush_Verus`: see "T27 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_STR, A_UTF8, A_CID, A_CID_INJ (premise of R5), A_KS_ORACLE, A_PUT_ORACLE, A_UNWRAP_ORACLE, A_DIGEST_CR (named, no theorem uses it), A_ONE_READING, A_CACHE_MAP, A_STORE_WORKS (premise of R4e only), A_TIME (T14's time premises, copied). Code reading: H_MODEL_MATCH, H_FILTER_BEFORE_CALLS, H_LOOP_SHAPE, H_ONE_CALL_SITE, H_NO_MPL_LIMIT, H_STORE_COST, H_RESOLVE_ONCE, H_VER_TEXT, H_CACHE_GET, H_STD_*. ESDK code reading, premise of no theorem: H_ESDK_ORDER, H_ESDK_DEFAULT, H_FORMAT_U16. |
| T25 | [`t25_cpp_shim_handles.rs`](../../verus-proofs/t25_cpp_shim_handles.rs) | `verification results:: 31 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). **The Rust half only. Nothing on the C++ side is proved.** The model re-types the handle reads of the shim crate (`esdk/shims/aws-esdk-cpp/src/lib.rs`, this repository's copy): 8 handle types, 6 raw-pointer fields, 8 read sites (R1 to R8) and 4 `unsafe` expressions (`:774`, `:1640`, `:1641`, `:1732`); the counts are checked by grep (H_COUNTS). Proved, relative to the model: every one of the eight read sites goes through a null check first. A null required handle (keyring at `:1345`, `:1389`, `:2013`, `:2056`; key store at `:1723`) gives a `Validation` error and no dereference. A null optional handle (KMS client `:1640`, DynamoDB client `:1641`, cache `:1732`) gives "not supplied" and no dereference. A non-null pointer is dereferenced once, at that address (S4, S9, S10). S9 covers one call of each of the six functions that read a handle, in the order of the theorem. Rust half of `Keyring::adopt` (`into_keyring_handle`, `:2059-2066`): given A_BOX_NEW (assumed: `Box::new` returns a non-null address that no live handle holds), adding it as a raw-owned allocation keeps the heap invariant, in which every live allocation is non-null with exactly one owner (S11). Non-null and unique are the assumption passed through, not derived. **Not proved, caller obligations and C++ code:** the validity of a non-null pointer (A_VALID: a non-null dangling pointer passes every check and is dereferenced); the C++ half of `adopt` (`EncryptionSDK.cpp:556-562`, `from_raw` at `:561`), which checks nothing (CO1 to CO6: the pointer came from `into_keyring_handle`, it is adopted at most once, it has the Rust `Keyring` type, the keyring owns its dependencies, the caller does not use the pointer afterwards, and a custom keyring keeps its own dependencies alive); the 17 C++ dereferences of a `rust::Box` (`EncryptionSDK.cpp` :449, :457, :469, :479, :487, :519, :520, :576, :580, :613, :645, :663, :680, :698, :705, :719, :726), which have no null check and are not modeled (preconditions, assumed, per site: CO7 for all 17, that the `std::shared_ptr` the expression dereferences first is non-null, which is `impl_` of the wrapper or `cfg.impl_` at `:449` and `:479`; CO1 only for the four keyring sites `:613`, `:645`, `:663`, `:680` and only for a keyring made by `adopt`; the other 13 boxes come from `create_*` bridge calls, so CO1 does not apply to them; CO7 is code reading of `EncryptionSDK.h` and not a documented obligation); and the nine reference-typed parameters of the bridge functions (a Rust reference is non-null by type, and `cxx` builds it from a C++ reference, A_CXX, not examined). S6 (the model of `adopt` under CO1 and CO2), S7 and W1 and W2 are about the file's model of C++ steps, not about the C++ code. Code reading: `lib.rs` has no `Box::from_raw`, `mem::forget` or release of a raw handle (H_NO_FREE), so Rust code never uses a handle after releasing it. No EXPECTED_FAIL: the code shows no dereference in `lib.rs` that is not null-dominated. It does NOT show that the shipped shim has these properties, or that TM-MPL-024 is mitigated (the threat covers dangling, forged and double-owned handles). Scope by build: the model covers the build with all default Cargo features. With fewer features some sites do not exist (the key store ones need `kms` and `ddb`), and no feature adds a site; this is code reading of the `#[cfg]` lines, and no build with fewer features was run. CO8 (code reading, not modeled): the shim's README says the shim must not be used across `fork()`, a call that copies a running process; the README gives no reason, and the rule is about the whole process, not one handle. Refreshed after main's C++ shim changes: the shim was re-read at main `ffed590`, and every line number was re-checked. Mutation checks: model 68 (66 rejected, 2 survive, m26 and m27, both explained), claim 12 of 12 rejected, 13 equivalence probes all accepted (record `.agents/tasks/mpl-batch6-proofs/t25-mutation-run.txt`, not part of the commit). No ESDK proof covers the shim: see "T25 against Mahnush_Verus" in `docs/mpl-verification-targets.md`. | Assumed: A_VALID, A_BOX_VALID, A_BOX_NEW, A_PTR_ADDR, CO1 and CO2 (used as `requires`), CO3 to CO8 (listed, not modeled), A_CXX (not examined). Code reading: H_MODEL_MATCH, H_COUNTS, H_STD_AS_REF, H_NO_FREE, H_NONZST, H_CAST, H_ADOPT_NO_CHECK, H_CPP_FORWARDS, H_BORROW_SCOPE, H_SITES_SAME. |
| T16 | [`t16_malformed_input_panic_sites.rs`](../../verus-proofs/t16_malformed_input_panic_sites.rs) | `verification results:: 25 verified, 0 errors` | Proved (model level, not the shipped code, under stated hypotheses). **A classified list of panic sites plus eight small models. The list is not proved complete.** The list has 30 site numbers (S01 to S30; S09 has two rows) in the non-test code of `mpl/src` and `prim/src`. Class (c), reachable from untrusted bytes or strings: none. Class (a), covered by an earlier proof: 11 rows. Class (b), guarded: 10 rows. Rows that are both (b) and (d): 2 (the prim sites S12 and S13). Class (d), not reachable from untrusted input: 8 rows. The file models the sites that no earlier proof models: S02 (`hierarchical_keyring.rs:879-892`, deferred by T19 and T27), S05 (`raw_aes_keyring.rs:460-471`), S09b (`mrk_match.rs:54-57`, `:64-67`), S10 (`kms_config.rs:33-54`), S11 (`cache_entry_identifier.rs:62-64`), S15 (`branch_key_store.rs:719`), S16 (`kms_ops.rs:70`) and S17 (`key_store/encryption_context.rs:81`, `:151`, `:165`). Proved, relative to the models: for every byte string, list of segments or map, the guard in front of each index, slice or `expect` holds, so the panic construct is not reached. S11 holds only under the assumption A_AWSLC_SHA384 (the aws-lc SHA-384 output is 48 bytes). The prim sites S12 to S14 are cited, not re-proved: they are proved in the `prim` crate on `Mahnush_Verus` only. No EXPECTED_FAIL was written, because no site is class (c). The known reachable panics (BUG-01, BUG-05(a)) do not come from untrusted bytes and are recorded elsewhere. | Assumed: A_BYTES, A_STD, A_ALLOC, A_AWSLC_SHA384. Code reading: H_MODEL_MATCH, H_INVENTORY, H_NO_DATA_ERR, H_CALLER_DIGEST, H_ONLY_CTOR, H_CONST_KEYS, H_NO_OTHER_INSERTS. Dropped branches D1 to D8 are in the file header |
| T26 | [`t26_transient_secret_buffers.rs`](../../verus-proofs/t26_transient_secret_buffers.rs) | `verification results:: 48 verified, 7 errors` | Partly proved (model level, not the shipped code, under stated hypotheses). **Structural. The model has no memory contents. It does not show that any byte is zero. It shows which type owns each secret-holding buffer when each exit path of its function ends.** For each buffer the model keeps the owner (a wiping type: `Zeroizing`, a `#[derive(Zeroize, ZeroizeOnDrop)]` type, or a type whose `Drop` calls `zeroize`; or a plain `Vec<u8>` or `[u8; N]`), whether it holds a secret, and whether the path drops it, hands it out bare or leaves it held. A path is clean when no plain buffer that holds a secret is dropped or handed out. The header inventory (part 6) lists 39 buffers of `mpl/src` and `prim/src` with file and line, owner, exits and class. Proved, relative to the model and the hypotheses: `derive_branch_key` keeps the derived key in a `Zeroizing` on both exits (T04's H_WIPE as a model result); the six `Drop` impls that call `zeroize` do so after the secret is written; `RawAesKeyringBuilder::build` (7 exits), `BeaconKeyMaterialsBuilder::build` (4 exits) and the key-store record function (9 exits) end with the key in a wiping owner; `unwrap` has 4 Err exits with no plain secret (one relies on A_AEAD_OPEN_CLEARS) and returns a bare `Vec` on Ok; each of the three bare hand-offs (`unwrap`, `decrypt_branch_key`, `ecdsa_generate_keypair`) is moved into a wiping type by every in-repo caller before any exit (H_CALLER_MOVES); on every Err exit of `aes_encrypt` the caller's `Vec` is the old content followed by the message (the prim half of BUG-07(a); the same fact is proved on the real code on `Mahnush_Verus` as VR-014). The 7 errors are the 7 intentional `*_EXPECTED_FAIL` obligations, each with a `*_claim_is_false` companion and a named witness. Five are exits of a function that put a secret into a plain buffer first: F1 `raw_aes_keyring.rs:489-495` (wrong-length `continue` in `on_decrypt`, BUG-10), F2a `raw_aes_keyring.rs:162-177` and F2b `branch_key_wrap.rs:192-207` (an `aes_encrypt` Err, BUG-07(a) caller impact; T04 O1), F5 `prim/src/ecdsa.rs:387`, `:391-397` (private-key `Vec` on the length-check Err; BUG-05 concerns the same function) and F6 `branch_key_materials.rs:183`, `:186` (new: the builder takes the key into a plain `[u8; 32]`, then `encryption_context` can return Err). F7 (new) is a setter that replaces a key already set (`raw_aes_keyring.rs:303`, `:311`; `beacon_key_materials.rs:129`, `:137`, `:153-154`, `:162`): the old `Option<Vec<u8>>` is dropped as a bare value. F4 is not a plain buffer: an expired `LocalCmc` entry keeps its materials (which wipe on drop) until it is read, pruned in the tail window (default 1 entry, `local.rs:69`) or evicted. The 3 hand-offs, the `aes_decrypt` Err exits and the Err of `generate_random_data_key` are not obligations (the last is an observation, because what a failed `generate_random_bytes` writes was not read). **F4 and T23.** T26 covers only whether an expired entry's secret materials stay resident until read. T23 (capacity and TTL invariants, not yet proved) is not proved here: the model has no capacity, TTL bound or LRU invariant. **Not shown:** that any byte is zero; copies by the compiler or allocator (`Vec` growth, moves, stack and register copies, swap, `[u8; 32]` is `Copy`); panics and unwinding; async cancellation; core dumps; third-party internals (aws-lc-rs `EcdsaKeyPair`, AWS SDK `Blob`); that the triggers of F1, F2, F5, F6 and F7 can fire (code reading, stated at each finding). TM-MPL-015 is not shown mitigated. | Assumed: A_ZEROIZE_ON_DROP, A_ZEROIZE_CALL, A_AEAD_OPEN_CLEARS (aws-lc-sys 0.45.0 `aead.c:310`), A_AWS_LC_BUFFER. A_RAND_FAIL_CONTENT was not read. Code reading: H_MODEL_MATCH, H_AES_VEC_SHAPE, H_CALLER_MOVES, H_NO_GAP, H_NO_REALLOC, H_TAKE_OPTION, H_STRUCT_ORDER, H_CALLEE_INFALLIBLE, H_ARC_LAST, H_LRU_ORDER, H_NO_BACKGROUND, H_NOT_SECRET. Dropped branches D1 to D14 are in the file header |

Canonical status strings (the same text is in each YAML `proof_status` field and in the `Proof status` column):

- T02: Partly proved (model level, not the shipped code, under stated hypotheses): 21 verified, 1 errors
- T03: Proved (model level, not the shipped code, under stated hypotheses): 39 verified, 0 errors
- T05: Proved (model level, not the shipped code, under stated hypotheses): 33 verified, 0 errors
- T01: Proved (model level, not the shipped code, under stated hypotheses): 52 verified, 0 errors
- T13: Partly proved (model level, not the shipped code, under stated hypotheses): 42 verified, 1 errors
- T04: Proved (model level, not the shipped code, under stated hypotheses): 45 verified, 0 errors
- T06: Partly proved (model level, not the shipped code, under stated hypotheses): 28 verified, 4 errors
- T24: Proved (model level, not the shipped code, under stated hypotheses): 19 verified, 0 errors
- T10: Partly proved (model level, not the shipped code, under stated hypotheses): 55 verified, 1 errors
- T12: Proved (model level, not the shipped code, under stated hypotheses): 20 verified, 0 errors
- T20: Proved (model level, not the shipped code, under stated hypotheses): 45 verified, 0 errors
- T18: Proved (model level, not the shipped code, under stated hypotheses): 40 verified, 0 errors
- T17: Partly proved (model level, not the shipped code, under stated hypotheses): 47 verified, 1 errors
- T07: Proved (model level, not the shipped code, under stated hypotheses): 53 verified, 0 errors
- T14: Partly proved (model level, not the shipped code, under stated hypotheses): 48 verified, 1 errors
- T09: Partly proved (model level, not the shipped code, under stated hypotheses): 29 verified, 1 errors
- T19: Proved (model level, not the shipped code, under stated hypotheses): 34 verified, 0 errors
- T15: Proved (model level, not the shipped code, under stated hypotheses): 84 verified, 0 errors
- T11: Partly proved (model level, not the shipped code, under stated hypotheses and readings): 56 verified, 2 errors
- T22: Proved (model level, not the shipped code, under stated hypotheses): 47 verified, 0 errors
- T27: Partly proved (model level, not the shipped code, under stated hypotheses; provisional because TM-MPL-025 is unconfirmed): 51 verified, 1 errors
- T25: Proved (model level, not the shipped code, under stated hypotheses; the Rust half only, the C++ half is a caller obligation and is not proved): 31 verified, 0 errors
- T16: Proved (model level, not the shipped code, under stated hypotheses; the site list is not proved complete): 25 verified, 0 errors
- T26: Partly proved (model level, not the shipped code, under stated hypotheses; structural, it shows which exit paths end in a wiping type and does not show that any memory is zero): 48 verified, 7 errors

**Scores are unchanged.** Scores, ranks, coverage gaps, feasibility, severity and the quick-wins list in this document record the pre-proof prioritization and were not changed by these proofs. A model-level proof is not a proof of the shipped code, and re-scoring would be arbitrary. Coverage gaps will be recalculated when a proof is linked to the shipped code (for example with `cargo verus` on the crate, or by moving the logic into `verus!`). T01 stays at 8.96 (rank 1, gap 0.8) and T13 at 4.41 (gap 0.7); neither is a quick win. T04 stays at 4.48 (rank 4 in this file, rank 8 overall, gap 0.7, effort 1 week); it is not a quick win. T06 stays at 4.20 (rank 7 in this file, rank 11 overall, gap 1.0, effort 1 week); it is not a quick win. T24 stays at 1.20 (rank 26 in this file, rank 32 overall, gap 0.5, effort 1 day); it is not a quick win. T10 stays at 2.88 (rank 12 in this file, rank 16 overall, gap 0.6, effort 1 week) and T12 stays at 2.88 (rank 14 in this file, rank 18 overall, gap 0.6, effort 1 week); neither is a quick win. T17 stays at 1.92 (rank 19 in this file, rank 25 overall, gap 0.8, effort 1 week), T18 stays at 1.92 (rank 20 in this file, rank 26 overall, gap 0.8, effort 1 week) and T20 stays at 1.68 (rank 22 in this file, rank 28 overall, gap 0.7, effort 1 week); none is a quick win. T07 stays at 3.84 (rank 8 in this file, rank 12 overall, gap 0.8, effort 1 week), T14 stays at 3.78 (rank 9 in this file, rank 13 overall, gap 0.6, effort 1 week) and T09 stays at 2.56 (rank 15 in this file, rank 20 overall, gap 0.4, effort 1 week); none is a quick win. T19 stays at 1.92 (rank 21 in this file, rank 27 overall, gap 0.6, effort 1 week), T15 stays at 1.92 (rank 18 in this file, rank 24 overall, gap 0.4, effort 2 weeks) and T11 stays at 2.88 (rank 13 in this file, rank 17 overall, gap 0.6, effort 2 weeks); none is a quick win. T27 stays at 3.78 (rank 10 in this file, rank 14 overall, gap 0.9, effort 1 week), T22 stays at 1.60 (rank 23 in this file, rank 29 overall, gap 0.5, effort 1 week) and T25 stays at 1.44 (rank 24 in this file, rank 30 overall, gap 0.6, effort 1 week); none is a quick win.

### Findings from the proofs

- **G1 confirmed formally (T02).** The code accepts a branch-key record that lacks `create-time` and `hierarchy-version`: the outcome is identical with or without them (`lemma_g1_code_ignores_fields`, `lemma_g1_witness_accepted_without_fields`), and the spec property fails as `lemma_g1_spec_soundness_FAILS`. The code is more permissive than the spec, never stricter (`lemma_g1_spec_completeness`).
- **O1, DEV-ALIAS (T03).** Two byte-identical alias ARNs fail the code's MRK match, where the spec text matches. This is a documented deviation, stricter than the spec, and unreachable for any configuration `build()` accepts (H_BUILD).
- **O2 (T03).** The model of ARN validity accepts an ARN with empty partition, region and account, which is looser than the spec. It does not affect the T03 property (the KMS `KeyId` is the configured ARN either way). It is a conformance gap in config validation.
- **F1 (T05).** The spec does not state the KBKDF fixed-info layout `"aws-kms-hierarchy" || 0x00 || salt(16) || 00 00 01 00` (38 bytes, 32-byte output). This is a spec gap, not a code defect.
- **T01: no gap found at model level.** The write-time EC, the EC KMS binds (the AAD) and the EC the reconstruction reads are equal for a record written under one EC, and KMS Decrypt with that AAD returns the generated key (T01-C, `theorem_three_way`). Nothing is left failing. The KMS leg rests on the assumption A_KMS (KMS binds the EC given at generate and at the ReEncrypt destination, and accepts Decrypt only for an equal EC), which Verus does not check. The claim that `create_key` and `version_key` pass one EC to both KMS and `item_from_ec_and_enc` (H_SAME_EC) is code reading.
- **O1 (T01, code reading plus the proved agreement).** The reconstruction reads its attributes from `build_auth_ec` (`branch_key_store.rs:132`), while KMS authenticates `build_authenticated_encryption_context` (`kms_ops.rs:49`). They are two separately written functions with no shared code. T01-A proves they agree today. An edit to one alone, for example dropping `tablename`, would let the reconstruction read attributes KMS did not authenticate. Verus rejects six mutants of the model (a dropped `tablename` in either builder, an item that keeps `tablename`, a Decrypt that accepts any AAD, a ReEncrypt that checks the wrong EC, a rotated ACTIVE EC that keeps the old type; record in `.agents/tasks/t01-t13/t01-mutations.txt`). These checks cover edits to the model only, not edits to the code.
- **O2 to O5 (T01).** O2 (proved, `theorem_sn_tag_not_authenticated`): the DynamoDB S or N tag is not authenticated, and no consumer sees it. O3 (proved at model level): an item attribute named `tablename` is ignored and replaced by the reader's name in both builders. O4 (proved): T01 holds for items with or without `create-time` and `hierarchy-version`, so G1 stays a T02 finding. O5: rollback of an authentic older record is outside the property (TM-MPL-005 non-goal), because an older record's EC is genuine and T01-E accepts it.
- **BUG-06 confirmed formally (T13).** At model level the cache identifier preimage of `build_cache_identifier` is injective for the two call shapes if and only if every input field is free of `0x00` (`theorem_t13_iff`; `theorem_t13_iff_identifier` for the identifiers, under A_DIGEST_CR for the if half; the only-if half needs no assumption). The BUG-06 collisions are proved for the encrypt scope and for the decrypt scope (`lemma_bug06_witness_collides`). The spec property for all inputs, with no NUL precondition, is the intentional expected-FAIL obligation `lemma_bug06_injectivity_without_nul_precondition_EXPECTED_FAIL` (postcondition not satisfied at `t13_cache_identifier.rs:1019`). `lemma_bug06_failing_claim_is_false` shows the claim is false, not only unproved. The obligation is not weakened, assumed or commented out.
- **Fix options at model level (T13).** The NUL-free precondition (BUG-06 fix option 1) gives injective identifiers under A_DIGEST_CR (`lemma_nul_free_precondition_gives_identifier_injectivity`). A length-prefixed encoding (fix option 2) is injective for all inputs with no NUL precondition, under A_DIGEST_CR and H_LEN_FITS (every field shorter than 2^32 bytes, which a real fix must check), and the BUG-06 pairs separate (`lemma_lp_*`, `theorem_lp_*`). This is a model of a proposed fix, not a statement about the shipped code. Encrypt and decrypt identifiers never coincide (`lemma_scope_separation`), and the pairing of scope byte and version (H_SCOPE_PAIRING, code reading) is needed for part of the proof (`lemma_pairing_is_needed`).
- **Limits (T13, code reading).** The version string is a hyphenated UUID and cannot contain `0x00` (H_VERSION_NO_NUL), so in the realistic form the NUL-free condition is on the partition id, the logical key store name and the branch key id (`theorem_t13_iff_realistic`). The only-if direction builds a colliding partner as a tuple of byte fields. When the NUL is in the partition id, the partner's name takes the bytes after the NUL, which may not be valid UTF-8, so the proof does not decide that every NUL-bearing configuration has a realizable partner (H_BYTES). The ASCII BUG-06 examples do exist. The proof does not show that a deployment can be configured to collide (BUG-06 states the preconditions: a Shared cache and attacker-influenced NUL-bearing values). The layout is modeled as shipped and equals the layout the spec mandates, so the defect is in the spec text too.
- **T04: no gap found at model level.** On every call that returns Ok, `wrap` makes two separate generator calls, the 16-byte salt and then the 12-byte IV (a call can fail before or after the draws). The salt goes to the KDF and the IV to AES-GCM, and the output is `salt ‖ IV ‖ version ‖ ciphertext ‖ tag` with `60 + n` bytes (`t04_branch_key_wrap.rs`, R1 to R4; the `16 + n` tail rests on A_AES). No expected-FAIL obligation is included, because no code gap against the spec steps S1 to S6 was found. Every `ensures` is partial correctness (`r is Ok ==> ...`): nothing proves that `wrap` can return Ok.
- **T04, what is not proved (TM-MPL-012).** The proof does not show that the salt or the IV is fresh, random, unpredictable or unique, and it does not show that two calls use different salts or IVs. Freshness comes from the random number generator in aws-lc-rs (`rand::fill`, called by `generate_random_bytes`), which a model must assume. The model assumes only A_RNG: each call fills the whole buffer or fails, and each successful call is logged once, with nothing assumed about the values. A generator that returns zeros every time meets A_RNG (`toy_generate_random_bytes`). A_RNG_FRESH (uniform, independent draws) is not assumed, not used and not proved. The collision bound for random salts and IVs and the yearly rotation advice of TM-MPL-012 stay a probabilistic argument. The only distinctness result is conditional (R8): if the draws of two calls differ (H_RNG_DIFFERS, a premise that is never established), the outputs differ. `wrap_twice` shows that two calls use four distinct log positions, which does not mean four different values.
- **T04, limits.** The `60 + n` length rests on A_AES, and the shipped `debug_assert_eq!` (`branch_key_wrap.rs:209`) that would catch a violation is compiled out in release builds. `unwrap` parses the version field but never uses it (`_version`, `:254`), so R6 and R7 show only that the layout carries it, and they cover the layout, not the plaintext round trip. The ghost log covers one call chain, and the aws-lc-rs generator is process-global (H_NO_STATE, code reading). The wiping of the derived key (H_WIPE) is code reading, not proved.
- **T04, O1 (code reading, low, not a proof obligation).** If `aes_encrypt` returns Err after it has appended the message, `output` can hold a clear copy of the data key, and `wrap` drops it as a plain `Vec<u8>` without wiping it. The two argument-shape checks cannot fail in `wrap` (types), so only a failing seal reaches this; which inputs make aws-lc-rs fail was not examined. The model has no memory contents, so no honest expected-FAIL obligation can be written for it. This is the `wrap` caller impact already recorded under BUG-07(a) and T26. T26 models this path as finding F2b and the derived key's wipe (H_WIPE) as result R1; T04 itself is unchanged.
- **T04, mutation checks.** Verus rejects 18 of 19 mutants of the model (swapped offsets, one generator call reused for both draws, a zero salt or a zero IV in the KDF or AES call, swapped call order, a wrong length constant, an ignored salt-draw failure and others; record in `.agents/tasks/t04-verus/mutations.md`). One survives: a `wrap` that always returns Err (MA), because every `ensures` is partial correctness. These checks cover edits to the model only, not edits to the code.
- **BUG-01 confirmed formally (T06).** At model level the `SystemTime + Duration` addition does not panic when the Duration is within a safe bound, and it panics for configurations the builders accept. On the 64-bit Unix range (A_TIME_RANGE, assumed), `ttl = Duration::MAX` is accepted by `HierarchicalKeyringBuilder::build` and panics at `hierarchical_keyring.rs:702` and `:945` for every clock reading from the Unix epoch on (`lemma_bug01_keyring_counterexample`). `ttl = i64::MAX` seconds panics too, and `1e15` seconds does not (`lemma_bug01_keyring_counterexample_i64_max`, `lemma_keyring_1e15_is_fine`), which matches the BUG-01 log. `in_flight_ttl = Duration::MAX` with `grace_interval = 1 s` is accepted and panics at `storm_tracking.rs:333` on a second get at the same instant (`lemma_bug01_site_333_counterexample`). `grace_interval = in_flight_ttl = Duration::MAX` is accepted and panics at `:680` (`lemma_bug01_site_680_counterexample`). The property "no panic for every accepted configuration" is stated as four intentional expected-FAIL obligations, one per site: `lemma_bug01_site_702_no_overflow_for_any_accepted_ttl_EXPECTED_FAIL` (postcondition not satisfied at `t06_systemtime_add_overflow.rs:614`), `lemma_bug01_site_945_..._EXPECTED_FAIL` (`:629`), `lemma_bug01_site_333_..._EXPECTED_FAIL` (`:649`) and `lemma_bug01_site_680_..._EXPECTED_FAIL` (`:668`). They are not weakened, assumed or commented out. The code is unchanged and BUG-01 is still open.
- **T06, safe bound.** If `d.secs + 1 <= hi - t.secs`, the addition does not overflow (`theorem_safe_bound`, and per site `theorem_sites_safe`). On whole seconds the bound is exact (`lemma_bound_is_tight`). It depends on A_TIME_RANGE: the same Duration can be safe on one range and panic on a smaller one (`lemma_threshold_depends_on_range`, with an illustrative smaller range, not a named platform). The platform range of `SystemTime` is assumed, not proved.
- **T06, the lock consequence (modeled, relative to A_MUTEX).** One boolean models the storm-tracking state mutex. The additions at `:333` and `:680` run with its guard alive (code reading, H_STATE_LOCKED_SITES). In the model a panic there poisons the mutex. After that, every later `get_cache_entry` or `put_cache_entry` that gets past the local-cache step returns Internal, for any sequence of calls in between (`theorem_poison_is_persistent`, `theorem_bug01_poisons_storm_cache`, `theorem_bug01b_poisons_storm_cache`). `delete_cache_entry` and `update_usage_metadata` do not take that lock and are unaffected (`lemma_other_ops_unaffected`). Nothing in `mpl/src` clears the flag (H_NO_CLEAR). The result needs unwinding (H_UNWIND); with `panic = "abort"` the process ends instead. The two keyring sites panic with no lock held (H_NO_LOCK_KEYRING). Not modeled: the inflight map, pruning, the wait loop, other panic sources, the contents of the local cache.
- **T06, proposed fixes (model level, not shipped).** Fix A (BUG-01 option 1, an error from `checked_add` at each site) agrees with the shipped model wherever that does not panic and returns the error exactly where it panics (`theorem_fixed_add_agrees`, `theorem_fixed_classify_agrees`, `theorem_fixed_handles_counterexamples`). It cannot poison the lock, because an `Err` return releases the guard normally under A_MUTEX (`lemma_fixed_never_poisons`; this covers the four additions only). Fix B (BUG-01 option 2, an upper bound in the builders) with an illustrative bound of 100 years, a clock cap of the year 3000 (A_NOW_CAP) and the 64-bit Unix range gives no overflow at any site (`theorem_fix_validate_no_overflow`, `lemma_fix_validate_holds_on_unix64`). Fix B is sound only relative to A_TIME_RANGE and A_NOW_CAP (`lemma_fix_validate_depends_on_range`). A bound on the builder values alone, without A_NOW_CAP, leaves the expected-FAIL obligations failing (mutant M21). The `:702` obligation verifies once both a bound on ttl and a bound on the clock are added (mutant M13). The constant is an owner decision (BUG-01 question 2). BUG-01 option 3 (saturate) is not modeled.
- **T06, scope notes (code reading).** The only `SystemTime + Duration` additions in `mpl/src`, `prim/src` and `esdk/src` are the four sites. The grace period is only used with `checked_sub` (`within_grace_period`, `storm_tracking.rs:661-669`), which cannot panic. `sleep` goes to `tokio::time::sleep`, not to a `SystemTime` addition. Neither is in the model. `:333` needs an inflight entry and a non-zero grace interval that has not elapsed. `:680` needs an inflight entry. Both are reachable with a large Duration (BUG-01b, c). The clock override of the storm-tracking builder is a `test-utils` seam; in production the clock is `SystemTime::now`.
- **T06, mutation checks.** 23 variants of the model were run (record in `.agents/tasks/t06-verus-proof/mutation-record.md`). Verus rejects 20: a wrong safe bound, a std algorithm without the carry check, a wrong site (`:333` adding the grace interval), saturating instead of panicking, dropped preconditions, a lock that does not poison or does not persist, a wrong range, a wrong comparison and others. One variant (M13, the repair: a bound on ttl and on the clock added to the `:702` obligation) makes that obligation verify, as predicted. Two survive: M19b (`>` changed to `>=` at the `:322` elapsed check, in the shipped and the fixed model together) and M20 (the zero `in_flight_ttl` check dropped), because no claim depends on either. Some edits (a dropped `:322` check, a wrong operand at `:680`, a changed `:322` comparison in one model only) are caught only by the comparison with the separately written fix model, not by a lemma about the shipped model alone. These checks cover edits to the model only, not edits to the code.
- **T24: no gap found at model level.** The code check is a case-sensitive byte prefix test (`raw_aes_keyring.rs:360`, constant `:52`). It is not narrower than either spec sentence. S1 (`spec/framework/keyring-interface.md` :83-86) is a prefix rule on the key provider ID, which equals the namespace in the code. S2 (`spec/framework/raw-aes-keyring.md` :22, change log 0.3.0) is an equality rule, and the code is stricter. Proved for all byte strings: every namespace that starts with `aws-kms` is rejected by `build`; `build` is Ok exactly when the four fields are set, the namespace is not reserved and the key length matches; the provider ID of every EDK a built keyring emits has no `aws-kms` prefix (relative to H_EDK_ID); a built keyring never tries an EDK whose provider ID has that prefix (relative to H_DECRYPT_FILTER). `theorem_matches_s1` is a consistency check: the model predicate is the spec sentence written as a predicate, true by construction. The prefix test is small, and the tests in `mpl/tests/test_raw_aes_keyring.rs` (:769 and below) cover the same facts on examples. Nothing is left failing, and no EXPECTED_FAIL obligation was written.
- **T24, O1: the accepted set (observation, not a gap).** The check accepts any namespace that does not begin with the exact bytes `61 77 73 2d 6b 6d 73`. The proof shows by witness that the empty string, `aws-km`, `aws_kms`, `xaws-kms`, a leading space, `AWS-KMS`, `Aws-Kms`, a string with U+2010 in place of the hyphen and a string starting with a Cyrillic `a` are accepted. Every ASCII case variant that is not byte-equal builds an Ok keyring. Both spec sentences name the lowercase string and ask for no case folding or normalization. The in-crate consumers compare exactly (`raw_aes_keyring.rs:192`, `hierarchical_keyring.rs:752`; code reading, H_CONSUMERS). A consumer outside this repository that compared case-insensitively is the documented TM-MPL-001 exclusion. This proof does not mitigate or close it.
- **T24, what is not shown (TM-MPL-001).** That the shipped code has these properties. That TM-MPL-001 is mitigated: one check, at one constructor, of one keyring type is modeled, and caller-implemented `Keyring` types and direct construction of EDKs are not. Validity of the key name or wrapping key beyond the length equality, the AES-GCM wrap, and decryption. The empty namespace is accepted by this check; whether that is acceptable is outside T24.
- **T24, mutation checks.** 18 variants of the model were run (record in `.agents/tasks/mpl-four-proofs/t24-mutation-run.txt`). Verus rejects 15. Three survive, all predicted: a typo in the tail of a KMS provider ID (only the first seven bytes matter to any claim), the upper bound of `lower` (used only in a hypothesis) and the stored key name (no claim reads it). These checks cover edits to the model only, not edits to the code.
- **T10, F1: the branch-key AAD has no length or separator before the branch key id (finding, intentional EXPECTED_FAIL).** The layout is `label(17) || id || version(16) || serialized context`. A longer id can absorb the first bytes of the version and context that follow a shorter id. `lemma_collision_iff` gives the exact condition: for `|id1| <= |id2|`, the AADs are equal exactly when `id1` is a prefix of `id2` and `version1 || context1` equals the rest of `id2` followed by `version2 || context2`. Two different triples can share an AAD only if the ids differ in length. For a fixed id, or for ids of equal length, the AAD is injective. Concrete pair: id `b`, version `41424344-4546-4748-494a-4b4c4d4e4f50`, context `{"k": "v"}`, against id `bABCDEFGH`, version `494a4b4c-4d4e-4f50-0001-00016b000176`, empty context; both give the same 42 bytes (`lemma_cross_bkid_collision_witness`, proved for the model). The unconditional claim is the failing obligation `lemma_aad_injective_all_inputs_EXPECTED_FAIL` (postcondition not satisfied at `t10_compute_aad_uuid.rs:1316`), and `lemma_aad_injective_claim_is_false` shows the claim is false, not only unproved. It is not weakened, assumed or commented out.
- **T10, F1 confirmed once on the shipped function (a code run, not a proof).** A scratch crate outside the repository (`/tmp/t10-confirm`, `aws-crypto-mpl` by path with feature `test-utils`) called `__test_internals::aws_kms::compute_aad` on the pair above. The two outputs are byte-equal. That is one input pair on one build. The layout is fixed by the spec (`aws-kms-hierarchical-keyring.md` :337-342, the id is "Variable" with no prefix), so the code follows the spec and this is not a code versus spec mismatch. No severity is assigned and no exploit is claimed. Whether the collision matters depends on H_KEY_SEPARATION (different ids and versions give different AES-GCM keys), which the target text relies on, which is not used by the proof and was not examined. T13 BUG-06 is the same family (no delimiter between variable fields) in a different structure, the cache preimage with 0x00 separators; the two are not duplicates and no bug report was changed.
- **T10, what is proved besides F1.** `compute_aad` is Ok exactly when the version is a canonical 36-byte hyphenated string and the context serializes (version error first). `to_bytes` is injective on the lists it can serialize. The UUID round trip bytes to string to bytes is the identity for every 16-byte input. The gate accepts exactly the canonical strings in either hex case, so the string round trip holds only on lowercase strings (O2), and two version strings that differ in case give the same AAD (O1). The crate's branch-free hex test equals the model's `hexval` (bit-vector proof). The output of the formatter is `-` and lowercase hex only. The layout theorem is a consistency check against the spec table. Executable models of the two codec functions, `to_bytes` and `compute_aad` are checked by Verus against the specs, with no overflow or out-of-range index.
- **T10, observations (not gaps).** O1 the gate accepts upper and lowercase hex while the key store sort key is built from the string; what the key store does with an uppercase string was not examined. O3 the gate checks the shape, not the UUID version digit, while `structures.md` :406 says the stored version MUST be a v4 UUID (the spec sentence is on the stored value). O4 `unwrap` parses the ciphertext version bytes and discards them (`_version`, `branch_key_wrap.rs:254`); its AAD uses the materials' version string. O5 `lemma_format36_alphabet` is a model proof of the fact T13 labels H_VERSION_NO_NUL (T13 is not edited).
- **T10, what it does for T04.** T04 passed the results of `compute_aad` and `uuid_str_to_16_bytes` into its model of `wrap` as values (H_AAD_PURE). T10 gives the value each returns for all inputs, and shows that the AAD version field is the same 16 bytes `wrap` writes into the ciphertext. H_AAD_PURE is not discharged by proof: it is reduced to H_MODEL_MATCH for these functions and to H_UUID_PARSE and H_UUID_FMT for the `uuid` crate (code reading). T04 is not edited.
- **T10, what is not shown (TM-MPL-013).** That the shipped code has these properties (the code run above covers one pair). That TM-MPL-013 is mitigated: the AAD being a function of its inputs, injective for a fixed id and built by one function on both sides is a property of the model. `EncryptionContext::from_bytes` and its round trip (a model proof exists in T15; see the T15 entries in this section). That the materials' version string matches the one the key store was asked for (H_VERSION_FLOW, code reading). AES-GCM, the KDF, panic freedom, error values and text. The braced and URN forms of `Uuid::parse_str`. That the 17 label bytes spell `aws-kms-hierarchy`: they are typed twice and Verus checks the copies agree, so a mutant that changes both survives; the bytes were compared with the shipped constant by reading and by the code run.
- **T10, mutation checks.** 45 variants of the model were run (local record `.agents/tasks/mpl-batch2-proofs/t10-mutation-run.txt`, not part of the commit). Verus rejects 44. One survives, as predicted: the label bytes changed in both copies. No other survivor and no equivalent mutant was identified. These checks cover edits to the model only, not edits to the code.
- **T12: no gap found at model level.** The model of `merge_reproduced_encryption_context` (`default_cmm.rs:273-304`) satisfies the spec sentences it was checked against (`cmm-interface.md` :157-159, :172-174, :178-182). Verus proves: Ok exactly when the two contexts agree on every shared key; a conflicting key at any position fails the merge; an error names a real conflict and it is the first one in the enumeration; on Ok the result is the union with no message entry lost or changed and every reproduced entry present; the required keys are exactly the reproduced keys that are not message keys and are all keys of the result; the verdict, the merged context and the required keys do not depend on the iteration order. Nothing is left failing, and no EXPECTED_FAIL obligation was written.
- **T12, how much it is worth.** The function is one loop and the characterization proof is a short induction. Part of the result is a consistency check against the spec text, because the union and required-keys statements restate the spec sentences without the loop. The parts with more weight: the loop never overwrites a message entry (the `ec.insert` result is discarded in the code, so an overwrite would be silent); the exact required-key set; order independence of the verdict and the result; equality with `union_prefer_right` in both argument orders, which is the target's `formal_spec`.
- **T12, order (observation, not a gap).** The code does not claim order independence, and `grep -i order` finds nothing in `default_cmm.rs`. Iteration is ascending (`encryption_context.rs` :11-12, :74), so the shipped function names the smallest conflicting key. The key named in the error depends on the order (`lemma_error_key_depends_on_order`); the verdict and the result do not. The error text is not modeled.
- **T12, O2: the verification key can come from the reproduced context (observation, not a gap, no exploit claimed).** The signing-suite branch of `decrypt_materials` reads `aws-crypto-public-key` from the merged context (`default_cmm.rs:206-`). By the union, that key is present when either input has it. If the message context lacks it and the reproduced context carries it, the verification key is taken from the reproduced context. The reproduced context is the decryptor's own input. The spec says only that the encryption context includes the reserved key (`cmm-interface.md` :151-152) and does not say which context. Recorded so the reader of the union result knows it also reaches that branch.
- **T12, what is not shown (TM-MPL-017).** That the shipped code has these properties (H_MODEL_MATCH, code reading). That TM-MPL-017 is mitigated: the threat text is "drops or alters bound context", and the proof says the model of the merge drops and alters nothing of either input. It does not show that the decrypt AAD equals the encrypt AAD; that needs the encrypt side, the reproduced context the caller passes, the keyring AAD, the ESDK header parse (T15, VR-003) and the C07 transition checks, none of which is modeled. Also not shown: `BTreeMap` and `BTreeSet` behavior (A_MAP, A_ITER), string comparison and UTF-8 (A_STR), the rest of `decrypt_materials`, and the spec's MAY sentence at `cmm-interface.md` :161-163 (the code does not implement it; it is a MAY, not a gap).
- **T12, mutation checks.** 40 variants of the model and of its claims were run (local record `.agents/tasks/mpl-batch2-proofs/t12-mutation-run.txt`, not part of the commit). Verus rejects all 40. One further probe survives and is equivalent: the lookup in the growing result context instead of the original message context verifies unchanged, because a key added by the merge carries the reproduced value and cannot conflict later. So the proof cannot tell the two readings of `default_cmm.rs:285` apart, and H_LOOKUP_ORIGINAL is code reading. These checks cover edits to the model only, not edits to the code.
- **T20: no gap found at model level.** The model of `serialize_provider_info` (`raw_aes_keyring.rs:129-142`) and `decryptable_edk_iv` (`:191-219`) satisfies the spec sentences it was checked against (`raw-aes-keyring.md` :99-107, :207-216). Verus proves: the layout `key_name || be32(128) || be32(12) || iv`; `decode` is `Some(iv)` exactly when the provider id equals the namespace, the IV has 12 bytes and the info has that shape, and `None` exactly for five named reasons; the round trip for a 12-byte IV at spec level and for the executable models; injectivity of the encoding for 12-byte IVs and rejection across keyrings (another keyring accepts an EDK exactly when namespace and key name both match, including names of different lengths and names that are prefixes of each other); rejection of every field value other than 128 and 12, including values larger than the buffer; and, for the executable decode on any provider id and any info, no panic, no out-of-bounds index and no overflow (for the model). Nothing is left failing, and no EXPECTED_FAIL obligation was written.
- **T20, how much it is worth.** Part of the result is a consistency check against the spec text: `lemma_layout` and `theorem_decode_iff` restate the table and the attempt conditions and show the code-shaped model equals them. They would not catch a wrong spec. The parts with more weight: totality of the executable decode on arbitrary bytes (a slice range, an addition or a `try_into` that could fail is checked by Verus for the model); injectivity and cross-keyring rejection; the per-reason rejection of malformed input, including a length field that claims more bytes than the buffer holds (the decoder never uses a length field to size a read). A mutant that changes a width or a constant consistently in both encode and decode is caught only by `lemma_layout` and two witnesses, which hold the literal bytes `00 00 00 80` and `00 00 00 0c`, typed from the spec and the code constants.
- **T20, observations (not gaps).** O1: the spec table has no length field for the key name, so the code takes the name from the keyring and requires the total length to be exactly name + 20. That makes the filter exact. It is stricter than the spec text, which is silent about trailing bytes. O2: the IV length is checked in `serialize_provider_info` only by `debug_assert!` (`:130-134`, compiled out in release builds). In release, a non-12-byte IV would be written with the constant 12 in its length field, and no keyring would accept it (`lemma_non_12_iv_never_accepted`). The only caller, `wrap_data_key`, passes a 12-byte IV (H_CALLER_IV, code reading), so there is no gap today. It matters only if a second caller is added. O3: an empty key name is accepted by `build` and works in the codec. O4: when the provider id matches and the info is malformed, the recorded error text says "did not match the keyring, expected key provider id ..." (`:451-454`). That is diagnostic text only.
- **T20, what is not shown (TM-MPL-023, TM-MPL-011, TM-MPL-001).** That the shipped code has these properties: the functions are not inside `verus!`, `std` behavior is assumed (A_STD), and nothing detects a later edit. That any of the three threats is mitigated. TM-MPL-023: the model has no panic path, which says nothing about the shipped functions, and the rest of `on_decrypt` (ciphertext split at `:467-469`, AES-GCM, plaintext key length, error text) is not modeled. TM-MPL-011: the codec returns the IV it was given; that the IV given to `aes_encrypt` is the one serialized and that the decoded IV is the one given to `aes_decrypt` is code reading (H_IV_FLOW), and IV randomness or uniqueness is not proved by T07 either (assumed there as A_RNG). TM-MPL-001: `decode` accepts only when the provider id equals the namespace; the namespace check in `build` is T24, and downstream components that compare ids case-insensitively are out of scope. The ESDK header writes provider info with a 2-byte length; that is another function and is only noted in the proof file.
- **T20, mutation checks.** 90 variants of the model and of its claims were run (local record `.agents/tasks/mpl-batch3-proofs/t20-mutation-run.txt`, not part of the commit). Verus rejects all 90. Three equivalence probes survive, as expected: the tag check and the IV-length check swapped, `n + 20` written instead of `n + 4 + 4 + 12`, and the length check before the provider-id check. Each gives the same result as the original code. These checks cover edits to the model only, not edits to the code.
- **T18: no gap found at model level.** The model of the inline derivation in `version_key` (`branch_key_store.rs:706-721`) rewrites exactly three keys. DECRYPT_ONLY: `type` becomes `branch:version:` + v, `create-time` becomes ts, `version` is removed. ACTIVE: the DECRYPT_ONLY context, then `version` becomes `branch:version:` + v and `type` becomes `branch:ACTIVE`. Every other key keeps its presence and value: `branch-key-id`, `kms-arn`, `hierarchy-version`, `tablename`, every `aws-crypto-ec:` entry and any attribute the format does not name. Verus proves this for any old context, v and ts, with no premise on the old context. It also proves: the two new contexts differ only at `type` and `version`, so the two Put items have different primary keys; each rewrite is real (relative to H_SORT_KEY); for any custom name, including `type`, `version`, `kms-arn`, `tablename` and `enc`, the stored key `aws-crypto-ec:` + name is not a rewritten key and is kept (`version_key` never inserts a custom key, so it needs no collision check); the new ACTIVE context has the same (`branch-key-id`, `type`) as the old one, so the conditional Put targets the item that was read (relative to H_SORT_KEY); both contexts carry `tablename` equal to the logical name, and the written attribute maps have no `tablename` or `enc` (relative to H_NO_ENC and H_ITEM); for an old context built by `active_encryption_context`, the derivation equals the builders' output on the same input with the new ts and v, also after repeated rotations (relative to H_OLD_BUILT and A_ITER). Nothing is left failing, and no EXPECTED_FAIL obligation was written.
- **T18, how much it is worth.** Part of the result is a consistency check: T18-A to T18-F and T18-J partly restate the spec item lists, and T18-L restates the YAML `formal_spec` in its own operation order and shows it is the same map as the model. The parts with more weight: the frame has no premise on the old context (`version_key` does not run the reconstruction, so a malformed old record is rotated, and the frame holds anyway); the check that no custom name can collide with a rewritten key; the primary keys of the two written items; and the agreement with the builders. The two `rotate_*` definitions come from T01 K7 and the builders from C01; T18 copies them (the header says so, and a script compares each copied block with its source: 14 checks, 0 failures). T18 does not restate T01's `theorem_version_key`.
- **T18, observations (not gaps).** O2: attributes the format does not name are carried verbatim into both new records. The spec is silent on this. O3: `hierarchy-version` is the stored value, not the spec's literal 1; the two are equal for every record `create_key` writes. O4: the spec's `kms-arn` item line says "configured KMS Key", while an earlier sentence says the stored ARN MUST NOT change. They differ only for a mismatched MRK. The code follows the MUST NOT sentence, and the model has no ARN input, so the configured and the resolved ARN cannot reach `kms-arn`. O5: `version_key` does not run the reconstruction on the old record. The old `version` value is in neither new context; it lives on in its own DECRYPT_ONLY record, which this function does not touch.
- **T18, what is not shown (TM-MPL-016).** That the shipped code has these properties (H_MODEL_MATCH, H_ONLY_THESE_OPS and H_OLD_EC are code reading). That TM-MPL-016 is mitigated: the DynamoDB conditional writes (`:743`, `:752`), the race, the self-authentication ReEncrypt and the KMS binding are not modeled. That the old record is authentic (T01). The format of v and ts, which is opaque. T18-J and T18-K hold only for an old context built by the builders (H_OLD_BUILT, assumed, not read from the code); T18-A to T18-I do not need it.
- **T18, mutation checks.** 106 variants of the model and of its claims were run (local record `.agents/tasks/mpl-batch3-proofs/t18-mutation-run.txt`, not part of the commit). Verus rejects 105. One survives: `stored_attrs` no longer drops `enc` (s06). It is equivalent under H_NO_ENC, because the theorem's input never contains `enc`; dropping that premise instead (c23) is rejected. Five equivalence probes (reordered inserts and removes) also survive, as expected. These checks cover edits to the model only, not edits to the code.
- **T17, F1: MrDiscovery rewrites the region of every accepted ARN, not only MRK ARNs (finding, BUG-04, intentional EXPECTED_FAIL).** The model covers the Discovery and MrDiscovery arms of `resolve_key_store_arn` (`kms_ops.rs:96-103`), `reject_alias_arn` (`:118`) and `rewrite_arn_region` (`:144`). Verus proves that Discovery returns the record verbatim exactly when the ARN parses and its resource type is not `alias`, that MrDiscovery accepts and rejects exactly the same records, and that for every accepted record and a colon-free configured region MrDiscovery returns the record's parts with only the region replaced. The claim that a parsed, non-alias, non-MRK record comes back unchanged is the failing obligation `lemma_bug04_region_rewritten_only_for_mrk_EXPECTED_FAIL` (postcondition not satisfied). `lemma_bug04_counterexample` and `lemma_bug04_claim_is_false` prove as ordinary lemmas that the claim is false, not only unproved: with configured region `us-west-2`, the record `arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab` gives `arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab`. `lemma_witness_strings` checks those strings against the BUG-04 reproducer text character by character. `lemma_nonmrk_unchanged_iff_same_region` gives the exact failing set: a non-MRK record comes back unchanged only when its region already equals the configured one. The obligation is not weakened, assumed or commented out. The shipped function gave the same output in the BUG-04 re-check (`.agents/tasks/bug-recheck/logs/recheck04.log`); that run was not repeated here.
- **T17, no prefix test on this arm.** The target's property states the intended behavior (the region is rewritten only for `key/mrk-` ARNs) and already says the code fails it. To be exact about the code: `rewrite_arn_region` rebuilds the ARN with the new region for every ARN that passes the alias check. The only `starts_with("key/mrk-")` is in `is_multi_region_arn` (`mrk_match.rs:57`), which the key store does not call for Discovery or MrDiscovery. BUG-04 says the same. The model follows the code; the prefix test appears only in the fix model.
- **T17, spec conflict.** The property comes from non-normative text (`branch-key-store.md` :168 and :204, "Any MRK ARN discovered will be changed to this region before use") and from Dafny parity. The one normative sentence (:669) has no MRK qualifier, and the shipped arm follows it literally. BUG-04 rates the bug Low and fail-closed, and this proof does not change that. It adds that the failing set is exactly the non-MRK records whose region differs from the configured one.
- **T17, fix model.** The model of BUG-04 option 1 as written (A_FIX_MODEL; it is not code) proves the same claim (`lemma_bug04_fix_region_rewritten_only_for_mrk`), so the counterexample is removed. It accepts and rejects exactly the records the shipped arm does (`lemma_fix_same_accept_set`), agrees with the shipped arm where the code's MRK test holds, and still rewrites a real MRK ARN whose id has no `:`. This shows the fix is consistent at model level. It does not show that the fix is the right fix or that its code exists.
- **T17, observations (not gaps).** O1: an unparseable ARN is an error before the rewrite, so the claim is about parseable ARNs only. O2 (proved with a witness): the fix gate `is_multi_region_arn` needs six `:`-separated pieces, so it is false for an MRK ARN whose id holds `:`; the shipped arm rewrites such a record and the fix model would not. Whether a real KMS key id can look like that was not examined. O3 (proved with a witness): neither arm tests the service, so an `s3` ARN is accepted by Discovery and rewritten by MrDiscovery. O4: `MrDiscoveryBuilder::build` checks only that a region was given, so the region-rewrite theorems take a colon-free region as a premise (H_REGION_CFG, code reading). O5: with the fix, a non-MRK record keeps its own region in the `KeyId`.
- **T17, what is not shown (TM-MPL-007).** That the shipped code has these properties (H_MODEL_MATCH, code reading). That TM-MPL-007 is mitigated: record authenticity and the KMS-side behavior are not modeled, and the bug fails closed at KMS, which was not run. That the returned value is the KMS `KeyId` (H_CALLER, code reading, not used by any theorem). That `is_mr_arn` equals the real MRK rule beyond A_MRK_SPEC, the author's reading of `aws-kms-key-arn.md` :41 and :72-83. An executable model: there is none.
- **T17, mutation checks.** 77 variants of the model, of the fix model and of the claims were run (local record `.agents/tasks/mpl-batch3-proofs/t17-mutation-run.txt`, not part of the commit). A variant counts as rejected when Verus fails to compile it or when the set of failing functions differs from the baseline's, so a variant that makes the intentional failure disappear is rejected too. All 77 are rejected. Four equivalence probes survive, each explained in `t17-mutations.md`: `seg.len() < 6` against `!= 6`, associativity of `cons`, and two edits to a parse-error arm of the rewrite that is unreachable after the alias check. The first run found two weaknesses, now fixed: the typo `alia` for `alias` survived, so `lemma_words_are_the_code_words` now pins the six words to string literals (a typo made in both the `seq!` and the literal would still survive); and a weakened EXPECTED_FAIL that only added a premise did not fail, so that variant now also calls `theorem_mrdiscovery_rewrite`. These checks cover edits to the model only, not edits to the code.
- **T07: no gap found at model level.** The model of `wrap_data_key` and the generator calls of `on_encrypt` (`raw_aes_keyring.rs:146`, `:151-183`, `:399-416`, `:535-545`), the key-length gate of `build` (`:350-390`) and the EDK body of `on_decrypt` (`:449-495`) shows that, on Ok, `wrap_data_key` makes one 12-byte generator call and the logged bytes are both the AES-GCM IV and the IV in the provider info; that the same keyring's decoder returns exactly those bytes; that the length preconditions of `aes_encrypt` and `aes_decrypt` hold at the call sites on every modeled path; and that `unwrap_edk` reads the layout the wrap wrote and reaches `aes_decrypt` with the wrap's IV, key, ciphertext and tag. No EXPECTED_FAIL obligation was written, because the code shows no gap and a failing obligation would have to be invented.
- **T07, how much it is worth.** The result is about the structure and data flow around the draw, not about the draw. **IV freshness is assumed, not proved.** A_RNG says only that the buffer keeps its length and that an Ok call is logged once; it says nothing about the values, and A_RNG_FRESH is neither assumed nor used. The only distinctness result is conditional: IF the draws of two calls differ (A_RNG_DIFFERS, never established) THEN the two provider infos differ. The part T20 left as code reading (H_IV_FLOW) is checked for the model. The AES contracts are assumptions (A_AES from T04; A_AESD new, with its four `requires` taken from aws-lc-rs 1.18.1 and A20 of `Mahnush_Verus`). "One generator call per wrap" counts the call sites of the model and depends on H_NO_DRAW_PRIM (code reading). Part of the key-length result is a table (16, 24, 32).
- **T07, observations (not gaps).** O1 (BUG-07(a) caller impact): a plaintext data key can stay in the caller's `Vec` after an `aes_encrypt` Err; not modeled (no memory contents); T26 (F2a). O2 (BUG-10): the un-wiped `plaintext_dk` in `on_decrypt`; not modeled; T26 (F1). O3: prim does not check the tag length of `aes_decrypt`, and it checks only that the plaintext buffer is not shorter than the ciphertext (`plain < cipher`, `prim/src/lib.rs:215-221`), not that the two lengths are equal; the keyring meets both by construction, and a second caller would have to do the same. O4: the key length is checked once, in `build`, and relied on at both AES call sites. The reliance is sound for the model given H_KEY_IMMUTABLE and H_BUILD_ONLY (code reading); the BUG-07 section of `docs/verus-proofs-report.md` on `Mahnush_Verus` reaches the same conclusion by code reading.
- **T07, what is not shown (TM-MPL-011).** That the shipped code has these properties (H_MODEL_MATCH, code reading). That TM-MPL-011 is mitigated: the birthday bound, the 2^32 usage bound and the rotation advice are not touched, and the keyring keeps no wrap counter (H_NO_STATE, code reading). That no other code draws from the generator (H_NO_DRAW_PRIM, code reading). AES-GCM correctness and the plaintext round trip (A_AEAD_RT is not assumed). That every shipped keyring came through `build` (H_BUILD_ONLY, H_KEY_IMMUTABLE; Verus checks the composition for the model only). The dropped branches: the `debug_assert!` on the IV length (`:130-134`), the Err arm of `EncryptedDataKey::build` (`:183`, H_EDK_BUILD) and the early `InvalidMaterials` return of `on_decrypt` when the materials already hold a plaintext data key (`:427-432`). The `on_decrypt` loop and its error choice, the AAD serialization, zeroization, threads. That `wrap_data_key` returns Ok (all `ensures` are partial correctness).
- **T07, mutation checks.** 156 variants of the model and of its claims were run (local record `.agents/tasks/mpl-batch4-proofs/mutation-run-t07.txt`, not part of the commit). Verus rejects 150, including a dropped `kr.inv()` and a dropped no-overflow premise on each of `on_encrypt_edk`, `wrap_twice` and `wrap_then_unwrap_layout`, and a dropped no-overflow premise on `build_then_wrap`; each fails at the inner call. The key-length reliance of `build_then_wrap` is `build_model`'s own `ensures`, tested by the b-group. Six probes written to survive do survive: three dropped `requires` of the assumed AES contracts (a weaker contract cannot fail a caller), the `Ok ==> inv` clause of the model of `build` dropped alone (redundant given the other three clauses; dropped together with the key clause it is rejected), the IV buffer written as an array, and the serialize and AES calls swapped (both equivalent in behavior).
- **T14, F1: a creation time in the future counts as fresh (finding, intentional EXPECTED_FAIL).** `cache_entry_within_limits` (`hierarchical_keyring.rs:989-995`) computes `now.duration_since(creation_time).unwrap_or(Duration::ZERO)` and compares it with the TTL. `duration_since` returns `Err` when the creation time is later than `now`, the elapsed time becomes zero, and `0 <= ttl` holds for every TTL. `theorem_future_creation_is_fresh` proves that such an entry is accepted for every TTL; `lemma_future_creation_example` gives a concrete case (clock 1_700_000_000 s, creation one hour later, TTL 1 s). The obligation `lemma_future_creation_rejected_EXPECTED_FAIL` states the claim that would hold if the owner decides to reject such an entry; Verus rejects it, and the example shows it is false for the model. It is not a spec mismatch: the spec formula `time.now() - cacheEntryCreationTime <= ttlSeconds` is true for a negative difference, and the spec is silent on this case. It is not shown to be exploitable: the keyring never writes a future creation time against its own clock, so it needs a wall-clock step back after the write (an entry is then accepted for `ttl + delta` of real time, `theorem_clock_set_back_extends_window`) or an entry put by other code with cache access (the TM-MPL-010 residual). The threat model already records this case as its finding F4 (code reading, `hierarchical_keyring.rs:991-994`, TM-MPL-010); the proof confirms the behavior at model level. The cache's own freshness test is also one-sided (`expiry_time > now`, `mpl/src/cmc/local.rs:145`), but it reads the cache's injectable clock, not the keyring's `SystemTime::now()`. Whether to reject is an owner decision; the code would need the `Err` of `duration_since` to make the gate return false, and this task changed no code. No severity is assigned.
- **T14, what the proof adds beyond the BUG-09 regression test.** The test (`on_encrypt_ttl_compares_the_full_duration`, `mpl/tests/test_aws_kms_hierarchical_keyring.rs:1547`) runs the shipped code at two points (age 1.0 s and 1.8 s, TTL 1.5 s, encrypt path). The proof adds, at model level: the answer for every instant, TTL and creation time; the inclusive boundary to one nanosecond; for a whole-second TTL, the exact window `(ttl, ttl + 1 s)` on which the a1e23d7 check and the current one differ, with the original reproducer as a witness; monotonicity in the reader's TTL; the future-creation case (F1); and the decrypt call site, by H_SAME_FN (code reading). The test adds what the proof cannot: it runs the shipped code and the real clock, and it detects a later edit. The proof does not replace it. BUG-09 stays Fixed.
- **T14, observations (not gaps).** O2: a wrong-kind entry inside the reader's TTL window makes the call fail until the window ends (it fails closed and does not repair); it needs a foreign writer at a keyring identifier. O3: the kind gate checks the variant only, so a confusion between two branch keys (BUG-06) is not seen (`lemma_kind_gate_blind_to_bug06`). O4: the default partition id can contain 0x00, so T13's NUL-free precondition does not hold for it in general. O5: the BUG-09 regression test covers the encrypt call site; a grep for `ttl`, `expired` and `stale` in `test_aws_kms_hierarchical_keyring.rs` found no TTL test on the decrypt path. Both sites call the same two functions (H_SAME_FN, code reading). A probe outside the proof (`rustc` 1.95.0, macOS arm64) gave `Ok` and `Duration::MAX` for the widest `SystemTime` difference (`UNIX_EPOCH + (i64::MAX s + 999999999 ns)` minus `UNIX_EPOCH - 2^63 s`) and `Err` for a creation time one hour ahead; it is not evidence in the proof.
- **T14, what is not shown (TM-MPL-010).** That the shipped code has these properties (H_MODEL_MATCH, code reading). That TM-MPL-010 is mitigated or open: the residual (a user `Cmc` that returns anything, an operator who shares a cache) stays, and A_FOREIGN_RESOURCE_ID is a premise. That the gate and the put read one clock value (A_ONE_READING). The `Err` returns at the call sites (cache read, key store call, entry `build()`, put). Concurrent interleavings of the cache read and the put, the cache's own expiry and eviction, and the end-to-end window of the clock-step result with them. Which `BranchKey` entry a keyring gets (BUG-06, T13). Entropy quality and that two keyrings get different partition ids. That the `uuid` crate does what H_UUID_BUILDER says. That the clock is monotone. Panic freedom of `now + ttl` (BUG-01, T06, open). That cached entries carry no suite or commitment state (code reading of `mpl/src/cmc/entry.rs`).
- **T14, mutation checks.** 115 variants of the model and of its claims were run (local record `.agents/tasks/mpl-batch4-proofs/mutation-run-t14.txt`, not part of the commit). A variant counts as rejected when it fails to compile or when the set of failing functions differs from the baseline's, so a variant that makes the intentional failure disappear is rejected too. Verus rejects 112, including a gate that reads the entry's expiry time instead of its creation time. Three equivalence probes survive: a narrower time range (a stronger assumption), the lookup written with the two checks nested the other way, and `duration_since` with `>` instead of `>=` (at equal instants `None` mapped to zero and `Some(0)` give the same elapsed value).
- **T09, F1: the Forbid default suite differs from the spec text (finding, intentional EXPECTED_FAIL).** Under `ESDK.FORBID_ENCRYPT_ALLOW_DECRYPT` the code's default suite is `03 78` (`commitment_policy.rs:48-50`). `commitment-policy.md:83` names `ESDK.ALG_AES_256_GCM_IV12_TAG16_NO_KDF`, whose id in `algorithm-suites.md` is `00 78`. The code comment (`:45-47`) says the spec text is out of date, and `test_commitment_policy.rs:89` pins `03 78`. `lemma_default_suite_equals_spec_default_EXPECTED_FAIL` states that the code default equals the spec default; Verus rejects it, and it fails for Forbid only (`lemma_default_equals_typed_spec_iff_not_forbid`). The code default signs with ECDSA P-384 and derives with HKDF-SHA384; the spec default has no signature and the identity KDF (`lemma_forbid_default_differs_from_typed_spec`). Both are non-committing and pass the Forbid encrypt gate (`lemma_forbid_default_stays_inside_the_policy`), so the allow-table is unaffected. This is the difference already recorded in the threat model for TM-MPL-006 (the `03 78` default is a documented deviation from the spec). No severity is assigned and no exploit is claimed. Open for the owner: change the spec text or the code. The two Require defaults agree with the spec.
- **T09, how much it is worth.** Part of the result is a consistency check of two hand-typed tables: the code's suite table and policy arms (copied from C05 and typed from `commitment_policy.rs`) against the spec's Key Commitment column and policy sentences (copied from C05 and typed from `commitment-policy.md`), over a finite domain of 3 policies times 11 suites, with a third typing of the id lists. Verus checks that the typings agree. It does not check them against the files (a script, run once, did). A consistent error typed into both sides would survive. The repository tests check the same facts on 4 of the 11 suites for each policy (`test_commitment_policy.rs:25-43`), so 7 of the 9 non-committing ids have no test; the 33-pair check is wider than the tests and equally dependent on the typing. The typed Require-Require spec sentence reads "MUST only support" as exact equality, which is the author's reading and is named in the header as A_ONLY_EXACT. More than a table comparison: the order and exactness of the two gates in `DefaultCmm`, the `send()` boundary facts, and F1.
- **T09, the `SharedCmm::send()` and C07 boundary.** `send()` calls the CMM and then the completeness checks on the output alone (`cmm/fluent_builders.rs:168-174`, `:316-322`; `materials_checks.rs:157-190`). It does not read the request's policy, and the materials have no policy field (code reading). For the DefaultCmm, the policy is enforced by the gate inside `get_encryption_materials` and `decrypt_materials`, so an Ok result through the model of `send()` has an allowed suite. A custom CMM can return a complete result with a disallowed suite and `send()` passes it. The ESDK refuses it with its own re-check (`esdk/src/materials.rs:202`, `:130`; code reading). A caller of the MPL alone gets no policy check from `send()`. This is an observation, not a failing obligation. C07 owns the completeness checks and the keyring transition check, including "suite unchanged"; T09 uses that rule as one line of its keyring step and does not prove it. `cmm_send` in T09 is a retyped copy of C07's `send()` model, marked as a copy.
- **T09, observations (not gaps).** O1: the default suite is not run through the encrypt gate in `get_encryption_materials`; harmless, because each default passes its own policy's gate. O2: the gate error and several later errors are all `Kind::Validation` (`default_cmm.rs:99, :115, :186, :209, :217, :226`); only the message differs. O3: `test_cmm_algorithm_suite_override.rs` shows the ESDK accepting a CMM-chosen suite that differs from the requested one when the policy allows it. O4 (doc correction, made in this step): the YAML property of VR-2026-T09 named the spec's Forbid default as `0x0014`. The spec names `ALG_AES_256_GCM_IV12_TAG16_NO_KDF`, whose id is `00 78`; `00 14` is the 128-bit NO_KDF suite. The text now says `0x0078`.
- **T09, what is not shown (TM-MPL-006, TM-MPL-008).** That the shipped code has these properties (A_CODE_COPY, A_SPEC_COPY, H_MODEL_MATCH). That TM-MPL-006 or TM-MPL-008 is mitigated: equal allow-tables at model level do not show message authenticity, that the configured policy is the right one, the cryptography of key commitment, the ESDK message checks, or the future caching CMM (CVE-2026-6550 class). That the spec is right. The DBE policy, the S3EC and DBE suites, and unknown suite ids. The ESDK's own gate on the requested or parsed suite before the CMM is called (`esdk/src/encrypt.rs:340`, `decrypt.rs:413`; code reading). That every call path reaches the gates. The keyring, the completeness checks, the merge, the signing key, the builders, panics, error kinds and text, concurrency. That the code comment about the Dafny `Defaults.dfy` is true (not checked).
- **T09, mutation checks.** 98 variant files were run (local record `.agents/tasks/mpl-batch4-proofs/t09-mutation-run.txt`, not part of the commit), counted in three kinds. 68 model mutants (a table cell, a policy arm, a default, an id list, a step of the two gates including the keyring step, the model of `send()` or of the ESDK re-check) are all rejected; only these can show that the proof notices a model error. 22 claim mutants (a flipped conclusion, an added or dropped premise, the EXPECTED_FAIL lemma weakened, a wrong spec-side fact in the F1 example) are all rejected; they show that the claims are not vacuous and say nothing about the model. Eight probes survive: three equivalent rewrites, two unread columns of the copied tables, one unused copied function, and two edits of the copied `cmm_send` (the completeness verdict ignored, a CMM error relabelled), which T09 makes no claim about (C07 owns them).
- **T19: no gap found at model level (TM-MPL-003), no EXPECTED_FAIL.** Against the property of the target (only EDKs that name the keyring's own branch key id are attempted, and the request carries that id) the model and the code agree (`F0` in the header). The facts below are things the code shows that the property does not state. None is written as a failing obligation.
- **T19, how much it is worth.** The result is about the filter and the loop in the model: the three-part filter (`hierarchical_keyring.rs:752-762`), the loop (`:751-772`), the id that `resolve_branch_key_id` returns, the request one attempt makes, and the EDK `on_encrypt` writes. That the shipped loop skips an EDK before any cache, key store or unwrap call is code reading (H_FILTER_BEFORE_CALLS). The model has no arithmetic, so there is no executable model. One attempt succeeds or not as an arbitrary predicate of the EDK (A_ORACLE_PER_EDK), so nothing is said about the cache contents between attempts, the clock, the key store state or the encryption context. Nine dropped branches are listed in the header (D1 to D9): a plaintext key already present, a resolve error, a ciphertext under 44 bytes, cache read, key store, entry build, put and unwrap errors collapsed into one failure value, an `add_data_key` failure after a successful unwrap, error kinds, the `at_branch_key_version` error decoration, the `.expect` after the length test, and everything in `on_encrypt` except the provider id, the provider info and the materials' id. The T01 definitions (`Str`, `Ec`, the attribute names, `Materials`, `reconstruct` and its steps, `rec_auth_ec`) and the T13 definitions (`Bytes`, `Fields`, `preimage`, `identifier`, `well_formed`, the two BUG-06 decrypt tuples) are copied word for word, checked by `t19-copy-check.py`; seven copied items are not used (`custom_fold`, `type_beacon`, `k_create_time`, `k_hierarchy_version`, `Kind`, `kind_of`, `body`). T14 and T20 are not copied (`hit` is an abstract outcome; no T20 definition is used). W6 restates the decrypt half of T13's `lemma_bug06_witness_collides` on the copied tuples and adds only that the ids and the names differ.
- **T19, observations (not gaps).** O1 (TB7 in the target text): after the cache or the key store answers, the keyring uses the materials without comparing their id or version with the request (`:926-956`). The spec says the provider info MUST be the UTF-8 encoded `branch-key-id` of the DDB response (`aws-kms-hierarchical-keyring.md` :188); the code writes the resolved id (`:722`); the two are equal under A_KS_ECHO. O2: on decrypt the supplier's input is the decryption materials' encryption context (`:747`, `:850-852`), which with `DefaultCmm` is the message's context merged with the reproduced one (`default_cmm.rs:198-201`, `:237`) and is not authenticated until a data key is recovered. The supplier's answer can depend on that context, and the filter compares the EDKs with the answer. Which ids a deployment lets the supplier return is the application's job. O3 (tests): removing any one of the three skip conditions in a copy of `mpl/` leaves all 58 tests of `test_aws_kms_hierarchical_keyring.rs` passing (record `.agents/tasks/mpl-batch5-proofs/t19-test-sensitivity.md`); the UTF-8 edit is nearly equivalent, because the id comparison skips the same EDKs. O4 (BUG-05(b)): a matching EDK of 44 to 59 bytes makes a request (W3), which `unwrap` rejects later (`branch_key_wrap.rs:236`). O5: the provider info is not in the AAD, and the filter is its only reader. O6: id comparison is exact after decoding; case and normalization form matter, and a NUL in an id passes the filter (its cache effect is BUG-06).
- **T19, what is not shown (TM-MPL-003).** That the shipped code has these properties (H_MODEL_MATCH, code reading). That TM-MPL-003 is mitigated: the id a supplier returns for an unauthenticated context is not constrained (A_SUPPLIER), and the residual in the threat model stays. That an EDK whose provider info was edited to another id fails to decrypt (it depends on the AAD; T10's F1). That the target text's "fails closed through the AAD" holds. A_KS_ECHO for a user-written `KeyStore` and A_CACHE_ECHO for a cache hit. Key store calls per decrypt (T27), the supplier's behavior, how the EDK list and the context reach the keyring, concurrency, panics (T16), error kinds, timing, and that `std::str::from_utf8` and `String::into_bytes` behave as A_UTF8 and A_UTF8_ROUNDTRIP say.
- **T19, mutation checks.** 97 mutants and 7 probes were run (local record `.agents/tasks/mpl-batch5-proofs/t19-mutation-run.txt`, not part of the commit). 61 model mutants are all rejected, and only these can show a model error. They cover each of the three skip conditions alone (dropped, inverted, widened), the 44-byte test and the version slice, the loop (a non-matching EDK attempted, success not ending the loop, the winner dropped, order reversed), `resolve`, `emit`, `chosen_materials`, the id and version in the AAD, and the copied T01 steps. Two of them (m44, m45, in `chosen_materials`) are caught only by `lemma_chosen_materials_cases`, a definition check that no theorem calls, because R11b and R12 hold under either arm. 36 claim mutants (a flipped conclusion, a dropped premise) are all rejected; they show the claims are not vacuous and say nothing about the model. Seven probes survive, each explained (an equivalent rewrite, or an edit of a copied item that no T19 claim reads).
- **T15: no gap found at model level (TM-MPL-013, TM-MPL-017), no EXPECTED_FAIL.** In the model (R3), and in the differential run on 31,936,244 inputs, `from_bytes` accepts no input that `to_bytes` would not write back unchanged. BUG-03 is fixed on main (`e9bde48`); the model has the fixed behavior (equal key rejected `:199`, smaller key rejected `:205`, non-UTF-8 rejected in `utf8`). The proof does not fix or close anything in the code.
- **T15, how much it is worth.** Part of the result is a consistency check against the spec text: `ser` is typed once (in T10) and used on both sides of the accept-set theorem, so a wrong width or field order in `ser` would survive except where witnesses fix concrete bytes. The parts with more weight: the executable model of the decoder takes any byte string and Verus checks every index, slice range, addition and the subtraction at `:220`; the accept set is exact, so the interaction of the individual checks is covered; and each kind of non-canonical input is named. New against T10 (injectivity of `to_bytes`, copied, not re-proved), T20 (another codec; only `bytes_eq` is copied) and T12 (a merge; nothing used): the decoder, its executable model, the exact accept set, both round trips, the by-kind rejections and the key order as a strict total order. The T10 copies are `EcList`, `be16`, `enc_entry`, `entries_ok`, `ser_entries`, `ser_ok`, `ser`, `ec_view`, `push_be16`, `to_bytes_exec` and `lemma_ser_entries_append`, checked by `t15-copy-check.py`. The dropped branches are listed in header section 2: every `Err` is one failure value, the `format!` error texts (only the subtraction at `:220` is kept), `BTreeMap` as a list, `utf8` as a hook, `u16::try_from` as a comparison, and the rest of the type.
- **T15, the differential run (evidence, not a proof).** A scratch crate outside the repository links the shipped crate and compares `from_bytes` and `to_bytes` with a Rust transliteration of the specification on 31,936,244 byte strings (every string up to length 9 over six byte values, every string up to length 3, and 3,000,000 random lists serialized and mutated). Shipped and model agree on every input, every accepted input re-encodes to itself, and 504,754 inputs were accepted. The transliteration was written from the model, so this checks that model and code agree on those inputs. It does not check the model against the spec. 500,000 API-built contexts and the limits at 65535 and 65536 were run besides.
- **T15, observations (not gaps).** O1: the empty key and the empty value are accepted (test `test_deserialize_accepts_empty_key_length_currently_unenforced`, `test_encryption_context.rs:468`); the spec table does not require a non-empty key; each has one encoding, so canonicity is unaffected; an owner question. O2: "no duplicate entries" is enforced as "no repeated key", so two entries with one key and different values are rejected. O3: `from_bytes` has one production caller, the ESDK header reader (`esdk/src/message/encryption_context.rs:19`, from `v1_header_body.rs:231` and `v2_header_body.rs:157`); `to_bytes` has three (`branch_key_wrap.rs:68`, `raw_aes_keyring.rs:405` and `:438`). The ESDK writes its header context with its own `write_aad` (`esdk/src/message/encryption_context.rs:87-122`), not modeled, so the proved round trip is not the header's write-then-read path. The BUG-03 report's severity line says no production caller exists; that was true at `a1e23d7` and is not true at `8ab6f59`. O4: a context that `to_bytes` cannot write (more than 65535 entries, or a key or value above 65535 bytes) gives `Err`, never a truncated string, and the decoder never returns one. O5: the key order is the order of the UTF-8 bytes (test `:485`).
- **T15, what is not shown (TM-MPL-013, TM-MPL-017).** That the shipped code has these properties (H_MODEL_MATCH is code reading; the run is evidence). Panic freedom of the shipped functions, allocation failure, run time. What `std::str::from_utf8` accepts, `BTreeMap`, `String` order and `u16` conversions (A_UTF8_HOOK, H_BTREE_LIST, A_STR_ORD, A_STD). The other `EncryptionContext` methods. Error kinds and which error is reported when several checks fail. The ESDK writer `write_aad` and the header length field. That TM-MPL-013 is mitigated: the model encoder is a function and the decoder accepts only its output, which does not show that wrap and unwrap get the same context or that AES-GCM binds it (T10, T04). That TM-MPL-017 is mitigated: the model round trip loses nothing of a well-formed context, which does not show that the reproduced context, the merge (T12), the header or the AAD of any message equals the encrypt-side context. That the spec is right.
- **T15, mutation checks.** 159 variants were run (local record `.agents/tasks/mpl-batch5-proofs/t15-mutation-run.txt`, not part of the commit). 122 model mutants (83 at specification level, 39 in the executable models): 118 rejected, 4 survive (m35, m43, m61 and e07), all four explained as equivalent (a short-input test that a later test repeats, and `offset + 2 >= len`, where every entry needs at least four bytes). 28 claim mutants are all rejected. Nine probes: seven survive as intended and two equivalent rewrites are rejected because of quantifier instantiation. Classes covered: wrong length-field width and byte order, wrong field order, off-by-one bounds, dropped length checks, dropped trailing-byte check, dropped order or duplicate check, comparison with the wrong key, dropped UTF-8 hook, wrong count, dropped overflow premise, and a stricter decoder that rejects the empty key.
- **T11, F1: identical alias ARNs (finding, intentional EXPECTED_FAIL, documented deviation, fails closed).** The spec says that if both identifiers are identical the function MUST return true (`aws-kms-mrk-match-for-decrypt.md:42`). The code returns false for two byte-equal alias ARNs (`mrk_match.rs:25-27`), documents it as a deviation (`:14-23`) and a test pins it (`identical_aliases_return_false`, `test_aws_kms_mrk_match.rs:32`). The obligation `lemma_spec_identical_returns_true_EXPECTED_FAIL` fails, and `lemma_f1_claim_is_false` proves the claim false on a valid alias ARN. The failing set is exactly the byte-equal alias ARNs. It is recorded so the difference is machine-visible, not as a defect claim. T03 recorded the same fact as O1 (DEV-ALIAS); T03 shows it cannot arise through `build()` for a configured ARN (its H_BUILD).
- **T11, F2: an empty partition, region or account still matches (finding, intentional EXPECTED_FAIL, reading-dependent, no exposure shown).** `is_multi_region_arn` (`mrk_match.rs:52-58`) tests six pieces, `arn`, `kms` and the `key/mrk-` prefix, and no emptiness. The spec text requires a non-empty partition, region and account for a valid ARN (`aws-kms-key-arn.md` :40, :42, :43) and says an invalid ARN is not identified as an MRK (:76). The obligation `lemma_code_no_looser_than_spec_text_EXPECTED_FAIL` fails; its failing set is D2, two distinct code-MRK ARNs that differ only in the region and have an empty partition, account or region on at least one side. Witness `lemma_f2_witness_empty_region`: `arn:aws:kms:us-east-1:111122223333:key/mrk-x` against `arn:aws:kms::111122223333:key/mrk-x` matches in the code and not in the spec text read with A_SPEC_INVALID_NOT_MRK. The reading chooses between "false" and "error" for the spec text; neither is `true`. The stored `kms-arn` is read from a DynamoDB record, so the stored side can be malformed without a malformed configuration. No exposure is shown: T03 shows the KeyId is the configured ARN in the pinned modes, and a stored ARN can match only a configured ARN with the same partition, account and resource. `validate_kms_key_arn` (`kms_config.rs:61-79`) also accepts an ARN with an empty field (T03 O2, read, not re-modeled). No severity is assigned. Open for the owner.
- **T11, how much it is worth.** This is partly a consistency check of the code against the spec text: the target is 25 lines, the spec text is four sentences, and the spec side is a second definition written from the text. Where the two agree, two readings agree. The part that carries information is the exact disagreement set (D1 and D2). The code-side results (the exact match, symmetry, transitivity, the replica and region-only results, the `is_arn_compatible` accept set, the relation to `parse_arn`) use no reading of the spec. Every claim that names a `spec_*` function is stated under the five readings. The claims that use `spec_valid_arn` on a seven-piece ARN (R3 to R6, R13, R13b, O2) also depend on A_SPEC_FIVE_COLONS. F1 and F2 hold under either reading of the colons. The model covers every branch of the 25 lines; the dropped parts are listed in header section 7: the `unwrap_or` None arm (kept, shown not reached), the indexed reads (the six-piece guard is stated instead), the repeated `split` calls, the `KmsConfiguration` wrappers and the Discovery payload (dropped; MrDiscovery's region is kept as an unused `Str`), the error arms of `parse_arn` and `validate_kms_key_arn`, and the call at `kms_ops.rs:105`. 36 items are copied from T03 and the struct `Parts` from T17, checked by `t11-copy-check.py`; two stale line cites in the copied comments were corrected in the copy (T03 and T17 are not edited). A differential run of the shipped function against two Rust transcriptions (5,180,176 ordered pairs of 2,276 generated strings) found no difference from the code-side form, 192 pairs that differ from the spec reading (all D1 or D2), and no transitivity violation (evidence, not a proof; it does not run `is_arn_compatible`).
- **T11, observations (not gaps).** O1: for distinct inputs the alias gate adds nothing; an alias ARN is never a code-MRK ARN. O2: the `split(':')` against `splitn(6, ':')` difference named in the target text is real. For a resource id that holds `:`, `parse_arn` accepts and the MRK test rejects, so two such ARNs that differ only in the region do not match. Under A_SPEC_FIVE_COLONS the spec text rejects them too. Under the reading "at least five" the spec accepts them, R4 gains a third disagreement class (code false, spec true), and the model does not carry that reading. A KMS key id of that shape was not examined. O3: the spec's link anchor `aws-kms-key-arn.md#identifying-an-aws-kms-multi-region-key` does not resolve (the headings are "Identifying an an AWS KMS multi-Region ARN" and "... identifier"; five spec files carry it), a text defect outside the code. O4: the service and resource-type comparisons (`mrk_match.rs:44`, `:46`) are implied by the MRK test; redundant, not wrong. O5: the match is symmetric, so the argument order at `kms_config.rs:90` does not matter. O6: a string that is not a code-MRK ARN matches only itself. The spec is silent on two distinct bare `mrk-` ids and on a bare id against an ARN (A_SPEC_ARN_ONLY).
- **T11, what is not shown (TM-MPL-004).** That the shipped code has these properties (H_MODEL_MATCH, code reading). That TM-MPL-004 is mitigated: the model shows the stored ARNs a pinned MRK configuration accepts, not that the stored `kms-arn` is authentic, not that KMS treats two Region replicas as one key (external), and not the call flow (T03, T17). That an alias cannot reach the function on the ESDK decrypt path (the code comment says so; not checked). Bare identifiers. Three clauses of `spec_valid_arn` (`aws-kms-key-arn.md` :44, :46, :47) and the reject conditions of `parse_arn_ok`: no claim pins them, so dropping any one leaves every claim true (survivors e07, e08, e09, e12, e13). `validate_kms_key_arn`, `parse_arn`'s error paths, `is_compatible_with`, panic freedom, non-ASCII input, error text. Dafny or any other implementation of the same spec (none was read).
- **T11, mutation checks.** 186 variants were run (local record `.agents/tasks/mpl-batch5-proofs/t11-mutation-run.txt`, not part of the commit). A variant counts as rejected when the set of failing lemmas differs from the baseline set (the two EXPECTED_FAIL obligations). 177 mutants: the copied code model and constants (42), the spec-side definitions (20), hand-edited claims and premises (34), the two obligations made provable (4), every `requires` clause of every new lemma dropped one at a time (72), and five unpinned-clause variants. 171 are rejected and 6 survive, all explained: a redundant premise of `lemma_single_region_key_arn_not_mr` and the five unpinned-clause variants (e07, e08, e09, e12, e13). Nine equivalence probes survive by design.
- **T22: no gap found at model level (TM-MPL-021), structural, no EXPECTED_FAIL.** Against the property of the target (neither the `Debug` output nor the error payloads depend on secret bytes) the model and the code agree (`F0` in the header). The code shows no secret field reaching a formatter and no error payload that copies a secret or an EDK ciphertext. The facts below are things the code shows that the property does not state. None is written as a failing obligation.
- **T22, how much it is worth.** The result is structural, and the header says so. Verus checks a table that a human copied from the code: which fields each formatter reads, which types derive or hand-write `Debug`, and what ten hand-written formatters and the `DataKeyInfo` copy do as functions of their inputs. The table has 55 nodes for 143 types, and 62 more types with a `Debug` impl are not nodes (their fields are text, numbers, fieldless enums, `EncryptionContext` or the 2-byte suite id; the run record lists them). Which fields are secret (A_SECRET_SET) and that the public kinds hold nothing secret (A_CLASS) are inputs, not derived. A secret field that is labelled public in the table and left out of the secret count passes every check (mutation probe x06). The inventory counts (143 types, field counts, 13 secret fields) are checksums of a copy and do not show the list is complete. The claim "no `format!` or `write!` message carries a secret" is code reading over 101 sites (H_MESSAGES, with the sites listed in the run record) and is not in the model. Eleven dropped branches D1 to D11 are listed in the header, among them the std wrappers (treated as transparent), the text of the dependencies' `Debug` and `Display`, `ErrorData`'s unprinted `meta` and `backtrace`, and the two test-harness crates.
- **T22, what `NoMatchingDataKey` exposes (observation O1, not a finding).** The error carries one `DataKeyInfo` per EDK of the message: the provider id and the provider info, never the ciphertext (`encrypted_data_key.rs:147-151`). `Debug` prints the list as `encrypted_data_keys` when it is not empty (`error/generated.rs:270-272`), the info as text when it is UTF-8 and as hex otherwise (`prim/src/error.rs:410-421`). `encrypted_data_keys()` returns the same list (`:1591-1593`). `Display` prints only the distinct provider ids (`:330-338`, `:398`, `:448-450`). The list is attached when no EDK passed the raw AES provider filter (`raw_aes_keyring.rs:506-518`) and when every EDK was filtered out before a key store call in the hierarchical keyring (`hierarchical_keyring.rs:779-785`). It holds every EDK of the message, whoever produced it. The spec marks as secret the plaintext data key, the signing key, the symmetric signing keys and the raw AES wrapping key, and it does not mark provider info. It also has no sentence that says provider info is not secret, so the non-secret reading is A_SPEC_READ. The threat model's second pass reads the exposure the same way (non-secret, attacker-controlled text that can hold a KMS key ARN with an account id). The proof does not decide whether that exposure matters.
- **T22, observations (not gaps).** O2: `EncryptedDataKey` derives `Debug` (`encrypted_data_key.rs:12`), so the materials and input types that hold EDKs print the EDK ciphertext, which is the wrapped data key. `DataKeyInfo` leaves it out. The ciphertext is a message header field, so a caller who treats it as sensitive gets no redaction there. O3: the error builders derive `Debug` over `source`, so the source prints through its own `Debug` and not through `SourceText`. The code's own comment (`error/generated.rs:407-412`) says an SDK error's `Debug` can include a raw HTTP response whose body can hold a plaintext key. No non-test code builds an error through a builder (H_BUILDER_CALLERS), and no secret is shown to reach it. O4: `DynamoDbKeyStoreBuilder`, `GetKeyStoreInfoOutput` and its builder print KMS grant tokens (A_CLASS_GRANT: the spec does not call them secret), and the first also prints two SDK clients (A_SDK_CLIENT, not examined). O5: `Prk` delegates to an `aws-lc-rs` type whose `Debug` was read at three versions. O6: the key length is printed. O7: the cache types print counts and durations, not entries. O8: the MPL secret types derive `Clone`; the ESDK rule of VR-011 is stricter. T22 checks `Debug` only. O9: `Display` of `NoMatchingDataKey` shows ids and not info.
- **T22, what is not shown (TM-MPL-021).** That the shipped code has these properties (H_MODEL_MATCH, code reading). That TM-MPL-021 is mitigated: the threat also covers what applications log and what AWS SDK errors hold. What the `Debug` of an AWS SDK client or a foreign source error prints. That a user-written `Keyring`, `Cmm`, `Cmc` or `KeyStore` redacts. That a field labelled public is public, or that the list of secret fields is complete. `Clone` and `PartialEq`. Memory residue after drop (the wipe state of secret buffers on exit paths is T26's, and it does not show memory contents either). The test-harness crates `mpl/test-server` and `prim/test-server`: their wire types derive `Debug` over raw key bytes, and no formatter in them prints such a value (code reading, header D11).
- **T22, mutation checks.** 128 variants were run (local record `.agents/tasks/mpl-batch6-proofs/t22-mutation-run.txt`, not part of the commit). 88 model mutants are all rejected: a formatter reads each secret field in turn, a derived `Debug` over each secret type, a secret in an error payload or a public-labelled field, each value formatter printing the secret (including a first byte and a content-dependent choice), `DataKeyInfo::from` copying the ciphertext, `with_encrypted_data_keys` keeping the list for every kind, a dropped type or miscount in the inventory, a secret field labelled public, weakened definitions. 29 claim mutants are all rejected. Eleven equivalence probes: three are rejected by a witness that names the changed item, and eight survive as intended (a consistent relabel of one field in two places, which is the limit of A_SECRET_SET; swapped public kinds; swapped literal numbers; public fields read differently; field order), each explained in the record.
- **T27, F1: no constant bound on key-store calls (finding, intentional EXPECTED_FAIL, provisional because TM-MPL-025 is unconfirmed).** The obligation `lemma_constant_bound_on_key_store_calls_EXPECTED_FAIL` (R7) claims a constant K such that every EDK list makes at most K key store calls. It fails. The concrete example: an EDK list of n entries that name n distinct versions gives n key store calls (R5, with the premises no entry in the starting cache, an injective cache identifier A_CID_INJ and no successful unwrap; W1 for n up to 65535, the largest count the ESDK message format carries). Duplicates of one unknown version make n calls for every n (R6, R6b), because a failed read is never cached. `witness_expected_fail_premises_hold_and_claim_is_false` (W3) shows the premises hold on a concrete input and no K bounds the calls. What does verify (R1, R2): loop iterations are at most the EDK list length n, `try_decrypt_edk` calls at most |F| (the EDKs that pass the filter), cache reads at most |M| (the EDKs of F with at least 44 bytes of ciphertext) and key store calls at most |M|, at most one per attempt. The spec sentence (`aws-kms-hierarchical-keyring.md` :242) requires an attempt for each EDK of the filtered set and states no bound, so this is not a spec violation. It is recorded so the missing bound is machine-visible, not as a defect claim. Which bound to add (an EDK cap in the MPL, a per-decrypt budget, de-duplication of versions, negative caching) is an owner decision.
- **T27, how much it is worth.** The result is about call counts in a model: the EDK loop (`:751-772`), the filter (`:752-762`), the cache read and its three outcomes (`:926-956`) and the one key store call site (`:934-938`, the `_` arm, no retry or loop). That the shipped code has one call site and one caller per function is code reading (H_ONE_CALL_SITE, by grep), and the proof says so. The bound by |M| does not use any fact about which entries the cache holds, but the model has no eviction, so the proof does not cover eviction either. The cache can only lower the count in the model (R4a to R4d); that a failing cache read can only lower it is not proved (D3). The model has no arithmetic that can overflow and no executable model, because the shipped functions are async. T19's EDK loop and request model (Str, Edk, passes, Req, req_of, run, filt and helpers) and T14's time, cache and lookup model are copied, not imported (7 blocks, checked line by line by `t27-copy-check.py`, 195 checks). Six copied names are unused by any T27 claim (`reqs_of`, `time_of_ns`, `lemma_time_of_ns`, `within_limits_a1e23d7`, `theorem_kind_gate`, `theorem_lookup_characterization`). The F1 of T14 (a creation time in the future counts as fresh) is a different finding from this F1. Seventeen dropped branches D1 to D17 are listed in the header, among them the plaintext-key guard, the resolve error, the cache read `Err`, the `now + ttl` overflow panic (T06), the error construction, storm tracking, the clock, concurrency and eviction, and the key store's own cost.
- **T27, what the ESDK side does to the unbounded claim (code reading; no theorem uses it).** The MPL has no EDK-count limit (`git grep -n -i 'max.*encrypted.data.keys\|max_edks\|maxEncryptedDataKeys' HEAD -- mpl/src` is empty). For a decrypt through the Rust ESDK or its C++ shim, the header count is a `u16` and is checked against `max_encrypted_data_keys` before the CMM is asked for materials (`esdk/src/decrypt.rs:252-253` before `:274`; `encrypted_data_keys.rs:154`, `:157`). That setting is optional and its default is no limit (`esdk/src/config.rs:33-35`, `:42`; the spec requires that default, `client.md:25-26`). So an ESDK caller who sets nothing gets the format bound of 65535, and one who sets a maximum gets that maximum. A direct caller of the MPL gets no check, and the AWS Database Encryption SDK and the Amazon S3 Encryption Client are not covered by an ESDK check; whether they limit the count was not checked. "No constant bound" is therefore a statement about the MPL API, and the proof does not judge whether 65535 reads per decrypt is acceptable. VR-007 does not prove the ESDK order. See "T27 against Mahnush_Verus".
- **T27, observations (not gaps).** O1: the cache is written only after a successful key store read, so a version the key store does not know is asked again for each EDK that names it (R6, W5); this is the "no negative cache" of the target text, and under A_STORE_WORKS duplicates of a known version are read once (R4e, W4). O2: the spec says OnDecrypt MUST attempt each EDK of the filtered set, one at a time, and states no bound (`aws-kms-hierarchical-keyring.md` :242); `client.md` :25-26 says that with no maximum configured there is no limit aside from the message format. F1 does not depend on how those sentences are read. O3 (BUG-05(b)): a ciphertext of 44 to 59 bytes is long enough to make a request, so the sender's cost per EDK is small. O4: no test passes several EDKs that reach the key store (`test_aws_kms_hierarchical_keyring.rs:1998` uses ciphertexts of 4 and 8 bytes, which fail before any key store call; `test_keyring_memory.rs:4` notes that a message can list up to 65,535 EDKs and checks memory only), so no test asserts a bound on key store calls. O5: on decrypt the list comes from the message and is not authenticated until a data key is recovered, so the sender chooses the count and the version bytes; this is why the TM-MPL-025 attacker is the ciphertext submitter. The cost of one key store call (a DynamoDB read and, for an existing record, a KMS decrypt) is not counted (H_STORE_COST).
- **T27, what is not shown (TM-MPL-025, TM-MPL-018).** That the shipped code has these properties (H_MODEL_MATCH, H_ONE_CALL_SITE, code reading). That TM-MPL-025 is real, exploitable or mitigated: it is unconfirmed, no reproducer exists, and the rank of T27 rests on it. Time, DynamoDB or KMS load, or cost. Behavior under eviction, cache expiry, a storm-tracking cache (T21), a clock that moves during the decrypt and concurrent decrypts. Injectivity of the cache identifier beyond the premise A_CID_INJ (T13). Which entry a keyring gets from a shared cache (T13, T14). How the EDK list reaches `on_decrypt`. That a cap, budget, de-duplication or negative cache would be correct.
- **T27, mutation checks.** 127 variants were run (local record `.agents/tasks/mpl-batch6-proofs/t27-mutation-run.txt`, not part of the commit). 116 mutants (58 model, 58 claim) are all rejected. A mutant counts as rejected when the set of failing lemmas differs from the baseline set, which is the one EXPECTED_FAIL obligation. Classes: a loop that calls the store without consuming an EDK, a fallback with more than one call per EDK, the cache hit or a wrong-kind entry counted as a call, a bound dropped (the filter, the provider-id test, the 44-byte test) or off by one, a cache that does not cache, a negative cache, and the EXPECTED_FAIL obligation made to verify (three ways). Eleven equivalence probes survive by design (a weaker true conjunct, a narrower time range, an unread payload, a toy TTL, a redundant premise), each explained in the record. Two earlier-draft survivors were removed by adding a claim (W9), not by dropping the mutant.
- **T25: no gap found at model level (TM-MPL-024), no EXPECTED_FAIL; the C++ half is a caller obligation and is not proved.** Against the property of the target (every raw-handle dereference in `lib.rs` is dominated by a null check, and the Rust half of `Keyring::adopt` holds) the model and the code agree (`F0` in the header). The code shows no dereference in `lib.rs` that is not null-dominated on some path. The C++ side is not modeled and nothing about it is proved.
- **T25, how much it is worth.** The Rust result is small: `require_handle` is a null test followed by one `unsafe` dereference, and three more sites are `as_ref()` on a nullable pointer (`:774`, `:1640`, `:1641`, `:1732`). The shim has tests for the same null cases (`src/tests.rs:723`, `:741`, `:754`, `:802`). What the proof adds is the inventory (8 handle types, 6 raw-pointer fields, 8 read sites, 4 `unsafe` expressions, counted by grep), the statement that all eight sites are null-dominated, per function (S10) and for one call of each of the six functions that read a handle, in the order of S9, and the list of what stays with the C++ caller. Verus does not see the C++ code, the `cxx` glue or the validity of a non-null pointer. The Rust half of `adopt` (`into_keyring_handle`, `:2130-2137`) rests on A_BOX_NEW (assumed from std): non-null and unique are passed through, and what Verus derives is the heap invariant (every live allocation non-null with one owner, S11; probe x11 shows the uniqueness conclusion can be deleted with no failure, because it is the assumption passed through). Nine dropped branches D1 to D9 are listed in the header, among them error kinds and text, the steps after each handle read (collapsed into booleans), the nine reference-typed parameters, the handle-creating functions and the feature gates of the clone's copy.
- **T25, observations (not gaps).** O1: C++ `Keyring::adopt` has no null, type or ownership check (`EncryptionSDK.cpp:561`); the shim spec and `lib.rs:2121-2125` record it as a target obligation, and `EncryptionSDK.h:677-681` states CO1 to CO5. A null `raw_handle` is not caught there. O2: the C++ side dereferences a `rust::Box` at 17 places with no null check (`EncryptionSDK.cpp` :449 to :726, listed in the status row), which the Rust null checks come after and do not dominate. They are not modeled and are not an EXPECTED_FAIL, because the property of the target is about the Rust reads and the code shows no Rust dereference without a check. O3: `into_keyring_handle` has no `unsafe` keyword (`Box::into_raw` is safe), so it is not among the four `unsafe` expressions. O4: `tests/adopt_keyring_test.cpp:33` takes its pointer from `into_raw()` of a bridge `Box<ffi::Keyring>`, not from `into_keyring_handle`. O5: `require_handle` returns a reference with an unbounded lifetime `'a` (`:715`); that the reference is used only inside the function is code reading (H_BORROW_SCOPE).
- **T25, what is not shown (TM-MPL-024).** That the shipped shim has these properties (H_MODEL_MATCH, code reading). That TM-MPL-024 is mitigated: the threat is a dangling, forged or double-owned handle, and this covers the null part and the Rust half. That a non-null pointer is valid (A_VALID). That `Box::new` returns a fresh allocation (A_BOX_NEW) or that `cxx` is faithful (A_CXX). Anything about the C++ code, CO1 to CO8 (CO8 is the shim README's rule not to use the shim across `fork()`, code reading, not modeled), or the nine reference-typed parameters. Builds with fewer Cargo features: the model covers the default build, and a smaller build has a subset of the same sites (code reading, no such build was run). Lifetimes of the borrowed reference. Memory residue, panics inside the core ESDK, concurrency.
- **T25, mutation checks.** 93 variants were run (local record `.agents/tasks/mpl-batch6-proofs/t25-mutation-run.txt`, not part of the commit). 68 model mutants: 66 rejected and 2 survive. m26 (`unsafe_deref` without its validity requirement) survives because every function model states the validity of a non-null pointer in its own `requires`; the file carries A_VALID and does not prove it. m27 (`unsafe_deref` without its non-null requirement) survives because the `ensures` of every caller also pin the null case; m69 and m70 (no tripwire plus a skipped or removed check) are rejected, so the null claim does not rest on it. 12 claim mutants are all rejected. Thirteen equivalence probes are all accepted, as intended. Classes covered: a check removed, moved after the dereference, inverted or skipped on a path, a wrong site or read order, a caller obligation dropped or promoted to proved, weakened `ensures`, an adopt that accepts null or aliases a Box, a weakened heap invariant, and a dropped type, field, site or `unsafe` expression in the inventory.
- **T16: no panic site reachable from untrusted input found at model level (TM-MPL-023), no EXPECTED_FAIL.** Against the property of the target (no panic on a malformed EDK, encryption context or ARN), the code shows no class (c) site. The list has 30 site numbers (S01 to S30) in the non-test code of `mpl/src` and `prim/src`. It was built by reading the modules named in the threat model and by grep for `unwrap`, `expect`, `unreachable!`, `panic!`, `assert!`, `debug_assert!`, `todo!`, indexing, slicing, `split_at`, `copy_from_slice`, arithmetic, `NonZero` and locks. The grep finds no `unreachable!`, `panic!`, `assert!`, `todo!` or `.unwrap()`, 9 `debug_assert!` and 11 `.expect(`. Eleven rows are covered by earlier proofs (class a: T04, T10, T20, T15, T11, T02, T06). Ten rows are guarded (class b). Eight of them are modeled in T16: `hierarchical_keyring.rs:879-892` (S02), `raw_aes_keyring.rs:460-471` (S05), `mrk_match.rs:54-57` and `:64-67` (S09b), `kms_config.rs:33-54` (S10), `cache_entry_identifier.rs:62-64` (S11), `branch_key_store.rs:719` (S15), `kms_ops.rs:70` (S16) and `key_store/encryption_context.rs:81`, `:151`, `:165` (S17). The other two guarded rows are S14 (the prim copies, cited from `Mahnush_Verus`) and S29 (locks and checked arithmetic, code reading). S12 and S13 are both (b) and (d) and are cited from `Mahnush_Verus`. Eight rows are not reachable from untrusted input (class d, code reading). The known reachable panics do not come from untrusted bytes: the four BUG-01 additions (a configured `Duration::MAX`, recorded in T06) and the BUG-05(a) keygen `expect` (no input, environment only).
- **T16, how much it is worth.** The list is a classified inventory built by reading and by grep. It is not proved complete (H_INVENTORY). Panics inside dependencies (aws-lc-rs, the AWS SDK, `uuid`, `time`, `std`) are out of scope. For the eight modeled sites, Verus checks for the model that the guard makes the panic construct unreachable for every byte string, list of segments or map. Most results are small: a length test before an index, a key that is inserted before it is read, a key that is removed before an assertion. They are consistency checks of guards that the code already shows. The result for S11 is conditional: `digest(..).expect(..)` cannot fail only if the aws-lc SHA-384 output is 48 bytes (A_AWSLC_SHA384, assumed; the same fact as A2 on `Mahnush_Verus`). The key-map models (S15 to S17) show key presence in a `Map`, not the shipped `BTreeMap` calls.
- **T16, observations (not gaps).** O1: S02 rejects a ciphertext shorter than 44 bytes and the later unwrap needs 60 (T04 `unwrap_parse`), so an EDK of 44 to 59 bytes passes S02 and costs one cache or key store lookup before an `Err` (BUG-05(b), already recorded). O2: S16 and S17 are `debug_assert!`, compiled out of release builds. In debug builds they hold in the model under H_ONLY_CTOR and H_NO_OTHER_INSERTS (code reading). With the `test-utils` feature, `to_attribute_map` (`record.rs:61-75`) builds an `EncryptedRecord` without removing `enc`, so the assertion at `kms_ops.rs:70` could fire in a debug build for a test caller that passes an `enc` key. No caller exists in `mpl/src`. The model drops that branch (D1). O3: S11 is the only modeled site whose result depends on a fact about a dependency (A_AWSLC_SHA384). If the aws-lc SHA-384 output length were not 48 bytes, `digest` would return an `Err` and the `expect` would panic for every input. This does not depend on the input. O4 (scope): the class (d) rows (S21 to S24, S26 to S28 and S30) are code reading only, and T16 adds no model for them. Separately, S17 was class (d) in the first inventory and is class (b) here, because the model shows which keys are inserted.
- **T16, what is not shown (TM-MPL-023).** That the shipped code has these properties (H_MODEL_MATCH, code reading). That TM-MPL-023 is mitigated: resource blow-up on extreme configuration is not covered, and BUG-01 and BUG-05(a) stay open. That the list is complete. Panics in dependencies, allocation failure, and the prim `copy_from_slice` and slice sites S12 to S14, which are proved in the `prim` crate on `Mahnush_Verus` only, not on this branch. The `uuid` crate behavior at `hierarchical_keyring.rs:644` (S03; T10 models the conversion). The class (d) rows (S21 to S24, S26 to S28 and S30), which are code reading.
- **T16, mutation checks.** 36 model mutants were run (script `.agents/tasks/mpl-batch7-proofs/mutate.py`, record `mutations.md`, not part of the commit). All 36 are rejected: weakened, inverted or removed guards, wrong constants, a reordered `&&` or `||`, a wrong buffer length, the assumption A_AWSLC_SHA384 changed or dropped, wrong or missing map inserts and removes, a key-name collision, a shortened prefix and wrong index constants at S09b and S10. Nine equivalence probes (the same number written another way, reordered reads, commuting inserts) still verify, as expected. These checks cover edits to the model only.
- **T26: seven paths where the model shows a secret in a plain buffer or an entry that stays resident (TM-MPL-015, code reading plus model); no score changed.** Against the property of the target (every secret buffer is wiped or moved into a wiping type on every exit), the model gives 48 verified and 7 errors, one per path or path family. F1 `raw_aes_keyring.rs:471`, `:489-495`: `plaintext_dk` is a plain `Vec` filled by a successful `aes_decrypt`, and the wrong-length `continue` drops it (BUG-10). F2a `raw_aes_keyring.rs:162-177` and F2b `branch_key_wrap.rs:192-207`: `aes_encrypt` appends the data key to the output `Vec` (`prim/src/lib.rs:185`) before its three Err exits, and `?` drops the plain `Vec` (BUG-07(a) caller impact; F2b is T04's O1). F4 `cmc/local.rs:131-182`: see the next bullet. F5 `prim/src/ecdsa.rs:387`, `:391-397`: the private-key DER is copied into a plain `Vec`, and the verification-key length check returns Err and drops it. F6 `branch_key_materials.rs:183`, `:186` (new): `build` moves the branch key into a plain `[u8; 32]` and `encryption_context` can then return Err; the builder's `Drop` sees `None`. F7 (new): the setters at `raw_aes_keyring.rs:303`, `:311` and `beacon_key_materials.rs:129`, `:137`, `:153-154`, `:162` replace a key already set, and the old `Option<Vec<u8>>` is dropped as a bare value. All six paths (F1, F2a, F2b, F5, F6, F7) are Low. Each needs a trigger that the in-repo production callers do not produce today (code reading, stated at each finding in the file header: F1 needs an EDK made by a holder of the wrapping key, F7 needs a setter called twice); a path that cannot fire today is still a path.
- **T26, F4 (expired entries stay resident until read) and the T23 boundary.** `get_fresh` prunes the `entry_pruning_tail_size` least recently used entries (default 1, `local.rs:69`), then handles only the requested id. Another expired entry stays in the `LruCache` until it is read, falls into the window or is evicted at capacity (H_NO_BACKGROUND: no timer, no background task; the spec says an implementation SHOULD provide one, `cryptographic-materials-cache.md:179-186`). Each entry's materials wipe when the entry drops (A_ZEROIZE_ON_DROP), so the finding is about when. The model proves that the read id and the window are cleaned and that a middle expired entry is not (`lemma_f4_middle_expired_entry_stays_resident`); the obligation quantifies over every window size, and the shipped window is 1. T26 does not prove any capacity bound, TTL bound or LRU invariant. Those are T23, which is not proved.
- **T26, how much it is worth.** Structural and path-level. Verus checks, for the model, which owner each buffer has when each path ends. It does not see the shipped code (H_MODEL_MATCH is a human-reviewed path list with the deciding lines), and it does not show that a wiping type clears the bytes (A_ZEROIZE_ON_DROP). The crate itself says `Vec::zeroize` is best effort and cannot undo earlier reallocations (zeroize 1.9.1 `lib.rs:516-519`). The results that wipe (R1 to R4, R9) are as good as that premise. The hand-off results (R6 to R8) depend on H_CALLER_MOVES and H_NO_GAP: no `.await`, no failing `?` and no early return between the bare return and the move. A caller outside the repository is not covered.
- **T26, observations (not gaps).** O_RAND: the Err exit of `generate_random_data_key` (`raw_aes_keyring.rs:537-543`, `hierarchical_keyring.rs:977-983`) drops a plain `Vec`; what a failed `generate_random_bytes` wrote into it was not read. O_COPY: a `[u8; 32]` is `Copy`, so the copies at `record.rs:164`, `:173`, `:176` and `branch_key_materials.rs:183` leave the source bytes where they were; the model counts one array per site. O_AEAD: without A_AEAD_OPEN_CLEARS the two `aes_decrypt` Err exits would hold unauthenticated decrypt output in a plain `Vec` (mutant m23 shows the model flags them). The `aes_decrypt` Err exits are clean only under that assumption, read in aws-lc-sys 0.45.0 `aead.c:296-311` and aws-lc-rs 1.18.1 `unbound_key.rs:139-141` (lock files read: `mpl/Cargo.lock` and `prim/Cargo.lock`; the lock files of `mpl/test-server` and `prim/test-server` pin aws-lc-rs 1.18.2, aws-lc-sys 0.46.0 and zeroize 1.9.0, are test code, and the assumption was not checked against those versions).
- **T26, what is not shown (TM-MPL-015).** That the shipped code has these properties (H_MODEL_MATCH, code reading). That TM-MPL-015 is mitigated. That any byte is zero in memory. Compiler and allocator copies, panics and unwinding, async cancellation between two awaits, core dumps and swap. Third-party internals: the aws-lc-rs `EcdsaKeyPair`, the AWS SDK `Blob`, KMS ciphertexts. That the seven triggers can fire. Buffers with no secret (salt, IV, AAD, ids, cache identifiers, EDK ciphertext) and functions that no `mpl/src` code calls (`hkdf*`, `hmac`, `ecdsa_sign*`). The two non-secret helpers `generate_partition_id` (`hierarchical_keyring.rs:622-639`) and the KMS `GenerateDataKeyWithoutPlaintext` wrappers (`kms_ops.rs:222`, `:260`) are not in the header inventory (review finding, LOW, open).
- **T26, mutation checks.** 46 model mutants and 8 claim mutants were run (script `.agents/tasks/mpl-batch8-proofs/t26-mutate.py`, record `t26-mutation-run.txt`, not part of the commit). All 54 are rejected (a mutant is rejected when the set of failing lemmas differs from the 7 named ones): a wiping type changed to plain, a dropped path, a mislabelled exit, an aws-lc-rs DER buffer turned into a plain owner, a dropped or mislabelled `unwrap` exit, a dropped or mislabelled beacon-builder exit, a removed hand-off move, a wipe before the write, a repaired finding, the removed assumption A_AEAD_OPEN_CLEARS, changed semantics, swapped take-and-check order, a changed `aes_encrypt` Err effect, five F4 model changes and weakened claims. 6 equivalence probes still give 48 and 7 and each is explained (two wiping owners are one class in the model; a buffer with no secret cannot be bad; a wipe before the write clears nothing; independent allocations commute; a second `Seal` is idempotent). The record discloses two mutants that first survived (m24, m30 because `bad` tested the owner, not the held secret; m38 because the read-expired branch was not exercised) and the repairs.

### Next steps for the proofs

- Link each proof to the shipped code (`cargo verus` on the crate, or move the logic into `verus!`), then recalculate its coverage gap.
- Owner decisions: enforce `create-time` and `hierarchy-version` on a read path (G1); state the KBKDF fixed-info layout in the spec (F1); decide whether config validation should reject ARNs with empty parts (O2).

## 0. What changed since a1e23d7 (previous refresh, kept)

This section is the `620771c` history. Scores and shim line numbers in it are as of that refresh; the `9955ecd` refresh above moved the shim citations (see the T25 row of the refresh table) and changed T21 (1.96 → 2.24). Sections 2 to 6 are current.

| ID | Change | Old score | New score | Reason |
|---|---|---|---|---|
| T08 | **Retired** | 3.84 | — | Its code is gone. The `unsafe { write_volatile }` loop in `PlaintextDataKey::zeroize` was replaced by `#[derive(Clone, Zeroize, ZeroizeOnDrop)]` (`mpl/src/structures/algorithm_suite.rs:505`, commit a864ad8 / #131). A search for `\bunsafe\b` in `mpl/src` and `prim/src` finds nothing. TM-MPL-015 is now covered by the new T26. |
| T26 | **New** (TM-MPL-015 residual) | — | 3.20 | Secret buffers on transient and error paths that are not wiped. Replaces T08 as the TM-MPL-015 target. |
| T25 | **New** (TM-MPL-024) | — | 1.44 | C++ shim raw-handle dereferences (`esdk/shims/aws-esdk-cpp/src/lib.rs:761`, `:774`, `:1640-1641`, `:1732` at main `ffed590`; at `620771c` the last three were `:1564-1565`, `:1655`). |
| T13 | Rescored | 2.52 | 4.41 | TM-MPL-009 Likelihood Low → Medium (BUG-06 confirmed end to end). Feasibility 0.4 → 0.7. |
| T14 | Rescored | 2.52 | 3.78 | TM-MPL-010 Likelihood Low → Medium (feasibility 0.7). BUG-09 fixed plus regression test, so gap 0.7 → 0.6. |
| T09 | Rescored | 3.20 | 2.56 | Gap 0.5 → 0.4. The keyring "suite unchanged" frame that T09 assumed is now enforced at runtime by `check_encryption_transition` / `check_decryption_transition` and tested in `test_materials_checks.rs`. |
| T15 | Rescored | 2.40 | 1.92 | BUG-03 fixed: `from_bytes` rejects out-of-order and duplicate keys and invalid UTF-8. Gap 0.5 → 0.4. The expected counterexample is gone; the proof should now verify. |
| T21 | Rescored | 1.68 | 1.96 | Gap 0.6 → 0.7. `StormTrackingCmcBuilder::build` no longer enforces the spec ordering, and `test_durations_are_stored_exactly` asserts the regressed contract. Property (a) is now expected to FAIL. |
| others | Location / name updates only | | unchanged | `keystore/` → `key_store/`, `resolve_keystore_arn` → `resolve_key_store_arn`, `BranchKeyStore` → `DynamoDbKeyStore`, `HierarchicalKeyring::new` → `HierarchicalKeyringBuilder::build`, `RawAesKeyring::new` → `RawAesKeyringBuilder::build`, `ValidatedConfig::from_raw` → `StormTrackingCmcBuilder::build`, `EncryptionContext::{serialize,deserialize}` → `{to_bytes,from_bytes}`, `ttl_seconds: u64` → `ttl: Duration`, error kinds now `crate::error::Kind`. |

Retired threats: none (threat model: "Retired: none"). No active target cites retired code.

## 0.1 Repo facts re-confirmed for this step

- **No `unsafe` in `mpl/src` or `prim/src`.** `\bunsafe\b` has no match (the lint name `unsafe_op_in_unsafe_fn` at `prim/src/lib.rs:33` is one identifier). The only `unsafe` reaching MPL objects is in the C++ shim (`esdk/shims/aws-esdk-cpp/src/lib.rs:774`, `:1640`, `:1641`, `:1732` at main `ffed590`; at `620771c` the last three were `:1564`, `:1565`, `:1655`, moved by #188), which is T25. The shim also has a type-erased ownership transfer that is not an `unsafe` block in the Rust source: `into_keyring_handle` calls the safe `Box::into_raw` (`lib.rs:2130-2137`) and C++ `Keyring::adopt` calls `rust::Box::from_raw` (`EncryptionSDK.cpp:556-562`). It is also in T25.
- **No raw C FFI in `mpl`/`prim`.** `prim` still calls aws-lc-rs only through its safe API.
- **Duvet:** one annotation block in `mpl/`/`prim/` (`mpl/src/cmc/entry.rs:201-205`, `cryptographic-materials-cache.md#usage-metadata`, `type=implication`). No Duvet config covers MPL sources, so it is not checked. Coverage gaps below are justified by named tests only. Tests lower a gap but never close it.
- **Bugs:** open BUG-01, 04, 05(a), 05(b), 06, 07(a/b), 08, 10 (BUG-10 added after the audit, by code reading). Fixed BUG-02, 03, 09 (`e9bde48`).
- **CVE-2026-6550 / GHSA-v638-38fc-rhfv is verified** by the threat model ([GitHub advisory](https://github.com/advisories/GHSA-v638-38fc-rhfv), [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-6550), [AWS bulletin 2026-017-aws](https://aws.amazon.com/security/security-bulletins/2026-017-aws/)). It concerns a shared caching CMM in the Python ESDK. This repo has no caching CMM (`mpl/src/cmm/` = `default_cmm.rs`, `fluent_builders.rs`, `mod.rs`, `types.rs`), so it does not raise any feasibility score here. It is recorded as a future-work note on T14. Content was rephrased for compliance with licensing restrictions.

## 1. Scoring conventions (applied uniformly)

`Priority = Severity × Coverage_Gap × Feasibility × Blast_Radius`

| Factor | Rule |
|---|---|
| Severity (1–4) | From the threat-model risk matrix for the target's **primary** threat: Critical=4, High=3, Medium=2, Low=1. Same severity for a threat in every target that cites it. |
| Feasibility (0–1) | From the primary threat's Likelihood: **Low → 0.4, Medium → 0.7**. |
| Blast_Radius (1–4) | 4 = every MPL consumer / every hierarchical-keyring, key-store or CMM user. 3 = widely used but feature-specific (raw AES keyring, shared cache, VersionKey). 2 = opt-in configuration or a single integration surface (storm-tracking cache, Discovery/MRDiscovery, the C++ shim). 1 = narrow. |
| Coverage_Gap (0–1) | 1.0 = no test exercises the property. 0.9 = only tests that cannot detect a defect. 0.8 = some unit tests, or private code exercised only by live-AWS tests. 0.7 = direct unit tests including negative cases. 0.6 = broad example tests of most branches. 0.5 = near-exhaustive tests over a small finite domain. **0.4 (new level) = near-exhaustive tests plus a runtime check that enforces the same property on the production path.** |

Ties: higher severity, then target ID.

Proof-technique notes (unchanged): pure fragments must be extracted from `async fn`s during the proof stage (behavior-preserving, not done here). External crates (`uuid`, `lru`, `zeroize`, `aws-lc-rs`, `std::time::SystemTime`, `core::fmt`, `cxx`) need Verus external specifications, which are trusted (TCB) and must never be used as `assume` to force a pass. Verification claims must name the Cargo feature set (`kms`, `ddb`, `default-aws-sdk-clients`, `rt-tokio`, `test-utils`, `fips`).

## 2. Summary table (ranked)

| Rank | ID | Score | Origin | Target | Property | Agent | Ref | Effort | Proof status |
|---|---|---|---|---|---|---|---|---|---|
| 1 | VR-2026-T01 | 8.96 | T | key-store auth-EC builders (`build_authenticated_encryption_context`, `DynamoDbKeyStore::build_auth_ec`, `item_from_ec_and_enc`, `record_from_ddb_item`) | Write-time EC == KMS-AAD EC == reconstruction EC | mpl-verus-header-parsing-proofs | TM-MPL-005, TM-MPL-002 | 2 weeks | Proved (model level, not the shipped code, under stated hypotheses): 52 verified, 0 errors |
| 2 | VR-2026-T02 | 6.72 | T | `record::branch_key_materials_from_authenticated_encryption_context` | Exact Ok/Err characterization, including the spec clause that a record MUST include `create-time` and `hierarchy-version` (expected FAIL, G1) | mpl-verus-header-parsing-proofs | TM-MPL-005 | 1 week (quick win) | Partly proved (model level, not the shipped code, under stated hypotheses): 21 verified, 1 errors |
| 3 | VR-2026-T03 | 5.12 | T | `kms_ops::resolve_key_store_arn` (pinned modes) | KMS KeyId is always the configured ARN | mpl-verus-header-parsing-proofs | TM-MPL-002 | 1 day | Proved (model level, not the shipped code, under stated hypotheses): 39 verified, 0 errors |
| 4 | VR-2026-T04 | 4.48 | T | `branch_key_wrap::wrap` | Fresh 16 B salt + 12 B IV per call, exact 60+n layout | mpl-verus-unsafe-ffi-safety | TM-MPL-012 | 1 week | Proved (model level, not the shipped code, under stated hypotheses): 45 verified, 0 errors |
| 5 | VR-2026-T13 | 4.41 | T | `cache_entry_identifier::build_cache_identifier` + keyring inputs | Exact preimage; scope separation; injective iff fields NUL-free (BUG-06 counterexample otherwise) | mpl-verus-header-parsing-proofs | TM-MPL-009, TM-MPL-010 | 1 week | Partly proved (model level, not the shipped code, under stated hypotheses): 42 verified, 1 errors |
| 6 | VR-2026-T05 | 4.32 | T | `branch_key_wrap::derive_branch_key` | KBKDF fixed-info = label‖0x00‖salt‖be32(256), 32 B out | mpl-verus-header-parsing-proofs | TM-MPL-014 | 1 day | Proved (model level, not the shipped code, under stated hypotheses): 33 verified, 0 errors |
| 7 | VR-2026-T06 | 4.20 | T | `SystemTime + Duration` sites (keyring, storm tracking) | No overflow panic for any accepted config (expected FAIL, BUG-01) | mpl-verus-zero-panic | TM-MPL-018, TM-MPL-022, TM-MPL-023 | 1 week | Partly proved (model level, not the shipped code, under stated hypotheses): 28 verified, 4 errors |
| 8 | VR-2026-T07 | 3.84 | T | `RawAesKeyring` wrap/unwrap + `prim::aes_{en,de}crypt` | Fresh 12 B IV per call; length preconditions | mpl-verus-unsafe-ffi-safety | TM-MPL-011 | 1 week | Proved (model level, not the shipped code, under stated hypotheses): 53 verified, 0 errors |
| 9 | VR-2026-T14 | 3.78 | T | `as_branch_key_materials`, `cache_entry_within_limits`, `generate_partition_id` | Only BranchKey entries used; exact `Duration` TTL gate; v4 partition id | mpl-verus-header-parsing-proofs | TM-MPL-010 | 1 week | Partly proved (model level, not the shipped code, under stated hypotheses): 48 verified, 1 errors |
| 10 | VR-2026-T27 | 3.78 | T | `HierarchicalKeyring::on_decrypt` EDK loop → `try_decrypt_edk` → `decrypt_edk_at_version` (cache lookup, key-store read) | Key-store calls and loop iterations per decrypt are bounded as a function of the EDK list; no constant cap exists today (provisional, TM-MPL-025 unconfirmed) | mpl-verus-zero-panic | TM-MPL-025, TM-MPL-018 | 1 week | Partly proved (model level, not the shipped code, under stated hypotheses; provisional because TM-MPL-025 is unconfirmed): 51 verified, 1 errors |
| 11 | VR-2026-T26 | 3.20 | T | Transient / error-path secret buffers (raw-AES decrypt buffer, `prim::aes_encrypt` output on `Err`, `unwrap` output, KMS plaintext) | Every secret buffer is wiped or moved into a `ZeroizeOnDrop` type on every exit path (expected FAIL: BUG-07a, un-wiped decrypt buffers, `ecdsa_generate_keypair` error path); expired `LocalCmc` entries resident until read | mpl-verus-unsafe-ffi-safety | TM-MPL-015 | 2 weeks | None yet |
| 12 | VR-2026-T10 | 2.88 | T | `compute_aad`, `uuid_str_to_16_bytes`, `uuid_16_bytes_to_str` | AAD layout exact; UUID round trip | mpl-verus-header-parsing-proofs | TM-MPL-013 | 1 week | Partly proved (model level, not the shipped code, under stated hypotheses): 55 verified, 1 errors |
| 13 | VR-2026-T11 | 2.88 | T | `aws_kms_mrk_match_for_decrypt`, `is_arn_compatible` | Match iff identical or MRKs equal except region; aliases rejected | mpl-verus-header-parsing-proofs | TM-MPL-004 | 2 weeks | Partly proved (model level, not the shipped code, under stated hypotheses and readings): 56 verified, 2 errors |
| 14 | VR-2026-T12 | 2.88 | T | `default_cmm::merge_reproduced_encryption_context` | Merged EC = union on agreement; nothing dropped | mpl-verus-header-parsing-proofs | TM-MPL-017 | 1 week | Proved (model level, not the shipped code, under stated hypotheses): 20 verified, 0 errors |
| 15 | VR-2026-T09 | 2.56 | T | `CommitmentPolicy::*`, `DefaultCmm`, transition-check frame | Allow-tables match spec; CMM gates encrypt/decrypt | mpl-verus-header-parsing-proofs | TM-MPL-006, TM-MPL-008 | 1 week | Partly proved (model level, not the shipped code, under stated hypotheses): 29 verified, 1 errors |
| 16 | VR-2026-T16 | 2.24 | T | malformed-input panic sites (`unwrap`, `try_decrypt_edk`, raw-AES decrypt, `from_bytes`, MRK `pa[5]`, `.expect`s) | No panic on any malformed EDK/EC/ARN input | mpl-verus-zero-panic | TM-MPL-023 | 1 week | Proved (model level, not the shipped code, under stated hypotheses; the site list is not proved complete): 25 verified, 0 errors |
| 17 | VR-2026-T21 | 2.24 | T | `cmc/storm_tracking.rs` | Builder enforces spec ordering (expected FAIL); `\|inflight\| ≤ fan_out`; ≤ 1 leader per grace interval; a failed leader's mark is cleared or ages out (expected FAIL); every waiter has a deadline (expected FAIL); no panic under the state lock | mpl-verus-zero-panic (+ concurrency specialist) | TM-MPL-018 | 1 month | None yet |
| 18 | VR-2026-T15 | 1.92 | T | `EncryptionContext::{to_bytes, from_bytes}` | Canonical codec; `from_bytes(b) = Ok(ec) ⇒ to_bytes(ec) = b` | mpl-verus-header-parsing-proofs | TM-MPL-013, TM-MPL-017 | 2 weeks | Proved (model level, not the shipped code, under stated hypotheses): 84 verified, 0 errors |
| 19 | VR-2026-T17 | 1.92 | T | `resolve_key_store_arn` (Discovery/MRDiscovery), `reject_alias_arn`, `rewrite_arn_region`, `parse_arn` | Alias rejection; region-only rewrite of MRK ARNs (expected FAIL, BUG-04) | mpl-verus-header-parsing-proofs | TM-MPL-007 | 1 week | Partly proved (model level, not the shipped code, under stated hypotheses): 47 verified, 1 errors |
| 20 | VR-2026-T18 | 1.92 | T | `<Builtin<DynamoDbKeyStore> as KeyStore>::version_key` EC derivation | New ACTIVE/DECRYPT_ONLY ECs preserve id/arn/hv/tablename/custom EC | mpl-verus-header-parsing-proofs | TM-MPL-016 | 1 week | Proved (model level, not the shipped code, under stated hypotheses): 40 verified, 0 errors |
| 21 | VR-2026-T19 | 1.92 | T | `HierarchicalKeyring` bkid binding (`resolve_branch_key_id`, `on_encrypt`, `on_decrypt`, `try_decrypt_edk`, `decrypt_edk_at_version`) | Only matching provider-id + bkid EDKs attempted; bkid bound everywhere | mpl-verus-header-parsing-proofs | TM-MPL-003 | 1 week | Proved (model level, not the shipped code, under stated hypotheses): 34 verified, 0 errors |
| 22 | VR-2026-T20 | 1.68 | T | `RawAesKeyring::{serialize_provider_info, decryptable_edk_iv}` | Provider-info codec round trip, total | mpl-verus-header-parsing-proofs | TM-MPL-023, TM-MPL-011, TM-MPL-001 | 1 week | Proved (model level, not the shipped code, under stated hypotheses): 45 verified, 0 errors |
| 23 | VR-2026-T22 | 1.60 | T | `Debug` impls of secret-bearing types + error `DataKeyInfo` | Output independent of secret bytes | mpl-verus-unsafe-ffi-safety | TM-MPL-021 | 1 week | Proved (model level, not the shipped code, under stated hypotheses): 47 verified, 0 errors |
| 24 | VR-2026-T25 | 1.44 | T | C++ shim handle boundary (`require_handle`, nullable client/cache handles, `into_keyring_handle` / `Keyring::adopt`) | Every raw-handle deref is preceded by a null check; null → error or default. The type-erased `Keyring::adopt` path is in scope, but only its Rust half (non-null, unique `Box`) is provable | mpl-verus-unsafe-ffi-safety | TM-MPL-024 | 1 week | Proved (model level, not the shipped code, under stated hypotheses; the Rust half only, the C++ half is a caller obligation and is not proved): 31 verified, 0 errors |
| 25 | VR-2026-T23 | 1.26 | T | `cmc/local.rs` `LocalCmc` | `len ≤ entry_capacity`; get never returns expired; prune safe | mpl-verus-zero-panic | TM-MPL-022 | 2 weeks | None yet |
| 26 | VR-2026-T24 | 1.20 | T | `RawAesKeyringBuilder::build` | No built keyring has namespace prefixed `aws-kms` | mpl-verus-header-parsing-proofs | TM-MPL-001 | 1 day | Proved (model level, not the shipped code, under stated hypotheses): 19 verified, 0 errors |
| — | VR-2026-T08 | Retired | T | ~~`PlaintextDataKey::zeroize` unsafe loop~~ | — | — | (was TM-MPL-015) | — | None (retired) |

26 active threat-driven targets, 1 retired. Quick win (score > 6.0 and effort ≤ 1 week): **VR-2026-T02** only. T01 scores higher but needs 2 weeks.

## 3. Detailed recommendations (YAML)

```yaml
recommendation:
  id: VR-2026-T01
  rank: 1
  priority_score: 8.96
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/key_store/kms_ops.rs; mpl/src/key_store/branch_key_store.rs; mpl/src/key_store/record.rs
    function: >
      kms_ops::build_authenticated_encryption_context (kms_ops.rs:49, KMS Decrypt AAD, called at :170);
      DynamoDbKeyStore::build_auth_ec (branch_key_store.rs:132; reconstruction in get_active_branch_key :792,
      get_branch_key_version :827, get_beacon_key :868, and the VersionKey ReEncrypt EC at :671);
      item_from_ec_and_enc (:1089, write) / record_from_ddb_item (:1141, read);
      record::encryption_context_from_item (record.rs:37) / to_attribute_map (:61) — both #[cfg(feature = "test-utils")]
  property: >
    The builders that produce the authenticated EC agree exactly with the spec definition
    (every item attribute except `enc`, plus `tablename` = configured logical key store name),
    and a stored item read back (item_from_ec_and_enc → DDB → record_from_ddb_item → build_auth_ec)
    reproduces exactly the EC KMS authenticated at write time: no attribute dropped, added or
    altered, Number attributes round-trip as the same decimal string.
  formal_spec: |
    spec fn auth_ec(attrs: Map<Seq<char>,Seq<char>>, n: Seq<char>) -> Map<Seq<char>,Seq<char>>
        { attrs.remove("enc"@).insert("tablename"@, n) }
    fn build_authenticated_encryption_context(a, n) -> (ec) ensures ec@ == auth_ec(a@, n@)
    fn build_auth_ec(&self, r) -> (ec)
        requires !r.attributes@.contains_key("enc"@)
        ensures ec@ == auth_ec(r.attributes@, self.inner.logical_key_store_name@)
    // write→read (AttributeValue modeled as S | N | B):
    requires ec@["tablename"@] == n@ && !ec@.contains_key("enc"@)
    ensures record_from_ddb_item(item_from_ec_and_enc(ec, enc)) == Ok(r) && r.enc@ == enc@ && auth_ec(r.attributes@, n@) == ec@
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 2 weeks
  threat_references:
    - {id: TM-MPL-005, category: Tampering, description: "Branch-key record substitution; residual = reconstructed EC must exactly match write-time EC"}
    - {id: TM-MPL-002, category: Spoofing, description: "Forged record decrypts under attacker-influenced key; EC binding makes forgery detectable"}
  trace_to_spec: >
    spec/framework/branch-key-store.md#encryption-context, #authenticating-a-keystore-item,
    #aws-kms-branch-key-decryption, #record-format, #writing-branch-key-and-beacon-key-to-keystore
  coverage_gap: 0.8
  coverage_evidence: >
    mpl/tests/test_key_store_record.rs::item_encryption_context_round_trips (:306) covers only the
    test-utils record.rs helpers, which production never calls. The production builders are private
    and are reached only by the live-AWS tests in mpl/tests/test_key_store_branch_key_store_integ.rs.
    Unchanged since a1e23d7.
  rationale: |
    KMS EC-as-AAD is the only integrity control on DynamoDB records. Equality depends on separately
    written builders plus an S/N AttributeValue round trip. Still the top residual of TM-MPL-005.
    Needs pure helpers extracted for the AttributeValue mapping and an abstract model of
    aws_sdk_dynamodb::AttributeValue (TCB). A user-supplied KeyStore is outside this proof (TB7).
    Non-goal (second pass): rollback of an older, authentic ACTIVE record. Its EC is genuine, so no
    property of these builders distinguishes it (TM-MPL-005 residual; see section 4).
  scoring:
    severity: 4        # TM-MPL-005 Critical
    coverage_gap: 0.8
    feasibility: 0.7   # TM-MPL-005 Likelihood Medium
    blast_radius: 4
    product: "4 × 0.8 × 0.7 × 4 = 8.96"
  quick_win: false     # 2 weeks
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 52 verified, 0 errors"
  proof_file: verus-proofs/t01_keystore_auth_ec.rs
  proof_note: "KMS and DynamoDB are modeled by assumptions (A_KMS, A_DDB), not checked. Overlaps C01 (40 verified): the C01 and T02 models are copied unchanged. New versus C01: the KMS-AAD builder as its own function, the KMS call model, the loop-based item and record mapping, VersionKey, and the authenticity theorem T01-E. No duplicate on branch Mahnush_Verus."
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T02
  rank: 2
  priority_score: 6.72
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/key_store/record.rs
    function: branch_key_materials_from_authenticated_encryption_context (:95); custom_encryption_context_from_authenticated_encryption_context (:79); malformed (:188)
  property: >
    Returns Ok(materials) exactly when the EC has a valid `type` ("branch:ACTIVE" with a `version`
    strictly extending "branch:version:", or a type strictly extending "branch:version:"), a
    `branch-key-id`, and the plaintext is 32 bytes. Output fields are then exactly determined.
    Every other input yields Err with Kind::InvalidMaterials.
    Spec completeness clause (completeness audit G1, EXPECTED FAIL on 9955ecd): the spec requires a
    branch key record to include `create-time` and `hierarchy-version`, and says that when the record
    does not contain the defined fields the operation MUST fail. The EC is built from every record
    attribute except `enc`, so "record contains the field" is "EC contains the field". The Ok
    characterization therefore also requires both keys. Today neither key is read on any read path,
    so an EC without them is accepted. Where the check lives is an owner decision: here, or in
    `record_from_ddb_item` (T01's read side), which is where the spec says the operation MUST fail.
    The pure predicate and the proof are the same in either place.
  formal_spec: |
    fn branch_key_materials_from_authenticated_encryption_context(ec, pt) -> (r)
      ensures r.is_Ok() <==> ec@.contains_key("type"@)
                && (ec@["type"@] == "branch:ACTIVE"@ ==> ec@.contains_key("version"@))
                && strict_prefix("branch:version:"@, ver_src(ec@))
                && ec@.contains_key("branch-key-id"@) && pt@.len() == 32
                && ec@.contains_key("create-time"@) && ec@.contains_key("hierarchy-version"@)   // G1: FAILS today
      ensures r matches Ok(m) ==> m.branch_key@ == pt@ && m.branch_key_id@ == ec@["branch-key-id"@]
                && m.branch_key_version@ == ver_src(ec@).subrange(15, ver_src(ec@).len() as int)
                && m.encryption_context@ == custom(ec@)
      ensures r matches Err(e) ==> e.kind() == Kind::InvalidMaterials
    // Record-completeness view of the same clause (spec: every defined field present, else MUST fail):
    //   record_from_ddb_item(item) matches Ok(r) ==> r.enc present && auth_ec(r.attributes@, n@) contains
    //   "branch-key-id", "type", "kms-arn", "create-time", "hierarchy-version"   // only `enc` is required today
    // `kms-arn` is already required one step later, by decrypt_branch_key (kms_ops.rs:172).
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-005, category: Tampering, description: "Reconstruction must not accept a mis-typed or mis-versioned record"}
  trace_to_spec: >
    spec/framework/branch-key-store.md#branch-key-materials-from-authenticated-encryption-context,
    #custom-encryption-context-from-authenticated-encryption-context,
    #record-format (:677 "A branch key record MUST include", `create-time` :690, `hierarchy-version` :692),
    #getactivebranchkey / #getbranchkeyversion / #getbeaconkey ("If the record does not contain the
    defined fields, this operation MUST fail": :531, :553, :574)
  coverage_gap: 0.6
  coverage_evidence: >
    mpl/tests/test_key_store_record.rs (23 tests): branch-type, version, beacon, wrong-length
    (materials_branch_key_rejects_wrong_length :169) and custom-EC extraction cases.
    No test builds a record or EC without `create-time` or `hierarchy-version` (completeness audit G1).
  rationale: |
    Final decode of KMS-authenticated data into the materials every hierarchical wrap/unwrap uses.
    Straight-line Map code. The decrypted key is now held in Zeroizing during parsing (record.rs:100),
    which does not change the functional property. Paired with T01 it closes
    "authenticated bytes → correct materials".
    G1 (second-pass audit): code and spec evidence. `record_from_ddb_item` (branch_key_store.rs:1141-1200)
    requires only `enc` and checks attribute types; this function (record.rs:95) requires `type`,
    `version` (ACTIVE only), `branch-key-id` and a 32-byte key (:164); `decrypt_branch_key` requires
    `kms-arn` (kms_ops.rs:172). `ATTR_CREATE_TIME` and `ATTR_HIERARCHY_VERSION` occur in mpl/src only on
    write paths (branch_key_store.rs:711, :1098; encryption_context.rs:67, :77). Impact is low because a
    record altered after encryption fails KMS Decrypt (the EC is the AAD); only a record from a
    non-conforming writer that never had the fields is accepted, and no key is exposed or mis-selected.
    The gap is kept at 0.6: the 23 tests still cover most branches and the clause adds one untested
    branch pair, so the score is unchanged. Non-goal (second pass): rollback of an older, authentic ACTIVE
    record is not decided here (TM-MPL-005 residual; no property of this function can tell it apart).
  scoring:
    severity: 4
    coverage_gap: 0.6
    feasibility: 0.7
    blast_radius: 4
    product: "4 × 0.6 × 0.7 × 4 = 6.72"
  quick_win: true      # score > 6.0, effort ≤ 1 week
  proof_status: "Partly proved (model level, not the shipped code, under stated hypotheses): 21 verified, 1 errors"
  proof_file: verus-proofs/t02_record_reconstruction.rs
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T03
  rank: 3
  priority_score: 5.12
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/key_store/kms_ops.rs (+ caller decrypt_branch_key :162; version_key in branch_key_store.rs:641)
    function: resolve_key_store_arn (:88; KmsKeyArn / KmsMrKeyArn arms :94-95, compatibility check :105, Ok :113)
  property: >
    In single-key modes the KeyId sent to KMS Decrypt/ReEncrypt is always the CONFIGURED ARN, never
    the record's `kms-arn`. Success iff the record ARN is compatible (byte-equal for KmsKeyArn,
    MRK-match for KmsMrKeyArn); otherwise Err with Kind::Validation. decrypt_branch_key passes only
    this value as key_id (:179, :183).
  formal_spec: |
    fn resolve_key_store_arn(c, rec, bkid) -> (r: Result<String, Error>)
      requires c is KmsKeyArn || c is KmsMrKeyArn
      ensures r matches Ok(k) ==> k@ == configured(c)@
      ensures r.is_Ok() <==> compat_spec(c, rec@)
      ensures r matches Err(e) ==> e.kind() == Kind::Validation
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 1 day
  threat_references:
    - {id: TM-MPL-002, category: Spoofing, description: "Forged record decrypts under attacker-influenced KMS key — pinned-mode slice"}
  trace_to_spec: "spec/framework/branch-key-store.md#aws-kms-branch-key-decryption, #aws-key-arn-compatibility"
  coverage_gap: 0.8
  coverage_evidence: >
    resolve_key_store_arn is pub(crate) with no direct unit test. The compatibility predicate is
    tested in mpl/tests/test_key_store_kms_config.rs (22 tests). End-to-end coverage is live-AWS only.
  rationale: "Code-level control for Critical TM-MPL-002; cheap because the property is 'returns the configured string'. Logic unchanged since a1e23d7 (renamed). Scope note (second pass): the Discovery and MRDiscovery arms are not covered here. Discovery also runs on the encrypt path (hierarchical_keyring.rs:692 → get_active_branch_key, branch_key_store.rs:792, :801), where the record's ARN is trusted by spec; that is a configuration control (TM-MPL-002 residual), and T17 is about alias and region handling, not branch-key confidentiality."
  scoring:
    severity: 4        # TM-MPL-002 Critical
    coverage_gap: 0.8
    feasibility: 0.4   # Low
    blast_radius: 4
    product: "4 × 0.8 × 0.4 × 4 = 5.12"
  quick_win: false
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 39 verified, 0 errors"
  proof_file: verus-proofs/t03_resolve_pinned_arn.rs
  dependencies: [VR-2026-T11]   # soft: gives compat_spec its MRK meaning
```

```yaml
recommendation:
  id: VR-2026-T04
  rank: 4
  priority_score: 4.48
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/aws_kms/branch_key_wrap.rs
    function: wrap (:157; salt draw :164, IV draw :170)
  property: >
    Fresh local 16-byte salt and 12-byte IV per call, each filled by one successful RNG call before
    use, no cross-call state. Output is exactly salt‖iv‖uuid_bytes(version)‖ct‖tag with
    |output| = 60 + |pt|. aws-lc-rs preconditions hold (key 32 bytes, IV 12). On Err the partially
    built output is dropped and never returned.
  formal_spec: |
    fn wrap(m, ec, pt) -> (r)
      ensures r matches Ok(out) ==> out@.len() == 60 + pt@.len()
        && out@.subrange(0,16) == ghost_salt_draw@ && out@.subrange(16,28) == ghost_iv_draw@
        && out@.subrange(28,44) == uuid_bytes(m.branch_key_version@)
        && out@.subrange(44, out@.len() as int) == gcm_seal_spec(kdf(m.branch_key@, ghost_salt_draw@), ghost_iv_draw@, compute_aad_spec(m, ec), pt@)
  tool: Verus
  agent: mpl-verus-unsafe-ffi-safety
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-012, category: Elevation of Privilege, description: "AES-GCM salt/IV reuse in branch-key wrap — lengths and fresh-per-call structure"}
  trace_to_spec: "spec/framework/aws-kms/aws-kms-hierarchical-keyring.md#branch-key-wrapping, #ciphertext"
  coverage_gap: 0.7
  coverage_evidence: >
    mpl/tests/test_aws_kms_hierarchical_keyring.rs: wrap_ciphertext_layout_lengths_match_spec (:939),
    wrap_two_calls_produce_distinct_ciphertexts (:1168), unwrap_too_short_ciphertext_returns_error (:1187), round trips.
  rationale: "prim uses Nonce::try_assume_unique_for_key, so nonce discipline is on the caller. Structural half provable; the 224-bit collision bound is excluded."
  scoring:
    severity: 4
    coverage_gap: 0.7
    feasibility: 0.4
    blast_radius: 4
    product: "4 × 0.7 × 0.4 × 4 = 4.48"
  quick_win: false
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 45 verified, 0 errors"
  proof_file: verus-proofs/t04_branch_key_wrap.rs
  proof_note: "The model proves the structure around the draws (two separate generator calls per call that returns Ok, salt to the KDF, IV to AES-GCM, 60 + n layout relative to A_AES), not that the salt or the IV is fresh or unique: freshness comes from the aws-lc-rs generator, assumed only as A_RNG (the draws may be any values). The only distinctness result is conditional: if the draws of two calls differ (H_RNG_DIFFERS, never established), the outputs differ. No expected-FAIL obligation. All ensures are partial correctness (nothing proves wrap returns Ok). No duplicate on branch Mahnush_Verus."
  dependencies: [VR-2026-T05, VR-2026-T10]
```

```yaml
recommendation:
  id: VR-2026-T13
  rank: 5
  priority_score: 4.41
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/aws_kms/cache_entry_identifier.rs; mpl/src/aws_kms/hierarchical_keyring.rs
    function: >
      build_cache_identifier (cache_entry_identifier.rs:35; preimage :42-60; .expect :64);
      call sites HierarchicalKeyring on_encrypt (:665) and decrypt_edk_at_version (:908);
      field sources: partition id (:595-599, raw caller bytes or generate_partition_id :626),
      logical name from the key store (:605), bkid from config or supplier (resolve_branch_key_id :831)
  property: >
    The SHA-384 preimage is exactly 0x02‖0x00‖scope‖0x00‖partition‖0x00‖logicalName‖0x00‖bkid[‖0x00‖version].
    Encrypt and decrypt scopes never share a preimage. The preimage is injective in
    (partition, logicalName, bkid, version) WHEN those fields contain no 0x00 byte; without that
    precondition injectivity is FALSE (BUG-06). The internal `.expect` is unreachable.
  formal_spec: |
    spec fn pre(s, p, n, b, v) -> Seq<u8>
      { seq![0x02, 0x00, s, 0x00] + p + seq![0x00] + n + seq![0x00] + b + match v { Some(x) => seq![0x00] + x, None => seq![] } }
    fn build_cache_identifier(s, p, n, b, v) -> (out: [u8; 48]) ensures out@ == sha384_spec(pre(s, p@, n@, b@, v@))
    proof fn scope_separation(..) requires s1 != s2 ensures pre(s1, ..) != pre(s2, ..)
    proof fn injective_nul_free(..) requires no_nul(p1) && no_nul(n1) && no_nul(b1) && no_nul_opt(v1) && (same for 2)
                                             && pre(s,p1,n1,b1,v1) == pre(s,p2,n2,b2,v2)
                                    ensures p1 == p2 && n1 == n2 && b1 == b2 && v1 == v2
    // EXPECTED COUNTEREXAMPLE without no_nul (BUG-06, do not axiomatize away):
    //   (p="tenant\0x", n="L") vs (p="tenant", n="x\0L"), same bkid → equal preimages
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-009, category: Elevation of Privilege, description: "Cache-identifier collision returns wrong branch-key materials (BUG-06 confirmed on main)"}
    - {id: TM-MPL-010, category: Information Disclosure / EoP, description: "Shared-cache confusion"}
  trace_to_spec: >
    spec/framework/aws-kms/aws-kms-hierarchical-keyring.md#appendix-a-cache-entry-identifier-formulas, #partition-id
  coverage_gap: 0.7
  coverage_evidence: >
    mpl/tests/test_aws_kms_hierarchical_keyring.rs: cache_entry_identifier_for_encrypt_matches_manual_sha384 (:647),
    ..._for_decrypt_matches_manual_sha384 (:680), ..._encrypt_and_decrypt_differ_for_same_inputs (:708),
    ..._distinct_branch_key_ids_produce_distinct_outputs (:736), ..._distinct_versions_produce_distinct_outputs (:770).
    No NUL-in-field case (BUG-06 has no regression test in mpl/tests).
  rationale: |
    Rescored: TM-MPL-009 Likelihood is now Medium because BUG-06 is a confirmed open defect (RECHECK:
    keyring B served key store A's branch key; key store B called 0 times). cache_entry_identifier.rs
    is unchanged since a1e23d7. The proof gives the exact injectivity boundary and the counterexample.
    A fix (reject 0x00 at build/resolve time, or length-prefix with a spec change) is an owner decision;
    once a NUL check exists at the call sites, `no_nul` becomes a provable precondition. SHA-384
    collision resistance is excluded.
  scoring:
    severity: 3        # TM-MPL-009 High
    coverage_gap: 0.7
    feasibility: 0.7   # TM-MPL-009 Likelihood Medium (was Low)
    blast_radius: 3    # matters for shared caches
    product: "3 × 0.7 × 0.7 × 3 = 4.41"
  quick_win: false
  proof_status: "Partly proved (model level, not the shipped code, under stated hypotheses): 42 verified, 1 errors"
  proof_file: verus-proofs/t13_cache_identifier.rs
  proof_note: "The one error is the intentional expected-FAIL obligation lemma_bug06_injectivity_without_nul_precondition_EXPECTED_FAIL (BUG-06, High, open). The model identifier is injective if and only if the fields are NUL-free; a length-prefixed encoding is injective for all inputs (fix option 2, model only). No duplicate on branch Mahnush_Verus."
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T05
  rank: 6
  priority_score: 4.32
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/aws_kms/branch_key_wrap.rs
    function: derive_branch_key (private, :122; returns Zeroizing<[u8; 32]> :125, buffer :135, kbkdf_ctr_hmac call :136)
  property: >
    Fixed-info is exactly "aws-kms-hierarchy"(17) ‖ 0x00 ‖ salt(16) ‖ 0x00000100 (38 bytes),
    PRF HMAC-SHA-256, IKM the 32-byte branch key, OKM 32 bytes. wrap and unwrap reach the KDF only
    through this function.
  formal_spec: |
    fn derive_branch_key(bk: &[u8;32], salt: &[u8;16]) -> (r: Result<Zeroizing<[u8;32]>, Error>)
      ensures ghost_info@ == b"aws-kms-hierarchy"@ + seq![0x00u8] + salt@ + seq![0x00u8, 0x00, 0x01, 0x00]
           && ghost_info@.len() == 38 && ghost_alg == DigestAlg::Sha256 && ghost_okm_len == 32
      ensures r matches Ok(k) ==> (*k)@ == kbkdf_ctr_hmac_spec(Sha256, bk@, ghost_info@, 32)   // uninterpreted, TCB
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 1 day
  threat_references:
    - {id: TM-MPL-014, category: Elevation of Privilege, description: "KBKDF fixed-info / L-value misuse weakens branch-key derivation"}
  trace_to_spec: "spec/framework/aws-kms/aws-kms-hierarchical-keyring.md#branch-key-wrapping; NIST SP 800-108 §4.1"
  coverage_gap: 0.9
  coverage_evidence: >
    Round trips in test_aws_kms_hierarchical_keyring.rs use the same function on both sides, so
    layout drift is undetected. prim/tests/test_kbkdf_ctr_hmac.rs::test_kbkdf_ctr_hmac_raw_vectors (:329) tests only the primitive.
  rationale: "Interop-breaking, possibly weakening, invisible to self-consistent tests. Output now Zeroizing (daac26c), which does not change the layout property."
  scoring:
    severity: 3
    coverage_gap: 0.9
    feasibility: 0.4
    blast_radius: 4
    product: "3 × 0.9 × 0.4 × 4 = 4.32"
  quick_win: false
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 33 verified, 0 errors"
  proof_file: verus-proofs/t05_kbkdf_fixed_info.rs
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T06
  rank: 7
  priority_score: 4.20
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/aws_kms/hierarchical_keyring.rs; mpl/src/cmc/storm_tracking.rs
    function: >
      on_encrypt `now + self.inner.ttl` (hierarchical_keyring.rs:702); decrypt_edk_at_version `now + self.inner.ttl` (:945);
      StormTrackingCmc::classify_and_mark `now + self.inner.in_flight_ttl` (storm_tracking.rs:333; the state lock is held, taken at :739-740);
      within_grace_interval `inflight + grace_interval` (:680; also called from wait_for_leader at :394 while the guard from :388 is held);
      bounds would live in HierarchicalKeyringBuilder::build (:535; only ttl.is_zero() at :547) and
      StormTrackingCmcBuilder::build (:606; no upper bounds)
  property: >
    No `SystemTime + Duration` addition panics for any configuration the builders accept.
    EXPECTED TO FAIL as written (BUG-01 open): ttl is now a Duration, so Duration::MAX (or any value
    past the platform SystemTime range) is accepted and std's Add panics on overflow.
    Consequence (second pass): the two storm_tracking.rs sites panic while the state mutex is held, so
    unwinding poisons it and every later call on that cache instance returns Internal ("cache lock
    poisoned", :248). One panic is a persistent outage of that cache. The two hierarchical_keyring.rs sites
    panic outside any lock. The property itself, "no overflow panic", is unchanged.
  formal_spec: |
    // SystemTime::add(t, d) requires st_add_ok(t, d)   (TCB external spec)
    fn HierarchicalKeyringBuilder::build(self) -> (r) ensures r matches Ok(k) ==> k.ttl() <= MAX_TTL
    fn StormTrackingCmcBuilder::build(self) -> (r) ensures r matches Ok(c) ==> c.grace_interval() <= MAX_D && c.in_flight_ttl() <= MAX_D
    // add sites verify only once those bounds exist (or the adds become checked_add mapped to an error)
  tool: Verus
  agent: mpl-verus-zero-panic
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-018, category: Denial of Service, description: "Storm-tracking mis-configuration causes failures — here a process panic"}
    - {id: TM-MPL-022, category: Denial of Service, description: "Cache configuration → availability"}
    - {id: TM-MPL-023, category: Denial of Service, description: "Panic instead of error (config-driven)"}
  trace_to_spec: >
    spec/framework/aws-kms/aws-kms-hierarchical-keyring.md#cache-limit-ttl;
    spec/framework/storm-tracking-cryptographic-materials-cache.md#grace-interval, #inflight-ttl
  coverage_gap: 1.0
  coverage_evidence: >
    No large-Duration test: a search for u64::MAX / Duration::MAX in the hierarchical and storm-tracking
    tests finds none (scope). Sub-second tests (build_with_sub_second_ttl_keeps_it_exactly :225) use small values.
  rationale: "BUG-01 confirmed still present by RECHECK. Choosing a bound is an owner decision; Verus closes it afterwards. The lock-poisoning consequence at storm_tracking.rs:333 and :680 does not change the score inputs; the lock-handling slice (compute deadlines before taking the lock) is tracked in T21 (i)."
  scoring:
    severity: 2        # TM-MPL-018 Medium
    coverage_gap: 1.0
    feasibility: 0.7   # TM-MPL-018 Likelihood Medium
    blast_radius: 3
    product: "2 × 1.0 × 0.7 × 3 = 4.20"
  quick_win: false
  proof_status: "Partly proved (model level, not the shipped code, under stated hypotheses): 28 verified, 4 errors"
  proof_file: verus-proofs/t06_systemtime_add_overflow.rs
  proof_note: "Model level, not the shipped code. The four errors are the intentional BUG-01 obligations, one per addition site (lemma_bug01_site_702, _945, _333, _680 ..._EXPECTED_FAIL). Proved: a safe bound under which the addition cannot overflow; accepted configurations (Duration::MAX) that make each of the four additions panic; after a panic at storm_tracking.rs:333 or :680 the state mutex stays poisoned and later gets and puts return Internal (relative to A_MUTEX); two proposed fixes at model level (checked_add as an error; an upper bound in the builders, sound only relative to A_TIME_RANGE and A_NOW_CAP). Not proved: the platform range of SystemTime (A_TIME_RANGE, assumed), the clock value, panic = unwind, anything about the shipped code. No duplicate on branch Mahnush_Verus."
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T07
  rank: 8
  priority_score: 3.84
  origin: threat-driven
  target:
    crate: aws-crypto-mpl + aws-mpl-primitives
    file: mpl/src/keyring/raw_aes_keyring.rs; prim/src/lib.rs
    function: >
      RawAesKeyringBuilder::build (:350); RawAesKeyring::wrap_data_key (:146; IV :152, aes_encrypt call :163);
      <Builtin<RawAesKeyring> as Keyring>::on_encrypt (:399) / on_decrypt (:422; aes_decrypt call :472);
      prim::aes_encrypt (lib.rs:175) / aes_decrypt (:206)
  property: >
    (a) |wrapping_key| == wrapping_alg key length for every built keyring. (b) wrap_data_key allocates
    a fresh 12-byte IV per call, filled by one RNG call, never stored in self; the same bytes are the
    GCM nonce and the provider-info IV. (c) Every aes_encrypt/aes_decrypt call meets the aws-lc-rs
    preconditions (key length, |iv| == 12, |tag| == 16, |pt| == |ct|), so the only aes_decrypt Err is an
    authentication failure. (d) Ok ⇒ |EDK.ciphertext| == |pdk| + 16.
  formal_spec: |
    spec fn inv(k) -> bool { k.inner.wrapping_key@.len() == k.inner.wrapping_alg.key_len() }
    fn build(self) -> (r) ensures r matches Ok(k) ==> inv(k)
    fn wrap_data_key(&self, pdk, aad) -> (r) requires inv(*self)
      ensures r matches Ok(e) ==> e.ciphertext@.len() == pdk@.len() + 16
           && e.key_provider_info@.subrange(|name|+8, |name|+20) == ghost_iv_draw@
  tool: Verus
  agent: mpl-verus-unsafe-ffi-safety
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-011, category: Elevation of Privilege, description: "AES-GCM IV reuse in raw-AES keyring — length + fresh-per-call structure"}
  trace_to_spec: "spec/framework/raw-aes-keyring.md#onencrypt, #ondecrypt, #iv, #wrapping-algorithm, #wrapping-key"
  coverage_gap: 0.8
  coverage_evidence: >
    mpl/tests/test_raw_aes_keyring.rs (25 tests, incl. test_encrypted_data_key_wire_format :406);
    prim/tests/test_aes.rs (bad key/IV length, test_aes_decrypt_output_buffer_too_small :138).
    Still no two-call IV-distinctness test (scope).
  rationale: "Unchanged logic; locations moved into the builder and wrap_data_key. The BUG-07a plaintext residue on aes_encrypt Err is now tracked in T26."
  scoring:
    severity: 4
    coverage_gap: 0.8
    feasibility: 0.4
    blast_radius: 3
    product: "4 × 0.8 × 0.4 × 3 = 3.84"
  quick_win: false
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 53 verified, 0 errors"
  proof_file: verus-proofs/t07_raw_aes_wrap.rs
  proof_note: "Model level, not the shipped code. Verus proves that on Ok wrap_data_key makes exactly one 12-byte generator call and the logged bytes are both the AES-GCM IV and the IV in the provider info (the same keyring's decode returns exactly them), that on_encrypt without a data key makes two separate draws (data key, then IV), that the length preconditions of aes_encrypt and aes_decrypt hold at the call sites, that the model of build is Ok exactly when the key has the algorithm's length, and that unwrap_edk reads the layout the wrap wrote. IV freshness is assumed (A_RNG), not proved; the only distinctness result is conditional on A_RNG_DIFFERS. No gap found, no EXPECTED_FAIL. Observations: BUG-07(a) and BUG-10 are not modeled (T26); prim does not guard the tag length or the plaintext buffer length of aes_decrypt. Not shown: the shipped code, that TM-MPL-011 is mitigated, that no other code draws from the generator (H_NO_DRAW_PRIM, code reading), AES-GCM correctness. Not a duplicate of VR-013(d) or VR-014 on branch Mahnush_Verus."
  dependencies: [VR-2026-T20]
```

```yaml
recommendation:
  id: VR-2026-T14
  rank: 9
  priority_score: 3.78
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/aws_kms/hierarchical_keyring.rs
    function: >
      as_branch_key_materials (:1000); cache_entry_within_limits (:989; `elapsed <= ttl` :994);
      generate_partition_id (:626); cache puts in on_encrypt (:700) and decrypt_edk_at_version (:943)
  property: >
    (a) The keyring only puts CachedMaterials::BranchKey; any other variant read back yields Err.
    (b) A cached entry is used only if elapsed(now, creation_time) ≤ ttl, compared as full Durations
    (clock-skew Err mapped to 0). Consequence stated explicitly: an entry whose creation_time is later than
    `now` has elapsed = 0, so it counts as fresh (`unwrap_or(Duration::ZERO)` :993, `elapsed <= ttl` :994).
    The keyring writes entries with `creation_time(now)` (:701, :944), so a future time arises only from a
    clock step backwards or an entry put by other code into a shared cache. The proof states the
    behavior; whether it should be rejected is an owner decision. (c) The default partition id is 16 bytes with the v4 version nibble and
    RFC 4122 variant. (d) Cached entries carry no suite or commitment state.
  formal_spec: |
    fn as_branch_key_materials(e) -> (r) ensures r.is_Ok() <==> e.materials() is BranchKey
    fn cache_entry_within_limits(e, ttl: Duration) -> (r: bool) ensures r <==> elapsed_sat(ghost_now, e.creation_time()) <= ttl
    // elapsed_sat(now, c) == if c > now { 0 } else { now - c }   // so a future creation time is fresh
    fn generate_partition_id() -> (r) ensures r matches Ok(v) ==> v@.len() == 16 && (v@[6] >> 4) == 4 && (v@[8] >> 6) == 2
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-010, category: Information Disclosure / EoP, description: "Shared-cache confusion"}
  trace_to_spec: >
    spec/framework/aws-kms/aws-kms-hierarchical-keyring.md#partition-id, #cache-limit-ttl, #shared-cache-considerations
  coverage_gap: 0.6
  coverage_evidence: >
    mpl/tests/test_aws_kms_hierarchical_keyring.rs: partition_id_default_is_16_byte_v4_uuid (:289),
    build_with_shared_cache_round_trips_provided_cache (:484), BUG-09 regression
    on_encrypt_ttl_compares_the_full_duration (:1547). No test injects a wrong-kind cache entry.
  rationale: |
    Rescored: TM-MPL-010 Likelihood Medium (feasibility 0.7). BUG-09 is fixed, so (b) is now expected to
    verify exactly (the old "ttl + 1 s" truncation note is withdrawn). The default partition id can
    contain 0x00, which links to T13. Future work: if a caching CMM is added, its cache id must bind the
    commitment policy or suite (CVE-2026-6550 class); that would be a new target.
  scoring:
    severity: 3        # TM-MPL-010 High
    coverage_gap: 0.6
    feasibility: 0.7   # Likelihood Medium (was Low)
    blast_radius: 3
    product: "3 × 0.6 × 0.7 × 3 = 3.78"
  quick_win: false
  proof_status: "Partly proved (model level, not the shipped code, under stated hypotheses): 48 verified, 1 errors"
  proof_file: verus-proofs/t14_hierarchical_cache_gates.rs
  proof_note: "Model level, not the shipped code. Verus proves that the TTL gate accepts exactly when now <= creation + ttl for every instant, creation time and TTL (inclusive boundary to one nanosecond), that the kind gate passes exactly BranchKey, that the entry the keyring writes is a BranchKey fresh at its own reading, that a lookup at a keyring identifier never fails the kind check under A_DIGEST_CR and A_FOREIGN_RESOURCE_ID, and, given H_UUID_BUILDER and A_RNG_FILL, that the default partition id is a v4 UUID. For a whole-second TTL it shows the exact window (ttl, ttl + 1 s) on which the a1e23d7 check and the current one differ. The intentional EXPECTED_FAIL obligation lemma_future_creation_rejected_EXPECTED_FAIL is finding F1: a creation time later than the keyring's clock counts as fresh for every TTL. Not a spec mismatch, not shown exploitable, an owner decision. Not shown: the shipped code, that TM-MPL-010 is mitigated or open, one clock reading for the gate and the put, the Err returns at the call sites, concurrency, which BranchKey entry a keyring gets (BUG-06, T13). No duplicate on branch Mahnush_Verus."
  dependencies: [VR-2026-T13]
```

```yaml
recommendation:
  id: VR-2026-T27     # provisional: TM-MPL-025 is static reasoning, unconfirmed until a reproducer exists
  rank: 10
  priority_score: 3.78
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/aws_kms/hierarchical_keyring.rs; mpl/src/cmc/storm_tracking.rs
    function: >
      <Builtin<HierarchicalKeyring> as Keyring>::on_decrypt (:734; supplier-resolved bkid :746-748; EDK loop :751-772,
      filter :752-762, per-EDK attempt :764, error collection :770);
      try_decrypt_edk (:867; length guard :879; version bytes :889-894);
      decrypt_edk_at_version (:901; cache id :908; cache lookup :916-924; key-store read `get_branch_key_version` :934-938;
      put after a successful read :947-953, so a failed read is never cached);
      StormTrackingCmc::classify_and_mark (storm_tracking.rs:264; new key marks a slot in flight :315; fan-out-full wait :310-313;
      duplicate-version wait :326-335); DEFAULT_STORM_FAN_OUT = 20 (:115)
  property: >
    For one decrypt call with an EDK list E and a resolved branch-key id b, let M be the EDKs that pass the
    filter (provider id "aws-kms-hierarchy" and provider info equal to b) and have a ciphertext of at least
    44 bytes. (a) The loop runs at most |E| iterations and makes at most |M| cache lookups and at most |M|
    key-store reads; each read is for the version bytes of one EDK. This verifies on the current code. The cost of
    one read inside the KeyStore (a DynamoDB GetItem and, for an existing record, a KMS Decrypt) is not modeled. (b) EXPECTED TO FAIL: no bound on key-store
    reads that is independent of the sender-chosen |E| exists. The reads are |M| for |M| distinct unknown
    versions, up to 65,535 per message (test_keyring_memory.rs:4), and duplicates of the same unknown version
    re-read, because there is no negative cache and no per-decrypt budget. The proof states the exact bound
    (a) and returns the counterexample to (b); which bound to add (an EDK cap in the MPL, a per-decrypt budget,
    de-duplication of versions within one call, negative caching) is an owner decision. The spec says OnDecrypt
    MUST attempt each EDK in the filtered set (aws-kms-hierarchical-keyring.md:242), so a constant cap is a
    deviation unless the ESDK limit `max_encrypted_data_keys` (default None, esdk/src/config.rs:35, :42) is the
    place that applies it. Excluded: wall-clock time (each duplicate unknown version waits about one grace
    interval, TM-MPL-025 path 3), DynamoDB capacity and KMS cost, and the interleaving of in-flight slots
    (path 2), which belongs to T21 (g) and (h).
  formal_spec: |
    // ghost: ks_calls counts get_branch_key_version calls during one on_decrypt. The KeyStore trait call is an
    // external spec (TCB) that increments it by one. Pure loop fragments are extracted from the async fns.
    spec fn matching(es: Seq<Edk>, b: Seq<char>) -> Seq<Edk>
      { es.filter(|e| e.provider_id == "aws-kms-hierarchy"@ && utf8(e.provider_info) == Some(b) && e.ciphertext.len() >= 44) }
    fn on_decrypt(&self, input) -> (r)
      ensures ghost_iterations <= input.encrypted_data_keys@.len()
      ensures ghost_ks_calls <= matching(input.encrypted_data_keys@, ghost_bkid@).len()          // (a) verifies
      ensures ghost_ks_calls <= MAX_KS_CALLS_PER_DECRYPT                                          // (b) FAILS: no such constant exists
      ensures ghost_ks_calls <= distinct_versions(matching(input.encrypted_data_keys@, ghost_bkid@))  // (b') FAILS: duplicates re-read
    // counterexample for (b): |E| = 65,535 EDKs naming b, each with a distinct unknown version at ciphertext[28..44]
    // counterexample for (b'): the same unknown version repeated n times
  tool: Verus
  agent: mpl-verus-zero-panic   # loop-bound and termination proofs over a pure extraction, as for the sign_fixed_len bound
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-025, category: Denial of Service, description: "Decrypt-input amplification: sender-chosen EDK count and branch-key versions drive key-store reads, in-flight slots and wall-clock time (provisional, static reasoning)"}
    - {id: TM-MPL-018, category: Denial of Service, description: "Paths 2 and 3 rely on the stale in-flight mark and the no-deadline waiter (T21 (g), (h))"}
  trace_to_spec: >
    spec/framework/aws-kms/aws-kms-hierarchical-keyring.md#ondecrypt (:236-249; no bound is specified, the proof is stated
    against the code as baseline assurance); spec/framework/storm-tracking-cryptographic-materials-cache.md#fanout
  coverage_gap: 0.9
  coverage_evidence: >
    mpl/tests/test_keyring_memory.rs::raw_aes_keyring (:100) and ::hierarchical_keyring (:113) decrypt with many
    EDKs but check memory growth only, and the hierarchical case is built so that decrypt never calls the key
    store ("every key is for another keyring"). FakeKeyStore counts get_version calls
    (test_aws_kms_hierarchical_keyring.rs:1306) and asserts single-EDK counts (:1764, :2192), but the only
    several-EDK test (on_decrypt_with_several_failing_edks_aggregates_without_a_single_cause :1998) uses
    ciphertexts shorter than 44 bytes that fail before any key-store call. No test asserts a bound on key-store
    calls per decrypt, and none sends two matching EDKs through the cache and key store.
  rationale: |
    New in the second pass (TM-MPL-025, Risk Medium = Severity Medium x Likelihood Medium, provisional). Path 1
    (one key-store read per matching EDK, no negative cache, no default cap) follows from the code and the default
    configuration. Paths 2 and 3 need a reproducer, and so does the whole threat: a test that sends N EDKs with
    distinct unknown versions through a DefaultCmc and counts key-store calls and elapsed time, and a second one
    with duplicate versions. Until a reproducer exists the threat is unconfirmed and this target is provisional.
    The proof adds value either way: (a) is the exact linear cost, (b) is a precise statement of what is missing,
    and the same loop shape is reused by T19 and T16. BUG-05(b) (a 44-59 byte EDK reaches the key store) is not
    the cause: a valid-length EDK does the same. Blast radius 3 and not 4: reachable only in a service that
    decrypts ciphertext from a third party with a key-store-backed hierarchical keyring.
  scoring:
    severity: 2        # TM-MPL-025 Medium
    coverage_gap: 0.9
    feasibility: 0.7   # TM-MPL-025 Likelihood Medium
    blast_radius: 3
    product: "2 × 0.9 × 0.7 × 3 = 3.78"
  quick_win: false
  proof_status: "Partly proved (model level, not the shipped code, under stated hypotheses; provisional because TM-MPL-025 is unconfirmed): 51 verified, 1 errors"
  proof_file: verus-proofs/t27_hierarchical_decrypt_call_bound.rs
  proof_note: "Model level, not the shipped code, and provisional: TM-MPL-025 is unconfirmed (no reproducer). Verus proves that for every EDK list of n entries, every key store answer and every starting cache, loop iterations are at most n, attempts at most the EDKs that pass the filter, cache reads at most the EDKs with at least 44 bytes of ciphertext, and key store calls at most that number and at most one per attempt; the cache can only lower the count. The one intentional EXPECTED_FAIL obligation is lemma_constant_bound_on_key_store_calls_EXPECTED_FAIL (F1): no constant bound holds, because n EDKs naming n distinct versions make n key store calls (premises: no entry in the starting cache, an injective cache identifier, no successful unwrap) and duplicates of one unknown version make n calls for every n. T19's loop model and T14's cache model are copied. Through the Rust ESDK or its C++ shim the list is at most 65535 entries and at most the optional max_encrypted_data_keys (default no limit), checked before the CMM (code reading); direct MPL callers and the other clients are not covered by that check. Not shown: the shipped code, time or cost, eviction, storm tracking, that TM-MPL-025 is real, exploitable or mitigated. No duplicate on branch Mahnush_Verus."
  dependencies: [VR-2026-T21]   # soft: paths 2 and 3 use T21's in-flight findings
```

```yaml
recommendation:
  id: VR-2026-T26
  rank: 11
  priority_score: 3.20
  origin: threat-driven
  target:
    crate: aws-crypto-mpl + aws-mpl-primitives
    file: mpl/src/keyring/raw_aes_keyring.rs; prim/src/lib.rs; mpl/src/aws_kms/branch_key_wrap.rs; mpl/src/aws_kms/hierarchical_keyring.rs; mpl/src/key_store/kms_ops.rs; mpl/src/cmc/local.rs; prim/src/ecdsa.rs
    function: >
      <Builtin<RawAesKeyring> as Keyring>::on_decrypt (plaintext buffer `vec![0u8; ..]` :471, aes_decrypt-Err path, wrong-length path :489);
      RawAesKeyring::wrap_data_key (`ciphertext` Vec :162 receiving plaintext from aes_encrypt :163);
      prim::aes_encrypt (plaintext copied :185 before the key/nonce checks that can return Err, :188);
      branch_key_wrap::unwrap (:230, returns Vec<u8>) → HierarchicalKeyring::on_decrypt (:767, PlaintextDataKey::new);
      kms_ops::decrypt_branch_key (KMS plaintext Blob `.into_inner()`, returned Vec) → record.rs:100 Zeroizing;
      LocalCmc::get_fresh (local.rs:131) and prune_tail (:166), with CACHE_PRUNING_TAIL_SIZE = 1 (:69): an expired entry is
      dropped only when it is read, falls in the pruned tail, or is evicted at capacity;
      prim::ecdsa_generate_keypair (ecdsa.rs:373: private-key DER copied into a plain `Vec` at :387, dropped on the length-check
      error return :391-392; SignatureKeyPair is `Clone` and not zeroizing, :324-326), whose only in-repo caller moves the
      Vec into the zeroizing SigningKey on success (default_cmm.rs:139, :148)
  property: >
    For each listed function and every exit path (Ok, every Err, every `?`), each heap buffer that has
    held plaintext key bytes is either moved into a ZeroizeOnDrop / Zeroizing owner or zeroized before it
    is dropped. EXPECTED TO FAIL on at least: (F1) raw-AES on_decrypt drops `plaintext_dk` unwiped on the
    aes_decrypt-Err and wrong-length paths; (F2) BUG-07a, prim::aes_encrypt leaves plaintext in the
    caller's buffer on Err and wrap_data_key drops it unwiped; (F3) unwrap's returned Vec and the KMS
    plaintext Vec are plain Vec<u8> between producer and wrapper; (F4) a cache entry holding branch-key
    materials stays resident in plaintext after its expiry time until it is read, pruned or evicted
    (the entry is zeroized on drop, not on expiry), so residency can exceed the TTL; (F5) ecdsa_generate_keypair
    drops `signing_key` (the private-key DER) unwiped when the verification-key length check fails. F4 and F5
    need TA4 (already inside the process), so the threat's likelihood is unchanged. The spec itself says an
    implementation SHOULD avoid F4 (cryptographic-materials-cache.md#background-processing, :179-184).
  formal_spec: |
    // ghost: secret(buf) set when key bytes are written; wiped(buf) set by Zeroize::zeroize or by moving buf
    // into a ZeroizeOnDrop type (zeroize crate drop semantics = TCB external spec)
    spec fn clean_exit(bufs: Set<BufId>) -> bool { forall|b| bufs.contains(b) && secret(b) ==> wiped(b) || moved_to_zod(b) }
    fn on_decrypt(&self, input) -> (r) ensures clean_exit(ghost_local_bufs)        // expected: FAILS (F1)
    fn aes_encrypt(alg, iv, key, msg, aad, ct) -> (r) ensures r.is_Err() ==> ct@ == old(ct)@   // expected: FAILS (F2, BUG-07a)
    fn unwrap(m, ec, ct) -> (r) ensures r matches Ok(v) ==> caller_obligation_wrap(v)          // discharged at hierarchical_keyring.rs:767
    fn ecdsa_generate_keypair(alg) -> (r) ensures r.is_Err() ==> no_live_unwiped(ghost_signing_key_vec)   // expected: FAILS (F5, ecdsa.rs:391-392)
    spec fn wiped_at_expiry(c: LocalCmc, now) -> bool { forall|e| c.store@.contains(e) ==> e.expiry_time() > now }
    fn get_fresh(&self, id) -> (r) ensures wiped_at_expiry(*self, ghost_now)                    // expected: FAILS (F4): only the tail and the read id are checked
  tool: Verus
  agent: mpl-verus-unsafe-ffi-safety
  estimated_effort: 2 weeks
  threat_references:
    - {id: TM-MPL-015, category: Information Disclosure, description: "Secret material not zeroized — transient and error-path copies, expired cache entries resident until read, un-wiped ECDSA private-key Vec on an error path (residual after zeroize-on-drop)"}
  trace_to_spec: "spec/framework/structures.md#plaintext-data-key ('kept secret'); no clause mandates zeroization — baseline assurance; spec/framework/cryptographic-materials-cache.md#background-processing (SHOULD remove expired entries, relevant to F4)"
  coverage_gap: 1.0
  coverage_evidence: >
    Zeroize tests cover the types only (test_encryption_materials.rs::test_plaintext_data_key_zeroize :248,
    test_decryption_materials.rs::test_plaintext_data_key_zeroize_decryption :228). No test checks the
    transient or error-path buffers listed here. For F4, test_local_cmc.rs::test_pruning_does_not_evict_outside_tail (:465)
    asserts that an expired entry outside the pruning tail survives, so the tests encode the residency. For F5, the
    error return is unreachable from a test (key length is fixed by the algorithm), and no test checks wiping.
  rationale: |
    Replaces retired T08. The long-lived secret types now zeroize on drop, so TM-MPL-015 was lowered to
    Medium/Low; what remains is exactly these transient sites (threat model §8 TM-MPL-015 residuals,
    mpl-spec-security-analysis.md). Verus does not model Drop natively, so the proof needs ghost "secret /
    wiped" state over local buffers; that is why the effort is 2 weeks. Fixes (Zeroizing buffers;
    truncate or wipe the output on aes_encrypt Err) change behavior and are owner decisions.
    Second pass (TM-MPL-015, rating Low unchanged): F4 and F5 were added; the score does not change because the
    gap was already 1.0. A fix for F4 (an active sweep of expired entries) or F5 (Zeroizing around the Vec)
    is an owner decision. Excluded: Vec reallocation copies, allocator/OS residency, the cache holding branch
    keys for the TTL by design, aws-lc-rs internal buffers (including the `EcPrivateKeyRfc5915Der` it returns).
  scoring:
    severity: 2        # TM-MPL-015 Medium (was High)
    coverage_gap: 1.0
    feasibility: 0.4   # Low
    blast_radius: 4
    product: "2 × 1.0 × 0.4 × 4 = 3.20"
  quick_win: false
  proof_status: "Partly proved (model level, not the shipped code, under stated hypotheses; structural, it shows which exit paths end in a wiping type and does not show that any memory is zero): 48 verified, 7 errors"
  proof_file: verus-proofs/t26_transient_secret_buffers.rs
  proof_note: "Model level, not the shipped code. Structural: the model has no memory contents and does not show that any byte is zero; it shows which type owns each secret-holding buffer when each exit path ends. Seven intentional EXPECTED_FAIL obligations, each a path the code shows: F1 raw_aes_keyring.rs:489-495 (BUG-10), F2a raw_aes_keyring.rs:162-177 and F2b branch_key_wrap.rs:192-207 (BUG-07(a) caller impact, aes_encrypt Err), F4 cmc/local.rs:131-182 and :69 (an expired entry stays resident until read, pruned or evicted; T23 owns the capacity and TTL invariants and is not proved), F5 prim/src/ecdsa.rs:387 and :391-397, F6 branch_key_materials.rs:183 and :186 (new), F7 builder setters that replace a set key (new). Every in-repo caller moves the three bare hand-offs into a wiping type. Assumed: A_ZEROIZE_ON_DROP, A_ZEROIZE_CALL, A_AEAD_OPEN_CLEARS, A_AWS_LC_BUFFER. Code reading: H_MODEL_MATCH and eleven more (file header). Not shown: that any byte is zero, compiler and allocator copies, panics, async cancellation, third-party internals, that any trigger can fire. TM-MPL-015 is not shown mitigated. Score, rank, gap and quick-win unchanged."
  related_bugs:
    - {bug: BUG-10, severity: Low, evidence: "code reading, no proof (mpl is not Verus-enabled)", threat: TM-MPL-015, target: T26, note: "RawAesKeyring::on_decrypt drops an authenticated plaintext data key un-wiped on the wrong-length path (site F1); branch_key_wrap::unwrap holds a plain Vec<u8> (site F3)"}
    - {bug: "BUG-07(a)", evidence: "prim-side facts proved in-crate on Mahnush_Verus (C03, VR-014); caller impact is code reading", threat: TM-MPL-015, target: "T26 (F2)", note: "callers wrap_data_key and branch_key_wrap::wrap drop the plaintext data key un-wiped on an aes_encrypt Err; cannot fire today"}
  scope_note: >
    Scope note only; no property, score, coverage gap, feasibility or severity changed. BUG-10 is the bug report for site F1's wrong-length continue
    (raw_aes_keyring.rs:489-494: an authenticated plaintext data key is dropped un-wiped, while the success path at :497 moves the buffer into PlaintextDataKey)
    and for F3's branch_key_wrap::unwrap buffer (:275, a bare Vec<u8> is returned). The BUG-07(a) caller impact names one caller that the function list above does not:
    branch_key_wrap::wrap (branch_key_wrap.rs:157, aes_encrypt call :199); wrap_data_key (raw_aes_keyring.rs:163) is already in F2. The failure cannot fire today:
    key and IV sizes are fixed by type in wrap, and the raw-AES wrapping-key length is checked at RawAesKeyringBuilder::build (raw_aes_keyring.rs:369-379).
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T10
  rank: 12
  priority_score: 2.88
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/aws_kms/branch_key_wrap.rs; mpl/src/aws_kms/hierarchical_keyring.rs
    function: compute_aad (branch_key_wrap.rs:61); uuid_str_to_16_bytes (:92, private); uuid_16_bytes_to_str (hierarchical_keyring.rs:644, private)
  property: >
    compute_aad returns Ok exactly when the version is a 36-char canonical UUID and the EC is
    serializable; the AAD is then "aws-kms-hierarchy" ‖ utf8(bkid) ‖ uuid_bytes(version) ‖ to_bytes(ec).
    For a fixed bkid, (version, ec) ↦ AAD is injective. For every 16-byte b,
    uuid_str_to_16_bytes(uuid_16_bytes_to_str(b)) == Ok(b).
  formal_spec: |
    fn compute_aad(bkid, ver, ec) -> (r) ensures r.is_Ok() <==> canonical_uuid(ver@) && serializable(ec@)
      ensures r matches Ok(a) ==> a@ == "aws-kms-hierarchy"@ + bkid@ + uuid_bytes(ver@) + ser(ec@)
    proof fn aad_injective_fixed_bkid(..) ensures uuid_bytes(v1@) == uuid_bytes(v2@) && e1@ == e2@   // uses T15
    proof fn uuid_round_trip(b: [u8;16]) ensures uuid_str_to_16_bytes(&uuid_16_bytes_to_str(&b), _) == Ok(b)
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-013, category: Tampering, description: "Branch-key wrap/unwrap AAD constructed inconsistently"}
  trace_to_spec: "spec/framework/aws-kms/aws-kms-hierarchical-keyring.md#branch-key-wrapping-and-unwrapping-aad"
  coverage_gap: 0.6
  coverage_evidence: "mpl/tests/test_aws_kms_hierarchical_keyring.rs: compute_aad_layout_for_known_inputs (:826) and mismatch/round-trip tests."
  rationale: "Expected: cross-bkid injectivity is false (no length prefix; spec layout), harmless because each AAD is used under its own branch key. Unchanged since a1e23d7."
  scoring:
    severity: 3
    coverage_gap: 0.6
    feasibility: 0.4
    blast_radius: 4
    product: "3 × 0.6 × 0.4 × 4 = 2.88"
  quick_win: false
  proof_status: "Partly proved (model level, not the shipped code, under stated hypotheses): 55 verified, 1 errors"
  proof_file: verus-proofs/t10_compute_aad_uuid.rs
  proof_note: "Model level, not the shipped code. Verus proves the Ok set of compute_aad, the layout label || id || version || serialized context (a consistency check against the spec table), injectivity of to_bytes, injectivity of the AAD for a fixed branch key id or for ids of equal length, the UUID round trip for every 16-byte input, and the exact accept set of the version gate. The intentional EXPECTED_FAIL obligation lemma_aad_injective_all_inputs_EXPECTED_FAIL is finding F1: the AAD has no length or separator before the branch key id, so triples with ids of different length can collide (proved for the model; one pair also run through the shipped compute_aad, byte-equal, not a proof). The layout is fixed by the spec; no severity or exploit is claimed. Not shown: the shipped code, that TM-MPL-013 is mitigated, key separation between ids (H_KEY_SEPARATION, not used), from_bytes (T15), AES-GCM. No duplicate on branch Mahnush_Verus."
  dependencies: [VR-2026-T15]
```

```yaml
recommendation:
  id: VR-2026-T11
  rank: 13
  priority_score: 2.88
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/aws_kms/mrk_match.rs; mpl/src/key_store/kms_config.rs
    function: aws_kms_mrk_match_for_decrypt (mrk_match.rs:24); is_multi_region_arn (:52); is_alias_arn (:62); is_arn_compatible (kms_config.rs:86); parse_arn (:31)
  property: >
    True exactly when neither input is an alias ARN and either the inputs are identical, or both are MRK
    ARNs (6 ':'-segments, "arn", service "kms", resource "key/mrk-…") equal on partition, service,
    account, resource type and id, region the only possible difference. Symmetric. is_arn_compatible
    is byte-equality for KmsKeyArn, the MRK match for KmsMrKeyArn, true for Discovery modes.
  formal_spec: |
    fn aws_kms_mrk_match_for_decrypt(a, b) -> (r: bool)
      ensures r <==> !is_alias(a@) && !is_alias(b@) && (a@ == b@ || (is_mrk(a@) && is_mrk(b@) && same_except_region(a@, b@)))
      ensures r == aws_kms_mrk_match_for_decrypt_spec(b@, a@)
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 2 weeks
  threat_references:
    - {id: TM-MPL-004, category: Tampering, description: "ARN/MRK match accepts a non-matching key ARN"}
  trace_to_spec: "spec/framework/aws-kms/aws-kms-mrk-match-for-decrypt.md#implementation; spec/framework/branch-key-store.md#aws-key-arn-compatibility"
  coverage_gap: 0.6
  coverage_evidence: "mpl/tests/test_aws_kms_mrk_match.rs (incl. identical_aliases_return_false :32); mpl/tests/test_key_store_kms_config.rs."
  rationale: "Parser inconsistency to settle: mrk_match uses split(':') (exactly 6) while parse_arn uses splitn(6, ':'). Unchanged logic."
  scoring:
    severity: 3
    coverage_gap: 0.6
    feasibility: 0.4
    blast_radius: 4
    product: "3 × 0.6 × 0.4 × 4 = 2.88"
  quick_win: false
  proof_status: "Partly proved (model level, not the shipped code, under stated hypotheses and readings): 56 verified, 2 errors"
  proof_file: verus-proofs/t11_mrk_match_for_decrypt.rs
  proof_note: "Model level, not the shipped code. Partly a consistency check of the code against the spec text (the spec side is a second definition written from the spec, under five named readings including A_SPEC_FIVE_COLONS). Verus proves, without a spec reading, that the match is true exactly when neither input is an alias ARN and either they are byte-equal or both are code-MRK ARNs equal except the region; symmetric and transitive; replicas match; the is_arn_compatible arms and accept set; the relation to parse_arn. The two intentional EXPECTED_FAIL obligations are lemma_spec_identical_returns_true_EXPECTED_FAIL (F1: identical alias ARNs are false in the code, true in the spec text; documented deviation, fails closed; T03 O1) and lemma_code_no_looser_than_spec_text_EXPECTED_FAIL (F2: the code accepts an empty partition, region or account that the spec text does not; reading-dependent; no exposure shown; T03 O2). The split(':') against splitn(6, ':') difference is real (O2): the seven-piece pair is rejected in the code. Not shown: the shipped code, that TM-MPL-004 is mitigated, three spec clauses and the reject conditions of parse_arn that no claim pins. Copies T03 and T17 definitions. No duplicate on branch Mahnush_Verus."
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T12
  rank: 14
  priority_score: 2.88
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/cmm/default_cmm.rs
    function: merge_reproduced_encryption_context (:273, private); call in decrypt_materials (:177, call :198)
  property: >
    No reproduced EC → (message EC, ∅). Otherwise Ok exactly when both agree on every shared key; then
    ec = m ∪ r, m ⊆ ec, required keys = dom(r) \ dom(m) ⊆ dom(ec). The EC given to the keyring is
    exactly the merged map.
  formal_spec: |
    fn merge_reproduced_encryption_context(m, r) -> (res)
      ensures r is None ==> res == Ok((*m, empty))
      ensures r matches Some(rr) ==> (res.is_Ok() <==> forall|k| m@.contains_key(k) && rr@.contains_key(k) ==> m@[k] == rr@[k])
      ensures res matches Ok((ec, req)) && r matches Some(rr) ==> ec@ == m@.union_prefer_right(rr@) && req@ == rr@.dom().difference(m@.dom())
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-017, category: Tampering, description: "Reproduced-EC merge drops or alters bound context"}
  trace_to_spec: "spec/framework/cmm-interface.md#decrypt-materials; spec/framework/default-cmm.md#decrypt-materials"
  coverage_gap: 0.6
  coverage_evidence: "mpl/tests/test_default_cmm.rs reproduced-EC tests (e.g. test_decrypt_materials_reproduced_ec_mismatched_values_fails :538)."
  rationale: "The transition checks now stop a keyring from altering the EC afterwards (C07), but the merge itself is still the only guard that decrypt AAD equals encrypt AAD."
  scoring:
    severity: 3
    coverage_gap: 0.6
    feasibility: 0.4
    blast_radius: 4
    product: "3 × 0.6 × 0.4 × 4 = 2.88"
  quick_win: false
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 20 verified, 0 errors"
  proof_file: verus-proofs/t12_merge_reproduced_ec.rs
  proof_note: "Model level, not the shipped code. Verus proves that the merge is Ok exactly when the two contexts agree on every shared key, that an error names the first real conflict, that on Ok nothing of either input is lost or changed and the result equals union_prefer_right in both argument orders, the exact required-key set, and that the verdict and the result do not depend on the iteration order (the key named in the error does). Partly a consistency check against the cmm-interface.md decrypt-materials text. Observation O2: the verification key can come from the reproduced context. Not shown: the shipped code, that TM-MPL-017 is mitigated (decrypt AAD equals encrypt AAD is not modeled), T15. No gap found, no EXPECTED_FAIL. No duplicate on branch Mahnush_Verus."
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T09
  rank: 15
  priority_score: 2.56
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/structures/commitment_policy.rs; mpl/src/cmm/default_cmm.rs; mpl/src/structures/materials_checks.rs
    function: >
      CommitmentPolicy::{default_algorithm_suite_id (:43), allows_for_encrypt (:62), allows_for_decrypt (:77)};
      AlgorithmSuiteId::specification / key_commitment; DefaultCmm get_encryption_materials (:85, gate :97) /
      decrypt_materials (:177, gate :184); suite frame enforced by check_encryption_transition (materials_checks.rs:72) /
      check_decryption_transition (:117)
  property: >
    key_commitment() holds exactly for 0x0478 and 0x0578. The allow-tables match commitment-policy.md for
    3 policies × 11 suites, and each policy's default suite is encrypt-allowed (FORBID default is now
    0x0378, a documented deviation from the spec's 0x0078 that is still non-committing).
    get_encryption_materials returns Ok only with an encrypt-allowed suite; decrypt_materials returns Err
    without calling the keyring when the suite is not decrypt-allowed.
  formal_spec: |
    ensures p.allows_for_encrypt(id) <==> match p { Esdk(ForbidEncryptAllowDecrypt) => !committing(id), _ => committing(id) }
    ensures p.allows_for_decrypt(id) <==> match p { Esdk(RequireEncryptRequireDecrypt) => committing(id), _ => true }
    ensures p.allows_for_encrypt(p.default_algorithm_suite_id())
    fn get_encryption_materials(..) -> (r) ensures r matches Ok(o) ==> policy.allows_for_encrypt(o.materials.algorithm_suite_id())
    // keyring frame now a lemma of C07: check_encryption_transition Ok ⇒ suite unchanged
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-006, category: Elevation of Privilege, description: "Algorithm-suite downgrade / commitment-policy bypass"}
    - {id: TM-MPL-008, category: Elevation of Privilege, description: "Non-committing suite reuse (Invisible Salamanders) — code-gate slice"}
  trace_to_spec: "spec/framework/commitment-policy.md; spec/framework/default-cmm.md#get-encryption-materials, #decrypt-materials"
  coverage_gap: 0.4
  coverage_evidence: >
    mpl/tests/test_commitment_policy.rs (full policy × suite table); mpl/tests/test_default_cmm.rs
    (e.g. test_decrypt_materials_unsupported_suite_for_policy_fails :382); mpl/tests/test_materials_checks.rs
    on_encrypt_rejects_a_changed_algorithm_suite (:271). The runtime transition check enforces the frame on every send().
  rationale: |
    Rescored (gap 0.5 → 0.4): the "keyring preserves the suite" assumption is now a runtime check on every
    fluent path, so a third-party keyring can no longer break the CMM postcondition through SharedKeyring.
    SharedCmm::send() checks completeness only, not the policy (mpl/src/cmm/fluent_builders.rs:168-171 encrypt,
    :316-319 decrypt, both calling the materials_checks::check_*_materials_complete functions). So a third-party
    CMM behind a SharedCmm is not policy-checked inside the MPL; the proof covers the DefaultCmm gates
    (default_cmm.rs:97, :184) plus the ESDK re-check (esdk/src/materials.rs:130 decrypt, :202 encrypt).
  scoring:
    severity: 4        # TM-MPL-006 Critical
    coverage_gap: 0.4
    feasibility: 0.4
    blast_radius: 4
    product: "4 × 0.4 × 0.4 × 4 = 2.56"
  quick_win: false
  proof_status: "Partly proved (model level, not the shipped code, under stated hypotheses): 29 verified, 1 errors"
  proof_file: verus-proofs/t09_commitment_policy_gates.rs
  proof_note: "Model level, not the shipped code. Partly a consistency check of two hand-typed tables: Verus proves that the model of allows_for_encrypt and allows_for_decrypt equals the typed spec sentences for 3 policies and 11 suites, that each default passes its own gate, that get_encryption_materials and decrypt_materials fail at the policy gate before the other steps and the keyring, and that an Ok result has an allowed suite. SharedCmm::send() does not read the policy; a custom CMM's result with a disallowed suite passes it and only the ESDK re-check (code reading) refuses it. The intentional EXPECTED_FAIL obligation lemma_default_suite_equals_spec_default_EXPECTED_FAIL is finding F1: the Forbid default suite is 03 78 in the code and 00 78 in the spec text; no severity, no exploit. Not shown: the shipped code, that TM-MPL-006 or TM-MPL-008 is mitigated, that the spec is right, the ESDK pre-call gates, a future caching CMM. No duplicate on branch Mahnush_Verus."
  dependencies: [VR-2026-C07]   # soft: frame lemma
```

```yaml
recommendation:
  id: VR-2026-T16
  rank: 16
  priority_score: 2.24
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: >
      mpl/src/aws_kms/branch_key_wrap.rs; mpl/src/aws_kms/hierarchical_keyring.rs; mpl/src/keyring/raw_aes_keyring.rs;
      mpl/src/structures/encryption_context.rs; mpl/src/aws_kms/mrk_match.rs; mpl/src/aws_kms/cache_entry_identifier.rs;
      mpl/src/cmm/default_cmm.rs; mpl/src/key_store/branch_key_store.rs; mpl/src/aws_kms/user_agent.rs
    function: >
      unwrap (guard :236, .expect :249/:252/:256); try_decrypt_edk (guard :879, .expect :892);
      on_decrypt UTF-8 filter (hierarchical :734); raw-AES on_decrypt split_at (:469) / decryptable_edk_iv split_at (:201/:206/:212);
      EncryptionContext::from_bytes (:145, offset arithmetic :166-197); aws_kms_mrk_match_for_decrypt pa[5]/pb[5] (:40-41);
      build_cache_identifier .expect (:64); DefaultCmm .expect (:123) and ecdsa_generate_keypair .expect (:138, BUG-05a);
      version_key `new_decrypt_only_ec[ATTR_TYPE]` (:719); user_agent_override .expect (user_agent.rs:17)
  property: >
    For every input (EDK ciphertext, provider info, serialized EC bytes, ARN strings) these paths return
    and never panic: each slice/index is preceded by a guard implying it is in range, each try_into
    length is exact, offset arithmetic cannot overflow.
  formal_spec: |
    fn unwrap(m, ec, ct) -> (r)          // total; ct.len() >= 60 ⇒ all slices in range
    fn try_decrypt_edk(..)               // ct.len() >= 44 ⇒ [28..44] has len 16
    fn from_bytes(b) -> (r)              // loop inv: offset <= b.len()
    fn aws_kms_mrk_match_for_decrypt(a, b) -> (r)   // is_multi_region_arn(x) ⇒ 6 segments ⇒ index 5 valid
    // EXPECTED-UNPROVABLE (report, do not axiomatize): default_cmm.rs:138 ecdsa_generate_keypair(..).expect (BUG-05a)
  tool: Verus
  agent: mpl-verus-zero-panic
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-023, category: Denial of Service, description: "Malformed EDK/ciphertext triggers panic instead of error"}
  trace_to_spec: "spec/framework/aws-kms/aws-kms-hierarchical-keyring.md#ondecrypt; spec/framework/raw-aes-keyring.md#ondecrypt; spec/framework/structures.md#serialization"
  coverage_gap: 0.7
  coverage_evidence: >
    unwrap_too_short_ciphertext_returns_error (:1187), on_decrypt_skips_edks_with_non_utf8_provider_info (:1841);
    test_raw_aes_keyring.rs negative provider-info tests; test_encryption_context.rs insufficient-bytes tests; test_aws_kms_mrk_match.rs.
  rationale: |
    The old key-store client `.expect` sites are gone (clients are non-Option after build, branch_key_store.rs:101-108).
    The storm-tracking `.expect`s (:199, :213, :227) are test-utils introspection accessors and out of scope.
    BUG-05(b) observation stands: a 44–59-byte EDK costs one cache/key-store lookup before unwrap rejects it.
  scoring:
    severity: 2        # TM-MPL-023 Medium
    coverage_gap: 0.7
    feasibility: 0.4
    blast_radius: 4
    product: "2 × 0.7 × 0.4 × 4 = 2.24"
  quick_win: false
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses; the site list is not proved complete): 25 verified, 0 errors"
  proof_file: verus-proofs/t16_malformed_input_panic_sites.rs
  proof_note: "Model level, not the shipped code. A classified list of 30 site numbers in the non-test code of mpl/src and prim/src (built by reading and by grep; not proved complete), plus eight small models. No site is reachable from untrusted bytes or strings (class c: none), so there is no EXPECTED_FAIL. Eleven rows are covered by earlier proofs, ten are guarded, two are guarded and not reachable (prim sites cited from Mahnush_Verus), eight are not reachable from untrusted input (code reading). Verus checks, for the models, that the guard in front of each index, slice or expect holds for every byte string, list of segments or map at hierarchical_keyring.rs:879-892, raw_aes_keyring.rs:460-471, mrk_match.rs:54-67, kms_config.rs:33-54, branch_key_store.rs:719, kms_ops.rs:70 and key_store/encryption_context.rs:81, :151, :165. cache_entry_identifier.rs:62-64 holds only if the aws-lc SHA-384 output is 48 bytes (A_AWSLC_SHA384, assumed). Not shown: the shipped code, that TM-MPL-023 is mitigated, that the list is complete, panics in dependencies. BUG-01 and BUG-05(a) are unchanged and do not come from untrusted bytes. The prim sites are proved only on Mahnush_Verus (duplicate, cross-branch, not re-proved)."
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T21
  rank: 17
  priority_score: 2.24
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/cmc/storm_tracking.rs; mpl/src/aws_kms/hierarchical_keyring.rs (call sites that can leave a mark behind)
    function: >
      StormTrackingCmcBuilder::build (:606; checks :613, :616, :619, :622); StormTrackingCmc::{state_locked (:239; skips the caller's own
      key when pruning, :250-255), classify_and_mark (:264; fan-out-full miss returns `Wait { deadline: None }` :313; stale-mark error
      :322-323; `now + in_flight_ttl` :333), wait_for_leader (:360; deadline check :378-382; guard taken :388; leader test :390-394)};
      Cmc::put_cache_entry impl (:710; inner put :721, mark cleared :724-725); Cmc::get_cache_entry impl (:729; guard taken and
      classify called under it :739-740); within_grace_period (:661); within_grace_interval (:675).
      Call sites whose error path leaves a mark behind: HierarchicalKeyring decrypt_edk_at_version (hierarchical_keyring.rs:934-938, the
      `.await?` before the put at :947-953) and on_encrypt (:692-696, before the put at :704-710)
  property: >
    (a) build returns Ok exactly when the spec constraints hold: fan_out ≥ 1, in_flight_ttl > 0, sleep > 0,
    grace_interval ≤ in_flight_ttl, AND grace_interval ≤ grace_period, in_flight_ttl ≤ grace_period, grace
    period and grace interval ≥ the spec minimum. EXPECTED TO FAIL: build no longer checks the
    grace_period orderings or minimums (mitigation regressed). (b) Under the mutex every production state
    step preserves |inflight| ≤ fan_out. (c) A key already in flight yields a new leader only after its grace
    interval. (d) put_cache_entry writes the inner cache before clearing the mark. (e) within_grace_* match
    the spec formulas. (f) A poisoned lock maps to Kind::Internal, never a panic.
    Added in the second pass (TM-MPL-018 findings 1 to 3, static reasoning, not run):
    (g) Stale in-flight mark. A leader that never reaches put_cache_entry (a key-store error at the call
    sites above, or a cancelled caller) leaves its key marked, and nothing on that error path clears it.
    Recovery property: if a key's mark is older than in_flight_ttl, the next get for that same key either
    becomes a leader or removes the stale mark. EXPECTED TO FAIL: state_locked deliberately skips the
    caller's own key (:251), and classify_and_mark returns the in-flight error without changing the state
    (:322-323), so the same key stays wedged until a call for a different key prunes it. The spec requires the
    error but does not say who clears the mark. A leader may retake the slot between the grace interval and
    the TTL (:337), so the wedge needs the next same-key call to arrive after in_flight_ttl with no other key
    in between (a low-traffic, single-key, encrypt-only service).
    (h) Waiter with no deadline. Every Wait decision carries a deadline no later than now + in_flight_ttl, as the
    spec's FanOut text requires (a blocked request gives up when it has been outstanding longer than the
    Inflight TTL). EXPECTED TO FAIL: the fan-out-full miss returns `deadline: None` (:313), and
    wait_for_leader then ends only when a slot frees (a prune after in_flight_ttl, or a put).
    (i) Panic under the state lock. No SystemTime + Duration addition runs while the guard from state_locked
    is held, or the additions cannot panic. EXPECTED TO FAIL with BUG-01 (T06): `now + in_flight_ttl` (:333)
    and `inflight + grace_interval` (:680) run inside classify_and_mark and wait_for_leader under the guard
    (:739-740, :388-394); unwinding poisons the mutex, and every later call on that cache instance returns
    Internal "cache lock poisoned" (:248). Config-driven (an unbounded duration), but the failure is then
    permanent for that instance. (f) is the proof that the poisoned state is an error, not a panic.
  formal_spec: |
    fn build(self) -> (r) ensures r.is_Ok() <==> fo >= 1 && !it.is_zero() && !sl.is_zero() && gi <= it
                                              && gi <= gp && it <= gp && gp >= MIN && gi >= MIN   // FAILS today
    spec fn inv(s, fo) -> bool { s.inflight@.len() <= fo }
    fn classify_and_mark(&self, s, id, cached, now) -> (r) requires inv(*old(s), self.fan_out) ensures inv(*s, self.fan_out)
    fn within_grace_interval(t, now, gi) -> (r) requires st_add_ok(t, gi) ensures r <==> now < t + gi   // see T06
    // (g) recovery: a stale mark is never a fixed point of a same-key get            // FAILS today (:322-323 keeps the mark)
    fn classify_and_mark(&self, s, id, None, now) -> (r)
      requires old(s).inflight@.contains_key(id@) && now - old(s).inflight@[id@] > self.in_flight_ttl
      ensures r is Ok(Ready(None)) || !s.inflight@.contains_key(id@)
    // (h) every wait is bounded                                                      // FAILS today (:313)
    fn classify_and_mark(&self, s, id, None, now) -> (r)
      ensures r matches Ok(Wait { deadline }) ==> deadline is Some(d) && d <= now + self.in_flight_ttl
    // (i) no panic under the lock: classify_and_mark and wait_for_leader are total, or the sums are checked_add
    //     with the failure mapped to Err; requires st_add_ok(now, self.in_flight_ttl) is not assumed
  tool: Verus
  agent: mpl-verus-zero-panic   # sequential slice; cat-4 interleavings → concurrency specialist
  estimated_effort: 1 month
  threat_references:
    - {id: TM-MPL-018, category: Denial of Service, description: "Storm-tracking misconfiguration or logic error; second pass adds the stale-mark wedge, the no-deadline waiter and the poisoned state lock"}
  trace_to_spec: "spec/framework/storm-tracking-cryptographic-materials-cache.md#initialization, #fanout, #inflight-ttl, #in-flight, #putcacheentry, #within-grace-period, #within-grace-interval, #getcacheentry"
  coverage_gap: 0.8
  coverage_evidence: >
    mpl/tests/test_storm_tracking_cmc.rs (33 tests, was 38): test_within_grace_interval_matches_spec_formula (:545),
    test_sub_second_grace_period_is_honored (:283), test_concurrent_gets_on_same_key_coalesce_to_one_refresh (:1295).
    test_durations_are_stored_exactly (:388) asserts grace_period = 0 is accepted, i.e. the tests encode the regressed contract.
    (g): test_get_miss_inflight_exceeds_ttl_fails (:761) pre-marks a key and asserts the error; no test checks recovery
    after a failed refresh. (h): test_get_miss_blocks_when_fanout_saturated_until_key_appears (:699) and
    test_block_miss_not_inflight_prunes_stale_entries_in_loop (:1021) end the wait by a put or a prune, so they pass
    with the missing deadline. (f), (i): no test exercises a poisoned lock or a large Duration (`grep poison` in mpl/tests is empty).
  rationale: |
    Rescored (gap 0.7 to 0.8, score 1.96 to 2.24). The first step (0.6 to 0.7) was the missing spec-ordering tests.
    This step adds three properties of which (g) and (f)/(i) have no test and (h) has tests that cannot detect
    its defect; (b) to (e) keep direct tests including negative cases, so the gap is "some unit tests" (0.8), not 0.9.
    No rating changed (TM-MPL-018 stays Medium), so severity 2 and feasibility 0.7 are unchanged. If a reproducer
    confirms (g), the threat model says severity could rise to High; at Likelihood Low the risk would stay Medium, so
    nothing changes here without one. The attacker-driven side of (g) and (h) is T27 (TM-MPL-025). Excluded: liveness
    under a real scheduler and the Tokio-only runtime; (g) and (h) are stated as properties of the pure classify step
    over an abstract clock, not as scheduler liveness. The concurrency interleavings stay with the specialist.
  scoring:
    severity: 2
    coverage_gap: 0.8
    feasibility: 0.7   # TM-MPL-018 Likelihood Medium
    blast_radius: 2    # storm-tracking cache (now also the DefaultCmc default with rt-tokio)
    product: "2 × 0.8 × 0.7 × 2 = 2.24"
  quick_win: false
  proof_status: "None yet"
  dependencies: [VR-2026-T06]
```

```yaml
recommendation:
  id: VR-2026-T15
  rank: 18
  priority_score: 1.92
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/structures/encryption_context.rs
    function: EncryptionContext::to_bytes (:91); EncryptionContext::from_bytes (:145; duplicate / order checks :198-211); utf8 (:231)
  property: >
    to_bytes returns Ok exactly when |ec| ≤ 65535 and every key and value ≤ 65535 bytes; then it emits the
    sorted spec layout. to_bytes is injective, from_bytes(to_bytes(ec)) == Ok(ec), and (now that BUG-03 is
    fixed) from_bytes(b) == Ok(ec) ⇒ to_bytes(ec) == Ok(b): accepted bytes are canonical.
  formal_spec: |
    fn to_bytes(&self) -> (r) ensures r matches Ok(b) ==> b@ == ser(self@)
    proof fn ser_injective(m1, m2) requires ser(m1) == ser(m2) ensures m1 == m2
    fn from_bytes(b) -> (r) ensures r matches Ok(ec) ==> ser(ec@) == b@      // expected to VERIFY on 620771c
    // open question for the owner, not a proof failure: from_bytes accepts empty keys (test :468)
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 2 weeks
  threat_references:
    - {id: TM-MPL-013, category: Tampering, description: "AAD consistency depends on EC serialization determinism"}
    - {id: TM-MPL-017, category: Tampering, description: "Bound context must survive the round trip"}
  trace_to_spec: "spec/framework/structures.md#serialization"
  coverage_gap: 0.4
  coverage_evidence: >
    mpl/tests/test_encryption_context.rs (45 tests, was 37): test_round_trip_preserves_all_entries (:79),
    test_out_of_order_keys_rejected_on_deserialize (:68), invalid-UTF-8 tests (:502-533),
    test_deserialize_accepts_empty_key_length_currently_unenforced (:468). from_bytes now enforces order, uniqueness and UTF-8 at runtime.
  rationale: "Rescored after BUG-03 fix: the previous expected counterexample no longer exists, so the non-malleability theorem becomes the goal."
  scoring:
    severity: 3        # TM-MPL-013 High
    coverage_gap: 0.4
    feasibility: 0.4
    blast_radius: 4
    product: "3 × 0.4 × 0.4 × 4 = 1.92"
  quick_win: false
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 84 verified, 0 errors"
  proof_file: verus-proofs/t15_encryption_context_codec.rs
  proof_note: "Model level, not the shipped code. Partly a consistency check against the spec text (the layout ser is typed once, in T10, and used on both sides). Verus proves that the executable model of from_bytes takes any byte string with no panic, out-of-range index, overflow or underflow and equals its specification; that the decoder accepts exactly the images of well-formed encodable contexts under the to_bytes layout; decode then encode is the identity on accepted bytes and encode then decode on well-formed encodable contexts; one context has one accepted byte string; each kind of non-canonical input is rejected by name; comparing with the previous key only equals strict ascent. The UTF-8 test is a hook (A_UTF8_HOOK). BUG-03 is fixed and the model has the fixed behavior. A differential run of the shipped functions on 31.9 million inputs found no difference (evidence, not a proof). No gap found, no EXPECTED_FAIL. The empty key is accepted (owner question). Not shown: the shipped code, panic freedom of the shipped functions, that TM-MPL-013 or TM-MPL-017 is mitigated. Copies the T10 encoding model and T20 bytes_eq. No duplicate on branch Mahnush_Verus."
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T17
  rank: 19
  priority_score: 1.92
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/key_store/kms_ops.rs; mpl/src/key_store/kms_config.rs
    function: resolve_key_store_arn Discovery arm (:96-98) / MrDiscovery arm (:100-102); reject_alias_arn (:118); rewrite_arn_region (:144); parse_arn (kms_config.rs:31)
  property: >
    Discovery: Ok(record ARN) exactly when parse_arn succeeds and resource_type ≠ "alias".
    MrDiscovery: the region is rewritten only for MRK ARNs ("key/mrk-"), per branch-key-store.md#mrdiscovery.
    EXPECTED TO FAIL (BUG-04 open): rewrite_arn_region rewrites every non-alias ARN, including
    single-Region keys; it fails closed at KMS.
  formal_spec: |
    fn resolve_key_store_arn(c, rec, bkid) -> (r)
      ensures c is Discovery ==> (r.is_Ok() <==> parse_arn_spec(rec@) matches Ok(p) && p.resource_type@ != "alias"@)
      ensures c matches MrDiscovery(m) && r matches Ok(k) ==>
                (is_mrk(rec@) ==> parse_arn_spec(k@) == Ok(parse_arn_spec(rec@)->Ok_0.with_region(m.region@)))
             && (!is_mrk(rec@) ==> k@ == rec@)          // FAILS today (BUG-04)
    proof fn parse_format_round_trip(p) requires well_formed(p) ensures parse_arn_spec(format_spec(p)) == Ok(p)
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-007, category: Elevation of Privilege, description: "Discovery/MRDiscovery decrypts under an alias or attacker-region key"}
  trace_to_spec: "spec/framework/branch-key-store.md#discovery, #mrdiscovery, #aws-kms-branch-key-decryption"
  coverage_gap: 0.8
  coverage_evidence: >
    test_key_store_kms_config.rs parse_arn tests; test_key_store_branch_key_store.rs new_with_mr_discovery_config_succeeds (:245)
    and discovery create/version rejection tests. reject_alias_arn and rewrite_arn_region are private with no unit test; no non-MRK MRDiscovery test.
  rationale: "BUG-04 confirmed by RECHECK; the proof both documents the deviation and verifies the fix once an `mrk-` check is added."
  scoring:
    severity: 3
    coverage_gap: 0.8
    feasibility: 0.4
    blast_radius: 2    # opt-in Discovery / MRDiscovery
    product: "3 × 0.8 × 0.4 × 2 = 1.92"
  quick_win: false
  proof_status: "Partly proved (model level, not the shipped code, under stated hypotheses): 47 verified, 1 errors"
  proof_file: verus-proofs/t17_discovery_arn_region.rs
  proof_note: "Model level, not the shipped code. Verus proves that Discovery returns the record verbatim exactly when the ARN parses and is not an alias, that MrDiscovery accepts and rejects the same records, and that for every accepted record and a colon-free configured region it replaces only the region, including for a single-Region key. The intentional EXPECTED_FAIL obligation lemma_bug04_region_rewritten_only_for_mrk_EXPECTED_FAIL is finding F1 (BUG-04, open): the claim that a non-MRK record comes back unchanged is false for the model, with the BUG-04 ARN pair as the counterexample, and the failing set is exactly the non-MRK records whose region differs from the configured one. The shipped arm has no prefix test. A model of the option 1 fix proves the claim; its gate misses an MRK id that contains ':' and neither arm tests the service. Part of the Discovery result is a consistency check (the model is written as the case split). Spec conflict: line 669 is normative and has no MRK qualifier. Not shown: the shipped code, that TM-MPL-007 is mitigated, that the fix is the right fix, the KMS KeyId. No duplicate on branch Mahnush_Verus."
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T18
  rank: 20
  priority_score: 1.92
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/key_store/branch_key_store.rs
    function: >
      <Builtin<DynamoDbKeyStore> as KeyStore>::version_key (:641) — authentication ReEncrypt with old_active_ec
      (:671, :678) and the inline EC derivation (:706-722); conditional writes (:743, :752)
  property: >
    New DECRYPT_ONLY EC = old minus `version`, type = "branch:version:"+v, create-time = ts. New ACTIVE EC =
    DECRYPT_ONLY with version = "branch:version:"+v and type = "branch:ACTIVE". Both preserve branch-key-id,
    kms-arn, hierarchy-version, tablename and every `aws-crypto-ec:` entry, and agree with
    key_store::encryption_context::{decrypt_only,active}_encryption_context for the same inputs.
  formal_spec: |
    fn derive_version_ecs(old, v, ts) -> (r) requires old@["type"@] == "branch:ACTIVE"@
      ensures r.0@ == old@.remove("version"@).insert("type"@, "branch:version:"@ + v@).insert("create-time"@, ts@)
      ensures r.1@ == r.0@.insert("version"@, "branch:version:"@ + v@).insert("type"@, "branch:ACTIVE"@)
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-016, category: Tampering, description: "VersionKey optimistic-lock bypass — EC derivation + self-authentication slice"}
  trace_to_spec: "spec/framework/branch-key-store.md#versionkey, #authenticating-a-keystore-item"
  coverage_gap: 0.8
  coverage_evidence: "test_key_store_branch_key_store.rs (version_key dispatch / discovery rejection); live-AWS integ only for the derivation; test_key_store_encryption_context.rs::active_is_decrypt_only_with_type_and_version_overrides (:214) covers the other module."
  rationale: "version_key still builds the new ECs inline. DDB transaction semantics excluded."
  scoring:
    severity: 2
    coverage_gap: 0.8
    feasibility: 0.4
    blast_radius: 3
    product: "2 × 0.8 × 0.4 × 3 = 1.92"
  quick_win: false
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 40 verified, 0 errors"
  proof_file: verus-proofs/t18_version_key_ec.rs
  proof_note: "Model level, not the shipped code. Verus proves, for any old context, v and ts, that the inline derivation in version_key rewrites exactly type, create-time and version (DECRYPT_ONLY: type := branch:version:+v, create-time := ts, version removed; ACTIVE: version := branch:version:+v, type := branch:ACTIVE) and keeps every other key with its value, including kms-arn, hierarchy-version, tablename, every aws-crypto-ec: entry and unnamed attributes; the primary keys of the two items; that a custom name equal to a reserved name cannot collide; and agreement with the builders of encryption_context.rs for a builder-made old context (H_OLD_BUILT, assumed). Partly a consistency check against the spec item lists and the YAML formal_spec. The two rotate definitions are copied from T01 and the builders from C01. No gap found, no EXPECTED_FAIL. Observations: unnamed attributes are carried, hierarchy-version is the stored value, and the spec's kms-arn item line and its MUST NOT sentence differ only for a mismatched MRK. Not shown: the shipped code, that TM-MPL-016 is mitigated (the conditional writes, the race, the self-authentication ReEncrypt and the KMS binding are not modeled). No duplicate on branch Mahnush_Verus."
  dependencies: [VR-2026-T01]
```

```yaml
recommendation:
  id: VR-2026-T19
  rank: 21
  priority_score: 1.92
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/aws_kms/hierarchical_keyring.rs
    function: >
      resolve_branch_key_id (:831); on_decrypt filter (:734, bkid compare :760); try_decrypt_edk (:867) →
      decrypt_edk_at_version (:901, cache id :908); on_encrypt EDK provider info (:722); BranchKeyIdSupplier trait (:187)
  property: >
    Static id configured ⇒ resolve returns exactly it. on_decrypt attempts an EDK only if provider id ==
    "aws-kms-hierarchy" and utf8(provider info) == resolved bkid. The key-store/cache query uses that bkid and
    the version decoded from ct[28..44]. on_encrypt emits provider info = resolved bkid bytes.
  formal_spec: |
    fn on_decrypt(&self, input) -> (r) ensures forall|e| ghost_attempted.contains(e) ==> e.key_provider_id@ == "aws-kms-hierarchy"@
              && utf8_decode(e.key_provider_info@) == Some(ghost_bkid@)
    fn on_encrypt(&self, input) -> (r) ensures r matches Ok(o) ==> o.materials.edks@.last().key_provider_info@ == ghost_bkid@.as_bytes()
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-003, category: Spoofing, description: "Malicious supplier returns attacker-chosen id — the id is bound consistently"}
  trace_to_spec: "spec/framework/aws-kms/aws-kms-hierarchical-keyring.md#onencrypt, #ondecrypt, #branch-key-supplier"
  coverage_gap: 0.6
  coverage_evidence: "on_decrypt_skips_edks_with_wrong_branch_key_id (:1872), ..._non_utf8_provider_info (:1841), on_encrypt/on_decrypt_uses_branch_key_id_supplier_when_configured (:1640, :2161)."
  rationale: "Observation stands: the returned materials' bkid/version are not compared with the request (TB7); decrypt fails closed through the AAD. A supplier returning NUL-containing ids is a BUG-06 path (T13). Scope note (second pass): on decrypt the supplier's input is the message's encryption context (hierarchical_keyring.rs:746-748, :831; with DefaultCmm the merged context, default_cmm.rs:198), which is unauthenticated until a data key is recovered. The filter at :760 compares the EDK's provider info only with the supplier's own result. So the proof shows the id is bound consistently, not that the id is one the application should serve; which tenant ids may be decrypted is the application's job (TM-MPL-003 second-pass residual, rating unchanged). The same input drives T27."
  scoring:
    severity: 2
    coverage_gap: 0.6
    feasibility: 0.4
    blast_radius: 4
    product: "2 × 0.6 × 0.4 × 4 = 1.92"
  quick_win: false
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 34 verified, 0 errors"
  proof_file: verus-proofs/t19_hierarchical_branch_key_binding.rs
  proof_note: "Model level, not the shipped code. Verus proves that the on_decrypt filter keeps exactly the EDKs whose provider id is aws-kms-hierarchy and whose provider info decodes to the id resolve_branch_key_id returned, that every attempted EDK passes it and an EDK that fails it is not attempted, that inserting a non-matching EDK changes nothing, that every request carries the resolved id and 16 version bytes from ct[28..44], that nothing matching means nothing attempted and outcome NoMatch, and (given A_UTF8_ROUNDTRIP) when one keyring accepts another keyring's EDK; under A_CACHE_ECHO and A_KS_ECHO the materials unwrap receives carry the resolved id. That a skipped EDK reaches no cache, key store or unwrap call in the shipped loop is code reading (H_FILTER_BEFORE_CALLS). The outcome of an attempt is an arbitrary predicate of the EDK (A_ORACLE_PER_EDK). No gap found, no EXPECTED_FAIL. Observations: the keyring does not compare returned materials with the request; the supplier input on decrypt is the unauthenticated message context; no test fails when one skip condition is removed. Not shown: the shipped code, that TM-MPL-003 is mitigated, that an EDK relabeled with another id fails to decrypt (depends on the AAD, T10 F1), key store calls per decrypt (T27). Copies T01 and T13 definitions; T14 and T20 are not copied. No duplicate on branch Mahnush_Verus."
  dependencies: [VR-2026-T13]
```

```yaml
recommendation:
  id: VR-2026-T20
  rank: 22
  priority_score: 1.68
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/keyring/raw_aes_keyring.rs
    function: RawAesKeyring::serialize_provider_info (:129); RawAesKeyring::decryptable_edk_iv (:191)
  property: >
    serialize_provider_info(iv) = key_name ‖ be32(128) ‖ be32(12) ‖ iv. decryptable_edk_iv returns Some(iv)
    exactly when provider id == namespace and info has that shape for a 12-byte iv. Round trip holds. Total.
  formal_spec: |
    fn serialize_provider_info(&self, iv) -> (r) requires iv@.len() == 12 ensures r@ == info(self.key_name@, iv@)
    fn decryptable_edk_iv(&self, e) -> (r) ensures r matches Some(iv) <==> e.key_provider_id@ == self.key_namespace@
              && iv@.len() == 12 && e.key_provider_info@ == info(self.key_name@, iv@)
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-023, category: Denial of Service, description: "Malformed provider info rejected, not panic"}
    - {id: TM-MPL-011, category: Elevation of Privilege, description: "Decryptor uses exactly the encryptor's IV"}
    - {id: TM-MPL-001, category: Spoofing, description: "Provider-id filter on decrypt"}
  trace_to_spec: "spec/framework/raw-aes-keyring.md#key-provider-information, #ondecrypt"
  coverage_gap: 0.7
  coverage_evidence: "test_raw_aes_keyring.rs: test_encrypted_data_key_wire_format (:406) and provider-info / short-ciphertext negative tests (:619, :658, :696)."
  rationale: "Small binary codec; parser half of T07. Unchanged."
  scoring:
    severity: 2
    coverage_gap: 0.7
    feasibility: 0.4
    blast_radius: 3
    product: "2 × 0.7 × 0.4 × 3 = 1.68"
  quick_win: false
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 45 verified, 0 errors"
  proof_file: verus-proofs/t20_raw_aes_provider_info.rs
  proof_note: "Model level, not the shipped code. Verus proves the layout key_name || be32(128) || be32(12) || iv, that decode is Some(iv) exactly when the provider id equals the namespace, the IV has 12 bytes and the info has that shape (None for five named reasons), the round trip for a 12-byte IV, injectivity of the encoding and rejection across keyrings, rejection of every length-field value other than 128 and 12, and, for the executable decode on any provider id and any info, no panic, no out-of-bounds index and no overflow (for the model). Partly a consistency check against the spec table and attempt conditions. No gap found, no EXPECTED_FAIL. Observation: the IV length is checked in serialize_provider_info only by debug_assert!; the only caller passes 12 bytes. Not shown: the shipped code, that TM-MPL-023, TM-MPL-011 or TM-MPL-001 is mitigated, IV freshness (assumed in T07, not proved), the rest of on_decrypt. No duplicate on branch Mahnush_Verus."
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T22
  rank: 23
  priority_score: 1.60
  origin: threat-driven
  target:
    crate: aws-crypto-mpl + aws-mpl-primitives
    file: mpl/src/structures/{algorithm_suite.rs, branch_key_materials.rs, beacon_key_materials.rs, encrypted_data_key.rs}; mpl/src/keyring/raw_aes_keyring.rs; mpl/src/error/generated.rs; prim/src/ecdsa.rs; prim/src/error.rs
    function: >
      Debug impls: PlaintextDataKey (algorithm_suite.rs:564), SigningKey (:612), SymmetricSigningKey (:696),
      BranchKeyMaterials (branch_key_materials.rs:55) and its builder (:191), BeaconKeyMaterials (beacon_key_materials.rs:57) and
      its builder (:191), RawAesKeyring (raw_aes_keyring.rs:80) and its builder (:241), SignatureKeyPair (prim/src/ecdsa.rs:335);
      derived Debug of materials / CacheEntry; DataKeyInfo (prim/src/error.rs:378) built by `From<&EncryptedDataKey>`
      (encrypted_data_key.rs:147) and attached to errors (Error::with_encrypted_data_keys, error/generated.rs:1064; getter
      encrypted_data_keys() :1591; shown by the NoMatchingDataKey Debug impl, :1596, field at :271); KeyProviderInfo Debug (prim/src/error.rs:410)
  property: >
    Noninterference: each Debug output, and each error's attached DataKeyInfo, depends only on non-secret
    fields and never on secret bytes or EDK ciphertext. Scope note (second pass): `NoMatchingDataKey` keeps
    the message's EDK identities (provider id and provider info), reachable through `Debug` and
    `encrypted_data_keys()`; `KeyProviderInfo`'s Debug prints the info as text when it is UTF-8 and as hex
    otherwise. Provider info is not secret, but it is attacker-controlled text and can carry a KMS key ARN
    with an account id. The property covers secrets and ciphertext only: it does not claim that the provider
    info is safe to log or return to a ciphertext sender (callers should not return MPL errors to the sender,
    TM-MPL-021 and TM-MPL-003). The EDK ciphertext stays excluded from DataKeyInfo.
  formal_spec: |
    proof fn pdk_redacted(k1, k2) requires k1.len() == k2.len() ensures fmt_spec(PlaintextDataKey(k1)) == fmt_spec(PlaintextDataKey(k2))
    proof fn data_key_info_no_ciphertext(e1, e2) requires same_provider(e1, e2) ensures DataKeyInfo::from(e1) == DataKeyInfo::from(e2)
  tool: Verus
  agent: mpl-verus-unsafe-ffi-safety
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-021, category: Information Disclosure, description: "Secret bytes leak via Debug/error/log formatting"}
  trace_to_spec: "baseline assurance, no single clause"
  coverage_gap: 0.5
  coverage_evidence: "test_algorithm_suite.rs::test_plaintext_data_key_debug_redacts (:21) and siblings; test_raw_aes_keyring.rs::test_debug_does_not_leak_the_wrapping_key (:827); prim/tests/test_ecdsa.rs."
  rationale: "Previous residual closed in code; the proof upgrades substring tests to an all-values guarantee and now also covers the new error model."
  scoring:
    severity: 2
    coverage_gap: 0.5
    feasibility: 0.4
    blast_radius: 4
    product: "2 × 0.5 × 0.4 × 4 = 1.60"
  quick_win: false
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 47 verified, 0 errors"
  proof_file: verus-proofs/t22_debug_error_no_secret.rs
  proof_note: "Model level, not the shipped code, and structural: Verus checks a human-reviewed table of which fields each Debug formatter reads and which types derive or hand-write Debug. It proves that no formatter reads a secret field verbatim at any delegation depth, that no type with a secret field derives Debug, what ten redacting formatters print as a function of the secret (a length, a count, a presence or a fixed text, never the content), that DataKeyInfo::from copies the provider id and info and never the ciphertext, and that only NoMatchingDataKey keeps the EDK list. NoMatchingDataKey exposes the provider id and provider info of every EDK of the message through Debug and encrypted_data_keys() (code reading); the spec does not mark provider info as secret (a reading, A_SPEC_READ). Which fields are secret (A_SECRET_SET) is an input. No gap found, no EXPECTED_FAIL. Not shown: the shipped formatters, the Debug of dependencies (AWS SDK clients not examined), the message text of format! sites (code reading), Clone, that TM-MPL-021 is mitigated. The test-harness crates derive Debug over raw key bytes and are outside the model. VR-011 on Mahnush_Verus covers four other ESDK types; no type is in both. No duplicate on branch Mahnush_Verus."
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T25
  rank: 24
  priority_score: 1.44
  origin: threat-driven
  target:
    crate: aws-esdk-cpp shim (esdk/shims/aws-esdk-cpp, outside mpl/ and prim/)
    file: esdk/shims/aws-esdk-cpp/src/lib.rs
    function: >
      require_handle (:761; null check :766; `unsafe { &*ptr }` :774; callers :1345, :1389, :1723, :2013, :2056);
      key-store builder nullable client handles (`unsafe { input.kms_client.as_ref() }` :1570, `ddb_client` :1571; moved from
      :1564-1565 by #188); hierarchical keyring nullable cache handle (`unsafe { input.cache.as_ref() }` :1661; was :1655);
      into_keyring_handle (:2130; `Box::into_raw(Box::new(Keyring { .. })).cast()` :2133-2136), the Rust half of the type-erased
      adopt path; the C++ half is `Keyring::adopt(void*)` (esdk/shims/aws-esdk-cpp/src/EncryptionSDK.cpp:556-562,
      `rust::Box<::ffi::Keyring>::from_raw(static_cast<::ffi::Keyring*>(raw_handle))` :546; declared at
      include/aws/esdk/EncryptionSDK.h:682, contract :674-681)
  property: >
    Borrowed handles. Every raw-handle dereference in the shim is dominated by a null check; a null required
    handle yields a Validation error and never a dereference; a null optional handle yields None (core default); no handle
    is dereferenced after the shim itself frees it. The validity of a NON-null C++-supplied pointer is a
    caller precondition (spec shim.md#handles-and-lifetimes), modeled as a trusted PointsTo permission
    at the FFI boundary — it is not proven.
    Adopted keyring (added in the second pass). Rust-provable part: into_keyring_handle returns a non-null
    pointer to a freshly allocated Box<Keyring> that owns the shared keyring it was given, and it keeps no
    other alias to it (Box::into_raw gives up the Box; Verus support for Box::into_raw is modeled as a TCB
    external spec). Outside the proof: C++ `Keyring::adopt` calls `rust::Box::from_raw` on a `void*` with no
    null check, no type check and no ownership check, so (i) a pointer that did not come from
    into_keyring_handle is type confusion, and (ii) a second adoption of the same handle is a double free.
    The header makes both caller obligations ("any other pointer is undefined behavior", each handle adopted
    at most once), and the shim spec says "the shim does not detect violations"; the annotation records this as an
    exception (lib.rs:2050-2054). No Rust-side proof can discharge (i) or (ii) while the handle is a bare
    pointer. Only a hardening change (a type tag or a generation-checked handle table, with `adopt` going
    through a Rust function that checks it) would make "adopt rejects null, unknown and already-adopted
    handles" a provable Rust property; that is an owner decision and would then be added here.
  formal_spec: |
    fn require_handle<T>(ptr: *const T, name, op) -> (r: Result<&T, String>)
      requires ptr != null ==> ffi_valid(ptr)          // TCB: caller lifetime contract (shim.md#handles-and-lifetimes)
      ensures ptr == null <==> r.is_Err()
      ensures r matches Ok(x) ==> addr_of(x) == ptr
    // each `unsafe` site: ghost proof that the deref is reached only on a non-null pointer, under the same requires
    fn into_keyring_handle(k) -> (p: *mut c_void) ensures p != null && fresh_box_owning(p, k)   // Rust half only; Box::into_raw = TCB
    // NOT PROVEN, caller obligations (no Rust-side check exists): adopt(p) requires came_from(into_keyring_handle, p) && adopted_at_most_once(p)
  tool: Verus
  agent: mpl-verus-unsafe-ffi-safety
  estimated_effort: 1 week
  threat_references:
    - {id: TM-MPL-024, category: Elevation of Privilege / Tampering, description: "C++ shim dereferences or adopts a dangling, forged or double-owned handle to an MPL object"}
  trace_to_spec: "spec/shim/shim.md#handles-and-lifetimes (annotated at lib.rs:764-765); spec/shim/shim.md, section \"Custom implementations of core-library interfaces\" (:180-204; the lib.rs annotation at :2108-2125 names it `#adopting-custom-implementations`); spec/shim/esdk-shim.md#create-hierarchical-keyring"
  coverage_gap: 0.6
  coverage_evidence: >
    esdk/shims/aws-esdk-cpp/src/tests.rs: require_handle_rejects_null_and_borrows_non_null (:715),
    encrypt_rejects_null_keyring (:733), decrypt_rejects_null_keyring (:746),
    create_hierarchical_keyring_rejects_null_key_store (:791); into_keyring_handle_boxes_the_keyring (:1624) checks that
    the handle is non-null and an owned Box<Keyring> (its own `Box::from_raw` at :1668 is test-only). Dangling, forged,
    type-confused and double-adopted handles are not testable from Rust.
  rationale: |
    New threat (e9bde48 retargeted the shim onto the native MPL). It is the only `unsafe` reaching MPL key
    material. The provable slice is small (null-dominance, no self-use-after-free, and the non-null unique Box
    from into_keyring_handle); the dangerous part, a dangling or type-confused non-null pointer from C++ and a
    double adoption, is excluded as a caller obligation. Owner: the shim.
    Second pass: the `unsafe` lines moved by #188 (+6; #189 changed build and link only, no handle or lifetime path)
    and the type-erased `Keyring::adopt` path was added to the scope. Score unchanged (gap 0.6): the added
    scope has no Rust-side check to test, and its provable slice is covered by tests.rs:1658.
    Suggested hardening (owner decision): generation-checked handles instead of raw pointers, and a type tag plus
    a null check in `adopt`.
  scoring:
    severity: 3        # TM-MPL-024 High
    coverage_gap: 0.6
    feasibility: 0.4   # Likelihood Low
    blast_radius: 2    # C++ shim consumers only
    product: "3 × 0.6 × 0.4 × 2 = 1.44"
  quick_win: false
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses; the Rust half only, the C++ half is a caller obligation and is not proved): 31 verified, 0 errors"
  proof_file: verus-proofs/t25_cpp_shim_handles.rs
  proof_note: "Model level, not the shipped code. The Rust half only: nothing on the C++ side is proved. Verus proves, for a model of the shim's handle reads, that each of the eight read sites (required keyring and key store, optional KMS client, DynamoDB client and cache) goes through a null check first, so a null required handle gives a Validation error and a null optional handle gives not supplied, with no dereference; that a non-null pointer is dereferenced once; and, given A_BOX_NEW (Box::new returns a non-null address no live handle holds), that into_keyring_handle keeps the heap invariant (every live allocation non-null with one owner). Caller obligations, assumed and not proved: A_VALID (a non-null pointer is valid), the C++ half of Keyring::adopt (CO1 to CO6; the C++ adopt checks nothing), the 17 C++ dereferences of a rust::Box (no null check, not modeled) and the cxx glue. No gap found in lib.rs, no EXPECTED_FAIL. Not shown: the shipped shim, dangling, forged or double-owned handles, that TM-MPL-024 is mitigated. No ESDK proof covers the shim (58 files with verus!, none under esdk/shims); the ESDK docs list its four unsafe expressions as trusted. No duplicate on branch Mahnush_Verus."
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T23
  rank: 25
  priority_score: 1.26
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/cmc/local.rs
    function: LocalCmc::{with_clock (:83), get_fresh (:131), prune_tail (:166; min at :167)}; Cmc impl put_cache_entry (:280), get_cache_entry (:302), delete_cache_entry (:311)
  property: >
    inner is None exactly when entry_capacity == 0, else len ≤ entry_capacity after every operation. get never
    returns an entry with expiry_time ≤ now. prune_tail scans min(tail, len) entries. A poisoned lock is Err.
  formal_spec: |
    spec fn inv(c) -> bool { (c.store is None <==> c.entry_capacity == 0) && (c.store matches Some(l) ==> l@.len() <= c.entry_capacity) }
    fn put_cache_entry(&self, i) -> (r) requires inv(*self) ensures inv(*self)
    fn get_cache_entry(&self, i) -> (r) ensures r matches Ok(o) && o.entry matches Some(e) ==> e.expiry_time() > ghost_now
  tool: Verus
  agent: mpl-verus-zero-panic
  estimated_effort: 2 weeks
  threat_references:
    - {id: TM-MPL-022, category: Denial of Service, description: "Cache exhaustion / eviction thrash — capacity + TTL invariants"}
  trace_to_spec: "spec/framework/local-cryptographic-materials-cache.md#entry-capacity, #put-cache-entry, #get-cache-entry, #pruning"
  coverage_gap: 0.6
  coverage_evidence: "test_local_cmc.rs (20 tests): test_capacity_invariant_holds_after_put_returns (:299), test_pruning_evicts_all_ttl_expired_in_tail (:428). The four new tests are usage-metadata tests (C08)."
  rationale: "Foundation for StormTrackingCmc/DefaultCmc (T21). The default cache is now DefaultCmc over this LRU."
  scoring:
    severity: 1        # TM-MPL-022 Low
    coverage_gap: 0.6
    feasibility: 0.7   # Likelihood Medium
    blast_radius: 3
    product: "1 × 0.6 × 0.7 × 3 = 1.26"
  quick_win: false
  proof_status: "None yet"
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T24
  rank: 26
  priority_score: 1.20
  origin: threat-driven
  target:
    crate: aws-crypto-mpl
    file: mpl/src/keyring/raw_aes_keyring.rs
    function: RawAesKeyringBuilder::build (:350; prefix check :360 against RESERVED_KEY_NAMESPACE_PREFIX :52); on_encrypt provider id
  property: "build returns Err for every namespace starting with \"aws-kms\", so no built keyring or emitted EDK has such a provider id."
  formal_spec: |
    fn build(self) -> (r) ensures starts_with(ns@, "aws-kms"@) ==> r.is_Err()
                          ensures r matches Ok(k) ==> !starts_with(k.key_namespace()@, "aws-kms"@)
  tool: Verus
  agent: mpl-verus-header-parsing-proofs
  estimated_effort: 1 day
  threat_references:
    - {id: TM-MPL-001, category: Spoofing, description: "Raw-AES EDK impersonates an AWS KMS keyring"}
  trace_to_spec: "spec/framework/raw-aes-keyring.md#initialization"
  coverage_gap: 0.5
  coverage_evidence: "test_raw_aes_keyring.rs::test_build_rejects_reserved_aws_kms_key_namespace (:769) and siblings."
  rationale: "Trivial, well tested; kept so TM-MPL-001 has a proof-grade closure. The check moved from new() into build()."
  scoring:
    severity: 2
    coverage_gap: 0.5
    feasibility: 0.4
    blast_radius: 3
    product: "2 × 0.5 × 0.4 × 3 = 1.20"
  quick_win: false
  proof_status: "Proved (model level, not the shipped code, under stated hypotheses): 19 verified, 0 errors"
  proof_file: verus-proofs/t24_raw_aes_namespace.rs
  proof_note: "Model level, not the shipped code. Proved for all byte strings: every namespace starting with aws-kms is rejected by build; build is Ok exactly when the four fields are set, the namespace is not reserved and the key length matches; the provider ID of every emitted EDK has no aws-kms prefix (relative to H_EDK_ID). Case variants, padded strings and lookalikes are accepted (an observation, not a gap; a downstream case-insensitive consumer is the TM-MPL-001 exclusion). Not shown: the shipped code, that TM-MPL-001 is mitigated, other keyring types. No gap found, no EXPECTED_FAIL. No duplicate on branch Mahnush_Verus."
  dependencies: []
```

```yaml
recommendation:
  id: VR-2026-T08
  status: Retired
  retired_in: 620771c refresh
  previous_score: 3.84
  origin: threat-driven
  former_target: "PlaintextDataKey::zeroize — the unsafe write_volatile loop (was mpl/src/structures/algorithm_suite.rs:439 at a1e23d7)"
  reason: >
    Code gone. a864ad8 (#131) replaced the hand-written unsafe loop with
    #[derive(Clone, Zeroize, ZeroizeOnDrop)] on PlaintextDataKey (algorithm_suite.rs:505); SigningKey (:571)
    and SymmetricSigningKey (:655) got the same derive. `\bunsafe\b` has no match in mpl/src or prim/src.
    The zeroize crate's own implementation is third-party (TCB).
  successor: "VR-2026-T26 (TM-MPL-015 residual: transient and error-path buffers)"
  threat_references_at_retirement: [TM-MPL-015]   # threat still active; now mapped to T26
  proof_status: "None (retired)"
```

## 4. Excluded (not Verus-provable, or not present in this repo)

**Fully excluded** = no provable code slice. **Partial** = the slice is a target above; only the listed remainder is excluded.

| Threat | Scope | Excluded part | Reason |
|---|---|---|---|
| TM-MPL-019 | **Fully excluded** | Missing Duvet coverage (1 annotation, no MPL config); spec floats on `master` (#91) | Process / traceability tooling; no code property |
| TM-MPL-020 | **Fully excluded** | No audit binding between MPL operations and KMS/DDB calls | Operational control (CloudTrail; user agent `AwsCryptographicMPL-Rust/<version>` at `aws_kms/user_agent.rs:16-19`) |
| TM-MPL-026 | **Fully excluded** | Unauthenticated loopback test servers use ambient AWS credentials for any local process (`mpl/test-server/src/main.rs:26-27`, `prim/test-server/src/main.rs:23-24`, `esdk/test-server/src/main.rs:26-27`, `esdk/shims/aws-esdk-cpp/test-server/src/main.rs:26-27`; AWS clients built from request data at `mpl/test-server/src/handlers.rs:137-147`, `:425-430`) | Test-only code, not published (`publish = false`, line 6 of each `Cargo.toml`), bound to `127.0.0.1`. Risk Low (Medium × Low). It is an operational control (run the servers only on development hosts without production credentials, `mpl-threat-model.md` recommendations), not a property of the library; no target needed |
| TM-MPL-001 | Partial (→ T24, T20) | Downstream case-insensitive provider-id trust | Other components |
| TM-MPL-002 | Partial (→ T03, T01) | KMS key policy / grants; KMS enforcing EC-as-AAD; Discovery trusting the record ARN | External service; configuration |
| TM-MPL-003 | Partial (→ T19) | Correctness of a caller-supplied `BranchKeyIdSupplier` | Caller code |
| TM-MPL-004 | Partial (→ T11) | KMS guarantee that MRK replicas share key material | External service |
| TM-MPL-005 | Partial (→ T01, T02) | Rollback/replay of an older authentic ACTIVE record (second-pass residual: plain `GetItem` without a consistent-read flag, `branch_key_store.rs:148`, `:155-163`; the keyring does not remember the highest version seen); AEAD integrity; user-supplied `KeyStore` output (TB7) | Storage freshness, no code property separates an authentic old record; crypto hardness; trusted caller code |
| TM-MPL-006 | Partial (→ T09) | Cryptographic security of key commitment; ESDK message-level checks | Crypto hardness; out of MPL scope |
| TM-MPL-007 | Partial (→ T17) | KMS regional availability; KMS rejecting wrong-region ARNs | External service |
| TM-MPL-008 | Partial (→ T09) | Invisible-Salamanders resistance of commit-key suites; future caching CMM (CVE-2026-6550 class) | Crypto hardness; code does not exist |
| TM-MPL-009 | Partial (→ T13) | SHA-384 collision resistance; operators reusing a logical name across stores | Crypto hardness; unenforceable config MUST |
| TM-MPL-010 | Partial (→ T14, T13) | Partition-id randomness; operator choice to share; user `Cmc` returning arbitrary entries or `grace_period() = None` (`cmc/mod.rs`) | Probabilistic; operational; trusted caller code |
| TM-MPL-011 | Partial (→ T07, T20) | CSPRNG quality; 96-bit nonce birthday bound | Probabilistic |
| TM-MPL-012 | Partial (→ T04) | 224-bit salt‖IV collision bound; rotation cadence | Probabilistic + operational |
| TM-MPL-013 | Partial (→ T10, T15) | GCM's cryptographic binding of AAD | Crypto hardness |
| TM-MPL-014 | Partial (→ T05) | HMAC-SHA-256 PRF security; aws-lc-rs KBKDF correctness | Crypto hardness / third-party |
| TM-MPL-015 | Partial (→ T26) | `Vec` reallocation copies; allocator/OS residency (heap, swap, core dumps); aws-lc internal buffers (including the DER buffer `aws-lc-rs` returns to `ecdsa_generate_keypair`); cache holding branch keys for the TTL by design; `zeroize` crate internals | Outside Verus's memory model or by design; third-party TCB |
| TM-MPL-016 | Partial (→ T18) | DynamoDB `TransactWriteItems` atomicity and condition evaluation | External service |
| TM-MPL-017 | Fully targeted (→ T12, T15) | — | — |
| TM-MPL-018 | Partial (→ T21, T06, T27) | Liveness under a real scheduler; Tokio-only runtime; wall clock. The stale mark and the no-deadline waiter are in T21 (g), (h) as properties of the pure classify step; their reproducer is a concurrency test | Deployment constraints |
| TM-MPL-021 | Partial (→ T22) | What applications log; AWS SDK error-cause contents | External code |
| TM-MPL-022 | Partial (→ T23, T06) | KMS throttling under eviction thrash; capacity sizing | Performance / operations |
| TM-MPL-023 | Partial (→ T16, T20, T06) | `ecdsa_generate_keypair(..).expect` success (BUG-05a) | Needs an unjustified "always Ok" axiom; kept in T16 as an expected-unprovable finding |
| TM-MPL-024 | Partial (→ T25) | Validity / lifetime / type of a non-null C++-supplied pointer; C++ `Keyring::adopt(void*)` (`EncryptionSDK.cpp:556-562`: no null, type or ownership check; a wrong pointer is type confusion, a second adoption is a double free); C++ caller code; `cxx` bridge internals | Caller obligation across FFI (header `EncryptionSDK.h:674-681`; shim spec says the shim does not detect violations); third-party TCB |
| TM-MPL-025 | Partial (→ T27) | Wall-clock time per request (each duplicate unknown version waits about one grace interval); DynamoDB read capacity and KMS cost; which bound to add (EDK cap in the MPL, per-decrypt budget, negative cache, de-duplication) | Performance and operations; owner decision. The threat is provisional (static reasoning) and unconfirmed until a reproducer exists |

## 5. Corrections and notes against the threat model

| # | Threat-model text | Reality on 620771c / 9955ecd | Effect |
|---|---|---|---|
| C1 | TM-MPL-023 listed `branch_key_wrap.rs:240` as the 60-byte guard | The guard is at `branch_key_wrap.rs:236` (`if ciphertext.len() < FIXED_OVERHEAD_LEN`); `:240` is inside the error message | T16 cites `:236`. **Resolved** in the verification pass: the threat model now cites `:236` |
| C2 | TM-MPL-015 mitigation lines in `branch_key_materials.rs` / `beacon_key_materials.rs` | Re-checked with `sed -n` in the verification pass: `branch_key_materials.rs:205` is `impl Drop for BranchKeyMaterials`, `beacon_key_materials.rs:221-235` are the `Drop` / `ZeroizeOnDrop` impls. No active target cites them | none |
| C3 | Completeness audit G1 and the work list cite the "MUST fail" clause at `branch-key-store.md:530`, `:552`, `:573`, and the record fields at `:677`, `:688-691` | On HEAD the "response MUST contain the fields" sentences are `:530`, `:552`, `:573` and the "If the record does not contain the defined fields, this operation MUST fail" sentences are `:531`, `:553`, `:574`. "A branch key record MUST include" is `:677`; `create-time` is `:690` and `hierarchy-version` is `:692` (Number type `:693`). The audit's `:530`/`:552`/`:573` are off by one for the MUST-fail sentence | T02 cites the corrected lines. Substance unchanged |
| C4 | `lib.rs:2108-2125` annotates `spec/shim/shim.md#adopting-custom-implementations` | `spec/shim/shim.md` has no heading of that name. The text is under "Custom implementations of core-library interfaces" (`:180-204`; "MUST adopt each at most once; the shim does not detect violations" is `:203-204`) | T25 cites the spec section by its heading and records the annotation's anchor. A Duvet anchor mismatch is a shim owner item, not a target change |
| C5 | TM-MPL-021 second pass cites `prim/src/error.rs:406-409` for the `Debug` of `DataKeyInfo` | `:406-409` is the doc comment and the `struct KeyProviderInfo` line (`:408`); the `Debug` impl is at `:410`, and `DataKeyInfo` is at `:378` | T22 cites the impl lines. Substance unchanged |

New / still-open findings recorded in targets and **not changed** (owner decisions): T06 (BUG-01), T13 (BUG-06), T17 (BUG-04), T14 (a creation time in the future counts as fresh; intentional EXPECTED_FAIL in the T14 proof), T09 (the Forbid default suite is `03 78` in the code and `00 78` in the spec text; intentional EXPECTED_FAIL in the T09 proof), T11 (identical alias ARNs match in the spec text and not in the code, and the code accepts an empty partition, region or account that the spec text does not; two intentional EXPECTED_FAIL obligations in the T11 proof), T16 (BUG-05a/b), T21 (storm-tracking spec ordering regressed; stale in-flight mark; waiter with no deadline; panic under the state lock), T26 (BUG-07a, unwiped decrypt buffers, BUG-10 (raw-AES `on_decrypt` wrong-length path, code reading), expired cache entries resident until read, unwiped ECDSA private-key `Vec` on an error path), T27 (no bound on key-store calls per decrypt; unconfirmed; one intentional EXPECTED_FAIL obligation in the T27 proof, provisional), T02 (G1: `create-time` and `hierarchy-version` not required on read), T25 (no check in C++ `Keyring::adopt`), C01(c) (BUG-08 dead branch).

## 6. Accounting — every threat mapped

| Threat | Severity / Likelihood | Target(s) | Exclusion |
|---|---|---|---|
| TM-MPL-001 | Medium / Low | T24, T20 | Partial |
| TM-MPL-002 | Critical / Low | T03, T01 | Partial |
| TM-MPL-003 | Medium / Low | T19 | Partial |
| TM-MPL-004 | High / Low | T11 | Partial |
| TM-MPL-005 | Critical / Medium | T01, T02 | Partial |
| TM-MPL-006 | Critical / Low | T09 | Partial |
| TM-MPL-007 | High / Low | T17 | Partial |
| TM-MPL-008 | High / Low | T09 | Partial |
| TM-MPL-009 | High / **Medium** | T13 | Partial |
| TM-MPL-010 | High / **Medium** | T14, T13 | Partial |
| TM-MPL-011 | Critical / Low | T07, T20 | Partial |
| TM-MPL-012 | Critical / Low | T04 | Partial |
| TM-MPL-013 | High / Low | T10, T15 | Partial |
| TM-MPL-014 | High / Low | T05 | Partial |
| TM-MPL-015 | **Medium** / Low | **T26** (T08 retired) | Partial |
| TM-MPL-016 | Medium / Low | T18 | Partial |
| TM-MPL-017 | High / Low | T12, T15 | None |
| TM-MPL-018 | Medium / Medium | T21, T06, T27 | Partial |
| TM-MPL-019 | Medium / Medium | — | **Fully excluded** |
| TM-MPL-020 | Low / Low | — | **Fully excluded** |
| TM-MPL-021 | Medium / Low | T22 | Partial |
| TM-MPL-022 | Low / Medium | T23, T06 | Partial |
| TM-MPL-023 | Medium / Low | T16, T20, T06 | Partial |
| TM-MPL-024 | High / Low | T25 (scope extended with `adopt`) | Partial |
| TM-MPL-025 | Medium / Medium (provisional) | **T27** (new) | Partial |
| TM-MPL-026 | Medium / Low | — | **Fully excluded** (test-only) |

Totals: **26 active threat-driven targets** (T01–T07, T09–T27) plus **1 retired** (T08). All 26 threat IDs TM-MPL-001..026 are accounted for: 23 have at least one active target (001..018, 021..025), 3 are fully excluded (019, 020, 026), 1 is fully targeted (017), 22 carry partial exclusions (every targeted threat except 017). No active target cites a retired threat (there are none) or retired code.

## 7. Proof status and bug records added at HEAD b94c871

Added after the `9955ecd` refresh. No score, rank, coverage gap, feasibility, severity or quick-win changed.

- **C03 (in `02-capability-driven.md`).** Partly proved in-crate on branch `Mahnush_Verus` as VR-013 and VR-014 (the shipped prim code; not on this branch): `verification results:: 18 verified, 0 errors` at `8d6381e`. Status string: Partly proved (in-crate, on the shipped prim code, on branch Mahnush_Verus, not on this branch, under trusted aws-lc-rs assumptions A1-A20): 18 verified, 0 errors. This is a different qualifier from the model-level proofs in this file (T02, T03, T05: "model level, not the shipped code"). C03 cites no threat, so no threat row here changed.
- **T01 and T13 (model level).** T01: Proved (model level, not the shipped code, under stated hypotheses): 52 verified, 0 errors. T13: Partly proved (model level, not the shipped code, under stated hypotheses): 42 verified, 1 errors; the one error is the intentional BUG-06 obligation. Neither is a duplicate of anything on `Mahnush_Verus` (duplicate check in `docs/mpl-verification-targets.md`, cross-branch section). T01 reuses the C01 model unchanged and adds the KMS leg, the item and record loops, `VersionKey` and the authenticity theorem. No score, rank, coverage gap or quick-win changed.
- **T04 (model level).** Proved (model level, not the shipped code, under stated hypotheses): 45 verified, 0 errors. The proof covers the structure around the salt and IV draws and the 60 + n layout. It does not prove that the salt or the IV is fresh or unique: that rests on the aws-lc-rs generator, assumed only as A_RNG. Not a duplicate of anything on `Mahnush_Verus` (duplicate check in `docs/mpl-verification-targets.md`, cross-branch section; VR-013(d) and VR-014 there prove prim functions that `wrap` calls, not `wrap`). No score, rank, coverage gap or quick-win changed.
- **T06 (model level).** Partly proved (model level, not the shipped code, under stated hypotheses): 28 verified, 4 errors. The four errors are the intentional BUG-01 obligations, one per addition site. The proof confirms at model level that accepted configurations (for example `Duration::MAX`) make each of the four additions panic, and that after a panic under the storm-tracking lock every later get and put that gets past the local cache returns Internal (relative to A_MUTEX). The platform range of `SystemTime` is assumed (A_TIME_RANGE), not proved. Not a duplicate of anything on `Mahnush_Verus` (duplicate check in `docs/mpl-verification-targets.md`, cross-branch section). No score, rank, coverage gap or quick-win changed.
- **T24 (model level).** Proved (model level, not the shipped code, under stated hypotheses): 19 verified, 0 errors. The proof shows for all byte strings that `RawAesKeyringBuilder::build` rejects every namespace starting with `aws-kms` and that the provider ID of every EDK a built keyring emits has no such prefix (relative to H_EDK_ID). Case variants, padded strings and lookalikes are accepted, which is an observation and not a gap: both spec sentences name the lowercase string. TM-MPL-001 is not shown mitigated (one check, at one constructor, of one keyring type), and a downstream case-insensitive consumer stays the documented exclusion. Not a duplicate of anything on `Mahnush_Verus` (duplicate check in `docs/mpl-verification-targets.md`, cross-branch section). No score, rank, coverage gap or quick-win changed.
- **T10 (model level).** Partly proved (model level, not the shipped code, under stated hypotheses): 55 verified, 1 errors. The one error is the intentional obligation `lemma_aad_injective_all_inputs_EXPECTED_FAIL` (finding F1): the branch-key AAD has no length or separator before the branch key id, so two different (id, version, context) triples can give the same AAD when the ids differ in length. It is proved for the model, and one pair gave byte-equal output from the shipped `compute_aad` in a run outside the repository (not a proof). The layout is fixed by the spec, so this is not a code versus spec mismatch, and no severity or exploit is claimed. TM-MPL-013 is not shown mitigated. Not a duplicate of anything on `Mahnush_Verus` (duplicate check in `docs/mpl-verification-targets.md`, cross-branch section). No bug report was changed. No score, rank, coverage gap or quick-win changed.
- **T12 (model level).** Proved (model level, not the shipped code, under stated hypotheses): 20 verified, 0 errors. No gap found and no EXPECTED_FAIL. The proof shows that the model of the merge is Ok exactly when the two contexts agree, loses and alters nothing of either input, and does not depend on the iteration order (the key named in the error does). It does not show that TM-MPL-017 is mitigated: that the decrypt AAD equals the encrypt AAD is not modeled. Observation O2: the signing-suite branch of `decrypt_materials` can take the verification key from the reproduced context. Not a duplicate of anything on `Mahnush_Verus` (duplicate check in `docs/mpl-verification-targets.md`, cross-branch section). No score, rank, coverage gap or quick-win changed.
- **T20 (model level).** Proved (model level, not the shipped code, under stated hypotheses): 45 verified, 0 errors. No gap found and no EXPECTED_FAIL. The proof shows that the model of the raw AES provider-info codec has the layout `key_name || be32(128) || be32(12) || iv`, round-trips a 12-byte IV, accepts exactly the matching provider id and info, and rejects every other input without a panic path (for the model). Partly a consistency check against the spec text. It does not show that TM-MPL-023, TM-MPL-011 or TM-MPL-001 is mitigated: IV freshness is assumed in T07 (A_RNG), not proved, and the rest of `on_decrypt` is not modeled. Observation O2: the IV length is checked only by `debug_assert!` in `serialize_provider_info`, and the only caller passes 12 bytes. Not a duplicate of anything on `Mahnush_Verus` (duplicate check in `docs/mpl-verification-targets.md`, cross-branch section). No score, rank, coverage gap or quick-win changed.
- **T18 (model level).** Proved (model level, not the shipped code, under stated hypotheses): 40 verified, 0 errors. No gap found and no EXPECTED_FAIL. The proof shows that the model of the inline derivation in `version_key` rewrites exactly `type`, `create-time` and `version` and keeps every other key, that the two written items have different primary keys, and that the derivation equals the builders' output for a builder-made old context (H_OLD_BUILT, assumed). Partly a consistency check against the spec item lists and the YAML. It does not show that TM-MPL-016 is mitigated: the conditional writes, the race and the self-authentication ReEncrypt are not modeled. Not a duplicate of anything on `Mahnush_Verus` (duplicate check in `docs/mpl-verification-targets.md`, cross-branch section). No score, rank, coverage gap or quick-win changed.
- **T17 (model level).** Partly proved (model level, not the shipped code, under stated hypotheses): 47 verified, 1 errors. The one error is the intentional obligation `lemma_bug04_region_rewritten_only_for_mrk_EXPECTED_FAIL` (finding F1, BUG-04, open): the arm rewrites the region of every accepted ARN, so the claim that a non-MRK record comes back unchanged is false for the model. The shipped arm has no prefix test. The spec text conflicts with itself (:669 normative and unqualified, :168 and :204 MRK only, non-normative); BUG-04 rates the bug Low and fail-closed. A model of the option 1 fix proves the claim. TM-MPL-007 is not shown mitigated. A short pointer was added to the BUG-04 report; no status, severity, confidence or evidence of any bug changed. Not a duplicate of anything on `Mahnush_Verus` (duplicate check in `docs/mpl-verification-targets.md`, cross-branch section). No score, rank, coverage gap or quick-win changed.
- **T07 (model level).** Proved (model level, not the shipped code, under stated hypotheses): 53 verified, 0 errors. No gap found and no EXPECTED_FAIL. The proof shows that, on Ok, `wrap_data_key` makes one 12-byte generator call, that the logged bytes are both the AES-GCM IV and the IV in the provider info, that the length preconditions of `aes_encrypt` and `aes_decrypt` hold at the call sites on every modeled path, and that `unwrap_edk` reads the layout the wrap wrote. **IV freshness is assumed (A_RNG), not proved.** It does not show that TM-MPL-011 is mitigated or that the shipped code has these properties. Not a duplicate of anything on `Mahnush_Verus`.
- **T14 (model level).** Partly proved (model level, not the shipped code, under stated hypotheses): 48 verified, 1 errors. The one error is the intentional obligation `lemma_future_creation_rejected_EXPECTED_FAIL` (finding F1): a cache entry whose creation time is later than the keyring's clock counts as fresh for every TTL. Not a spec mismatch, not shown exploitable, an owner decision. The proof shows that the TTL gate is an exact comparison (`now <= creation + ttl`), that the kind gate passes exactly `BranchKey`, and that the default partition id is a v4 UUID (given H_UUID_BUILDER). It does not show that TM-MPL-010 is mitigated or that the shipped code has these properties. Not a duplicate of anything on `Mahnush_Verus`.
- **T09 (model level).** Partly proved (model level, not the shipped code, under stated hypotheses): 29 verified, 1 errors. Partly a consistency check of two hand-typed tables. The one error is the intentional obligation `lemma_default_suite_equals_spec_default_EXPECTED_FAIL` (finding F1): the Forbid default suite is `03 78` in the code and `00 78` in the spec text; no severity, no exploit. The proof shows that the allow-tables equal the typed spec sentences, that the two `DefaultCmm` gates come before the other steps and the keyring, and that `SharedCmm::send()` does not read the policy. It does not show that TM-MPL-006 or TM-MPL-008 is mitigated or that the shipped code has these properties. Not a duplicate of anything on `Mahnush_Verus`.
- **T19 (model level).** Proved (model level, not the shipped code, under stated hypotheses): 34 verified, 0 errors. No gap found and no EXPECTED_FAIL. Only EDKs whose provider id is `aws-kms-hierarchy` and whose provider info decodes to the resolved branch key id are attempted, and every request carries that id (model). The shipped half is code reading. The returned materials are not compared with the request; the echo is derived for `DynamoDbKeyStore` and assumed for a cache hit. TM-MPL-003 is not shown mitigated. Not a duplicate of anything on `Mahnush_Verus` (see the cross-branch section of `docs/mpl-verification-targets.md`).
- **T15 (model level).** Proved (model level, not the shipped code, under stated hypotheses): 84 verified, 0 errors. No gap found and no EXPECTED_FAIL. Partly a consistency check against the spec text. The decoder is total on any byte string (for the executable model) and accepts exactly what `to_bytes` writes for a well-formed context. BUG-03 is fixed and the model has the fixed behavior. TM-MPL-013 and TM-MPL-017 are not shown mitigated. Not a duplicate of anything on `Mahnush_Verus`.
- **T11 (model level).** Partly proved (model level, not the shipped code, under stated hypotheses and readings): 56 verified, 2 errors. Two intentional obligations: F1 (identical alias ARNs; documented deviation) and F2 (an empty partition, region or account is accepted by the code; reading-dependent). Partly a consistency check of the code against the spec text. TM-MPL-004 is not shown mitigated. Not a duplicate of anything on `Mahnush_Verus`.
- **T22 (model level).** Proved (model level, not the shipped code, under stated hypotheses): 47 verified, 0 errors. No gap found and no EXPECTED_FAIL. Structural: Verus checks a human-reviewed table of which fields each `Debug` formatter reads and which types derive or hand-write `Debug`. No formatter reads a secret field verbatim and no type with a secret field derives `Debug`; the error payload copies the provider id and info and never an EDK ciphertext. `NoMatchingDataKey` exposes the provider id and provider info of every EDK of the message through `Debug` and `encrypted_data_keys()`; the spec does not mark provider info as secret (a reading). TM-MPL-021 is not shown mitigated. No type is covered by both this proof and ESDK VR-011. Not a duplicate of anything on `Mahnush_Verus` (see the cross-branch section of `docs/mpl-verification-targets.md`).
- **T27 (model level, provisional).** Partly proved (model level, not the shipped code, under stated hypotheses; provisional because TM-MPL-025 is unconfirmed): 51 verified, 1 errors. One intentional obligation: F1, `lemma_constant_bound_on_key_store_calls_EXPECTED_FAIL`. Key store calls and loop iterations per decrypt are bounded by the EDK list (verifies), and no constant bound exists: n EDKs that name n distinct versions make n key store calls. The result is provisional because TM-MPL-025 is unconfirmed (no reproducer); it does not show the threat is real, exploitable or mitigated. For ESDK callers the list is at most 65535 entries and at most the optional `max_encrypted_data_keys` (default none); direct MPL callers get no check. Not a duplicate of anything on `Mahnush_Verus`.
- **T25 (model level).** Proved (model level, not the shipped code, under stated hypotheses; the Rust half only, the C++ half is a caller obligation and is not proved): 31 verified, 0 errors. No gap found in `lib.rs` and no EXPECTED_FAIL. Each of the eight raw-handle read sites is null-dominated in the model. The validity of a non-null pointer, the C++ half of `Keyring::adopt` (CO1 to CO6) and the 17 C++ dereferences of a `rust::Box` are caller obligations or C++ code and are not proved. TM-MPL-024 is not shown mitigated. No ESDK proof covers the shim, and the proof is not a duplicate of anything on `Mahnush_Verus`.
- **T16 (model level).** Proved (model level, not the shipped code, under stated hypotheses; the site list is not proved complete): 25 verified, 0 errors. No class (c) site found and no EXPECTED_FAIL. A classified list of 30 site numbers plus eight small models of guarded sites (`hierarchical_keyring.rs:879-892`, `raw_aes_keyring.rs:460-471`, `mrk_match.rs:54-67`, `kms_config.rs:33-54`, `cache_entry_identifier.rs:62-64`, `branch_key_store.rs:719`, `kms_ops.rs:70`, `key_store/encryption_context.rs:81`, `:151`, `:165`). The `cache_entry_identifier.rs:62-64` result needs A_AWSLC_SHA384. The prim sites are proved only on `Mahnush_Verus`. BUG-01 and BUG-05(a) are unchanged.
- **C02.** Proved at model level (unchanged); partly superseded by VR-008 (in-crate, `Mahnush_Verus`): the retry bound, termination and guarded copy. It is not a duplicate. Details in `02-capability-driven.md`.
- **BUG-10 -> TM-MPL-015 -> T26.** BUG-10 (Low, code reading, added 2026-11-17) is the bug report for T26's site F1 wrong-length path (`raw_aes_keyring.rs:489-494`) and for F3 (`branch_key_wrap::unwrap`, `:275`). It is recorded in T26's `related_bugs` and `scope_note`. T26's score (3.20), rank, gap and the TM-MPL-015 rating are unchanged, and its proof status is now the T26 proof (partly proved at model level, 48 verified, 7 errors; the YAML records it). The completeness audit's section 3b predates BUG-10.
- **BUG-07(a) caller impact -> T26 (F2), T07.** The plaintext data key can stay in the caller's buffer after an `aes_encrypt` `Err` at `wrap_data_key` and `branch_key_wrap::wrap`. Code reading; it cannot fire today. The prim-side facts are proved only on `Mahnush_Verus` (C03, VR-014). T26 models the two caller paths as F2a and F2b (intentional EXPECTED_FAIL obligations at model level).
- **Open bugs.** BUG-01, 04, 05(a), 05(b), 06, 07(a/b), 08 and 10. Fixed: BUG-02, 03, 09.
