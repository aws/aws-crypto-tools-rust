// =============================================================================
// VR-2026-T09 (priority 2.56, TM-MPL-006, TM-MPL-008): the commitment policy allow-tables and the
//   two policy gates of `DefaultCmm`
//   (mpl/src/structures/commitment_policy.rs :43-87, mpl/src/cmm/default_cmm.rs :85-175, :177-253)
//
// Run:  ~/verus/verus verus-proofs/t09_commitment_policy_gates.rs
// This file is NOT part of any cargo build (it lives outside mpl/, prim/, esdk/).
//
// =============================================================================
// 0. WHAT THIS FILE IS (read this first)
// =============================================================================
// THIS IS A MODEL-LEVEL PROOF, NOT A PROOF OF THE SHIPPED CODE.
// It proves facts about a hand-written, re-typed model of three short `const fn`s and of the order
// of the steps in two `async fn`s. The shipped code is native Rust, is not inside `verus!`, and is
// not compiled by Verus. Nothing here detects a later edit to mpl/. The link between model and code
// is the correspondence table in header section 2, reviewed by a human, and the copy check named in
// header section 4 (A_CODE_COPY, A_SPEC_COPY).
// NUMBERING: "header section N" (N = 0 to 7) means a numbered block of this comment. "code SECTION N"
// (N = 1 to 9) means a `// SECTION N:` banner in the Verus code below. They are different things:
// header section 6 is the findings, code SECTION 6 is the model of the gates.
//
// PART OF THIS IS A CONSISTENCY CHECK OF TWO HAND-TYPED TABLES. The allow-tables (R1 to R4) compare
// the code's `allows_for_encrypt` and `allows_for_decrypt`, which read the suite table of
// algorithm_suite.rs, with the sentences of commitment-policy.md, which read the "Key Commitment"
// column of algorithm-suites.md. The domain is finite: 3 policies times 11 suites. Both sides are
// typed in by hand and Verus checks that the two typings agree for all 33 pairs. The result is only
// as good as the two copies. The spec sentences "MUST only support ... Key Commitment value of X" are
// typed as exact sets, which is a reading of the spec (A_ONLY_EXACT, header section 4). The result
// does not show that the spec is right, that the code calls the tables correctly, or that any threat
// is mitigated. The repository's tests check the same facts on
// four representative suites (two committing, 05 78 and 04 78; two non-committing, 00 78 and 01 78)
// for each policy, and the defaults (mpl/tests/test_commitment_policy.rs :25-43), plus selected
// DefaultCmm cases (mpl/tests/test_default_cmm.rs). Seven of the nine non-committing ids are never
// exercised there (read, not run, for this proof). This file covers all 33 pairs.
// What goes beyond a table comparison is code SECTION 6: the order of the steps of the two gates (the gate
// fires first and exactly, a rejected decrypt never reaches the keyring, an Ok result carries an
// allowed suite) and the boundary with `SharedCmm::send()` and C07.
//
// THIS FILE COPIES THE C05 SUITE TABLE. `c05_algorithm_suite_table.rs` models the table of
// algorithm_suite.rs and the five tables of algorithm-suites.md. Code SECTIONs 1 and 2 of this file are a
// verbatim copy of those definitions: the types `Suite`, `CEnc`, `CMode`, `CKdf`, `CAsym`, `CSym`,
// `CRow`, the functions `code_row`, `c_has_asym`, `c_has_sym`, `c_key_commitment`, `id_of`, and the
// spec types `SEnc`, `SMode`, `SHash`, `SKdf`, `SSig`, `SCommit`, `SRow` and the function `spec_row`
// (C05 lines 244-364, 380-383 and 389-484). C05's own text is not edited. C05's theorems are not
// restated, and its row-by-row refinement (`theorem_table_refines_spec`) is not copied. This file
// uses two columns of the copied tables: the key commitment flag and the id. The script
// `.agents/tasks/mpl-batch4-proofs/t09-copy-check.py` compares the copied blocks with C05 line by
// line.
//
// WHAT IS NEW HERE (not in C05 or C07): the policy model (code SECTION 3), the spec statements of
// commitment-policy.md (code SECTION 4), the table theorems R1 to R5, the model of the two gates (R6 to
// R10), the policy part of the `send()` boundary (R11 to R13; `cmm_send` is a retyped copy of C07's
// model of `send()`, see header section 5), the witnesses and the finding F1 (code SECTION 8).
//
// STATUS: PARTLY PROVED. Everything verifies except ONE obligation that Verus REJECTS ON PURPOSE
// (EXPECTED_FAIL):
//     `lemma_default_suite_equals_spec_default_EXPECTED_FAIL`
// It states "for every commitment policy, the default algorithm suite of the code is the default
// the spec names". That is false for ESDK.FORBID_ENCRYPT_ALLOW_DECRYPT: the code returns 03 78, the
// spec text (commitment-policy.md :83) says ESDK.ALG_AES_256_GCM_IV12_TAG16_NO_KDF, id 00 78. The code
// says so itself (commitment_policy.rs :45-47: the spec text "is out of date") and a test pins 03 78
// (mpl/tests/test_commitment_policy.rs :89). This is a known and documented difference between
// the code and the spec text, not a hidden defect. Both suites are non-committing, so the allow-tables
// are not affected (`lemma_forbid_default_stays_inside_the_policy`). The lemma is left failing:
// not weakened, not assumed, not commented out. `lemma_forbid_default_differs_from_typed_spec` proves the
// concrete difference as an ordinary lemma, `lemma_default_claim_is_false` shows the failing statement is
// false and not merely unproved, and `lemma_default_equals_typed_spec_iff_not_forbid` shows it fails for
// Forbid and for no other policy.
// Result line:  `verification results:: 29 verified, 1 errors`  (the 1 error is the lemma above)
//
// =============================================================================
// WHAT IS PROVED (relative to the model, the hypotheses and the assumptions in header section 4)
// =============================================================================
// Every theorem name below is a statement about the MODEL and the TYPED spec sentences, not about the
// shipped code or the spec file as such. Names with `typed_spec` or `model_` say so.
//   R1  theorem_commitment_flag_agrees   for each of the 11 suites, the key commitment flag of the
//                                      code table equals the "Key Commitment" column of the spec table,
//                                      both are True exactly for 04 78 and 05 78, and the two tables
//                                      give the same id. CONSISTENCY CHECK of two tables.
//   R2  theorem_encrypt_table_agrees_with_typed_spec   for all 3 policies and all 11 suites, the model of the code's
//                                      `allows_for_encrypt` equals the typed form of "Get Encryption Materials MUST only
//                                      support algorithm suites that have a Key Commitment value of
//                                      False (Forbid) / True (both Require policies)", read as an exact
//                                      set (A_ONLY_EXACT).
//   R3  theorem_decrypt_table_agrees_with_typed_spec   the same for the model of `allows_for_decrypt`: "MUST support all
//                                      algorithm suites" (Forbid, Require-Allow; all 11 ESDK suites) and
//                                      "MUST only support ... True" (Require-Require; exact set,
//                                      A_ONLY_EXACT).
//   R4  theorem_allowed_sets_by_id       the allowed and rejected sets by id. Encrypt: Forbid takes the
//                                      nine non-committing ids and rejects 04 78 and 05 78; both
//                                      Require policies take 04 78 and 05 78 and reject the nine.
//                                      Decrypt: Forbid and Require-Allow take all 11; Require-Require
//                                      takes 04 78 and 05 78 and rejects the nine.
//       theorem_policies_differ          Forbid and each Require policy disagree on every suite on
//                                      encrypt; the two Require policies agree on encrypt and differ
//                                      only on decrypt (strictest decrypt policy inside the others).
//   R5  theorem_defaults_pass_the_gates  the default suite of each policy passes that policy's encrypt
//                                      and decrypt gate, for the code defaults and for the spec defaults.
//       lemma_typed_spec_default_ids     the typed spec defaults have ids 00 78, 05 78, 05 78 (in `spec_row`).
//       theorem_require_defaults_agree_with_typed_spec   both Require defaults equal the typed spec default, 05 78.
//   R6  theorem_enc_gate_exact           `get_encryption_materials` fails at the gate exactly when the
//                                      request names a suite the policy does not allow for encryption;
//                                      with no requested suite the gate cannot fire. For every value of
//                                      the other steps (they are abstract inputs).
//   R7  theorem_enc_success              an Ok result has an allowed suite; it is the requested suite, or
//                                      the policy default when none was requested; it needs every other
//                                      step to succeed, the keyring to succeed (`kr_ok`) and the keyring
//                                      to return the same suite.
//       theorem_enc_ok_when_all_pass     the converse for the resolved suite, in the model: with the gate
//                                      passed and `later_ok`, `kr_ok` and the suite rule satisfied, the
//                                      result is Ok. `later_ok` and `kr_ok` are abstract inputs, so this
//                                      says nothing about when the real steps succeed.
//   R8  theorem_dec_gate_exact           `decrypt_materials` fails at the gate exactly when the suite is
//                                      not allowed for decryption; never under the two Allow-decrypt
//                                      policies; under Require-Require exactly on the nine
//                                      non-committing suites.
//   R9  theorem_dec_gate_before_keyring  a rejected suite gives the gate error and the keyring is not
//                                      called, for every value of the other steps; the keyring is
//                                      called only after the gate passed and after the merge, the
//                                      verification key and the builder succeeded; and it is called
//                                      whenever those four passed, also when the keyring itself fails
//                                      or changes the suite (the `keyring_called` flag is a label of the
//                                      model for "the keyring step was reached").
//   R10 theorem_dec_success              an Ok result has the request's suite, which is allowed; the
//                                      keyring was called; every other step succeeded.
//       theorem_dec_ok_when_all_pass     the converse.
//   R11 theorem_model_default_cmm_send_enc, theorem_model_default_cmm_send_dec   for the DefaultCmm model, an Ok
//                                      result through the model of `send()` has an allowed suite. The
//                                      policy part is new here (it follows from R7 and R10).
//       cmm_send                         A COPY OF C07's model of `send()` (`cmm_send_enc`, `cmm_send_dec`),
//                                      retyped over this file's `Res`, with the completeness verdict
//                                      `complete` as an abstract boolean in place of C07's `enc_complete`
//                                      and `dec_complete`. It is a definition, kept so that R11 to R13 can
//                                      be stated here. It is not new. C07's shape theorems about it are
//                                      not copied.
//   R12 witness_model_send_has_no_policy_input   NEW (C07 has no policy). A complete result with a
//                                      disallowed suite passes the model of `send()` (a custom CMM, not
//                                      the DefaultCmm). This is true by the definition of `cmm_send`,
//                                      which has no policy parameter. It restates H_SEND_BODY and is no
//                                      evidence for it. A fact about the model, not a finding.
//   R13 lemma_esdk_regate                NEW. After the model of the ESDK's own re-check (one `if` per side),
//                                      an Ok result has an allowed suite for ANY result a CMM gave
//                                      `send()`, and the R12 witness is refused. Restates two `if`
//                                      statements; the shipped code having them is code reading.
//       lemma_esdk_regate_exact          the model of the re-check is exactly the predicate: an allowed
//                                      suite passes unchanged, a disallowed one gives the ESDK error.
//   R14 theorem_t09_summary              R2, R3, R4 and R5 in one statement for an arbitrary policy and
//                                      suite.
//   Witnesses: witness_encrypt_rejections, witness_encrypt_acceptances, witness_encrypt_needs_keyring_frame,
//   witness_decrypt_cases. They show the premises are satisfiable and every outcome (gate error,
//   later error, success) occurs.
//   F1  lemma_default_suite_equals_spec_default_EXPECTED_FAIL   REJECTED ON PURPOSE (code SECTION 8).
//       lemma_default_equals_typed_spec_iff_not_forbid, lemma_forbid_default_differs_from_typed_spec,
//       lemma_default_claim_is_false, lemma_forbid_default_stays_inside_the_policy   proved.
//
// =============================================================================
// WHAT IS NOT PROVED / WHAT THIS DOES NOT SHOW
// =============================================================================
//   * That the shipped code has any of these properties (model level only; A_CODE_COPY, A_SPEC_COPY,
//     H_MODEL_MATCH).
//   * That TM-MPL-006 or TM-MPL-008 is mitigated. The model shows the allow-tables equal the typed spec
//     sentences (A_ONLY_EXACT) and that the DefaultCmm model returns only allowed suites. It does not show that a
//     message with a given suite is authentic, that the policy configured on a client is the one the
//     operator wants, that every caller passes the real policy, that a committing suite is secure, or
//     anything about the cryptography of key commitment (TM-MPL-006 and TM-MPL-008 also cover the
//     ESDK message checks and the future caching CMM, which are not modeled). This file is a
//     regression guard for the tables, not a defense.
//   * That the spec is right. The spec sentences are taken as given (A_SPEC_COPY, A_SPEC_DEFAULTS).
//   * That every call path reaches the DefaultCmm gates. A custom CMM does not run them. `send()` does
//     not read the policy and runs no policy check (code reading, H_SEND_BODY; R12 is true by the
//     definition of `cmm_send`). The ESDK re-check after the CMM (R13) is code reading.
//   * The ESDK's own gates on the requested or parsed suite before the CMM is called
//     (esdk/src/encrypt.rs :340, esdk/src/decrypt.rs :413). They are not modeled and are not a
//     statement of this file (H_ESDK_REGATE names them).
//   * The keyring transition check, the completeness checks, the materials builders, the reserved
//     encryption-context key, signing-key generation, the merge of the reproduced context (T12), the
//     verification key, AAD and any keyring behavior. They are abstract inputs (A_ABSTRACT_STEPS). The
//     one rule of the keyring transition check that the gate result depends on (the suite is unchanged)
//     is written as one line of the model (H_KEYRING_FRAME); the predicate itself is C07.
//   * S3EC and DBE suites and the DBE commitment policy: not in the code (H_ONE_FORMAT, C05 H_ONLY_ESDK).
//   * Unknown suite ids on decrypt. `AlgorithmSuiteId` is a closed enum; the ESDK maps the header id to
//     it before the gate (`algorithm_suite_id_from_bytes`, esdk/src/decrypt.rs :411) and that mapping is
//     not modeled (C05 has `from_id_bytes`).
//   * Panic freedom (the `.expect` calls at default_cmm.rs :123-125, :138), async behavior, error
//     text and error kinds, allocation.
//   * An executable model. All definitions here are spec functions.
//
// =============================================================================
// 1. SOURCE MODELED  (repo esdk-native-mpl, branch MPL-Verus, HEAD 6dbbf90)
// =============================================================================
//   mpl/src/structures/commitment_policy.rs
//     :16-21    enum CommitmentPolicy, one variant `Esdk(EsdkCommitmentPolicy)`
//     :28-41    enum EsdkCommitmentPolicy, three variants
//     :43-58    default_algorithm_suite_id (Forbid :48-50 -> 03 78, both Require :51-56 -> 05 78)
//     :62-73    allows_for_encrypt (`committing` at :65, three arms :67-69)
//     :77-87    allows_for_decrypt (arms :80-82, `key_commitment()` at :83)
//   mpl/src/structures/algorithm_suite.rs :144-305 specification(), :410-412 key_commitment()
//     (the C05 sources; see C05 header section 1)
//   mpl/src/cmm/default_cmm.rs
//     :85-175   get_encryption_materials: policy read :89; suite resolved and gate :94-107 (None ->
//               default :95, Some -> `allows_for_encrypt` :97, `Kind::Validation` :99); reserved key
//               check :113-118; signing key :121-152; materials built with the resolved suite :158-163
//               (:159); keyring `on_encrypt().send()` :165-171
//     :177-253  decrypt_materials: suite and policy read :181-182; gate :184-191 (`Kind::Validation`
//               :186) before anything else; merge :198-201; verification key and reserved key :206-231;
//               materials built with the request's suite :235-240 (:236); keyring `on_decrypt().send()`
//               :242-249
//   mpl/src/cmm/fluent_builders.rs :168-174 (encrypt `send()`), :316-322 (decrypt `send()`): call the
//     CMM, then `check_*_materials_complete` on the output
//   mpl/src/structures/materials_checks.rs :157-190 the two completeness checks (take the materials only);
//     :72-100 and :117-145 the transition checks; the suite rule at :78-81 and :128-131
//   mpl/src/keyring/fluent_builders.rs :78-85, :159-166 keyring `send()` with the transition check
//   mpl/src/cmm/types.rs :210, :490 the request builders require `commitment_policy`
//   esdk/src/materials.rs :130 (decrypt) and :202 (encrypt): the ESDK re-check of the materials' suite
//   esdk/src/encrypt.rs :340-346 and esdk/src/decrypt.rs :412-418: the ESDK gate on the requested or
//     parsed suite before the CMM is called
//   mpl/tests/test_commitment_policy.rs (four suites, three policies, defaults; :25-43), mpl/tests/
//     test_default_cmm.rs :170-200 (defaults through the CMM) (tests: read, not run, for this proof)
//   esdk/tests/test_cmm_algorithm_suite_override.rs (a custom CMM that overrides the suite; read, not run)
//   spec/framework/commitment-policy.md (file header says Version 0.3.0):
//     "ESDK.FORBID_ENCRYPT_ALLOW_DECRYPT"         lines 79-85
//     "ESDK.REQUIRE_ENCRYPT_ALLOW_DECRYPT"        lines 87-93
//     "ESDK.REQUIRE_ENCRYPT_REQUIRE_DECRYPT"      lines 95-101
//     "DBE.REQUIRE_ENCRYPT_REQUIRE_DECRYPT"       lines 103-110 (not modeled, H_ONE_FORMAT)
//   spec/framework/algorithm-suites.md "Algorithm Suites Encryption Key Derivation Settings" lines 214-237
//     (the "Key Commitment" column)
//   spec/framework/default-cmm.md "Get Encryption Materials" and "Decrypt Materials"
//
// Spec text this file is built from (RFC 2119 words as in the spec):
//   "`ESDK.ALG_AES_256_GCM_IV12_TAG16_NO_KDF` MUST be the default algorithm suite"   (Forbid, :83)
//   "`05 78` MUST be the default algorithm suite"                                    (both Require, :91, :99)
//   "Get Encryption Materials MUST only support algorithm suites that have a Key Commitment value of
//    False" (Forbid, :84) / "... of True" (Require policies, :92, :100)
//   "Decrypt Materials MUST support all algorithm suites"        (Forbid :85, Require-Allow :93)
//   "Decrypt Materials MUST only support algorithm suites that have a Key Commitment value of True"
//                                                                              (Require-Require, :101)
//   "If the encryption materials request does not contain an algorithm suite, the operation MUST add
//    the default algorithm suite for the commitment policy"            (default-cmm.md, Get Encryption Materials)
//   "... does contain an algorithm suite, the request MUST fail if the algorithm suite is not supported by
//    the commitment policy on the request"                              (same)
//   "... the encryption materials returned MUST contain the same algorithm suite"   (same)
//   "The request MUST fail if the algorithm suite on the request is not supported by the commitment
//    policy on the request."                                            (default-cmm.md, Decrypt Materials)
//
// =============================================================================
// 2. CORRESPONDENCE TABLE (model item  <->  shipped code or spec)
// =============================================================================
//   model                          shipped code or spec
//   -----------------------------  ---------------------------------------------------------
//   Suite, CRow, code_row,         copied from C05: EsdkAlgorithmSuiteId and specification(),
//     c_key_commitment, id_of        algorithm_suite.rs :69-92, :144-305, :410-412, :312
//   SRow, spec_row                 copied from C05: the five spec tables of algorithm-suites.md
//   Policy                         EsdkCommitmentPolicy, commitment_policy.rs :28-41
//   c_committing(s)                `id.specification().key_commitment()`, :65 and :83
//   code_id(s)                     the two id bytes as `id0 * 256 + id1`
//   c_default_suite(p)             CommitmentPolicy::default_algorithm_suite_id, :43-58
//   c_allows_encrypt(p, s)         CommitmentPolicy::allows_for_encrypt, :62-73
//   c_allows_decrypt(p, s)         CommitmentPolicy::allows_for_decrypt, :77-87
//   spec_committing                the "Key Commitment" column, algorithm-suites.md :214-237
//   spec_encrypt_required/_supported   commitment-policy.md :84, :92, :100
//   spec_decrypt_supported         commitment-policy.md :85, :93, :101
//   spec_default_suite             commitment-policy.md :83, :91, :99
//   id_non_committing/_committing, enc_id_list, dec_id_list   the same column read as id lists
//   Site, Res                      model labels: where an error was raised; a suite on success
//   enc_resolve                    default_cmm.rs :94-107
//   get_enc                        default_cmm.rs :85-175 by the order of its steps
//   DecIn, DecOut, dec_model       default_cmm.rs :177-253 by the order of its steps
//   cmm_send                       cmm/fluent_builders.rs :168-174, :316-322
//   esdk_enc_accept, esdk_dec_accept   esdk/src/materials.rs :202 and :130
//
// =============================================================================
// 3. WHAT IS SPEC-DERIVED AND WHAT IS CODE-DERIVED
// =============================================================================
// Spec-derived: `spec_row` (copied), `spec_committing`, `spec_encrypt_required`, `spec_encrypt_supported`,
// `spec_decrypt_supported`, `spec_default_suite`, the id lists (read off the Key Commitment column).
// Code-derived: `code_row` (copied), `c_committing`, `c_default_suite`, `c_allows_encrypt`,
// `c_allows_decrypt`, the step order of `get_enc` and `dec_model`, `cmm_send`, `esdk_*_accept`.
// Model decisions that are interpretations (A_NAME_MAP, A_ONLY_EXACT, A_ABSTRACT_STEPS):
//   * the spec name ESDK.ALG_AES_256_GCM_IV12_TAG16_NO_KDF is the variant `AlgAes256GcmIv12Tag16NoKdf`;
//   * "MUST only support ... value of X" is the exact set of suites with Key Commitment X;
//   * every step other than the gate and the keyring suite rule is an abstract boolean.
//
// =============================================================================
// 4. HYPOTHESES, ASSUMPTIONS AND EVIDENCE LEVELS
// =============================================================================
//  Evidence levels used in this file:
//    PROVED        machine-checked by Verus in this file, relative to the model and to the
//                  items below
//    ASSUMED       taken as a premise, a definition or a hand copy; not proved here (A_*)
//    CODE READING  a claim about shipped code that Verus does not see (H_*); checked by a human
//                  reading the source at the lines named
//  No `assume`, `admit`, `external_body`, `external`, `assume_specification` or `#[verifier..]`
//  attribute is written in this file, and there is no uninterpreted spec function.
//
//  CONSTANTS COPIED BY HAND (each is ASSUMED to equal its source)
//  A_CODE_COPY (ASSUMED, copied by hand, copied from C05). `code_row` (11 rows x 13 fields) is the C05
//    copy of algorithm_suite.rs :144-305. This file reads two of its columns: `commit_kdf` (through
//    `c_key_commitment`) and the id. The copy is verbatim; the copy check script confirms the text equals
//    C05's. C05's own check compared the rows with the Rust source (.agents/tasks/mpl-four-proofs/
//    c05-copy-check.py, 49 of 49). For this file `t09-copy-check.py` also compares the `id0`, `id1` and
//    `commit_kdf` columns of the copied rows with the current source, 11 of 11 variants (`commit_kdf` is
//    `Some` only in the arms of 04 78, :276-289, and 05 78, :290-304). The other columns of the copy
//    are not used by T09 and were not re-compared here.
//  A_SPEC_COPY (ASSUMED, copied by hand, copied from C05). `spec_row` is the C05 copy of the five spec
//    tables. This file reads the `id` and `key_commitment` fields. `t09-copy-check.py` compares the
//    "Key Commitment" column with spec/framework/algorithm-suites.md :218-237: True for 04 78 and 05 78
//    (and for the DBE and two S3EC rows, which are not modeled), False for the nine other ESDK rows. It
//    does not compare the `id` field of `spec_row` with the spec file (C05's check did).
//  A_ID_LISTS (ASSUMED, typed by hand). `id_non_committing` (nine ids) and `id_committing` (two ids) are
//    typed from the same column. They are a third typing, used for R1 and R4.
//  A_SPEC_DEFAULTS (ASSUMED, typed by hand). `spec_default_suite` is typed from commitment-policy.md
//    :83, :91 and :99. The ids 00 78 and 05 78 are checked against `spec_row` (`lemma_typed_spec_default_ids`).
//  A_ONLY_EXACT (ASSUMED, a reading of the spec). "MUST only support algorithm suites that have a Key
//    Commitment value of X" (commitment-policy.md :84, :92, :100, :101) bounds the supported set from
//    above. The model types it as "supported exactly when the Key Commitment equals X" in
//    `spec_encrypt_supported` and, for Require-Require, in `spec_decrypt_supported`. That also needs
//    every suite with value X to be supported, which the sentence does not say. "MUST support all
//    algorithm suites" (:85, :93) is typed as true for all 11 ESDK suites; the S3EC and DBE suites it
//    also covers are not modeled (H_ONE_FORMAT). R2, R3 and R4 compare the code with these readings. A
//    code table that also rejected some True suite under a Require policy would meet the upper bound
//    and fail R2.
//  A_NAME_MAP (ASSUMED). The spec name ESDK.ALG_AES_256_GCM_IV12_TAG16_NO_KDF is the C05 variant
//    `AlgAes256GcmIv12Tag16NoKdf` (same name, spec id 00 78 in the spec table).
//
//  OTHER ASSUMPTIONS
//  A_ABSTRACT_STEPS (ASSUMED, a modeling choice). `later_ok`, `merge_ok`, `vk_ok`, `build_ok`, `kr_ok` and
//    `kr_suite` stand for every step the model does not look into. `kr_ok` exists on both sides: on
//    encrypt it is any failure of `on_encrypt().send().await?` (default_cmm.rs :165-171) other than a
//    changed suite; on decrypt it is the same for :242-249. The theorems quantify over all their
//    values, so they hold whatever those steps do; they say nothing about what the steps do, and the
//    converse theorems (`theorem_enc_ok_when_all_pass`, `theorem_dec_ok_when_all_pass`) only say that
//    the model returns Ok when its abstract inputs are all true.
//  A_COMPLETE_ABSTRACT (ASSUMED). `complete` in `cmm_send` is the verdict of the completeness check on
//    the output. C07 models that check; this file does not need its inside.
//  A_VSTD (ASSUMED). The trusted base is Verus, Z3 and the vstd axioms (here only for `Option`).
//
//  CODE READING (H_*)
//  H_MODEL_MATCH (CODE READING). The three policy functions have the same cases and values as the
//    three `const fn`s at the lines named in header section 2. The step order of `get_enc` and `dec_model`
//    is the order of the statements in `get_encryption_materials` and `decrypt_materials`. Checked by
//    reading; not machine-checked.
//  H_ONE_FORMAT (CODE READING). `CommitmentPolicy` has the one variant `Esdk(..)` (:19-21) and
//    `AlgorithmSuiteId` has the one variant `Esdk(..)`. The match `(self, id)` in `allows_for_*` has one
//    arm (:63-72, :78-86). The DBE policy is not implemented (comment at :8-10).
//  H_TOTAL_MATCH (CODE READING). The matches over `EsdkCommitmentPolicy` in the three functions have no
//    wildcard arm, so a new policy variant is a compile error there. The model functions are total.
//  H_SINGLE_PREDICATE (CODE READING). `allows_for_encrypt` and `allows_for_decrypt` are the only policy
//    predicates. Their call sites: default_cmm.rs :97 and :184; esdk/src/encrypt.rs :340;
//    esdk/src/decrypt.rs :413; esdk/src/materials.rs :130 and :202 (grep over `mpl/src` and `esdk/src`).
//  H_INPUT_POLICY (CODE READING). The policy the DefaultCmm reads comes from the request
//    (`input.commitment_policy()`, :89 and :182), and both request builders fail when it is unset
//    (cmm/types.rs :210 and :490, `required(..)`). The DefaultCmm has no policy of its own.
//  H_BUILD_SUITE (CODE READING). The materials the DefaultCmm builds carry the resolved suite
//    (`.algorithm_suite_id(suite_id)`, :159 and :236) and `suite_id` is not reassigned after :107 / :181.
//  H_KEYRING_FRAME (CODE READING, with C07 as the model-level proof of the predicate). The keyring is
//    called through `SharedKeyring`'s `on_encrypt().send()` and `on_decrypt().send()` (:165-171, :242-249;
//    `keyring: SharedKeyring`, :61), whose `send()` runs the transition check (keyring/fluent_builders.rs
//    :82 and :163). That check rejects a returned suite different from the one given
//    (materials_checks.rs :78-81, :128-131). `get_enc` and `dec_model` write this as one line. C07
//    proves it for the model of the check (`lemma_enc_rejects_changed_suite`,
//    `lemma_dec_rejects_changed_suite`, P3). If this hypothesis failed, an Ok result could carry a suite
//    other than the resolved one (`witness_encrypt_needs_keyring_frame`).
//  H_SEND_BODY (CODE READING). The CMM `send()` bodies are the ones at cmm/fluent_builders.rs :168-174
//    and :316-322: call the CMM with `?`, run the completeness check on the output, return the output.
//    Neither reads a policy.
//  H_NO_POLICY_IN_MATERIALS (CODE READING). `EncryptionMaterials` and `DecryptionMaterials` have no
//    commitment policy field and the completeness checks take the materials only
//    (materials_checks.rs :157-190). `grep -rli commitment_policy mpl/src` (it matches file content)
//    lists exactly four files: `cmm/types.rs`, `cmm/fluent_builders.rs`, `cmm/default_cmm.rs` and
//    `structures/mod.rs`. None is a materials file. So the completeness checks
//    cannot test a policy. `send()` has the request, which holds the policy, and could read it before
//    the call. Its body does not (H_SEND_BODY).
//  H_ESDK_REGATE (CODE READING). The ESDK applies the same two predicates after the CMM returned
//    (esdk/src/materials.rs :202 and :130) and before the call (esdk/src/encrypt.rs :340,
//    esdk/src/decrypt.rs :413). `esdk_*_accept` models only the first of each pair.
//  H_ONLY_DEFAULT_CMM (CODE READING). The only `impl Cmm for` in `mpl/src` is `Builtin<DefaultCmm>`
//    (default_cmm.rs :80). `grep -rn "Cmm for" mpl esdk xtask prim` finds seven other implementors:
//    six in tests (mpl/tests/test_materials_checks.rs :78, and five in esdk/tests) and one shipped example
//    (esdk/examples/custom_cmm.rs :38, `SigningSuiteOnlyCmm`). `Cmm` is a public trait, so a downstream
//    crate can add one.
//
// =============================================================================
// 5. HOW THE PROOF IS BUILT, AND RELATION TO C05 AND C07
// =============================================================================
// The code side reads `c_key_commitment(code_row(s))`; the spec side reads `spec_row(s).key_commitment`
// and the id lists. R1 compares them for each suite (Z3 case split on the 11 variants); R2 and R3 then
// follow for each of the 3 policies. The gate theorems unfold `enc_resolve`, `get_enc` and
// `dec_model` and use R2 to R5.
// C05 (not edited, not imported): C05 proves the full table against the spec for all 14 fields. T09
//   copies the two tables and uses one column and the id. If C05's table were wrong in another column,
//   T09 would not notice. C05's `theorem_commitment_consistent` (commit KDF Some <==> format version 2
//   <==> suite data length 32) is not restated.
// C07 (not edited, not imported): C07 models `check_encryption_transition`, `check_decryption_transition`,
//   the two completeness checks and the `send()` bodies. T09 uses one of the transition rules (suite
//   unchanged) as H_KEYRING_FRAME, written as one line, and does not prove the predicate. C07 says
//   `SharedCmm::send()` "checks completeness only" and that the policy is T09; T09 states the model
//   fact behind that (R12) and does not re-prove the completeness check. ONE C07 DEFINITION IS COPIED:
//   `cmm_send` (code SECTION 6) is a retyped copy of C07's `cmm_send_enc` and `cmm_send_dec`, over
//   `Res` and an abstract `complete` flag. C07's shape theorems about it (`theorem_cmm_send_ok_implies_
//   complete` and the decrypt one) are not copied, and neither is `theorem_default_cmm_over_send`
//   (DefaultCmm over one keyring, about materials). What is new on the `send()` boundary is R11 (the
//   suite of a DefaultCmm result through `send()` is allowed), R12 and R13.
// T12 (merge of the reproduced context) and T10, T20, C04: not used. The merge is the step `merge_ok`.
//
// =============================================================================
// 6. FINDINGS AND OBSERVATIONS
// =============================================================================
//  F1 (finding, EXPECTED_FAIL, documented difference between code and spec text). Under
//    ESDK.FORBID_ENCRYPT_ALLOW_DECRYPT the code's default suite is 03 78
//    (ALG_AES_256_GCM_IV12_TAG16_HKDF_SHA384_ECDSA_P384); commitment-policy.md :83 says
//    ALG_AES_256_GCM_IV12_TAG16_NO_KDF (00 78). Concrete example: the code default signs with ECDSA P-384
//    and derives with HKDF-SHA384; the spec default has no signature and the identity KDF
//    (`lemma_forbid_default_differs_from_typed_spec`). The code comment (commitment_policy.rs :45-47) calls the
//    spec text out of date and names the Dafny `Defaults.dfy`; neither claim was checked here. The test
//    at mpl/tests/test_commitment_policy.rs :89 pins 03 78. The two Require policies agree with the spec.
//    No severity is assigned and no exploit is claimed: both suites are non-committing, both pass the
//    Forbid encrypt gate, and the allow-table is the same on both. The owner's decision is whether the
//    spec text or the code is changed.
//  O1 (observation). A request with no suite takes the policy default and is NOT run through the gate
//    (:95). R5 shows the default always passes, so the missing check does not change the result for
//    these three defaults. A fourth policy or a changed default would need R5 re-proved.
//  O2 (observation). The gate error and several other errors of both functions are `Kind::Validation`
//    (:99, :115, :186, :209, :217, :226). A caller that branches on the kind alone cannot tell a policy
//    rejection from a reserved-key error. The messages differ. The model's `Site` is a label of the
//    model, not a value in the code.
//  O3 (observation, the boundary). `SharedCmm::send()` runs the completeness check and reads no policy
//    (H_SEND_BODY; R12 is true by the definition of `cmm_send`). For the DefaultCmm the gate makes the
//    result policy-correct (R11). A custom CMM that returns a disallowed suite passes `send()`; a caller
//    of the ESDK has the suite refused by the ESDK re-check (R13, H_ESDK_REGATE); a caller of the MPL
//    alone gets no policy check from `send()`. The spec puts the obligation on the CMM:
//    commitment-policy.md :84-85, :92-93 and :100-101 say that Get Encryption Materials and Decrypt
//    Materials, which the file links to the CMM interface, MUST only support or MUST support the
//    stated suites. This is read as covering any CMM, not only the DefaultCmm (a reading, as in
//    A_ONLY_EXACT). (cmm-interface.md :116 is a different sentence: the materials SHOULD contain the
//    requested suite. It is not the source of this obligation.) On that reading a custom CMM that
//    returns a disallowed suite breaks a MUST on that CMM, and this is not recorded as a failing
//    obligation of T09.
//  O4 (observation). `esdk/tests/test_cmm_algorithm_suite_override.rs` has a custom CMM that returns a
//    suite other than the requested one; the ESDK accepts it when the policy allows it (the test's own
//    doc comment cites encrypt.md for "MAY be different"). The policy re-check (R13) is the check that
//    applies. Read, not run.
//  O5 (observation). The targets file and its YAML name the spec's Forbid default as `0x0014`. The spec
//    names ALG_AES_256_GCM_IV12_TAG16_NO_KDF, whose id is 00 78 in algorithm-suites.md. This file uses 00 78.
//
// =============================================================================
// 7. NOT CHANGED, NOT RECORDED HERE
// =============================================================================
// No score, rank, gap or quick-win is changed by this file. The status in docs, the dashboard and README
// is recorded in a later step. mpl/, prim/ and esdk/ are untouched.
// =============================================================================

use vstd::prelude::*;

verus! {

// ============================================================
// SECTION 1: The code table (copied from C05, model of algorithm_suite.rs)
// ============================================================

/// EsdkAlgorithmSuiteId, :69-92. Same variant names as the code.
pub enum Suite {
    AlgAes128GcmIv12Tag16NoKdf,
    AlgAes192GcmIv12Tag16NoKdf,
    AlgAes256GcmIv12Tag16NoKdf,
    AlgAes128GcmIv12Tag16HkdfSha256,
    AlgAes192GcmIv12Tag16HkdfSha256,
    AlgAes256GcmIv12Tag16HkdfSha256,
    AlgAes128GcmIv12Tag16HkdfSha256EcdsaP256,
    AlgAes192GcmIv12Tag16HkdfSha384EcdsaP384,
    AlgAes256GcmIv12Tag16HkdfSha384EcdsaP384,
    AlgAes256GcmHkdfSha512CommitKey,
    AlgAes256GcmHkdfSha512CommitKeyEcdsaP384,
}

pub enum CEnc { Aes }
pub enum CMode { Gcm }
/// KeyDerivationAlgorithm, algorithm_suite.rs.
pub enum CKdf { IdentityKdf, HkdfSha256, HkdfSha384, HkdfSha512 }
/// AsymmetricSignatureAlgorithm.
pub enum CAsym { EcdsaP256, EcdsaP384 }
/// SymmetricSignatureAlgorithm.
pub enum CSym { HmacSha384 }

/// AlgorithmSuite, :344-357 (the fields C05 is about).
pub struct CRow {
    pub id0: u8,
    pub id1: u8,
    pub enc: CEnc,
    pub mode: CMode,
    pub key_len: usize,
    pub iv_len: usize,
    pub tag_len: usize,
    pub enc_kdf: CKdf,
    pub commit_kdf: Option<CKdf>,
    pub asym: Option<CAsym>,
    pub sym: Option<CSym>,
    pub fmt: u8,
    pub data_len: usize,
}

/// A_CODE_COPY: EsdkAlgorithmSuiteId::specification, :144-305, one arm per variant.
pub open spec fn code_row(s: Suite) -> CRow {
    match s {
        Suite::AlgAes128GcmIv12Tag16NoKdf => CRow {
            id0: 0x00, id1: 0x14, enc: CEnc::Aes, mode: CMode::Gcm,
            key_len: 16, iv_len: 12, tag_len: 16,
            enc_kdf: CKdf::IdentityKdf, commit_kdf: None,
            asym: None, sym: None, fmt: 0x01, data_len: 0,
        },
        Suite::AlgAes192GcmIv12Tag16NoKdf => CRow {
            id0: 0x00, id1: 0x46, enc: CEnc::Aes, mode: CMode::Gcm,
            key_len: 24, iv_len: 12, tag_len: 16,
            enc_kdf: CKdf::IdentityKdf, commit_kdf: None,
            asym: None, sym: None, fmt: 0x01, data_len: 0,
        },
        Suite::AlgAes256GcmIv12Tag16NoKdf => CRow {
            id0: 0x00, id1: 0x78, enc: CEnc::Aes, mode: CMode::Gcm,
            key_len: 32, iv_len: 12, tag_len: 16,
            enc_kdf: CKdf::IdentityKdf, commit_kdf: None,
            asym: None, sym: None, fmt: 0x01, data_len: 0,
        },
        Suite::AlgAes128GcmIv12Tag16HkdfSha256 => CRow {
            id0: 0x01, id1: 0x14, enc: CEnc::Aes, mode: CMode::Gcm,
            key_len: 16, iv_len: 12, tag_len: 16,
            enc_kdf: CKdf::HkdfSha256, commit_kdf: None,
            asym: None, sym: None, fmt: 0x01, data_len: 0,
        },
        Suite::AlgAes192GcmIv12Tag16HkdfSha256 => CRow {
            id0: 0x01, id1: 0x46, enc: CEnc::Aes, mode: CMode::Gcm,
            key_len: 24, iv_len: 12, tag_len: 16,
            enc_kdf: CKdf::HkdfSha256, commit_kdf: None,
            asym: None, sym: None, fmt: 0x01, data_len: 0,
        },
        Suite::AlgAes256GcmIv12Tag16HkdfSha256 => CRow {
            id0: 0x01, id1: 0x78, enc: CEnc::Aes, mode: CMode::Gcm,
            key_len: 32, iv_len: 12, tag_len: 16,
            enc_kdf: CKdf::HkdfSha256, commit_kdf: None,
            asym: None, sym: None, fmt: 0x01, data_len: 0,
        },
        Suite::AlgAes128GcmIv12Tag16HkdfSha256EcdsaP256 => CRow {
            id0: 0x02, id1: 0x14, enc: CEnc::Aes, mode: CMode::Gcm,
            key_len: 16, iv_len: 12, tag_len: 16,
            enc_kdf: CKdf::HkdfSha256, commit_kdf: None,
            asym: Some(CAsym::EcdsaP256), sym: None, fmt: 0x01, data_len: 0,
        },
        Suite::AlgAes192GcmIv12Tag16HkdfSha384EcdsaP384 => CRow {
            id0: 0x03, id1: 0x46, enc: CEnc::Aes, mode: CMode::Gcm,
            key_len: 24, iv_len: 12, tag_len: 16,
            enc_kdf: CKdf::HkdfSha384, commit_kdf: None,
            asym: Some(CAsym::EcdsaP384), sym: None, fmt: 0x01, data_len: 0,
        },
        Suite::AlgAes256GcmIv12Tag16HkdfSha384EcdsaP384 => CRow {
            id0: 0x03, id1: 0x78, enc: CEnc::Aes, mode: CMode::Gcm,
            key_len: 32, iv_len: 12, tag_len: 16,
            enc_kdf: CKdf::HkdfSha384, commit_kdf: None,
            asym: Some(CAsym::EcdsaP384), sym: None, fmt: 0x01, data_len: 0,
        },
        Suite::AlgAes256GcmHkdfSha512CommitKey => CRow {
            id0: 0x04, id1: 0x78, enc: CEnc::Aes, mode: CMode::Gcm,
            key_len: 32, iv_len: 12, tag_len: 16,
            enc_kdf: CKdf::HkdfSha512, commit_kdf: Some(CKdf::HkdfSha512),
            asym: None, sym: None, fmt: 0x02, data_len: 32,
        },
        Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384 => CRow {
            id0: 0x05, id1: 0x78, enc: CEnc::Aes, mode: CMode::Gcm,
            key_len: 32, iv_len: 12, tag_len: 16,
            enc_kdf: CKdf::HkdfSha512, commit_kdf: Some(CKdf::HkdfSha512),
            asym: Some(CAsym::EcdsaP384), sym: None, fmt: 0x02, data_len: 32,
        },
    }
}

/// has_asymmetric_signing, :318-324.
pub open spec fn c_has_asym(c: CRow) -> bool { c.asym is Some }

/// has_symmetric_signing, :329-331.
pub open spec fn c_has_sym(c: CRow) -> bool { c.sym is Some }

/// AlgorithmSuite::key_commitment, :410-412.
pub open spec fn c_key_commitment(c: CRow) -> bool { c.commit_kdf is Some }
/// id_bytes, :312: the two id bytes of a suite.
pub open spec fn id_of(s: Suite) -> (u8, u8) {
    (code_row(s).id0, code_row(s).id1)
}

// ============================================================
// SECTION 2: The spec table (copied from C05, model of algorithm-suites.md)
// ============================================================

pub enum SEnc { Aes }
pub enum SMode { Gcm }
pub enum SHash { Sha256, Sha384, Sha512 }
/// Spec column "Algorithm" with "Hash Function".
pub enum SKdf { Identity, Hkdf(SHash) }
/// Spec "Asymmetric Signature Algorithm" column.
pub enum SSig { EcdsaP256Sha256, EcdsaP384Sha384 }

/// "Algorithm Suites Commit Key Derivation Settings": the commit KDF is HKDF.
pub struct SCommit {
    pub in_bits: int,
    pub out_bits: int,
    pub hash: SHash,
}

/// One ESDK row, gathered from the five spec tables, in the spec's units.
pub struct SRow {
    pub id: int,                 // "Algorithm Suite ID (hex)", read as one integer
    pub enc: SEnc,
    pub mode: SMode,
    pub key_bits: int,           // "Encryption Key Length (bits)"
    pub iv_bytes: int,           // "IV Length (bytes)"
    pub tag_bytes: int,          // "Authentication Tag Length (bytes)"
    pub kdf_in_bits: int,        // "Key Derivation Input Length (bits)"
    pub kdf: SKdf,               // "Algorithm" and "Hash Function"
    pub key_commitment: bool,    // "Key Commitment"
    pub commit: Option<SCommit>, // commit key derivation table; None for N/A rows
    pub asym: Option<SSig>,      // "Not applicable" is None
    pub sym_hmac_sha384: bool,   // "Symmetric Signature Algorithm" is HMAC with SHA-384
    pub fmt_major: int,          // "Message Format Version", 1.0 or 2.0
    pub data_len: Option<int>,   // "Algorithm Suite Data Length (bytes)", N/A is None
}

/// A_SPEC_COPY: the 11 ESDK rows of the five spec tables.
pub open spec fn spec_row(s: Suite) -> SRow {
    match s {
        Suite::AlgAes128GcmIv12Tag16NoKdf => SRow {
            id: 0x0014, enc: SEnc::Aes, mode: SMode::Gcm, key_bits: 128, iv_bytes: 12, tag_bytes: 16,
            kdf_in_bits: 128, kdf: SKdf::Identity, key_commitment: false, commit: None,
            asym: None, sym_hmac_sha384: false, fmt_major: 1, data_len: None,
        },
        Suite::AlgAes192GcmIv12Tag16NoKdf => SRow {
            id: 0x0046, enc: SEnc::Aes, mode: SMode::Gcm, key_bits: 192, iv_bytes: 12, tag_bytes: 16,
            kdf_in_bits: 192, kdf: SKdf::Identity, key_commitment: false, commit: None,
            asym: None, sym_hmac_sha384: false, fmt_major: 1, data_len: None,
        },
        Suite::AlgAes256GcmIv12Tag16NoKdf => SRow {
            id: 0x0078, enc: SEnc::Aes, mode: SMode::Gcm, key_bits: 256, iv_bytes: 12, tag_bytes: 16,
            kdf_in_bits: 256, kdf: SKdf::Identity, key_commitment: false, commit: None,
            asym: None, sym_hmac_sha384: false, fmt_major: 1, data_len: None,
        },
        Suite::AlgAes128GcmIv12Tag16HkdfSha256 => SRow {
            id: 0x0114, enc: SEnc::Aes, mode: SMode::Gcm, key_bits: 128, iv_bytes: 12, tag_bytes: 16,
            kdf_in_bits: 128, kdf: SKdf::Hkdf(SHash::Sha256), key_commitment: false, commit: None,
            asym: None, sym_hmac_sha384: false, fmt_major: 1, data_len: None,
        },
        Suite::AlgAes192GcmIv12Tag16HkdfSha256 => SRow {
            id: 0x0146, enc: SEnc::Aes, mode: SMode::Gcm, key_bits: 192, iv_bytes: 12, tag_bytes: 16,
            kdf_in_bits: 192, kdf: SKdf::Hkdf(SHash::Sha256), key_commitment: false, commit: None,
            asym: None, sym_hmac_sha384: false, fmt_major: 1, data_len: None,
        },
        Suite::AlgAes256GcmIv12Tag16HkdfSha256 => SRow {
            id: 0x0178, enc: SEnc::Aes, mode: SMode::Gcm, key_bits: 256, iv_bytes: 12, tag_bytes: 16,
            kdf_in_bits: 256, kdf: SKdf::Hkdf(SHash::Sha256), key_commitment: false, commit: None,
            asym: None, sym_hmac_sha384: false, fmt_major: 1, data_len: None,
        },
        Suite::AlgAes128GcmIv12Tag16HkdfSha256EcdsaP256 => SRow {
            id: 0x0214, enc: SEnc::Aes, mode: SMode::Gcm, key_bits: 128, iv_bytes: 12, tag_bytes: 16,
            kdf_in_bits: 128, kdf: SKdf::Hkdf(SHash::Sha256), key_commitment: false, commit: None,
            asym: Some(SSig::EcdsaP256Sha256), sym_hmac_sha384: false, fmt_major: 1, data_len: None,
        },
        Suite::AlgAes192GcmIv12Tag16HkdfSha384EcdsaP384 => SRow {
            id: 0x0346, enc: SEnc::Aes, mode: SMode::Gcm, key_bits: 192, iv_bytes: 12, tag_bytes: 16,
            kdf_in_bits: 192, kdf: SKdf::Hkdf(SHash::Sha384), key_commitment: false, commit: None,
            asym: Some(SSig::EcdsaP384Sha384), sym_hmac_sha384: false, fmt_major: 1, data_len: None,
        },
        Suite::AlgAes256GcmIv12Tag16HkdfSha384EcdsaP384 => SRow {
            id: 0x0378, enc: SEnc::Aes, mode: SMode::Gcm, key_bits: 256, iv_bytes: 12, tag_bytes: 16,
            kdf_in_bits: 256, kdf: SKdf::Hkdf(SHash::Sha384), key_commitment: false, commit: None,
            asym: Some(SSig::EcdsaP384Sha384), sym_hmac_sha384: false, fmt_major: 1, data_len: None,
        },
        Suite::AlgAes256GcmHkdfSha512CommitKey => SRow {
            id: 0x0478, enc: SEnc::Aes, mode: SMode::Gcm, key_bits: 256, iv_bytes: 12, tag_bytes: 16,
            kdf_in_bits: 256, kdf: SKdf::Hkdf(SHash::Sha512), key_commitment: true,
            commit: Some(SCommit { in_bits: 256, out_bits: 256, hash: SHash::Sha512 }),
            asym: None, sym_hmac_sha384: false, fmt_major: 2, data_len: Some(32),
        },
        Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384 => SRow {
            id: 0x0578, enc: SEnc::Aes, mode: SMode::Gcm, key_bits: 256, iv_bytes: 12, tag_bytes: 16,
            kdf_in_bits: 256, kdf: SKdf::Hkdf(SHash::Sha512), key_commitment: true,
            commit: Some(SCommit { in_bits: 256, out_bits: 256, hash: SHash::Sha512 }),
            asym: Some(SSig::EcdsaP384Sha384), sym_hmac_sha384: false, fmt_major: 2, data_len: Some(32),
        },
    }
}


// ============================================================
// SECTION 3: The commitment policy model (commitment_policy.rs, code side)
// ============================================================

/// EsdkCommitmentPolicy, commitment_policy.rs :28-41. `CommitmentPolicy` has the one variant
/// `Esdk(..)` (:16-20), so the model uses the inner enum (H_ONE_FORMAT).
pub enum Policy {
    ForbidEncryptAllowDecrypt,
    RequireEncryptAllowDecrypt,
    RequireEncryptRequireDecrypt,
}

/// `id.specification().key_commitment()` as called in :65 and :83, through the copied C05 table.
pub open spec fn c_committing(s: Suite) -> bool { c_key_commitment(code_row(s)) }

/// The id of a suite as one integer (`id0 * 256 + id1`), for comparing with spec ids.
pub open spec fn code_id(s: Suite) -> int {
    (code_row(s).id0 as int) * 256 + (code_row(s).id1 as int)
}

/// CommitmentPolicy::default_algorithm_suite_id, :43-58. Forbid: 03 78 (arm :48-50, comment :45-47; the
/// documented deviation, finding F1). Both Require policies: 05 78 (arms :51-56).
pub open spec fn c_default_suite(p: Policy) -> Suite {
    match p {
        Policy::ForbidEncryptAllowDecrypt => Suite::AlgAes256GcmIv12Tag16HkdfSha384EcdsaP384,
        Policy::RequireEncryptAllowDecrypt => Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384,
        Policy::RequireEncryptRequireDecrypt => Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384,
    }
}

/// CommitmentPolicy::allows_for_encrypt, :62-73.
pub open spec fn c_allows_encrypt(p: Policy, s: Suite) -> bool {
    let committing = c_committing(s);
    match p {
        Policy::ForbidEncryptAllowDecrypt => !committing,
        Policy::RequireEncryptAllowDecrypt => committing,
        Policy::RequireEncryptRequireDecrypt => committing,
    }
}

/// CommitmentPolicy::allows_for_decrypt, :77-87.
pub open spec fn c_allows_decrypt(p: Policy, s: Suite) -> bool {
    match p {
        Policy::ForbidEncryptAllowDecrypt => true,
        Policy::RequireEncryptAllowDecrypt => true,
        Policy::RequireEncryptRequireDecrypt => c_committing(s),
    }
}

// ============================================================
// SECTION 4: The spec model (commitment-policy.md, spec side)
// ============================================================
// Written from the three policy sections of commitment-policy.md (lines 79-101 of the file). The
// differences from the code side are on purpose: the spec side reads the "Key Commitment" column
// of the copied SPEC table (`spec_row`), not the code table, and states "MUST only support ...
// value of False/True" as an equality with a required value (A_ONLY_EXACT, header section 4).

/// The spec "Key Commitment" column of the copied spec table.
pub open spec fn spec_committing(s: Suite) -> bool { spec_row(s).key_commitment }

/// "Get Encryption Materials MUST only support algorithm suites that have a Key Commitment value
/// of False" (ESDK.FORBID_ENCRYPT_ALLOW_DECRYPT) or "of True" (both REQUIRE_ENCRYPT_* policies).
pub open spec fn spec_encrypt_required(p: Policy) -> bool {
    match p {
        Policy::ForbidEncryptAllowDecrypt => false,
        Policy::RequireEncryptAllowDecrypt => true,
        Policy::RequireEncryptRequireDecrypt => true,
    }
}

pub open spec fn spec_encrypt_supported(p: Policy, s: Suite) -> bool {
    spec_committing(s) == spec_encrypt_required(p)
}

/// "Decrypt Materials MUST support all algorithm suites" (the first two policies) and "MUST only
/// support algorithm suites that have a Key Commitment value of True" (REQUIRE_ENCRYPT_REQUIRE_DECRYPT).
pub open spec fn spec_decrypt_supported(p: Policy, s: Suite) -> bool {
    match p {
        Policy::ForbidEncryptAllowDecrypt => true,
        Policy::RequireEncryptAllowDecrypt => true,
        Policy::RequireEncryptRequireDecrypt => spec_committing(s) == true,
    }
}

/// "ESDK.ALG_AES_256_GCM_IV12_TAG16_NO_KDF MUST be the default algorithm suite" (Forbid, line 83)
/// and "05 78 MUST be the default algorithm suite" (the two Require policies, lines 91 and 99).
/// The first is named by the spec; the row of that name is `AlgAes256GcmIv12Tag16NoKdf` (A_NAME_MAP).
pub open spec fn spec_default_suite(p: Policy) -> Suite {
    match p {
        Policy::ForbidEncryptAllowDecrypt => Suite::AlgAes256GcmIv12Tag16NoKdf,
        Policy::RequireEncryptAllowDecrypt => Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384,
        Policy::RequireEncryptRequireDecrypt => Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384,
    }
}

// Explicit id lists, typed a third time, for reading and for the exact-set theorems. They are read
// off the "Key Commitment" column of algorithm-suites.md: True for 04 78 and 05 78, False for the
// nine others (A_ID_LISTS).

/// The nine suites with Key Commitment False.
pub open spec fn id_non_committing(id: int) -> bool {
    ||| id == 0x0014 ||| id == 0x0046 ||| id == 0x0078
    ||| id == 0x0114 ||| id == 0x0146 ||| id == 0x0178
    ||| id == 0x0214 ||| id == 0x0346 ||| id == 0x0378
}

/// The two suites with Key Commitment True.
pub open spec fn id_committing(id: int) -> bool {
    id == 0x0478 || id == 0x0578
}

/// The suites each policy lets `get_encryption_materials` use, by id.
pub open spec fn enc_id_list(p: Policy, id: int) -> bool {
    match p {
        Policy::ForbidEncryptAllowDecrypt => id_non_committing(id),
        Policy::RequireEncryptAllowDecrypt => id_committing(id),
        Policy::RequireEncryptRequireDecrypt => id_committing(id),
    }
}

/// The suites each policy lets `decrypt_materials` accept, by id.
pub open spec fn dec_id_list(p: Policy, id: int) -> bool {
    match p {
        Policy::ForbidEncryptAllowDecrypt => id_non_committing(id) || id_committing(id),
        Policy::RequireEncryptAllowDecrypt => id_non_committing(id) || id_committing(id),
        Policy::RequireEncryptRequireDecrypt => id_committing(id),
    }
}

// ============================================================
// SECTION 5: Theorems on the tables (R1 to R5)
// ============================================================

/// R1. The key commitment flag of the code table equals the Key Commitment column of the spec table,
/// for all 11 suites, and both equal the id list (True exactly for 04 78 and 05 78). The two tables
/// also give the same id for each suite. This is the consistency check of two hand-typed tables,
/// reduced to the one column the gates read. It is not C05's full row comparison.
proof fn theorem_commitment_flag_agrees(s: Suite)
    ensures
        c_committing(s) == spec_committing(s),
        c_committing(s) <==> id_committing(code_id(s)),
        spec_committing(s) <==> id_committing(spec_row(s).id),
        !c_committing(s) <==> id_non_committing(code_id(s)),
        code_id(s) == spec_row(s).id,
{
}

/// R2. The encrypt-side allow-table of the MODEL of the code (`c_allows_encrypt`) equals the typed
/// spec statement (`spec_encrypt_supported`), for all 3 policies and all 11 suites. Both are hand-typed
/// (A_CODE_COPY, A_SPEC_COPY, H_MODEL_MATCH). This does not say the shipped code or the spec file has
/// this property.
proof fn theorem_encrypt_table_agrees_with_typed_spec(p: Policy, s: Suite)
    ensures
        c_allows_encrypt(p, s) == spec_encrypt_supported(p, s),
{
    theorem_commitment_flag_agrees(s);
}

/// R3. The decrypt-side allow-table of the MODEL of the code (`c_allows_decrypt`) equals the typed
/// spec statement (`spec_decrypt_supported`), for all 3 policies and all 11 suites. Same caveat as R2.
proof fn theorem_decrypt_table_agrees_with_typed_spec(p: Policy, s: Suite)
    ensures
        c_allows_decrypt(p, s) == spec_decrypt_supported(p, s),
{
    theorem_commitment_flag_agrees(s);
}

/// R4. Which suites are allowed and which are rejected, by id. Encrypt: Forbid takes exactly the
/// nine non-committing ids and rejects 04 78 and 05 78; both Require policies take exactly 04 78
/// and 05 78 and reject the nine others. Decrypt: Forbid and Require-Allow take all 11; Require-Require
/// takes exactly 04 78 and 05 78 and rejects the nine others.
proof fn theorem_allowed_sets_by_id(p: Policy, s: Suite)
    ensures
        c_allows_encrypt(p, s) <==> enc_id_list(p, code_id(s)),
        c_allows_decrypt(p, s) <==> dec_id_list(p, code_id(s)),
        // the 11 ids are exactly the union of the two lists
        id_non_committing(code_id(s)) || id_committing(code_id(s)),
        !(id_non_committing(code_id(s)) && id_committing(code_id(s))),
{
    theorem_commitment_flag_agrees(s);
}

/// R4b. The three policies differ pairwise on the encrypt table. Forbid and each Require policy
/// disagree on every suite. The two Require policies agree on encrypt and differ only on decrypt.
proof fn theorem_policies_differ(s: Suite)
    ensures
        c_allows_encrypt(Policy::ForbidEncryptAllowDecrypt, s) != c_allows_encrypt(Policy::RequireEncryptAllowDecrypt, s),
        c_allows_encrypt(Policy::RequireEncryptAllowDecrypt, s) == c_allows_encrypt(Policy::RequireEncryptRequireDecrypt, s),
        // exactly one of the two encrypt tables (Forbid, Require) lets a given suite through
        c_allows_encrypt(Policy::ForbidEncryptAllowDecrypt, s) <==> !c_allows_encrypt(Policy::RequireEncryptAllowDecrypt, s),
        // the strictest decrypt policy is inside the others
        c_allows_decrypt(Policy::RequireEncryptRequireDecrypt, s) ==> c_allows_decrypt(Policy::RequireEncryptAllowDecrypt, s),
        c_allows_decrypt(Policy::RequireEncryptAllowDecrypt, s) == c_allows_decrypt(Policy::ForbidEncryptAllowDecrypt, s),
{
}

/// R5. The default suite of each policy passes that policy's encrypt gate and decrypt gate. The code
/// in `get_encryption_materials` does not run the gate on the default (:94-95), so this is the lemma
/// that makes the missing check harmless. Holds for the code defaults (Forbid 03 78) and for the spec
/// defaults (Forbid 00 78) alike. Spec side: the spec defaults satisfy the spec gate.
proof fn theorem_defaults_pass_the_gates(p: Policy)
    ensures
        c_allows_encrypt(p, c_default_suite(p)),
        c_allows_decrypt(p, c_default_suite(p)),
        spec_encrypt_supported(p, spec_default_suite(p)),
        spec_decrypt_supported(p, spec_default_suite(p)),
        // Forbid default is non-committing, both Require defaults are committing
        c_committing(c_default_suite(p)) == spec_encrypt_required(p),
{
}

/// R5b. The ids of the two spec defaults, typed from the spec text (00 78 for the NO_KDF 256 row,
/// 05 78) against the spec table.
proof fn lemma_typed_spec_default_ids()
    ensures
        spec_row(spec_default_suite(Policy::ForbidEncryptAllowDecrypt)).id == 0x0078,
        spec_row(spec_default_suite(Policy::RequireEncryptAllowDecrypt)).id == 0x0578,
        spec_row(spec_default_suite(Policy::RequireEncryptRequireDecrypt)).id == 0x0578,
{
}

/// R5c. The two Require defaults of the code are the spec default (05 78). Compared as suites and
/// as ids.
proof fn theorem_require_defaults_agree_with_typed_spec(p: Policy)
    requires
        p != Policy::ForbidEncryptAllowDecrypt,
    ensures
        c_default_suite(p) == spec_default_suite(p),
        code_id(c_default_suite(p)) == 0x0578,
        code_id(c_default_suite(p)) == spec_row(spec_default_suite(p)).id,
{
}

// ============================================================
// SECTION 6: The two gates of DefaultCmm (default_cmm.rs) and the send() boundary
// ============================================================
// The model keeps the gate and the order of the steps, and abstracts every other step into a boolean
// input that the theorems quantify over (so the results hold for every value of it). The steps
// that are NOT modeled: the reserved-key check, ECDSA key generation, the merge of the reproduced
// context, the verification key, the builders, and what the keyring does (all in `later_ok`,
// `merge_ok`, `vk_ok`, `build_ok`, `kr_ok`). The keyring frame (the suite a keyring returns is the
// suite it was given) is one rule of C07's transition check; here it is the line `kr_suite != ...`
// (H_KEYRING_FRAME). It restates one of C07's rules and does not re-prove the predicate.

/// Where an error was raised, in the model. In the code the gate error and the later errors are both
/// `Kind::Validation` (gate :99, reserved key :115; decrypt gate :186, checks :209, :217, :226), so the kind does not tell them apart; the
/// message text and the line do. The site is a model label, not a code value. `EsdkGate` is the
/// ESDK's own re-check after the CMM returned (H_ESDK_REGATE).
pub enum Site { Gate, Later, EsdkGate }

/// A suite on success, or the site of the error.
pub enum Res { Ok(Suite), Err(Site) }

/// default_cmm.rs :94-107: resolve the suite for the request. No requested suite: the policy default,
/// with no gate. A requested suite: the encrypt gate, error on a disallowed suite.
pub open spec fn enc_resolve(p: Policy, req: Option<Suite>) -> Res {
    match req {
        None => Res::Ok(c_default_suite(p)),
        Some(id) => if !c_allows_encrypt(p, id) { Res::Err(Site::Gate) } else { Res::Ok(id) },
    }
}

/// `get_encryption_materials`, default_cmm.rs :85-175, by the order of its steps:
///   1. :94-107 `enc_resolve` (gate);  2. :113-163 the other steps, abstracted as `later_ok`;
///   3. :165-171 the keyring's `on_encrypt().send().await?`. It can fail for its own reasons (`kr_ok`
///      false, any cause) and its transition check keeps the suite (materials_checks.rs :78-81),
///      modeled as `kr_suite != suite_id` giving an error.
/// `kr_ok` and `kr_suite` stand for what the keyring does: whether it succeeded, and the suite of the
/// materials it returned, any value (A_ABSTRACT_STEPS). Same shape as `DecIn` on the decrypt side,
/// except that the model has no `keyring_called` flag on this side (the keyring is the last step).
pub open spec fn get_enc(p: Policy, req: Option<Suite>, later_ok: bool, kr_ok: bool, kr_suite: Suite) -> Res {
    match enc_resolve(p, req) {
        Res::Err(e) => Res::Err(e),
        Res::Ok(suite_id) => {
            if !later_ok { Res::Err(Site::Later) }
            else if !kr_ok || kr_suite != suite_id { Res::Err(Site::Later) }
            else { Res::Ok(kr_suite) }
        }
    }
}

/// The other steps of `decrypt_materials` (:177-253), abstracted: the context merge (:198-201),
/// the verification key and reserved-key checks (:206-231), the materials builder (:235-240) and the
/// keyring (:242-249). `kr_suite` is the suite of the materials the keyring returned.
pub struct DecIn {
    pub merge_ok: bool,
    pub vk_ok: bool,
    pub build_ok: bool,
    pub kr_ok: bool,
    pub kr_suite: Suite,
}

/// The result and whether the keyring was called.
pub struct DecOut {
    pub res: Res,
    pub keyring_called: bool,
}

/// `decrypt_materials`, default_cmm.rs :177-253, by the order of its steps: the policy gate first
/// (:184-191), then the merge, the verification key and the builder, then the keyring.
pub open spec fn dec_model(p: Policy, s: Suite, d: DecIn) -> DecOut {
    if !c_allows_decrypt(p, s) {
        DecOut { res: Res::Err(Site::Gate), keyring_called: false }
    } else if !d.merge_ok || !d.vk_ok || !d.build_ok {
        DecOut { res: Res::Err(Site::Later), keyring_called: false }
    } else if !d.kr_ok || d.kr_suite != s {
        DecOut { res: Res::Err(Site::Later), keyring_called: true }
    } else {
        DecOut { res: Res::Ok(s), keyring_called: true }
    }
}

/// R6 (encrypt gate, exact). `get_encryption_materials` fails at the gate exactly when the request
/// names a suite the policy does not allow for encryption. For every value of the other steps.
proof fn theorem_enc_gate_exact(p: Policy, req: Option<Suite>, later_ok: bool, kr_ok: bool, kr_suite: Suite)
    ensures
        (get_enc(p, req, later_ok, kr_ok, kr_suite) == Res::Err(Site::Gate))
            <==> (req is Some && !c_allows_encrypt(p, req->Some_0)),
        // no requested suite: the gate cannot fire
        req is None ==> get_enc(p, req, later_ok, kr_ok, kr_suite) != Res::Err(Site::Gate),
{
}

/// R7 (encrypt success). Ok only with a suite the policy allows for encryption; the returned suite
/// is the requested one, or the policy default if none was requested; and Ok needs every other step
/// to succeed and the keyring to return that same suite. This is the YAML postcondition
/// `get_encryption_materials returns Ok only with an encrypt-allowed suite` and the spec sentences
/// "the encryption materials returned MUST contain the same algorithm suite" (default-cmm.md) and
/// "MUST add the default algorithm suite ... as the algorithm suite in the encryption materials returned".
proof fn theorem_enc_success(p: Policy, req: Option<Suite>, later_ok: bool, kr_ok: bool, kr_suite: Suite)
    requires
        get_enc(p, req, later_ok, kr_ok, kr_suite) is Ok,
    ensures
        ({
            let o = get_enc(p, req, later_ok, kr_ok, kr_suite)->Ok_0;
            &&& c_allows_encrypt(p, o)
            &&& spec_encrypt_supported(p, o)
            &&& (req is Some ==> o == req->Some_0)
            &&& (req is None ==> o == c_default_suite(p))
            &&& later_ok
            &&& kr_ok
            &&& kr_suite == o
        }),
{
    theorem_defaults_pass_the_gates(p);
    if req is Some {
        theorem_encrypt_table_agrees_with_typed_spec(p, req->Some_0);
    } else {
        theorem_encrypt_table_agrees_with_typed_spec(p, c_default_suite(p));
    }
}

/// R7b (encrypt, converse). When the gate passes, the other steps succeed, the keyring succeeds and
/// the keyring keeps the suite, the call returns Ok with the resolved suite. In the model, the only
/// reasons for an error after a passing gate are the abstracted inputs `later_ok`, `kr_ok` and a
/// changed suite (A_ABSTRACT_STEPS). What those inputs stand for in the code is not modeled.
proof fn theorem_enc_ok_when_all_pass(p: Policy, req: Option<Suite>, later_ok: bool, kr_ok: bool, kr_suite: Suite)
    requires
        later_ok,
        kr_ok,
        enc_resolve(p, req) is Ok,
        kr_suite == enc_resolve(p, req)->Ok_0,
    ensures
        get_enc(p, req, later_ok, kr_ok, kr_suite) == Res::Ok(kr_suite),
{
}

/// R8 (decrypt gate, exact). `decrypt_materials` fails at the gate exactly when the suite is not
/// allowed for decryption, whatever the other steps would do. Under the two Allow-decrypt policies the
/// gate never fires; under Require-Require it fires exactly on the nine non-committing suites.
proof fn theorem_dec_gate_exact(p: Policy, s: Suite, d: DecIn)
    ensures
        (dec_model(p, s, d).res == Res::Err(Site::Gate)) <==> !c_allows_decrypt(p, s),
        p != Policy::RequireEncryptRequireDecrypt ==> dec_model(p, s, d).res != Res::Err(Site::Gate),
        p == Policy::RequireEncryptRequireDecrypt ==>
            ((dec_model(p, s, d).res == Res::Err(Site::Gate)) <==> id_non_committing(code_id(s))),
{
    theorem_commitment_flag_agrees(s);
}

/// R9 (decrypt, the gate comes before the keyring and everything else). A suite the policy does not
/// allow gives the gate error and the keyring is never called, for every value of the other steps
/// (spec: "The request MUST fail if the algorithm suite on the request is not supported by the
/// commitment policy"). The keyring is called only after the gate passed and after the merge, the
/// verification key and the builder succeeded (it is the last step, :242-249), and it is called
/// whenever they all passed, including when the keyring then fails or changes the suite.
proof fn theorem_dec_gate_before_keyring(p: Policy, s: Suite, d: DecIn)
    ensures
        !c_allows_decrypt(p, s) ==> dec_model(p, s, d) == (DecOut { res: Res::Err(Site::Gate), keyring_called: false }),
        dec_model(p, s, d).keyring_called ==> c_allows_decrypt(p, s),
        dec_model(p, s, d).keyring_called ==> (d.merge_ok && d.vk_ok && d.build_ok),
        // the converse: when the gate and the three steps before the keyring pass, the keyring is
        // called, whether it then succeeds, fails or changes the suite
        (c_allows_decrypt(p, s) && d.merge_ok && d.vk_ok && d.build_ok) ==> dec_model(p, s, d).keyring_called,
{
}

/// R10 (decrypt success). Ok only for an allowed suite; the returned suite is the request's suite;
/// the keyring was called; every other step succeeded and the keyring kept the suite.
proof fn theorem_dec_success(p: Policy, s: Suite, d: DecIn)
    requires
        dec_model(p, s, d).res is Ok,
    ensures
        dec_model(p, s, d).res->Ok_0 == s,
        c_allows_decrypt(p, s),
        spec_decrypt_supported(p, s),
        dec_model(p, s, d).keyring_called,
        d.merge_ok && d.vk_ok && d.build_ok && d.kr_ok,
        d.kr_suite == s,
{
    theorem_decrypt_table_agrees_with_typed_spec(p, s);
}

/// R10b (decrypt, converse). Allowed suite, every other step succeeds, keyring keeps the suite:
/// Ok with the request's suite.
proof fn theorem_dec_ok_when_all_pass(p: Policy, s: Suite, d: DecIn)
    requires
        c_allows_decrypt(p, s),
        d.merge_ok && d.vk_ok && d.build_ok && d.kr_ok,
        d.kr_suite == s,
    ensures
        dec_model(p, s, d) == (DecOut { res: Res::Ok(s), keyring_called: true }),
{
}

// ------------------------------------------------------------
// The SharedCmm::send() boundary (T09 text in the targets file; C07 header, P-table, T09 rows)
// ------------------------------------------------------------
// `SharedCmm::get_encryption_materials().send()` and `decrypt_materials().send()` call the CMM and
// then run `check_encryption_materials_complete` / `check_decryption_materials_complete` on the
// OUTPUT alone (cmm/fluent_builders.rs :168-174, :316-322). Those two checks take only the materials
// (materials_checks.rs :157-190) and the materials hold no commitment policy, so the checks cannot
// test one. `send()` has the request, which holds the policy, and could read it before the call.
// Its body does not (H_SEND_BODY). C07 proves the transition checks (keyring side) and what the two
// completeness checks are; it does not prove anything about the policy. T09 owns the policy gate
// and states here what the model of `send()` does: it has no policy input.

/// COPY OF C07's model (`cmm_send_enc`, `cmm_send_dec`), retyped over `Res`; not new in T09.
/// `send()` of a CMM call, by the order of its steps: the CMM's result, then the completeness check
/// on the output. `complete` is the verdict of the completeness check on the output (abstract: C07
/// models the check itself, A_COMPLETE_ABSTRACT). The policy is NOT an input of this function.
pub open spec fn cmm_send(r: Res, complete: bool) -> Res {
    match r {
        Res::Err(e) => Res::Err(e),
        Res::Ok(su) => if complete { Res::Ok(su) } else { Res::Err(Site::Later) },
    }
}

/// R11 (model of the DefaultCmm through the model of send, NEW: the policy part). For the DefaultCmm
/// model, a call that returns Ok through `send()` has an encrypt-allowed suite, for every request and
/// every value of the other steps.
proof fn theorem_model_default_cmm_send_enc(p: Policy, req: Option<Suite>, later_ok: bool, kr_ok: bool, kr_suite: Suite, complete: bool)
    requires
        cmm_send(get_enc(p, req, later_ok, kr_ok, kr_suite), complete) is Ok,
    ensures
        c_allows_encrypt(p, cmm_send(get_enc(p, req, later_ok, kr_ok, kr_suite), complete)->Ok_0),
{
    if get_enc(p, req, later_ok, kr_ok, kr_suite) is Ok {
        theorem_enc_success(p, req, later_ok, kr_ok, kr_suite);
    }
}

/// R11b (decrypt, DefaultCmm through send).
proof fn theorem_model_default_cmm_send_dec(p: Policy, s: Suite, d: DecIn, complete: bool)
    requires
        cmm_send(dec_model(p, s, d).res, complete) is Ok,
    ensures
        c_allows_decrypt(p, cmm_send(dec_model(p, s, d).res, complete)->Ok_0),
{
    if dec_model(p, s, d).res is Ok {
        theorem_dec_success(p, s, d);
    }
}

/// R12 (the boundary, a witness). A CMM that is not the DefaultCmm and returns a complete result
/// with a suite the policy does not allow passes the model of `send()`. Encrypt: Forbid policy,
/// committing suite 05 78. This is true by the definition of `cmm_send`, which has no policy
/// parameter. It restates H_SEND_BODY and is no evidence for it (A_COMPLETE_ABSTRACT). It is not a
/// finding: the spec puts the policy MUST on the CMM operations (commitment-policy.md :84-85,
/// :92-93, :100-101), so it covers any CMM. cmm-interface.md :116 is a different sentence.
proof fn witness_model_send_has_no_policy_input()
    ensures
        !c_allows_encrypt(Policy::ForbidEncryptAllowDecrypt, Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384),
        cmm_send(Res::Ok(Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384), true)
            == Res::Ok(Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384),
        !c_allows_decrypt(Policy::RequireEncryptRequireDecrypt, Suite::AlgAes128GcmIv12Tag16NoKdf),
        cmm_send(Res::Ok(Suite::AlgAes128GcmIv12Tag16NoKdf), true) == Res::Ok(Suite::AlgAes128GcmIv12Tag16NoKdf),
{
}

/// The ESDK re-checks the policy on the materials the CMM returned, for any CMM
/// (esdk/src/materials.rs :202 on encrypt, :130 on decrypt), with the same two predicates. This is
/// the one ESDK `if` per side, modeled and nothing more (H_ESDK_REGATE is code reading).
pub open spec fn esdk_enc_accept(p: Policy, r: Res) -> Res {
    match r {
        Res::Err(e) => Res::Err(e),
        Res::Ok(su) => if c_allows_encrypt(p, su) { Res::Ok(su) } else { Res::Err(Site::EsdkGate) },
    }
}

pub open spec fn esdk_dec_accept(p: Policy, r: Res) -> Res {
    match r {
        Res::Err(e) => Res::Err(e),
        Res::Ok(su) => if c_allows_decrypt(p, su) { Res::Ok(su) } else { Res::Err(Site::EsdkGate) },
    }
}

/// R13. After the ESDK re-check, an Ok result has an allowed suite, for ANY result a CMM gave
/// `send()`, including the witness of R12. It restates the two `if` statements; the evidence that
/// the shipped code has them is code reading (H_ESDK_REGATE).
proof fn lemma_esdk_regate(p: Policy, r: Res, complete: bool)
    ensures
        esdk_enc_accept(p, cmm_send(r, complete)) is Ok ==> c_allows_encrypt(p, esdk_enc_accept(p, cmm_send(r, complete))->Ok_0),
        esdk_dec_accept(p, cmm_send(r, complete)) is Ok ==> c_allows_decrypt(p, esdk_dec_accept(p, cmm_send(r, complete))->Ok_0),
        // the witness of R12 is refused by the ESDK check
        esdk_enc_accept(Policy::ForbidEncryptAllowDecrypt,
            cmm_send(Res::Ok(Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384), true)) == Res::Err(Site::EsdkGate),
        esdk_dec_accept(Policy::RequireEncryptRequireDecrypt,
            cmm_send(Res::Ok(Suite::AlgAes128GcmIv12Tag16NoKdf), true)) == Res::Err(Site::EsdkGate),
{
}

/// R13b. The model of the ESDK re-check is exactly the policy predicate: an allowed suite passes
/// unchanged, a disallowed suite gives the ESDK error, and an error from before passes through.
/// (Soundness alone, R13, would not tell the predicate from a stricter one.)
proof fn lemma_esdk_regate_exact(p: Policy, su: Suite, e: Site)
    ensures
        c_allows_encrypt(p, su) ==> esdk_enc_accept(p, Res::Ok(su)) == Res::Ok(su),
        !c_allows_encrypt(p, su) ==> esdk_enc_accept(p, Res::Ok(su)) == Res::Err(Site::EsdkGate),
        c_allows_decrypt(p, su) ==> esdk_dec_accept(p, Res::Ok(su)) == Res::Ok(su),
        !c_allows_decrypt(p, su) ==> esdk_dec_accept(p, Res::Ok(su)) == Res::Err(Site::EsdkGate),
        esdk_enc_accept(p, Res::Err(e)) == Res::Err(e),
        esdk_dec_accept(p, Res::Err(e)) == Res::Err(e),
{
}

// ============================================================
// SECTION 7: Witnesses (the premises are satisfiable; every outcome occurs)
// ============================================================

/// Encrypt, rejected at the gate. Forbid policy with each committing suite; Require policies with
/// a non-committing suite, for both Require policies.
proof fn witness_encrypt_rejections()
    ensures
        get_enc(Policy::ForbidEncryptAllowDecrypt, Some(Suite::AlgAes256GcmHkdfSha512CommitKey), true, true,
            Suite::AlgAes256GcmHkdfSha512CommitKey) == Res::Err(Site::Gate),
        get_enc(Policy::ForbidEncryptAllowDecrypt, Some(Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384), true, true,
            Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384) == Res::Err(Site::Gate),
        get_enc(Policy::RequireEncryptAllowDecrypt, Some(Suite::AlgAes256GcmIv12Tag16NoKdf), true, true,
            Suite::AlgAes256GcmIv12Tag16NoKdf) == Res::Err(Site::Gate),
        get_enc(Policy::RequireEncryptRequireDecrypt, Some(Suite::AlgAes128GcmIv12Tag16HkdfSha256EcdsaP256), true, true,
            Suite::AlgAes128GcmIv12Tag16HkdfSha256EcdsaP256) == Res::Err(Site::Gate),
{
}

/// Encrypt, accepted. An allowed requested suite for each policy, and a request with no suite.
proof fn witness_encrypt_acceptances()
    ensures
        get_enc(Policy::ForbidEncryptAllowDecrypt, Some(Suite::AlgAes256GcmIv12Tag16HkdfSha256), true, true,
            Suite::AlgAes256GcmIv12Tag16HkdfSha256) == Res::Ok(Suite::AlgAes256GcmIv12Tag16HkdfSha256),
        get_enc(Policy::RequireEncryptAllowDecrypt, Some(Suite::AlgAes256GcmHkdfSha512CommitKey), true, true,
            Suite::AlgAes256GcmHkdfSha512CommitKey) == Res::Ok(Suite::AlgAes256GcmHkdfSha512CommitKey),
        get_enc(Policy::RequireEncryptRequireDecrypt, None, true, true,
            Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384) == Res::Ok(Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384),
        get_enc(Policy::ForbidEncryptAllowDecrypt, None, true, true,
            Suite::AlgAes256GcmIv12Tag16HkdfSha384EcdsaP384) == Res::Ok(Suite::AlgAes256GcmIv12Tag16HkdfSha384EcdsaP384),
{
}

/// Encrypt, the keyring frame is used. If the keyring returned a different suite, the call fails
/// after the gate passed, so the policy result of R7 would fail without that frame (H_KEYRING_FRAME).
proof fn witness_encrypt_needs_keyring_frame()
    ensures
        get_enc(Policy::ForbidEncryptAllowDecrypt, None, true, true, Suite::AlgAes256GcmHkdfSha512CommitKey) == Res::Err(Site::Later),
        !c_allows_encrypt(Policy::ForbidEncryptAllowDecrypt, Suite::AlgAes256GcmHkdfSha512CommitKey),
{
}

/// Decrypt: the gate error with no keyring call, even when every other step would succeed; the
/// success cases; and the two cases where the keyring is called and fails or changes the suite.
proof fn witness_decrypt_cases()
    ensures
        ({
            let all_ok = |s: Suite| DecIn { merge_ok: true, vk_ok: true, build_ok: true, kr_ok: true, kr_suite: s };
            &&& dec_model(Policy::RequireEncryptRequireDecrypt, Suite::AlgAes128GcmIv12Tag16NoKdf,
                    all_ok(Suite::AlgAes128GcmIv12Tag16NoKdf))
                    == (DecOut { res: Res::Err(Site::Gate), keyring_called: false })
            &&& dec_model(Policy::RequireEncryptRequireDecrypt, Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384,
                    all_ok(Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384))
                    == (DecOut { res: Res::Ok(Suite::AlgAes256GcmHkdfSha512CommitKeyEcdsaP384), keyring_called: true })
            &&& dec_model(Policy::RequireEncryptAllowDecrypt, Suite::AlgAes128GcmIv12Tag16NoKdf,
                    all_ok(Suite::AlgAes128GcmIv12Tag16NoKdf))
                    == (DecOut { res: Res::Ok(Suite::AlgAes128GcmIv12Tag16NoKdf), keyring_called: true })
            &&& dec_model(Policy::ForbidEncryptAllowDecrypt, Suite::AlgAes256GcmHkdfSha512CommitKey,
                    all_ok(Suite::AlgAes256GcmHkdfSha512CommitKey))
                    == (DecOut { res: Res::Ok(Suite::AlgAes256GcmHkdfSha512CommitKey), keyring_called: true })
            // the keyring was called and failed, and the keyring was called and changed the suite
            &&& dec_model(Policy::ForbidEncryptAllowDecrypt, Suite::AlgAes256GcmHkdfSha512CommitKey,
                    DecIn { merge_ok: true, vk_ok: true, build_ok: true, kr_ok: false,
                            kr_suite: Suite::AlgAes256GcmHkdfSha512CommitKey })
                    == (DecOut { res: Res::Err(Site::Later), keyring_called: true })
            &&& dec_model(Policy::ForbidEncryptAllowDecrypt, Suite::AlgAes256GcmHkdfSha512CommitKey,
                    all_ok(Suite::AlgAes128GcmIv12Tag16NoKdf))
                    == (DecOut { res: Res::Err(Site::Later), keyring_called: true })
        }),
{
}

// ============================================================
// SECTION 8: Finding F1, the Forbid default suite (EXPECTED_FAIL)
// ============================================================
// commitment-policy.md :83 says ESDK.ALG_AES_256_GCM_IV12_TAG16_NO_KDF (00 78) "MUST be the default
// algorithm suite" under ESDK.FORBID_ENCRYPT_ALLOW_DECRYPT. The code returns 03 78
// (AlgAes256GcmIv12Tag16HkdfSha384EcdsaP384, commitment_policy.rs :48-50) and says in a comment that
// the spec text is out of date and that the Dafny MPL (`Defaults.dfy`) uses 03 78 (that comment
// is not checked here). The test `test_forbid_encrypt_allow_decrypt_default_is_hkdf_sha384_ecdsa_p384`
// pins 03 78 (mpl/tests/test_commitment_policy.rs :84-95). So code and spec text differ on a MUST,
// on purpose and in writing. The two Require policies agree with the spec (R5c).

/// F1 (EXPECTED FAIL). The default suite of every policy equals the spec's default. False for
/// Forbid (03 78 against 00 78). Left failing on purpose: not weakened, not assumed, not commented out.
proof fn lemma_default_suite_equals_spec_default_EXPECTED_FAIL(p: Policy)
    ensures
        c_default_suite(p) == spec_default_suite(p),
{
}

/// F1, exactly where it fails: the default equals the spec default for the two Require policies and
/// for no other policy.
proof fn lemma_default_equals_typed_spec_iff_not_forbid(p: Policy)
    ensures
        (c_default_suite(p) == spec_default_suite(p)) <==> (p != Policy::ForbidEncryptAllowDecrypt),
{
}

/// F1, the concrete example. Under Forbid the code default has id 03 78 and the spec default has id
/// 00 78. The spec side is read from `spec_row`: the spec row of 03 78 has the ECDSA P-384 signature
/// and the HKDF-SHA384 KDF, the spec row of the spec default 00 78 has no signature and the identity
/// KDF. The code side is read from `code_row`: the code default signs (ECDSA P-384) and derives with
/// HKDF-SHA384. The remaining claims compare two rows of the code table (the code default and the
/// row of the spec default): key length, IV and tag length, commit KDF, format version, data length.
proof fn lemma_forbid_default_differs_from_typed_spec()
    ensures
        c_default_suite(Policy::ForbidEncryptAllowDecrypt) != spec_default_suite(Policy::ForbidEncryptAllowDecrypt),
        code_id(c_default_suite(Policy::ForbidEncryptAllowDecrypt)) == 0x0378,
        spec_row(spec_default_suite(Policy::ForbidEncryptAllowDecrypt)).id == 0x0078,
        code_row(c_default_suite(Policy::ForbidEncryptAllowDecrypt)).asym == Some(CAsym::EcdsaP384),
        code_row(c_default_suite(Policy::ForbidEncryptAllowDecrypt)).enc_kdf == CKdf::HkdfSha384,
        spec_row(c_default_suite(Policy::ForbidEncryptAllowDecrypt)).asym == Some(SSig::EcdsaP384Sha384),
        spec_row(c_default_suite(Policy::ForbidEncryptAllowDecrypt)).kdf == SKdf::Hkdf(SHash::Sha384),
        spec_row(spec_default_suite(Policy::ForbidEncryptAllowDecrypt)).asym is None,
        spec_row(spec_default_suite(Policy::ForbidEncryptAllowDecrypt)).kdf == SKdf::Identity,
        code_row(c_default_suite(Policy::ForbidEncryptAllowDecrypt)).key_len
            == code_row(spec_default_suite(Policy::ForbidEncryptAllowDecrypt)).key_len,
        code_row(c_default_suite(Policy::ForbidEncryptAllowDecrypt)).iv_len
            == code_row(spec_default_suite(Policy::ForbidEncryptAllowDecrypt)).iv_len,
        code_row(c_default_suite(Policy::ForbidEncryptAllowDecrypt)).tag_len
            == code_row(spec_default_suite(Policy::ForbidEncryptAllowDecrypt)).tag_len,
        code_row(c_default_suite(Policy::ForbidEncryptAllowDecrypt)).commit_kdf
            == code_row(spec_default_suite(Policy::ForbidEncryptAllowDecrypt)).commit_kdf,
        code_row(c_default_suite(Policy::ForbidEncryptAllowDecrypt)).fmt
            == code_row(spec_default_suite(Policy::ForbidEncryptAllowDecrypt)).fmt,
        code_row(c_default_suite(Policy::ForbidEncryptAllowDecrypt)).data_len
            == code_row(spec_default_suite(Policy::ForbidEncryptAllowDecrypt)).data_len,
{
}

/// F1, the claim of the EXPECTED_FAIL lemma is false, not merely unproved: the witness p meets the
/// (empty) premise and violates the conclusion.
proof fn lemma_default_claim_is_false()
    ensures
        exists|p: Policy| c_default_suite(p) != spec_default_suite(p),
{
    lemma_forbid_default_differs_from_typed_spec();
    assert(c_default_suite(Policy::ForbidEncryptAllowDecrypt) != spec_default_suite(Policy::ForbidEncryptAllowDecrypt));
}

/// F1, what the deviation does and does not change. Both defaults are non-committing and pass the
/// Forbid encrypt gate, so the allow-table (R2, R4) is unaffected. Under Forbid, a request with no
/// suite gets 03 78 and the gate accepts it (R5).
proof fn lemma_forbid_default_stays_inside_the_policy()
    ensures
        !c_committing(c_default_suite(Policy::ForbidEncryptAllowDecrypt)),
        !spec_committing(spec_default_suite(Policy::ForbidEncryptAllowDecrypt)),
        c_allows_encrypt(Policy::ForbidEncryptAllowDecrypt, c_default_suite(Policy::ForbidEncryptAllowDecrypt)),
        c_allows_encrypt(Policy::ForbidEncryptAllowDecrypt, spec_default_suite(Policy::ForbidEncryptAllowDecrypt)),
        get_enc(Policy::ForbidEncryptAllowDecrypt, None, true, true, Suite::AlgAes256GcmIv12Tag16HkdfSha384EcdsaP384)
            == Res::Ok(Suite::AlgAes256GcmIv12Tag16HkdfSha384EcdsaP384),
{
}

// ============================================================
// SECTION 9: R14, the summary theorem
// ============================================================

/// R14. For an arbitrary policy and suite: the two allow-tables equal the spec statements, the
/// allowed sets are the explicit id lists, the defaults pass the gates and (for the Require policies)
/// equal the spec default. The Forbid default is F1 and is not in this statement.
proof fn theorem_t09_summary(p: Policy, s: Suite)
    ensures
        c_allows_encrypt(p, s) == spec_encrypt_supported(p, s),
        c_allows_decrypt(p, s) == spec_decrypt_supported(p, s),
        c_allows_encrypt(p, s) <==> enc_id_list(p, code_id(s)),
        c_allows_decrypt(p, s) <==> dec_id_list(p, code_id(s)),
        c_allows_encrypt(p, c_default_suite(p)),
        p != Policy::ForbidEncryptAllowDecrypt ==> c_default_suite(p) == spec_default_suite(p),
{
    theorem_encrypt_table_agrees_with_typed_spec(p, s);
    theorem_decrypt_table_agrees_with_typed_spec(p, s);
    theorem_allowed_sets_by_id(p, s);
    theorem_defaults_pass_the_gates(p);
    if p != Policy::ForbidEncryptAllowDecrypt {
        theorem_require_defaults_agree_with_typed_spec(p);
    }
}

} // verus!

fn main() {}
