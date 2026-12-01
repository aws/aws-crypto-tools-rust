// =============================================================================
// VR-2026-T11 (priority 2.88, TM-MPL-004): `aws_kms_mrk_match_for_decrypt`, `is_multi_region_arn`,
//   `is_alias_arn` (mpl/src/aws_kms/mrk_match.rs :24-48, :52-58, :62-68) and `is_arn_compatible`
//   (mpl/src/key_store/kms_config.rs :86-94)
//
// Run:  ~/verus/verus verus-proofs/t11_mrk_match_for_decrypt.rs
// This file is NOT part of any cargo build (it lives outside mpl/, prim/, esdk/).
//
// =============================================================================
// 0. WHAT THIS FILE IS (read this first)
// =============================================================================
// THIS IS A MODEL-LEVEL PROOF, NOT A PROOF OF THE SHIPPED CODE.
// It proves facts about a hand-written, re-typed model of three short native Rust functions and a
// four-arm dispatch. A `String` is `Seq<char>`. The shipped functions use `str::split`,
// `split_once`, `starts_with` and `Vec<&str>`, are not inside `verus!`, and are not compiled by
// Verus. Nothing here detects a later edit to mpl/. The link between model and code is the
// correspondence table in section 2, reviewed by a human.
//
// THIS IS PARTLY A CONSISTENCY CHECK OF THE CODE AGAINST THE SPEC TEXT. The target function is 25
// lines long and the spec text for it is four sentences (:42-48). Writing the spec side as a second
// definition (`spec_match`, from aws-kms-mrk-match-for-decrypt.md and aws-kms-key-arn.md) and proving
// the exact set of inputs on which the two differ is a check of two readings against each other.
// It is not an independent oracle. The readings that turn the prose into a boolean are named in
// section 4 (A_SPEC_RESOURCE, A_SPEC_INVALID_NOT_MRK, A_SPEC_ARN_ONLY, A_SPEC_LINK,
// A_SPEC_FIVE_COLONS).
//
// THIS FILE REUSES T03 AND T17 BY COPYING THEM. `t03_resolve_pinned_arn.rs` already models this
// function (its `mrk_match`, `lemma_mrk_match_iff`, `lemma_code_vs_spec_text`) as a dependency of the
// pinned-ARN property. T11 re-proves those facts and goes further. Copied from T03 without change of
// logic (comments edited, see the copy list in section 2b): the types `Str` and `Cfg`; the models
// `split_colon`, `join_colon`, `colon_free`, `first_slash`, `split_once_or`, `is_mr_arn`, `is_alias_arn`,
// `mrk_match`, `compat`, `splitn6`, `parse_arn_ok`, `differs_only_in_region`, `mrk_arn`,
// `mrk_arn_pieces_ok`; the lemmas `lemma_split_nonempty`, `lemma_split_pieces_colon_free`,
// `lemma_join_split`, `lemma_split_colon_free`, `lemma_split_at_first_colon`, `lemma_split_join`,
// `lemma_mr_not_alias`, `lemma_first_slash_key_mrk`, `lemma_key_mrk_piece_eq`,
// `lemma_mrk_match_indices_in_range`, `lemma_mrk_match_iff`, `lemma_mrk_match_identical`,
// `lemma_first_slash_alias`, `lemma_mrk_arn_split`. Copied from T17: the struct `Parts`. T03's
// `spec_mrk_match`, `lemma_code_vs_spec_text`, `lemma_mr_arn_validates`, `lemma_validated_not_alias`,
// `validate_ok`, the resolve model and the exec model are NOT copied. T03 and T17 are not edited.
// What T03 did not do, and T11 adds: (1) the spec side is written from the spec's own definition of
// an MRK ARN, not from the code's `is_multi_region_arn` (T03's A_MR); (2) the exact set of
// disagreements between code and spec text; (3) symmetry, transitivity, the region-only
// characterisation, the field-by-field iff over built ARNs; (4) the `is_arn_compatible` accept set;
// (5) the relation to `parse_arn` (the YAML's parser question); (6) two named EXPECTED_FAIL obligations.
//
// STATUS: PARTLY PROVED. Everything verifies except TWO obligations that Verus REJECTS ON PURPOSE
// (EXPECTED_FAIL):
//     `lemma_spec_identical_returns_true_EXPECTED_FAIL`        (F1, documented deviation)
//     `lemma_code_no_looser_than_spec_text_EXPECTED_FAIL`      (F2, reading-dependent)
// Neither is weakened, assumed or commented out. `lemma_f1_claim_is_false` and
// `lemma_f2_claim_is_false` prove that each claim is false on a concrete input, and
// `lemma_code_vs_spec_text_exact` gives the exact set on which each fails.
// Result line:  `verification results:: 56 verified, 2 errors`  (the 2 errors are the lemmas above)
//
// F1 (the code is stricter than the spec text). The spec says "If both identifiers are identical,
//   this function MUST return `true`" (aws-kms-mrk-match-for-decrypt.md :42). The code returns false
//   for two byte-equal alias ARNs (mrk_match.rs :25-27). The code documents this as a deviation
//   (:14-23) and a test pins it (`identical_aliases_return_false`). T03 recorded it as O1 (DEV-ALIAS).
//   It fails closed. It is recorded here as a named obligation so the difference is machine-visible,
//   not as a defect claim.
// F2 (the code is looser than the spec text, on one reading). `is_multi_region_arn` does not require a
//   non-empty partition, region or account. The spec text requires all three of a valid ARN
//   (aws-kms-key-arn.md :40, :42, :43) and says an invalid ARN is not identified as an MRK (:76). So
//   a valid configured MRK ARN `arn:aws:kms:us-east-1:111122223333:key/mrk-x` and a stored ARN with an
//   empty region, `arn:aws:kms::111122223333:key/mrk-x`, match in the code and not in the spec text
//   read with A_SPEC_INVALID_NOT_MRK (`lemma_f2_witness_empty_region`; only the stored side is
//   malformed). T03 recorded the same looseness for the validity model as O2. No exposure is shown:
//   the pinned KeyId is the configured ARN (T03), and a stored ARN can match only a configured ARN
//   that has the same partition, account and resource.
//
// =============================================================================
// WHAT IS PROVED (relative to the model, section 4 and the readings there)
// =============================================================================
//   R0  lemma_constants_are_the_source_literals   each string constant equals a second hand-written
//                                      list of characters ("arn", "kms", "key", "mrk-", "alias",
//                                      "key/mrk-", "alias/"). Whether those are the characters of the
//                                      Rust literals is H_MODEL_MATCH plus the copy check (section 2b)
//   R1  lemma_mrk_match_iff           (copied from T03, re-proved here) The code returns true exactly
//                                      when neither input is an alias ARN and either they are byte-equal,
//                                      or both are code-MRK ARNs (six ':' pieces, "arn", service "kms",
//                                      sixth piece starting "key/mrk-") equal on every piece except the
//                                      region. This is the YAML property for the function.
//   R2  lemma_mrk_match_identical     byte-equal inputs match exactly when the input is not an alias ARN
//       lemma_mrk_match_indices_in_range   the indexed reads at :40-47 come after the guard that fixes
//                                      the piece count at six (model level; the shipped panic freedom is
//                                      by correspondence)
//   R3  lemma_spec_mrk_iff_code       the spec's "identified as an MRK ARN" (written from
//                                      aws-kms-key-arn.md :35-47, :72-83) equals the code's MRK test
//                                      plus three extra clauses: partition, region, account non-empty.
//                                      Claims that depend on A_SPEC_FIVE_COLONS: R3 to R6, R13, R13b, O2
//                                      and the witnesses of O2. F1 and F2 name `spec_*` functions but hold
//                                      under either reading (their witnesses have six pieces).
//       lemma_piece_key_mrk_iff       the same on one piece: starts with "key/mrk-" <==> has a '/', the
//                                      text before the first '/' is "key", the text after starts "mrk-"
//   R3b lemma_alias_arn_is_resource_type_alias   the model's alias test equals "six pieces, arn, kms,
//                                      and the resource type (text before the first '/') is alias"
//                                      (spec :78). Pins the model, not mrk_match.rs
//       lemma_piece_alias_iff         the same on one piece: starts with "alias/" <==> has a '/' and the
//                                      text before the first '/' is "alias"
//   R4  lemma_code_vs_spec_text_exact the exact disagreement set, under A_SPEC_FIVE_COLONS and the
//                                      other readings of section 4. Code true and spec false <==> D2
//                                      (`d2_empty_part`). Code false and spec true <==> D1
//                                      (`d1_identical_alias`). The F1 and F2 obligations fail on D1 and D2.
//       lemma_spec_parts_equal_iff_pieces   on two code-MRK ARNs the spec's five-part comparison equals
//                                      "same pieces except the region"
//   R4b lemma_d2_means_an_empty_part  in a D2 pair the partition, the account or a region is empty
//   R5  theorem_code_equals_spec_text_on_valid_arns   on two valid KMS ARNs (spec :35-47, read with
//                                      A_SPEC_FIVE_COLONS) that are not an identical alias pair, the
//                                      code equals the spec text
//   R6  lemma_non_mr_matches_only_itself, lemma_colon_free_string_matches_only_itself   a string that is
//                                      not a code-MRK ARN (a bare key id, a bare mrk- id, a bare alias
//                                      name, a malformed string, a single-Region key ARN, an alias ARN)
//                                      matches only itself, and an alias ARN not even that
//   R7  theorem_match_symmetric       the match is symmetric (YAML `r == match(b, a)`)
//   R8  theorem_match_transitive       the match is transitive
//   R8b theorem_match_equivalence_on_non_alias   reflexive on the strings that are not alias ARNs,
//                                      symmetric, transitive: an equivalence relation on them
//   R9  theorem_replica_matches       a code-MRK ARN matches the same ARN with its region piece replaced by
//                                      any string without ':' (in both orders)
//   R10 theorem_region_only_exact     on two code-MRK ARNs, match <==> a == b with b's region piece
//                                      replaced by a's (only the region differs)
//   R11 lemma_alias_gate_matters_only_for_identical   for distinct inputs the alias test changes nothing
//   R12 lemma_service_and_type_checks_redundant   on two code-MRK ARNs the service and the resource type
//                                      are equal already, and the `unwrap_or` default is not reached
//   R13 lemma_non_mrk_key_other_region_no_match   a six-piece string that is not a code-MRK ARN (a
//                                      single-Region key ARN) does not match itself with another region,
//                                      in code and in spec text.  R13b lemma_single_region_key_arn_not_mr
//   R14 theorem_match_on_built_arns   field by field, over ARNs built from six parts: an MRK ARN and any
//                                      other built ARN match exactly when partition, service ("kms"),
//                                      account and the whole resource agree; the region is free. This
//                                      covers a different partition, service, account, resource type,
//                                      key id, an alias resource and a single-Region key resource.
//   R15 theorem_compat_arms           `is_arn_compatible`: KmsKeyArn is byte equality, KmsMrKeyArn is
//                                      the match (either argument order), Discovery and MrDiscovery true
//   R16 theorem_compat_mrk_accept_set the stored ARNs a KmsMrKeyArn configuration accepts: for a
//                                      code-MRK `c`, exactly the code-MRK ARNs equal to `c` outside the
//                                      region; for any other `c`, only `c` itself and not an alias ARN
//   R17 theorem_compat_key_vs_mrkey   a replica of a configured MRK ARN is rejected by KmsKeyArn and
//                                      accepted by KmsMrKeyArn
//   R18 theorem_match_compares_parse_arn_parts   on two code-MRK ARNs, the match equals "the `ArnParts`
//                                      from `parse_arn` agree except the region". `lemma_mr_arn_parses`.
//   O2  witness_colon_in_resource_id  an extra ':' in the resource id: the code rejects, `parse_arn`
//                                      accepts, the spec's "string with 5 `:`" rejects when read as
//                                      exactly five (A_SPEC_FIVE_COLONS; section 5)
//   W   witnesses                     lemma_f1_witness, lemma_f2_witness, lemma_f2_witness_empty_region,
//                                      lemma_f1_claim_is_false, lemma_f2_claim_is_false,
//                                      witness_replica_in_other_region
//
// =============================================================================
// WHAT IS NOT PROVED / WHAT THIS DOES NOT SHOW
// =============================================================================
//   * That the shipped code has any of these properties (model level only).
//   * That TM-MPL-004 is mitigated. The model shows which stored ARNs a pinned MRK configuration
//     accepts (R16). It does not show that the stored `kms-arn` is authentic, that KMS treats two
//     Region replicas as one key (the targets table lists that as an external guarantee), or that the
//     key store uses the match correctly (T03 covers the pinned path, T17 the discovery arms).
//   * That an alias cannot reach this function on the ESDK decrypt path. The code comment at
//     mrk_match.rs :14-23 says so; it was not checked and no theorem uses it.
//   * Bare identifiers under the spec's "multi-Region identifier" section (aws-kms-key-arn.md :85-97).
//     The spec does not say how to compare two distinct bare `mrk-` ids. A_SPEC_ARN_ONLY reads the
//     five-part comparison as defined for ARNs only.
//   * Three clauses of `spec_valid_arn`: "the resource section is split by a `/`" (aws-kms-key-arn.md
//     :44), "the resource type is `alias` or `key`" (:46) and "the resource id is non-empty" (:47).
//     No claim depends on them. Dropping any one leaves every claim true; the only effect is that
//     R5's premise set grows by strings on which code and spec text agree anyway (mutation survivors
//     e07, e08, e09 in t11-mutations.md). The clause text is there to follow the spec, not because
//     a proof needs it. The non-empty partition, region and account clauses are pinned (F2, R4b).
//   * The reject conditions of `parse_arn_ok` (the "arn" test and the '/' test, kms_config.rs :33,
//     :41). R18 and O2 use only that `parse_arn` ACCEPTS the strings named there. Dropping either
//     test leaves every claim true (survivors e12, e13).
//   * Anything about `validate_kms_key_arn`, `parse_arn`'s error paths, `KmsConfiguration::validate`,
//     `is_compatible_with` (a forwarder, kms_config.rs :107-109), or the call at kms_ops.rs :105.
//   * Panic freedom, allocation, error text, non-ASCII input (A_STR), strings longer than memory.
//   * The Dafny or other-language implementations of the same spec. None was read.
//   * An executable model. All definitions are spec functions. Verus has no spec for `split`,
//     `split_once` or `starts_with`.
//
// =============================================================================
// 1. SOURCE MODELED  (repo esdk-native-mpl, branch MPL-Verus, HEAD 8ab6f59)
// =============================================================================
//   mpl/src/aws_kms/mrk_match.rs   (md5 84892b5d453015a363e4203f9ad1bb43)
//     :14-23    the doc comment "Deviation from spec" (aliases rejected, including identical ones)
//     :24-48    aws_kms_mrk_match_for_decrypt: alias gate :25-27, equality :29-31, MR gate :33-35,
//               splits :38-39, `split_once` :40-41, five comparisons :43-47
//     :52-58    is_multi_region_arn   (private)
//     :62-68    is_alias_arn          (private)
//   mpl/src/key_store/kms_config.rs   (md5 16d9451655ef90410522006626c894bc)
//     :13-26    ArnParts;  :31-58 parse_arn (`splitn(6, ':')` :32, count and "arn" test :33,
//               `split_once('/')` :41);  :86-94 is_arn_compatible (KmsKeyArn :88, KmsMrKeyArn :89-91,
//               Discovery and MrDiscovery :92);  :107-109 is_compatible_with (forwarder, not modelled)
//   mpl/src/key_store/config.rs :12 (KmsConfiguration, four arms)
//   mpl/src/key_store/kms_ops.rs :105 (the only call of is_arn_compatible besides :108 above)
//   spec/framework/aws-kms/aws-kms-mrk-match-for-decrypt.md  (md5 d6c7a0e828c048012479c05079dbff27)
//     "Implementation" :36-48. The relation (lines :42-48), quoted with the markdown link targets
//     omitted and the line breaks of the source joined where a sentence continues:
//       "If both identifiers are identical, this function MUST return `true`.
//        Otherwise if either input is not identified as a multi-Region key, then this function MUST
//        return `false`.
//        Otherwise if both inputs are identified as a multi-Region keys, this function MUST return the
//        result of comparing the `partition`, `service`, `accountId`, `resourceType`, and `resource`
//        parts of both ARN inputs. NOTE: The `region` part is intentionally omitted."
//   spec/framework/aws-kms/aws-kms-key-arn.md  (md5 40f7ae7335d56f1f610a29a33b11df43)
//     :35-47 "A valid AWS KMS ARN" (5 `:`, six parts, non-empty partition, region, account, service
//     `kms`, resource split at the first `/`, type `alias` or `key`, non-empty id), :72-83 "Identifying an
//     an AWS KMS multi-Region ARN" (invalid ARN MUST error :76; alias false :78-79; key and `mrk-` true
//     :80-81; key without `mrk-` false :82-83), :85-97 the identifier version
//   spec/framework/branch-key-store.md :170-179 (compatibility is "equal in all parts other than the
//     region" for MRK ARN configurations, defined by the match function)
//   Tests (not proofs, not run for this step): mpl/tests/test_aws_kms_mrk_match.rs (17 tests, among them
//     `identical_aliases_return_false` :32) and mpl/tests/test_key_store_kms_config.rs.
//   Callers (grep over mpl/src, esdk/src, prim/src): `aws_kms_mrk_match_for_decrypt` is called only at
//     kms_config.rs :90; `is_arn_compatible` at kms_ops.rs :105 and kms_config.rs :108.
//
// =============================================================================
// 2. CORRESPONDENCE TABLE (model item  <->  shipped code)
// =============================================================================
//   model                         shipped
//   ----------------------------  -----------------------------------------------------------
//   Str = Seq<char>               String / &str (A_STR)
//   Cfg                           KmsConfiguration (config.rs:12); the wrapper structs are collapsed to
//                                 their String; Discovery has no payload here (the shipped payload is
//                                 dropped); MrDiscovery's region is kept as a `Str` that `compat`
//                                 ignores (copied from T03)
//   split_colon, join_colon       str::split(':') collected, and the pieces joined with ':' (A_STD)
//   first_slash, split_once_or    str::split_once('/') and `.unwrap_or((pa[5], ""))` (:40-41)
//   is_mr_arn                     is_multi_region_arn (:52-58)
//   is_alias_arn                  is_alias_arn (:62-68)
//   mrk_match                     aws_kms_mrk_match_for_decrypt (:24-48), branch by branch; the
//                                 comments `:25-27` etc. in the model give the lines
//   compat                        is_arn_compatible (kms_config.rs:86-94)
//   splitn6, parse_arn_ok,        parse_arn (kms_config.rs:31-58): `splitn(6, ':')`, the count and "arn"
//   parse_arn_parts               test, the '/' search; `Err` is `None`
//   Parts                         ArnParts (kms_config.rs:13-26)
//   spec_valid_arn, spec_is_mrk_arn, spec_parts_equal_except_region, spec_match
//                                 NOT CODE. The spec text, aws-kms-key-arn.md :35-47, :72-83 and
//                                 aws-kms-mrk-match-for-decrypt.md :42-48, as booleans
//   set_region, arn6, arn7,       helper constructions for the proofs (not code): a string with one
//   alias_arn, mrk_arn            piece replaced, or built from parts
//
// 2b. COPY LIST AND CHANGES. Blocks copied from T03 are equal to T03 after comments are removed and
//   whitespace is normalised; `.agents/tasks/mpl-batch5-proofs/t11-copy-check.py` checks that and writes
//   t11-copy-check.txt. Comment changes: the T03 cite `mrk_match.rs:10-19` for the deviation doc is
//   corrected to `:14-23` in `lemma_mrk_match_identical`, the cite `:40-45` in
//   `lemma_mrk_match_indices_in_range` to `:40-47`. `s_alias_word` and `Parts` carry new doc comments.
//   `Parts` is copied from T17 (`t17_discovery_arn_region.rs`); T17's cite `kms_config.rs:10-23` on
//   `Parts` is stale and is corrected here to `:13-26` (T17 is not edited).
//
// =============================================================================
// 3. WHAT IS SPEC-DERIVED AND WHAT IS CODE-DERIVED
// =============================================================================
// Spec-derived: the three-sentence relation (identical, else both identified as MRK, else compare five
// parts without the region), the definition of a valid ARN, the MRK identification for an ARN. These are
// `spec_*` in section 4 of the body.
// Code-derived: that the alias test comes first and covers byte-equal aliases; that "identified as an
// MRK" means six ':' pieces, "arn", "kms" and a "key/mrk-" prefix and nothing about emptiness; that
// the comparison reads pieces 1, 2, 4 and the split sixth piece; that the first '/' splits the sixth
// piece; and everything about `split`. The spec does not say how an ARN is split. It does say "a
// string with 5 `:`" (aws-kms-key-arn.md :37), which is what `split(':')` giving six pieces tests.
// The property in the YAML ("true exactly when neither input is an alias ARN and either identical or
// both MRK ARNs equal except the region") is R1. The YAML's `r == match(b, a)` is R7. Its
// `is_arn_compatible` sentence is R15. Its rationale line about `split(':')` against `splitn(6, ':')`
// is R18 and observation O2.
//
// =============================================================================
// 4. HYPOTHESES, ASSUMPTIONS AND EVIDENCE LEVELS
// =============================================================================
//  Evidence levels used in this file:
//    PROVED        machine-checked by Verus in this file, relative to the model and the items below
//    ASSUMED       taken as a premise, a definition or a reading; not proved here (A_*)
//    CODE READING  a claim about shipped code that Verus does not see (H_*); checked by a human
//                  reading the source at the lines named
//  No `assume`, `admit`, `external_body`, `external`, `assume_specification` or `#[verifier..]`
//  attribute is written in this file, and there is no uninterpreted spec function. The vstd axioms for
//  `Seq` are the only library facts used (A_VSTD). Index of every H_* and A_* name used:
//    H_MODEL_MATCH  H_PURE  H_CALLERS  A_STR  A_STD  A_SPEC_RESOURCE  A_SPEC_INVALID_NOT_MRK
//    A_SPEC_ARN_ONLY  A_SPEC_LINK  A_SPEC_FIVE_COLONS  A_ALLOC  A_VSTD
//
//  H_MODEL_MATCH (CODE READING). The model functions have the same inputs, order of checks and
//    comparisons as the lines in section 2: alias gate first (:25-27), then byte equality (:29-31),
//    then the MRK gate with `||` (:33-35), then the five comparisons (:43-47) on the pieces and the
//    `split_once('/')` result of the sixth piece. `is_arn_compatible`'s four arms and the argument
//    order `(configured, stored)` (:90). Checked by reading; not machine-checked. `copy-check` shows
//    that the copied blocks equal T03's, not that T03's model equals the code.
//  H_PURE (CODE READING). `aws_kms_mrk_match_for_decrypt`, `is_multi_region_arn` and `is_alias_arn`
//    read only their arguments: no global, no I/O, no mutation (mrk_match.rs, whole file). The code
//    splits the same string up to three times (in `is_alias_arn`, in `is_multi_region_arn`, at :38-39);
//    the model computes the same pure function each time.
//  H_CALLERS (CODE READING). The callers listed in section 1. Not used by any theorem; it fixes what
//    the "not proved" list means by "the key store".
//  A_STR (ASSUMED, as in T03 and T17). `String` is `Seq<char>`. Rust splits `str` at bytes, the
//    model at chars. They agree because ':' and '/' are ASCII and never occur inside a multi-byte
//    UTF-8 sequence. `starts_with` on bytes agrees with the char-prefix test for the same reason.
//  A_STD (ASSUMED). `split_colon`, `first_slash`/`split_once_or` and `splitn6` model Rust's
//    `split(':')`, `split_once('/')` and `splitn(6, ':')`. vstd has no spec for them. The definitions
//    follow the documented semantics (an empty string has one empty piece; a leading, trailing or
//    doubled ':' gives empty pieces; the first '/' only; the last `splitn` piece keeps the rest).
//    Lemmas check the models against each other (`lemma_join_split`, `lemma_split_join`) but not
//    against the Rust standard library.
//  A_SPEC_RESOURCE (ASSUMED, a reading). The spec's `resource` part in the comparison sentence
//    (aws-kms-mrk-match-for-decrypt.md :47) is the resource id, the text after the first '/' of the
//    sixth piece (aws-kms-key-arn.md :44-47). `resourceType` is the text before it. Reading `resource`
//    as the whole sixth piece changes nothing on two MRK ARNs (R4, `lemma_spec_parts_equal_iff_pieces`).
//  A_SPEC_INVALID_NOT_MRK (ASSUMED, a reading). The identification function "MUST error" for an invalid
//    ARN (aws-kms-key-arn.md :76) but the match function returns a boolean. The model reads an
//    invalid ARN as "not identified as an MRK", so the match returns false. The other reading, that
//    the match function errors too, also gives no `true` for a non-identical pair. F2 depends on this
//    reading only for what the spec text returns, not for what the code returns.
//  A_SPEC_ARN_ONLY (ASSUMED, a reading). The five-part comparison is defined for ARN inputs. A bare
//    identifier (a key id, `mrk-...`, `alias/...`) that is not byte-equal to the other input does not
//    match. The spec's identifier section (:85-97) calls a bare `mrk-` id an MRK and then gives no
//    parts to compare, so the spec is silent for two distinct bare `mrk-` ids or a bare id against an ARN.
//  A_SPEC_LINK (ASSUMED, a reading). The match spec links "identified as a multi-Region key" to
//    `aws-kms-key-arn.md#identifying-an-aws-kms-multi-region-key` (:43, :45). No heading of that name
//    exists; the headings are "Identifying an an AWS KMS multi-Region ARN" (:72) and "... identifier"
//    (:85) (checked with grep). The model uses the ARN section, since the five-part comparison needs
//    ARNs. Four other spec files carry the same dangling anchor.
//  A_SPEC_FIVE_COLONS (ASSUMED, a reading). The spec says "A string with 5 `:` that delimit following 6
//    parts" (aws-kms-key-arn.md :37). `spec_valid_arn` reads this as a string that has EXACTLY five ':'
//    characters, so `split_colon` gives exactly six pieces (`seg.len() == 6`). The other reading is "at
//    least five, and any further ':' belong to the resource id". Under it a seven-piece string
//    `arn:p:kms:r:acct:key/mrk-id1:id2` would be a valid MRK ARN in the spec text, the code (six pieces
//    required) would reject it, and R4 would gain a third disagreement class (code false, spec true, for
//    two such ARNs that differ only in the region). F1 and F2 would not change: their witnesses have six
//    pieces. The model does not carry that reading and records no finding for it: the text says "5" and
//    "6 parts", and the `resource` clause that mentions extra characters speaks of `/` (:45), not ':'.
//    Results that depend on this reading: the claims that use `spec_valid_arn` on an ARN with a seventh
//    piece, and the results built on them (R3 to R6, R13, R13b, O2; `lemma_extra_colon_not_mr` and
//    `witness_colon_in_resource_id` in particular). F1 and F2 mention `spec_*` functions but hold under
//    either reading, because their witnesses have six pieces. The code-side claims (R1, R2, R7 to R12,
//    R14 to R18) do not use it.
//  A_ALLOC (ASSUMED). Allocation succeeds; `collect`, `to_string` and the splits do not fail.
//  A_VSTD (ASSUMED). Verus, Z3 and the vstd `Seq` axioms.
//
// =============================================================================
// 5. FINDINGS AND OBSERVATIONS
// =============================================================================
//  F1 (finding, EXPECTED_FAIL, documented deviation, fails closed). See section 0. The failing set is
//    exactly the byte-equal alias ARNs (`lemma_mrk_match_identical`, `lemma_code_vs_spec_text_exact`).
//    `lemma_f1_witness` has a valid alias ARN on which the spec text says true and the code says false.
//    T03 shows the deviation cannot arise through `build()` for a configured ARN, under its H_BUILD.
//  F2 (finding, EXPECTED_FAIL, reading-dependent, no exposure shown). See section 0. The failing set is
//    D2: two distinct code-MRK ARNs that differ only in the region and have an empty partition, account
//    or region on at least one side (`lemma_d2_means_an_empty_part`). `lemma_f2_witness` has two such
//    ARNs, `lemma_f2_witness_empty_region` a valid configured ARN and a stored one with an empty region.
//    The stored `kms-arn` is read from a DynamoDB record, so the stored side can be malformed without
//    any malformed configuration. The proof says nothing about whether that matters: T03 shows the
//    KeyId is the configured ARN in the pinned modes. `validate_kms_key_arn` (kms_config.rs :61-79) also
//    accepts an ARN with an empty field (T03 O2, read, not re-modelled here).
//  O1 (observation, proved). For distinct inputs the alias gate adds nothing (R11): an alias ARN is never
//    a code-MRK ARN. The gate decides only byte-equal inputs, and there it is F1.
//  O2 (observation, proved for the model). `is_multi_region_arn` uses `split(':')` and needs exactly six
//    pieces. `parse_arn` uses `splitn(6, ':')` and lets the sixth piece hold ':'. For a resource id that
//    holds ':', `parse_arn` accepts and the MRK test rejects, so two such ARNs that differ only in the
//    region do not match (`witness_colon_in_resource_id`). Under A_SPEC_FIVE_COLONS the spec's "a string
//    with 5 `:`" rejects them too, so the match agrees with the spec text there, and `parse_arn` is the
//    looser parser. Under the other reading of that sentence the agreement is lost (see
//    A_SPEC_FIVE_COLONS). That is the answer to the YAML's "parser inconsistency to settle": the
//    inconsistency between `split(':')` and `splitn(6, ':')` is real. In both readings the code rejects
//    the seven-piece pair, which is the fail-closed direction for the match. A KMS key id of that
//    shape was not examined.
//  O3 (observation, from reading). The spec's link anchor does not resolve (A_SPEC_LINK). A spec text
//    defect, outside the code.
//  O4 (observation, proved). The service and the resource type comparisons (:44, :46) are implied by the
//    MRK test (R12). They are redundant, not wrong.
//  O5 (observation, proved). The match is symmetric (R7), so the argument order at kms_config.rs :90
//    does not matter.
//  O6 (observation, proved). A string that is not a code-MRK ARN matches only itself (R6). That covers
//    every single-Region key ARN and every bare identifier.
//
// =============================================================================
// 6. OVERLAP
// =============================================================================
// Mahnush_Verus (tip 8d6381e): no overlap. No `verus!` anywhere under mpl/ on that branch. The files of
// this target (mrk_match.rs, kms_config.rs and their two test files) are byte-identical to the files at
// HEAD of this branch (empty `git diff --stat`). The only mention of the MRK match on that branch is a
// plan sentence in docs/verus-in-crate-migration-design.md (:66, :147; a candidate for a future
// mpl-core crate), not a proof. Record:
// .agents/tasks/mpl-batch5-proofs/t11-run-notes.md. This repository: T03 (models the same function as a
// dependency; copied here, see above), T17 (the discovery arms; copies T03's `is_mr_arn`), T01 (the
// authenticated context carries `kms-arn`; not restated).
//
// =============================================================================
// 7. MODEL-vs-CODE GAP
// =============================================================================
// The shipped functions are not inside `verus!`, are not compiled here, and nothing detects a later
// edit to mrk_match.rs or kms_config.rs. To close the gap one needs the functions inside `verus!` (or
// `cargo verus` on the crate), vstd specs for `str::split`, `split_once`, `starts_with` and `Vec<&str>`
// indexing, and a spec for `KmsConfiguration`. That needs edits to mpl/, which this task does not do.
// Until then the evidence is: audited model + machine-checked logic. Dropped branches and
// simplifications, listed so none is silent:
//   * `.unwrap_or((pa[5], ""))` None arm (:40-41): kept in `split_once_or`, shown not reached (R12).
//   * Indexing `pa[1]`, `pa[2]`, `pa[4]`, `pa[5]` (:40-47): a spec function reads out of range
//     without error. `lemma_mrk_match_indices_in_range` states the guard instead.
//   * The repeated `split` calls (:38-39, :53, :63) and the `Vec` allocations (H_PURE, A_ALLOC).
//   * `KmsConfiguration` wrappers, `arn()`, the payload of Discovery (dropped). MrDiscovery's region is
//     kept as an unused `Str` (`compat` ignores it, :92).
//   * `is_compatible_with` (:107-109), `validate`, `validate_kms_key_arn`, the error arms of `parse_arn`
//     (only their Ok-ness is modelled, as `parse_arn_ok`), error kinds and messages.
//   * The caller at kms_ops.rs :105 and everything after it (T03, T17).
// =============================================================================

use vstd::prelude::*;

verus! {

// ============================================================
// SECTION 1: Types and constants (Str, Cfg from T03; Parts from T17)
// ============================================================

pub type Str = Seq<char>;

/// Spec-level view of `KmsConfiguration` (config.rs:12), copied from T03 (the same four arms). The
/// payload of `Discovery` is dropped. The payload of `MrDiscovery` is kept as an unused `Str` (`compat`
/// ignores it, kms_config.rs:92). The wrapper structs `KmsKeyArn { arn }` and `KmsMrKeyArn { arn }`
/// are collapsed to their ARN.
pub enum Cfg {
    KmsKeyArn(Str),
    KmsMrKeyArn(Str),
    Discovery,
    MrDiscovery(Str),
}

/// The six parts of `ArnParts` (kms_config.rs:13-26), as strings (copied from T17, field names kept).
pub struct Parts {
    pub partition: Str,
    pub service: Str,
    pub region: Str,
    pub account: Str,
    pub rt: Str,
    pub res: Str,
}

pub open spec fn s_arn() -> Str { seq!['a', 'r', 'n'] }
pub open spec fn s_kms() -> Str { seq!['k', 'm', 's'] }
/// `segments[5].starts_with("key/mrk-")` (mrk_match.rs:57)
pub open spec fn s_key_mrk() -> Str { seq!['k', 'e', 'y', '/', 'm', 'r', 'k', '-'] }
/// `segments[5].starts_with("alias/")` (mrk_match.rs:67)
pub open spec fn s_alias() -> Str { seq!['a', 'l', 'i', 'a', 's', '/'] }
pub open spec fn s_key() -> Str { seq!['k', 'e', 'y'] }
/// The resource type "alias" (aws-kms-key-arn.md :46).
pub open spec fn s_alias_word() -> Str { seq!['a', 'l', 'i', 'a', 's'] }
/// The prefix of an MRK key id (aws-kms-key-arn.md :59, :80).
pub open spec fn s_mrk() -> Str { seq!['m', 'r', 'k', '-'] }


// ============================================================
// SECTION 2: Model of str::split(':') and str::split_once('/') (copied from T03)
// ============================================================


/// `s.split(':').collect::<Vec<&str>>()`, defined char by char.
/// `"".split(':')` is `[""]`, and a leading, trailing or doubled ':' gives empty pieces.
pub open spec fn split_colon(s: Str) -> Seq<Str>
    decreases s.len(),
{
    if s.len() == 0 {
        seq![Seq::<char>::empty()]
    } else {
        let rest = split_colon(s.skip(1));
        if s[0] == ':' {
            seq![Seq::<char>::empty()].add(rest)
        } else {
            seq![seq![s[0]].add(rest[0])].add(rest.skip(1))
        }
    }
}

/// Inverse of the split: the pieces joined with ':'.
pub open spec fn join_colon(segs: Seq<Str>) -> Str
    decreases segs.len(),
{
    if segs.len() == 0 {
        Seq::<char>::empty()
    } else if segs.len() == 1 {
        segs[0]
    } else {
        segs[0].add(seq![':']).add(join_colon(segs.skip(1)))
    }
}

pub open spec fn colon_free(x: Str) -> bool {
    forall|j: int| 0 <= j < x.len() ==> #[trigger] x[j] != ':'
}

/// Index of the first '/' in `s`, if any.
pub open spec fn first_slash(s: Str) -> Option<int>
    decreases s.len(),
{
    if s.len() == 0 {
        None
    } else if s[0] == '/' {
        Some(0int)
    } else {
        match first_slash(s.skip(1)) {
            None => None,
            Some(i) => Some(i + 1),
        }
    }
}

/// `s.split_once('/').unwrap_or((s, ""))` (mrk_match.rs:40-41).
pub open spec fn split_once_or(s: Str) -> (Str, Str) {
    match first_slash(s) {
        Some(i) => (s.take(i), s.skip(i + 1)),
        None => (s, Seq::<char>::empty()),
    }
}


// ============================================================
// SECTION 3: Model of aws_kms_mrk_match_for_decrypt and is_arn_compatible (copied from T03)
// ============================================================


/// mrk_match.rs:52-58
pub open spec fn is_mr_arn(s: Str) -> bool {
    let seg = split_colon(s);
    &&& seg.len() == 6
    &&& seg[0] == s_arn()
    &&& seg[2] == s_kms()
    &&& s_key_mrk().is_prefix_of(seg[5])
}

/// mrk_match.rs:62-68
pub open spec fn is_alias_arn(s: Str) -> bool {
    let seg = split_colon(s);
    &&& seg.len() == 6
    &&& seg[0] == s_arn()
    &&& seg[2] == s_kms()
    &&& s_alias().is_prefix_of(seg[5])
}

/// mrk_match.rs:24-48 `aws_kms_mrk_match_for_decrypt(a, b)`, branch by branch.
pub open spec fn mrk_match(a: Str, b: Str) -> bool {
    if is_alias_arn(a) || is_alias_arn(b) {
        false  // :25-27
    } else if a == b {
        true  // :29-31
    } else if !is_mr_arn(a) || !is_mr_arn(b) {
        false  // :33-35
    } else {
        let pa = split_colon(a);  // :38
        let pb = split_colon(b);  // :39
        let (rt_a, res_a) = split_once_or(pa[5]);  // :40
        let (rt_b, res_b) = split_once_or(pb[5]);  // :41
        &&& pa[1] == pb[1]  // :43 partition
        &&& pa[2] == pb[2]  // :44 service
        &&& pa[4] == pb[4]  // :45 accountId
        &&& rt_a == rt_b  // :46 resourceType
        &&& res_a == res_b  // :47 resource
    }
}

/// kms_config.rs:86-94 `is_arn_compatible(config, stored_arn)`.
pub open spec fn compat(c: Cfg, stored: Str) -> bool {
    match c {
        Cfg::KmsKeyArn(a) => a == stored,  // :88
        Cfg::KmsMrKeyArn(a) => mrk_match(a, stored),  // :89-91
        Cfg::Discovery => true,  // :92
        Cfg::MrDiscovery(_) => true,  // :92
    }
}

// ============================================================
// SECTION 4: The spec text, read from aws-kms-key-arn.md and aws-kms-mrk-match-for-decrypt.md (new)
// ============================================================
// These definitions are NOT code. They are the yardstick. `spec_valid_arn` and `spec_is_mrk_arn` are
// written from aws-kms-key-arn.md, not from `is_multi_region_arn`, so that comparing them with the
// code is not circular (T03 compared the code with the spec text instantiated at the code's own MRK
// test, assumption A_MR there). The readings that turn the prose into a boolean are A_SPEC_RESOURCE,
// A_SPEC_INVALID_NOT_MRK, A_SPEC_ARN_ONLY and A_SPEC_FIVE_COLONS in the header.

/// The six parts of a string as the spec reads them: split at the ':' characters, then the sixth
/// piece at its first '/' (aws-kms-key-arn.md :37-47, "any additional `/` are included in the
/// resource id"). Only meaningful when the string has six pieces (see `spec_valid_arn`).
pub open spec fn spec_parts(s: Str) -> Parts {
    let seg = split_colon(s);
    let rr = split_once_or(seg[5]);
    Parts {
        partition: seg[1],
        service: seg[2],
        region: seg[3],
        account: seg[4],
        rt: rr.0,
        res: rr.1,
    }
}

/// "A valid AWS KMS ARN" (aws-kms-key-arn.md :35-47), clause by clause.
pub open spec fn spec_valid_arn(s: Str) -> bool {
    let seg = split_colon(s);
    &&& seg.len() == 6  // :37 "A string with 5 `:`", read as exactly five (A_SPEC_FIVE_COLONS)
    &&& seg[0] == s_arn()  // :39 MUST start with `arn`
    &&& seg[1].len() > 0  // :40 partition non-empty
    &&& seg[2] == s_kms()  // :41 service is `kms`
    &&& seg[3].len() > 0  // :42 region non-empty
    &&& seg[4].len() > 0  // :43 account non-empty
    &&& first_slash(seg[5]) is Some  // :44 the resource section is split by a `/`
    &&& (split_once_or(seg[5]).0 == s_alias_word() || split_once_or(seg[5]).0 == s_key())  // :46
    &&& split_once_or(seg[5]).1.len() > 0  // :47 resource id non-empty
}

/// "Identifying an AWS KMS multi-Region ARN" (aws-kms-key-arn.md :72-83) as a boolean: a valid ARN
/// whose resource type is `key` and whose resource id starts with `mrk-` (:80-81). An alias ARN
/// (:78-79) and a single-Region key ARN (:82-83) give false. An invalid ARN ("MUST error", :76) is
/// read as "not identified as an MRK" (A_SPEC_INVALID_NOT_MRK).
pub open spec fn spec_is_mrk_arn(s: Str) -> bool {
    &&& spec_valid_arn(s)
    &&& spec_parts(s).rt == s_key()
    &&& s_mrk().is_prefix_of(spec_parts(s).res)
}

/// "comparing the `partition`, `service`, `accountId`, `resourceType`, and `resource` parts of both
/// ARN inputs. NOTE: The `region` part is intentionally omitted." (aws-kms-mrk-match-for-decrypt.md
/// :46-48). `resource` is the resource id (A_SPEC_RESOURCE).
pub open spec fn spec_parts_equal_except_region(a: Str, b: Str) -> bool {
    &&& spec_parts(a).partition == spec_parts(b).partition
    &&& spec_parts(a).service == spec_parts(b).service
    &&& spec_parts(a).account == spec_parts(b).account
    &&& spec_parts(a).rt == spec_parts(b).rt
    &&& spec_parts(a).res == spec_parts(b).res
}

/// The relation of aws-kms-mrk-match-for-decrypt.md "Implementation" (:42-48):
///   :42      identical identifiers => true
///   :43-44   otherwise, either input not identified as an MRK => false
///   :45-48   otherwise, both identified => compare the five parts
/// The parts comparison is defined for ARNs only (A_SPEC_ARN_ONLY), and `spec_is_mrk_arn` is false
/// for every string that is not a valid ARN, so a non-ARN identifier matches only itself.
pub open spec fn spec_match(a: Str, b: Str) -> bool {
    ||| a == b
    ||| (spec_is_mrk_arn(a) && spec_is_mrk_arn(b) && spec_parts_equal_except_region(a, b))
}


// ============================================================
// SECTION 5: Lemmas about the split model (copied from T03)
// ============================================================


proof fn lemma_split_nonempty(s: Str)
    ensures
        split_colon(s).len() >= 1,
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_split_nonempty(s.skip(1));
    }
}

/// Every piece is colon-free.
proof fn lemma_split_pieces_colon_free(s: Str)
    ensures
        forall|i: int| 0 <= i < split_colon(s).len() ==> colon_free(#[trigger] split_colon(s)[i]),
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_split_pieces_colon_free(s.skip(1));
        lemma_split_nonempty(s.skip(1));
        let rest = split_colon(s.skip(1));
        let res = split_colon(s);
        assert forall|i: int| 0 <= i < res.len() implies colon_free(#[trigger] res[i]) by {
            if s[0] == ':' {
                if i >= 1 {
                    assert(res[i] == rest[i - 1]);
                }
            } else {
                if i == 0 {
                    assert(res[0] == seq![s[0]].add(rest[0]));
                    assert(colon_free(rest[0]));
                    assert forall|j: int| 0 <= j < res[0].len() implies res[0][j] != ':' by {
                        if j > 0 {
                            assert(res[0][j] == rest[0][j - 1]);
                        }
                    }
                } else {
                    assert(res[i] == rest.skip(1)[i - 1]);
                    assert(rest.skip(1)[i - 1] == rest[i]);
                }
            }
        }
    }
}

/// join (split s) == s
proof fn lemma_join_split(s: Str)
    ensures
        join_colon(split_colon(s)) == s,
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_join_split(s.skip(1));
        lemma_split_nonempty(s.skip(1));
        let rest = split_colon(s.skip(1));
        let res = split_colon(s);
        if s[0] == ':' {
            assert(res.len() >= 2);
            assert(res.skip(1) =~= rest);
            assert(res[0] =~= Seq::<char>::empty());
            assert(join_colon(res) =~= seq![':'].add(join_colon(rest)));
            assert(s =~= seq![':'].add(s.skip(1)));
        } else {
            if rest.len() == 1 {
                assert(res =~= seq![seq![s[0]].add(rest[0])]);
                assert(join_colon(rest) == rest[0]);
                assert(s =~= seq![s[0]].add(s.skip(1)));
            } else {
                assert(res.len() >= 2);
                assert(res[0] == seq![s[0]].add(rest[0]));
                assert(res.skip(1) =~= rest.skip(1));
                assert(join_colon(rest) =~= rest[0].add(seq![':']).add(join_colon(rest.skip(1))));
                assert(join_colon(res) =~= seq![s[0]].add(join_colon(rest)));
                assert(s =~= seq![s[0]].add(s.skip(1)));
            }
        }
    }
}

/// A colon-free string is its own single piece.
proof fn lemma_split_colon_free(x: Str)
    requires
        colon_free(x),
    ensures
        split_colon(x) == seq![x],
    decreases x.len(),
{
    if x.len() > 0 {
        let xs = x.skip(1);
        assert(colon_free(xs)) by {
            assert forall|j: int| 0 <= j < xs.len() implies xs[j] != ':' by {
                assert(xs[j] == x[j + 1]);
            }
        }
        lemma_split_colon_free(xs);
        assert(x[0] != ':');
        let rest = split_colon(xs);
        assert(rest == seq![xs]);
        assert(rest.skip(1) =~= Seq::<Str>::empty());
        assert(x =~= seq![x[0]].add(xs));
        assert(split_colon(x) =~= seq![x]);
    } else {
        assert(x =~= Seq::<char>::empty());
        assert(split_colon(x) =~= seq![x]);
    }
}

/// split (x ++ ":" ++ y) == [x] ++ split y   for colon-free x
proof fn lemma_split_at_first_colon(x: Str, y: Str)
    requires
        colon_free(x),
    ensures
        split_colon(x.add(seq![':']).add(y)) == seq![x].add(split_colon(y)),
    decreases x.len(),
{
    let whole = x.add(seq![':']).add(y);
    if x.len() == 0 {
        assert(whole =~= seq![':'].add(y));
        assert(whole.skip(1) =~= y);
        assert(split_colon(whole) =~= seq![Seq::<char>::empty()].add(split_colon(y)));
        assert(x =~= Seq::<char>::empty());
    } else {
        let xs = x.skip(1);
        assert(colon_free(xs)) by {
            assert forall|j: int| 0 <= j < xs.len() implies xs[j] != ':' by {
                assert(xs[j] == x[j + 1]);
            }
        }
        assert(whole[0] == x[0]);
        assert(x[0] != ':');
        assert(whole.skip(1) =~= xs.add(seq![':']).add(y));
        lemma_split_at_first_colon(xs, y);
        let rest = split_colon(whole.skip(1));
        assert(rest == seq![xs].add(split_colon(y)));
        assert(rest[0] == xs);
        assert(rest.skip(1) =~= split_colon(y));
        assert(split_colon(whole) =~= seq![seq![x[0]].add(xs)].add(split_colon(y)));
        assert(x =~= seq![x[0]].add(xs));
    }
}

/// split (join segs) == segs   for non-empty lists of colon-free pieces.
proof fn lemma_split_join(segs: Seq<Str>)
    requires
        segs.len() >= 1,
        forall|i: int| 0 <= i < segs.len() ==> colon_free(#[trigger] segs[i]),
    ensures
        split_colon(join_colon(segs)) == segs,
    decreases segs.len(),
{
    if segs.len() == 1 {
        lemma_split_colon_free(segs[0]);
        assert(segs =~= seq![segs[0]]);
    } else {
        let tail = segs.skip(1);
        assert forall|i: int| 0 <= i < tail.len() implies colon_free(#[trigger] tail[i]) by {
            assert(tail[i] == segs[i + 1]);
        }
        lemma_split_join(tail);
        lemma_split_at_first_colon(segs[0], join_colon(tail));
        assert(split_colon(join_colon(segs)) =~= seq![segs[0]].add(tail));
        assert(segs =~= seq![segs[0]].add(tail));
    }
}


// ============================================================
// SECTION 6: Lemmas about the code's MRK match (copied from T03)
// ============================================================


/// "The two ARNs agree on every colon-separated piece except the region (piece 3)."
pub open spec fn differs_only_in_region(a: Str, b: Str) -> bool {
    let pa = split_colon(a);
    let pb = split_colon(b);
    &&& pa.len() == 6
    &&& pb.len() == 6
    &&& forall|i: int| 0 <= i < 6 && i != 3 ==> #[trigger] pa[i] == pb[i]
}

/// An MRK ARN is not an alias ARN (the sixth piece starts with 'k', not 'a').
proof fn lemma_mr_not_alias(s: Str)
    requires
        is_mr_arn(s),
    ensures
        !is_alias_arn(s),
{
    let seg = split_colon(s);
    assert(s_key_mrk().is_prefix_of(seg[5]));
    assert(seg[5][0] == 'k');
    if is_alias_arn(s) {
        assert(s_alias().is_prefix_of(seg[5]));
        assert(seg[5][0] == 'a');
    }
}

/// If a piece starts with "key/mrk-" then its first '/' is at index 3.
proof fn lemma_first_slash_key_mrk(p: Str)
    requires
        s_key_mrk().is_prefix_of(p),
    ensures
        first_slash(p) == Some(3int),
        split_once_or(p).0 == s_key(),
        split_once_or(p).1 == p.skip(4),
{
    reveal_with_fuel(first_slash, 5);
    assert(p.subrange(0, 8) =~= s_key_mrk());
    assert(p[0] == 'k' && p[1] == 'e' && p[2] == 'y' && p[3] == '/');
    assert(p.skip(1)[0] == p[1]);
    assert(p.skip(1).skip(1)[0] == p[2]);
    assert(p.skip(1).skip(1).skip(1)[0] == p[3]);
    assert(p.skip(1).skip(1).skip(1).skip(1)[0] == p.skip(1).skip(1).skip(1)[1]);
    assert(p.take(3) =~= s_key());
    assert(p.skip(4) =~= p.skip(3int + 1));
}

/// A piece starting with "key/mrk-" is "key/" followed by what `split_once('/')` returns.
proof fn lemma_key_mrk_piece_eq(p: Str, q: Str)
    requires
        s_key_mrk().is_prefix_of(p),
        s_key_mrk().is_prefix_of(q),
        split_once_or(p).1 == split_once_or(q).1,
    ensures
        p == q,
{
    lemma_first_slash_key_mrk(p);
    lemma_first_slash_key_mrk(q);
    assert(p.skip(4) == q.skip(4));
    assert(p.subrange(0, 8) =~= s_key_mrk());
    assert(q.subrange(0, 8) =~= s_key_mrk());
    assert(p =~= q) by {
        assert forall|i: int| 0 <= i < p.len() implies p[i] == q[i] by {
            if i < 4 {
                assert(p[i] == s_key_mrk()[i]);
                assert(q[i] == s_key_mrk()[i]);
            } else {
                assert(p.skip(4)[i - 4] == p[i]);
                assert(q.skip(4)[i - 4] == q[i]);
            }
        }
        assert(p.len() == q.len()) by {
            assert(p.skip(4).len() == q.skip(4).len());
        }
    }
}

/// The `pa[1]`, `pa[2]`, `pa[4]`, `pa[5]` (and `pb[..]`) reads at mrk_match.rs:40-47 are only
/// reached after the `is_multi_region_arn` guard (:33), which fixes the piece count at 6. So no
/// index is out of range in the model; the shipped code computes the same `split(':')` twice.
proof fn lemma_mrk_match_indices_in_range(a: Str, b: Str)
    requires
        !is_alias_arn(a),
        !is_alias_arn(b),
        a != b,
        is_mr_arn(a),
        is_mr_arn(b),
    ensures
        split_colon(a).len() == 6,
        split_colon(b).len() == 6,
{
}

/// Exact characterization of `aws_kms_mrk_match_for_decrypt` (mrk_match.rs:24-48):
/// it returns true iff neither input is an alias ARN and either they are byte-equal,
/// or both are MRK ARNs that differ only in the region piece.
proof fn lemma_mrk_match_iff(a: Str, b: Str)
    ensures
        mrk_match(a, b) <==> (!is_alias_arn(a) && !is_alias_arn(b) && (a == b || (is_mr_arn(a)
            && is_mr_arn(b) && differs_only_in_region(a, b)))),
{
    if !is_alias_arn(a) && !is_alias_arn(b) && a != b && is_mr_arn(a) && is_mr_arn(b) {
        let pa = split_colon(a);
        let pb = split_colon(b);
        lemma_first_slash_key_mrk(pa[5]);
        lemma_first_slash_key_mrk(pb[5]);
        assert(pa[0] == pb[0]);
        if mrk_match(a, b) {
            lemma_key_mrk_piece_eq(pa[5], pb[5]);
            assert(differs_only_in_region(a, b));
        }
        if differs_only_in_region(a, b) {
            assert(pa[1] == pb[1]);
            assert(pa[2] == pb[2]);
            assert(pa[4] == pb[4]);
            assert(pa[5] == pb[5]);
            assert(mrk_match(a, b));
        }
    }
}

/// Byte-equal ARNs match unless they are aliases (spec: "identical => true"; the code
/// deviates for aliases, mrk_match.rs:14-23 and :25-27).
proof fn lemma_mrk_match_identical(a: Str)
    ensures
        mrk_match(a, a) <==> !is_alias_arn(a),
{
}


// ============================================================
// SECTION 6b: Model of parse_arn (copied from T03)
// ============================================================


/// `arn.splitn(6, ':')` (kms_config.rs:32): at most 6 pieces, the last holds the remainder.
pub open spec fn splitn6(s: Str) -> Seq<Str> {
    let p = split_colon(s);
    if p.len() <= 6 {
        p
    } else {
        p.take(5).push(join_colon(p.skip(5)))
    }
}

/// `parse_arn(arn).is_ok()` (kms_config.rs:31-58): 6 pieces, the first is "arn",
/// and the sixth contains a '/'.
pub open spec fn parse_arn_ok(s: Str) -> bool {
    let seg = splitn6(s);
    &&& seg.len() == 6
    &&& seg[0] == s_arn()
    &&& first_slash(seg[5]) is Some
}


// ============================================================
// SECTION 6c: Items copied from T03 that the witnesses use
// ============================================================


/// If a piece starts with "alias/" then its first '/' is at index 5 and the resource type is "alias".
proof fn lemma_first_slash_alias(p: Str)
    requires
        s_alias().is_prefix_of(p),
    ensures
        first_slash(p) == Some(5int),
        split_once_or(p).0 == s_alias_word(),
{
    reveal_with_fuel(first_slash, 7);
    assert(p.subrange(0, 6) =~= s_alias());
    assert(p[0] == 'a' && p[1] == 'l' && p[2] == 'i' && p[3] == 'a' && p[4] == 's' && p[5] == '/');
    assert(p.skip(1)[0] == p[1]);
    assert(p.skip(1).skip(1)[0] == p[2]);
    assert(p.skip(1).skip(1).skip(1)[0] == p[3]);
    assert(p.skip(1).skip(1).skip(1).skip(1)[0] == p[4]);
    assert(p.skip(1).skip(1).skip(1).skip(1).skip(1)[0] == p[5]);
    assert(p.take(5) =~= s_alias_word());
}



/// The ARN `arn:<partition>:kms:<region>:<account>:key/mrk-<id>` as a string.
pub open spec fn mrk_arn(partition: Str, region: Str, account: Str, id: Str) -> Str {
    join_colon(
        seq![
            s_arn(),
            partition,
            s_kms(),
            region,
            account,
            s_key_mrk().add(id),
        ],
    )
}

pub open spec fn mrk_arn_pieces_ok(partition: Str, region: Str, account: Str, id: Str) -> bool {
    &&& colon_free(partition)
    &&& colon_free(region)
    &&& colon_free(account)
    &&& colon_free(id)
}

proof fn lemma_mrk_arn_split(partition: Str, region: Str, account: Str, id: Str)
    requires
        mrk_arn_pieces_ok(partition, region, account, id),
    ensures
        split_colon(mrk_arn(partition, region, account, id)) == seq![
            s_arn(),
            partition,
            s_kms(),
            region,
            account,
            s_key_mrk().add(id),
        ],
        is_mr_arn(mrk_arn(partition, region, account, id)),
{
    let segs = seq![s_arn(), partition, s_kms(), region, account, s_key_mrk().add(id)];
    assert(colon_free(s_arn()));
    assert(colon_free(s_kms()));
    assert(colon_free(s_key_mrk().add(id))) by {
        assert forall|j: int| 0 <= j < s_key_mrk().add(id).len() implies s_key_mrk().add(id)[j] != ':' by {
            if j >= 8 {
                assert(s_key_mrk().add(id)[j] == id[j - 8]);
            }
        }
    }
    assert forall|i: int| 0 <= i < segs.len() implies colon_free(#[trigger] segs[i]) by {
        if i == 0 {
        } else if i == 1 {
        } else if i == 2 {
        } else if i == 3 {
        } else if i == 4 {
        } else {
        }
    }
    lemma_split_join(segs);
    assert(s_key_mrk().is_prefix_of(s_key_mrk().add(id))) by {
        assert(s_key_mrk().add(id).subrange(0, 8) =~= s_key_mrk());
    }
}


// ============================================================
// SECTION 7: The spec text against the code (new in T11)
// ============================================================

/// R0. Each string constant equals a second, separately written list of characters. The constants
/// stand for the literals "arn" and "kms" (mrk_match.rs :55-56, :65-66), "key/mrk-" (:57), "alias/"
/// (:67), and for the resource type words "key" and "alias" and the id prefix "mrk-" of the spec
/// (aws-kms-key-arn.md :46, :80). Every other statement is written in terms of the constants, so a
/// typo in a constant would change the model and the yardstick together. This lemma is where such a
/// typo fails, because the second transcription disagrees with it. It does not read the Rust
/// source. That the constants are the characters of the Rust literals rests on H_MODEL_MATCH and on
/// the copy check (`t11-copy-check.txt`), which finds the literal text at mrk_match.rs :55-57 and
/// :65-67.
proof fn lemma_constants_are_the_source_literals()
    ensures
        s_arn().len() == 3 && s_arn()[0] == 'a' && s_arn()[1] == 'r' && s_arn()[2] == 'n',
        s_kms().len() == 3 && s_kms()[0] == 'k' && s_kms()[1] == 'm' && s_kms()[2] == 's',
        s_key().len() == 3 && s_key()[0] == 'k' && s_key()[1] == 'e' && s_key()[2] == 'y',
        s_mrk().len() == 4 && s_mrk()[0] == 'm' && s_mrk()[1] == 'r' && s_mrk()[2] == 'k'
            && s_mrk()[3] == '-',
        s_alias_word().len() == 5 && s_alias_word()[0] == 'a' && s_alias_word()[1] == 'l'
            && s_alias_word()[2] == 'i' && s_alias_word()[3] == 'a' && s_alias_word()[4] == 's',
        s_key_mrk().len() == 8 && s_key_mrk()[0] == 'k' && s_key_mrk()[1] == 'e'
            && s_key_mrk()[2] == 'y' && s_key_mrk()[3] == '/' && s_key_mrk()[4] == 'm'
            && s_key_mrk()[5] == 'r' && s_key_mrk()[6] == 'k' && s_key_mrk()[7] == '-',
        s_alias().len() == 6 && s_alias()[0] == 'a' && s_alias()[1] == 'l' && s_alias()[2] == 'i'
            && s_alias()[3] == 'a' && s_alias()[4] == 's' && s_alias()[5] == '/',
{
}

/// If `first_slash(p)` is `Some(i)` then `i` is a position in `p` that holds '/'.
proof fn lemma_first_slash_facts(p: Str)
    ensures
        first_slash(p) is Some ==> (0 <= first_slash(p)->Some_0 < p.len() && p[first_slash(
            p,
        )->Some_0] == '/'),
    decreases p.len(),
{
    if p.len() > 0 {
        lemma_first_slash_facts(p.skip(1));
        if p[0] != '/' && first_slash(p.skip(1)) is Some {
            let i = first_slash(p.skip(1))->Some_0;
            assert(p.skip(1)[i] == p[i + 1]);
        }
    }
}

/// A sixth piece starts with "key/mrk-" exactly when it has a '/', the text before the first '/'
/// is "key" and the text after it starts with "mrk-". This is the code's `starts_with("key/mrk-")`
/// (mrk_match.rs:57) against the spec's "resource type is key and resource id starts with mrk-"
/// (aws-kms-key-arn.md :80-81), on one piece.
proof fn lemma_piece_key_mrk_iff(p: Str)
    ensures
        s_key_mrk().is_prefix_of(p) <==> (first_slash(p) is Some && split_once_or(p).0 == s_key()
            && s_mrk().is_prefix_of(split_once_or(p).1)),
{
    if s_key_mrk().is_prefix_of(p) {
        lemma_first_slash_key_mrk(p);
        assert(p.subrange(0, 8) =~= s_key_mrk());
        assert(p.skip(4).subrange(0, 4) =~= s_mrk()) by {
            assert forall|k: int| 0 <= k < 4 implies #[trigger] p.skip(4).subrange(0, 4)[k] == s_mrk()[k] by {
                assert(p.skip(4).subrange(0, 4)[k] == p[k + 4]);
                assert(p.subrange(0, 8)[k + 4] == p[k + 4]);
            }
        }
        assert(p.skip(4).len() >= 4);
    }
    if first_slash(p) is Some && split_once_or(p).0 == s_key() && s_mrk().is_prefix_of(
        split_once_or(p).1,
    ) {
        lemma_first_slash_facts(p);
        let i = first_slash(p)->Some_0;
        assert(split_once_or(p).0 == p.take(i));
        assert(p.take(i).len() == i);
        assert(i == 3);
        assert(p[3] == '/');
        assert(split_once_or(p).1 == p.skip(4));
        let res = p.skip(4);
        assert(res.len() >= 4);
        assert(p.len() >= 8);
        assert(p.take(3)[0] == p[0]);
        assert(p.take(3)[1] == p[1]);
        assert(p.take(3)[2] == p[2]);
        assert(res.subrange(0, 4) =~= s_mrk());
        assert(res.subrange(0, 4)[0] == res[0]);
        assert(res.subrange(0, 4)[1] == res[1]);
        assert(res.subrange(0, 4)[2] == res[2]);
        assert(res.subrange(0, 4)[3] == res[3]);
        assert(res[0] == p[4] && res[1] == p[5] && res[2] == p[6] && res[3] == p[7]);
        assert(p.subrange(0, 8) =~= s_key_mrk()) by {
            assert forall|k: int| 0 <= k < 8 implies #[trigger] p.subrange(0, 8)[k] == s_key_mrk()[k] by {
                assert(p.subrange(0, 8)[k] == p[k]);
            }
        }
    }
}

/// A sixth piece starts with "alias/" exactly when it has a '/' and the text before the first '/' is
/// "alias". This is the code's `starts_with("alias/")` (mrk_match.rs:67) against the spec's "resource
/// type is alias" (aws-kms-key-arn.md :46, :78), on one piece.
proof fn lemma_piece_alias_iff(p: Str)
    ensures
        s_alias().is_prefix_of(p) <==> (first_slash(p) is Some && split_once_or(p).0
            == s_alias_word()),
{
    if s_alias().is_prefix_of(p) {
        lemma_first_slash_alias(p);
    }
    if first_slash(p) is Some && split_once_or(p).0 == s_alias_word() {
        lemma_first_slash_facts(p);
        let i = first_slash(p)->Some_0;
        assert(split_once_or(p).0 == p.take(i));
        assert(p.take(i).len() == i);
        assert(i == 5);
        assert(p[5] == '/');
        assert(p.len() >= 6);
        assert(p.take(5)[0] == p[0]);
        assert(p.take(5)[1] == p[1]);
        assert(p.take(5)[2] == p[2]);
        assert(p.take(5)[3] == p[3]);
        assert(p.take(5)[4] == p[4]);
        assert(p.subrange(0, 6) =~= s_alias()) by {
            assert forall|k: int| 0 <= k < 6 implies #[trigger] p.subrange(0, 6)[k] == s_alias()[k] by {
                assert(p.subrange(0, 6)[k] == p[k]);
            }
        }
    }
}

/// R3b. The code's alias test (mrk_match.rs:62-68, `is_alias_arn`) is: six pieces, "arn", service
/// "kms", and the resource type, the text before the first '/' of the sixth piece, is "alias". This
/// is the spec's "resource type is alias" (aws-kms-key-arn.md :78) on a six-piece ARN-shaped string,
/// without the spec's non-empty clauses. It pins the MODEL's alias test (`is_alias_arn` here) to the
/// spec's wording of an alias resource type: an edit to the model's alias test fails this lemma. An
/// edit to `mrk_match.rs` itself is not detected (header section 0, section 7).
proof fn lemma_alias_arn_is_resource_type_alias(s: Str)
    ensures
        is_alias_arn(s) <==> (split_colon(s).len() == 6 && split_colon(s)[0] == s_arn()
            && split_colon(s)[2] == s_kms() && first_slash(split_colon(s)[5]) is Some
            && spec_parts(s).rt == s_alias_word()),
{
    let seg = split_colon(s);
    lemma_piece_alias_iff(seg[5]);
    if seg.len() == 6 {
        assert(spec_parts(s).rt == split_once_or(seg[5]).0);
    }
}

/// Six pieces, and the partition, the region and the account are non-empty. These are the clauses
/// of the spec's "A valid AWS KMS ARN" (aws-kms-key-arn.md :37, :40, :42, :43) that the code's MRK
/// test (mrk_match.rs:52-58) does not check, apart from the six-piece shape that it does check.
pub open spec fn spec_fields_nonempty(s: Str) -> bool {
    let seg = split_colon(s);
    &&& seg.len() == 6
    &&& seg[1].len() > 0
    &&& seg[3].len() > 0
    &&& seg[4].len() > 0
}

/// R3. The spec's "identified as a multi-Region key ARN" (aws-kms-key-arn.md :72-83, written as
/// `spec_is_mrk_arn`) equals the code's `is_multi_region_arn` (mrk_match.rs:52-58, `is_mr_arn`)
/// plus three extra clauses: the partition, the region and the account are non-empty. The code
/// checks none of the three.
proof fn lemma_spec_mrk_iff_code(s: Str)
    ensures
        spec_is_mrk_arn(s) <==> (is_mr_arn(s) && spec_fields_nonempty(s)),
{
    let seg = split_colon(s);
    if spec_is_mrk_arn(s) {
        lemma_piece_key_mrk_iff(seg[5]);
        assert(spec_parts(s).rt == split_once_or(seg[5]).0);
        assert(spec_parts(s).res == split_once_or(seg[5]).1);
    }
    if is_mr_arn(s) && spec_fields_nonempty(s) {
        lemma_piece_key_mrk_iff(seg[5]);
        lemma_first_slash_key_mrk(seg[5]);
        assert(seg[5].len() >= 8);
        assert(split_once_or(seg[5]).1.len() >= 4);
    }
}

/// On two code-MRK ARNs, the spec's comparison of the five parts equals the code's comparison
/// "same pieces except the region" (T03's `differs_only_in_region`). The resource type is `key` on
/// both and the resource id is the sixth piece after "key/", so comparing the id equals comparing
/// the whole sixth piece.
proof fn lemma_spec_parts_equal_iff_pieces(a: Str, b: Str)
    requires
        is_mr_arn(a),
        is_mr_arn(b),
    ensures
        spec_parts_equal_except_region(a, b) <==> differs_only_in_region(a, b),
{
    let pa = split_colon(a);
    let pb = split_colon(b);
    lemma_first_slash_key_mrk(pa[5]);
    lemma_first_slash_key_mrk(pb[5]);
    if spec_parts_equal_except_region(a, b) {
        lemma_key_mrk_piece_eq(pa[5], pb[5]);
        assert(forall|i: int| 0 <= i < 6 && i != 3 ==> #[trigger] pa[i] == pb[i]) by {
            assert forall|i: int| 0 <= i < 6 && i != 3 implies #[trigger] pa[i] == pb[i] by {
                if i == 0 {
                } else if i == 1 {
                } else if i == 2 {
                } else if i == 4 {
                } else {
                }
            }
        }
    }
    if differs_only_in_region(a, b) {
        assert(pa[1] == pb[1]);
        assert(pa[2] == pb[2]);
        assert(pa[4] == pb[4]);
        assert(pa[5] == pb[5]);
    }
}

/// D1: the identical-alias-ARN case. The spec text returns true (:42), the code returns false
/// (mrk_match.rs:25-27, documented at :14-23).
pub open spec fn d1_identical_alias(a: Str, b: Str) -> bool {
    a == b && is_alias_arn(a)
}

/// D2: the code accepts two distinct code-MRK ARNs that differ only in the region, where the spec
/// text does not call both of them MRK ARNs (an empty partition, region or account).
pub open spec fn d2_empty_part(a: Str, b: Str) -> bool {
    &&& a != b
    &&& is_mr_arn(a)
    &&& is_mr_arn(b)
    &&& differs_only_in_region(a, b)
    &&& !(spec_is_mrk_arn(a) && spec_is_mrk_arn(b))
}

/// R4. The exact set of inputs on which the code and the spec text disagree, in both directions.
///   code true,  spec false  <==>  D2
///   code false, spec true   <==>  D1
/// So, under A_SPEC_FIVE_COLONS and the other readings of header section 4, the code is never looser than
/// the spec text except on D2, and never stricter except on D1. Under the other reading of the five colons
/// there is a third class (a seven-piece ARN pair: code false, spec true).
proof fn lemma_code_vs_spec_text_exact(a: Str, b: Str)
    ensures
        (mrk_match(a, b) && !spec_match(a, b)) <==> d2_empty_part(a, b),
        (!mrk_match(a, b) && spec_match(a, b)) <==> d1_identical_alias(a, b),
        (mrk_match(a, b) == spec_match(a, b)) <==> (!d1_identical_alias(a, b) && !d2_empty_part(
            a,
            b,
        )),
{
    lemma_mrk_match_iff(a, b);
    lemma_spec_mrk_iff_code(a);
    lemma_spec_mrk_iff_code(b);
    if is_mr_arn(a) {
        lemma_mr_not_alias(a);
    }
    if is_mr_arn(b) {
        lemma_mr_not_alias(b);
    }
    if a != b {
        if is_mr_arn(a) && is_mr_arn(b) {
            lemma_spec_parts_equal_iff_pieces(a, b);
        }
        if spec_match(a, b) {
            assert(spec_is_mrk_arn(a) && spec_is_mrk_arn(b));
            assert(is_mr_arn(a) && is_mr_arn(b));
            lemma_spec_parts_equal_iff_pieces(a, b);
            assert(mrk_match(a, b));
        }
    }
}

/// R4b. What D2 means: in a D2 pair the partition, the account and the regions are not all
/// non-empty. The partition and the account are equal on the two ARNs (they differ only in the
/// region), so either one of those is empty or one of the two regions is empty.
proof fn lemma_d2_means_an_empty_part(a: Str, b: Str)
    requires
        d2_empty_part(a, b),
    ensures
        split_colon(a)[1].len() == 0 || split_colon(a)[4].len() == 0 || split_colon(a)[3].len() == 0
            || split_colon(b)[3].len() == 0,
{
    lemma_spec_mrk_iff_code(a);
    lemma_spec_mrk_iff_code(b);
    assert(split_colon(a)[1] == split_colon(b)[1]);
    assert(split_colon(a)[4] == split_colon(b)[4]);
}

/// R5. On the spec's own domain, two valid KMS ARNs (aws-kms-key-arn.md :35-47, read as exactly five ':'
/// by A_SPEC_FIVE_COLONS), the code equals the spec text except on identical alias ARNs. (D2 needs an
/// empty partition, region or account, which a valid ARN does not have.)
proof fn theorem_code_equals_spec_text_on_valid_arns(a: Str, b: Str)
    requires
        spec_valid_arn(a),
        spec_valid_arn(b),
        !d1_identical_alias(a, b),
    ensures
        mrk_match(a, b) == spec_match(a, b),
{
    lemma_code_vs_spec_text_exact(a, b);
    if d2_empty_part(a, b) {
        assert(spec_fields_nonempty(a));
        assert(spec_fields_nonempty(b));
        lemma_spec_mrk_iff_code(a);
        lemma_spec_mrk_iff_code(b);
    }
}

/// R6. A string that the code does not call an MRK ARN matches another input only when the two are
/// byte-equal, and an alias ARN not even then. Such strings are a bare key id, a bare `mrk-...`
/// id, a bare `alias/...` name, a malformed string, a single-Region key ARN and an alias ARN. The
/// spec text, as modelled, matches such a string only with itself, so on it the code and the spec
/// text differ only for an alias ARN (D1). The spec half rests on A_SPEC_ARN_ONLY.
proof fn lemma_non_mr_matches_only_itself(a: Str, b: Str)
    requires
        !is_mr_arn(a),
    ensures
        mrk_match(a, b) <==> (a == b && !is_alias_arn(a)),
        spec_match(a, b) <==> a == b,
{
    lemma_spec_mrk_iff_code(a);
}

/// A string with no ':' has one piece, so it is not an ARN, and it matches only itself.
proof fn lemma_colon_free_string_matches_only_itself(s: Str, b: Str)
    requires
        colon_free(s),
    ensures
        mrk_match(s, b) <==> s == b,
        spec_match(s, b) <==> s == b,
{
    lemma_split_colon_free(s);
    assert(split_colon(s).len() == 1);
    assert(!is_mr_arn(s));
    assert(!is_alias_arn(s));
    lemma_non_mr_matches_only_itself(s, b);
}

// ============================================================
// SECTION 8: Properties of the code's match (symmetry, equivalence, region only)
// ============================================================

proof fn lemma_differs_symmetric(a: Str, b: Str)
    requires
        differs_only_in_region(a, b),
    ensures
        differs_only_in_region(b, a),
{
    let pa = split_colon(a);
    let pb = split_colon(b);
    assert forall|i: int| 0 <= i < 6 && i != 3 implies #[trigger] pb[i] == pa[i] by {
        assert(pa[i] == pb[i]);
    }
}

/// R7. The match is symmetric (YAML: `r == aws_kms_mrk_match_for_decrypt_spec(b@, a@)`). So the
/// order of the two arguments at kms_config.rs:90 (`configured`, `stored`) does not matter.
proof fn theorem_match_symmetric(a: Str, b: Str)
    ensures
        mrk_match(a, b) == mrk_match(b, a),
{
    lemma_mrk_match_iff(a, b);
    lemma_mrk_match_iff(b, a);
    if differs_only_in_region(a, b) {
        lemma_differs_symmetric(a, b);
    }
    if differs_only_in_region(b, a) {
        lemma_differs_symmetric(b, a);
    }
}

/// R8. The match is transitive. `theorem_match_equivalence_on_non_alias` below puts R7, R8 and the
/// identical-input case together.
proof fn theorem_match_transitive(a: Str, b: Str, c: Str)
    requires
        mrk_match(a, b),
        mrk_match(b, c),
    ensures
        mrk_match(a, c),
{
    lemma_mrk_match_iff(a, b);
    lemma_mrk_match_iff(b, c);
    lemma_mrk_match_iff(a, c);
    if a != b && b != c && a != c {
        let pa = split_colon(a);
        let pb = split_colon(b);
        let pc = split_colon(c);
        assert(differs_only_in_region(a, c)) by {
            assert forall|i: int| 0 <= i < 6 && i != 3 implies #[trigger] pa[i] == pc[i] by {
                assert(pa[i] == pb[i]);
                assert(pb[i] == pc[i]);
            }
        }
    }
}

/// R8b. Reflexive on every string that is not an alias ARN, symmetric, transitive. So the match is
/// an equivalence relation on the strings that are not alias ARNs; an alias ARN matches nothing,
/// not even itself (R2, `lemma_mrk_match_identical`).
proof fn theorem_match_equivalence_on_non_alias()
    ensures
        forall|a: Str| !is_alias_arn(a) ==> #[trigger] mrk_match(a, a),
        forall|a: Str, b: Str| #[trigger] mrk_match(a, b) == mrk_match(b, a),
        forall|a: Str, b: Str, c: Str|
            #![trigger mrk_match(a, b), mrk_match(b, c)]
            mrk_match(a, b) && mrk_match(b, c) ==> mrk_match(a, c),
{
    assert forall|a: Str| !is_alias_arn(a) implies #[trigger] mrk_match(a, a) by {
        lemma_mrk_match_identical(a);
    }
    assert forall|a: Str, b: Str| #[trigger] mrk_match(a, b) == mrk_match(b, a) by {
        theorem_match_symmetric(a, b);
    }
    assert forall|a: Str, b: Str, c: Str|
        #![trigger mrk_match(a, b), mrk_match(b, c)]
        mrk_match(a, b) && mrk_match(b, c) implies mrk_match(a, c) by {
        theorem_match_transitive(a, b, c);
    }
}

/// The piece list with the region (piece 3) replaced by `r`, joined back with ':'. This is the
/// string "the same ARN in another Region".
pub open spec fn set_region(s: Str, r: Str) -> Str {
    join_colon(split_colon(s).update(3, r))
}

proof fn lemma_set_region_split(s: Str, r: Str)
    requires
        split_colon(s).len() == 6,
        colon_free(r),
    ensures
        split_colon(set_region(s, r)) == split_colon(s).update(3, r),
{
    let segs = split_colon(s).update(3, r);
    lemma_split_pieces_colon_free(s);
    assert forall|i: int| 0 <= i < segs.len() implies colon_free(#[trigger] segs[i]) by {
        if i != 3 {
            assert(segs[i] == split_colon(s)[i]);
        }
    }
    lemma_split_join(segs);
}

/// R9 (completeness). For every code-MRK ARN `b` and every region string `r` without ':', `b` and
/// the same ARN with its region replaced by `r` match, in both orders.
proof fn theorem_replica_matches(b: Str, r: Str)
    requires
        is_mr_arn(b),
        colon_free(r),
    ensures
        is_mr_arn(set_region(b, r)),
        split_colon(set_region(b, r))[3] == r,
        mrk_match(b, set_region(b, r)),
        mrk_match(set_region(b, r), b),
{
    lemma_set_region_split(b, r);
    let c = set_region(b, r);
    let pb = split_colon(b);
    let pc = split_colon(c);
    assert(pc == pb.update(3, r));
    assert(pc.len() == 6);
    assert(pc[0] == pb[0]);
    assert(pc[2] == pb[2]);
    assert(pc[5] == pb[5]);
    assert(is_mr_arn(c));
    assert(differs_only_in_region(b, c)) by {
        assert forall|i: int| 0 <= i < 6 && i != 3 implies #[trigger] pb[i] == pc[i] by {
            assert(pc[i] == pb.update(3, r)[i]);
        }
    }
    lemma_mr_not_alias(b);
    lemma_mr_not_alias(c);
    lemma_mrk_match_iff(b, c);
    theorem_match_symmetric(b, c);
}

/// R10 (soundness and completeness together). On two code-MRK ARNs, the match holds exactly when
/// `a` is `b` with its region piece replaced by `a`'s own region piece. No other piece differs.
proof fn theorem_region_only_exact(a: Str, b: Str)
    requires
        is_mr_arn(a),
        is_mr_arn(b),
    ensures
        mrk_match(a, b) <==> (a == set_region(b, split_colon(a)[3])),
{
    lemma_mrk_match_iff(a, b);
    lemma_mr_not_alias(a);
    lemma_mr_not_alias(b);
    let pa = split_colon(a);
    let pb = split_colon(b);
    lemma_split_pieces_colon_free(a);
    assert(colon_free(pa[3]));
    lemma_set_region_split(b, pa[3]);
    lemma_join_split(a);
    if mrk_match(a, b) {
        if a == b {
            assert(differs_only_in_region(a, b));
        }
        assert(differs_only_in_region(a, b));
        assert(pa =~= pb.update(3, pa[3])) by {
            assert forall|i: int| 0 <= i < 6 implies pa[i] == pb.update(3, pa[3])[i] by {
                if i != 3 {
                    assert(pa[i] == pb[i]);
                }
            }
        }
        assert(a == join_colon(pa));
    }
    if a == set_region(b, pa[3]) {
        assert(pa == pb.update(3, pa[3]));
        assert(differs_only_in_region(a, b)) by {
            assert forall|i: int| 0 <= i < 6 && i != 3 implies #[trigger] pa[i] == pb[i] by {
                assert(pb.update(3, pa[3])[i] == pb[i]);
            }
        }
    }
}

/// R11. For distinct inputs the alias test at the top of the function changes nothing: an alias ARN
/// is never a code-MRK ARN, so the later MRK test would reject it anyway. The alias test matters
/// only when the two inputs are byte-equal (D1).
proof fn lemma_alias_gate_matters_only_for_identical(a: Str, b: Str)
    requires
        a != b,
    ensures
        mrk_match(a, b) <==> (is_mr_arn(a) && is_mr_arn(b) && differs_only_in_region(a, b)),
{
    lemma_mrk_match_iff(a, b);
    if is_mr_arn(a) {
        lemma_mr_not_alias(a);
    }
    if is_mr_arn(b) {
        lemma_mr_not_alias(b);
    }
}

/// R12. On two code-MRK ARNs the service pieces are equal and the resource types are equal (the
/// MRK test fixes them to "kms" and "key"), and `split_once('/')` finds a '/' in the sixth piece,
/// so the `unwrap_or((pa[5], ""))` default at mrk_match.rs:40-41 is not reached. These are the
/// facts that make the comparisons `pa[2] == pb[2]` and `rt_a == rt_b` (:44, :46) implied by the
/// MRK test. The mutation record lists the mutants that drop them as equivalence probes.
proof fn lemma_service_and_type_checks_redundant(a: Str, b: Str)
    requires
        is_mr_arn(a),
        is_mr_arn(b),
    ensures
        split_colon(a)[2] == split_colon(b)[2],
        split_once_or(split_colon(a)[5]).0 == split_once_or(split_colon(b)[5]).0,
        first_slash(split_colon(a)[5]) is Some,
        first_slash(split_colon(b)[5]) is Some,
{
    lemma_first_slash_key_mrk(split_colon(a)[5]);
    lemma_first_slash_key_mrk(split_colon(b)[5]);
}

/// R13. A six-piece string that the code does not call an MRK ARN (for example a single-Region key
/// ARN) and the same string with another region piece do not match, in either order, and the spec
/// text does not match them either (aws-kms-mrk-match-for-decrypt.md :43-44, with the second
/// input not byte-equal).
proof fn lemma_non_mrk_key_other_region_no_match(a: Str, r: Str)
    requires
        !is_mr_arn(a),
        split_colon(a).len() == 6,
        colon_free(r),
        r != split_colon(a)[3],
    ensures
        set_region(a, r) != a,
        !mrk_match(a, set_region(a, r)),
        !mrk_match(set_region(a, r), a),
        !spec_match(a, set_region(a, r)),
{
    lemma_set_region_split(a, r);
    let c = set_region(a, r);
    assert(split_colon(c)[3] == r);
    if c == a {
        assert(split_colon(a)[3] == r);
    }
    lemma_non_mr_matches_only_itself(a, c);
    theorem_match_symmetric(a, c);
}

/// R13b. A valid ARN (aws-kms-key-arn.md :35-47) of resource type `key` whose id does not start with
/// "mrk-" is a single-Region key ARN (:82-83). The code does not call it an MRK ARN either.
proof fn lemma_single_region_key_arn_not_mr(a: Str)
    requires
        spec_valid_arn(a),
        spec_parts(a).rt == s_key(),
        !s_mrk().is_prefix_of(spec_parts(a).res),
    ensures
        !is_mr_arn(a),
        !spec_is_mrk_arn(a),
{
    lemma_spec_mrk_iff_code(a);
}

// ============================================================
// SECTION 9: ARNs built from their parts: the whole match, field by field
// ============================================================

/// `arn:<partition>:<service>:<region>:<account>:<resource>`, the six pieces joined with ':'.
pub open spec fn arn6(p: Str, svc: Str, r: Str, acct: Str, res: Str) -> Str {
    join_colon(seq![s_arn(), p, svc, r, acct, res])
}

proof fn lemma_arn6_split(p: Str, svc: Str, r: Str, acct: Str, res: Str)
    requires
        colon_free(p),
        colon_free(svc),
        colon_free(r),
        colon_free(acct),
        colon_free(res),
    ensures
        split_colon(arn6(p, svc, r, acct, res)) == seq![s_arn(), p, svc, r, acct, res],
{
    let segs = seq![s_arn(), p, svc, r, acct, res];
    assert(colon_free(s_arn()));
    assert forall|i: int| 0 <= i < segs.len() implies colon_free(#[trigger] segs[i]) by {
        if i == 0 {
        } else if i == 1 {
        } else if i == 2 {
        } else if i == 3 {
        } else if i == 4 {
        } else {
        }
    }
    lemma_split_join(segs);
}

/// R14. Field by field. Let `a` be the MRK ARN `arn:P:kms:R:A:key/mrk-ID` and `b` any ARN built from
/// six parts (any partition, service, region, account and resource, each without ':'). Then `a` and
/// `b` match exactly when the partition, the account and the whole resource are the same and the
/// service is "kms". The region is free. This one statement covers a different partition, a
/// different service, a different account, a different resource type (a `b` resource that does not
/// start with "key/" cannot equal "key/mrk-ID"), a different key id, an alias resource and a
/// single-Region key resource.
proof fn theorem_match_on_built_arns(
    p: Str,
    r: Str,
    acct: Str,
    id: Str,
    p2: Str,
    svc2: Str,
    r2: Str,
    acct2: Str,
    res2: Str,
)
    requires
        mrk_arn_pieces_ok(p, r, acct, id),
        colon_free(p2),
        colon_free(svc2),
        colon_free(r2),
        colon_free(acct2),
        colon_free(res2),
    ensures
        mrk_match(mrk_arn(p, r, acct, id), arn6(p2, svc2, r2, acct2, res2)) <==> (p2 == p && svc2
            == s_kms() && acct2 == acct && res2 == s_key_mrk().add(id)),
{
    let k = s_key_mrk().add(id);
    let a = mrk_arn(p, r, acct, id);
    let b = arn6(p2, svc2, r2, acct2, res2);
    assert(a == arn6(p, s_kms(), r, acct, k));
    lemma_mrk_arn_split(p, r, acct, id);
    assert(colon_free(k)) by {
        assert forall|j: int| 0 <= j < k.len() implies k[j] != ':' by {
            if j >= 8 {
                assert(k[j] == id[j - 8]);
            }
        }
    }
    lemma_arn6_split(p2, svc2, r2, acct2, res2);
    lemma_mrk_match_iff(a, b);
    lemma_mr_not_alias(a);
    let pa = split_colon(a);
    let pb = split_colon(b);
    if mrk_match(a, b) {
        if a == b {
            assert(pa == pb);
            assert(pa[1] == p && pb[1] == p2);
            assert(pa[2] == s_kms() && pb[2] == svc2);
            assert(pa[4] == acct && pb[4] == acct2);
            assert(pa[5] == k && pb[5] == res2);
        } else {
            assert(pb[1] == p2 && pb[2] == svc2 && pb[4] == acct2 && pb[5] == res2);
            assert(pa[1] == pb[1]);
            assert(pa[2] == pb[2]);
            assert(pa[4] == pb[4]);
            assert(pa[5] == pb[5]);
        }
    }
    if p2 == p && svc2 == s_kms() && acct2 == acct && res2 == k {
        assert(b == mrk_arn(p, r2, acct, id));
        lemma_mrk_arn_split(p, r2, acct, id);
        lemma_mr_not_alias(b);
        assert(differs_only_in_region(a, b)) by {
            assert forall|i: int| 0 <= i < 6 && i != 3 implies #[trigger] pa[i] == pb[i] by {}
        }
    }
}

// ============================================================
// SECTION 10: is_arn_compatible (kms_config.rs:86-94)
// ============================================================

/// R15. The four arms of `is_arn_compatible`, and the argument order at :90 does not matter.
proof fn theorem_compat_arms(a: Str, s: Str, r: Str)
    ensures
        compat(Cfg::KmsKeyArn(a), s) <==> a == s,
        compat(Cfg::KmsMrKeyArn(a), s) == mrk_match(a, s),
        compat(Cfg::Discovery, s),
        compat(Cfg::MrDiscovery(r), s),
        compat(Cfg::KmsMrKeyArn(a), s) == compat(Cfg::KmsMrKeyArn(s), a),
{
    theorem_match_symmetric(a, s);
}

/// R16. The set of stored ARNs that a `KmsMrKeyArn` configuration accepts. For a configured
/// code-MRK ARN `c` it is exactly the code-MRK ARNs that are `c` with another region piece (and `c`
/// itself). For any other configured string it is `c` itself, unless `c` is an alias ARN, and then
/// nothing.
proof fn theorem_compat_mrk_accept_set(c: Str, s: Str)
    ensures
        is_mr_arn(c) ==> (compat(Cfg::KmsMrKeyArn(c), s) <==> (is_mr_arn(s) && s == set_region(
            c,
            split_colon(s)[3],
        ))),
        !is_mr_arn(c) ==> (compat(Cfg::KmsMrKeyArn(c), s) <==> (s == c && !is_alias_arn(c))),
{
    theorem_match_symmetric(c, s);
    if is_mr_arn(c) {
        if is_mr_arn(s) {
            theorem_region_only_exact(s, c);
        } else {
            lemma_non_mr_matches_only_itself(s, c);
        }
    } else {
        lemma_non_mr_matches_only_itself(c, s);
    }
}

/// R17. The two pinned configurations differ on a replica of an MRK ARN: `KmsKeyArn` rejects it
/// (byte equality), `KmsMrKeyArn` accepts it.
proof fn theorem_compat_key_vs_mrkey(c: Str, r: Str)
    requires
        is_mr_arn(c),
        colon_free(r),
        r != split_colon(c)[3],
    ensures
        !compat(Cfg::KmsKeyArn(c), set_region(c, r)),
        compat(Cfg::KmsMrKeyArn(c), set_region(c, r)),
{
    theorem_replica_matches(c, r);
    lemma_set_region_split(c, r);
    if set_region(c, r) == c {
        assert(split_colon(c)[3] == r);
    }
}

// ============================================================
// SECTION 11: parse_arn against the code's comparison (the YAML's parser question)
// ============================================================

/// `parse_arn(arn)` (kms_config.rs:31-58) as an `Option<Parts>`, from the T03 model `splitn6` and
/// `parse_arn_ok`.
pub open spec fn parse_arn_parts(s: Str) -> Option<Parts> {
    if parse_arn_ok(s) {
        let seg = splitn6(s);
        let rr = split_once_or(seg[5]);
        Some(
            Parts {
                partition: seg[1],
                service: seg[2],
                region: seg[3],
                account: seg[4],
                rt: rr.0,
                res: rr.1,
            },
        )
    } else {
        None
    }
}

pub open spec fn parts_eq_except_region(p: Parts, q: Parts) -> bool {
    &&& p.partition == q.partition
    &&& p.service == q.service
    &&& p.account == q.account
    &&& p.rt == q.rt
    &&& p.res == q.res
}

/// On a code-MRK ARN, `parse_arn` succeeds and returns the pieces that `split(':')` gives. The
/// `splitn(6, ':')` of `parse_arn` and the `split(':')` of `is_multi_region_arn` agree there.
proof fn lemma_mr_arn_parses(s: Str)
    requires
        is_mr_arn(s),
    ensures
        splitn6(s) == split_colon(s),
        parse_arn_ok(s),
        parse_arn_parts(s) == Some(spec_parts(s)),
{
    lemma_first_slash_key_mrk(split_colon(s)[5]);
}

/// R18. On two code-MRK ARNs the match holds exactly when the `ArnParts` that `parse_arn` returns
/// are equal in every field except the region. So the code's comparison of pieces is the
/// comparison of the parts the key store's own parser produces.
proof fn theorem_match_compares_parse_arn_parts(a: Str, b: Str)
    requires
        is_mr_arn(a),
        is_mr_arn(b),
    ensures
        parse_arn_parts(a) is Some,
        parse_arn_parts(b) is Some,
        mrk_match(a, b) <==> parts_eq_except_region(
            parse_arn_parts(a)->Some_0,
            parse_arn_parts(b)->Some_0,
        ),
{
    lemma_mr_arn_parses(a);
    lemma_mr_arn_parses(b);
    lemma_spec_parts_equal_iff_pieces(a, b);
    lemma_mrk_match_iff(a, b);
    lemma_mr_not_alias(a);
    lemma_mr_not_alias(b);
}

/// A string with seven or more ':'-pieces is not a code-MRK ARN, however it parses. The second ensures,
/// `!spec_valid_arn(s)`, follows from `seg.len() == 6` in `spec_valid_arn`, which is the reading
/// A_SPEC_FIVE_COLONS (exactly five ':'). Read as "at least five", the spec text would accept such a
/// string, so "the spec rejects it" is true only under A_SPEC_FIVE_COLONS.
proof fn lemma_extra_colon_not_mr(s: Str)
    requires
        split_colon(s).len() > 6,
    ensures
        !is_mr_arn(s),
        !spec_valid_arn(s),
{
}

/// `arn:<p>:kms:<r>:<acct>:key/mrk-<id1>:<id2>`: seven pieces, an extra ':' inside the resource id.
pub open spec fn arn7(p: Str, r: Str, acct: Str, id1: Str, id2: Str) -> Str {
    join_colon(seq![s_arn(), p, s_kms(), r, acct, s_key_mrk().add(id1), id2])
}

/// O2 (observation, proved for the model). A resource id that contains ':' makes the ARN a
/// seven-piece string. The code's MRK test (`split(':')`, six pieces) rejects it, so two such ARNs
/// that differ only in the region do not match, even though `parse_arn` (`splitn(6, ':')`)
/// accepts both and returns parts that are equal except for the region. The spec's rule
/// "a string with 5 `:`" (aws-kms-key-arn.md :37), read as exactly five (A_SPEC_FIVE_COLONS), also rejects
/// them, so on this input the match agrees with the spec text and `parse_arn` is the looser parser. Under
/// "at least five, extra ':' in the resource id" the spec accepts them and the match disagrees (the
/// third class of header O2).
proof fn witness_colon_in_resource_id(p: Str, r1: Str, r2: Str, acct: Str, id1: Str, id2: Str)
    requires
        colon_free(p),
        colon_free(r1),
        colon_free(r2),
        colon_free(acct),
        colon_free(id1),
        colon_free(id2),
        r1 != r2,
    ensures
        ({
            let a = arn7(p, r1, acct, id1, id2);
            let b = arn7(p, r2, acct, id1, id2);
            &&& !is_mr_arn(a)
            &&& !is_mr_arn(b)
            &&& a != b
            &&& !mrk_match(a, b)
            &&& !spec_valid_arn(a)
            &&& !spec_match(a, b)
            &&& parse_arn_parts(a) is Some
            &&& parse_arn_parts(b) is Some
            &&& parts_eq_except_region(parse_arn_parts(a)->Some_0, parse_arn_parts(b)->Some_0)
        }),
{
    let k1 = s_key_mrk().add(id1);
    assert(colon_free(k1)) by {
        assert forall|j: int| 0 <= j < k1.len() implies k1[j] != ':' by {
            if j >= 8 {
                assert(k1[j] == id1[j - 8]);
            }
        }
    }
    assert(colon_free(s_arn()));
    assert(colon_free(s_kms()));
    let sa = seq![s_arn(), p, s_kms(), r1, acct, k1, id2];
    let sb = seq![s_arn(), p, s_kms(), r2, acct, k1, id2];
    assert forall|i: int| 0 <= i < sa.len() implies colon_free(#[trigger] sa[i]) by {
        if i == 0 {
        } else if i == 1 {
        } else if i == 2 {
        } else if i == 3 {
        } else if i == 4 {
        } else if i == 5 {
        } else {
        }
    }
    assert forall|i: int| 0 <= i < sb.len() implies colon_free(#[trigger] sb[i]) by {
        if i == 0 {
        } else if i == 1 {
        } else if i == 2 {
        } else if i == 3 {
        } else if i == 4 {
        } else if i == 5 {
        } else {
        }
    }
    lemma_split_join(sa);
    lemma_split_join(sb);
    let a = arn7(p, r1, acct, id1, id2);
    let b = arn7(p, r2, acct, id1, id2);
    assert(split_colon(a) == sa);
    assert(split_colon(b) == sb);
    lemma_extra_colon_not_mr(a);
    lemma_extra_colon_not_mr(b);
    if a == b {
        assert(sa[3] == sb[3]);
    }
    lemma_non_mr_matches_only_itself(a, b);
    // parse_arn: splitn(6) joins pieces 5 and 6 back with ':'
    let last = k1.add(seq![':']).add(id2);
    let two = seq![k1, id2];
    assert(two.skip(1) =~= seq![id2]);
    assert(join_colon(seq![id2]) == id2);
    assert(join_colon(two) =~= last);
    assert(sa.skip(5) =~= two);
    assert(join_colon(sa.skip(5)) =~= last);
    assert(sb.skip(5) =~= two);
    assert(join_colon(sb.skip(5)) =~= last);
    assert(splitn6(a) =~= sa.take(5).push(last));
    assert(splitn6(b) =~= sb.take(5).push(last));
    assert(last.subrange(0, 8) =~= s_key_mrk()) by {
        assert forall|j: int| 0 <= j < 8 implies #[trigger] last.subrange(0, 8)[j] == s_key_mrk()[j] by {
            assert(last[j] == k1[j]);
            assert(k1[j] == s_key_mrk()[j]);
        }
    }
    assert(s_key_mrk().is_prefix_of(last));
    lemma_first_slash_key_mrk(last);
    assert(splitn6(a).len() == 6);
    assert(splitn6(b).len() == 6);
    assert(splitn6(a)[0] == s_arn());
    assert(splitn6(b)[0] == s_arn());
    assert(splitn6(a)[5] == last);
    assert(splitn6(b)[5] == last);
}

// ============================================================
// SECTION 12: Witnesses (the premises can be met; the two failing claims are false)
// ============================================================

/// One-character strings without ':' (the witnesses below use them).
proof fn lemma_colon_free_char(c: char)
    requires
        c != ':',
    ensures
        colon_free(seq![c]),
{
    assert forall|j: int| 0 <= j < seq![c].len() implies seq![c][j] != ':' by {
        assert(j == 0);
    }
}

/// `arn:<p>:kms:<r>:<acct>:alias/<id>`
pub open spec fn alias_arn(p: Str, r: Str, acct: Str, id: Str) -> Str {
    arn6(p, s_kms(), r, acct, s_alias().add(id))
}

/// F1 witness (the claim of `lemma_spec_identical_returns_true_EXPECTED_FAIL` is false). A valid
/// alias ARN `a` (aws-kms-key-arn.md :35-47, resource type `alias`) is identical to itself, so the
/// spec text returns true (:42), and the code returns false.
proof fn lemma_f1_witness(p: Str, r: Str, acct: Str, id: Str)
    requires
        colon_free(p),
        colon_free(r),
        colon_free(acct),
        colon_free(id),
        p.len() > 0,
        r.len() > 0,
        acct.len() > 0,
        id.len() > 0,
    ensures
        ({
            let a = alias_arn(p, r, acct, id);
            &&& is_alias_arn(a)
            &&& spec_valid_arn(a)
            &&& !spec_is_mrk_arn(a)
            &&& spec_match(a, a)
            &&& !mrk_match(a, a)
        }),
{
    let res = s_alias().add(id);
    assert(colon_free(res)) by {
        assert forall|j: int| 0 <= j < res.len() implies res[j] != ':' by {
            if j >= 6 {
                assert(res[j] == id[j - 6]);
            }
        }
    }
    lemma_arn6_split(p, s_kms(), r, acct, res);
    assert(colon_free(s_kms()));
    let a = alias_arn(p, r, acct, id);
    assert(res.subrange(0, 6) =~= s_alias());
    assert(s_alias().is_prefix_of(res));
    lemma_first_slash_alias(res);
    assert(res.len() >= 7);
    assert(split_once_or(res).1 == res.skip(6));
    assert(is_alias_arn(a));
    assert(spec_valid_arn(a));
    assert(split_once_or(res).0 == s_alias_word());
    assert(s_alias_word() != s_key());
}

/// F2 witness. Two MRK ARNs that differ only in the region and have an empty partition and an
/// empty account: the code returns true, the spec text returns false (an empty partition makes
/// neither a valid ARN, so neither is identified as an MRK ARN, and they are not identical).
proof fn lemma_f2_witness(r1: Str, r2: Str, id: Str)
    requires
        colon_free(r1),
        colon_free(r2),
        colon_free(id),
        r1 != r2,
    ensures
        ({
            let e = Seq::<char>::empty();
            let a = mrk_arn(e, r1, e, id);
            let b = mrk_arn(e, r2, e, id);
            &&& a != b
            &&& mrk_match(a, b)
            &&& !spec_match(a, b)
            &&& d2_empty_part(a, b)
        }),
{
    let e = Seq::<char>::empty();
    assert(colon_free(e));
    lemma_mrk_arn_split(e, r1, e, id);
    lemma_mrk_arn_split(e, r2, e, id);
    let a = mrk_arn(e, r1, e, id);
    let b = mrk_arn(e, r2, e, id);
    assert(split_colon(a)[3] == r1);
    assert(split_colon(b)[3] == r2);
    if a == b {
        assert(split_colon(a)[3] == split_colon(b)[3]);
    }
    assert(differs_only_in_region(a, b)) by {
        assert forall|i: int| 0 <= i < 6 && i != 3 implies #[trigger] split_colon(a)[i]
            == split_colon(b)[i] by {}
    }
    lemma_spec_mrk_iff_code(a);
    assert(!spec_fields_nonempty(a));
    lemma_code_vs_spec_text_exact(a, b);
}

/// F2 witness, the simplest instance. A valid configured MRK ARN `c` and the same ARN with an empty
/// region piece: the code returns true, the spec text returns false (an empty region makes the second
/// string no valid ARN). Only the stored side is malformed.
proof fn lemma_f2_witness_empty_region(p: Str, r: Str, acct: Str, id: Str)
    requires
        colon_free(p),
        colon_free(r),
        colon_free(acct),
        colon_free(id),
        p.len() > 0,
        r.len() > 0,
        acct.len() > 0,
    ensures
        ({
            let e = Seq::<char>::empty();
            let c = mrk_arn(p, r, acct, id);
            let st = mrk_arn(p, e, acct, id);
            &&& spec_is_mrk_arn(c)
            &&& !spec_is_mrk_arn(st)
            &&& mrk_match(c, st)
            &&& !spec_match(c, st)
        }),
{
    let e = Seq::<char>::empty();
    assert(colon_free(e));
    let c = mrk_arn(p, r, acct, id);
    let st = mrk_arn(p, e, acct, id);
    lemma_mrk_arn_split(p, r, acct, id);
    lemma_mrk_arn_split(p, e, acct, id);
    assert(colon_free(s_key_mrk().add(id))) by {
        assert forall|j: int| 0 <= j < s_key_mrk().add(id).len() implies s_key_mrk().add(id)[j]
            != ':' by {
            if j >= 8 {
                assert(s_key_mrk().add(id)[j] == id[j - 8]);
            }
        }
    }
    theorem_match_on_built_arns(
        p,
        r,
        acct,
        id,
        p,
        s_kms(),
        e,
        acct,
        s_key_mrk().add(id),
    );
    assert(st == arn6(p, s_kms(), e, acct, s_key_mrk().add(id)));
    lemma_spec_mrk_iff_code(c);
    lemma_spec_mrk_iff_code(st);
    assert(split_colon(c)[3] == r);
    assert(split_colon(st)[3] == e);
    assert(c != st) by {
        if c == st {
            assert(split_colon(c)[3] == split_colon(st)[3]);
        }
    }
}

/// Concrete instances with one-character parts. `exists` statements, so a reader can see that the
/// two claims below fail on a real input.
proof fn lemma_f1_claim_is_false()
    ensures
        exists|a: Str| !mrk_match(a, a) && spec_match(a, a),
{
    lemma_colon_free_char('a');
    lemma_colon_free_char('e');
    lemma_colon_free_char('1');
    lemma_colon_free_char('k');
    lemma_f1_witness(seq!['a'], seq!['e'], seq!['1'], seq!['k']);
}

proof fn lemma_f2_claim_is_false()
    ensures
        exists|a: Str, b: Str| mrk_match(a, b) && !spec_match(a, b),
{
    lemma_colon_free_char('e');
    lemma_colon_free_char('w');
    lemma_colon_free_char('k');
    assert(seq!['e'] != seq!['w']) by {
        assert(seq!['e'][0] != seq!['w'][0]);
    }
    lemma_f2_witness(seq!['e'], seq!['w'], seq!['k']);
}

/// Concrete positive witness: the same MRK ARN in two Regions matches, in both orders, and the two
/// strings are different.
proof fn witness_replica_in_other_region()
    ensures
        ({
            let p = seq!['a'];
            let acct = seq!['1'];
            let id = seq!['k'];
            let a = mrk_arn(p, seq!['e'], acct, id);
            let b = mrk_arn(p, seq!['w'], acct, id);
            &&& a != b
            &&& mrk_match(a, b)
            &&& mrk_match(b, a)
            &&& spec_match(a, b)
        }),
{
    lemma_colon_free_char('a');
    lemma_colon_free_char('1');
    lemma_colon_free_char('k');
    lemma_colon_free_char('e');
    lemma_colon_free_char('w');
    let p = seq!['a'];
    let acct = seq!['1'];
    let id = seq!['k'];
    let a = mrk_arn(p, seq!['e'], acct, id);
    let b = mrk_arn(p, seq!['w'], acct, id);
    lemma_mrk_arn_split(p, seq!['e'], acct, id);
    lemma_mrk_arn_split(p, seq!['w'], acct, id);
    assert(split_colon(a)[3] == seq!['e']);
    assert(split_colon(b)[3] == seq!['w']);
    if a == b {
        assert(split_colon(a)[3] == split_colon(b)[3]);
        assert(seq!['e'][0] == seq!['w'][0]);
    }
    theorem_match_on_built_arns(p, seq!['e'], acct, id, p, s_kms(), seq!['w'], acct, s_key_mrk().add(id));
    assert(b == arn6(p, s_kms(), seq!['w'], acct, s_key_mrk().add(id)));
    theorem_match_symmetric(a, b);
    lemma_code_vs_spec_text_exact(a, b);
    lemma_spec_mrk_iff_code(a);
    lemma_spec_mrk_iff_code(b);
    assert(spec_fields_nonempty(a));
    assert(spec_fields_nonempty(b));
}

// ============================================================
// SECTION 13: The two findings, as obligations Verus rejects on purpose
// ============================================================

/// F1 (EXPECTED FAIL, documented deviation). The first sentence of the spec's Implementation
/// section: "If both identifiers are identical, this function MUST return `true`"
/// (aws-kms-mrk-match-for-decrypt.md :42). The code returns false for two byte-equal alias ARNs
/// (mrk_match.rs:25-27, documented at :14-23). The lemma is left failing on purpose: not weakened,
/// not assumed, not commented out. `lemma_f1_claim_is_false` has an input on which it is false.
/// `lemma_mrk_match_identical` (copied from T03) gives the exact failing set: the identical
/// strings that are alias ARNs.
proof fn lemma_spec_identical_returns_true_EXPECTED_FAIL(a: Str)
    ensures
        mrk_match(a, a),
{
}

/// F2 (EXPECTED FAIL, reading-dependent). The code never returns true where the spec text returns
/// false. This is the claim that the code is no looser than the spec text read with
/// A_SPEC_INVALID_NOT_MRK. It fails on D2: two distinct ARNs with an empty partition, region or
/// account that differ only in the region (`lemma_f2_witness`). `lemma_code_vs_spec_text_exact`
/// gives the exact failing set. Left failing on purpose, like F1.
proof fn lemma_code_no_looser_than_spec_text_EXPECTED_FAIL(a: Str, b: Str)
    ensures
        mrk_match(a, b) ==> spec_match(a, b),
{
}


} // verus!

fn main() {}
