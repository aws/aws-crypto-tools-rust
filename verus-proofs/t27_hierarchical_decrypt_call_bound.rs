// =============================================================================
// VR-2026-T27 (rank 14 of the ranked table, TM-MPL-025 unconfirmed, TM-MPL-018): how many loop iterations, cache
//   reads and key store calls one `HierarchicalKeyring::on_decrypt` makes, as a function of the encrypted data key
//   (EDK) list it is given. `on_decrypt`'s EDK loop, `try_decrypt_edk` and `decrypt_edk_at_version`
//   (mpl/src/aws_kms/hierarchical_keyring.rs :734-802, :867-898, :901-959).
//
// Run:  ~/verus/verus verus-proofs/t27_hierarchical_decrypt_call_bound.rs
// This file is NOT part of any cargo build (it lives outside mpl/, prim/, esdk/).
//
// =============================================================================
// 0. WHAT THIS FILE IS (read this first)
// =============================================================================
// THIS IS A MODEL-LEVEL PROOF, NOT A PROOF OF THE SHIPPED CODE.
// It proves facts about a hand-written, re-typed model. Strings are `Seq<char>`, byte strings are `Seq<u8>`, the
// cache is a `Map`, the clock is one fixed reading, the key store, the cache put, `unwrap` and the UTF-8 decoder are
// function parameters, and the loop is a recursive spec function. The shipped code is native Rust and async, is not
// inside `verus!`, and is not compiled by Verus. Nothing here detects a later edit to mpl/. The link between model
// and code is the correspondence table in section 2, reviewed by a human.
//
// STATUS: PARTLY PROVED, relative to the model and to the hypotheses in section 4, and PROVISIONAL.
//     `verification results:: 51 verified, 1 errors`
// The one error is on purpose. Verus REJECTS the obligation
//     lemma_constant_bound_on_key_store_calls_EXPECTED_FAIL        (R7, finding F1)
// F1 is told once, in section 5. The obligation is not weakened, not assumed and not commented out. Everything else
// verifies. No other obligation is left failing, and none was invented.
// PROVISIONAL. TM-MPL-025 is unconfirmed: it rests on static reasoning, and no reproducer exists (a test that sends
// N EDKs with distinct unknown versions through a cache and counts key store calls and time). This file does not
// confirm it, does not show it is exploitable, and does not show it is mitigated. It states what the model counts.
// The target is rated 3.78 on the strength of a threat that may not hold, so the rank and this result are provisional
// until a reproducer exists.
//
// THE QUESTION AND THE ANSWER (model level, relative to section 4)
//   Let E be the EDK list given to `on_decrypt`, n = |E|. F is the set of EDKs of E that pass the three filter
//   tests (provider id "aws-kms-hierarchy", provider info that decodes, decoded info equal to the resolved branch key
//   id; T19). M is the set of EDKs of F whose ciphertext has at least 44 bytes (the version bytes ct[28..44] exist).
//   WHAT IS BOUNDED BY WHAT (PROVED in the model, for every list, every key store answer and every starting cache):
//     loop iterations                      <= n                    (R2; equal to n when no attempt succeeds)
//     `try_decrypt_edk` calls (attempts)   <= |F| <= n             (R2; equal to |F| when no attempt succeeds)
//     cache reads                          <= |M| <= |F|           (R2; an EDK of F with under 44 bytes makes none, R4b)
//     key store calls                      <= cache reads <= |M|   (R2), and at most 1 per attempt (R1)
//   WHAT THE CACHE AND THE PER-VERSION FALLBACK DO TO THE CALL COUNT. The fallback is the `_` arm of the match at
//   :926-956: on a cache miss, or an entry past its TTL, the keyring asks the key store for the branch key version
//   named by that one EDK (`get_branch_key_version`, :934-938) and puts the result in the cache (:941-953). In the
//   model that arm makes exactly one call and has no retry (R1). The cache can only lower the count:
//     * a usable entry, or a wrong-kind entry, makes no call (R4a);
//     * after a read whose key store call and put succeed, a second EDK that asks for the SAME request makes no call
//       (R4c), so, if the key store and the put always work, the calls are at most the number of DISTINCT cache
//       identifiers among the requests of M that were not already usable (R4e, which is at most |M|, R4f);
//     * a key store call that fails, or a put that fails, leaves the cache as it was, so the next EDK for the same
//       request calls again (R4d). Duplicates of one unknown version are read again, once per EDK (R6).
//     * the cache does not bound the count when the versions are all different: n EDKs naming n different versions
//       make n calls (R5), whatever the key store answers, provided the cache has no entry for those versions at the
//       start, `cid` is injective on the requests (A_CID_INJ) and no unwrap succeeds.
//   These are statements about the model's cache (a map that keeps what was put, read at one clock reading, A_CACHE_MAP
//   and A_ONE_READING). Eviction, a cache-level expiry, a storm-tracking cache, a clock that moves during the decrypt
//   and concurrent decrypts are not in the model (D14 to D16). The bound by |M| (R1, R2) does not use any fact about
//   which entries the cache holds, but the model has no eviction, so the proof does not cover it either.
//   NO CONSTANT BOUND (EXPECTED FAIL, R7): there is no K such that every list makes at most K calls. For every K, K+1
//   copies of one EDK whose version the key store does not know make K+1 calls (R6b), and for n up to 65535 (the
//   largest count the ESDK message format carries), n EDKs that name n different versions make n calls (R5, W1),
//   with R5's premises: no entry for those versions in the starting cache, `cid` injective on the requests
//   (A_CID_INJ) and no unwrap that succeeds (W1 discharges them for a toy `cid` and a constructed family).
//   WHAT THE ESDK SIDE DOES TO THAT CLAIM (code reading of the Rust ESDK on Mahnush_Verus; section 6 has the lines):
//   the MPL has no EDK-count limit of its own (H_NO_MPL_LIMIT). The ESDK reads the EDK count from the message header
//   as a u16 and checks it against `max_encrypted_data_keys` before the CMM, and so the keyring, is called
//   (H_ESDK_ORDER). That setting is optional and its default is no limit (H_ESDK_DEFAULT). So for a decrypt through
//   the Rust ESDK or its C++ shim, |E| is at most 65535 by the message format (H_FORMAT_U16) and at most `max` when the
//   caller sets one; with the default, only the format bound applies. For a direct caller of `on_decrypt` (the MPL
//   as a library) |E| is whatever the caller passes. The AWS Database Encryption SDK and the Amazon S3 Encryption
//   Client are not covered by an ESDK check; their code is not in this repository or in the ESDK clone, and whether they
//   have a limit of their own was not checked. So "no constant bound" is a statement about the MPL API. It is not
//   a statement about every deployment, and this file does not judge whether 65535 reads per decrypt is acceptable.
//
// MODEL BOUNDARY (decided here)
//   In : the EDK loop (:751-772) and its filter (:752-762), as T19's `passes`, `run` and `filt` COPIED, plus `walk`,
//        which is the same recursion with a cache and counters; the request one attempt makes (:879-894), as T19's
//        `req_of` COPIED; the cache read and its three outcomes (:926-945), as T14's `lookup` COPIED (`UseKey`,
//        `Fail`, `Refresh`); the key store call (:934-938) as the oracle `ks_ok`; the entry the keyring puts and the
//        put (:941-953), as T14's `keyring_entry` COPIED and the oracle `put_ok`; the cache as a map; `unwrap`
//        (:958) as the oracle `uw`; the counters `iters`, `tried`, `lookups`, `calls`.
//   Out: everything listed below, and the resolved id (taken as given), the AAD, wrap and unwrap as cryptography
//        (T04, T10), the cache identifier's injectivity (T13, BUG-06), which entry a keyring gets from a shared cache
//        (T13, T14), `on_encrypt`, the supplier, the ESDK, the CMM, wall-clock time, DynamoDB and KMS capacity and cost.
//   DROPPED BRANCHES (each is an exit or a step of the shipped code that the model does not represent as itself):
//     D1  :739-744   plaintext data key already present: `Err` before the loop. Model starts at the loop.
//     D2  :746-748   `resolve_branch_key_id` returns `Err` (supplier error, or neither id nor supplier :841-846).
//                    Model: the resolved id `id` is a parameter. The supplier call is one per decrypt (T19,
//                    H_RESOLVE_ONCE there) and is not a key store call.
//     D3  :923       the cache read returns `Err` (for example a throttling error from a storm-tracking cache).
//                    Model: `lookup` is total. Such an attempt would make no key store call, so it could only lower
//                    the counts, but that is not proved.
//     D4  :928       wrong-kind entry: `as_branch_key_materials(..)?` returns `Err`. Modeled: `Lookup::Fail`, no call.
//     D5  :938       key store `Err`. Modeled: `ks_ok` false, the attempt is `Err`, nothing is put.
//     D6  :946, :953 `CacheEntry` build `Err` and put `Err`. Collapsed into `put_ok` false (the attempt is `Err`,
//                    the cache is unchanged). The key store call has already happened.
//     D7  :945       `now + self.inner.ttl` panics when it overflows (T06, BUG-01, open). Model: `keyring_entry` is
//                    `None`, the attempt is `Err` after its key store call, the cache is unchanged and the loop goes
//                    on. The shipped panic would end `on_decrypt`. This continuation is a modeling choice.
//     D8  :958       `unwrap` `Err`. Modeled: `uw` false.
//     D9  :766-768   `add_data_key(..)?` can still fail after a successful unwrap. Model: that attempt is the winner.
//                    The loop has ended either way (as T19 D5).
//     D10 :781-801   the error kind, the collected errors, and `NoMatchingDataKey`'s `DataKeyInfo` list built from
//                    all of E (:784). That is O(n) work and memory per failed decrypt, not a key store call. Not modeled.
//     D11 :897       `at_branch_key_version` error decoration. Not modeled.
//     D12 :889-892   `.expect("16-byte slice ..")` cannot fail after the length test at :879. Not modeled (T16, as T19 D8).
//     D13 :989-995   the TTL gate is T14's copied `within_limits`; the builder's checks on the TTL (T14) are not modeled.
//     D14 storm tracking. `StormTrackingCmc::get_cache_entry` can make a getter wait, mark an in-flight slot or return
//                    `Err` (mpl/src/cmc/storm_tracking.rs `classify_and_mark` :264, `DEFAULT_STORM_FAN_OUT` = 20 :115).
//                    That is T21 (g) and (h) and the TM-MPL-018 part of the target. Not modeled.
//     D15 the clock. One reading `now` for the whole decrypt (A_ONE_READING). In the shipped code the TTL gate reads
//                    `SystemTime::now()` at :990 and each put at :941. A decrypt that lasts longer than the TTL lets
//                    entries expire between two attempts.
//     D16 concurrency and eviction. Other threads, other keyrings on a shared cache, LRU eviction and the cache's own
//                    expiry can add, change or remove entries between two attempts. The model's cache changes only by
//                    the keyring's own puts (A_CACHE_MAP).
//     D17 key store internals. One `KeyStore` call is, for `DynamoDbKeyStore`, a DynamoDB read and a KMS decrypt
//                    (branch_key_store.rs :837-847). A user-written `KeyStore` is arbitrary. Neither is counted
//                    (H_STORE_COST).
//
// INDEX OF HYPOTHESES AND ASSUMPTIONS (definitions in section 4)
//   ASSUMED (premise or definition, not proved here):
//     A_STR                strings are `Seq<char>` (inherited from T19, T01)
//     A_UTF8               `dec` is any function from bytes to `Option<Str>` (T19; here only the filter reads it)
//     A_CID                `cid(q)` is a function of the request: the identifier of one keyring, fixed partition
//                          and name. Nothing else is assumed unless a lemma says so (A_CID_INJ)
//     A_CID_INJ            `cid` is injective on requests that carry the resolved id (premise of R5; W1 proves it for
//                          the toy `cid`). For the shipped identifier it follows from T13's preimage shape,
//                          A_DIGEST_CR and an injective version text; not proved here
//     A_DIGEST_CR          SHA-384 is collision resistant (inherited from T13, where it is a function `h`; T27 does not
//                          model it and uses it only in the sentence on A_CID_INJ above, so no theorem here uses it)
//     A_KS_ORACLE          whether the key store call succeeds is a predicate `ks_ok` of the request alone
//     A_PUT_ORACLE         whether the entry build and the put succeed is a predicate `put_ok` of the request alone
//     A_UNWRAP_ORACLE      whether `unwrap` succeeds is a predicate `uw` of the EDK alone (as T19's A_ORACLE_PER_EDK
//                          for this one step; the materials it receives and the encryption context are not inputs)
//     A_ONE_READING        one clock reading `now` for the whole decrypt (D15)
//     A_CACHE_MAP          the cache is a map that holds the last entry put at an identifier; nothing else changes
//                          it during the decrypt, nothing evicts, `get_cache_entry` never errs or waits (D3, D14, D16)
//     A_STORE_WORKS        `store_works(env)`: for every request the key store call and the put succeed and `now + ttl`
//                          does not overflow (premise of R4e only)
//     A_TIME               `env_wf(env)`: the time premises of T14, copied with its time model: A_TIME_RANGE,
//                          A_ELAPSED_FITS (`range_fits`), A_NOW (`time_wf`) and H_DUR_WF (`dur_wf`) (premise of R4c, R4e)
//   CODE READING (a claim about shipped code, std or a crate, checked by a human at the lines named):
//     H_MODEL_MATCH        the model functions follow the lines named in section 2
//     H_FILTER_BEFORE_CALLS an EDK that fails the filter is skipped by a `continue` (:753, :757, :761) before the only
//                          call in the loop body (:764), so it makes no cache, key store or unwrap call (as T19)
//     H_LOOP_SHAPE         `for edk in &encrypted_data_keys` (:751) walks the owned list once, front to back; the list
//                          is not changed inside the loop; the body ends by `continue`, by the `return` at :768, by an
//                          early `Err` return at :767 (D9) or by reaching the next iteration (:770)
//     H_ONE_CALL_SITE      the only call in the loop body is `try_decrypt_edk` (:764), which calls
//                          `decrypt_edk_at_version` once (:895), which has one key store call site (:931-938), in the
//                          `_` arm, with no loop, retry or recursion around it. `try_decrypt_edk` and
//                          `decrypt_edk_at_version` have one caller each; `get_branch_key_version()` is called once in
//                          the keyring (:934). Checked by grep. This is what lets "at most one call per attempt" stand
//                          for any cache and any clock, which the model alone does not show
//     H_NO_MPL_LIMIT       `mpl/src` has no limit on the EDK count (grep for `max.*encrypted.data.keys`, `max_edks`,
//                          `maxEncryptedDataKeys` finds nothing), and `on_decrypt` does not check the length of its
//                          input list
//     H_STORE_COST         the cost of one key store call is not counted (D17)
//     H_RESOLVE_ONCE       `resolve_branch_key_id` is called once per operation, before the EDK loop, and neither
//                          `try_decrypt_edk` nor `decrypt_edk_at_version` calls it (inherited from T19; used only in
//                          D2, which says the supplier call is not a key store call and happens once per decrypt)
//     H_VER_TEXT           the version text of a request is a function of the 16 bytes ct[28..44] (`uuid_16_bytes_to_str`
//                          :644-646), so equal bytes give equal requests (as T19)
//     H_CACHE_GET          `put_cache_entry` replaces the entry at the identifier and `get_cache_entry` returns the entry
//                          last put or none (T14), for `LocalCmc`; a user cache is arbitrary
//     H_STD_*              the std facts of the copied time model (T14, T06): H_STD_UNIX, H_STD_SUB, H_UNWRAP_OR,
//                          H_DUR_ORD, H_DUR_WF. They matter only to the TTL gate and the entry's expiry
//   CODE READING OF THE ESDK (the relationship, section 6; not premises of any theorem):
//     H_ESDK_ORDER         the ESDK decrypt parses the header, and so checks the EDK count, before it asks the CMM for
//                          materials (esdk/src/decrypt.rs :252-253 before :274)
//     H_ESDK_DEFAULT       `max_encrypted_data_keys` is `Option<NonZeroUsize>`, default `None`, optional (esdk/src/config.rs)
//     H_FORMAT_U16         the EDK count in the ESDK message header is read as a u16 (esdk/src/message/encrypted_data_keys.rs :154)
//
// NAMING. `theorem_*` is the main result of an R item. `lemma_*` is a helper, a link, a corollary or a counterexample.
// `lemma_*_EXPECTED_FAIL` is an obligation that fails on purpose. `witness_*` shows that premises are satisfiable or
// gives a concrete case.
//
// WHAT IS PROVED (relative to the model and to the hypotheses in section 4)
//   R1  theorem_attempt_makes_at_most_one_call   one attempt makes at most one cache read and at most one key store
//                                 call, and a call only after a read. A read happens exactly when the ciphertext has at
//                                 least 44 bytes; a call exactly when there is a request and the lookup is `Refresh`.
//   R2  theorem_loop_counts_bounded_by_edk_list (with lemma_filt_len_le and lemma_m_len_le_filt)
//                                 for every EDK list, every set of oracles and every starting cache: iterations <= n;
//                                 attempts <= iterations and <= |F|; cache reads <= attempts and <= |M|; key store
//                                 calls <= cache reads; |M| <= |F| <= n; with no winner, iterations == n and attempts ==
//                                 |F|; a winner passes the filter and is in the list.
//       lemma_filtered_out_edks_make_no_call (R2b)   a list in which no EDK passes the filter: iterations == n, and no
//                                 attempt, read or call, cache unchanged.
//   R3  lemma_no_unwrap_matches_t19_run   with no unwrap that succeeds there is no winner, `tried` equals the length
//                                 of the attempted list of T19's `run` (with an always-false success oracle) and `lookups`
//                                 equals the length of its request list. This ties the counters to the copied T19 loop.
//   R4a lemma_hit_makes_no_call   a usable or wrong-kind entry: one read, no call, cache unchanged.
//   R4b lemma_short_ciphertext_makes_no_call   an EDK of under 44 bytes that passes the filter: no read, no call, `Err`.
//   R4c lemma_read_then_hit       after one attempt whose key store call and put succeed, a second attempt for the same
//                                 request makes no call (A_TIME; premises on the oracles and on the entry).
//   R4d lemma_failed_read_is_repeated   after a failed key store call or put, the cache is unchanged and a second attempt
//                                 for the same request, at that cache, makes one more call.
//   R4e theorem_working_store_calls_bounded_by_distinct_identifiers
//                                 given A_STORE_WORKS and A_TIME: calls <= the number of distinct cache identifiers
//                                 (counted by first occurrence, `new_ids`) among the requests of M that are not already
//                                 usable in the cache. Holds with or without a winner.
//   R4f theorem_distinct_bound_refines_m_bound (with lemma_new_ids_le_len, lemma_cids_len_is_m_len)
//                                 that number is at most |M|.
//   R5  lemma_n_distinct_versions_make_n_calls (with lemma_distinct_keys_each_call)
//                                 n EDKs in M whose version bytes ct[28..44] are pairwise different, `cid` injective on
//                                 requests with the resolved id, an empty cache and no successful unwrap: n iterations,
//                                 n attempts, n reads and n key store calls, for any `ks_ok` and `put_ok`.
//   R6  lemma_duplicates_of_unknown_version_make_n_calls
//                                 n copies of one EDK of M whose request the key store fails, at a cache with no entry for
//                                 it: n iterations, n reads, n calls, cache unchanged, for every n.
//       lemma_no_constant_bound_when_reads_fail (R6b)   for every K, K+1 copies make more than K calls.
//   R7  lemma_constant_bound_on_key_store_calls_EXPECTED_FAIL   FAILS ON PURPOSE. Finding F1 (section 5).
//   W1  witness_n_distinct_versions_make_n_calls   an explicit family of n EDKs naming n different versions, n <= 65535,
//                                 with a key store that knows every version and with one that knows none: n calls.
//   W2  witness_three_distinct_versions   W1 at n = 3.
//   W3  witness_expected_fail_premises_hold_and_claim_is_false   the premises of R7 hold for a concrete input, and for
//                                 that input no K bounds the calls of every list.
//   W4  witness_same_version_twice_one_call   the same EDK twice, key store knows the version: one call.
//   W5  witness_same_unknown_version_twice_two_calls   the same EDK twice, key store knows no version: two calls.
//   W6  witness_short_ciphertext_example   a 43-byte ciphertext that passes the filter: one attempt, no read, no call.
//   W7  witness_success_ends_the_loop   with an unwrap that succeeds, three EDKs naming three versions make one iteration,
//                                 one attempt, one read, one call; the winner is the first EDK.
//   W8  witness_new_ids_counts_first_occurrences   the identifier count of the same EDK twice is 1, of two different versions 2
//                                 (with lemma_new_ids_two).
//   W9  witness_non_matching_edks_make_no_call   three EDKs that each fail one filter test (provider id, decoded id, no decoding):
//                                 three iterations, no attempt, no read, no call.
//
// WHAT IS NOT PROVED / WHAT THIS DOES NOT SHOW
//   * That the shipped code has any of these properties (model level only; H_MODEL_MATCH, H_ONE_CALL_SITE).
//   * That TM-MPL-025 is real, exploitable, or mitigated. It is unconfirmed (no reproducer). The proof counts calls in
//     a model; it does not measure time, DynamoDB or KMS load, or cost (D14, D17).
//   * That a cache entry survives between two attempts in a deployment (eviction, cache expiry, a clock that moves,
//     concurrent decrypts: D15, D16), or that a storm-tracking cache lets all attempts through (D14, T21).
//   * That the cache read cannot fail or wait (D3, D14). A failing read only removes that attempt's key store call;
//     that it can only lower the counts is not proved.
//   * Anything about the cache identifier's injectivity beyond the premise A_CID_INJ (T13, BUG-06) or about which
//     BranchKey entry a keyring gets from a shared cache (T13, T14).
//   * That a given list of n EDKs arrives at the keyring. The sender of a ciphertext controls the count, each EDK's
//     provider id, info and ciphertext (including ct[28..44]) up to what the transport allows; how the list reaches
//     `on_decrypt` is the ESDK or the caller (section 6).
//   * What the ESDK's check does at runtime, or that it runs before the keyring (H_ESDK_ORDER is code reading; the
//     ESDK proof VR-007 does not prove the order).
//   * That a cap, a budget, de-duplication or a negative cache would be correct, or which to choose (owner decision).
//   * That the spec is or is not violated. The spec sentence :242 requires an attempt for each EDK in the filtered
//     set and states no bound (O2).
//   * Any property of the version text (T10), the AAD, the wrap or unwrap (T04), or panics (T06, T16).
//
// =============================================================================
// 1. SOURCE MODELED  (repo esdk-native-mpl, branch MPL-Verus, HEAD f85c419; mpl/, prim/, esdk/ unchanged by this work)
// =============================================================================
//   mpl/src/aws_kms/hierarchical_keyring.rs (md5 14d3f10c7ae8788f3819369909dc97a3, the file T19 modeled)
//     :644-646   uuid_16_bytes_to_str
//     :734-802   on_decrypt: destructure :735-738, plaintext data key guard :739-744, resolve :746-748, loop :751-772,
//                filter :752-762, attempt :764, `Ok` arm :765-769, `Err` push :770, `NoMatchingDataKey` :781-786 (the
//                `DataKeyInfo` list :784), `all_failed` :798-801
//     :807, :813, :817   KEY_PROVIDER_ID_HIERARCHY, CIPHERTEXT_VERSION_OFFSET, CIPHERTEXT_VERSION_LEN
//     :867-898   try_decrypt_edk: the 44-byte test :879-888, the version slice :889-892, the version text :894, the
//                call to `decrypt_edk_at_version` :895-897
//     :901-959   decrypt_edk_at_version: cache identifier :908-914, cache read :916-924, the match :926-956 (TTL gate
//                arm :927-929, `_` arm :930-955), key store call :931-939 (`get_branch_key_version` :934, `.send()` :937,
//                `?` :938), entry :941-946 (`now` :941, `now + ttl` :945), put :947-953, `unwrap` :958
//     :989-995   cache_entry_within_limits; :1000-1008 as_branch_key_materials
//   mpl/src/key_store/branch_key_store.rs (md5 7d555128683db45dc6a2bc30b2805dd7) :827-859 get_branch_key_version
//     (`fetch_record` :837, `decrypt_branch_key` :839-847)
//   mpl/src/cmc/storm_tracking.rs (md5 64fd046653b87358a21b21e6d0035ed6) :115, :264 (cited, not modeled)
//   Spec: spec/framework/aws-kms/aws-kms-hierarchical-keyring.md :242 (OnDecrypt attempts each EDK of the filtered set,
//     one at a time); spec/client-apis/client.md :25-26 (no maximum given: no limit on the number of EDKs, aside from the
//     message format).
//   Tests (not proofs): mpl/tests/test_aws_kms_hierarchical_keyring.rs (md5 5b642998aaecd0a723f31327f4e0acba)
//     `on_decrypt_caches_branch_key_after_key_store_call` :1772-1807 (one EDK decrypted twice: one key store call, then
//     a cache hit); `FakeKeyStore` counts calls (:1306-1325, :1383); the one test with several EDKs,
//     `on_decrypt_with_several_failing_edks_aggregates_without_a_single_cause` :1998, uses ciphertexts of 4 and 8 bytes
//     (built at :2005 and :2011), which fail before any key store call. mpl/tests/test_keyring_memory.rs :4 (a message can list up to 65,535 EDKs;
//     those tests check memory, not key store calls). No test passes several EDKs that reach the key store, so no test
//     asserts a bound on key store calls.
//   Docs: docs/mpl-verification-targets.md (T27 entry), docs/mpl-verification-targets/01-threat-driven.md (T27),
//     docs/mpl-threat-model.md (TM-MPL-025).
//
// =============================================================================
// 2. CORRESPONDENCE TABLE (model item  <->  shipped code)
// =============================================================================
//   model                    shipped
//   -----------------------  -----------------------------------------------------------------------------
//   Str, Bytes               `String`/`&str`; `Vec<u8>`/`&[u8]`. COPIED (T19, T14).
//   Edk {pid, info, ct}      `EncryptedDataKey` (encrypted_data_key.rs :14-26). COPIED from T19.
//   hier_id, ver_off,        KEY_PROVIDER_ID_HIERARCHY :807, CIPHERTEXT_VERSION_OFFSET :813, _LEN :817. COPIED.
//   ver_len
//   passes(dec, id, e)       the three `continue`s :752-754, :756-758, :760-762. COPIED from T19.
//   Req, req_of              the arguments of the cache identifier and of the key store call; `None` is the early `Err`
//                            :879-888. COPIED from T19.
//   run, filt, opt_seq,      the loop :751-772 with an abstract success oracle; the EDKs that pass; helpers. COPIED
//   reqs_of, Run             from T19. Used here only by R3 (`run`, `opt_seq`) and R2 (`filt`).
//   Dur, Time, Range,        std time types and the clock model. COPIED from T14 (which copied T06).
//   unix64, within_limits    cache_entry_within_limits :989-995.
//   Kind, Entry,             `CachedMaterials` and `CacheEntry`; the entry the keyring puts :941-946. COPIED from T14.
//   keyring_entry
//   Gate, as_branch_key_     as_branch_key_materials :1000-1008. COPIED from T14.
//   materials
//   Cache, Lookup, lookup    the cache seen through `get_cache_entry`/`put_cache_entry`; the match :926-956. COPIED.
//   lemma_refresh_then_use   T14's R8d, COPIED. Used by R4c and R4e.
//   Env                      the parameters of one decrypt (see its doc comment). NEW.
//   attempt                  `try_decrypt_edk` + `decrypt_edk_at_version` for one EDK that passed the filter
//                            :867-959, with the oracles. NEW.
//   walk                     the `for` loop :751-772, with the cache and the counters. NEW.
//   m_len, cids, new_ids     |M|; the cache identifiers of M's requests; the count of first occurrences. NEW.
//   rep, fam, ct_of,         example lists (n copies; n EDKs naming n versions) and a toy parameter set. NEW.
//   toy_env, dec_toy ...
//
// COPIED, VERBATIM (checked by .agents/tasks/mpl-batch6-proofs/t27-copy-check.py; each copy is a COPY, not an import:
//   this file does not `use` T14 or T19, and a later edit to either does not change this file)
//   from t19_hierarchical_branch_key_binding.rs: line 500 (`Str`), lines 806-824 (Edk, hier_id, ver_off, ver_len),
//     lines 853-956 (passes, Req, req_of, opt_seq, reqs_of, Run, run, filt).
//   from t14_hierarchical_cache_gates.rs: lines 427-581 (the time model: ns, Dur, Time, Range, unix64, dur_wf, dur_zero,
//     dn, tn, time_wf, dur_max, st_checked_add, time_of_ns, dur_of_ns, range_fits, duration_since, elapsed, dur_le,
//     within_limits, within_limits_a1e23d7, and the lemmas lemma_unix64_fits, lemma_time_of_ns, lemma_elapsed,
//     lemma_dur_le_iff, theorem_gate_exact); lines 802-826 (Kind, Entry, keyring_entry); lines 912-982 (Gate,
//     as_branch_key_materials, theorem_kind_gate, Bytes, Cache, Lookup, lookup, theorem_lookup_characterization);
//     lines 1026-1053 (lemma_refresh_then_use).
//   Copied and not used by any T27 definition, theorem or witness (kept so that the blocks stay verbatim):
//     `reqs_of`, `time_of_ns`, `lemma_time_of_ns`, `within_limits_a1e23d7`, `theorem_kind_gate`,
//     `theorem_lookup_characterization`. (`Run` is used by `run`; `Kind` and `Gate` are used by the copied
//     `as_branch_key_materials`, which the copied `lookup` calls; the rest of the time model is reached through
//     `lookup`, `keyring_entry` and `lemma_refresh_then_use`.)
//   Doc comments inside the copied blocks name hypotheses and items that T27 does not use as premises: from T14,
//     A_ONE_READING (T27 has its own, same meaning), A_TIME_RANGE, A_ELAPSED_FITS, A_NOW, H_STD_UNIX, H_STD_SUB,
//     H_UNWRAP_OR, H_DUR_ORD, H_DUR_WF, H_CACHE_GET, BUG-09, BUG-01, F1 of T14 and R-numbers of T14 (R1, R4, R6, R8d);
//     from T19, A_ORACLE_PER_EDK, A_UTF8, H_SAME_ARGS, H_VER_TEXT, BUG-05(b). They are left as copied and are NOT
//     the T27 numbering. The T27 premises are the A_* and H_* of the index above. T14's F1 (a creation time in the
//     future counts as fresh) is a different finding from T27's F1.
// RETYPED OR NEW HERE: everything else in this file.
// NOT COPIED: T19's `resolve`, `decrypt`, `Outcome`, `emit` and its lemmas (not needed: the resolved id is a
//   parameter), T13's identifier definitions (`cid` is a parameter), T14's `Op`/`apply` and the shared-cache part,
//   T14's `generate_partition_id`. T21 (storm tracking) is cited, not modeled.
//
// =============================================================================
// 3. HOW THE COUNTS ARE BUILT (code reading, with the model item that carries it)
// =============================================================================
//   per loop iteration   skipped (no call) if the EDK fails a filter test (:752, :756, :760); otherwise ONE
//                        `try_decrypt_edk` (:764). The iteration count is the number of EDKs visited (H_LOOP_SHAPE).
//   per attempt          ciphertext under 44 bytes: no read, no call (:879-888). Otherwise ONE cache read (:916-924) and,
//                        only in the `_` arm (:930-955), ONE key store call (:934-938) (H_ONE_CALL_SITE).
//   what the sender sets the number of EDKs (n), each EDK's provider id, provider info and ciphertext, including the
//                        16 version bytes at ct[28..44] (:889-894). An EDK that names the keyring's own branch key id
//                        and has at least 44 bytes of ciphertext costs one cache read and, on a miss, one key store
//                        call (T19 R4, BUG-05(b)). The versions are chosen by the sender and are not checked
//                        against anything before the key store is asked.
//   what the loop does   `try_decrypt_edk` errors are collected (:770) and the loop goes on, so a failed attempt does not
//   not do               stop the loop. Nothing in the loop counts, caps or de-duplicates the attempts.
//   what the key store   a successful call is cached (:947-953). A failed call is not (`?` at :938 returns before the
//   result does          put). So the cache holds versions that were read, not versions that were asked for.
//
// =============================================================================
// 4. HYPOTHESES AND EVIDENCE LEVELS
// =============================================================================
//  Evidence levels used in this file:
//    PROVED        machine-checked by Verus in this file, relative to the model and to the hypotheses
//    ASSUMED       taken as a premise or a definition; not proved here (A_*)
//    CODE READING  a claim about shipped code, std or a crate that Verus does not see (H_*); checked by a human
//                  reading the source at the lines named
//  No `assume`, `admit`, `external_body`, `external`, `assume_specification` or `#[verifier..]` attribute is written
//  in this file, and there is no uninterpreted spec function. `dec`, `cid`, `ks_ok`, `put_ok`, `uw` and `pl` are fields
//  of the parameter `Env` and are constrained only by the `requires` of the lemmas that name them. The trusted base is
//  Verus, Z3 and the vstd axioms for Seq, Set and Map.
//
//  A_STR (ASSUMED, inherited from T19 and T01). Strings are `Seq<char>`. The model does not use that a Rust `String` is
//    valid UTF-8 except through `dec`.
//  A_UTF8 (ASSUMED, as T19). `dec` stands for `std::str::from_utf8`. In T27 only the copied filter `passes` reads it.
//    The counts are bounded for every `dec`, so no property of UTF-8 is used.
//  A_CID (ASSUMED). `cid(q)` is the cache identifier of the request `q` (:908-914) for ONE keyring, whose partition id
//    bytes and logical key store name are fixed (H_MODEL_MATCH). It is a function: the same request gives the same
//    identifier. R1, R2, R4a to R4d and R6 use nothing else.
//  A_CID_INJ (ASSUMED). `cid_inj(env, id)`: two requests with the resolved id and the same identifier are equal. It is
//    a premise of R5 (it turns "different version bytes" into "different identifiers"). W1 discharges it for the toy
//    `cid` (`q.ver`). For the shipped identifier it needs T13's preimage shape (id, then the version text, are the last
//    fields, so the preimage differs when the version text differs, if the earlier fields are fixed), A_DIGEST_CR (T13) and
//    that the version text is an injective function of the 16 bytes (H_VER_TEXT). None of that is proved here.
//  A_KS_ORACLE (ASSUMED). `ks_ok(q)` says whether the key store call for the request `q` returns `Ok`. It is a predicate
//    of the request alone. A key store whose answer for the same request changes during one decrypt (a record created
//    between two attempts) is not in the model. R1, R2, R4a, R4b, R5 hold for every `ks_ok`.
//  A_PUT_ORACLE (ASSUMED). `put_ok(q)` says whether building the entry and the put succeed. Same shape as A_KS_ORACLE.
//  A_UNWRAP_ORACLE (ASSUMED). `uw(e)` says whether `branch_key_wrap::unwrap` returns `Ok` for the EDK `e`, when the
//    attempt reaches it. The shipped result also depends on the materials (from the cache or the key store) and on the
//    encryption context (the AAD, :958); the model does not take them. Two attempts at the same EDK cannot differ in
//    the model. R1 and R2 hold for every `uw`; R3, R5 and R6 take `uw` always false (no attempt wins).
//  A_ONE_READING (ASSUMED, a modeling choice). `env.now` is the one clock reading used by every TTL gate and every put of
//    the decrypt. In the shipped code the gate reads `SystemTime::now()` at :990 and each put at :941 (D15). R4c and
//    R4e need it: an entry put at `now` is read as fresh at `now`. R1, R2, R4a, R4b, R4d, R5, R6 hold for every `now`
//    but still only for one reading per decrypt.
//  A_CACHE_MAP (ASSUMED). The cache seen by one decrypt is the map of T14: `lookup` reads the last entry put at an
//    identifier, and the only writes are the keyring's own puts, one per successful attempt. No eviction, no cache-level
//    expiry, no storm-tracking wait or error, no other writer or thread (D3, D14, D16). H_CACHE_GET is the code reading
//    behind it for `LocalCmc`.
//  A_STORE_WORKS (ASSUMED, a premise of R4e only). For every request, `ks_ok` and `put_ok` hold and `keyring_entry`
//    is `Some` (the add `now + ttl` does not overflow, T06). W's `lemma_toy_env_premises` shows it holds for the toy
//    parameters. Without it R4e fails: R4d is the counterexample.
//  A_TIME (ASSUMED, copied with T14's time model, premise of R4c and R4e). `env_wf(env)` is `range_fits` (the difference of
//    two instants fits a Duration, A_ELAPSED_FITS; true exactly for the 64-bit Unix range, T14 `lemma_unix64_fits`),
//    `time_wf` of `now` (A_NOW and A_TIME_RANGE) and `dur_wf` of the TTL (H_DUR_WF). The shipped TTL is a `Duration`.
//  H_MODEL_MATCH (CODE READING). The model functions perform, in the same order, the steps of the lines named in
//    section 2. Checked by reading. Not machine-checked.
//  H_FILTER_BEFORE_CALLS (CODE READING, as T19). In the loop body the three tests are `continue` at :753, :757 and
//    :761, and the first call is `try_decrypt_edk` at :764. Nothing between :752 and :762 calls the cache, the key
//    store or `unwrap`. `walk` skips an EDK that fails `passes` without a call; that the shipped loop does so rests on
//    this reading.
//  H_LOOP_SHAPE (CODE READING). The list is the owned `Vec` taken out of the input at :735-738 and iterated by shared
//    reference at :751; nothing in the body pushes to it. The body has no other loop.
//  H_ONE_CALL_SITE (CODE READING). See the index. Grep: `get_branch_key_version()` in mpl/src and esdk/src is at :934 in
//    the keyring, and at key_store/client_impl.rs :363 and :459 (the key store's own client builder, not the keyring).
//    `try_decrypt_edk(` is at :764 (call) and :867 (definition); `decrypt_edk_at_version(` at :895 and :901. The call at
//    :934-938 is inside the `_` arm and is followed by `?`. No retry, loop or recursion encloses it in the keyring. The key
//    store client may retry inside; that is below the `KeyStore` trait call and not counted (H_STORE_COST).
//  H_NO_MPL_LIMIT (CODE READING by grep). `git grep -n -i 'max.*encrypted.data.keys\|max_edks\|maxEncryptedDataKeys'
//    f85c419 -- mpl/src` finds nothing. `on_decrypt` (:734-802) takes the list from the input and iterates it with no
//    length test.
//  H_STORE_COST (CODE READING). One call of `DynamoDbKeyStore::get_branch_key_version` reads one DynamoDB item
//    (`fetch_record`, :837) and, for an existing record, decrypts the branch key with KMS (:839-847). The model counts
//    calls to the `KeyStore` trait, not those two.
//  H_VER_TEXT, H_CACHE_GET, H_STD_* (CODE READING, as in T19 and T14; see their headers).
//  H_ESDK_ORDER, H_ESDK_DEFAULT, H_FORMAT_U16 (CODE READING, ESDK; section 6 has the lines).
//
// =============================================================================
// 5. FINDINGS AND OBSERVATIONS
// =============================================================================
//  F1 (FINDING, EXPECTED_FAIL obligation `lemma_constant_bound_on_key_store_calls_EXPECTED_FAIL`; provisional because
//    TM-MPL-025 is unconfirmed). No constant bound on the key store calls of one decrypt follows from the code, in the
//    model.
//    Code (CODE READING): the MPL has no limit on the EDK count (H_NO_MPL_LIMIT); each EDK in F with at least 44 bytes
//    costs one cache read and, on a miss, one key store call (H_ONE_CALL_SITE); a failed call is not cached (`?` at :938
//    before the put at :947-953), and there is no per-decrypt budget and no de-duplication in the loop.
//    Model (PROVED): R2 gives calls <= |M| <= n, so the bound is the list. R5 and R6 give the matching lower side: n
//    EDKs naming n different versions make n calls (under R5's premises: no entry for those versions in the starting
//    cache, `cid` injective on the requests, no successful unwrap; n <= 65535 for the explicit family W1); n copies of one unknown
//    version make n calls for every n. So no K bounds the calls of every list: the claim of R7 is false in the model.
//    What F1 is. It is the property the T27 target asks the proof to state ("no bound on key store reads that is
//    independent of the sender-chosen |E|"). It is a statement about the MPL API on its own.
//    What F1 is not. It is not shown to be exploitable here. It is not a violation of a spec sentence (O2). It does not say
//    a deployment is affected: the ESDK narrows |E| in the cases listed in section 6, and a service that decrypts only its
//    own ciphertext does not meet a hostile list. It does not say the threat is confirmed or mitigated.
//    What would change it. A bound in the MPL on the list or on the reads of one decrypt. That is a change under mpl/,
//    which this task does not make, and an owner decision.
//  O1 (observation, what the cache does not do). The cache is written only after a successful key store read (:938 then
//    :947-953). A version the key store does not know is asked again for each EDK that names it (R6, W5). This is the
//    "no negative cache" of the target text. Under A_STORE_WORKS, duplicates of a known version are read once (R4e, W4).
//  O2 (observation, spec). aws-kms-hierarchical-keyring.md :242 says that for each EDK in the filtered set OnDecrypt MUST
//    attempt to decrypt it, one at a time, and the spec states no bound. spec/client-apis/client.md :25-26 says that with
//    no maximum configured there is no limit on the number of EDKs aside from the message format. The result F1 does not
//    depend on reading these sentences as a requirement or as a permission. It is a statement about the code.
//  O3 (observation, BUG-05(b)). A ciphertext of 44 to 59 bytes is long enough to make a request (R1; the length test at
//    :879 against `unwrap`'s test in branch_key_wrap.rs, see T19 O4). So the sender's cost per EDK is small.
//  O4 (observation, tests). `on_decrypt_caches_branch_key_after_key_store_call` (:1772-1807) checks one call then a hit for
//    one EDK decrypted twice. No test passes several EDKs that reach the key store, so no test asserts any bound on the calls
//    of one decrypt (see section 1).
//  O5 (observation, the same input as T19 O2). On decrypt the list comes from the message and is not authenticated until a data
//    key is recovered. The sender chooses the count and the version bytes. That is why the TM-MPL-025 attacker is the ciphertext
//    submitter (TA8 in the threat model).
//
// =============================================================================
// 6. RELATIONSHIP TO THE ESDK PROOFS AND OVERLAP INSIDE THIS REPOSITORY
// =============================================================================
//  ESDK side (read-only; the clone /Users/mahnush/Desktop/ESDK-Rust-Verus/aws-crypto-tools-rust, branch Mahnush_Verus).
//  The lines below were read at local HEAD 29c47cd8 (equal to origin/Mahnush_Verus then). `git diff` of esdk/, prim/,
//  verification/ and mpl/ is empty between 29c47cd8 and each of 7118d038, 34cf0cc and the later local HEAD b1c476e4
//  (docs commits only). The notes are .agents/tasks/mpl-batch6-proofs/esdk-relationships-t22-t27.md. Paths below are in
//  that clone.
//  VR-007 (EDK count validation). In-crate `edk_count_check`, esdk/src/message/header.rs :36-54: `Empty` iff the count is
//    0, `OverMax` iff the count is above a configured maximum, `Ok` otherwise. Model: verification/edk_count_proofs.rs :75.
//    Callers: `read_edks` (esdk/src/message/encrypted_data_keys.rs :137-192; the check at :157, after the u16 count is
//    read at :154 and before the entries are read at :188) and `validate_max_encrypted_data_keys` (header.rs :244-264;
//    its one caller is esdk/src/encrypt.rs :420, the ENCRYPT side). The docs say the "before any KMS call" order is
//    caller-side in decrypt.rs and not proved (docs/verus-proofs-report.md :1511). Verdict: complementary. They share the EDK
//    list. VR-007 decides whether the ESDK accepts a count; T27 counts what the MPL does with a list it is given.
//  VR-003 (header parsing). `be_u16` (esdk/src/message/serialize_functions.rs :37) and the model of the EDK list loop
//    (verification/io_stream_aligned.rs :751-779, `read_edks`; the entry loop `read_edk_entries` :730 terminates). Verdict:
//    overlapping only in the idea "a loop over an EDK list runs at most count times", for a different loop (the ESDK parser)
//    in different code. T27 does not restate it. Neither covers the hierarchical keyring: a grep of verification/ and the
//    in-crate proof files for `hierarch`, `try_decrypt_edk`, `decrypt_edk_at_version` and `branch.key` finds only
//    verification/README.md :136, :141, which are about the Rust feature `sized_hierarchy`. docs/verification-status.json
//    :6538 says "KMS calls per EDK are MPL behaviour".
//  The `max_encrypted_data_keys` setting (code reading, esdk/src/config.rs :33-35 and :42): `Option<NonZeroUsize>`, doc
//    "Default is `None`", `Default` sets `None`; `build` rejects 0 (:138-145); the builder methods are :101-116. It is
//    OPTIONAL: it is set per client (esdk/src/client.rs :204-215) and each operation builder copies it from the client
//    config (esdk/src/operation/fluent_builders.rs :210, :265, :349, :437). The spec requires that default (spec/client-apis/
//    client.md :25-26). So the default is no limit, and the setting is not mandatory.
//  Where the check runs on decrypt: `decrypt_steps` calls `step_parse_header(ciphertext, max_encrypted_data_keys)`
//    (esdk/src/decrypt.rs :252-253) before `step_get_decryption_materials` (:274); parsing calls `read_edks`
//    (v1_header_body.rs :261, v2_header_body.rs :163), which reads the count as a u16 (:154), calls `edk_count_check` (:157)
//    and only then reads `count` entries (:187-190). The CMM gets the parsed list (esdk/src/materials.rs :85).
//  Clients covered. The Rust ESDK decrypt path above. The C++ shim passes the same setting through
//    (esdk/shims/aws-esdk-cpp/include/aws/esdk/EncryptionSDK.h :1043, "0 means no limit" :1052-1053;
//    esdk/shims/aws-esdk-cpp/src/lib.rs :924-926 maps 0 to no limit; :1282, :1326 pass it to encrypt and decrypt). It sets
//    no default of its own.
//  Clients NOT covered by an ESDK check. Direct MPL users (a service that calls `on_decrypt` through the MPL API): no limit
//    in mpl/src (H_NO_MPL_LIMIT). The AWS Database Encryption SDK and the Amazon S3 Encryption Client: they are named as
//    "other AWS encryption clients outside this repository" (docs/chorus/MPL-Threat-Model-Summary.md :46). No Rust source or Cargo.toml in this repository or in the ESDK clone names them (grep), the ESDK check is in esdk/src, and
//    whether they have an EDK limit of their own was not checked.
//  What this does to the claim. For a decrypt through the Rust ESDK or the C++ shim, the list the keyring gets is the
//    parsed header list: at most 65535 entries (u16, H_FORMAT_U16), and at most `max` if the caller set one. With the
//    default, only the u16 bound applies. So F1 ("no constant bound") holds for the MPL API and for any caller that does not
//    go through an ESDK check; for ESDK callers the bound is a constant (65535, or `max`) by code reading, and R2 then gives at
//    most that many key store calls per decrypt (|M| <= n). It does not say 65535 reads is small. Nothing here confirms
//    TM-MPL-025 or shows it is exploitable.
//  Inside this repository. T19 (verus-proofs/t19_hierarchical_branch_key_binding.rs): its filter, request and loop are
//    COPIED; T19 says it proves no count (T19 header: "The number of key store calls per decrypt, or any bound on it (T27)").
//    T14 (verus-proofs/t14_hierarchical_cache_gates.rs): its time model, entry, `lookup` and R8d are COPIED; T27 restates none
//    of T14's theorems (T27's R4c is a use of R8d at the keyring's entry, not a restatement). T13 (cache identifier):
//    its injectivity is a premise (A_CID_INJ), not used. T21 (storm tracking): cited as the TM-MPL-018 side (D14). T06
//    (SystemTime add): the panic at :945 is D7. T04, T10: wrap, unwrap and the AAD, not modeled.
//
// =============================================================================
// 7. SECTIONS OF THE CODE BELOW
// =============================================================================
//  The labels `SECTION 1` to `SECTION 8` in the code are separate from the numbered sections of this header. Where this
//  header says "section 2", "section 4", "section 5" or "section 6" it means a header section. The copied blocks carry
//  their own labels inside (`SECTION 1`, `SECTION 2`, ... of T14) as copied.
//    1 types (T19 copies)                         5 the attempt with a cache, and the loop with counts (new)
//    2 time model and TTL gate (T14 copy)         6 lemmas about the counts (R1 to R3)
//    3 the cache (T14 copies)                     7 the cache and the per-version fallback (R4 to R7)
//    4 the filter and loop (T19 copy)             8 witnesses W1 to W9
// =============================================================================
use vstd::prelude::*;

verus! {

// ============================================================
// SECTION 1: Types (copied from T19 and T14)
// ============================================================
// ############################################################################
// BEGIN VERBATIM COPY of verus-proofs/t19_hierarchical_branch_key_binding.rs lines 500-500 (the string type; T19 took it from T01)
// Do not edit here.
// ############################################################################
pub type Str = Seq<char>;
// ############################################################################
// END VERBATIM COPY (T19 Str)
// ############################################################################
// ############################################################################
// BEGIN VERBATIM COPY of verus-proofs/t19_hierarchical_branch_key_binding.rs lines 806-824 (Edk, hier_id, ver_off, ver_len)
// Do not edit here.
// ############################################################################
/// An encrypted data key as the keyring reads it: provider id, provider info, ciphertext.
/// `EncryptedDataKey` (structures/encrypted_data_key.rs :14-26, accessors :38-52). The provider id is a
/// `String` (`Str`, A_STR). The provider info and the ciphertext are `Vec<u8>` (`Bytes`).
pub struct Edk {
    pub pid: Str,
    pub info: Bytes,
    pub ct: Bytes,
}

/// KEY_PROVIDER_ID_HIERARCHY = "aws-kms-hierarchy" (hierarchical_keyring.rs :807), 17 characters.
pub open spec fn hier_id() -> Str {
    seq!['a', 'w', 's', '-', 'k', 'm', 's', '-', 'h', 'i', 'e', 'r', 'a', 'r', 'c', 'h', 'y']
}

/// CIPHERTEXT_VERSION_OFFSET = 16 + 12 = 28 (hierarchical_keyring.rs :813).
pub open spec fn ver_off() -> int { 28 }

/// CIPHERTEXT_VERSION_LEN = 16 (hierarchical_keyring.rs :817).
pub open spec fn ver_len() -> int { 16 }
// ############################################################################
// END VERBATIM COPY (T19 Edk)
// ############################################################################

// ============================================================
// SECTION 2: Time model and TTL gate (copied from T14, which copied T06)
// ============================================================
// ############################################################################
// BEGIN VERBATIM COPY of verus-proofs/t14_hierarchical_cache_gates.rs lines 427-581 (time model, std duration_since, the gate, R1 theorem_gate_exact)
// Do not edit here.
// ############################################################################
pub open spec fn ns() -> int { 1_000_000_000 }
/// std::time::Duration. Invariant: nanos < 1e9 (`dur_wf`).
pub struct Dur {
    pub secs: u64,
    pub nanos: u32,
}
/// std::time::SystemTime as (whole seconds, nanoseconds). Invariant: 0 <= nanos < 1e9.
pub struct Time {
    pub secs: int,
    pub nanos: int,
}
/// A_TIME_RANGE: representable instants have `lo <= secs <= hi`.
pub struct Range {
    pub lo: int,
    pub hi: int,
}
/// The 64-bit Unix instance: tv_sec is an i64.
pub open spec fn unix64() -> Range {
    Range { lo: -9223372036854775808, hi: 9223372036854775807 }
}
pub open spec fn dur_wf(d: Dur) -> bool { d.nanos < 1_000_000_000 }
pub open spec fn dur_zero() -> Dur { Dur { secs: 0, nanos: 0 } }
/// Duration in nanoseconds (unbounded integer).
pub open spec fn dn(d: Dur) -> int { d.secs as int * ns() + d.nanos as int }
/// Instant in nanoseconds since the model's zero (unbounded integer).
pub open spec fn tn(t: Time) -> int { t.secs * ns() + t.nanos }
pub open spec fn time_wf(r: Range, t: Time) -> bool {
    0 <= t.nanos < ns() && r.lo <= t.secs <= r.hi
}
/// Duration::MAX
pub open spec fn dur_max() -> Dur { Dur { secs: u64::MAX, nanos: 999_999_999 } }
/// H_STD_UNIX (copied from T06): Timespec::checked_add_duration, step by step.
pub open spec fn st_checked_add(r: Range, t: Time, d: Dur) -> Option<Time> {
    let s0 = t.secs + d.secs as int;
    let n = t.nanos + d.nanos as int;
    if s0 > r.hi {
        None
    } else if n >= ns() {
        if s0 + 1 > r.hi { None } else { Some(Time { secs: s0 + 1, nanos: n - ns() }) }
    } else {
        Some(Time { secs: s0, nanos: n })
    }
}
/// The instant that is `n` nanoseconds after the model's zero.
pub open spec fn time_of_ns(n: int) -> Time { Time { secs: n / ns(), nanos: n % ns() } }
/// The duration of `n` nanoseconds (meaningful for 0 <= n <= dn(dur_max())).
pub open spec fn dur_of_ns(n: int) -> Dur {
    Dur { secs: (n / ns()) as u64, nanos: (n % ns()) as u32 }
}
/// A_ELAPSED_FITS (ASSUMED): the difference of two representable instants is a Duration.
/// For `unix64()` this holds exactly (`lemma_unix64_fits`).
pub open spec fn range_fits(r: Range) -> bool {
    (r.hi - r.lo + 1) * ns() - 1 <= dn(dur_max())
}
/// H_STD_SUB (code reading, std documentation): `later.duration_since(earlier)` is
/// `Ok(later - earlier)` when `later >= earlier` and `Err` otherwise. `None` models the `Err`.
pub open spec fn duration_since(now: Time, earlier: Time) -> Option<Dur> {
    if tn(now) >= tn(earlier) { Some(dur_of_ns(tn(now) - tn(earlier))) } else { None }
}
/// hierarchical_keyring.rs :991-993: `now.duration_since(creation).unwrap_or(Duration::ZERO)`.
pub open spec fn elapsed(now: Time, creation: Time) -> Dur {
    match duration_since(now, creation) {
        Some(d) => d,
        None => dur_zero(),
    }
}
/// H_DUR_ORD (code reading, std): `Duration` derives `PartialOrd` on (secs, nanos), in that
/// order, so `a <= b` is the lexicographic order.
pub open spec fn dur_le(a: Dur, b: Dur) -> bool {
    a.secs < b.secs || (a.secs == b.secs && a.nanos <= b.nanos)
}
/// hierarchical_keyring.rs :989-995, `cache_entry_within_limits`: `elapsed <= ttl`, as Durations.
pub open spec fn within_limits(now: Time, creation: Time, ttl: Dur) -> bool {
    dur_le(elapsed(now, creation), ttl)
}
/// The check as it was at a1e23d7 (BUG-09, fixed): `elapsed.as_secs() <= ttl_seconds`.
pub open spec fn within_limits_a1e23d7(now: Time, creation: Time, ttl_seconds: u64) -> bool {
    elapsed(now, creation).secs <= ttl_seconds
}
// ============================================================
// SECTION 2: Time lemmas
// ============================================================
proof fn lemma_unix64_fits()
    ensures
        range_fits(unix64()),
{
}
/// `time_of_ns` inverts `tn`, and stays inside the range when `n` does.
proof fn lemma_time_of_ns(r: Range, n: int)
    requires
        r.lo * ns() <= n <= r.hi * ns() + (ns() - 1),
    ensures
        tn(time_of_ns(n)) == n,
        time_wf(r, time_of_ns(n)),
{
    let q = n / ns();
    let m = n % ns();
    vstd::arithmetic::div_mod::lemma_fundamental_div_mod(n, ns());
    assert(0 <= m < ns()) by {
        vstd::arithmetic::div_mod::lemma_mod_bound(n, ns());
    }
    assert(n == ns() * q + m);
    assert(r.lo <= q);
    assert(q <= r.hi);
}
/// The elapsed value is a well-formed Duration of exactly the clock difference (or zero).
proof fn lemma_elapsed(r: Range, now: Time, c: Time)
    requires
        range_fits(r),
        time_wf(r, now),
        time_wf(r, c),
    ensures
        dur_wf(elapsed(now, c)),
        dn(elapsed(now, c)) == (if tn(now) >= tn(c) { tn(now) - tn(c) } else { 0 }),
{
    if tn(now) >= tn(c) {
        let n = tn(now) - tn(c);
        let q = n / ns();
        let m = n % ns();
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(n, ns());
        assert(0 <= m < ns()) by {
            vstd::arithmetic::div_mod::lemma_mod_bound(n, ns());
        }
        assert(n == ns() * q + m);
        assert(n <= dn(dur_max()));
        assert(0 <= q <= u64::MAX as int);
        assert(dn(dur_of_ns(n)) == n);
    }
}
/// `dur_le` is the order on nanosecond totals, for well-formed Durations.
proof fn lemma_dur_le_iff(a: Dur, b: Dur)
    requires
        dur_wf(a),
        dur_wf(b),
    ensures
        dur_le(a, b) <==> dn(a) <= dn(b),
{
}
// ============================================================
// SECTION 3: The TTL gate (cache_entry_within_limits)
// ============================================================
/// R1. The gate is exact: it accepts when, and only when, `now <= creation + ttl`. It is an upper
/// bound on `now` and nothing else. Holds for every representable `now`, `creation` and `ttl`.
proof fn theorem_gate_exact(r: Range, now: Time, c: Time, ttl: Dur)
    requires
        range_fits(r),
        time_wf(r, now),
        time_wf(r, c),
        dur_wf(ttl),
    ensures
        within_limits(now, c, ttl) <==> tn(now) <= tn(c) + dn(ttl),
{
    lemma_elapsed(r, now, c);
    lemma_dur_le_iff(elapsed(now, c), ttl);
}
// ############################################################################
// END VERBATIM COPY (T14 time model)
// ############################################################################

// ============================================================
// SECTION 3: The cache (copied from T14)
// ============================================================
// ############################################################################
// BEGIN VERBATIM COPY of verus-proofs/t14_hierarchical_cache_gates.rs lines 802-826 (Kind, Entry, keyring_entry)
// Do not edit here.
// ############################################################################
/// `CachedMaterials`: the four variants of mpl/src/cmc/entry.rs :24-33.
pub enum Kind {
    Encryption,
    Decryption,
    BranchKey,
    BeaconKey,
}
/// A cache entry: the materials kind, an abstract identity for the materials value, and the two
/// times. `payload` stands for the value inside the variant. The usage counters of the real
/// entry (entry.rs :143-146) are not read by the keyring and are not modeled.
pub struct Entry {
    pub kind: Kind,
    pub payload: int,
    pub creation: Time,
    pub expiry: Time,
}
/// The entry the keyring writes: `CachedMaterials::BranchKey(bkm)`, `creation_time(now)`,
/// `expiry_time(now + ttl)`. The addition is `st_checked_add` (T06); if it overflows the code
/// panics before the put (`Option::None` here).
pub open spec fn keyring_entry(r: Range, p: int, now: Time, ttl: Dur) -> Option<Entry> {
    match st_checked_add(r, now, ttl) {
        Some(x) => Some(Entry { kind: Kind::BranchKey, payload: p, creation: now, expiry: x }),
        None => None,
    }
}
// ############################################################################
// END VERBATIM COPY (T14 entry)
// ############################################################################
// ############################################################################
// BEGIN VERBATIM COPY of verus-proofs/t14_hierarchical_cache_gates.rs lines 912-982 (Gate, as_branch_key_materials, Bytes, Cache, Lookup, lookup, R7, R8)
// Do not edit here.
// ############################################################################
pub enum Gate {
    /// `Error::new(Kind::Validation, "cache entry has wrong materials kind (expected BranchKey)")`.
    WrongKind,
}
/// hierarchical_keyring.rs :1000-1008.
pub open spec fn as_branch_key_materials(e: Entry) -> Result<int, Gate> {
    match e.kind {
        Kind::BranchKey => Ok(e.payload),
        _ => Err(Gate::WrongKind),
    }
}
/// R7. The kind gate: `Ok` exactly for a BranchKey entry, and then it returns that entry's own
/// materials. Each of the three other variants is an `Err`.
proof fn theorem_kind_gate(e: Entry)
    ensures
        (as_branch_key_materials(e) is Ok) <==> (e.kind is BranchKey),
        (as_branch_key_materials(e) is Ok) ==> as_branch_key_materials(e)->Ok_0 == e.payload,
        (e.kind is Encryption) ==> as_branch_key_materials(e) is Err,
        (e.kind is Decryption) ==> as_branch_key_materials(e) is Err,
        (e.kind is BeaconKey) ==> as_branch_key_materials(e) is Err,
{
}
/// A cache as the keyring sees it: the last entry put at each identifier (H_CACHE_GET).
pub type Bytes = Seq<u8>;
pub type Cache = Map<Bytes, Entry>;
pub enum Lookup {
    /// The cached branch key materials are used (:684-685, :927-928).
    UseKey(int),
    /// Miss, or the TTL gate treats the entry as expired: the keyring asks the key store and puts.
    Refresh,
    /// The entry is within its TTL but is not BranchKey: `as_branch_key_materials(..)?` returns Err.
    Fail,
}
/// The match at :684-702 (encrypt) and :927-945 (decrypt):
/// `Some(entry) if cache_entry_within_limits(&entry, ttl) => as_branch_key_materials(&entry)?`,
/// `_ => key store + put`.
pub open spec fn lookup(c: Cache, id: Bytes, now: Time, ttl: Dur) -> Lookup {
    if c.contains_key(id) && within_limits(now, c[id].creation, ttl) {
        match as_branch_key_materials(c[id]) {
            Ok(p) => Lookup::UseKey(p),
            Err(_) => Lookup::Fail,
        }
    } else {
        Lookup::Refresh
    }
}
/// R8. What the model's lookup can return. `UseKey(p)` only for an entry present at the identifier,
/// of kind BranchKey, with payload `p`, accepted by the TTL gate. `Fail` only for a present, in-TTL
/// entry of another kind. Every other case of the model is `Refresh`. The lookup is total here. The
/// shipped code can also return an `Err` before the match (the cache read, :673-681) and after it
/// (the key store, `build()`, the put). Those returns are not modeled (header, section 0).
proof fn theorem_lookup_characterization(c: Cache, id: Bytes, now: Time, ttl: Dur)
    ensures
        (lookup(c, id, now, ttl) is UseKey) ==> {
            &&& c.contains_key(id)
            &&& c[id].kind is BranchKey
            &&& lookup(c, id, now, ttl)->UseKey_0 == c[id].payload
            &&& within_limits(now, c[id].creation, ttl)
        },
        (lookup(c, id, now, ttl) is Fail) <==> {
            &&& c.contains_key(id)
            &&& within_limits(now, c[id].creation, ttl)
            &&& !(c[id].kind is BranchKey)
        },
        (lookup(c, id, now, ttl) is Refresh) <==> (!c.contains_key(id) || !within_limits(
            now,
            c[id].creation,
            ttl,
        )),
{
}
// ############################################################################
// END VERBATIM COPY (T14 lookup)
// ############################################################################
// ############################################################################
// BEGIN VERBATIM COPY of verus-proofs/t14_hierarchical_cache_gates.rs lines 1026-1053 (lemma_refresh_then_use (R8d))
// Do not edit here.
// ############################################################################
/// R8d. After a refresh the keyring's own put at reading `now` replaces whatever was at the
/// identifier. A later lookup at a reading `x` not past `now + ttl` then returns the new branch key.
/// The shipped refresh branch itself returns the key-store result and does not read the cache again
/// (:689-702); this lemma is about the next lookup.
proof fn lemma_refresh_then_use(
    r: Range,
    c: Cache,
    id: Bytes,
    p: int,
    now: Time,
    x: Time,
    ttl: Dur,
)
    requires
        range_fits(r),
        time_wf(r, now),
        time_wf(r, x),
        dur_wf(ttl),
        keyring_entry(r, p, now, ttl) is Some,
        tn(x) <= tn(now) + dn(ttl),
    ensures
        ({
            let e = keyring_entry(r, p, now, ttl)->Some_0;
            lookup(c.insert(id, e), id, x, ttl) == Lookup::UseKey(p)
        }),
{
    theorem_gate_exact(r, x, now, ttl);
}
// ############################################################################
// END VERBATIM COPY (T14 refresh)
// ############################################################################

// ============================================================
// SECTION 4: The on_decrypt filter and loop (copied from T19)
// ============================================================
// ############################################################################
// BEGIN VERBATIM COPY of verus-proofs/t19_hierarchical_branch_key_binding.rs lines 853-956 (passes, Req, req_of, opt_seq, reqs_of, Run, run, filt)
// Do not edit here.
// ############################################################################
/// The three skips at :752-762, in the shipped order:
///   :752  `edk.key_provider_id() != KEY_PROVIDER_ID_HIERARCHY` -> skip
///   :756  `std::str::from_utf8(edk.key_provider_info())` is `Err` -> skip   (`dec(info)` is `None`)
///   :760  `edk_branch_key_id != branch_key_id` -> skip                      (string equality)
/// `dec` stands for `std::str::from_utf8` (A_UTF8). `id` is the id `on_decrypt` resolved (:746-748).
pub open spec fn passes(dec: spec_fn(Bytes) -> Option<Str>, id: Str, e: Edk) -> bool {
    &&& e.pid == hier_id()
    &&& match dec(e.info) {
        None => false,
        Some(s) => s == id,
    }
}

/// What an attempt asks the cache and, on a miss, the key store: the branch key id and the version.
/// `ver` holds the 16 raw bytes `ct[28..44]` (:889-892). The shipped code passes their hyphenated text,
/// `uuid_16_bytes_to_str` (:644-646, :894), a function of those bytes (H_VER_TEXT); the model keeps the bytes.
pub struct Req {
    pub id: Str,
    pub ver: Bytes,
}

/// `try_decrypt_edk` up to the cache read (:867-898, then :908-914). The ciphertext must have at least
/// 28 + 16 = 44 bytes (:879), else the call returns `Err` before any cache read or key store call.
/// The id in the request is the `branch_key_id` PARAMETER, which `on_decrypt` passes at :764 as its own
/// resolved id. The EDK's own provider info string is not passed on (H_SAME_ARGS).
pub open spec fn req_of(id: Str, e: Edk) -> Option<Req> {
    if e.ct.len() < ver_off() + ver_len() {
        None
    } else {
        Some(Req { id, ver: e.ct.subrange(ver_off(), ver_off() + ver_len()) })
    }
}

pub open spec fn opt_seq(r: Option<Req>) -> Seq<Req> {
    match r {
        Some(q) => seq![q],
        None => Seq::empty(),
    }
}

/// The requests of a sequence of attempts, in order.
pub open spec fn reqs_of(id: Str, es: Seq<Edk>) -> Seq<Req>
    decreases es.len(),
{
    if es.len() == 0 {
        Seq::empty()
    } else {
        opt_seq(req_of(id, es.first())) + reqs_of(id, es.drop_first())
    }
}

/// The result of the `for` loop (:751-772): the EDKs attempted, in order, the requests they made, and the
/// EDK whose attempt succeeded, if any.
pub struct Run {
    pub attempted: Seq<Edk>,
    pub reqs: Seq<Req>,
    pub winner: Option<Edk>,
}

/// The loop. `ok(e)` is whether `try_decrypt_edk` returned `Ok` for `e` (A_ORACLE_PER_EDK): it collapses every
/// per-attempt failure (short ciphertext, cache read, kind check, key store, cache put, unwrap) into `false`.
/// An `Ok` ends the loop (:765-768); an `Err` is collected and the loop goes on (:770).
pub open spec fn run(
    dec: spec_fn(Bytes) -> Option<Str>,
    id: Str,
    ok: spec_fn(Edk) -> bool,
    edks: Seq<Edk>,
) -> Run
    decreases edks.len(),
{
    if edks.len() == 0 {
        Run { attempted: Seq::empty(), reqs: Seq::empty(), winner: None }
    } else {
        let e = edks.first();
        let rest = run(dec, id, ok, edks.drop_first());
        if !passes(dec, id, e) {
            rest
        } else if ok(e) {
            Run { attempted: seq![e], reqs: opt_seq(req_of(id, e)), winner: Some(e) }
        } else {
            Run {
                attempted: seq![e] + rest.attempted,
                reqs: opt_seq(req_of(id, e)) + rest.reqs,
                winner: rest.winner,
            }
        }
    }
}

/// The EDKs that pass the filter, in order.
pub open spec fn filt(dec: spec_fn(Bytes) -> Option<Str>, id: Str, edks: Seq<Edk>) -> Seq<Edk>
    decreases edks.len(),
{
    if edks.len() == 0 {
        Seq::empty()
    } else {
        let rest = filt(dec, id, edks.drop_first());
        if passes(dec, id, edks.first()) {
            seq![edks.first()] + rest
        } else {
            rest
        }
    }
}
// ############################################################################
// END VERBATIM COPY (T19 loop)
// ############################################################################

// ============================================================
// SECTION 5: The attempt with a cache, and the loop with counts (NEW here)
// ============================================================

/// The oracles and parameters of one decrypt. Every `spec_fn` field is a function PARAMETER of the
/// model (constrained only by the `requires` of a lemma that names it), not an uninterpreted symbol.
///   `dec`     `std::str::from_utf8` (A_UTF8, as in T19).
///   `cid`     the cache identifier of a request: `build_cache_identifier(SCOPE_ID_DECRYPT, partition,
///             name, id, Some(version text))` (:908-914), for ONE keyring, so a function of the request
///             (A_CID). Injectivity is not assumed; a lemma that needs it says so.
///   `ks_ok`   whether the key store call of :934-938 returns `Ok` for the request (A_KS_ORACLE).
///   `put_ok`  whether `CacheEntry::builder()...build()?` and the put at :947-953 both return `Ok`
///             for the request (A_PUT_ORACLE).
///   `uw`      whether `branch_key_wrap::unwrap` (:958) returns `Ok` for the EDK (A_UNWRAP_ORACLE).
///   `pl`      the identity of the materials the key store returns for the request (carried into the
///             cache entry; no count depends on it).
///   `r, now, ttl`  the time range, the ONE clock reading of the whole decrypt (A_ONE_READING) and the
///             keyring's TTL (T14).
pub struct Env {
    pub dec: spec_fn(Bytes) -> Option<Str>,
    pub cid: spec_fn(Req) -> Bytes,
    pub ks_ok: spec_fn(Req) -> bool,
    pub put_ok: spec_fn(Req) -> bool,
    pub uw: spec_fn(Edk) -> bool,
    pub pl: spec_fn(Req) -> int,
    pub r: Range,
    pub now: Time,
    pub ttl: Dur,
}

/// The time premises of T14 for this decrypt: A_ELAPSED_FITS (`range_fits`), A_NOW (`time_wf`) and
/// H_DUR_WF (`dur_wf`). Used by the lemmas that read the TTL gate.
pub open spec fn env_wf(env: Env) -> bool {
    range_fits(env.r) && time_wf(env.r, env.now) && dur_wf(env.ttl)
}

/// What one attempt (`try_decrypt_edk` for an EDK that passed the filter, :867-959) does to the cache and
/// to the counters. `cache` is the cache afterwards, `lookups` the number of cache reads (:916-924),
/// `calls` the number of key store calls (:934-938), `ok` whether the attempt returned `Ok`.
pub struct Att {
    pub cache: Cache,
    pub lookups: nat,
    pub calls: nat,
    pub ok: bool,
}

/// One attempt, for the EDK `e` at the cache `c`.
///   `req_of` is `None` (ciphertext under 44 bytes, :879-888): no cache read, no key store call, `Err`.
///   `lookup` is `UseKey` (:927-928): a cache read, no key store call, then `unwrap` (`uw`).
///   `lookup` is `Fail` (wrong kind, `as_branch_key_materials(..)?`): a cache read, no call, `Err`.
///   `lookup` is `Refresh` (miss, or the TTL gate rejects, :930-955): ONE key store call. If it fails
///     (`ks_ok` false) the attempt is `Err` and nothing is put (:938 `?`). If it succeeds, the entry is
///     built at the clock reading and put (:941-953): when `keyring_entry` is `None` (the add overflows,
///     a panic in the shipped code, T06 and BUG-01, D7 in the header) or `put_ok` is false the attempt is `Err`
///     and the cache is unchanged; otherwise the cache has the new entry at `cid(q)` and `unwrap` runs.
pub open spec fn attempt(env: Env, id: Str, c: Cache, e: Edk) -> Att {
    match req_of(id, e) {
        None => Att { cache: c, lookups: 0, calls: 0, ok: false },
        Some(q) => {
            let k = (env.cid)(q);
            match lookup(c, k, env.now, env.ttl) {
                Lookup::UseKey(_) => Att { cache: c, lookups: 1, calls: 0, ok: (env.uw)(e) },
                Lookup::Fail => Att { cache: c, lookups: 1, calls: 0, ok: false },
                Lookup::Refresh => {
                    if !(env.ks_ok)(q) {
                        Att { cache: c, lookups: 1, calls: 1, ok: false }
                    } else {
                        match keyring_entry(env.r, (env.pl)(q), env.now, env.ttl) {
                            Some(en) => {
                                if (env.put_ok)(q) {
                                    Att { cache: c.insert(k, en), lookups: 1, calls: 1, ok: (env.uw)(e) }
                                } else {
                                    Att { cache: c, lookups: 1, calls: 1, ok: false }
                                }
                            },
                            None => Att { cache: c, lookups: 1, calls: 1, ok: false },
                        }
                    }
                },
            }
        },
    }
}

/// The counters and the end state of the `for` loop (:751-772).
///   `iters`   how many times the loop body was entered (EDKs visited, passing the filter or not).
///   `tried`   how many `try_decrypt_edk` calls were made (:764), that is, EDKs that passed the filter.
///   `lookups` cache reads. `calls` key store calls. `winner` the EDK whose attempt returned `Ok`.
pub struct Res {
    pub cache: Cache,
    pub iters: nat,
    pub tried: nat,
    pub lookups: nat,
    pub calls: nat,
    pub winner: Option<Edk>,
}

/// The loop. An EDK that fails the filter is skipped (the three `continue`s, :752-762). One that passes
/// is attempted (:764) at the CURRENT cache; an `Ok` ends the loop (:765-768); an `Err` is collected and
/// the loop goes on at the cache the attempt left (:770). Same recursion as T19's `run`, with the cache
/// and the counters added.
pub open spec fn walk(env: Env, id: Str, c: Cache, edks: Seq<Edk>) -> Res
    decreases edks.len(),
{
    if edks.len() == 0 {
        Res { cache: c, iters: 0, tried: 0, lookups: 0, calls: 0, winner: None }
    } else {
        let e = edks.first();
        if !passes(env.dec, id, e) {
            let rest = walk(env, id, c, edks.drop_first());
            Res {
                cache: rest.cache,
                iters: rest.iters + 1,
                tried: rest.tried,
                lookups: rest.lookups,
                calls: rest.calls,
                winner: rest.winner,
            }
        } else {
            let a = attempt(env, id, c, e);
            if a.ok {
                Res { cache: a.cache, iters: 1, tried: 1, lookups: a.lookups, calls: a.calls, winner: Some(e) }
            } else {
                let rest = walk(env, id, a.cache, edks.drop_first());
                Res {
                    cache: rest.cache,
                    iters: rest.iters + 1,
                    tried: rest.tried + 1,
                    lookups: rest.lookups + a.lookups,
                    calls: rest.calls + a.calls,
                    winner: rest.winner,
                }
            }
        }
    }
}

/// M of the target text: the EDKs of the list that pass the filter AND have a ciphertext of at least 44
/// bytes (so `req_of` is `Some`). `m_len` is |M|.
pub open spec fn m_len(dec: spec_fn(Bytes) -> Option<Str>, id: Str, edks: Seq<Edk>) -> nat
    decreases edks.len(),
{
    if edks.len() == 0 {
        0
    } else {
        let rest = m_len(dec, id, edks.drop_first());
        if passes(dec, id, edks.first()) && req_of(id, edks.first()) is Some {
            rest + 1
        } else {
            rest
        }
    }
}

/// The cache identifiers of the requests the EDKs of the list would make (EDKs in M, in order).
pub open spec fn cids(env: Env, id: Str, edks: Seq<Edk>) -> Seq<Bytes>
    decreases edks.len(),
{
    if edks.len() == 0 {
        Seq::empty()
    } else {
        let rest = cids(env, id, edks.drop_first());
        let e = edks.first();
        if passes(env.dec, id, e) {
            match req_of(id, e) {
                Some(q) => seq![(env.cid)(q)] + rest,
                None => rest,
            }
        } else {
            rest
        }
    }
}

/// The number of positions of `ks` whose identifier is not in `seen` and does not occur earlier in `ks`:
/// the number of distinct identifiers of `ks` outside `seen`, counted by first occurrence.
pub open spec fn new_ids(ks: Seq<Bytes>, seen: Set<Bytes>) -> nat
    decreases ks.len(),
{
    if ks.len() == 0 {
        0
    } else if seen.contains(ks.first()) {
        new_ids(ks.drop_first(), seen)
    } else {
        1 + new_ids(ks.drop_first(), seen.insert(ks.first()))
    }
}

/// The key store and the put of an entry work for every request, and the entry can be built (the
/// add `now + ttl` does not overflow). Premise of the distinct-identifier bound only (A_STORE_WORKS).
pub open spec fn store_works(env: Env) -> bool {
    forall|q: Req|
        #![trigger (env.ks_ok)(q)]
        (env.ks_ok)(q) && (env.put_ok)(q) && keyring_entry(env.r, (env.pl)(q), env.now, env.ttl) is Some
}

/// The EDK passes the filter and has a ciphertext of at least 44 bytes: it is in M.
pub open spec fn in_m(env: Env, id: Str, e: Edk) -> bool {
    passes(env.dec, id, e) && req_of(id, e) is Some
}

/// Every EDK of the list is in M.
pub open spec fn all_in_m(env: Env, id: Str, edks: Seq<Edk>) -> bool {
    forall|i: int| 0 <= i < edks.len() ==> #[trigger] in_m(env, id, edks[i])
}

/// The cache identifier the request of EDK `e` has (meaningful when `req_of` is `Some`).
pub open spec fn key_at(env: Env, id: Str, e: Edk) -> Bytes {
    (env.cid)(req_of(id, e)->Some_0)
}

/// The identifiers of the requests of the list are pairwise different.
pub open spec fn keys_distinct(env: Env, id: Str, edks: Seq<Edk>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < edks.len() ==> #[trigger] key_at(env, id, edks[i]) != #[trigger] key_at(env, id, edks[j])
}

/// `n` copies of the EDK `e`.
pub open spec fn rep(e: Edk, n: nat) -> Seq<Edk>
    decreases n,
{
    if n == 0 {
        Seq::empty()
    } else {
        seq![e] + rep(e, (n - 1) as nat)
    }
}

/// One decrypt, started at the cache `c`, makes at most `k` key store calls for EVERY EDK list.
pub open spec fn calls_bounded_by(env: Env, id: Str, c: Cache, k: nat) -> bool {
    forall|edks: Seq<Edk>| #[trigger] walk(env, id, c, edks).calls <= k
}

/// Every identifier of `seen` already has a usable (not `Refresh`) entry at the cache `c`, at the reading
/// of this decrypt.
pub open spec fn seen_usable(env: Env, c: Cache, seen: Set<Bytes>) -> bool {
    forall|k: Bytes|
        #![trigger seen.contains(k)]
        seen.contains(k) ==> !(lookup(c, k, env.now, env.ttl) is Refresh)
}

// ============================================================
// SECTION 6: Lemmas about the counts
// ============================================================

/// The EDKs that pass the filter are at most all of them.
proof fn lemma_filt_len_le(dec: spec_fn(Bytes) -> Option<Str>, id: Str, edks: Seq<Edk>)
    ensures
        filt(dec, id, edks).len() <= edks.len(),
    decreases edks.len(),
{
    if edks.len() > 0 {
        lemma_filt_len_le(dec, id, edks.drop_first());
    }
}

/// M is inside the EDKs that pass the filter.
proof fn lemma_m_len_le_filt(dec: spec_fn(Bytes) -> Option<Str>, id: Str, edks: Seq<Edk>)
    ensures
        m_len(dec, id, edks) <= filt(dec, id, edks).len(),
    decreases edks.len(),
{
    if edks.len() > 0 {
        lemma_m_len_le_filt(dec, id, edks.drop_first());
    }
}

/// R1. One attempt: at most one cache read and at most one key store call, and a call only after a read.
/// A read happens exactly when the ciphertext has at least 44 bytes. A call happens exactly when there is a
/// request and the lookup is `Refresh`.
proof fn theorem_attempt_makes_at_most_one_call(env: Env, id: Str, c: Cache, e: Edk)
    ensures
        attempt(env, id, c, e).calls <= attempt(env, id, c, e).lookups,
        attempt(env, id, c, e).lookups <= 1,
        (attempt(env, id, c, e).lookups == 1) <==> (req_of(id, e) is Some),
        (attempt(env, id, c, e).calls == 1) <==> (req_of(id, e) is Some && lookup(
            c,
            (env.cid)(req_of(id, e)->Some_0),
            env.now,
            env.ttl,
        ) is Refresh),
        req_of(id, e) is None ==> attempt(env, id, c, e).calls == 0 && attempt(env, id, c, e).cache == c,
{
}

/// R2. The loop. Every counter is bounded by a count of the EDK list, for every list, every oracle and every
/// starting cache: iterations by |E|, `try_decrypt_edk` calls by |filt| (the EDKs that pass the filter), cache reads by
/// |M|, key store calls by the cache reads. With no winner the first two are equalities.
proof fn theorem_loop_counts_bounded_by_edk_list(env: Env, id: Str, c: Cache, edks: Seq<Edk>)
    ensures
        walk(env, id, c, edks).iters <= edks.len(),
        walk(env, id, c, edks).tried <= walk(env, id, c, edks).iters,
        walk(env, id, c, edks).tried <= filt(env.dec, id, edks).len(),
        walk(env, id, c, edks).lookups <= walk(env, id, c, edks).tried,
        walk(env, id, c, edks).calls <= walk(env, id, c, edks).lookups,
        walk(env, id, c, edks).lookups <= m_len(env.dec, id, edks),
        m_len(env.dec, id, edks) <= filt(env.dec, id, edks).len(),
        filt(env.dec, id, edks).len() <= edks.len(),
        walk(env, id, c, edks).winner is None ==> walk(env, id, c, edks).iters == edks.len(),
        walk(env, id, c, edks).winner is None ==> walk(env, id, c, edks).tried == filt(
            env.dec,
            id,
            edks,
        ).len(),
        walk(env, id, c, edks).winner matches Some(w) ==> passes(env.dec, id, w) && edks.contains(w),
    decreases edks.len(),
{
    lemma_filt_len_le(env.dec, id, edks);
    lemma_m_len_le_filt(env.dec, id, edks);
    if edks.len() > 0 {
        let e = edks.first();
        theorem_attempt_makes_at_most_one_call(env, id, c, e);
        if !passes(env.dec, id, e) {
            theorem_loop_counts_bounded_by_edk_list(env, id, c, edks.drop_first());
        } else {
            let a = attempt(env, id, c, e);
            if !a.ok {
                theorem_loop_counts_bounded_by_edk_list(env, id, a.cache, edks.drop_first());
            }
        }
        assert(edks.contains(e));
        assert forall|w: Edk| #[trigger] edks.drop_first().contains(w) implies edks.contains(w) by {
            let i = choose|i: int| 0 <= i < edks.drop_first().len() && edks.drop_first()[i] == w;
            assert(edks[i + 1] == w);
        }
    }
}

/// R2b. EDKs that fail the filter make no attempt, no cache read and no key store call, and leave the cache as it was:
/// the counts of a list in which no EDK passes are `iters == n` and zero for everything else. (The model of
/// H_FILTER_BEFORE_CALLS; for the shipped loop it is code reading.)
proof fn lemma_filtered_out_edks_make_no_call(env: Env, id: Str, c: Cache, edks: Seq<Edk>)
    requires
        forall|i: int| 0 <= i < edks.len() ==> !passes(env.dec, id, #[trigger] edks[i]),
    ensures
        walk(env, id, c, edks).iters == edks.len(),
        walk(env, id, c, edks).tried == 0,
        walk(env, id, c, edks).lookups == 0,
        walk(env, id, c, edks).calls == 0,
        walk(env, id, c, edks).winner is None,
        walk(env, id, c, edks).cache == c,
    decreases edks.len(),
{
    if edks.len() > 0 {
        let rest = edks.drop_first();
        assert(!passes(env.dec, id, edks[0]));
        assert forall|i: int| 0 <= i < rest.len() implies !passes(env.dec, id, #[trigger] rest[i]) by {
            assert(rest[i] == edks[i + 1]);
        }
        lemma_filtered_out_edks_make_no_call(env, id, c, rest);
    }
}

/// R3. The link to T19's `run`. When no unwrap succeeds, no attempt wins, and the loop visits the same EDKs
/// as T19's `run` (with a success oracle that is always false): `tried` is the length of its attempted
/// list, and `lookups` is the length of its request list (one request per attempted EDK of at least 44
/// bytes). This ties the counters to the copied T19 definitions.
proof fn lemma_no_unwrap_matches_t19_run(env: Env, id: Str, c: Cache, edks: Seq<Edk>)
    requires
        forall|e: Edk| !(#[trigger] (env.uw)(e)),
    ensures
        walk(env, id, c, edks).winner is None,
        walk(env, id, c, edks).tried == run(env.dec, id, |e: Edk| false, edks).attempted.len(),
        walk(env, id, c, edks).lookups == run(env.dec, id, |e: Edk| false, edks).reqs.len(),
    decreases edks.len(),
{
    if edks.len() > 0 {
        let e = edks.first();
        if !passes(env.dec, id, e) {
            lemma_no_unwrap_matches_t19_run(env, id, c, edks.drop_first());
        } else {
            let a = attempt(env, id, c, e);
            theorem_attempt_makes_at_most_one_call(env, id, c, e);
            assert(!a.ok);
            lemma_no_unwrap_matches_t19_run(env, id, a.cache, edks.drop_first());
            assert(opt_seq(req_of(id, e)).len() == a.lookups);
        }
    }
}

// ============================================================
// SECTION 7: What the cache and the per-version fallback do to the call count
// ============================================================

/// R4a. A cache hit, or a wrong-kind entry, makes no key store call and leaves the cache as it was.
proof fn lemma_hit_makes_no_call(env: Env, id: Str, c: Cache, e: Edk, q: Req)
    requires
        req_of(id, e) == Some(q),
        !(lookup(c, (env.cid)(q), env.now, env.ttl) is Refresh),
    ensures
        attempt(env, id, c, e).calls == 0,
        attempt(env, id, c, e).lookups == 1,
        attempt(env, id, c, e).cache == c,
{
}

/// R4c. After one attempt for the request `q` whose key store call and put work, a second attempt for the
/// SAME request makes no key store call. Cases of the first attempt: the cache already held a usable
/// entry or a wrong-kind one (no change, the second attempt reads the same), or the lookup was `Refresh`
/// and the put stored a fresh entry that the second lookup reads (T14, R8d, at the same clock reading).
proof fn lemma_read_then_hit(env: Env, id: Str, c: Cache, e1: Edk, e2: Edk, q: Req)
    requires
        env_wf(env),
        req_of(id, e1) == Some(q),
        req_of(id, e2) == Some(q),
        (env.ks_ok)(q),
        (env.put_ok)(q),
        keyring_entry(env.r, (env.pl)(q), env.now, env.ttl) is Some,
    ensures
        attempt(env, id, attempt(env, id, c, e1).cache, e2).calls == 0,
{
    let k = (env.cid)(q);
    if lookup(c, k, env.now, env.ttl) is Refresh {
        let en = keyring_entry(env.r, (env.pl)(q), env.now, env.ttl)->Some_0;
        lemma_refresh_then_use(env.r, c, k, (env.pl)(q), env.now, env.now, env.ttl);
        assert(dn(env.ttl) >= 0);
        assert(attempt(env, id, c, e1).cache == c.insert(k, en));
    }
}

/// R4d. A key store call that fails, or a put that fails, caches nothing: the cache is unchanged, and a second
/// attempt for the same request, at the same cache, makes one more key store call. This is why duplicates
/// of one unknown version are read again (no negative cache).
proof fn lemma_failed_read_is_repeated(env: Env, id: Str, c: Cache, e1: Edk, e2: Edk, q: Req)
    requires
        req_of(id, e1) == Some(q),
        req_of(id, e2) == Some(q),
        lookup(c, (env.cid)(q), env.now, env.ttl) is Refresh,
        !((env.ks_ok)(q) && (env.put_ok)(q) && keyring_entry(env.r, (env.pl)(q), env.now, env.ttl) is Some),
    ensures
        attempt(env, id, c, e1).calls == 1,
        attempt(env, id, c, e1).cache == c,
        attempt(env, id, attempt(env, id, c, e1).cache, e2).calls == 1,
{
}

/// R4b. A ciphertext of under 44 bytes that passes the filter makes no cache read and no key store call, and
/// the attempt fails. (BUG-05(b) is the 44 to 59 byte case, which does make a request.)
proof fn lemma_short_ciphertext_makes_no_call(env: Env, id: Str, c: Cache, e: Edk)
    requires
        e.ct.len() < 44,
    ensures
        attempt(env, id, c, e).calls == 0,
        attempt(env, id, c, e).lookups == 0,
        !attempt(env, id, c, e).ok,
        attempt(env, id, c, e).cache == c,
{
}

/// R4e. The cache effect, as an upper bound. If the key store and the put always work (A_STORE_WORKS) and the cache
/// keeps what was put for the whole decrypt (A_CACHE_MAP, A_ONE_READING), the key store calls of one decrypt are
/// at most the number of DISTINCT cache identifiers among the requests of the EDKs in M that are not already
/// usable in the cache. A repeated version is read once. The bound counts the whole list, so it holds with or
/// without an early winner. Without A_STORE_WORKS it fails: W5 has two calls for one identifier, and R6 gives n calls for one identifier.
proof fn theorem_working_store_calls_bounded_by_distinct_identifiers(
    env: Env,
    id: Str,
    c: Cache,
    edks: Seq<Edk>,
    seen: Set<Bytes>,
)
    requires
        env_wf(env),
        store_works(env),
        seen_usable(env, c, seen),
    ensures
        walk(env, id, c, edks).calls <= new_ids(cids(env, id, edks), seen),
    decreases edks.len(),
{
    if edks.len() > 0 {
        let e = edks.first();
        let rest = edks.drop_first();
        theorem_attempt_makes_at_most_one_call(env, id, c, e);
        if !passes(env.dec, id, e) {
            theorem_working_store_calls_bounded_by_distinct_identifiers(env, id, c, rest, seen);
        } else {
            let a = attempt(env, id, c, e);
            match req_of(id, e) {
                None => {
                    assert(!a.ok);
                    theorem_working_store_calls_bounded_by_distinct_identifiers(env, id, c, rest, seen);
                },
                Some(q) => {
                    let k = (env.cid)(q);
                    let ks = cids(env, id, edks);
                    assert(ks == seq![k] + cids(env, id, rest));
                    assert(ks.first() == k);
                    assert(ks.drop_first() =~= cids(env, id, rest));
                    if seen.contains(k) {
                        assert(!(lookup(c, k, env.now, env.ttl) is Refresh));
                        assert(a.calls == 0 && a.cache == c);
                        if !a.ok {
                            theorem_working_store_calls_bounded_by_distinct_identifiers(env, id, c, rest, seen);
                        }
                    } else {
                        let seen2 = seen.insert(k);
                        if lookup(c, k, env.now, env.ttl) is Refresh {
                            let en = keyring_entry(env.r, (env.pl)(q), env.now, env.ttl)->Some_0;
                            assert((env.ks_ok)(q) && (env.put_ok)(q));
                            assert(a.cache == c.insert(k, en));
                            lemma_refresh_then_use(env.r, c, k, (env.pl)(q), env.now, env.now, env.ttl);
                            assert(dn(env.ttl) >= 0);
                        }
                        assert(seen_usable(env, a.cache, seen2)) by {
                            assert forall|k2: Bytes| #[trigger] seen2.contains(k2) implies !(lookup(
                                a.cache,
                                k2,
                                env.now,
                                env.ttl,
                            ) is Refresh) by {
                                if k2 != k {
                                    assert(seen.contains(k2));
                                }
                            }
                        }
                        if !a.ok {
                            theorem_working_store_calls_bounded_by_distinct_identifiers(env, id, a.cache, rest, seen2);
                        }
                    }
                },
            }
        }
    }
}

/// The number of distinct new identifiers is at most the number of identifiers.
proof fn lemma_new_ids_le_len(ks: Seq<Bytes>, seen: Set<Bytes>)
    ensures
        new_ids(ks, seen) <= ks.len(),
    decreases ks.len(),
{
    if ks.len() > 0 {
        if seen.contains(ks.first()) {
            lemma_new_ids_le_len(ks.drop_first(), seen);
        } else {
            lemma_new_ids_le_len(ks.drop_first(), seen.insert(ks.first()));
        }
    }
}

/// There is one identifier per EDK of M.
proof fn lemma_cids_len_is_m_len(env: Env, id: Str, edks: Seq<Edk>)
    ensures
        cids(env, id, edks).len() == m_len(env.dec, id, edks),
    decreases edks.len(),
{
    if edks.len() > 0 {
        lemma_cids_len_is_m_len(env, id, edks.drop_first());
    }
}

/// R4f. The distinct-identifier bound is no looser than the bound by |M|: there is one identifier per EDK of M, and the
/// number of new identifiers is at most the number of identifiers.
proof fn theorem_distinct_bound_refines_m_bound(env: Env, id: Str, edks: Seq<Edk>, seen: Set<Bytes>)
    ensures
        new_ids(cids(env, id, edks), seen) <= m_len(env.dec, id, edks),
{
    lemma_cids_len_is_m_len(env, id, edks);
    lemma_new_ids_le_len(cids(env, id, edks), seen);
}

/// `rep(e, n + 1)` is `e` followed by `rep(e, n)`.
proof fn lemma_rep_unfold(e: Edk, n: nat)
    ensures
        rep(e, n + 1).len() == n + 1,
        rep(e, n + 1).first() == e,
        rep(e, n + 1).drop_first() =~= rep(e, n),
{
    assert(rep(e, n + 1) == seq![e] + rep(e, n));
    lemma_rep_len(e, n);
}

proof fn lemma_rep_len(e: Edk, n: nat)
    ensures
        rep(e, n).len() == n,
    decreases n,
{
    if n > 0 {
        lemma_rep_len(e, (n - 1) as nat);
    }
}

/// n requests with pairwise different identifiers, none of which is in the cache at the start, and no
/// unwrap that succeeds: the loop makes n cache reads and n key store calls, whatever `ks_ok` and `put_ok`
/// say. Each lookup misses, because an earlier attempt only ever put an entry at a different identifier.
/// (A failed key store call or put leaves the cache as it was; a successful one adds an entry at the
/// attempt's own identifier.)
proof fn lemma_distinct_keys_each_call(env: Env, id: Str, c: Cache, edks: Seq<Edk>)
    requires
        all_in_m(env, id, edks),
        keys_distinct(env, id, edks),
        forall|i: int| 0 <= i < edks.len() ==> !c.contains_key(#[trigger] key_at(env, id, edks[i])),
        forall|e: Edk| !(#[trigger] (env.uw)(e)),
    ensures
        walk(env, id, c, edks).iters == edks.len(),
        walk(env, id, c, edks).tried == edks.len(),
        walk(env, id, c, edks).lookups == edks.len(),
        walk(env, id, c, edks).calls == edks.len(),
        walk(env, id, c, edks).winner is None,
    decreases edks.len(),
{
    if edks.len() > 0 {
        let e = edks.first();
        let q = req_of(id, e)->Some_0;
        let k = (env.cid)(q);
        assert(in_m(env, id, edks[0]));
        assert(key_at(env, id, e) == k);
        assert(!c.contains_key(k));
        let a = attempt(env, id, c, e);
        assert(lookup(c, k, env.now, env.ttl) is Refresh);
        assert(a.calls == 1 && a.lookups == 1 && !a.ok);
        let rest = edks.drop_first();
        assert forall|i: int| 0 <= i < rest.len() implies #[trigger] in_m(env, id, rest[i]) by {
            assert(rest[i] == edks[i + 1]);
        }
        assert forall|i: int, j: int| 0 <= i < j < rest.len() implies #[trigger] key_at(env, id, rest[i])
            != #[trigger] key_at(env, id, rest[j]) by {
            assert(rest[i] == edks[i + 1]);
            assert(rest[j] == edks[j + 1]);
        }
        // a.cache is c, or c with an entry at k; the identifiers of `rest` all differ from k.
        assert forall|i: int| 0 <= i < rest.len() implies !a.cache.contains_key(#[trigger] key_at(env, id, rest[i])) by {
            assert(rest[i] == edks[i + 1]);
            assert(key_at(env, id, edks[0]) != key_at(env, id, edks[i + 1]));
            assert(!c.contains_key(key_at(env, id, edks[i + 1])));
        }
        lemma_distinct_keys_each_call(env, id, a.cache, rest);
    }
}

/// The identifier of a request of `e` is a function of the request, so equal requests have equal
/// identifiers; the reverse needs injectivity of `cid` on the requests of one decrypt (A_CID_INJ below).
/// For n EDKs whose 16 version bytes (ct[28..44]) are pairwise different, with `cid` injective on
/// requests that share the resolved id, the identifiers are pairwise different.
pub open spec fn cid_inj(env: Env, id: Str) -> bool {
    forall|q1: Req, q2: Req|
        q1.id == id && q2.id == id && (env.cid)(q1) == (env.cid)(q2) ==> q1 == q2
}

pub open spec fn versions_distinct(edks: Seq<Edk>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < edks.len() ==> #[trigger] edks[i].ct.subrange(ver_off(), ver_off() + ver_len())
            != #[trigger] edks[j].ct.subrange(ver_off(), ver_off() + ver_len())
}

/// R5. n EDKs that pass the filter, have at least 44 bytes of ciphertext and name n DIFFERENT versions
/// (bytes 28 to 43 of the ciphertext), on an empty cache with no unwrap that succeeds: n key store calls,
/// n cache reads, n loop iterations. This is the example of the target text, stated for any n.
proof fn lemma_n_distinct_versions_make_n_calls(env: Env, id: Str, c: Cache, edks: Seq<Edk>)
    requires
        all_in_m(env, id, edks),
        versions_distinct(edks),
        cid_inj(env, id),
        forall|k: Bytes| !c.contains_key(k),
        forall|e: Edk| !(#[trigger] (env.uw)(e)),
    ensures
        walk(env, id, c, edks).iters == edks.len(),
        walk(env, id, c, edks).tried == edks.len(),
        walk(env, id, c, edks).lookups == edks.len(),
        walk(env, id, c, edks).calls == edks.len(),
        walk(env, id, c, edks).winner is None,
{
    assert forall|i: int, j: int| 0 <= i < j < edks.len() implies #[trigger] key_at(env, id, edks[i])
        != #[trigger] key_at(env, id, edks[j]) by {
        assert(in_m(env, id, edks[i]));
        assert(in_m(env, id, edks[j]));
        let qi = req_of(id, edks[i])->Some_0;
        let qj = req_of(id, edks[j])->Some_0;
        assert(qi.id == id && qj.id == id);
        assert(edks[i].ct.subrange(ver_off(), ver_off() + ver_len()) != edks[j].ct.subrange(
            ver_off(),
            ver_off() + ver_len(),
        ));
        if (env.cid)(qi) == (env.cid)(qj) {
            assert(qi == qj);
        }
    }
    lemma_distinct_keys_each_call(env, id, c, edks);
}

/// R6. n copies of ONE EDK whose request is unknown to the key store (`ks_ok` false) and whose identifier is not in
/// the cache: n key store calls, n cache reads, and the cache is never changed. This is the "duplicates of the
/// same unknown version re-read" half of the target text, for EVERY n.
proof fn lemma_duplicates_of_unknown_version_make_n_calls(
    env: Env,
    id: Str,
    c: Cache,
    e: Edk,
    q: Req,
    n: nat,
)
    requires
        passes(env.dec, id, e),
        req_of(id, e) == Some(q),
        !c.contains_key((env.cid)(q)),
        !(env.ks_ok)(q),
    ensures
        walk(env, id, c, rep(e, n)).iters == n,
        walk(env, id, c, rep(e, n)).tried == n,
        walk(env, id, c, rep(e, n)).lookups == n,
        walk(env, id, c, rep(e, n)).calls == n,
        walk(env, id, c, rep(e, n)).winner is None,
        walk(env, id, c, rep(e, n)).cache == c,
    decreases n,
{
    if n > 0 {
        let r = rep(e, n);
        assert(r.first() == e);
        assert(r.drop_first() =~= rep(e, (n - 1) as nat));
        let a = attempt(env, id, c, e);
        assert(lookup(c, (env.cid)(q), env.now, env.ttl) is Refresh);
        assert(a.calls == 1 && a.lookups == 1 && !a.ok && a.cache == c);
        lemma_duplicates_of_unknown_version_make_n_calls(env, id, c, e, q, (n - 1) as nat);
    }
}

/// R6b. There is no constant K with `calls <= K` for every list, in the model, when the key store does not know the
/// requested versions: for every K, a list of K + 1 copies of one EDK makes K + 1 calls. This is the counterexample to
/// the claim that the obligation R7 states. (R5 and W1 give a second family, with different versions, for K below 65535.)
proof fn lemma_no_constant_bound_when_reads_fail(
    env: Env,
    id: Str,
    c: Cache,
    e: Edk,
    q: Req,
    k: nat,
)
    requires
        passes(env.dec, id, e),
        req_of(id, e) == Some(q),
        !c.contains_key((env.cid)(q)),
        !(env.ks_ok)(q),
    ensures
        walk(env, id, c, rep(e, k + 1)).calls > k,
{
    lemma_duplicates_of_unknown_version_make_n_calls(env, id, c, e, q, k + 1);
}

/// R7. EXPECTED FAIL (finding F1). The claim: there is a constant K, chosen before the EDK list, such that one
/// decrypt makes at most K key store calls for every EDK list. Verus REJECTS it ("postcondition not
/// satisfied"). It is NOT weakened, NOT assumed and NOT commented out.
/// The obligation is stated for a key store that knows none of the requested versions (the premise on `ks_ok`),
/// a cache with no entries, and an EDK `e` that passes the filter and has a request. The premises are met by a
/// concrete input (W3, `witness_expected_fail_premises_hold_and_claim_is_false`), and for every K,
/// `lemma_no_constant_bound_when_reads_fail` (R6b) gives a list of K + 1 EDKs that makes K + 1 calls, so the claim
/// is false in the model, not only unproved. The second example is R5: n EDKs that name n different versions make
/// n calls, for every n up to 65535 (W1), whatever the key store answers, for a cache with no entry for those
/// versions, a `cid` injective on the requests and no successful unwrap (the premises of R5; W1 meets them).
/// The claim would become provable only if the model had a bound on the list or on the reads per decrypt (for
/// example an EDK cap in the MPL, a per-decrypt budget, de-duplication of versions or a negative cache). Which
/// one, if any, is an owner decision. The spec sentence at aws-kms-hierarchical-keyring.md :242 says OnDecrypt MUST
/// attempt each EDK in the filtered set and states no bound. This file does not claim a spec violation.
proof fn lemma_constant_bound_on_key_store_calls_EXPECTED_FAIL(env: Env, id: Str, c: Cache, e: Edk, q: Req)
    requires
        passes(env.dec, id, e),
        req_of(id, e) == Some(q),
        forall|k: Bytes| !c.contains_key(k),
        forall|q2: Req| !(#[trigger] (env.ks_ok)(q2)),
    ensures
        exists|k: nat| #[trigger] calls_bounded_by(env, id, c, k),
{
}

// ============================================================
// SECTION 8: Witnesses. The premises can hold, and the examples are concrete.
// ============================================================

pub open spec fn id_a() -> Str { seq!['a'] }
pub open spec fn info_a() -> Bytes { seq![97u8] }

/// A toy decoder: the provider info `[97]` decodes to the id "a", `[98]` to the id "b", and nothing else decodes.
pub open spec fn dec_toy(b: Bytes) -> Option<Str> {
    if b == info_a() {
        Some(id_a())
    } else if b == seq![98u8] {
        Some(seq!['b'])
    } else {
        None
    }
}

pub open spec fn now_toy() -> Time { Time { secs: 1_700_000_000, nanos: 0 } }
pub open spec fn ttl_toy() -> Dur { Dur { secs: 60, nanos: 0 } }

/// A concrete instance of the model's parameters. The cache identifier of a request is its 16 version
/// bytes (for requests with the same id this is injective). The key store answers `ks` for every request,
/// the put always works, and no unwrap succeeds. `ks` is true for a key store that knows every version and
/// false for one that knows none.
pub open spec fn toy_env(ks: bool) -> Env {
    Env {
        dec: |b: Bytes| dec_toy(b),
        cid: |q: Req| q.ver,
        ks_ok: |q: Req| ks,
        put_ok: |q: Req| true,
        uw: |e: Edk| false,
        pl: |q: Req| 0int,
        r: unix64(),
        now: now_toy(),
        ttl: ttl_toy(),
    }
}

/// The i-th example ciphertext: 44 bytes, zero except that bytes 28 and 29 (the first two of the 16 version
/// bytes ct[28..44]) hold i in two base-256 digits.
pub open spec fn ct_of(i: nat) -> Bytes {
    Seq::new(
        44,
        |j: int|
            if j == 28 {
                (i % 256) as u8
            } else if j == 29 {
                ((i / 256) % 256) as u8
            } else {
                0u8
            },
    )
}

pub open spec fn fam_edk(i: nat) -> Edk {
    Edk { pid: hier_id(), info: info_a(), ct: ct_of(i) }
}

/// `m` EDKs, with indices `i`, `i + 1`, ...
pub open spec fn fam(i: nat, m: nat) -> Seq<Edk>
    decreases m,
{
    if m == 0 {
        Seq::empty()
    } else {
        seq![fam_edk(i)] + fam(i + 1, (m - 1) as nat)
    }
}

proof fn lemma_fam_index(i: nat, m: nat, t: int)
    requires
        0 <= t < m,
    ensures
        fam(i, m).len() == m,
        fam(i, m)[t] == fam_edk((i + t) as nat),
    decreases m,
{
    lemma_fam_len(i, m);
    if m > 0 && t > 0 {
        lemma_fam_index(i + 1, (m - 1) as nat, t - 1);
        assert(fam(i, m)[t] == fam(i + 1, (m - 1) as nat)[t - 1]);
    }
}

proof fn lemma_fam_len(i: nat, m: nat)
    ensures
        fam(i, m).len() == m,
    decreases m,
{
    if m > 0 {
        lemma_fam_len(i + 1, (m - 1) as nat);
    }
}

proof fn lemma_ct_of_distinct(i: nat, j: nat)
    requires
        i < j,
        j < 65536,
    ensures
        ct_of(i).subrange(ver_off(), ver_off() + ver_len()) != ct_of(j).subrange(
            ver_off(),
            ver_off() + ver_len(),
        ),
{
    let a = ct_of(i).subrange(ver_off(), ver_off() + ver_len());
    let b = ct_of(j).subrange(ver_off(), ver_off() + ver_len());
    if a == b {
        assert(a[0] == ct_of(i)[28]);
        assert(b[0] == ct_of(j)[28]);
        assert(a[1] == ct_of(i)[29]);
        assert(b[1] == ct_of(j)[29]);
        assert(i % 256 == j % 256);
        assert((i / 256) % 256 == (j / 256) % 256);
        assert(i / 256 < 256);
        assert(j / 256 < 256);
        assert(i / 256 == j / 256);
        assert(i == 256 * (i / 256) + i % 256);
        assert(j == 256 * (j / 256) + j % 256);
        assert(false);
    }
}

proof fn lemma_toy_env_premises()
    ensures
        env_wf(toy_env(true)),
        env_wf(toy_env(false)),
        store_works(toy_env(true)),
{
    lemma_unix64_fits();
    assert(time_wf(unix64(), now_toy()));
    assert(dur_wf(ttl_toy()));
    let env = toy_env(true);
    assert(st_checked_add(unix64(), now_toy(), ttl_toy()) is Some);
    assert forall|q: Req| #[trigger] (env.ks_ok)(q) implies (env.ks_ok)(q) && (env.put_ok)(q) && keyring_entry(
        env.r,
        (env.pl)(q),
        env.now,
        env.ttl,
    ) is Some by {}
}

/// W1. n EDKs that name n different versions: n key store calls, for every n up to 65535 (the largest EDK
/// count the ESDK message format carries), both with a key store that knows every version and with one
/// that knows none. The cache starts empty and no unwrap succeeds.
proof fn witness_n_distinct_versions_make_n_calls(n: nat, ks: bool)
    requires
        n <= 65535,
    ensures
        fam(0, n).len() == n,
        walk(toy_env(ks), id_a(), Map::empty(), fam(0, n)).calls == n,
        walk(toy_env(ks), id_a(), Map::empty(), fam(0, n)).iters == n,
{
    let env = toy_env(ks);
    let edks = fam(0, n);
    lemma_fam_len(0, n);
    assert forall|i: int| 0 <= i < edks.len() implies #[trigger] in_m(env, id_a(), edks[i]) by {
        lemma_fam_index(0, n, i);
        assert(edks[i] == fam_edk(i as nat));
        assert(passes(env.dec, id_a(), edks[i]));
        assert(req_of(id_a(), edks[i]) is Some);
    }
    assert forall|i: int, j: int| 0 <= i < j < edks.len() implies #[trigger] edks[i].ct.subrange(
        ver_off(),
        ver_off() + ver_len(),
    ) != #[trigger] edks[j].ct.subrange(ver_off(), ver_off() + ver_len()) by {
        lemma_fam_index(0, n, i);
        lemma_fam_index(0, n, j);
        lemma_ct_of_distinct(i as nat, j as nat);
    }
    assert(cid_inj(env, id_a())) by {
        assert forall|q1: Req, q2: Req| q1.id == id_a() && q2.id == id_a() && (env.cid)(q1) == (env.cid)(
            q2,
        ) implies q1 == q2 by {
            assert(q1.ver == q2.ver);
        }
    }
    let c: Cache = Map::empty();
    assert forall|k: Bytes| !c.contains_key(k) by {}
    lemma_n_distinct_versions_make_n_calls(env, id_a(), c, edks);
}

/// W2. Three EDKs that name three different versions make three key store calls (W1 at n = 3).
proof fn witness_three_distinct_versions()
    ensures
        fam(0, 3).len() == 3,
        walk(toy_env(false), id_a(), Map::empty(), fam(0, 3)).calls == 3,
        walk(toy_env(true), id_a(), Map::empty(), fam(0, 3)).calls == 3,
{
    witness_n_distinct_versions_make_n_calls(3, false);
    witness_n_distinct_versions_make_n_calls(3, true);
}

/// W3. The premises of the EXPECTED_FAIL obligation are met by a concrete input (the toy key store that knows
/// no version, an empty cache, the EDK fam_edk(0)), and for every K that input has a list of K + 1 EDKs that
/// makes K + 1 calls. So the claim of the obligation is false for it: no K bounds the calls of every list.
proof fn witness_expected_fail_premises_hold_and_claim_is_false()
    ensures
        ({
            let env = toy_env(false);
            let e = fam_edk(0);
            let q = Req { id: id_a(), ver: ct_of(0).subrange(ver_off(), ver_off() + ver_len()) };
            &&& passes(env.dec, id_a(), e)
            &&& req_of(id_a(), e) == Some(q)
            &&& forall|k: Bytes| !(Map::<Bytes, Entry>::empty()).contains_key(k)
            &&& forall|q2: Req| !(#[trigger] (env.ks_ok)(q2))
            &&& forall|k: nat| !calls_bounded_by(env, id_a(), Map::empty(), k)
        }),
{
    let env = toy_env(false);
    let e = fam_edk(0);
    let q = Req { id: id_a(), ver: ct_of(0).subrange(ver_off(), ver_off() + ver_len()) };
    let c: Cache = Map::empty();
    assert(passes(env.dec, id_a(), e));
    assert(req_of(id_a(), e) == Some(q));
    assert forall|k: nat| !calls_bounded_by(env, id_a(), c, k) by {
        assert(!c.contains_key((env.cid)(q)));
        lemma_no_constant_bound_when_reads_fail(env, id_a(), c, e, q, k);
        let edks = rep(e, k + 1);
        assert(walk(env, id_a(), c, edks).calls > k);
    }
}

/// W4. The same EDK twice, with a key store that knows the version: one call. The first attempt reads the key
/// store and puts the entry, and the second attempt hits it (`lemma_read_then_hit`).
proof fn witness_same_version_twice_one_call()
    ensures
        walk(toy_env(true), id_a(), Map::empty(), rep(fam_edk(0), 2)).calls == 1,
{
    let env = toy_env(true);
    let e = fam_edk(0);
    let q = Req { id: id_a(), ver: ct_of(0).subrange(ver_off(), ver_off() + ver_len()) };
    lemma_toy_env_premises();
    let c: Cache = Map::empty();
    assert(req_of(id_a(), e) == Some(q));
    assert(passes(env.dec, id_a(), e));
    assert(!c.contains_key((env.cid)(q)));
    theorem_attempt_makes_at_most_one_call(env, id_a(), c, e);
    let a1 = attempt(env, id_a(), c, e);
    assert(a1.calls == 1 && !a1.ok);
    assert((env.ks_ok)(q) && (env.put_ok)(q));
    lemma_read_then_hit(env, id_a(), c, e, e, q);
    lemma_rep_unfold(e, 1);
    lemma_rep_unfold(e, 0);
    let a2 = attempt(env, id_a(), a1.cache, e);
    theorem_attempt_makes_at_most_one_call(env, id_a(), a1.cache, e);
    assert(a2.calls == 0 && !a2.ok);
    let w0 = walk(env, id_a(), a2.cache, rep(e, 0));
    assert(w0.calls == 0);
    let w1 = walk(env, id_a(), a1.cache, rep(e, 1));
    assert(w1.calls == 0);
    let w2 = walk(env, id_a(), c, rep(e, 2));
    assert(w2.calls == 1);
}

/// W5. The same EDK twice, with a key store that knows no version: two calls (the failed read is not cached).
proof fn witness_same_unknown_version_twice_two_calls()
    ensures
        walk(toy_env(false), id_a(), Map::empty(), rep(fam_edk(0), 2)).calls == 2,
{
    let env = toy_env(false);
    let e = fam_edk(0);
    let q = Req { id: id_a(), ver: ct_of(0).subrange(ver_off(), ver_off() + ver_len()) };
    let c: Cache = Map::empty();
    assert(req_of(id_a(), e) == Some(q));
    assert(passes(env.dec, id_a(), e));
    assert(!c.contains_key((env.cid)(q)));
    lemma_duplicates_of_unknown_version_make_n_calls(env, id_a(), c, e, q, 2);
}

/// W6. An EDK that passes the filter and has a 43-byte ciphertext makes no cache read and no key store call
/// (W3 of T19 is the 44-byte side of the same boundary).
proof fn witness_short_ciphertext_example()
    ensures
        ({
            let env = toy_env(true);
            let e = Edk { pid: hier_id(), info: info_a(), ct: Seq::new(43, |j: int| 0u8) };
            &&& passes(env.dec, id_a(), e)
            &&& walk(env, id_a(), Map::empty(), seq![e]).tried == 1
            &&& walk(env, id_a(), Map::empty(), seq![e]).lookups == 0
            &&& walk(env, id_a(), Map::empty(), seq![e]).calls == 0
        }),
{
    let env = toy_env(true);
    let e = Edk { pid: hier_id(), info: info_a(), ct: Seq::new(43, |j: int| 0u8) };
    let c: Cache = Map::empty();
    assert(passes(env.dec, id_a(), e));
    lemma_short_ciphertext_makes_no_call(env, id_a(), c, e);
    let s = seq![e];
    assert(s.len() == 1);
    assert(s.first() == e);
    assert(s.drop_first() =~= Seq::<Edk>::empty());
    let a = attempt(env, id_a(), c, e);
    assert(!a.ok && a.calls == 0 && a.lookups == 0);
    let w0 = walk(env, id_a(), a.cache, Seq::empty());
    assert(w0.tried == 0 && w0.lookups == 0 && w0.calls == 0);
}

/// The toy parameters with an unwrap that always succeeds.
pub open spec fn toy_env_wins() -> Env {
    Env {
        dec: |b: Bytes| dec_toy(b),
        cid: |q: Req| q.ver,
        ks_ok: |q: Req| true,
        put_ok: |q: Req| true,
        uw: |e: Edk| true,
        pl: |q: Req| 0int,
        r: unix64(),
        now: now_toy(),
        ttl: ttl_toy(),
    }
}

/// W7. A successful attempt ends the loop: with an unwrap that succeeds, three EDKs that name three versions make one
/// iteration, one attempt, one cache read and one key store call, and the winner is the first EDK. (The bounds of R2
/// are upper bounds; this case shows that the loop's early exit is in the model.)
proof fn witness_success_ends_the_loop()
    ensures
        walk(toy_env_wins(), id_a(), Map::empty(), fam(0, 3)).iters == 1,
        walk(toy_env_wins(), id_a(), Map::empty(), fam(0, 3)).tried == 1,
        walk(toy_env_wins(), id_a(), Map::empty(), fam(0, 3)).lookups == 1,
        walk(toy_env_wins(), id_a(), Map::empty(), fam(0, 3)).calls == 1,
        walk(toy_env_wins(), id_a(), Map::empty(), fam(0, 3)).winner == Some(fam_edk(0)),
{
    let env = toy_env_wins();
    let c: Cache = Map::empty();
    let edks = fam(0, 3);
    lemma_fam_len(0, 3);
    lemma_fam_index(0, 3, 0);
    let e = fam_edk(0);
    assert(edks.first() == e);
    assert(passes(env.dec, id_a(), e));
    let q = Req { id: id_a(), ver: ct_of(0).subrange(ver_off(), ver_off() + ver_len()) };
    assert(req_of(id_a(), e) == Some(q));
    assert(!c.contains_key((env.cid)(q)));
    assert(lookup(c, (env.cid)(q), env.now, env.ttl) is Refresh);
    lemma_unix64_fits();
    assert(st_checked_add(unix64(), now_toy(), ttl_toy()) is Some);
    assert(keyring_entry(env.r, (env.pl)(q), env.now, env.ttl) is Some);
    let a = attempt(env, id_a(), c, e);
    assert(a.ok && a.calls == 1 && a.lookups == 1);
}

proof fn lemma_new_ids_two(a: Bytes, b: Bytes, s: Set<Bytes>)
    requires
        !s.contains(a),
        !s.contains(b),
    ensures
        new_ids(seq![a, b], s) == (if a == b { 1nat } else { 2nat }),
{
    let l2 = seq![a, b];
    assert(l2.first() == a);
    assert(l2.drop_first() =~= seq![b]);
    let s1 = s.insert(a);
    let l1 = seq![b];
    assert(l1.first() == b);
    assert(l1.drop_first() =~= Seq::<Bytes>::empty());
    assert(new_ids(Seq::<Bytes>::empty(), s1) == 0);
    assert(new_ids(Seq::<Bytes>::empty(), s1.insert(b)) == 0);
    assert(!s.contains(a));
    assert(new_ids(l2, s) == 1 + new_ids(seq![b], s1));
    if a == b {
        assert(s1.contains(b));
        assert(new_ids(l1, s1) == new_ids(Seq::<Bytes>::empty(), s1));
    } else {
        assert(!s1.contains(b));
        assert(new_ids(l1, s1) == 1 + new_ids(Seq::<Bytes>::empty(), s1.insert(b)));
    }
}

/// W8. The count of distinct identifiers counts a repeated version once: the identifiers of the same EDK twice
/// have one new identifier, and the identifiers of two different versions have two.
proof fn witness_new_ids_counts_first_occurrences()
    ensures
        ({
            let env = toy_env(true);
            &&& new_ids(cids(env, id_a(), rep(fam_edk(0), 2)), Set::empty()) == 1
            &&& new_ids(cids(env, id_a(), fam(0, 2)), Set::empty()) == 2
        }),
{
    let env = toy_env(true);
    let e = fam_edk(0);
    lemma_rep_unfold(e, 1);
    lemma_rep_unfold(e, 0);
    lemma_fam_len(0, 2);
    lemma_fam_len(1, 1);
    lemma_fam_len(2, 0);
    lemma_fam_index(0, 2, 0);
    lemma_fam_index(0, 2, 1);
    let q0 = Req { id: id_a(), ver: ct_of(0).subrange(ver_off(), ver_off() + ver_len()) };
    let q1 = Req { id: id_a(), ver: ct_of(1).subrange(ver_off(), ver_off() + ver_len()) };
    assert(passes(env.dec, id_a(), fam_edk(0)));
    assert(passes(env.dec, id_a(), fam_edk(1)));
    assert(req_of(id_a(), fam_edk(0)) == Some(q0));
    assert(req_of(id_a(), fam_edk(1)) == Some(q1));
    lemma_ct_of_distinct(0, 1);
    assert(q0 != q1);
    let s: Set<Bytes> = Set::empty();
    lemma_new_ids_two(q0.ver, q0.ver, s);
    lemma_new_ids_two(q0.ver, q1.ver, s);
    // the same EDK twice: ids [q0.ver, q0.ver]
    let r2 = rep(e, 2);
    assert(r2.first() == e);
    assert(r2.drop_first() =~= rep(e, 1));
    assert(rep(e, 1).first() == e);
    assert(rep(e, 1).drop_first() =~= rep(e, 0));
    assert(cids(env, id_a(), rep(e, 0)) =~= Seq::<Bytes>::empty());
    assert(cids(env, id_a(), rep(e, 1)) =~= seq![q0.ver]);
    assert(cids(env, id_a(), r2) =~= seq![q0.ver, q0.ver]);
    assert(new_ids(seq![q0.ver, q0.ver], s) == 1);
    // two different versions: ids [q0.ver, q1.ver]
    let f2 = fam(0, 2);
    assert(f2.first() == fam_edk(0));
    assert(f2.drop_first() =~= fam(1, 1));
    assert(fam(1, 1).first() == fam_edk(1));
    assert(fam(1, 1).drop_first() =~= fam(2, 0));
    assert(cids(env, id_a(), fam(2, 0)) =~= Seq::<Bytes>::empty());
    assert(cids(env, id_a(), fam(1, 1)) =~= seq![q1.ver]);
    assert(cids(env, id_a(), f2) =~= seq![q0.ver, q1.ver]);
    assert(q0.ver != q1.ver);
    assert(new_ids(seq![q0.ver, q1.ver], s) == 2);
}

/// W9. EDKs that fail the filter make no read and no call: one with another provider id, one whose info decodes to
/// another branch key id ("b" against the resolved id "a"), and one whose info does not decode. Three iterations, no
/// attempt, no read, no call. (The three tests of the copied `passes`, each exercised.)
proof fn witness_non_matching_edks_make_no_call()
    ensures
        ({
            let env = toy_env(true);
            let e1 = Edk { pid: seq!['x'], info: info_a(), ct: ct_of(0) };
            let e2 = Edk { pid: hier_id(), info: seq![98u8], ct: ct_of(0) };
            let e3 = Edk { pid: hier_id(), info: seq![99u8], ct: ct_of(0) };
            let edks = seq![e1, e2, e3];
            &&& walk(env, id_a(), Map::empty(), edks).iters == 3
            &&& walk(env, id_a(), Map::empty(), edks).tried == 0
            &&& walk(env, id_a(), Map::empty(), edks).lookups == 0
            &&& walk(env, id_a(), Map::empty(), edks).calls == 0
        }),
{
    let env = toy_env(true);
    let e1 = Edk { pid: seq!['x'], info: info_a(), ct: ct_of(0) };
    let e2 = Edk { pid: hier_id(), info: seq![98u8], ct: ct_of(0) };
    let e3 = Edk { pid: hier_id(), info: seq![99u8], ct: ct_of(0) };
    let edks = seq![e1, e2, e3];
    assert(hier_id() != seq!['x']);
    assert(!passes(env.dec, id_a(), e1));
    assert(seq![98u8][0] != info_a()[0]);
    assert(seq![98u8] != info_a());
    assert(dec_toy(seq![98u8]) == Some(seq!['b']));
    assert(seq!['b'][0] != id_a()[0]);
    assert(seq!['b'] != id_a());
    assert(!passes(env.dec, id_a(), e2));
    assert(seq![99u8][0] != info_a()[0]);
    assert(seq![99u8][0] != seq![98u8][0]);
    assert(seq![99u8] != info_a());
    assert(seq![99u8] != seq![98u8]);
    assert(dec_toy(seq![99u8]) is None);
    assert(!passes(env.dec, id_a(), e3));
    assert forall|i: int| 0 <= i < edks.len() implies !passes(env.dec, id_a(), #[trigger] edks[i]) by {}
    lemma_filtered_out_edks_make_no_call(env, id_a(), Map::empty(), edks);
}

} // verus!

fn main() {}
