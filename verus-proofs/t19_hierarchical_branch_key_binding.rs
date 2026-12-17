// =============================================================================
// VR-2026-T19 (rank 21 of the threat-driven table, TM-MPL-003): branch key id binding in the hierarchical
//   keyring. `on_decrypt` (the EDK filter and loop), `try_decrypt_edk`, `decrypt_edk_at_version`,
//   `resolve_branch_key_id` and the EDK that `on_encrypt` writes (mpl/src/aws_kms/hierarchical_keyring.rs
//   :654-724, :734-802, :831-856, :867-959).
//
// Run:  ~/verus/verus verus-proofs/t19_hierarchical_branch_key_binding.rs
// This file is NOT part of any cargo build (it lives outside mpl/, prim/, esdk/).
//
// =============================================================================
// 0. WHAT THIS FILE IS (read this first)
// =============================================================================
// THIS IS A MODEL-LEVEL PROOF, NOT A PROOF OF THE SHIPPED CODE.
// It proves facts about a hand-written, re-typed model. Strings are `Seq<char>`, byte strings are
// `Seq<u8>`, `std::str::from_utf8` and `String::into_bytes` are two function parameters, the supplier, the
// cache and the unwrap are parameters too, and the loop is a recursive spec function. The shipped code is
// native Rust and async, is not inside `verus!`, and is not compiled by Verus. Nothing here detects a later
// edit to mpl/. The link between model and code is the correspondence table in section 2, reviewed by a
// human.
//
// STATUS: PROVED, relative to the model and to the hypotheses in section 4:
//     `verification results:: 34 verified, 0 errors`
// Nothing is left failing on purpose. The code shows no gap against the property of this target, so no
// EXPECTED_FAIL obligation was written and none was invented (section 5, F0). Observations O1 to O6 are
// facts the code shows that the property does not state; none is a failing obligation.
//
// THE QUESTION AND THE ANSWER (model level, relative to section 4)
//   Which EDKs does the keyring attempt on decrypt? Exactly those whose provider id is "aws-kms-hierarchy"
//   and whose provider info decodes (UTF-8) to the id that `resolve_branch_key_id` returned for this call
//   (R1, R2). An EDK that fails that test has no effect on the attempted list, the requests or the outcome
//   (R3). The cache read and the key store call of an attempt are asked for the resolved id, and for the
//   16 version bytes at ct[28..44] of the EDK (R4). They are not asked for the EDK's own provider info,
//   which equals the resolved id anyway for every attempted EDK. So, in the model, no EDK that names another
//   id is attempted or makes a request. That no such EDK reaches the cache read, the key store or the
//   unwrap of the shipped code also rests on code reading (H_FILTER_BEFORE_CALLS, H_SAME_ARGS). Which tuples
//   share a cache identifier is T13 (BUG-06) and is not proved here (A_CACHE_ECHO, W6).
//   What is the resolved id bound to? A static id, when configured, whatever the encryption context is. A
//   supplier's answer for the decryption materials' encryption context, otherwise (R7). That context is
//   the message's, merged with the reproduced context by `DefaultCmm` (default_cmm.rs :198-201, :237), and
//   is not authenticated before a data key is recovered. The filter compares the EDK with the supplier's
//   own answer, so the proof shows the id is used consistently. It does not show that the id is one the
//   application should serve (O2). That is the TM-MPL-003 residual named in the target text.
//
// MODEL BOUNDARY (decided here)
//   In : the filter (:752-762) as `passes`; the loop (:751-772) as `run` with an abstract success oracle;
//        `resolve_branch_key_id` (:831-856) as `resolve`; the guard at the top of `on_decrypt` (:739-748);
//        the request an attempt makes (:878-898, :908-914, :934-937) as `req_of`; the cache identifier input
//        built from it (:908-914) as `dec_fields`; the EDK that `on_encrypt` writes (:720-724) as `emit`;
//        which materials reach `wrap` and `unwrap` as `chosen_materials` (:683-718, :926-956); the id and
//        version of those materials in the AAD (`aad_id`, `aad_version`); the DynamoDB key store's
//        reconstruction of materials from the item (T01 copy).
//   Out: every `Err` return after the guard (listed below); the cache itself (T14 decides hit or miss, T13
//        says which tuples share an identifier); wrap and unwrap as cryptography (T04); the AAD layout
//        (T10); the version text (T10); the number of key store calls per decrypt (T27); the supplier's
//        own behavior; what the ESDK and the CMM do before and after the keyring (T09, VR-003 on
//        Mahnush_Verus); concurrency; panics (T16).
//   DROPPED BRANCHES (each is an exit of the shipped code that the model does not represent as a step):
//     D1  :739-744   plaintext data key already present: `Err`. Model: `decrypt` is `None` (`pdk_present`).
//     D2  :746-748   `resolve_branch_key_id` returns `Err` (supplier error :854, or neither id nor supplier
//                    :841-846). Model: `resolve` is `None`, so `decrypt` is `None`.
//     D3  :879-888   ciphertext shorter than 44 bytes: `Err` before any cache read. Model: `req_of` is `None`.
//     D4  :923, :928, :938, :946, :953, :958  cache read `Err`, wrong entry kind, key store `Err`, entry
//                    build `Err`, put `Err`, unwrap `Err`. Model: all collapse into `ok(e) == false`. The
//                    request of the attempt is recorded where the shipped code reaches the cache read.
//     D5  :766-768   `add_data_key(..)?` can still fail after a successful unwrap. Model: that attempt is
//                    the winner. The loop has ended either way.
//     D6  :781-801   the error kind and the collected errors. Model: three outcomes only (`Outcome`).
//     D7  :897       `at_branch_key_version` error decoration. Not modeled.
//     D8  :892       `.expect("16-byte slice ..")` cannot fail after the length test at :879. Not modeled;
//                    panic freedom is T16.
//     D9  on_encrypt: the random data key (:660-663), the cache identifier (:665-671), the cache and key
//                    store calls (:673-717), `add_data_key` and `add_encrypted_data_key` (:726-730), and
//                    every `?`. Only the provider id, the provider info and the materials' id are modeled.
//
// INDEX OF HYPOTHESES AND ASSUMPTIONS (definitions in section 4)
//   ASSUMED (premise or definition, not proved here):
//     A_STR              strings are `Seq<char>`; `String` and `&str` equality is sequence equality
//                        (inherited from T01 and T02)
//     A_UTF8             `std::str::from_utf8` is the parameter `dec` and `String::into_bytes` is the
//                        parameter `enc`. No fact about UTF-8 is used except the next one.
//     A_UTF8_ROUNDTRIP  `dec(enc(s)) == Some(s)` for the ids a theorem names (`requires` of R8, R9, R10, R11b)
//     A_SUPPLIER         `sup(ec)` is the value the supplier returned in this call. Any function: wrong,
//                        hostile or not pure is allowed, and nothing is assumed about validation.
//     A_ORACLE_PER_EDK   whether one attempt succeeds is an arbitrary predicate `ok` of the EDK alone. Cache
//                        contents between attempts, the clock, key store state and the encryption context
//                        are not inputs of `ok` (shipped attempts can differ from the model on all four)
//     A_DDB_KEY          the item `GetItem` returned has the `branch-key-id` and `type` it was asked for
//     A_KS_ECHO          the key store returns materials with the requested id and version (premise of R11b
//                        and R12; derived for `DynamoDbKeyStore` from A_DDB_KEY by R11 and R11a)
//     A_CACHE_ECHO       a cache hit returns materials with the requested id and version (premise of R11b
//                        and R12; not derivable from the keyring, see W6)
//   CODE READING (a claim about shipped code, std or a crate, checked by a human at the lines named):
//     H_MODEL_MATCH      the model functions follow the lines named in section 2
//     H_FILTER_BEFORE_CALLS  an EDK that fails the filter is skipped by a `continue` (:753, :757, :761) before
//                        the only call in the loop body (:764), so it makes no cache, key store or unwrap call
//     H_RESOLVE_ONCE     `resolve_branch_key_id` is called once per operation, before the loop
//     H_SAME_ARGS        the id and the version string given to the cache identifier and to the key store are
//                        the same variables; the EDK's own provider info string is read only at :760
//     H_ONLY_CALLERS     `try_decrypt_edk` and `decrypt_edk_at_version` have one caller each; the key store
//                        is called at :692 and :934 only
//     H_SAME_MATERIALS   the decryption materials are not changed between the supplier call and `unwrap`
//     H_AAD_SOURCE       `wrap` and `unwrap` build the AAD from the materials' id and version, and the
//                        version bytes inside the ciphertext are not used by `unwrap`
//     H_VER_TEXT         the version string is a function of the 16 bytes at ct[28..44]
//     H_KS_PATH          `DynamoDbKeyStore` reads the item at the requested key and reconstructs materials
//                        from it; the requested id is used there only to name errors
//
// NAMING. `theorem_*` is the main result of an R item. `lemma_*` is a helper or a corollary. `witness_*`
// shows that premises are satisfiable or that an assumption is needed. Nothing is named `*_EXPECTED_FAIL`.
//
// WHAT IS PROVED (relative to the model and to section 4)
//   R1  theorem_filter_exact       `passes` holds exactly when the provider id is "aws-kms-hierarchy" and
//                                  the provider info decodes to the resolved id.
//   R2  theorem_only_matching_edks_attempted (with lemma_filt_exact and lemma_run_shape)
//                                  for every decoder, id, success oracle and EDK list: every attempted EDK
//                                  is an input EDK with that provider id and a provider info that decodes
//                                  to the resolved id; an input EDK that fails the test is not attempted;
//                                  a winner passes the test. lemma_run_shape adds: the attempted EDKs are
//                                  a prefix of the EDKs that pass; with no winner they are all of them;
//                                  with a winner the last one is the winner and the oracle accepted no
//                                  earlier one; the requests are those of the attempted EDKs, in order.
//   R3  theorem_non_matching_edks_are_invisible (with lemma_run_ignores_non_matching and
//       lemma_filt_insert_non_matching)
//                                  inserting an EDK that fails the filter at any position leaves the
//                                  whole loop result unchanged: attempted list, requests and winner.
//   R4  theorem_requests_carry_resolved_id (with lemma_reqs_of_carry_id)
//                                  every request of the model has the resolved id and 16 version bytes
//                                  that are ct[28..44] of an attempted EDK with at least 44 bytes; the
//                                  cache identifier input built from it has the decrypt scope, a
//                                  well-formed shape, and the resolved id as its branch key id field.
//   R5  theorem_no_match_means_no_request
//                                  no EDK passes <==> nothing attempted, no request, outcome `NoMatch`
//                                  (one direction each way); `AllFailed` and `Decrypted` need an EDK
//                                  that passes.
//   R6  theorem_decrypt_binding    `decrypt` is `None` exactly when a plaintext key was present or the id
//                                  did not resolve; otherwise it is the loop with exactly the resolved
//                                  id, and R2 and R4 apply.
//   R7  theorem_id_depends_only_on_static_or_supplier
//                                  with a static id `resolve` returns it for every encryption context and,
//                                  for a fixed `ok`, `decrypt` does not depend on the context; with a
//                                  supplier and no static id `resolve` is the supplier's answer; equal
//                                  `resolve` results give equal `decrypt` results for a fixed `ok`. The
//                                  shipped `unwrap` binds the context in its AAD (H_AAD_SOURCE); `ok` takes
//                                  no context, so that effect is not in R7 (A_ORACLE_PER_EDK).
//   R8  theorem_emitted_edk_attempted_iff_same_id
//                                  given A_UTF8_ROUNDTRIP for the encryptor's id: the decryptor's filter
//                                  accepts the EDK `emit` builds exactly when the two ids are equal.
//   R9  theorem_cross_ring         two rings: `encrypt_edk` is `Some` exactly when the id resolved; ring
//                                  B accepts ring A's EDK exactly when both resolved and are equal; for
//                                  two static ids, exactly when the ids are equal.
//   R10 lemma_static_ring_attempts_its_own_edk
//                                  given A_UTF8_ROUNDTRIP for the static id: a ring with a static id
//                                  accepts the EDK it emitted, whatever the decrypt-side context.
//   R11 theorem_dynamodb_materials_echo_request
//                                  given A_DDB_KEY: every `Ok` reconstruction from the item has the
//                                  requested id and version (an empty version gives `Err`, so no premise
//                                  on the version is needed). T01 copy; `branch:version:` key.
//       theorem_dynamodb_materials_id_echo (R11a, with lemma_reconstruct_id_is_attribute)
//                                  the id half of R11, for any type value, so for `branch:ACTIVE` too.
//       theorem_encrypt_info_names_aad_id (R11b)
//                                  given A_UTF8_ROUNDTRIP, A_CACHE_ECHO and A_KS_ECHO for the id: the
//                                  provider id `on_encrypt` writes is "aws-kms-hierarchy" and the provider
//                                  info decodes to the id that `wrap` binds in the AAD, and the EDK
//                                  carries the wrapped key bytes unchanged.
//   R12 theorem_aad_id_is_resolved_id
//                                  given A_CACHE_ECHO and A_KS_ECHO for every request: for every request
//                                  the loop makes, the materials `unwrap` gets have the resolved id and the
//                                  request's version text in the AAD.
//       lemma_chosen_materials_cases (definition check, not a premise of any theorem)
//                                  restates the two arms of `chosen_materials`. No theorem calls it. R11b and
//                                  R12 hold under either arm, because both echo premises are assumed for hit
//                                  and key store alike, so no theorem would notice an error in
//                                  `chosen_materials`. Only this lemma does (mutants m44 and m45, see the
//                                  mutation record).
//   W1  witness_example_run        a concrete list: only the EDK that names "a" is attempted; one request
//                                  with id "a" and the version bytes 28 to 43 (ct[28..44]); outcome `AllFailed`.
//   W2  witness_example_no_match   the same list with id "c": nothing attempted, no request, `NoMatch`.
//   W3  witness_short_edk_makes_a_request   a 44-byte ciphertext makes a request, 43 bytes do not (BUG-05(b)).
//   W4  witness_cross_ring_concrete         a ring with id "a" accepts an "a" EDK and rejects a "b" EDK.
//   W5  witness_roundtrip_is_needed         without A_UTF8_ROUNDTRIP R8 fails.
//   W6  witness_cache_hit_does_not_name_its_id   T13's BUG-06 decrypt tuples: two different branch key ids
//                                  with the same cache identifier input. A_CACHE_ECHO is not a lemma.
//   W7  witness_echo_premises_are_needed    key store arm only: materials with another id reach the AAD when
//                                  nothing checks the echo (A_KS_ECHO; W6 is the cache side).
//   W8  witness_ddb_key_is_needed           an item with another `branch-key-id` reconstructs to that id.
//
// WHAT IS NOT PROVED / WHAT THIS DOES NOT SHOW
//   * That the shipped code has any of these properties (model level only).
//   * That an EDK which fails the filter has no effect in the shipped code. R3 proves it for the model's
//     `run`. For the shipped loop it rests on code reading (H_FILTER_BEFORE_CALLS): the `continue`s at :753,
//     :757 and :761 come before the only call at :764.
//   * That an attempt's outcome is the same each time, or independent of cache contents, the clock, key store
//     state and the encryption context. `ok` takes the EDK only (A_ORACLE_PER_EDK).
//   * That TM-MPL-003 is mitigated. The id a supplier returns for an unauthenticated context is not
//     constrained (A_SUPPLIER). Which ids the application serves is the application's job (O2).
//   * That an EDK whose provider info was edited to another id fails to decrypt. That depends on the AAD
//     (branch_key_wrap.rs :61-80), whose injectivity is T10's finding F1. Not claimed (O5).
//   * That a user-written `KeyStore` returns materials for the requested id (A_KS_ECHO), or that the cache
//     does (A_CACHE_ECHO). The keyring does not check either (O1). Which tuples share a cache identifier
//     is T13; the TTL and kind gates are T14.
//   * The number of key store calls per decrypt, or any bound on it (T27). R4 and W3 only say what each
//     request contains.
//   * What the supplier does, whether it is pure, or that it terminates.
//   * That `std::str::from_utf8` and `String::into_bytes` behave as A_UTF8 and A_UTF8_ROUNDTRIP say.
//   * How the EDK list and the context reach the keyring (the ESDK wire parse, the CMM gates).
//   * Concurrency, panics (D8), error kinds and messages (D6), timing.
//   * That the cache, the key store, `wrap` or `unwrap` do what the model's one-line functions say beyond
//     the id and version they carry (T04, T10, T14).
//
// =============================================================================
// 1. SOURCE MODELED  (repo esdk-native-mpl, branch MPL-Verus, HEAD 8ab6f59; mpl/, prim/, esdk/ unchanged by this work)
// =============================================================================
//   mpl/src/aws_kms/hierarchical_keyring.rs (md5 14d3f10c7ae8788f3819369909dc97a3)
//     :279-286   the two id fields of `HierarchicalKeyringInner`
//     :554-566   build: both set and neither set are rejected
//     :644-646   uuid_16_bytes_to_str
//     :654-732   on_encrypt: resolve :656-658, cache read :673-681, wrap :686 and :712-716, EDK :720-724
//     :734-802   on_decrypt: guard :739-744, resolve :746-748, loop :751-772, filter :752-762,
//                attempt :764, outcome :781-801
//     :807, :813, :817   KEY_PROVIDER_ID_HIERARCHY, CIPHERTEXT_VERSION_OFFSET, CIPHERTEXT_VERSION_LEN
//     :831-856   resolve_branch_key_id
//     :867-898   try_decrypt_edk; :879 the 44-byte test, :889-892 the version slice, :894 the version text
//     :901-959   decrypt_edk_at_version; cache identifier :908-914, cache read :916-924, key store :934-937,
//                put :941-953, unwrap :958
//   mpl/src/aws_kms/branch_key_wrap.rs (md5 6b3ce1d284db43822c38b66b613c0002)
//     :61-80 compute_aad, :178-182 wrap's AAD, :230-290 unwrap (:236 length test, :254 `_version`, :269-273 AAD)
//   mpl/src/aws_kms/cache_entry_identifier.rs :35-66 (the T13 preimage)
//   mpl/src/key_store/branch_key_store.rs (md5 7d555128683db45dc6a2bc30b2805dd7)
//     :132-139 build_auth_ec; :148-186 fetch_record (GetItem key :157-161); :792-818 get_active_branch_key
//     (:798 sort key `branch:ACTIVE`, :811 build_auth_ec); :827-859 get_branch_key_version (:835-837 sort
//     key and fetch, :849-852)
//   mpl/src/key_store/record.rs :95-184 (reconstruction; T01 and T02 model it)
//   mpl/src/structures/encrypted_data_key.rs :14-26 (fields), :38-52 (accessors)
//   mpl/src/cmm/default_cmm.rs :198-201 (merged context), :237 (set on the materials), :242-249 (on_decrypt call)
//   Spec: spec/framework/aws-kms/aws-kms-hierarchical-keyring.md :147-148 and :231-232 (the id is the
//     configured one or the supplier's result for the materials' encryption context), :187-188 (OnEncrypt
//     provider id and info), :236-242 (OnDecrypt filter and attempt), :284-296 (OnDecrypt key store call),
//     :564-572 (Branch Key Supplier).
//   Tests (not proofs): mpl/tests/test_aws_kms_hierarchical_keyring.rs (md5 5b642998aaecd0a723f31327f4e0acba)
//     :1810 wrong provider id, :1841 non-UTF-8 info, :1872 wrong branch key id, :1901 no EDKs, :1924 only
//     non-matching EDKs (`NoMatchingDataKey`, nothing collected), :1640 and :2161 supplier.
//     See O3: none of them fails when one skip condition is removed.
//
// =============================================================================
// 2. CORRESPONDENCE TABLE (model item  <->  shipped code)
// =============================================================================
//   model                    shipped
//   -----------------------  -----------------------------------------------------------------------------
//   Str, Ec                  `String`, `&str`; the BTreeMap of attributes. COPIED from T01 (block A).
//   Bytes                    `Vec<u8>`, `&[u8]`. COPIED from T13.
//   Edk {pid, info, ct}      `EncryptedDataKey` :14-26; `key_provider_id()` `&str`, `key_provider_info()`
//                            `&[u8]`, `ciphertext()` `&[u8]`. The shipped struct is `#[non_exhaustive]`
//                            and has these three fields only.
//   hier_id()                KEY_PROVIDER_ID_HIERARCHY :807
//   ver_off(), ver_len()     CIPHERTEXT_VERSION_OFFSET :813, CIPHERTEXT_VERSION_LEN :817
//   Cfg {static_id,          `branch_key_id: Option<String>` :282 and `branch_key_id_supplier` :286 (a bool
//        has_supplier}       here: the supplier is the parameter `sup`)
//   resolve(cfg, sup, ec)    resolve_branch_key_id :831-856. `Some(s)` => `return Ok(id.clone())` :835-837;
//                            neither => `Err(Internal)` :841-846; supplier => :850-855. `None` is an `Err`.
//   passes(dec, id, e)       the three `continue`s :752-754, :756-758, :760-762, same order
//   dec                      `std::str::from_utf8` :756 (`Ok(s)` is `Some(s)`, `Err` is `None`)
//   enc                      `String::into_bytes` :722 (and `as_bytes` in the identifier, cache_entry_identifier.rs :55)
//   Req {id, ver}            the arguments of `build_cache_identifier` :908-914 and of the key store call
//                            :934-937: branch key id and version. `ver` is the 16 raw bytes (H_VER_TEXT).
//   req_of(id, e)            try_decrypt_edk: `None` for the early `Err` :879-888, else the slice
//                            ct[28..44] :889-892 with the `branch_key_id` PARAMETER :871
//   run(dec, id, ok, edks)   the `for` loop :751-772. `ok(e)` is `Ok(..)` at :765; an `Ok` returns :768, an
//                            `Err` is pushed :770 and the loop goes on
//   filt                     the list of EDKs that get past the three `continue`s
//   decrypt(..)              :739-748 then the loop
//   Outcome, outcome         :765-769 / :781-786 / :798-801
//   emit(enc, id, ct)        :720-724
//   encrypt_edk              :656-658 then :720-724
//   chosen_materials         `match cached { Some(entry) if within limits => entry's materials, _ => key
//                            store }` :684-718 (encrypt), :926-956 (decrypt). T14 decides which arm.
//   aad_id, aad_version      `materials.branch_key_id()`, `materials.branch_key_version()` in the
//                            `compute_aad` call: unwrap :269-273, wrap :178-182
//   ddb_key_ok               fetch_record's key :157-161 with `sort_key` = "branch:version:" + v :835
//   ks_materials             `get_branch_key_version` :849-852: build_auth_ec :132-139 then record.rs
//                            :95-184. The KMS call :839-847 is an `Err` exit only (A_KMS is T01's).
//   dec_fields               the arguments of `build_cache_identifier` for the decrypt scope :908-914
//   Fail, Materials,         COPIED from T01 (block B): record.rs :95-184 and its error sites
//   reconstruct, step_*
//   rec_auth_ec, k_tablename COPIED from T01 (block C): build_auth_ec :132-139
//   Fields, head, preimage,  COPIED from T13: cache_entry_identifier.rs :35-66
//   identifier, well_formed
//   bug06_dec_a, bug06_dec_b COPIED from T13 (BUG-06 decrypt-scope tuples), used only by W6
//   dec_toy, enc_toy,        NEW here: a toy codec that agrees on "a", "b", "c" and nothing else, and the
//   example_edks, ct60 ...   example data of W1 to W8
//
// COPIED, VERBATIM (checked by .agents/tasks/mpl-batch5-proofs/t19-copy-check.py)
//   from t01_keystore_auth_ec.rs: lines 241-271 (Str, Ec, the attribute names, type_active, version_prefix,
//     custom_prefix, type_beacon), 287-444 (key_len, Fail, Kind, kind_of, Materials, get, step_type,
//     step_version_string, step_version, step_branch_key_id, step_key, step_build, custom_ec, custom_fold,
//     reconstruct), 695-696 (k_tablename), 1458-1464 (rec_auth_ec).
//   from t13_cache_identifier.rs: lines 160-204 (Bytes, z, scope_encrypt, scope_decrypt, Fields, head,
//     opt_tail, preimage, body, identifier), 211-215 (well_formed), 896-901 (ASCII helpers), 925-945
//     (bug06_dec_a, bug06_dec_b).
//   Copied and not used by any T19 definition or theorem (kept so that the blocks stay verbatim): custom_fold,
//     type_beacon, k_create_time, k_hierarchy_version, Kind, kind_of, body. (`scope_encrypt` is used: the
//     copied `well_formed` reads it, and R4 and W6 call `well_formed`.)
//   Doc comments inside the verbatim blocks name items that T19 does not define and does not use as premises:
//     lemma_preimage_is_head_body and A_DIGEST_CR and H_SCOPE_PAIRING (T13), A_KMS and A_DDB (T01). They are
//     left as copied. The T19 premises are the A_* and H_* of the index above.
// RETYPED OR NEW HERE: everything else in this file.
// NOT COPIED (the task text suggested reusing T13, T14, T01 and T20 by copying; only T13 and T01 are copied):
//   T14 is not copied because the TTL gate, the kind gate and the lookup are not modeled: `hit` is an abstract
//   outcome here. T20 is not copied because no T20 definition is used: R8 and R9 are new statements that
//   share the shape of T20's `theorem_cross_keyring_rejected` (T24 has no such theorem). T04, T10 and T27
//   are only cited.
//
// =============================================================================
// 3. WHAT IS BOUND TO WHAT (code reading, with the model item that carries it)
// =============================================================================
//   input to the keyring          where it goes
//   ----------------------------  ---------------------------------------------------------------------------
//   static id (config)            `resolve` returns it; the encryption context is not read (R7)
//   supplier answer               `resolve` returns it when no static id is set (R7). The supplier gets a
//                                 clone of `materials.encryption_context()` (:850-852).
//   decryption materials' EC      (1) the supplier's input :747. (2) the EC bound in the AAD at :958
//                                 (H_SAME_MATERIALS). It is the message's context merged with the reproduced
//                                 one (default_cmm.rs :198-201, :237). Not authenticated until unwrap succeeds.
//   EDK provider id               the filter :752 only
//   EDK provider info             the filter :756-760 only (H_SAME_ARGS). Not passed on, not in the AAD.
//   EDK ciphertext bytes 28..44   the version of the request :889-894 (R4). EDK-controlled. Not compared with
//                                 anything; `unwrap` reads and drops them (:254, H_AAD_SOURCE).
//   EDK ciphertext, whole         `unwrap` :958
//   resolved id                   the filter, the cache identifier :912, the key store :935 (R2, R4). On
//                                 encrypt: the cache identifier :665-671, the key store :693 and the
//                                 provider info :722 (R11b).
//   materials returned by cache   the AAD id and version and the derived key in `wrap` and `unwrap` (R12).
//   or key store                  The keyring does not compare them with the request (O1).
//
// =============================================================================
// 4. HYPOTHESES AND EVIDENCE LEVELS
// =============================================================================
//  Evidence levels used in this file:
//    PROVED        machine-checked by Verus in this file, relative to the model and to the hypotheses
//    ASSUMED       taken as a premise or a definition; not proved here (A_*)
//    CODE READING  a claim about shipped code or std that Verus does not see (H_*); checked by a human
//                  reading the source at the lines named
//  No `assume`, `admit`, `external_body`, `external`, `assume_specification` or `#[verifier..]` attribute is
//  written in this file, and there is no uninterpreted spec function. `dec`, `enc`, `sup`, `ok`, `hit`,
//  `ks` and `vt` are function PARAMETERS of the spec functions and lemmas that use them, constrained only
//  by the `requires` of the lemma. The trusted base is Verus, Z3 and the vstd axioms for Seq and Map.
//
//  A_STR (ASSUMED, inherited from T01 and T02). Strings are `Seq<char>`. A Rust `String` is a sequence of
//    Unicode scalar values; the model does not use that it is valid UTF-8 except through `dec` and `enc`.
//  A_UTF8 (ASSUMED). `dec` stands for `std::str::from_utf8` and is any function from bytes to `Option<Str>`;
//    `enc` stands for `String::into_bytes` and is any function from strings to bytes. The model uses no
//    other property of UTF-8: not that `dec` is total on valid input, not that it is injective, not that `enc`
//    is injective. Id equality is `Seq<char>` equality: no case folding, no normalization, no trimming.
//  A_UTF8_ROUNDTRIP (ASSUMED). `dec(enc(s)) == Some(s)` for the id `s` a theorem names. It is a premise of R8,
//    R9, R10 and R11b, one id at a time, and std satisfies it for every `String` (reading std, not proved).
//    W5 shows R8 fails without it.
//  A_SUPPLIER (ASSUMED). `sup(ec)` is the answer the supplier gave in this one call (H_RESOLVE_ONCE). The model
//    puts no condition on it. R7 says what the model reads: the static id, or this answer.
//  A_ORACLE_PER_EDK (ASSUMED). `ok(e)` says whether `try_decrypt_edk` returned `Ok` for `e`. It is any predicate
//    of the EDK, so the loop theorems hold for every such predicate. It is a function of the EDK alone. The
//    shipped outcome of an attempt also depends on four things `ok` does not take: the cache contents (an
//    earlier attempt's put at :947-953 changes what a later attempt reads at :916-924), the clock (the TTL
//    gate, T14), the key store's state, and the decryption materials' encryption context (the AAD at :958,
//    branch_key_wrap.rs :269-273). Two attempts at the same EDK can differ in the shipped code and cannot
//    differ in the model. The theorems say nothing about those dependencies. Whether an attempt reaches the
//    cache, the key store or `unwrap` at all is not part of `ok`: that is the filter, which the model keeps
//    as `passes` (R1 to R3), and its link to the code is H_FILTER_BEFORE_CALLS.
//  A_DDB_KEY (ASSUMED). The item returned by `GetItem` for the key (`branch-key-id` = id, `type` = sort key)
//    has those two attributes with those values. DynamoDB returns the item stored at the key it was asked for;
//    nothing in the keyring checks it. T01's A_DDB is stronger (the whole item is the one that was written);
//    this one is only about the two key attributes. It says nothing about a key store other than
//    `DynamoDbKeyStore`.
//  A_KS_ECHO (ASSUMED). The materials the key store returns for a request have that request's id and
//    version. R11, R11a and A_DDB_KEY give it for `DynamoDbKeyStore`. For a `KeyStore` written by a user it
//    is not guaranteed by the keyring (O1). W7 shows, for the key store arm only, that materials with
//    another id reach the AAD without it.
//  A_CACHE_ECHO (ASSUMED). A cache hit for a request returns materials with that request's id and version.
//    W6 shows that the identifier alone does not give it (BUG-06, T13). T13 gives injectivity of the identifier
//    on tuples with NUL-free fields (its R4). An echo also needs every writer to store under an identifier
//    only materials for its own tuple (the put at :947-953), and no proof here states that. T14 puts which
//    BranchKey entry a keyring gets out of its scope.
//  H_MODEL_MATCH (CODE READING). The model functions perform, in the same order, the checks and steps of the
//    lines named in section 2. Checked by reading. Not machine-checked.
//  H_FILTER_BEFORE_CALLS (CODE READING). In the loop body (:751-772) the three tests are `continue` at :753,
//    :757 and :761, and the first call is `try_decrypt_edk` at :764. Nothing between :752 and :762 calls the
//    cache, the key store or `unwrap`. R3 says that, in the model, inserting an EDK that fails `passes` changes
//    nothing, because `run` skips it. That an EDK which fails `passes` in the shipped code has no effect
//    beyond the skip rests on this reading. The model cannot show it, because the model's `ok` takes the EDK
//    only (A_ORACLE_PER_EDK) and the cache, key store and unwrap are not in it.
//  H_RESOLVE_ONCE (CODE READING). `resolve_branch_key_id` has two call sites in mpl/src and esdk/src: :657
//    (`on_encrypt`) and :747 (`on_decrypt`), both before any EDK work (grep for `resolve_branch_key_id`).
//    Neither `try_decrypt_edk` nor `decrypt_edk_at_version` calls it.
//  H_SAME_ARGS (CODE READING). `try_decrypt_edk` receives `branch_key_id: &str` (:871) and passes it unchanged
//    to `decrypt_edk_at_version` (:895), which gives it to `build_cache_identifier` (:912) and to the key
//    store (:935). The version string is built once (:894) and given to both (:913, :936). The local
//    `edk_branch_key_id` (:756) is read once, at :760 (grep for `edk_branch_key_id`). `on_decrypt` passes
//    `&branch_key_id`, its own resolved id, at :764.
//  H_ONLY_CALLERS (CODE READING). `try_decrypt_edk` is called once (:764), `decrypt_edk_at_version` once
//    (:895). `.get_branch_key_version()` is called once in mpl/src and esdk/src outside the key store's own
//    client (:934) and `.get_active_branch_key()` once (:692). Checked by grep.
//  H_SAME_MATERIALS (CODE READING). `on_decrypt` owns `materials` and does not change it before the loop
//    ends. `try_decrypt_edk` and `decrypt_edk_at_version` take `&DecryptionMaterials` (:869, :903).
//    `add_data_key` consumes it only on the return path (:766-768). So the context the supplier saw at :747
//    is the context `unwrap` binds at :958. Not modeled.
//  H_AAD_SOURCE (CODE READING). `wrap` and `unwrap` call `compute_aad(materials.branch_key_id(),
//    materials.branch_key_version(), encryption_context)` (:178-182, :269-273). `unwrap` reads ct[28..44]
//    into `_version` (:254) and does not use it. The request's id and the EDK's provider info do not reach
//    `compute_aad`.
//  H_VER_TEXT (CODE READING). `uuid_16_bytes_to_str` (:644-646) is a function of the 16 bytes. The model keeps
//    the bytes; `vt` stands for it in R4 and R12.
//  H_KS_PATH (CODE READING). `get_branch_key_version` is `fetch_record(&branch_key_id, "branch:version:" + v)`
//    (:835-837), `decrypt_branch_key` (:839-847, which uses the id only to name errors), `build_auth_ec`
//    (:849) and the reconstruction (:851-852); `get_active_branch_key` is the same with the sort key
//    `branch:ACTIVE` (:798-811). The reconstruction is T01's and T02's model (their H_MODEL_MATCH).
//
// =============================================================================
// 5. FINDINGS AND OBSERVATIONS
// =============================================================================
//  F0 (no gap). Against the property of this target (only EDKs that name the keyring's own branch key id are
//    attempted; the request carries that id), the model and the code agree. No EXPECTED_FAIL obligation
//    exists. None was invented.
//  O1 (observation: the returned materials are not compared with the request; TB7 in the target text). After
//    the cache or the key store answers, the keyring uses the materials without comparing their id or
//    version with the request (:926-956; grep: hierarchical_keyring.rs never calls the accessors
//    `.branch_key_id()` or `.branch_key_version()` of materials).
//    The spec says the provider info "MUST be the UTF8 Encoded AWS DDB response `branch-key-id`" (spec :188);
//    the code writes the resolved id (:722). They are equal under A_KS_ECHO (R11b). For `DynamoDbKeyStore`,
//    R11 and R11a derive A_KS_ECHO from A_DDB_KEY. For another `KeyStore`, and for a cache hit, the premise is
//    open (W6, W7). The target text says decrypt "fails closed through the AAD". This proof does not show
//    that: it depends on the AAD being injective (T10, F1).
//  O2 (scope note of the target text, confirmed by reading). On decrypt the supplier's input is the decryption
//    materials' encryption context (:747, :850-852). Through `DefaultCmm` that is the message's context
//    merged with the reproduced one (default_cmm.rs :198-201, :237, :242-249). It is not authenticated until a
//    data key is recovered, and the EDK list is not either. The filter compares the EDKs with the supplier's
//    own answer (:760). So an attacker who edits the context can influence, through the supplier and to the
//    extent the supplier's answer depends on the context, which EDKs are attempted and which branch key id the
//    key store is asked for. R2 and R4 hold for that id. Which ids a deployment lets the supplier return is
//    the application's job. The same input drives T27.
//  O3 (observation, tests). No test in mpl/tests/test_aws_kms_hierarchical_keyring.rs fails when one of the
//    three skip conditions is removed. Each one was removed alone in a COPY of mpl/ under /tmp (not in the
//    repo): the provider id test (:752-754), the UTF-8 test (:756-758, replaced by a lossy conversion, which
//    changes behavior only for an id that contains U+FFFD, so no test can tell the two apart) and the id
//    comparison (:760-762). The file's 58 tests passed in each case (record:
//    .agents/tasks/mpl-batch5-proofs/t19-test-sensitivity.md). A skipped EDK and an attempted EDK whose
//    unwrap fails look the same from outside, and `FakeKeyStore` answers the same
//    materials for every request and ignores the id it is given (:1379-1388). R2 and R3 state that an EDK
//    which fails the filter is not attempted, for the model. No test states it for the shipped code.
//  O4 (observation, BUG-05(b)). An EDK that passes the filter and has 44 to 59 bytes makes a request (W3,
//    :879 against branch_key_wrap.rs :236). The request carries the resolved id. T19 does not count requests.
//  O5 (observation). The EDK's provider info is not in the AAD (H_AAD_SOURCE). It is the only thing the filter
//    reads. What an attacker gains by relabeling an EDK with another id is bounded by what the AAD binds, and
//    that is not proved here.
//  O6 (observation). Id comparison is exact, byte for byte after decoding (:760, A_UTF8). Two ids that differ
//    only in case or in Unicode normalization form are two ids. A NUL in an id is allowed here; its effect on
//    the cache identifier is BUG-06 (W6).
//
// =============================================================================
// 6. OVERLAP
// =============================================================================
//  Mahnush_Verus (origin/Mahnush_Verus, tip 8d6381e; .agents/tasks/mpl-batch5-proofs/t19-run-notes.md): no
//    overlap. `git grep 'verus!'` finds nothing under mpl/ there, and the branch has no verus-proofs/
//    directory. Its EDK-related proofs are the ESDK wire reader (`read_edks`, the provider id and info as
//    length-prefixed fields) and the EDK count check; none reads a hierarchical keyring, a provider info
//    value or a branch key id. T19 takes parsed EDKs as its input.
//  This repository: T13 (cache identifier): its definitions are copied and one pair of its tuples is read (W6).
//    W6 restates the decrypt half of T13's `lemma_bug06_witness_collides` (t13_cache_identifier.rs :955-958
//    and :961) on those tuples, and adds that the branch key ids and the names differ. No other T13 theorem
//    is restated. T14 (cache gates): only cited, `hit` is an abstract outcome here. T01 and T02 (key store
//    reconstruction): their functions are copied; R11 to R11b are new statements about them. T20 and T24:
//    raw AES keyring provider info; no definition of either is used. R8 and R9 are new statements with the
//    shape of T20's `theorem_cross_keyring_rejected` (T24 has no such theorem). T27 (EDK loop bound, not
//    proved) is not touched. T04 (wrap and unwrap) and T10 (AAD layout) are cited as the places that decide
//    what the AAD binds.
// =============================================================================
// 7. SECTIONS OF THE CODE BELOW
// =============================================================================
//  The labels `SECTION 1` to `SECTION 10` in the code are separate from the numbered sections of this
//  header. Where this header says "section 2", "section 4" or "section 5" it means a header section. The
//  label `SECTION 2: Specification functions` sits inside the verbatim T01 copy (block B) and is copied.
//  A second label `SECTION 2` (resolve_branch_key_id) is T19's own.
//    1 types and constants (T01 block A copy)        6 lemmas about the loop
//    2 specification functions (T01 block B and      7 the decrypt-side theorems
//      T13 copies, copied labels)                    8 the encrypt/decrypt binding
//    2 the branch key id the keyring resolves        9 what reaches unwrap (T01 copy; A_DDB_KEY, A_CACHE_ECHO)
//    3 the on_decrypt filter and loop               10 witnesses W1 to W8
//    4 what on_encrypt writes
//    5 what the key store hands to unwrap
// =============================================================================
use vstd::prelude::*;

verus! {

// ============================================================
// SECTION 1: Types and constants
// ============================================================

// ############################################################################
// BEGIN VERBATIM COPY of verus-proofs/t01_keystore_auth_ec.rs lines 241-271
// (Str, Ec and the attribute constants). Do not edit here.
// ############################################################################
pub type Str = Seq<char>;
pub type Ec = Map<Str, Str>;

/// The record attribute names and prefixes (attributes.rs :11-24).
pub open spec fn k_type() -> Str { seq!['t', 'y', 'p', 'e'] }
pub open spec fn k_version() -> Str { seq!['v', 'e', 'r', 's', 'i', 'o', 'n'] }
pub open spec fn k_id() -> Str {
    seq!['b', 'r', 'a', 'n', 'c', 'h', '-', 'k', 'e', 'y', '-', 'i', 'd']
}
pub open spec fn k_create_time() -> Str {
    seq!['c', 'r', 'e', 'a', 't', 'e', '-', 't', 'i', 'm', 'e']
}
pub open spec fn k_hierarchy_version() -> Str {
    seq!['h', 'i', 'e', 'r', 'a', 'r', 'c', 'h', 'y', '-', 'v', 'e', 'r', 's', 'i', 'o', 'n']
}
/// TYPE_BRANCH_ACTIVE = "branch:ACTIVE"
pub open spec fn type_active() -> Str {
    seq!['b', 'r', 'a', 'n', 'c', 'h', ':', 'A', 'C', 'T', 'I', 'V', 'E']
}
/// TYPE_BRANCH_VERSION_PREFIX = "branch:version:"
pub open spec fn version_prefix() -> Str {
    seq!['b', 'r', 'a', 'n', 'c', 'h', ':', 'v', 'e', 'r', 's', 'i', 'o', 'n', ':']
}
/// CUSTOM_EC_PREFIX = "aws-crypto-ec:"
pub open spec fn custom_prefix() -> Str {
    seq!['a', 'w', 's', '-', 'c', 'r', 'y', 'p', 't', 'o', '-', 'e', 'c', ':']
}
/// TYPE_BEACON_ACTIVE = "beacon:ACTIVE" (rejected by this function; used in a corollary)
pub open spec fn type_beacon() -> Str {
    seq!['b', 'e', 'a', 'c', 'o', 'n', ':', 'A', 'C', 'T', 'I', 'V', 'E']
}
// ############################################################################
// END VERBATIM COPY (T01 block A)
// ############################################################################

// ############################################################################
// BEGIN VERBATIM COPY of verus-proofs/t01_keystore_auth_ec.rs lines 287-444
// (key_len, Fail, Kind, kind_of, Materials, get, step_*, custom_ec, custom_fold, reconstruct).
// Do not edit here. `custom_fold`, `Kind` and `kind_of` are copied with the block and are not used by T19.
// ############################################################################
/// The fixed-size branch key length (structures.md "This key MUST be 32 bytes long").
pub open spec fn key_len() -> nat { 32 }

/// The error sites of the function. Every one maps to Kind::InvalidMaterials.
#[derive(PartialEq, Eq)]
pub enum Fail {
    MissingType,                // record.rs :101-106
    BadTypeValue,               // :108-116
    MissingVersionForActive,    // :119-128
    BadVersionString,           // :137-148 (bare prefix, wrong prefix)
    MissingBranchKeyId,         // :151-158
    BadKeyLength,               // :164-172
    BuilderRejectedEmptyId,     // :175-183 via branch_key_materials.rs :174-176
    BuilderRejectedEmptyVersion, // :175-183 via branch_key_materials.rs :178-180 (unreachable)
}

#[derive(PartialEq, Eq)]
pub enum Kind {
    InvalidMaterials,
}

/// Every error site calls malformed(), which is Error::new(Kind::InvalidMaterials, ..).
pub open spec fn kind_of(f: Fail) -> Kind { Kind::InvalidMaterials }

/// BranchKeyMaterials (branch_key_materials.rs :16-21). branch_key is a [u8;32] in Rust;
/// its length is carried explicitly here.
pub struct Materials {
    pub branch_key: Seq<u8>,
    pub branch_key_id: Str,
    pub branch_key_version: Str,
    pub encryption_context: Ec,
}

// ============================================================
// SECTION 2: Specification functions (the model of the code)
// ============================================================

pub open spec fn get(ec: Ec, k: Str) -> Option<Str> {
    if ec.contains_key(k) { Some(ec[k]) } else { None }
}

/// record.rs :101-116
pub open spec fn step_type(ec: Ec) -> Result<Str, Fail> {
    match get(ec, k_type()) {
        None => Err(Fail::MissingType),
        Some(ty) => {
            if ty != type_active() && !version_prefix().is_prefix_of(ty) {
                Err(Fail::BadTypeValue)
            } else {
                Ok(ty)
            }
        },
    }
}

/// record.rs :119-131
pub open spec fn step_version_string(ec: Ec, ty: Str) -> Result<Str, Fail> {
    if ty == type_active() {
        match get(ec, k_version()) {
            None => Err(Fail::MissingVersionForActive),
            Some(v) => Ok(v),
        }
    } else {
        Ok(ty)
    }
}

/// record.rs :137-149: strip_prefix(VERSION_PREFIX).filter(|v| !v.is_empty())
pub open spec fn step_version(vs: Str) -> Result<Str, Fail> {
    if version_prefix().is_prefix_of(vs) && vs.skip(version_prefix().len() as int).len() != 0 {
        Ok(vs.skip(version_prefix().len() as int))
    } else {
        Err(Fail::BadVersionString)
    }
}

/// record.rs :151-159
pub open spec fn step_branch_key_id(ec: Ec) -> Result<Str, Fail> {
    match get(ec, k_id()) {
        None => Err(Fail::MissingBranchKeyId),
        Some(id) => Ok(id),
    }
}

/// record.rs :164-172: <[u8;32]>::try_from(slice) is Ok exactly when the length is 32.
pub open spec fn step_key(pt: Seq<u8>) -> Result<Seq<u8>, Fail> {
    if pt.len() == key_len() { Ok(pt) } else { Err(Fail::BadKeyLength) }
}

/// record.rs :175-183 with branch_key_materials.rs :173-189 (build()).
/// build() checks id (:174-176), then version (:178-180); `required()` cannot fail.
pub open spec fn step_build(key: Seq<u8>, id: Str, ver: Str, ctx: Ec) -> Result<Materials, Fail> {
    if id.len() == 0 {
        Err(Fail::BuilderRejectedEmptyId)
    } else if ver.len() == 0 {
        Err(Fail::BuilderRejectedEmptyVersion)
    } else {
        Ok(Materials {
            branch_key: key,
            branch_key_id: id,
            branch_key_version: ver,
            encryption_context: ctx,
        })
    }
}

/// record.rs :79-91 as a set comprehension: the custom EC is exactly the entries whose key
/// starts with `aws-crypto-ec:`, with that prefix stripped. (custom_fold below is the loop.)
pub open spec fn custom_ec(ec: Ec) -> Ec {
    Map::new(
        ec.dom().map_by(
            |k: Str| k.skip(custom_prefix().len() as int),
            |s: Str| custom_prefix() + s,
        ),
        |s: Str| ec[custom_prefix() + s],
    )
}

/// The loop at record.rs :84-88 over an enumeration `keys` of the map's keys, in the order
/// the iterator yields them (BTreeMap iterates in sorted order; the model accepts ANY order).
pub open spec fn custom_fold(ec: Ec, keys: Seq<Str>) -> Ec
    decreases keys.len(),
{
    if keys.len() == 0 {
        Map::empty()
    } else {
        let acc = custom_fold(ec, keys.drop_last());
        let k = keys.last();
        if custom_prefix().is_prefix_of(k) {
            acc.insert(k.skip(custom_prefix().len() as int), ec[k])
        } else {
            acc
        }
    }
}

/// The whole function (record.rs :95-184), in the order the code executes its checks.
pub open spec fn reconstruct(ec: Ec, pt: Seq<u8>) -> Result<Materials, Fail> {
    match step_type(ec) {
        Err(f) => Err(f),
        Ok(ty) => match step_version_string(ec, ty) {
            Err(f) => Err(f),
            Ok(vs) => match step_version(vs) {
                Err(f) => Err(f),
                Ok(ver) => match step_branch_key_id(ec) {
                    Err(f) => Err(f),
                    Ok(id) => {
                        let ctx = custom_ec(ec);   // :161-162, infallible
                        match step_key(pt) {
                            Err(f) => Err(f),
                            Ok(key) => step_build(key, id, ver, ctx),
                        }
                    },
                },
            },
        },
    }
}
// ############################################################################
// END VERBATIM COPY (T01 block B)
// ############################################################################

// ############################################################################
// BEGIN VERBATIM COPY of verus-proofs/t01_keystore_auth_ec.rs lines 695-696 and 1458-1464
// (`k_tablename` and `rec_auth_ec`). Do not edit here.
// ############################################################################
/// ATTR_TABLENAME = "tablename"
pub open spec fn k_tablename() -> Str { seq!['t', 'a', 'b', 'l', 'e', 'n', 'a', 'm', 'e'] }
/// DynamoDbKeyStore::build_auth_ec (branch_key_store.rs :132-139): `record.attributes.clone()`
/// then insert `tablename` = the logical key store name. This is the EC handed to the
/// reconstruction (get_active_branch_key :811, get_branch_key_version :849, get_beacon_key :884,
/// version_key :671).
pub open spec fn rec_auth_ec(attrs: Ec, n: Str) -> Ec {
    attrs.insert(k_tablename(), n)
}
// ############################################################################
// END VERBATIM COPY (T01 block C)
// ############################################################################

// ############################################################################
// BEGIN VERBATIM COPY of verus-proofs/t13_cache_identifier.rs lines 160-204, 211-215,
// 896-901 and 925-945 (`Bytes`, `z`, the scope bytes, `Fields`, `head`, `opt_tail`,
// `preimage`, `body`, `identifier`; `well_formed`; the ASCII helpers; the two BUG-06 decrypt-scope
// tuples). Do not edit here. `body` is copied with the block and is not used by T19. `scope_encrypt` is used, by `well_formed`.
// ############################################################################
pub type Bytes = Seq<u8>;

/// [NULL_BYTE], the single separator (cache_entry_identifier.rs :20).
pub open spec fn z() -> Bytes { seq![0u8] }

/// The call-site scope bytes (hierarchical_keyring.rs :821, :825).
pub open spec fn scope_encrypt() -> u8 { 0x01u8 }
pub open spec fn scope_decrypt() -> u8 { 0x02u8 }

/// The inputs of build_cache_identifier. `version: None` is the encrypt shape.
pub struct Fields {
    pub scope: u8,
    pub partition: Bytes,
    pub name: Bytes,
    pub branch_key_id: Bytes,
    pub version: Option<Bytes>,
}

/// vec![RESOURCE_ID_HIERARCHICAL_KEYRING, NULL_BYTE, scope_id, NULL_BYTE]  (:42-47).
/// RESOURCE_ID_HIERARCHICAL_KEYRING = 0x02 (:18).
pub open spec fn head(scope: u8) -> Bytes { seq![0x02u8, 0x00u8, scope, 0x00u8] }

/// `if let Some(version) = branch_key_version { push(NULL_BYTE); extend(version) }`  (:57-60).
pub open spec fn opt_tail(v: Option<Bytes>) -> Bytes {
    match v {
        Some(x) => z() + x,
        None => Seq::empty(),
    }
}

/// The preimage, in the order the code appends to `buf` (:42-60).
pub open spec fn preimage(t: Fields) -> Bytes {
    head(t.scope) + t.partition + z() + t.name + z() + t.branch_key_id + opt_tail(t.version)
}

/// Everything after the four head bytes, right-nested (concatenation is associative; this
/// form is easier for the proofs). `lemma_preimage_is_head_body` ties it to `preimage`.
pub open spec fn body(t: Fields) -> Bytes {
    t.partition + (z() + (t.name + (z() + (t.branch_key_id + opt_tail(t.version)))))
}

/// SHA-384 idealized as a function h (A_DIGEST_CR); the identifier is h(preimage).
pub open spec fn identifier(h: spec_fn(Bytes) -> Bytes, t: Fields) -> Bytes {
    h(preimage(t))
}
/// H_SCOPE_PAIRING: encrypt scope with no version, decrypt scope with a version.
pub open spec fn well_formed(t: Fields) -> bool {
    (t.scope == scope_encrypt() && t.version is None)
    || (t.scope == scope_decrypt() && t.version is Some)
}
/// ASCII helpers for the witnesses: "tenant", "x", "L", "bk", "v" (byte values).
pub open spec fn s_tenant() -> Bytes { seq![116u8, 101u8, 110u8, 97u8, 110u8, 116u8] }
pub open spec fn s_x() -> Bytes { seq![120u8] }
pub open spec fn s_l() -> Bytes { seq![76u8] }
pub open spec fn s_bk() -> Bytes { seq![98u8, 107u8] }
pub open spec fn s_v() -> Bytes { seq![118u8] }
/// Decrypt scope: partition "tenant", name "L", id "bk\0x", version "v".
pub open spec fn bug06_dec_a() -> Fields {
    Fields {
        scope: 0x02u8,
        partition: s_tenant(),
        name: s_l(),
        branch_key_id: s_bk() + z() + s_x(),
        version: Some(s_v()),
    }
}

/// Decrypt scope: partition "tenant", name "L\0bk", id "x", version "v".
pub open spec fn bug06_dec_b() -> Fields {
    Fields {
        scope: 0x02u8,
        partition: s_tenant(),
        name: s_l() + z() + s_bk(),
        branch_key_id: s_x(),
        version: Some(s_v()),
    }
}
// ############################################################################
// END VERBATIM COPY (T13 blocks)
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

// ============================================================
// SECTION 2: The branch key id the keyring resolves (resolve_branch_key_id, :831-856)
// ============================================================

/// What `HierarchicalKeyringInner` holds about the id (:279-286): the static id, and whether a
/// supplier is configured. `build()` rejects both set and neither set (:554-566); the model
/// does not assume that and handles all four combinations.
pub struct Cfg {
    pub static_id: Option<Str>,
    pub has_supplier: bool,
}

/// `resolve_branch_key_id` (:831-856). `None` is an `Err` return: the `Internal` error when neither
/// is set (:841-846) or an error from the supplier (`?`, :854). `sup(ec)` is the value the supplier
/// returns for the encryption context in this one call (A_SUPPLIER). The static id wins when both
/// are set (:835-837).
pub open spec fn resolve(cfg: Cfg, sup: spec_fn(Ec) -> Option<Str>, ec: Ec) -> Option<Str> {
    match cfg.static_id {
        Some(s) => Some(s),
        None => if cfg.has_supplier { sup(ec) } else { None },
    }
}

// ============================================================
// SECTION 3: The on_decrypt filter and loop (:734-802), the request each attempt makes (:867-959)
// ============================================================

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

/// The result of `on_decrypt` (:734-802), up to the loop. `None` is an `Err` return before any EDK is
/// looked at: a plaintext data key is already present (:739-744), or the id did not resolve (:746-748).
pub open spec fn decrypt(
    cfg: Cfg,
    sup: spec_fn(Ec) -> Option<Str>,
    dec: spec_fn(Bytes) -> Option<Str>,
    ok: spec_fn(Edk) -> bool,
    ec: Ec,
    pdk_present: bool,
    edks: Seq<Edk>,
) -> Option<Run> {
    if pdk_present {
        None
    } else {
        match resolve(cfg, sup, ec) {
            None => None,
            Some(id) => Some(run(dec, id, ok, edks)),
        }
    }
}

/// How `on_decrypt` ends, from the loop result (:765-769 Ok; :781-786 `NoMatchingDataKey`; :798-801 all failed).
pub enum Outcome {
    Decrypted,
    NoMatch,
    AllFailed,
}

pub open spec fn outcome(r: Run) -> Outcome {
    if r.winner is Some {
        Outcome::Decrypted
    } else if r.attempted.len() == 0 {
        Outcome::NoMatch
    } else {
        Outcome::AllFailed
    }
}

// ============================================================
// SECTION 4: What on_encrypt writes into the EDK (:720-724)
// ============================================================

/// The EDK `on_encrypt` builds: provider id "aws-kms-hierarchy" (:721), provider info = the resolved id
/// as bytes, `branch_key_id.into_bytes()` (:722), and the wrapped key (:723). `enc` stands for
/// `String::into_bytes` (A_UTF8). `ct` is the output of `branch_key_wrap::wrap` (T04), any bytes here.
pub open spec fn emit(enc: spec_fn(Str) -> Bytes, id: Str, ct: Bytes) -> Edk {
    Edk { pid: hier_id(), info: enc(id), ct }
}

/// `on_encrypt` up to the EDK (:654-724). `None` is an `Err` return at :656-658.
pub open spec fn encrypt_edk(
    cfg: Cfg,
    sup: spec_fn(Ec) -> Option<Str>,
    enc: spec_fn(Str) -> Bytes,
    ec: Ec,
    ct: Bytes,
) -> Option<Edk> {
    match resolve(cfg, sup, ec) {
        None => None,
        Some(id) => Some(emit(enc, id, ct)),
    }
}

// ============================================================
// SECTION 5: What the key store hands to unwrap (:926-958; branch_key_wrap.rs :230-290)
// ============================================================

/// The materials a call site uses: the cached materials when the cache read gives a fresh `BranchKey`
/// entry, else the key store's result. Decrypt: `decrypt_edk_at_version` (:926-956, hit :927-929, key
/// store :930-955), handed to `unwrap` (:958). Encrypt: `on_encrypt` (:683-718, hit :684-687, key store
/// :688-717), handed to `wrap` (:686, :712-716). T14 decides which case holds; here `hit` is its
/// outcome. The `Err` exits (cache read, kind check, key store, entry build, put) are not modeled.
pub open spec fn chosen_materials(hit: Option<Materials>, ks: Materials) -> Materials {
    match hit {
        Some(m) => m,
        None => ks,
    }
}

/// The id and version `unwrap` and `wrap` put into the AAD: the materials' own (unwrap
/// branch_key_wrap.rs :269-273, wrap :178-182, both via `compute_aad` :61-80). Not the request, and not
/// the EDK's provider info (H_AAD_SOURCE).
pub open spec fn aad_id(m: Materials) -> Str { m.branch_key_id }
pub open spec fn aad_version(m: Materials) -> Str { m.branch_key_version }

/// A_DDB_KEY: the item `GetItem` returned for the key (`branch-key-id` = id, `type` = "branch:version:" + v)
/// carries those two key attributes (branch_key_store.rs :835-837 asks for exactly that key, :157-161).
pub open spec fn ddb_key_ok(attrs: Ec, id: Str, v: Str) -> bool {
    &&& attrs.contains_key(k_id())
    &&& attrs[k_id()] == id
    &&& attrs.contains_key(k_type())
    &&& attrs[k_type()] == version_prefix() + v
}

/// `DynamoDbKeyStore::get_branch_key_version` after the KMS call (branch_key_store.rs :849-852): the
/// authenticated EC `build_auth_ec` (:132-139) goes to the reconstruction `record.rs :95-184`. The KMS
/// call (:839-847) is an `Err` exit only (A_KMS is T01's).
pub open spec fn ks_materials(attrs: Ec, name: Str, pt: Seq<u8>) -> Result<Materials, Fail> {
    reconstruct(rec_auth_ec(attrs, name), pt)
}

/// The cache identifier input of an attempt (:908-914): decrypt scope, partition id, logical key store
/// name, the request's id, and the request's version text, all as bytes. `enc` is `String::as_bytes`
/// and `vt` is `uuid_16_bytes_to_str` (H_VER_TEXT).
pub open spec fn dec_fields(
    part: Bytes,
    name: Bytes,
    enc: spec_fn(Str) -> Bytes,
    vt: spec_fn(Bytes) -> Str,
    q: Req,
) -> Fields {
    Fields {
        scope: scope_decrypt(),
        partition: part,
        name,
        branch_key_id: enc(q.id),
        version: Some(enc(vt(q.ver))),
    }
}

// ============================================================
// SECTION 6: Lemmas about the loop
// ============================================================

/// `filt` keeps exactly the EDKs that pass: every kept EDK is an input EDK and passes, and every
/// input EDK that passes is kept.
pub proof fn lemma_filt_exact(dec: spec_fn(Bytes) -> Option<Str>, id: Str, edks: Seq<Edk>)
    ensures
        forall|e: Edk| #[trigger] filt(dec, id, edks).contains(e) ==> edks.contains(e) && passes(dec, id, e),
        forall|e: Edk| #[trigger] edks.contains(e) && passes(dec, id, e) ==> filt(dec, id, edks).contains(e),
    decreases edks.len(),
{
    if edks.len() > 0 {
        let rest = edks.drop_first();
        lemma_filt_exact(dec, id, rest);
        assert forall|e: Edk| #[trigger] filt(dec, id, edks).contains(e) implies edks.contains(e) && passes(dec, id, e) by {
            if passes(dec, id, edks.first()) {
                if e != edks.first() {
                    assert(filt(dec, id, rest).contains(e));
                    assert(rest.contains(e));
                    let i = choose|i: int| 0 <= i < rest.len() && rest[i] == e;
                    assert(edks[i + 1] == e);
                }
            } else {
                assert(filt(dec, id, rest).contains(e));
                let i = choose|i: int| 0 <= i < rest.len() && rest[i] == e;
                assert(edks[i + 1] == e);
            }
        }
        assert forall|e: Edk| #[trigger] edks.contains(e) && passes(dec, id, e) implies filt(dec, id, edks).contains(e) by {
            let i = choose|i: int| 0 <= i < edks.len() && edks[i] == e;
            if i == 0 {
                assert(passes(dec, id, edks.first()));
                assert(filt(dec, id, edks) == seq![edks.first()] + filt(dec, id, rest));
                assert(filt(dec, id, edks)[0] == e);
            } else {
                assert(rest[i - 1] == e);
                assert(rest.contains(e));
                assert(filt(dec, id, rest).contains(e));
                if passes(dec, id, edks.first()) {
                    let f = filt(dec, id, rest);
                    let j = choose|j: int| 0 <= j < f.len() && f[j] == e;
                    assert(filt(dec, id, edks)[j + 1] == e);
                }
            }
        }
    }
}

/// A non-matching EDK is invisible: running the loop over the whole list gives the same result as running
/// it over only the EDKs that pass. So an EDK that fails the filter has no effect on which EDKs are
/// attempted, on the requests, or on the winner.
pub proof fn lemma_run_ignores_non_matching(
    dec: spec_fn(Bytes) -> Option<Str>,
    id: Str,
    ok: spec_fn(Edk) -> bool,
    edks: Seq<Edk>,
)
    ensures
        run(dec, id, ok, edks) == run(dec, id, ok, filt(dec, id, edks)),
    decreases edks.len(),
{
    if edks.len() > 0 {
        let rest = edks.drop_first();
        lemma_run_ignores_non_matching(dec, id, ok, rest);
        let e = edks.first();
        if passes(dec, id, e) {
            let f = filt(dec, id, rest);
            let fe = filt(dec, id, edks);
            assert(fe == seq![e] + f);
            assert(fe.first() == e);
            assert(fe.drop_first() =~= f);
            assert(fe.len() > 0);
        }
    }
}

/// The shape of the loop result. With `r = run(dec, id, ok, edks)`:
///  (a) the attempted EDKs are a prefix of the EDKs that pass;
///  (b) with no winner, they are all of them, and the oracle accepted none;
///  (c) with a winner `w`, the last attempted EDK is `w`, `ok(w)` holds, and the oracle accepted no earlier one;
///  (d) the requests are the requests of the attempted EDKs, in order.
pub proof fn lemma_run_shape(
    dec: spec_fn(Bytes) -> Option<Str>,
    id: Str,
    ok: spec_fn(Edk) -> bool,
    edks: Seq<Edk>,
)
    ensures
        ({
            let r = run(dec, id, ok, edks);
            &&& r.attempted.is_prefix_of(filt(dec, id, edks))
            &&& (r.winner is None ==> r.attempted == filt(dec, id, edks))
            &&& (r.winner is None ==> forall|j: int| 0 <= j < r.attempted.len() ==> !ok(#[trigger] r.attempted[j]))
            &&& (r.winner is Some ==> {
                &&& r.attempted.len() >= 1
                &&& r.attempted.last() == r.winner->Some_0
                &&& ok(r.winner->Some_0)
                &&& forall|j: int| 0 <= j < r.attempted.len() - 1 ==> !ok(#[trigger] r.attempted[j])
            })
            &&& r.reqs == reqs_of(id, r.attempted)
        }),
    decreases edks.len(),
{
    if edks.len() > 0 {
        let rest = edks.drop_first();
        lemma_run_shape(dec, id, ok, rest);
        let e = edks.first();
        let r = run(dec, id, ok, edks);
        let rr = run(dec, id, ok, rest);
        if !passes(dec, id, e) {
            assert(r == rr);
            assert(filt(dec, id, edks) == filt(dec, id, rest));
        } else if ok(e) {
            assert(r.attempted == seq![e]);
            assert(filt(dec, id, edks) == seq![e] + filt(dec, id, rest));
            assert(r.attempted.is_prefix_of(filt(dec, id, edks)));
            assert(r.reqs == reqs_of(id, r.attempted)) by {
                assert(r.attempted.first() == e);
                assert(r.attempted.drop_first() =~= Seq::<Edk>::empty());
                assert(reqs_of(id, Seq::<Edk>::empty()) == Seq::<Req>::empty());
                assert(opt_seq(req_of(id, e)) + Seq::<Req>::empty() =~= opt_seq(req_of(id, e)));
            }
        } else {
            let fe = filt(dec, id, edks);
            let fr = filt(dec, id, rest);
            assert(fe == seq![e] + fr);
            assert(r.attempted == seq![e] + rr.attempted);
            assert(r.attempted.is_prefix_of(fe)) by {
                assert(rr.attempted.is_prefix_of(fr));
                assert(r.attempted.len() <= fe.len());
                assert(r.attempted =~= fe.subrange(0, r.attempted.len() as int));
            }
            if r.winner is None {
                assert(rr.winner is None);
                assert(r.attempted == fe);
                assert forall|j: int| 0 <= j < r.attempted.len() implies !ok(#[trigger] r.attempted[j]) by {
                    if j == 0 {
                    } else {
                        assert(r.attempted[j] == rr.attempted[j - 1]);
                    }
                }
            } else {
                assert(rr.winner is Some);
                assert(r.attempted.last() == rr.attempted.last());
                assert forall|j: int| 0 <= j < r.attempted.len() - 1 implies !ok(#[trigger] r.attempted[j]) by {
                    if j == 0 {
                    } else {
                        assert(r.attempted[j] == rr.attempted[j - 1]);
                    }
                }
            }
            assert(r.reqs == reqs_of(id, r.attempted)) by {
                assert(r.attempted.first() == e);
                assert(r.attempted.drop_first() =~= rr.attempted);
            }
        }
    }
}

/// Every request in `reqs_of(id, es)` carries `id`, has 16 version bytes, and comes from an EDK of `es`
/// whose ciphertext has at least 44 bytes and whose bytes 28..44 are the version.
pub proof fn lemma_reqs_of_carry_id(id: Str, es: Seq<Edk>)
    ensures
        forall|q: Req| #[trigger] reqs_of(id, es).contains(q) ==> {
            &&& q.id == id
            &&& q.ver.len() == ver_len()
            &&& exists|e: Edk| #[trigger] es.contains(e) && e.ct.len() >= ver_off() + ver_len()
                && q.ver == e.ct.subrange(ver_off(), ver_off() + ver_len())
        },
    decreases es.len(),
{
    if es.len() > 0 {
        let rest = es.drop_first();
        lemma_reqs_of_carry_id(id, rest);
        assert forall|q: Req| #[trigger] reqs_of(id, es).contains(q) implies {
            &&& q.id == id
            &&& q.ver.len() == ver_len()
            &&& exists|e: Edk| #[trigger] es.contains(e) && e.ct.len() >= ver_off() + ver_len()
                && q.ver == e.ct.subrange(ver_off(), ver_off() + ver_len())
        } by {
            let head = opt_seq(req_of(id, es.first()));
            let all = head + reqs_of(id, rest);
            assert(reqs_of(id, es) == all);
            let i = choose|i: int| 0 <= i < all.len() && all[i] == q;
            if i < head.len() {
                assert(head.len() == 1);
                assert(q == head[0]);
                assert(es.contains(es.first()));
            } else {
                assert(reqs_of(id, rest)[i - head.len()] == q);
                assert(reqs_of(id, rest).contains(q));
                let e = choose|e: Edk| #[trigger] rest.contains(e) && e.ct.len() >= ver_off() + ver_len()
                    && q.ver == e.ct.subrange(ver_off(), ver_off() + ver_len());
                let k = choose|k: int| 0 <= k < rest.len() && rest[k] == e;
                assert(es[k + 1] == e);
                assert(es.contains(e));
            }
        }
    }
}

// ============================================================
// SECTION 7: The decrypt-side theorems
// ============================================================

/// R1 (the filter is exact). `passes` holds exactly when the provider id is "aws-kms-hierarchy" and the
/// provider info decodes to the resolved id. This is the filter of :752-762 written as one condition.
pub proof fn theorem_filter_exact(dec: spec_fn(Bytes) -> Option<Str>, id: Str, e: Edk)
    ensures
        passes(dec, id, e) <==> (e.pid == hier_id() && dec(e.info) == Some(id)),
{
}

/// R2 (only matching EDKs are attempted). For every list, every oracle and every id: each attempted EDK has
/// provider id "aws-kms-hierarchy" and provider info that decodes to the resolved id, and is an input EDK.
/// An input EDK that fails the filter is never attempted, whatever the oracle says.
pub proof fn theorem_only_matching_edks_attempted(
    dec: spec_fn(Bytes) -> Option<Str>,
    id: Str,
    ok: spec_fn(Edk) -> bool,
    edks: Seq<Edk>,
)
    ensures
        ({
            let r = run(dec, id, ok, edks);
            &&& forall|e: Edk| #[trigger] r.attempted.contains(e) ==> {
                &&& e.pid == hier_id()
                &&& dec(e.info) == Some(id)
                &&& edks.contains(e)
            }
            &&& forall|e: Edk| #[trigger] edks.contains(e) && !(e.pid == hier_id() && dec(e.info) == Some(id))
                ==> !r.attempted.contains(e)
            &&& (r.winner is Some ==> {
                &&& r.winner->Some_0.pid == hier_id()
                &&& dec(r.winner->Some_0.info) == Some(id)
            })
        }),
{
    lemma_run_shape(dec, id, ok, edks);
    lemma_filt_exact(dec, id, edks);
    let r = run(dec, id, ok, edks);
    let f = filt(dec, id, edks);
    assert forall|e: Edk| #[trigger] r.attempted.contains(e) implies {
        &&& e.pid == hier_id()
        &&& dec(e.info) == Some(id)
        &&& edks.contains(e)
    } by {
        let i = choose|i: int| 0 <= i < r.attempted.len() && r.attempted[i] == e;
        assert(f[i] == e);
        assert(f.contains(e));
    }
    assert forall|e: Edk| #[trigger] edks.contains(e) && !(e.pid == hier_id() && dec(e.info) == Some(id))
        implies !r.attempted.contains(e) by {
        if r.attempted.contains(e) {
            let i = choose|i: int| 0 <= i < r.attempted.len() && r.attempted[i] == e;
            assert(f[i] == e);
            assert(f.contains(e));
        }
    }
    if r.winner is Some {
        assert(r.attempted.last() == r.winner->Some_0);
        assert(r.attempted.contains(r.winner->Some_0));
    }
}

/// R3 (a non-matching EDK has no effect). Inserting an EDK that fails the filter at any position of the list
/// leaves the whole loop result unchanged: the attempted list, the requests and the winner, hence the
/// outcome. Read right to left, it says that removing such an EDK changes nothing either.
pub proof fn theorem_non_matching_edks_are_invisible(
    dec: spec_fn(Bytes) -> Option<Str>,
    id: Str,
    ok: spec_fn(Edk) -> bool,
    edks: Seq<Edk>,
    extra: Edk,
    at: int,
)
    requires
        0 <= at <= edks.len(),
        !passes(dec, id, extra),
    ensures
        run(dec, id, ok, edks.subrange(0, at).push(extra) + edks.subrange(at, edks.len() as int))
            == run(dec, id, ok, edks),
{
    let all = edks.subrange(0, at).push(extra) + edks.subrange(at, edks.len() as int);
    lemma_run_ignores_non_matching(dec, id, ok, all);
    lemma_run_ignores_non_matching(dec, id, ok, edks);
    lemma_filt_insert_non_matching(dec, id, edks, extra, at);
}

/// Inserting an EDK that fails the filter does not change the list of EDKs that pass.
pub proof fn lemma_filt_insert_non_matching(
    dec: spec_fn(Bytes) -> Option<Str>,
    id: Str,
    edks: Seq<Edk>,
    extra: Edk,
    at: int,
)
    requires
        0 <= at <= edks.len(),
        !passes(dec, id, extra),
    ensures
        filt(dec, id, edks.subrange(0, at).push(extra) + edks.subrange(at, edks.len() as int))
            == filt(dec, id, edks),
    decreases at,
{
    let all = edks.subrange(0, at).push(extra) + edks.subrange(at, edks.len() as int);
    if at == 0 {
        assert(edks.subrange(0, 0).push(extra) =~= seq![extra]);
        assert(all =~= seq![extra] + edks);
        assert(all.first() == extra);
        assert(all.drop_first() =~= edks);
    } else {
        let rest = edks.drop_first();
        lemma_filt_insert_non_matching(dec, id, rest, extra, at - 1);
        assert(all.first() == edks.first());
        assert(all.drop_first() =~= rest.subrange(0, at - 1).push(extra) + rest.subrange(at - 1, rest.len() as int));
    }
}

/// R4 (the requests carry the resolved id). Every request of the model has the resolved id and 16 version
/// bytes taken from bytes 28..44 of an attempted EDK that has at least 44 bytes. A request stands for the
/// arguments of the cache read of one attempt and of the key store call after a miss (H_SAME_ARGS). The
/// cache identifier input built from a request (`dec_fields`) has the decrypt scope, a well-formed shape,
/// and `enc(id)` as its branch key id field.
pub proof fn theorem_requests_carry_resolved_id(
    dec: spec_fn(Bytes) -> Option<Str>,
    id: Str,
    ok: spec_fn(Edk) -> bool,
    edks: Seq<Edk>,
    part: Bytes,
    name: Bytes,
    enc: spec_fn(Str) -> Bytes,
    vt: spec_fn(Bytes) -> Str,
)
    ensures
        ({
            let r = run(dec, id, ok, edks);
            &&& forall|q: Req| #[trigger] r.reqs.contains(q) ==> {
                &&& q.id == id
                &&& q.ver.len() == ver_len()
                &&& exists|e: Edk| #[trigger] r.attempted.contains(e) && e.ct.len() >= ver_off() + ver_len()
                    && q.ver == e.ct.subrange(ver_off(), ver_off() + ver_len())
                &&& dec_fields(part, name, enc, vt, q).branch_key_id == enc(id)
                &&& dec_fields(part, name, enc, vt, q).scope == scope_decrypt()
                &&& well_formed(dec_fields(part, name, enc, vt, q))
            }
        }),
{
    lemma_run_shape(dec, id, ok, edks);
    let r = run(dec, id, ok, edks);
    lemma_reqs_of_carry_id(id, r.attempted);
    assert forall|q: Req| #[trigger] r.reqs.contains(q) implies {
        &&& q.id == id
        &&& q.ver.len() == ver_len()
        &&& exists|e: Edk| #[trigger] r.attempted.contains(e) && e.ct.len() >= ver_off() + ver_len()
            && q.ver == e.ct.subrange(ver_off(), ver_off() + ver_len())
        &&& dec_fields(part, name, enc, vt, q).branch_key_id == enc(id)
        &&& dec_fields(part, name, enc, vt, q).scope == scope_decrypt()
        &&& well_formed(dec_fields(part, name, enc, vt, q))
    } by {
        assert(reqs_of(id, r.attempted).contains(q));
    }
}

/// R5 (nothing matched, nothing asked). If no EDK passes the filter, the loop attempts nothing, makes no
/// request, and ends as `NoMatch`. Conversely `NoMatch` means that no EDK passes the filter. An `AllFailed`
/// ending needs at least one EDK that passes.
pub proof fn theorem_no_match_means_no_request(
    dec: spec_fn(Bytes) -> Option<Str>,
    id: Str,
    ok: spec_fn(Edk) -> bool,
    edks: Seq<Edk>,
)
    ensures
        ({
            let r = run(dec, id, ok, edks);
            &&& (filt(dec, id, edks).len() == 0 ==> {
                &&& r.attempted.len() == 0
                &&& r.reqs.len() == 0
                &&& r.winner is None
                &&& outcome(r) == Outcome::NoMatch
            })
            &&& (outcome(r) == Outcome::NoMatch ==> {
                &&& filt(dec, id, edks).len() == 0
                &&& r.reqs.len() == 0
            })
            &&& (outcome(r) == Outcome::AllFailed ==> filt(dec, id, edks).len() > 0)
            &&& (outcome(r) == Outcome::Decrypted ==> r.winner is Some && filt(dec, id, edks).len() > 0)
        }),
{
    lemma_run_shape(dec, id, ok, edks);
    let r = run(dec, id, ok, edks);
    let f = filt(dec, id, edks);
    if f.len() == 0 {
        assert(r.attempted.len() <= f.len());
        assert(r.attempted.len() == 0);
        assert(r.attempted =~= Seq::<Edk>::empty());
        assert(reqs_of(id, Seq::<Edk>::empty()) == Seq::<Req>::empty());
        assert(r.winner is None);
    }
    if outcome(r) == Outcome::NoMatch {
        assert(r.winner is None);
        assert(r.attempted == f);
        assert(r.attempted =~= Seq::<Edk>::empty());
    }
}

/// R6 (the whole of `on_decrypt`, up to the loop). If the model runs the loop, it ran it with exactly the
/// id `resolve` returned, and everything in R2 and R4 applies to that id. If it does not, then a
/// plaintext data key was present or the id did not resolve, and no EDK was looked at.
pub proof fn theorem_decrypt_binding(
    cfg: Cfg,
    sup: spec_fn(Ec) -> Option<Str>,
    dec: spec_fn(Bytes) -> Option<Str>,
    ok: spec_fn(Edk) -> bool,
    ec: Ec,
    pdk_present: bool,
    edks: Seq<Edk>,
)
    ensures
        decrypt(cfg, sup, dec, ok, ec, pdk_present, edks) is None
            <==> (pdk_present || resolve(cfg, sup, ec) is None),
        decrypt(cfg, sup, dec, ok, ec, pdk_present, edks) is Some ==> {
            let id = resolve(cfg, sup, ec)->Some_0;
            &&& resolve(cfg, sup, ec) is Some
            &&& decrypt(cfg, sup, dec, ok, ec, pdk_present, edks)->Some_0 == run(dec, id, ok, edks)
            &&& forall|e: Edk| #[trigger] run(dec, id, ok, edks).attempted.contains(e) ==>
                e.pid == hier_id() && dec(e.info) == Some(id)
            &&& forall|q: Req| #[trigger] run(dec, id, ok, edks).reqs.contains(q) ==> q.id == id
        },
{
    if !pdk_present && resolve(cfg, sup, ec) is Some {
        let id = resolve(cfg, sup, ec)->Some_0;
        theorem_only_matching_edks_attempted(dec, id, ok, edks);
        lemma_run_shape(dec, id, ok, edks);
        lemma_reqs_of_carry_id(id, run(dec, id, ok, edks).attempted);
        let r = run(dec, id, ok, edks);
        assert forall|q: Req| #[trigger] r.reqs.contains(q) implies q.id == id by {
            assert(reqs_of(id, r.attempted).contains(q));
        }
    }
}

/// R7 (what the id depends on). With a static id, `resolve` returns exactly that id, for every encryption
/// context and every supplier, and, for the fixed `ok` given, `decrypt` does not depend on the encryption
/// context. With no static id and a supplier, `resolve` returns the supplier's answer. Two encryption
/// contexts that give the same `resolve` result give the same `decrypt` result for that `ok`. `resolve` reads
/// only `cfg`, `sup` and `ec`. The shipped `unwrap` binds the context in its AAD (H_AAD_SOURCE), and `ok`
/// takes no context (A_ORACLE_PER_EDK), so nothing here says the context cannot affect an attempt.
pub proof fn theorem_id_depends_only_on_static_or_supplier(
    cfg: Cfg,
    sup: spec_fn(Ec) -> Option<Str>,
    dec: spec_fn(Bytes) -> Option<Str>,
    ok: spec_fn(Edk) -> bool,
    ec1: Ec,
    ec2: Ec,
    pdk_present: bool,
    edks: Seq<Edk>,
)
    ensures
        cfg.static_id is Some ==> forall|ec: Ec| resolve(cfg, sup, ec) == cfg.static_id,
        cfg.static_id is Some ==> decrypt(cfg, sup, dec, ok, ec1, pdk_present, edks)
            == decrypt(cfg, sup, dec, ok, ec2, pdk_present, edks),
        resolve(cfg, sup, ec1) == resolve(cfg, sup, ec2) ==> decrypt(cfg, sup, dec, ok, ec1, pdk_present, edks)
            == decrypt(cfg, sup, dec, ok, ec2, pdk_present, edks),
        (cfg.static_id is None && cfg.has_supplier) ==> resolve(cfg, sup, ec1) == sup(ec1),
        (cfg.static_id is None && !cfg.has_supplier) ==> resolve(cfg, sup, ec1) is None,
{
}

// ============================================================
// SECTION 8: The encrypt/decrypt binding
// ============================================================

/// R8 (an EDK carries the id it was made for). If decoding the provider info the encryptor wrote gives
/// back its id (A_UTF8_ROUNDTRIP, for these two ids), then the decryptor's filter accepts the EDK exactly
/// when the decryptor's resolved id equals the encryptor's, for any ciphertext bytes.
pub proof fn theorem_emitted_edk_attempted_iff_same_id(
    dec: spec_fn(Bytes) -> Option<Str>,
    enc: spec_fn(Str) -> Bytes,
    enc_id: Str,
    dec_id: Str,
    ct: Bytes,
)
    requires
        dec(enc(enc_id)) == Some(enc_id),
    ensures
        passes(dec, dec_id, emit(enc, enc_id, ct)) <==> (enc_id == dec_id),
{
}

/// R9 (two rings). Ring A encrypts under `ec_e`, ring B decrypts under `ec_d`. Given A_UTF8_ROUNDTRIP for
/// A's id: `encrypt_edk` is `Some` exactly when A's id resolved; when both ids resolved, B's filter accepts
/// A's EDK exactly when the two ids are equal. For two rings with static ids: exactly when the ids are equal.
pub proof fn theorem_cross_ring(
    cfg_a: Cfg,
    sup_a: spec_fn(Ec) -> Option<Str>,
    cfg_b: Cfg,
    sup_b: spec_fn(Ec) -> Option<Str>,
    dec: spec_fn(Bytes) -> Option<Str>,
    enc: spec_fn(Str) -> Bytes,
    ec_e: Ec,
    ec_d: Ec,
    ct: Bytes,
)
    requires
        resolve(cfg_a, sup_a, ec_e) is Some ==> dec(enc(resolve(cfg_a, sup_a, ec_e)->Some_0))
            == Some(resolve(cfg_a, sup_a, ec_e)->Some_0),
    ensures
        encrypt_edk(cfg_a, sup_a, enc, ec_e, ct) is Some <==> resolve(cfg_a, sup_a, ec_e) is Some,
        (encrypt_edk(cfg_a, sup_a, enc, ec_e, ct) is Some && resolve(cfg_b, sup_b, ec_d) is Some) ==> (
            passes(dec, resolve(cfg_b, sup_b, ec_d)->Some_0, encrypt_edk(cfg_a, sup_a, enc, ec_e, ct)->Some_0)
                <==> resolve(cfg_a, sup_a, ec_e) == resolve(cfg_b, sup_b, ec_d)),
        (cfg_a.static_id is Some && cfg_b.static_id is Some) ==> (
            passes(dec, cfg_b.static_id->Some_0, encrypt_edk(cfg_a, sup_a, enc, ec_e, ct)->Some_0)
                <==> cfg_a.static_id == cfg_b.static_id),
{
}

/// R10 (own EDK). A ring with a static id emits an EDK, and its own filter accepts it, for every encrypt-side
/// and every decrypt-side encryption context (given A_UTF8_ROUNDTRIP for the static id).
pub proof fn lemma_static_ring_attempts_its_own_edk(
    cfg: Cfg,
    sup: spec_fn(Ec) -> Option<Str>,
    dec: spec_fn(Bytes) -> Option<Str>,
    enc: spec_fn(Str) -> Bytes,
    ec_e: Ec,
    ec_d: Ec,
    ct: Bytes,
)
    requires
        cfg.static_id is Some,
        dec(enc(cfg.static_id->Some_0)) == Some(cfg.static_id->Some_0),
    ensures
        encrypt_edk(cfg, sup, enc, ec_e, ct) is Some,
        passes(dec, resolve(cfg, sup, ec_d)->Some_0, encrypt_edk(cfg, sup, enc, ec_e, ct)->Some_0),
{
}

// ============================================================
// SECTION 9: What reaches unwrap (T01 copy; A_DDB_KEY, A_CACHE_ECHO)
// ============================================================

/// R11 (the DynamoDB key store echoes the request). If the item `GetItem` returned carries the key it was
/// asked for (A_DDB_KEY), then every `Ok` result of the reconstruction has `branch_key_id == id` and
/// `branch_key_version == v`. No premise on `v` is needed: for an empty `v` the reconstruction is
/// `Err(BadVersionString)` (`step_version` rejects the bare prefix), and the `Err` arm holds. The
/// reconstruction is T01's
/// (copied), applied to the key `get_branch_key_version` asks for. It says nothing about a key store other
/// than `DynamoDbKeyStore`.
pub proof fn theorem_dynamodb_materials_echo_request(attrs: Ec, name: Str, pt: Seq<u8>, id: Str, v: Str)
    requires
        ddb_key_ok(attrs, id, v),
    ensures
        match ks_materials(attrs, name, pt) {
            Ok(m) => m.branch_key_id == id && m.branch_key_version == v,
            Err(_) => true,
        },
{
    let ec = rec_auth_ec(attrs, name);
    assert(k_tablename().len() == 9);
    assert(k_type().len() == 4);
    assert(k_id().len() == 13);
    assert(k_tablename() != k_type());
    assert(k_tablename() != k_id());
    assert(ec.contains_key(k_type()) && ec[k_type()] == version_prefix() + v);
    assert(ec.contains_key(k_id()) && ec[k_id()] == id);
    let ty = version_prefix() + v;
    assert(version_prefix().len() == 15);
    assert(type_active().len() == 13);
    assert(ty.len() == 15 + v.len());
    assert(ty != type_active());
    assert(ty.subrange(0, 15) =~= version_prefix());
    assert(version_prefix().is_prefix_of(ty));
    assert(ty.skip(15) =~= v);
    assert(step_type(ec) == Ok::<Str, Fail>(ty));
    assert(step_version_string(ec, ty) == Ok::<Str, Fail>(ty));
    if v.len() == 0 {
        // the bare prefix is rejected: the reconstruction is an `Err`
        assert(step_version(ty) == Err::<Str, Fail>(Fail::BadVersionString));
    } else {
        assert(step_version(ty) == Ok::<Str, Fail>(v));
        assert(step_branch_key_id(ec) == Ok::<Str, Fail>(id));
    }
}

/// The id of reconstructed materials is the `branch-key-id` attribute of the EC, for every EC.
pub proof fn lemma_reconstruct_id_is_attribute(ec: Ec, pt: Seq<u8>)
    ensures
        match reconstruct(ec, pt) {
            Ok(m) => ec.contains_key(k_id()) && m.branch_key_id == ec[k_id()],
            Err(_) => true,
        },
{
}

/// R11a (the id half of R11, for either record type). If the item `GetItem` returned carries the
/// `branch-key-id` that was asked for, every `Ok` reconstruction has that id. This covers
/// `get_active_branch_key` (key `branch:ACTIVE`, :798) as well as `get_branch_key_version`.
pub proof fn theorem_dynamodb_materials_id_echo(attrs: Ec, name: Str, pt: Seq<u8>, id: Str)
    requires
        attrs.contains_key(k_id()),
        attrs[k_id()] == id,
    ensures
        match ks_materials(attrs, name, pt) {
            Ok(m) => m.branch_key_id == id,
            Err(_) => true,
        },
{
    assert(k_tablename().len() == 9);
    assert(k_id().len() == 13);
    assert(k_tablename() != k_id());
    lemma_reconstruct_id_is_attribute(rec_auth_ec(attrs, name), pt);
}

/// R11b (encrypt side: the provider info names the id that goes into the AAD). If the id round-trips through
/// the codec (A_UTF8_ROUNDTRIP for this id) and the cache hit and the key store both echo the resolved id
/// (A_CACHE_ECHO, A_KS_ECHO, for the active key), then the EDK `on_encrypt` builds has provider id
/// "aws-kms-hierarchy" and provider info that decodes to the id `wrap` binds in its AAD, and carries the
/// wrapped key bytes unchanged.
pub proof fn theorem_encrypt_info_names_aad_id(
    dec: spec_fn(Bytes) -> Option<Str>,
    enc: spec_fn(Str) -> Bytes,
    id: Str,
    ct: Bytes,
    hit: Option<Materials>,
    ks: Materials,
)
    requires
        dec(enc(id)) == Some(id),
        hit is Some ==> hit->Some_0.branch_key_id == id,
        ks.branch_key_id == id,
    ensures
        emit(enc, id, ct).pid == hier_id(),
        dec(emit(enc, id, ct).info) == Some(aad_id(chosen_materials(hit, ks))),
        emit(enc, id, ct).ct == ct,
{
}

/// R12 (the id in the AAD is the resolved id, under two stated assumptions). For every request the loop
/// makes: if the cache, when it hits, returns materials for that request, and the key store returns
/// materials for that request (A_CACHE_ECHO, A_KS_ECHO), then the materials `unwrap` receives have the
/// request's id and version, so the AAD id is the resolved id. `hit` and `ks` are arbitrary functions of the
/// request. The two premises are assumptions, not consequences of anything in the keyring (W6, W7).
pub proof fn theorem_aad_id_is_resolved_id(
    dec: spec_fn(Bytes) -> Option<Str>,
    id: Str,
    ok: spec_fn(Edk) -> bool,
    edks: Seq<Edk>,
    vt: spec_fn(Bytes) -> Str,
    hit: spec_fn(Req) -> Option<Materials>,
    ks: spec_fn(Req) -> Materials,
)
    requires
        forall|q: Req| #[trigger] hit(q) is Some ==> {
            &&& hit(q)->Some_0.branch_key_id == q.id
            &&& hit(q)->Some_0.branch_key_version == vt(q.ver)
        },
        forall|q: Req| {
            &&& (#[trigger] ks(q)).branch_key_id == q.id
            &&& ks(q).branch_key_version == vt(q.ver)
        },
    ensures
        forall|q: Req| #[trigger] run(dec, id, ok, edks).reqs.contains(q) ==> {
            &&& aad_id(chosen_materials(hit(q), ks(q))) == id
            &&& aad_version(chosen_materials(hit(q), ks(q))) == vt(q.ver)
        },
{
    lemma_run_shape(dec, id, ok, edks);
    let r = run(dec, id, ok, edks);
    lemma_reqs_of_carry_id(id, r.attempted);
    assert forall|q: Req| #[trigger] r.reqs.contains(q) implies {
        &&& aad_id(chosen_materials(hit(q), ks(q))) == id
        &&& aad_version(chosen_materials(hit(q), ks(q))) == vt(q.ver)
    } by {
        assert(reqs_of(id, r.attempted).contains(q));
    }
}

/// `chosen_materials` uses the cached materials on a hit and the key store's otherwise. This is a check of
/// the definition against its two-line description. No theorem calls it, and R11b and R12 hold under either
/// arm (both echo premises are assumed for the hit and for the key store).
pub proof fn lemma_chosen_materials_cases(hit: Option<Materials>, ks: Materials)
    ensures
        hit is Some ==> chosen_materials(hit, ks) == hit->Some_0,
        hit is None ==> chosen_materials(hit, ks) == ks,
{
}

// ============================================================
// SECTION 10: Witnesses. The premises can hold, and the assumptions are needed.
// ============================================================

/// ASCII helpers for the example: ids "a" and "b", "x", and their bytes.
pub open spec fn id_a() -> Str { seq!['a'] }
pub open spec fn id_b() -> Str { seq!['b'] }
pub open spec fn id_c() -> Str { seq!['c'] }
pub open spec fn bytes_a() -> Bytes { seq![97u8] }
pub open spec fn bytes_b() -> Bytes { seq![98u8] }
pub open spec fn bytes_c() -> Bytes { seq![99u8] }
pub open spec fn other_pid() -> Str { seq!['x'] }

/// A toy decoder and encoder that agree on "a", "b" and "c" and nothing else: only the instances of
/// A_UTF8_ROUNDTRIP the examples need (W1 and W4 use "a" and "b", W2 uses "c"). `dec_toy` returns `None` for
/// every other byte string, as `from_utf8` does for a lone 0x80.
pub open spec fn dec_toy(b: Bytes) -> Option<Str> {
    if b == bytes_a() {
        Some(id_a())
    } else if b == bytes_b() {
        Some(id_b())
    } else if b == bytes_c() {
        Some(id_c())
    } else {
        None
    }
}

pub open spec fn enc_toy(s: Str) -> Bytes {
    if s == id_a() {
        bytes_a()
    } else if s == id_b() {
        bytes_b()
    } else if s == id_c() {
        bytes_c()
    } else {
        Seq::empty()
    }
}

/// The constants of the example differ where the example needs them to differ.
pub proof fn lemma_example_constants_differ()
    ensures
        id_a() != id_b(),
        id_a() != id_c(),
        id_b() != id_c(),
        bytes_a() != bytes_b(),
        bytes_a() != bytes_c(),
        bytes_b() != bytes_c(),
        hier_id() != other_pid(),
        seq![0x80u8] != bytes_a(),
        seq![0x80u8] != bytes_b(),
        seq![0x80u8] != bytes_c(),
        dec_toy(seq![0x80u8]) is None,
{
    assert(id_a()[0] == 'a');
    assert(id_b()[0] == 'b');
    assert(id_c()[0] == 'c');
    assert(bytes_a()[0] == 97u8);
    assert(bytes_b()[0] == 98u8);
    assert(bytes_c()[0] == 99u8);
    assert(seq![0x80u8][0] == 0x80u8);
    assert(hier_id().len() == 17);
    assert(other_pid().len() == 1);
}

/// A 60-byte ciphertext whose bytes 28..44 are 28, 29, .., 43 (byte i has value i).
pub open spec fn ct60() -> Bytes { Seq::new(60, |i: int| i as u8) }

/// A 44-byte ciphertext: the shortest one `try_decrypt_edk` lets through to the cache read (:879).
pub open spec fn ct44() -> Bytes { Seq::new(44, |i: int| i as u8) }

pub open spec fn ct43() -> Bytes { Seq::new(43, |i: int| i as u8) }

pub open spec fn never_ok(e: Edk) -> bool { false }

/// The example list: names "b" (matches no), wrong provider id with info "a", names "a" with a 60-byte
/// ciphertext (the only one that passes the filter for id "a"), info 0x80 (does not decode).
pub open spec fn example_edks() -> Seq<Edk> {
    seq![
        Edk { pid: hier_id(), info: bytes_b(), ct: ct60() },
        Edk { pid: other_pid(), info: bytes_a(), ct: ct60() },
        Edk { pid: hier_id(), info: bytes_a(), ct: ct60() },
        Edk { pid: hier_id(), info: seq![0x80u8], ct: ct60() },
    ]
}

/// W1 (a concrete run). A ring with id "a" and an oracle that rejects everything attempts only the third
/// EDK, makes one request with id "a" and the version bytes 28 to 43 (ct[28..44]), and ends as `AllFailed`. The first
/// EDK (id "b"), the second (provider id "x") and the fourth (info does not decode) are skipped.
pub proof fn witness_example_run()
    ensures
        run(|b: Bytes| dec_toy(b), id_a(), |e: Edk| never_ok(e), example_edks()).attempted
            == seq![Edk { pid: hier_id(), info: bytes_a(), ct: ct60() }],
        run(|b: Bytes| dec_toy(b), id_a(), |e: Edk| never_ok(e), example_edks()).reqs
            == seq![Req { id: id_a(), ver: ct60().subrange(28, 44) }],
        run(|b: Bytes| dec_toy(b), id_a(), |e: Edk| never_ok(e), example_edks()).winner is None,
        outcome(run(|b: Bytes| dec_toy(b), id_a(), |e: Edk| never_ok(e), example_edks())) == Outcome::AllFailed,
        dec_toy(enc_toy(id_a())) == Some(id_a()),
        dec_toy(enc_toy(id_b())) == Some(id_b()),
{
    reveal_with_fuel(run, 5);
    let ex = example_edks();
    assert(ex.first() == Edk { pid: hier_id(), info: bytes_b(), ct: ct60() });
    assert(ex.drop_first().first() == Edk { pid: other_pid(), info: bytes_a(), ct: ct60() });
    assert(ex.drop_first().drop_first().first() == Edk { pid: hier_id(), info: bytes_a(), ct: ct60() });
    assert(ex.drop_first().drop_first().drop_first().first() == Edk { pid: hier_id(), info: seq![0x80u8], ct: ct60() });
    assert(ex.drop_first().drop_first().drop_first().drop_first().len() == 0);
    lemma_example_constants_differ();
    assert(ct60().len() == 60);
    let r = run(|b: Bytes| dec_toy(b), id_a(), |e: Edk| never_ok(e), ex);
    assert(r.attempted =~= seq![Edk { pid: hier_id(), info: bytes_a(), ct: ct60() }]);
    assert(r.reqs =~= seq![Req { id: id_a(), ver: ct60().subrange(28, 44) }]);
}

/// W2 (nothing matches, nothing asked). The same list with id "c": no EDK passes, so no EDK is attempted,
/// no request is made and the outcome is `NoMatch`.
pub proof fn witness_example_no_match()
    ensures
        run(|b: Bytes| dec_toy(b), id_c(), |e: Edk| never_ok(e), example_edks()).attempted.len() == 0,
        run(|b: Bytes| dec_toy(b), id_c(), |e: Edk| never_ok(e), example_edks()).reqs.len() == 0,
        outcome(run(|b: Bytes| dec_toy(b), id_c(), |e: Edk| never_ok(e), example_edks())) == Outcome::NoMatch,
{
    reveal_with_fuel(run, 5);
    let ex = example_edks();
    assert(ex.first() == Edk { pid: hier_id(), info: bytes_b(), ct: ct60() });
    assert(ex.drop_first().first() == Edk { pid: other_pid(), info: bytes_a(), ct: ct60() });
    assert(ex.drop_first().drop_first().first() == Edk { pid: hier_id(), info: bytes_a(), ct: ct60() });
    assert(ex.drop_first().drop_first().drop_first().first() == Edk { pid: hier_id(), info: seq![0x80u8], ct: ct60() });
    assert(ex.drop_first().drop_first().drop_first().drop_first().len() == 0);
    lemma_example_constants_differ();
}

/// W3 (an EDK with 44 to 59 bytes still makes a request). An EDK that passes the filter and has a 44-byte
/// ciphertext makes a request, and one with 43 bytes does not (:879). The shipped `unwrap` later rejects
/// anything shorter than 60 bytes (branch_key_wrap.rs :236). The request carries the resolved id either way.
pub proof fn witness_short_edk_makes_a_request()
    ensures
        req_of(id_a(), Edk { pid: hier_id(), info: bytes_a(), ct: ct44() })
            == Some(Req { id: id_a(), ver: ct44().subrange(28, 44) }),
        req_of(id_a(), Edk { pid: hier_id(), info: bytes_a(), ct: ct43() }) is None,
{
    assert(ct44().len() == 44);
    assert(ct43().len() == 43);
}

/// W4 (a ring with id "a" attempts the EDK a ring with id "a" made, and not the one a ring with id "b" made).
pub proof fn witness_cross_ring_concrete()
    ensures
        passes(|b: Bytes| dec_toy(b), id_a(), emit(|s: Str| enc_toy(s), id_a(), ct60())),
        !passes(|b: Bytes| dec_toy(b), id_a(), emit(|s: Str| enc_toy(s), id_b(), ct60())),
{
    lemma_example_constants_differ();
}

/// W5 (A_UTF8_ROUNDTRIP is needed for R8). If the encryptor's bytes decode to some other string, the
/// filter rejects the EDK even though the ids are equal. This is why R8 and R9 carry that premise.
pub proof fn witness_roundtrip_is_needed()
    ensures
        ({
            let dec_bad = |b: Bytes| Some(id_b());
            let enc_ok = |s: Str| bytes_a();
            &&& !passes(dec_bad, id_a(), emit(enc_ok, id_a(), ct60()))
            &&& !(dec_bad(enc_ok(id_a())) == Some(id_a()))
        }),
{
    lemma_example_constants_differ();
}

/// W6 (a cache hit does not name its id by itself: T13, BUG-06). Two decrypt-scope tuples with different
/// branch key ids (and different logical key store names) have the same preimage, so the same identifier
/// for every digest function. A cache entry written for one is returned for the other. This is why
/// A_CACHE_ECHO is an assumption and not a lemma. This restates the decrypt half of T13's
/// `lemma_bug06_witness_collides` (t13_cache_identifier.rs :955-958 and :961) on the copied tuples. The T19
/// part is only that the two branch key ids differ and the two names differ, which is what a cache hit
/// for one would return for the other. Which tuples collide is T13.
pub proof fn witness_cache_hit_does_not_name_its_id()
    ensures
        well_formed(bug06_dec_a()),
        well_formed(bug06_dec_b()),
        bug06_dec_a().branch_key_id != bug06_dec_b().branch_key_id,
        bug06_dec_a().name != bug06_dec_b().name,
        preimage(bug06_dec_a()) == preimage(bug06_dec_b()),
        forall|h: spec_fn(Bytes) -> Bytes| identifier(h, bug06_dec_a()) == identifier(h, bug06_dec_b()),
{
    assert(bug06_dec_a().name.len() == 1);
    assert(bug06_dec_b().name.len() == 4);
    assert(bug06_dec_a().branch_key_id.len() == 4);
    assert(bug06_dec_b().branch_key_id.len() == 1);
    assert(preimage(bug06_dec_a()) =~= preimage(bug06_dec_b()));
}

/// W7 (the key store arm of A_KS_ECHO is needed for R12). When a key store answers a request for "a" with
/// the materials of branch key "b" and nothing checks the echo, the materials that reach the AAD carry the id
/// "b", not the requested id. The witness uses `hit == None` (the key store arm only), one request and one
/// answer. It does not show that the loop makes this request, and it does not exercise A_CACHE_ECHO (W6 is
/// the cache side evidence). The keyring does not compare the returned id with the requested one (O1).
pub proof fn witness_echo_premises_are_needed()
    ensures
        ({
            let m = Materials {
                branch_key: Seq::empty(),
                branch_key_id: id_b(),
                branch_key_version: Seq::empty(),
                encryption_context: Map::empty(),
            };
            let q = Req { id: id_a(), ver: Seq::empty() };
            &&& q.id == id_a()
            &&& aad_id(chosen_materials(None, m)) != q.id
        }),
{
    lemma_example_constants_differ();
}

/// W8 (A_DDB_KEY is needed for R11). An item whose `branch-key-id` is "b" but which was fetched for "a"
/// reconstructs to materials with id "b". The reconstruction does not look at the id that was asked for.
pub proof fn witness_ddb_key_is_needed()
    ensures
        ({
            let attrs = Map::<Str, Str>::empty()
                .insert(k_id(), id_b())
                .insert(k_type(), version_prefix() + seq!['v']);
            let r = ks_materials(attrs, seq!['t'], Seq::new(32, |i: int| 0u8));
            &&& !ddb_key_ok(attrs, id_a(), seq!['v'])
            &&& r is Ok
            &&& r->Ok_0.branch_key_id == id_b()
        }),
{
    let attrs = Map::<Str, Str>::empty()
        .insert(k_id(), id_b())
        .insert(k_type(), version_prefix() + seq!['v']);
    let name: Str = seq!['t'];
    let pt: Seq<u8> = Seq::new(32, |i: int| 0u8);
    let ec = rec_auth_ec(attrs, name);
    assert(k_tablename().len() == 9);
    assert(k_type().len() == 4);
    assert(k_id().len() == 13);
    assert(k_tablename() != k_type());
    assert(k_tablename() != k_id());
    assert(k_type() != k_id());
    lemma_example_constants_differ();
    assert(attrs[k_id()] == id_b());
    assert(attrs[k_type()] == version_prefix() + seq!['v']);
    let ty = version_prefix() + seq!['v'];
    assert(version_prefix().len() == 15);
    assert(type_active().len() == 13);
    assert(ty.len() == 16);
    assert(ty != type_active());
    assert(ty.subrange(0, 15) =~= version_prefix());
    assert(version_prefix().is_prefix_of(ty));
    assert(ty.skip(15) =~= seq!['v']);
    assert(step_type(ec) == Ok::<Str, Fail>(ty));
    assert(step_version_string(ec, ty) == Ok::<Str, Fail>(ty));
    assert(step_version(ty) == Ok::<Str, Fail>(seq!['v']));
    assert(step_branch_key_id(ec) == Ok::<Str, Fail>(id_b()));
    assert(pt.len() == 32);
    assert(step_key(pt) == Ok::<Seq<u8>, Fail>(pt));
}

} // verus!

fn main() {}
