// =============================================================================
// VR-2026-T16 (rank 22 of the threat-driven table, TM-MPL-023): malformed-input panic sites in the MPL.
//   The residual panic sites that no earlier proof models, and the classified list of every
//   panic construct in the non-test code of `mpl/src` and `prim/src`.
//
// Run:  ~/verus/verus verus-proofs/t16_malformed_input_panic_sites.rs
// This file is NOT part of any cargo build (it lives outside mpl/, prim/, esdk/).
//
// =============================================================================
// 0. WHAT THIS FILE IS (read this first)
// =============================================================================
// THIS IS A MODEL-LEVEL PROOF, NOT A PROOF OF THE SHIPPED CODE.
// It proves facts about small hand-written, re-typed models of eight code fragments. The shipped
// functions are native Rust over `String`, `Vec`, `&[u8]`, `BTreeMap` and `HashMap`, outside `verus!`,
// and are not compiled by Verus. Nothing here detects a later edit to the files in section 1. The
// link between a model and the code is the correspondence table in section 2, reviewed by a human.
// The behavior of `std` calls (slice indexing, `split_at`, `try_into`, `BTreeMap` indexing, `HashMap`
// key uniqueness, `str::split`) is read from std (A_STD), not proved.
//
// STATUS: PROVED relative to the models and to the hypotheses in section 4:
//     `verification results:: 25 verified, 0 errors`
// Nothing is left failing on purpose. The code shows no site that malformed input can reach, so no
// `..._EXPECTED_FAIL` obligation was written and none was invented (section 5, F0).
//
// HOW MUCH THIS PROOF IS WORTH (stated plainly).
//   * The list in section 3 is a CLASSIFIED INVENTORY. It was built by reading the code and by
//     grep patterns (H_INVENTORY). It is not a machine-checked proof that the list is complete.
//   * Of the 30 sites, the proof file models the sites for which no earlier proof gives a model:
//     S02, S05, S09b, S10, S11, S15, S16 and S17. For these, Verus checks, for the model, that the
//     guard in the code makes the panic construct unreachable for ALL inputs of the modeled type
//     (any byte string, any map, any list of segments). That is what "no panic" means here.
//   * S11 holds only under the named assumption A_AWSLC_SHA384 (the aws-lc SHA-384 output is 48
//     bytes). The proof states it as a `requires`; it is not proved.
//   * For S15, S16 and S17 the model is at the level of a key set (`Map`), not of the shipped
//     `BTreeMap<String, String>`. The proof shows that a key is present or absent after a fixed
//     sequence of insert and remove calls. It does not show the shipped calls are made.
//   * The remaining sites are CITED, not re-proved: earlier proofs (class a), the same prim code
//     proved on `Mahnush_Verus` (S12 to S14), or code reading (class d). Their evidence level is the
//     one stated in the site table.
//   None of this shows that the shipped code, or the system around it, cannot panic.
//
// =============================================================================
// WHAT THE CODE DOES AT THE MODELED SITES (code reading)
// =============================================================================
// S02 hierarchical_keyring.rs `try_decrypt_edk` :879-892. `ciphertext` is the EDK ciphertext, any length.
//   :879  if ciphertext.len() < CIPHERTEXT_VERSION_OFFSET + CIPHERTEXT_VERSION_LEN -> return Err
//         (:813 OFFSET = 16 + 12 = 28, :817 LEN = 16; so the test is `len < 44`)
//   :889-892 ciphertext[28..44].try_into().expect("16-byte slice into [u8; 16]")
//   :894  uuid_16_bytes_to_str(&version_bytes) (:644), see S03 (T10).
// S05 raw_aes_keyring.rs `on_decrypt` :460-471. After `decryptable_edk_iv` returned Some (S04, T20):
//   :460  if edk.ciphertext().len() < TAG_LENGTH (:39, 16) -> push an error, `continue`
//   :467-469 (encrypted_key, auth_tag) = ciphertext.split_at(len - TAG_LENGTH)
//   :471  vec![0u8; encrypted_key.len()]  is the plaintext buffer given to `aes_decrypt` (:472)
// S09b mrk_match.rs `is_multi_region_arn` :54-57 and `is_alias_arn` :64-67: `segments.len() == 6 &&`
//   and then `segments[0]`, `segments[2]`, `segments[5]`.
// S10 kms_config.rs `parse_arn` :33-54: `if segments.len() != 6 || segments[0] != "arn" { return Err }`,
//   then `segments[5]` (:41, :46), `segments[1]` to `segments[4]` (:51-54). `segments` is `splitn(6, ':')`.
// S11 cache_entry_identifier.rs `build_cache_identifier` :62-64: `output = [0u8; 48]`, then
//   `digest(DigestAlg::Sha384, &buf, &mut output).expect(..)`. `prim::digest` (prim/src/lib.rs :272-286)
//   returns Err only when `out.len() != get_digest_alg(alg).output_len()` (:277), and otherwise copies.
// S15 branch_key_store.rs `create_new_branch_key_version` :706-719: `new_decrypt_only_ec = old_active_ec`;
//   insert `type` (:707-710); insert `create-time` (:711); remove `version` (:712); clone (:714);
//   insert `version` = `new_decrypt_only_ec[ATTR_TYPE]` (:717-720, the index at :719); insert `type` (:721).
// S16 kms_ops.rs `build_authenticated_encryption_context` :49-75 (assert at :70-73): copy every record
//   attribute, insert `tablename`, `debug_assert!(!ec.contains_key("enc"))`. The record comes from
//   `record_from_ddb_item` (branch_key_store.rs :1145-1197): `item.remove("enc")` (:1145), then every
//   other entry becomes an attribute (:1165-1192), then `EncryptedRecord { attributes, enc }` (:1194).
// S17 key_store/encryption_context.rs `build_base` :40-107 (assert :81) and `decrypt_only_encryption_context`
//   :137-156 (assert :151), `beacon_key_encryption_context` :160-170 (assert :165): six constant keys are
//   inserted (:58-80), the `enc` assertion follows (:81), then each custom key is inserted as
//   `"aws-crypto-ec:" + key` (:87-104, the insert at :91-93); the callers assert that `version` is absent.
//
// =============================================================================
// WHAT IS PROVED (relative to the models and to section 4). Evidence level: PROVED (model).
// =============================================================================
//   P1  version_bytes_exec (S02)       for ANY byte string `ct`: returns Err exactly when ct.len() < 44; on
//                                      Ok the 16 bytes equal ct[28..44]. Verus checks that the slice range is
//                                      in bounds and that the 16-byte copy (the `try_into`) sees 16 bytes.
//   P2  split_tag_exec (S05)           for ANY byte string `ct`: returns None exactly when ct.len() < 16; on
//       plaintext_buffer_exec          Some the two parts are ct[..len-16] and ct[len-16..], 16 and len-16
//                                      bytes. The subtraction cannot underflow. The plaintext buffer has
//                                      the length of the first part.
//   P3  mrk_index_exec (S09b),         for ANY list of segments: every index read follows the `len == 6`
//       kms_parse_index_exec (S10)     test, and Verus checks each index against the length.
//   P4  prim_digest_model,             under A_AWSLC_SHA384: the Err arm of `digest(..).expect(..)` at :63
//       cache_id_site_exec (S11)       cannot fire, for ANY data (the model of `digest` ignores `data`).
//                                      The model's Err condition is the length comparison alone.
//   P5  theorem_s15_type_present       for ANY old map, ANY value and ANY timestamp: after the insert of
//                                      `type`, the insert of `create-time` and the remove of `version`,
//                                      the key `type` is present, with the inserted value. So the index at
//                                      :719 has its key. The ACTIVE map also holds the key `version`.
//   P6  theorem_s16_no_enc             for ANY DynamoDB item map: the attributes built from it (H_ONLY_CTOR)
//                                      have no `enc` key, and so the map built at kms_ops.rs :53-68 has
//                                      none. The assertion at :70 holds.
//   P7  theorem_s17_base_no_enc,       the six constant keys differ from `enc` (the :81 assertion). For ANY
//       theorem_s17_no_version         list of custom keys, no inserted key is `enc` or `version`, since
//                                      each starts with the 14-byte prefix. The :151 and :165 assertions hold.
//   P8  witness_* (SECTION 8)          concrete cases: one accepted and one rejected input for S02, S05,
//                                      S09b and S10, the S11 site with a 48-byte buffer, and one key-map
//                                      case each for S15, S16 and S17. The hypotheses are satisfiable
//                                      and the guards are not vacuous.
//
// =============================================================================
// WHAT IS NOT PROVED / WHAT THIS DOES NOT SHOW
// =============================================================================
//   * That the shipped code has any of these properties (model level only).
//   * That TM-MPL-023 is mitigated. The proof covers the sites in section 3 marked "modeled here" or
//     "earlier proof"; the other rows are code reading or cross-branch citations.
//   * That the site list is complete (H_INVENTORY). A panic in a dependency (aws-lc-rs, the AWS SDK,
//     `uuid`, `time`, `std`) is out of scope.
//   * Any allocation failure or stack exhaustion (A_ALLOC). The models treat `vec![..]` as succeeding.
//   * The prim copies (`copy_from_slice` in `hmac`, `digest`, `DigestContext::finish`, `sign_fixed_len`)
//     and the `&salt[..sz]` and `&mut cipher_text[old_size..]` slices (S12 to S14). They are proved in
//     the `prim` crate on `Mahnush_Verus` (VR-006, VR-008, VR-009, VR-013, VR-014), not on this branch,
//     and not here. They are cited, not re-proved.
//   * The behavior after the guards: the AES-GCM open, the KMS calls, the error text, the cache.
//   * That `uuid::Uuid::from_bytes(..).hyphenated().to_string()` (S03) cannot panic. T10 models the 16-byte
//     to 36-character conversion; the crate itself is assumed.
//   * Debug-only assertions in release builds. They are compiled out; the models treat them as
//     obligations of the model (S16, S17), not as production panics.
//   * Timing, and the content of error messages.
//
// =============================================================================
// 1. SOURCE MODELED  (repo esdk-native-mpl, branch MPL-Verus, HEAD 8a77d10; mpl/, prim/, esdk/ unchanged by this work)
// =============================================================================
//   mpl/src/aws_kms/hierarchical_keyring.rs  :644, :813, :817, :879-894
//   mpl/src/keyring/raw_aes_keyring.rs       :39, :460-472
//   mpl/src/aws_kms/mrk_match.rs             :54-57, :64-67
//   mpl/src/key_store/kms_config.rs          :33-54
//   mpl/src/aws_kms/cache_entry_identifier.rs :62-64
//   prim/src/lib.rs                           :86-96 (`output_len`), :101-107 (`get_digest_alg`), :272-286 (`digest`)
//   mpl/src/key_store/branch_key_store.rs    :706-721 (S15), :1145-1197 (S16 record)
//   mpl/src/key_store/kms_ops.rs             :34, :49-75
//   mpl/src/key_store/encryption_context.rs  :40-107, :137-170
//   mpl/src/key_store/attributes.rs          :11-24 (the key names and the custom prefix)
//   mpl/src/key_store/record.rs              :60-75 (`to_attribute_map`, `test-utils` only; a dropped branch)
//
// =============================================================================
// 2. CORRESPONDENCE TABLE (model item  <->  shipped code)
// =============================================================================
//   model                     shipped
//   ------------------------  ----------------------------------------------------------------------
//   Bytes = Seq<u8>           `&[u8]`, `Vec<u8>`, `String`, `&str` (as bytes). A_BYTES, as in T20.
//   version_bytes_exec        :879 test and :889-892 slice and `try_into().expect(..)`. `try_into().expect`
//                             is `array16_from_slice`, whose `requires` is the case where `try_into` is Ok.
//                             The `uuid_16_bytes_to_str` call (:894) is not modeled (S03, T10).
//   split_tag_exec            :460 test and :467-469 `split_at(len - TAG_LENGTH)`; `split_at(k)` is two index
//                             ranges [0..k] and [k..len] checked by Verus (as T20 does).
//   plaintext_buffer_exec     :471 `vec![0u8; encrypted_key.len()]`.
//   mrk_index_exec            :54-57 and :64-67. The string comparisons (`== "arn"`, `starts_with(..)`) are
//                             stood in for by a length test on the segment; only the index matters here.
//   kms_parse_index_exec      :33 (`||` short-circuit), :41, :46, :51-54. Same stand-in for the comparison.
//   prim_digest_model         prim/src/lib.rs :277-286. Err iff `out_len != awslc_len`; `data` is not read
//                             by the Err test. The copy at :285 is not modeled (S14, Mahnush_Verus).
//   cache_id_site_exec        cache_entry_identifier.rs :62-64 with `awslc_len` for
//                             `get_digest_alg(Sha384).output_len()` (:101-107, :277).
//   EcMap = Map<Bytes,Bytes>  `BTreeMap<String, String>` (S15, S17) and `HashMap<String, AttributeValue>`
//                             (S16), reduced to the map operations the code uses: insert, remove, key test.
//   rotate_decrypt_only       branch_key_store.rs :706-712
//   rotate_active             :714-721 (clone, insert `version`, insert `type`)
//   record_attrs              `record_from_ddb_item` :1145-1194: `item.remove("enc")`, then every other key
//                             becomes an attribute key. Values are not modeled; only keys matter.
//   auth_ec                   kms_ops.rs :53-68: copy attributes, insert `tablename`.
//   base_ec                   encryption_context.rs :58-80: the six constant inserts.
//   add_custom                  :87-104: the custom-key loop; the collision `Err` return is a path that
//                             returns before the assertions at :151 and :165 run, so it is not modeled.
//   Key names                 attributes.rs :11-18 and :24, as ASCII bytes (H_CONST_KEYS).
//
// =============================================================================
// 3. SITE TABLE (classification of every panic construct found; file:line read at HEAD 8a77d10)
// =============================================================================
// Classes: (a) covered by an earlier proof, (b) guarded so that it cannot panic, (c) reachable from
// untrusted input (a real gap), (d) not reachable from untrusted input. Evidence: PROVED (model) =
// Verus-checked; ASSUMED = a named premise; CODE READING = read in the shipped file, not proved.
// "Here" means modeled in this file. No site is class (c).
//
//  ID   Site                                                          Class  Evidence
//  S01  aws_kms/branch_key_wrap.rs :236, :247-261 (len-60 gate,       (a)    T04 `unwrap_parse` (t04 :1225), PROVED (model)
//       three try_into().expect, `len - TAG_LEN`, slices)
//  S02  aws_kms/hierarchical_keyring.rs :879, :889-892 (version       (b)    Here: P1. T19 D8 and T27 D12 deferred it to T16.
//       slice [28..44] and try_into().expect)                                PROVED (model)
//  S03  hierarchical_keyring.rs :894 and :644 (`Uuid::from_bytes`      (a)    T10 `uuid_16_bytes_to_str_exec` (t10 :1459), PROVED
//       ..hyphenated().to_string())                                          (model) plus the `uuid` crate assumed
//  S04  keyring/raw_aes_keyring.rs :198-213 (`split_at`, try_into)    (a)    T20 `decryptable_edk_iv_exec` (t20 :896), PROVED (model)
//  S05  keyring/raw_aes_keyring.rs :460-471 (tag split, buffer)       (b)    Here: P2. Outside T20's scope. PROVED (model)
//  S06  keyring/raw_aes_keyring.rs :130-136 (debug_assert, capacity)  (a)    T20 `serialize_provider_info_exec` (t20 :867); the
//                                                                            `iv` is generated, not input. PROVED (model) + CODE READING
//  S07  structures/encryption_context.rs :154-220 `from_bytes`        (a)    T15 `from_bytes_exec` (t15 :1899), PROVED (model)
//  S08  structures/encryption_context.rs :95-137 `to_bytes`           (a)    T15 `to_bytes_exec` (t15 :1743), PROVED (model)
//  S09a aws_kms/mrk_match.rs :40-45 (`pa[5]`, `pb[5]`, `pa[1]`...)    (a)    T11 `lemma_mrk_match_indices_in_range` (t11 :889),
//                                                                            PROVED (model)
//  S09b aws_kms/mrk_match.rs :54-57, :64-67 (index after len == 6)    (b)    Here: P3. PROVED (model)
//  S10  key_store/kms_config.rs :33-54 (`parse_arn` indices)          (b)    Here: P3. T17 `lemma_parse_parts` (t17 :1053) gives
//                                                                            the six pieces, not the index bound. PROVED (model)
//  S11  aws_kms/cache_entry_identifier.rs :62-64 (`digest(..)         (b)    Here: P4, under A_AWSLC_SHA384. T13 H_NO_DIGEST_ERROR
//       .expect(..)`)                                                        deferred it to T16. PROVED (model) + ASSUMED
//  S12  prim/src/hkdf.rs :83-84 (`&salt[..sz]`)                       (b),(d) Proved in the prim crate on Mahnush_Verus
//                                                                            (`no_salt_slice_core`); not on this branch. Cited.
//                                                                            `hkdf_no_salt` has no caller in `mpl/src` (CODE READING)
//  S13  prim/src/lib.rs :185-186 (`&mut cipher_text[old_size..]`)     (b),(d) Mahnush_Verus `aes_encrypt_extend_core`. Cited.
//                                                                            The input is the plaintext data key, not EDK bytes
//  S14  prim/src/lib.rs :260, :285; prim/src/ecdsa.rs :90, :188       (b)    Each copy follows a length guard (CODE READING at
//       (`copy_from_slice`)                                                  lib.rs :247-252, :277-284; ecdsa.rs :84-89, :187).
//                                                                            Mahnush_Verus `hmac_core`, `digest_core`,
//                                                                            `digest_finish_core`, `sign_fixed_len_core`. Cited.
//  S15  key_store/branch_key_store.rs :719 (`new_decrypt_only_ec      (b)    Here: P5. PROVED (model)
//       [ATTR_TYPE]`, BTreeMap `Index`)
//  S16  key_store/kms_ops.rs :70 (`debug_assert!` on `enc`)           (b)    Here: P6, under H_ONLY_CTOR. PROVED (model)
//  S17  key_store/encryption_context.rs :81, :151, :165               (b)    Here: P7. PROVED (model). (The inventory called this
//       (`debug_assert!`)                                                    (d); the model shows the keys, so it is (b).)
//  S18  key_store/record.rs :101, :121, :152 (`get(..).ok_or_else`)   (a)    T02 `theorem_c_error_sites` (t02 :580). No panic
//                                                                            construct in record.rs (grep)
//  S19  aws_kms/branch_key_wrap.rs :70-72, :106 (capacity, parse)     (a)    T10 A_ALLOC, `compute_aad_exec` (t10 :1675)
//  S20  aws_kms/branch_key_wrap.rs :127, :193, :209-213               (a)    T04 `theorem_out_layout` (t04 :840). PROVED (model)
//  S21  cmc/storm_tracking.rs :199, :213, :227 (`lock().expect`)      (d)    `test-utils` only (cfg at :192, :205, :220). A poisoned
//                                                                            lock needs a panic while the lock is held; the only one
//                                                                            found is BUG-01 (S25). CODE READING
//  S22  aws_kms/user_agent.rs :17 (`FrameworkMetadata::new.expect`)   (d)    Build-time constants. CODE READING of `aws-types` 1.6.0
//                                                                            (the workspace has no Cargo.lock)
//  S23  cmm/default_cmm.rs :123 (`asymmetric_signature_algorithm      (d)    `suite` and `has_asymmetric_signing()` read the same
//       ().expect`)                                                          field (algorithm_suite.rs :46-50, :415-417). CODE READING
//  S24  cmm/default_cmm.rs :137-138 (`ecdsa_generate_keypair          (d)    BUG-05(a): no input, environment only. CODE READING
//       .expect`)
//  S25  hierarchical_keyring.rs :702, :945; storm_tracking.rs :333,   (a)    T06 `lemma_bug01_site_*_EXPECTED_FAIL` (t06 :604, :619,
//       :680 (`SystemTime + Duration`)                                       :635, :655). Config-driven (`Duration::MAX`), not bytes.
//                                                                            Already recorded; T16 adds no obligation
//  S26  structures/algorithm_suite.rs :118-128 (`ALL_SUITES[0]` to `ALL_SUITES[10]`) (d)    Never-called `const fn` with constant indices. CODE READING
//  S27  key_store/branch_key_store.rs :1075-1081 (`format_description (d)    Compile-time macro; the format error is mapped to an
//       !` and `format`)                                                     Err. CODE READING
//  S28  error.rs :471, :519-575; error/generated.rs :3423-;           (d)    Test modules (`error.rs:461`, `#[cfg(test)]`). Not in
//       prim/src/error/generated.rs :988-                                    the library
//  S29  cmc/local.rs :90, :119, :135, :288, :318, :333; cmc/entry.rs  (b)    `cmc/local.rs` and `storm_tracking.rs` :247 map a poisoned
//       :191, :210, :213-214; storm_tracking.rs :247, :667                   lock with `map_err`. `cmc/entry.rs` :191, :210 recover it
//                                                                            with `unwrap_or_else(PoisonError::into_inner)`.
//                                                                            `NonZeroUsize::new` and `checked_*` return Option. No
//                                                                            panic construct on these lines. CODE READING
//  S30  error/generated.rs :622 and prim/src/error/generated.rs      (d)    `Error::collect`: `debug_assert!(collected.len() > 1)`.
//       :455 (`debug_assert!` in `Error::collect`)                           Internal aggregation of errors, no input bytes; compiled
//                                                                            out in release. CODE READING
//
// The provider-info UTF-8 filter in `on_decrypt` (hierarchical_keyring.rs :754-756, `let Ok(..) = std::str::from_utf8(..) else { continue }`)
// has no panic construct; T19 models the filter. It is not a numbered site.
//
// Counts in non-test code (grep, H_INVENTORY): `unreachable!`, `panic!`, `assert!`, `assert_eq!`,
// `todo!`, `unimplemented!`, `.unwrap()`: 0. `debug_assert!`/`debug_assert_eq!`: 9 (S01, S06, S16, S17, S20 and S30). `.expect(`: 11.
//
// =============================================================================
// 4. HYPOTHESES AND EVIDENCE LEVELS
// =============================================================================
//  Evidence levels used in this file:
//    PROVED        machine-checked by Verus in this file, relative to the models and to the hypotheses
//    ASSUMED       taken as a premise or a definition; not proved here (A_*)
//    CODE READING  a claim about shipped code or std that Verus does not see (H_*); checked by a human
//                  reading the source at the lines named
//  No `assume`, `admit`, `external_body`, `external`, `assume_specification` or `#[verifier..]` attribute
//  is written in this file, and there is no uninterpreted spec function. The trusted base is Verus, Z3,
//  the vstd axioms for `Seq`, `Map` and `Vec`, and the vstd specs of slice indexing by range, `Vec::len`,
//  `Vec` indexing and `vec![0u8; n]`.
//
//  A_BYTES (ASSUMED, as T20). Strings, provider info and ciphertexts are arbitrary `Seq<u8>`. A Rust
//    `String` is such a sequence, so a theorem over all byte sequences covers all strings. Not machine-checked.
//  A_STD (ASSUMED). `slice[a..b]` panics exactly when a > b or b > len; `split_at(k)` panics exactly when
//    k > len and otherwise returns [..k] and [k..]; `<[u8; 16]>::try_from(&[u8])` is Ok exactly when the slice
//    has 16 bytes; `BTreeMap` `Index` panics exactly when the key is absent; `insert` and `remove` have
//    their documented effect on the key set; a `HashMap` has one entry per key; `str::split` and
//    `splitn` return a `Vec` of any length (the model takes any length). Read from std, not proved.
//  A_ALLOC (ASSUMED, as T10 and T15). Allocation succeeds. The models treat `vec![0u8; n]` as total.
//  A_AWSLC_SHA384 (ASSUMED, named in the `requires` of `cache_id_site_exec`). The aws-lc SHA-384
//    `Algorithm::output_len()` is 48. This is the same fact as A2 on `Mahnush_Verus`
//    (VR-013 `digest_core`). S11 holds only under it.
//  H_MODEL_MATCH (CODE READING). Each model performs, in the same order, the guarded operations of the
//    lines named in section 2. Checked by reading.
//  H_INVENTORY (CODE READING). The list in section 3 was built from the grep patterns in
//    `.agents/tasks/mpl-batch7-proofs/sites.md` (`unwrap`, `expect`, `unreachable!`, `panic!`, `assert!`,
//    `debug_assert!`, `todo!`, indexing, slicing, `split_at`, `copy_from_slice`, arithmetic, `NonZero`,
//    `.lock()`, `.parse(`, `from_utf8`) and by reading the modules named in the threat model. A panic
//    construct that the patterns do not match is not in the list.
//  H_NO_DATA_ERR (CODE READING). `prim::digest` returns Err only at :277-284, and the Err test reads
//    `out.len()` and `digest_alg.output_len()`, not `data`. `get_digest_alg(Sha384)` is `&SHA384` (:101-107).
//  H_CALLER_DIGEST (CODE READING). `build_cache_identifier` has the buffer `[0u8; DigestAlg::Sha384
//    .output_len()]` (:62), and `output_len` returns 48 for Sha384 (prim/src/lib.rs :91).
//  H_ONLY_CTOR (CODE READING). In a build without the `test-utils` feature, the only place that builds an
//    `EncryptedRecord` is `record_from_ddb_item` (branch_key_store.rs :1194), after `item.remove("enc")`
//    (:1145). Checked by grep for `EncryptedRecord {`: two other hits, the type definition (record.rs :20)
//    and `to_attribute_map` (record.rs :71, `#[cfg(feature = "test-utils")]` at :60).
//  H_CONST_KEYS (CODE READING). The key names are the string constants at attributes.rs :11-18 and :24.
//    The ASCII bytes in this file were compared with them by a script (`.agents/tasks/mpl-batch7-proofs/
//    keys-check.txt`).
//  H_NO_OTHER_INSERTS (CODE READING). Between the lines modeled in S15, S16 and S17 no other call inserts
//    or removes a key of the same map (read at the lines named in section 2).
//
//  DROPPED BRANCHES (stated so that nothing is silent):
//    D1  S16 with the `test-utils` feature. `to_attribute_map` (record.rs :61-75) builds an
//        `EncryptedRecord` from an encryption context minus `tablename` and does not remove `enc`. With
//        that feature and a caller that passes a map with an `enc` key, the debug assertion at
//        kms_ops.rs :70 could fire in a debug build. No caller exists in `mpl/src` (grep).
//    D2  S17 collision `Err` return (encryption_context.rs :95-101): returns before the callers' assertions.
//    D3  S02: the `uuid_16_bytes_to_str` call (:894) and everything after it. S03 cites T10.
//    D4  S05: AES-GCM and the key-length check (:472-486) after the guard.
//    D5  S11: the `copy_from_slice` at prim/src/lib.rs :285 (S14, Mahnush_Verus).
//    D6  Values of the maps in S15 to S17. Only key presence is modeled.
//    D7  `key_store/kms_ops.rs` and `encryption_context.rs` functions other than the three assertions.
//    D8  S09b, S10 string content tests (`== "arn"`, `starts_with`) are replaced by a length test on the
//        segment. Only the index bound is claimed.
//
// =============================================================================
// 5. FINDINGS AND OBSERVATIONS
// =============================================================================
//  F0 (no gap). No site in section 3 is class (c). No `..._EXPECTED_FAIL` obligation exists. None was invented.
//     The known reachable panics are not from untrusted bytes: the four BUG-01 additions (S25, a
//     configured `Duration::MAX`, recorded in T06) and the BUG-05(a) keygen `expect` (S24, no input,
//     recorded in the bug report). T16 does not add to them.
//  O1 (observation, not a gap). S02 returns early for len < 44, but the later unwrap needs 60 bytes
//     (T04 `unwrap_parse`). A ciphertext of 44 to 59 bytes passes S02 and is rejected later with an Err.
//     Both are Err paths. T04 proves the second.
//  O2 (observation). S16 and S17 are `debug_assert!`, compiled out in release builds. In debug builds they
//     hold in the model under H_ONLY_CTOR and H_NO_OTHER_INSERTS. D1 names the `test-utils` path the model
//     drops, which could fire the S16 assertion in a debug build.
//  O3 (observation). S11 is the only modeled site whose result depends on a fact about a dependency
//     (A_AWSLC_SHA384). If aws-lc's SHA-384 output length were not 48, `digest` would return an Err and
//     the `expect` would panic for every input. This is not input-dependent.
//  O4 (scope). The class (d) rows (S21 to S24, S26 to S28 and S30) are code reading only. T16 adds no model for them.
//
// =============================================================================
// 6. OVERLAP
// =============================================================================
//  This repository. T20 models S04 and S06 and says the ciphertext split (S05) is not covered; T16 models
//    S05. T19 D8 and T27 D12 defer S02 to T16; T16 models it. T13 H_NO_DIGEST_ERROR defers S11 to T16; T16
//    models it. T11 and T17 prove the ARN logic that S09a and S10 depend on; T16 adds only the index
//    bound after `len == 6`. T04, T10, T15, T02 and T06 are cited, not repeated.
//  Mahnush_Verus (origin/Mahnush_Verus tip 34cf0cc, read only; see
//    `.agents/tasks/mpl-batch7-proofs/esdk-relationship.md`). The prim sites S12 to S14 are proved in the
//    `prim` crate there (duplicate, cross-branch): `aes_encrypt_extend_core`, `no_salt_slice_core`,
//    `digest_core`, `digest_finish_core`, `hmac_core`, `sign_fixed_len_core`. T16 does not re-prove them.
//    For S11 the ESDK proves the callee (`digest` returns Err only on a length mismatch); T16 proves the
//    MPL call site (complementary). The ESDK parsers (VR-003, VR-012) and the other `verification/*.rs`
//    files model no MPL site in section 3.
//
// COPIED DEFINITIONS
//    `array16_from_slice`: the pattern of T20 `array4_from_slice` (t20 :~830), written for 16 bytes
//        (not a verbatim copy). The `bytes_eq` of T20 is not used.
//    No other item is copied. The key names, `EcMap`, `rotate_*`, `record_attrs`, `auth_ec`, `base_ec`
//    and `add_custom` are new here (T01 and T19 model the same encryption-context maps for another
//    property; T16 does not use their definitions). The ASCII constants are new here.
//
// WHAT T16 ADDS versus the earlier proofs
//    1. A classified list of 30 sites with evidence (section 3). No earlier proof has a site list.
//    2. Models for S02, S05, S09b, S10, S11, S15, S16 and S17 (none of them modeled before).
//    3. The no-panic reading for S02 and S11, which T19, T27 and T13 deferred.
//    4. No new bug, no EXPECTED_FAIL, no change to any earlier result.
// =============================================================================
use vstd::prelude::*;

verus! {

// ============================================================
// SECTION 1: Types, constants and key names
// ============================================================

/// A byte string (A_BYTES).
pub type Bytes = Seq<u8>;

/// A key-set model of a `BTreeMap<String, String>` or `HashMap<String, _>` (A_STD, D6): values are bytes.
pub type EcMap = Map<Bytes, Bytes>;

/// hierarchical_keyring.rs :813 `CIPHERTEXT_VERSION_OFFSET = 16 + 12`.
pub const VERSION_OFFSET: usize = 28;
/// hierarchical_keyring.rs :817 `CIPHERTEXT_VERSION_LEN`.
pub const VERSION_LEN: usize = 16;
/// raw_aes_keyring.rs :39 `TAG_LENGTH`.
pub const TAG_LENGTH: usize = 16;
/// prim/src/lib.rs :91 `DigestAlg::Sha384.output_len()`.
pub const SHA384_OUT_LEN: usize = 48;
/// mrk_match.rs :54, :64 and kms_config.rs :33: the number of colon-separated segments.
pub const ARN_SEGMENTS: usize = 6;

/// attributes.rs :12 `ATTR_TYPE = "type"`.
pub open spec fn k_type() -> Bytes { seq![116u8, 121u8, 112u8, 101u8] }
/// attributes.rs :13 `ATTR_VERSION = "version"`.
pub open spec fn k_version() -> Bytes { seq![118u8, 101u8, 114u8, 115u8, 105u8, 111u8, 110u8] }
/// attributes.rs :14 `ATTR_CREATE_TIME = "create-time"`.
pub open spec fn k_create_time() -> Bytes {
    seq![99u8, 114u8, 101u8, 97u8, 116u8, 101u8, 45u8, 116u8, 105u8, 109u8, 101u8]
}
/// attributes.rs :18 `ATTR_ENC = "enc"`.
pub open spec fn k_enc() -> Bytes { seq![101u8, 110u8, 99u8] }
/// attributes.rs :17 `ATTR_TABLENAME = "tablename"` (also kms_ops.rs :34 `EC_KEY_TABLENAME`).
pub open spec fn k_tablename() -> Bytes {
    seq![116u8, 97u8, 98u8, 108u8, 101u8, 110u8, 97u8, 109u8, 101u8]
}
/// attributes.rs :11 `ATTR_BRANCH_KEY_ID = "branch-key-id"`.
pub open spec fn k_branch_key_id() -> Bytes {
    seq![98u8, 114u8, 97u8, 110u8, 99u8, 104u8, 45u8, 107u8, 101u8, 121u8, 45u8, 105u8, 100u8]
}
/// attributes.rs :15 `ATTR_KMS_ARN = "kms-arn"`.
pub open spec fn k_kms_arn() -> Bytes { seq![107u8, 109u8, 115u8, 45u8, 97u8, 114u8, 110u8] }
/// attributes.rs :16 `ATTR_HIERARCHY_VERSION = "hierarchy-version"`.
pub open spec fn k_hierarchy_version() -> Bytes {
    seq![
        104u8, 105u8, 101u8, 114u8, 97u8, 114u8, 99u8, 104u8, 121u8, 45u8, 118u8, 101u8, 114u8,
        115u8, 105u8, 111u8, 110u8,
    ]
}
/// attributes.rs :24 `CUSTOM_EC_PREFIX = "aws-crypto-ec:"` (14 bytes).
pub open spec fn custom_prefix() -> Bytes {
    seq![97u8, 119u8, 115u8, 45u8, 99u8, 114u8, 121u8, 112u8, 116u8, 111u8, 45u8, 101u8, 99u8, 58u8]
}

// ============================================================
// SECTION 2: Key lemmas
// ============================================================

/// Two byte strings that differ at one index, which is in range for both, are different.
pub proof fn lemma_ne_at(a: Bytes, b: Bytes, i: int)
    requires
        0 <= i < a.len(),
        i < b.len(),
        a[i] != b[i],
    ensures
        a != b,
{
}

/// The key names used by S15, S16 and S17 are pairwise different where the proofs need it.
/// H_CONST_KEYS fixes the literal bytes. Proved by length, or by one differing byte.
pub proof fn lemma_keys_distinct()
    ensures
        k_type() != k_version(),
        k_type() != k_create_time(),
        k_type() != k_enc(),
        k_type() != k_tablename(),
        k_enc() != k_tablename(),
        k_enc() != k_branch_key_id(),
        k_enc() != k_type(),
        k_enc() != k_create_time(),
        k_enc() != k_kms_arn(),
        k_enc() != k_hierarchy_version(),
        k_version() != k_branch_key_id(),
        k_version() != k_type(),
        k_version() != k_create_time(),
        k_version() != k_tablename(),
        k_version() != k_kms_arn(),
        k_version() != k_hierarchy_version(),
{
    assert(k_type().len() == 4);
    assert(k_version().len() == 7);
    assert(k_create_time().len() == 11);
    assert(k_enc().len() == 3);
    assert(k_tablename().len() == 9);
    assert(k_branch_key_id().len() == 13);
    assert(k_kms_arn().len() == 7);
    assert(k_hierarchy_version().len() == 17);
    // k_version and k_kms_arn have the same length; they differ at index 0 ('v' = 118, 'k' = 107).
    assert(k_version()[0] == 118u8);
    assert(k_kms_arn()[0] == 107u8);
    lemma_ne_at(k_version(), k_kms_arn(), 0);
}

/// Any key built as `prefix + k` is at least 14 bytes, so it is neither `enc` (3) nor `version` (7).
pub proof fn lemma_prefixed_key_not_short(k: Bytes)
    ensures
        (custom_prefix() + k).len() >= 14,
        custom_prefix() + k != k_enc(),
        custom_prefix() + k != k_version(),
{
    assert(custom_prefix().len() == 14);
    assert(k_enc().len() == 3);
    assert(k_version().len() == 7);
}

// ============================================================
// SECTION 3: S15 model (branch_key_store.rs :706-721)
// ============================================================

/// :706-712. `new_decrypt_only_ec = old_active_ec; insert(type, tv); insert(create-time, ts);
/// remove(version)`. `tv` is the value `branch:version:<uuid>` (not modeled further, D6).
pub open spec fn rotate_decrypt_only(old: EcMap, tv: Bytes, ts: Bytes) -> EcMap {
    old.insert(k_type(), tv).insert(k_create_time(), ts).remove(k_version())
}

/// :714-721. `new_active_ec = new_decrypt_only_ec.clone(); insert(version, new_decrypt_only_ec[type]);
/// insert(type, "branch:ACTIVE")`. `active_tv` is the value of `branch:ACTIVE`.
pub open spec fn rotate_active(d: EcMap, active_tv: Bytes) -> EcMap {
    d.insert(k_version(), d[k_type()]).insert(k_type(), active_tv)
}

/// S15 (P5). For ANY old map, value and timestamp, the index `new_decrypt_only_ec[ATTR_TYPE]` at :719
/// finds its key and returns the inserted value. `BTreeMap` `Index` panics only on an absent key (A_STD).
/// The `remove(version)` removes a different key. The ACTIVE map then holds both keys `version` and `type`.
pub proof fn theorem_s15_type_present(old: EcMap, tv: Bytes, ts: Bytes, active_tv: Bytes)
    ensures
        rotate_decrypt_only(old, tv, ts).dom().contains(k_type()),
        rotate_decrypt_only(old, tv, ts)[k_type()] == tv,
        !rotate_decrypt_only(old, tv, ts).dom().contains(k_version()),
        rotate_active(rotate_decrypt_only(old, tv, ts), active_tv).dom().contains(k_version()),
        rotate_active(rotate_decrypt_only(old, tv, ts), active_tv)[k_version()] == tv,
        rotate_active(rotate_decrypt_only(old, tv, ts), active_tv).dom().contains(k_type()),
        rotate_active(rotate_decrypt_only(old, tv, ts), active_tv)[k_type()] == active_tv,
{
    lemma_keys_distinct();
    let m1 = old.insert(k_type(), tv);
    let m2 = m1.insert(k_create_time(), ts);
    let d = m2.remove(k_version());
    assert(m1.dom().contains(k_type()));
    assert(m2.dom().contains(k_type()));
    assert(m2[k_type()] == tv);
    assert(d.dom().contains(k_type()));
    assert(d[k_type()] == tv);
    assert(!d.dom().contains(k_version()));
    let a1 = d.insert(k_version(), d[k_type()]);
    assert(a1.dom().contains(k_version()));
    assert(a1[k_version()] == tv);
    assert(a1.dom().contains(k_type()));
    let a2 = a1.insert(k_type(), active_tv);
    assert(a2.dom().contains(k_version()));
    assert(a2[k_version()] == tv);
    assert(a2.dom().contains(k_type()));
    assert(a2[k_type()] == active_tv);
}

// ============================================================
// SECTION 4: S16 model (kms_ops.rs :56-73; branch_key_store.rs :1145-1194)
// ============================================================

/// The attribute keys built by `record_from_ddb_item` from a DynamoDB item map: `item.remove("enc")`
/// (:1145), then every remaining entry is inserted as an attribute (:1165-1192). Only keys are modeled (D6).
pub open spec fn record_attrs(item: EcMap) -> EcMap {
    item.remove(k_enc())
}

/// :53-68. `ec` gets every record attribute, then `tablename`. The assertion at :70 is
/// `!ec.contains_key("enc")`.
pub open spec fn auth_ec(attrs: EcMap, table: Bytes) -> EcMap {
    attrs.insert(k_tablename(), table)
}

/// S16 (P6). For ANY item map and ANY table name, the map built at kms_ops.rs :53-68 from attributes made
/// by `record_from_ddb_item` has no `enc` key, so the assertion at :70 holds. Needs H_ONLY_CTOR: the
/// attributes of the record are `record_attrs(item)` (D1 is the dropped branch).
pub proof fn theorem_s16_no_enc(item: EcMap, table: Bytes)
    ensures
        !record_attrs(item).dom().contains(k_enc()),
        !auth_ec(record_attrs(item), table).dom().contains(k_enc()),
{
    lemma_keys_distinct();
    assert(!record_attrs(item).dom().contains(k_enc()));
    assert(!auth_ec(record_attrs(item), table).dom().contains(k_enc()));
}

// ============================================================
// SECTION 5: S17 model (key_store/encryption_context.rs :46-169)
// ============================================================

/// :58-80. The six constant inserts of `build_base`, in order, on an empty map. The values are not modeled (D6),
/// so every value is the empty sequence.
pub open spec fn base_ec() -> EcMap {
    Map::<Bytes, Bytes>::empty()
        .insert(k_branch_key_id(), Seq::empty())
        .insert(k_type(), Seq::empty())
        .insert(k_create_time(), Seq::empty())
        .insert(k_tablename(), Seq::empty())
        .insert(k_kms_arn(), Seq::empty())
        .insert(k_hierarchy_version(), Seq::empty())
}

/// :87-104. The custom-key loop on the Ok path: every key `k` of the custom context is inserted as
/// `prefix + k`. (The collision `Err` return, D2, leaves the function before the callers' assertions.)
pub open spec fn add_custom(m: EcMap, keys: Seq<Bytes>) -> EcMap
    decreases keys.len(),
{
    if keys.len() == 0 {
        m
    } else {
        add_custom(m, keys.drop_last()).insert(custom_prefix() + keys.last(), Seq::empty())
    }
}

/// A key that is not the prefixed form of any custom key and is absent from `m` stays absent from `add_custom(m, keys)`,
/// provided no `prefix + k` equals it.
pub proof fn lemma_add_custom_absent(m: EcMap, keys: Seq<Bytes>, forbid: Bytes)
    requires
        !m.dom().contains(forbid),
        forall|k: Bytes| #![auto] forbid != custom_prefix() + k,
    ensures
        !add_custom(m, keys).dom().contains(forbid),
    decreases keys.len(),
{
    if keys.len() > 0 {
        lemma_add_custom_absent(m, keys.drop_last(), forbid);
        assert(forbid != custom_prefix() + keys.last());
    }
}

/// S17, the `enc` assertion at :81 (P7). The six constant keys are all different from `enc`.
pub proof fn theorem_s17_base_no_enc()
    ensures
        !base_ec().dom().contains(k_enc()),
{
    lemma_keys_distinct();
    assert(!base_ec().dom().contains(k_enc()));
}

/// S17, the `version` assertions at :151 and :165 (P7). For ANY list of custom keys, the map built by
/// `build_base` has no `version` key and no `enc` key. Custom keys are at least 14 bytes (the prefix), while `version` has 7
/// and `enc` has 3.
pub proof fn theorem_s17_no_version(keys: Seq<Bytes>)
    ensures
        !base_ec().dom().contains(k_version()),
        !add_custom(base_ec(), keys).dom().contains(k_version()),
        !add_custom(base_ec(), keys).dom().contains(k_enc()),
{
    lemma_keys_distinct();
    assert(!base_ec().dom().contains(k_version()));
    assert forall|k: Bytes| #![auto] k_version() != custom_prefix() + k by {
        lemma_prefixed_key_not_short(k);
    }
    assert forall|k: Bytes| #![auto] k_enc() != custom_prefix() + k by {
        lemma_prefixed_key_not_short(k);
    }
    lemma_add_custom_absent(base_ec(), keys, k_version());
    lemma_add_custom_absent(base_ec(), keys, k_enc());
}

// ============================================================
// SECTION 6: Executable models of the guarded index and slice sites
// ============================================================

/// Model of `ciphertext[28..44].try_into().expect(..)` (:889-892). The `requires` is the case where
/// `try_into` is Ok, so each call site proves that the `expect` cannot fail there (A_STD).
pub fn array16_from_slice(s: &[u8]) -> (r: [u8; 16])
    requires
        s@.len() == 16,
    ensures
        r@ == s@,
{
    let r = [
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], s[8], s[9], s[10], s[11], s[12], s[13],
        s[14], s[15],
    ];
    assert(r@ =~= s@);
    r
}

/// S02 (P1): hierarchical_keyring.rs :879-892. No precondition on `ct`: any byte string. The length
/// test is the early return; the slice range and the 16-byte copy are checked by Verus.
pub fn version_bytes_exec(ct: &[u8]) -> (r: Result<[u8; 16], ()>)
    ensures
        (r is Ok) <==> ct@.len() >= 44,
        match r {
            Ok(a) => a@ == ct@.subrange(28, 44),
            Err(_) => true,
        },
{
    // :879
    if ct.len() < VERSION_OFFSET + VERSION_LEN {
        return Err(());
    }
    // :889-891 ciphertext[28..44]
    let s = &ct[VERSION_OFFSET..VERSION_OFFSET + VERSION_LEN];
    // :892 try_into().expect(..)
    let a = array16_from_slice(s);
    proof {
        assert(s@ =~= ct@.subrange(28, 44));
    }
    Ok(a)
}

/// S05 (P2): raw_aes_keyring.rs :460-469. No precondition on `ct`. `None` is the `continue` at :464.
/// On `Some`, the two parts are `ct[..len-16]` and `ct[len-16..]`. `len - 16` cannot underflow.
pub fn split_tag_exec<'a>(ct: &'a [u8]) -> (r: Option<(&'a [u8], &'a [u8])>)
    ensures
        (r is None) <==> ct@.len() < 16,
        match r {
            Some((e, t)) => {
                &&& t@.len() == 16
                &&& e@.len() == ct@.len() - 16
                &&& e@ == ct@.subrange(0, ct@.len() - 16)
                &&& t@ == ct@.subrange(ct@.len() - 16, ct@.len() as int)
            },
            None => true,
        },
{
    // :460
    if ct.len() < TAG_LENGTH {
        return None;
    }
    // :469 len - TAG_LENGTH (no underflow: len >= 16)
    let k = ct.len() - TAG_LENGTH;
    // :467-469 split_at(k)
    let e = &ct[0..k];
    let t = &ct[k..ct.len()];
    proof {
        assert(e@ =~= ct@.subrange(0, k as int));
        assert(t@ =~= ct@.subrange(k as int, ct@.len() as int));
    }
    Some((e, t))
}

/// S05 (P2): :471 `vec![0u8; encrypted_key.len()]`. Given the first part of `split_tag_exec`, the plaintext
/// buffer has exactly its length. Allocation is assumed to succeed (A_ALLOC).
pub fn plaintext_buffer_exec(ct: &[u8]) -> (r: Option<Vec<u8>>)
    ensures
        (r is Some) <==> ct@.len() >= 16,
        match r {
            Some(b) => b@.len() == ct@.len() - 16,
            None => true,
        },
{
    match split_tag_exec(ct) {
        None => None,
        Some((e, _t)) => {
            let b = vec![0u8; e.len()];
            Some(b)
        },
    }
}

/// S09b (P3): mrk_match.rs :54-57 and :64-67. `segs` is the result of `s.split(':')`, any list. The
/// `&&` evaluates the length test first; the three index reads follow. Each comparison in the code is
/// stood in for by a length test on the segment (D8); only the index bound is claimed.
pub fn mrk_index_exec(segs: &Vec<Vec<u8>>) -> (r: bool)
    ensures
        r <==> (segs@.len() == 6 && segs@[0]@.len() == 3 && segs@[2]@.len() == 3 && segs@[5]@.len()
            >= 8),
{
    segs.len() == ARN_SEGMENTS && segs[0].len() == 3 && segs[2].len() == 3 && segs[5].len() >= 8
}

/// S10 (P3): kms_config.rs :33-54. `segs` is `splitn(6, ':')`, any list. The `||` evaluates the length
/// test first, and the early return leaves before any other index. After it, `segs[1]` to `segs[5]` are
/// read. The reads have no effect on the result; they are there so that Verus checks each index.
pub fn kms_parse_index_exec(segs: &Vec<Vec<u8>>) -> (r: Result<(), ()>)
    ensures
        (r is Ok) <==> (segs@.len() == 6 && segs@[0]@.len() == 3),
{
    // :33
    if segs.len() != ARN_SEGMENTS || segs[0].len() != 3 {
        return Err(());
    }
    // :41, :46, :51-54
    let _a = segs[1].len();
    let _b = segs[2].len();
    let _c = segs[3].len();
    let _d = segs[4].len();
    let _e = segs[5].len();
    Ok(())
}

// ============================================================
// SECTION 7: S11 (cache_entry_identifier.rs :62-64)
// ============================================================

/// Model of `prim::digest` (prim/src/lib.rs :272-286) up to the length guard: Err exactly when the output
/// buffer length differs from the algorithm's output length (:277). `data` is not read by the Err test
/// (H_NO_DATA_ERR). The copy at :285 is not modeled (D5).
pub fn prim_digest_model(data: &[u8], out_len: usize, awslc_len: usize) -> (r: Result<(), ()>)
    ensures
        (r is Err) <==> out_len != awslc_len,
{
    if out_len != awslc_len {
        Err(())
    } else {
        Ok(())
    }
}

/// S11 (P4): `build_cache_identifier` :62-64 for any `buf` (the hashed preimage: any bytes). The buffer
/// has `SHA384_OUT_LEN` bytes (H_CALLER_DIGEST). `awslc_len` is `get_digest_alg(Sha384).output_len()`; the
/// `requires` is A_AWSLC_SHA384. The `Err` arm of `.expect(..)` is unreachable: Verus proves `r is Ok`.
pub fn cache_id_site_exec(buf: &[u8], awslc_len: usize) -> (ok: bool)
    requires
        awslc_len == 48,
    ensures
        ok,
{
    let r = prim_digest_model(buf, SHA384_OUT_LEN, awslc_len);
    match r {
        Ok(()) => true,
        Err(()) => {
            // the `expect` would panic here; the ensures of prim_digest_model rules this arm out
            proof {
                assert(false);
            }
            false
        },
    }
}

// ============================================================
// SECTION 8: Witnesses (the hypotheses are satisfiable, the guards are not vacuous)
// ============================================================

/// Exec witnesses: the functions can be called on concrete inputs and give the stated results.
pub fn witness_exec_calls() {
    let ct44: Vec<u8> = vec![0u8; 44];
    let r = version_bytes_exec(ct44.as_slice());
    assert(r is Ok);
    let ct43: Vec<u8> = vec![0u8; 43];
    let r2 = version_bytes_exec(ct43.as_slice());
    assert(r2 is Err);
    let ct16: Vec<u8> = vec![0u8; 16];
    let s = split_tag_exec(ct16.as_slice());
    assert(s is Some);
    let ct15: Vec<u8> = vec![0u8; 15];
    let s2 = split_tag_exec(ct15.as_slice());
    assert(s2 is None);
    let b = plaintext_buffer_exec(ct16.as_slice());
    assert(b is Some);
    let empty: Vec<u8> = Vec::new();
    let ok = cache_id_site_exec(empty.as_slice(), 48);
    assert(ok);
    // S09b and S10: six segments are read, five are rejected
    let mut six: Vec<Vec<u8>> = Vec::new();
    six.push(vec![1u8, 2u8, 3u8]);
    six.push(vec![0u8]);
    six.push(vec![1u8, 2u8, 3u8]);
    six.push(vec![0u8]);
    six.push(vec![0u8]);
    six.push(vec![0u8; 8]);
    assert(six@.len() == 6);
    let m6 = mrk_index_exec(&six);
    assert(m6);
    let k6 = kms_parse_index_exec(&six);
    assert(k6 is Ok);
    let mut five: Vec<Vec<u8>> = Vec::new();
    five.push(vec![1u8, 2u8, 3u8]);
    five.push(vec![0u8]);
    five.push(vec![1u8, 2u8, 3u8]);
    five.push(vec![0u8]);
    five.push(vec![0u8]);
    let m5 = mrk_index_exec(&five);
    assert(!m5);
    let k5 = kms_parse_index_exec(&five);
    assert(k5 is Err);
    let none: Vec<Vec<u8>> = Vec::new();
    let m0 = mrk_index_exec(&none);
    assert(!m0);
}

/// S15, S16, S17: one concrete case each.
pub proof fn witness_maps()
{
    lemma_keys_distinct();
    let old = Map::<Bytes, Bytes>::empty();
    theorem_s15_type_present(old, seq![1u8], seq![2u8], seq![3u8]);
    theorem_s16_no_enc(Map::<Bytes, Bytes>::empty().insert(k_type(), seq![1u8]), seq![4u8]);
    theorem_s17_no_version(Seq::<Bytes>::empty().push(seq![5u8]));
    // a record item that does contain `enc`: record_attrs removes it
    let item = Map::<Bytes, Bytes>::empty().insert(k_enc(), seq![9u8]);
    assert(item.dom().contains(k_enc()));
    assert(!record_attrs(item).dom().contains(k_enc()));
}

// ============================================================
// SECTION 9: Summary theorem
// ============================================================

/// All the proved facts of the map sites, as one statement. Universal over every map, value and key list.
pub proof fn theorem_t16_map_sites()
    ensures
        forall|old: EcMap, tv: Bytes, ts: Bytes|
            #![auto]
            rotate_decrypt_only(old, tv, ts).dom().contains(k_type()),
        forall|item: EcMap, table: Bytes|
            #![auto]
            !auth_ec(record_attrs(item), table).dom().contains(k_enc()),
        forall|keys: Seq<Bytes>|
            #![auto]
            !add_custom(base_ec(), keys).dom().contains(k_version())
                && !add_custom(base_ec(), keys).dom().contains(k_enc()),
{
    assert forall|old: EcMap, tv: Bytes, ts: Bytes| #![auto]
        rotate_decrypt_only(old, tv, ts).dom().contains(k_type()) by {
        theorem_s15_type_present(old, tv, ts, seq![]);
    }
    assert forall|item: EcMap, table: Bytes| #![auto]
        !auth_ec(record_attrs(item), table).dom().contains(k_enc()) by {
        theorem_s16_no_enc(item, table);
    }
    assert forall|keys: Seq<Bytes>| #![auto]
        !add_custom(base_ec(), keys).dom().contains(k_version())
            && !add_custom(base_ec(), keys).dom().contains(k_enc()) by {
        theorem_s17_no_version(keys);
    }
}

} // verus!

fn main() {}
