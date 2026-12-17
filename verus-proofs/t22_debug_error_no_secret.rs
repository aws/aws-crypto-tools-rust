// =============================================================================
// VR-2026-T22 (rank 29 of the ranked table, 23 of the threat-driven table, TM-MPL-021, score 1.60): `Debug` output
//   of the key and materials types, and the error payload `DataKeyInfo` (`NoMatchingDataKey`,
//   `encrypted_data_keys()`). Property: neither the `Debug` output nor the error payloads depend on secret bytes.
//   Code: mpl/src/structures/{algorithm_suite,branch_key_materials,beacon_key_materials,encryption_materials,
//   decryption_materials,encrypted_data_key}.rs, mpl/src/keyring/raw_aes_keyring.rs, mpl/src/cmc/, mpl/src/error/
//   generated.rs, prim/src/error.rs, prim/src/ecdsa.rs, prim/src/hkdf.rs (section 2 has every line).
//
// Run:  ~/verus/verus verus-proofs/t22_debug_error_no_secret.rs
// This file is NOT part of any cargo build (it lives outside mpl/, prim/, esdk/).
//
// =============================================================================
// 0. WHAT THIS FILE IS (read this first)
// =============================================================================
// THIS IS A MODEL-LEVEL PROOF, NOT A PROOF OF THE SHIPPED CODE, AND IT IS STRUCTURAL.
// A Verus model of `Debug` can say two things and no more. (1) Which fields each formatter reads, and which
// types have a derived `Debug`, a hand-written one, or none (the type table, sections 1 to 4 of the code).
// (2) For the hand-written formatters that sit on a secret field, what they print as a function of the secret
// (the value-level model, section 5 of the code), and what the error payload copies from an encrypted data key
// (section 6 of the code). It does NOT run the shipped formatters, it does not compile them, and it cannot see an
// edit to mpl/ or prim/. The link between the model and the code is the correspondence table in section 2 of
// this header, reviewed by a human. Which bytes are secret (A_SECRET_SET) and which are not (A_CLASS) is an input
// to the model, stated in this header and not derived from the code by Verus.
//
// STATUS: PROVED relative to the model and to the hypotheses in section 4:
//     `verification results:: 47 verified, 0 errors`
// Nothing is left failing on purpose. In the code read, no formatter prints a secret field and no error payload
// copies a secret, so no EXPECTED_FAIL obligation was written and none was invented (section 5, F0). Section 5
// lists observations O1 to O9. They are facts the code shows that the property does not state or that the model
// does not cover; none is a failing obligation.
//
// THE QUESTION AND THE ANSWER (model level, relative to section 4)
//   What does `NoMatchingDataKey` expose? (code reading, section 5 O1.) The error carries a list of `DataKeyInfo`,
//   one per encrypted data key (EDK) of the message: the provider id and the provider info, never the
//   ciphertext (`DataKeyInfo::from(&EncryptedDataKey)`, encrypted_data_key.rs :147-151). `Debug` prints the list
//   as `encrypted_data_keys` when it is not empty (generated.rs :270-272); the info prints as text when it is UTF-8
//   and as hex otherwise (prim/src/error.rs :410-421). `NoMatchingDataKeyError::encrypted_data_keys()` returns the
//   same list (generated.rs :1591-1593). `Display` (`{}` and `{:#}`) prints only the distinct provider ids,
//   after "message has:" (generated.rs :330-338, :398, :448-450), not the info. The list is attached at two
//   places: the raw AES keyring when no EDK passed its provider filter (raw_aes_keyring.rs :506-518) and the
//   hierarchical keyring when every EDK was filtered out before a key store call (hierarchical_keyring.rs
//   :779-785). It is copied from the message, so it holds every EDK of the message, whoever produced it.
//   Is that secret? Not by the spec (section 3, A_SPEC_READ): provider info is a field of the EDK that the
//   message header carries. In structures.md the spec marks as secret the plaintext data key, the signing key and
//   the symmetric signing keys; raw-aes-keyring.md marks the wrapping key. It does not mark provider info. So this
//   file reads the exposure as one of non-secret, attacker-controlled text (a KMS key ARN with an account id, a
//   branch key id, a raw AES key name), as the threat model's second pass says (mpl-threat-model.md :430). The
//   model does not decide whether that exposure matters. E3 and W6 show, for the model, that the
//   provider info is printed and the ciphertext is not.
//   Can a secret field reach a formatter? In the table, no. S1: no node's formatter reads a secret field verbatim,
//   at any delegation depth, including through the cycles of the error type. S2: a type with a secret field never
//   has a derived `Debug`. The table has 13 secret fields (section 3). 12 are in types with a hand-written `Debug`
//   and one is in a type with no `Debug` (`RawAesKeyringInner`). Of the 12, eleven are read by a formatter in some
//   way and each prints a length, a count, the presence of the value or a fixed text (V1; V2 adds that six of
//   them write no `Raw` token); the twelfth (the raw AES builder's wrapping key) is not read. The length is printed (W1): the claim is about contents, not
//   length. E1 to E5: an error payload built from EDKs does not depend on their ciphertexts. All of this is
//   relative to which fields are secret and to the foreign reads in section 4.
//
// MODEL BOUNDARY (decided here)
//   In : 55 nodes (formatter shapes) that stand for 143 real types (section 2); for each, its fields, their
//        kind (secret, one of nine public kinds, another node, a dependency's type) and how its `Debug` reads them
//        (derived: all; hand-written: per field; none). Ten value-level formatters of the secret fields (section 5
//        of the code, covering the 12 secret fields of hand-written types), `DataKeyInfo::from`,
//        `with_encrypted_data_keys`, `provider_ids` and the `Debug` of one `DataKeyInfo` (section 6 of the code).
//   Out: the content of the dependencies' `Debug` and `Display` text (the foreign reads, section 4), the text of
//        error messages (H_MESSAGES is code reading, not proved), the ESDK crate and the C++ shim, the two
//        test-harness crates `mpl/test-server` and `prim/test-server` (D11), the public
//        accessors that return key bytes on purpose (`as_bytes`, `branch_key()`), `Clone` and `PartialEq` derives,
//        memory residue, panics, logs written by callers.
//   DROPPED BRANCHES AND SIMPLIFICATIONS (each is a thing the shipped code has that the model does not represent)
//     D1  Families. 143 real types sit in 55 nodes. A family node's field list gives each field kind that any
//         member has (H_FAMILY_UNION). The 12 mpl error variants and the 2 prim ones share the node `ErrVariant`, the 14
//         error builders share `ErrBuilder`, and so on (section 2).
//     D2  Types not in the table. 62 more types in mpl/src and prim/src have a `Debug` impl and are not nodes,
//         because their fields are text, numbers, fieldless enums, `EncryptionContext` or the 2-byte suite id
//         (H_INVENTORY). They are listed in the run record (.agents/tasks/mpl-batch6-proofs/t22-run.md).
//     D3  std wrappers. `Option`, `Vec`, `BTreeMap`, `BTreeSet`, `Arc`, `Mutex`, `Box`, `String`, numbers,
//         `Duration` and `SystemTime` have std `Debug` impls that print their contents through the contents'
//         `Debug`. The model treats them as transparent (H_STD_DEBUG). `{:#?}` has the same fields as `{:?}`.
//     D4  Error kinds. The 12 mpl variants are one node; the model of section 6 has two kinds (`NoMatchingDataKey`
//         and the rest). The `Display` of `Error` (generated.rs :1002) and of the variants is one node
//         (`ErrLevel`: `write_level` :429-458, `write_chain` :461-491, with `Level` :319; prim has the same
//         shapes at prim/src/error/generated.rs :215, :307).
//     D5  Not printed. `ErrorData` has `meta` (SDK error metadata) and `backtrace`; its `Debug` does not read them
//         (generated.rs :246-288). `RawAesKeyringBuilder` and the `LocalCmc`/`StormTrackingCmc` types do not
//         print the wrapping key, the stored entries or the clock. The model records these as `Omit`.
//     D6  Test code. Types and sites under `#[cfg(test)]`, `mod tests`, doc examples and the `test-utils` modules
//         (`__test_internals`) are not read as production code. The type scan found no type defined there.
//     D7  Formatting that is not `Debug` or `Display` of these types: `expect`, `assert!`, `debug_assert!` and
//         `panic` messages (H_PANIC_MSGS), and values that callers print. The public accessors that return key
//         bytes are intended and are not formatters.
//     D8  The dedup and the order of `provider_ids` are modeled (`provider_ids_upto`). The text around the ids in
//         `Display` ("message has: ...") is not.
//     D9  `KeyProviderInfo`'s two print forms (text or hex) are one `Raw` token (A_INFO_PRINT).
//     D10 The field name `encrypted_data_keys` and the rule that an empty list is not printed (generated.rs
//         :270) are not modeled: `fmt_err_keys` of an empty list is the empty sequence. The provider id is a
//         `String` in the code and `Seq<u8>` in the model (its UTF-8 bytes); the model uses no fact about UTF-8.
//     D11 The two test-harness crates `mpl/test-server` and `prim/test-server` are outside the model. Both are
//         workspace binaries with `publish = false` (Cargo.toml :6) that depend on the library (`aws-crypto-mpl`,
//         `aws-mpl-primitives`; Cargo.toml :14) and that the library does not depend on. S1 and S2 speak only about
//         types in `mpl/src` and `prim/src`. The wire types of the two crates derive `Debug` over raw secret
//         bytes. mpl/test-server/src/model.rs (all 34 types derive `Debug`): `CreateRawAesKeyringRequest`
//         :61 (`wrapping_key` :67), `GetEncryptionMaterialsResponse` :280 (`plaintext_data_key` :288,
//         `signing_key` :295, `symmetric_signing_keys` :301), `DecryptMaterialsResponse` :327
//         (`plaintext_data_key` :329, `symmetric_signing_key` :345), `EncryptionMaterialsShape` :352
//         (:367, :374, :380) and `DecryptionMaterialsShape` :385 (:398, :412). prim/test-server/src/model.rs (all 23
//         types derive `Debug`): `key` at :48, :67, :118, `ikm` at :137, :156, `signing_key` at :181, :188. No
//         formatter in either crate prints such a value. The `{:?}` and `format!` sites in them print an
//         algorithm suite id (mpl/test-server/src/handlers.rs :682, :721), an entry capacity or a TTL
//         (:162, :193), the id of a handle (:384-420), the encryption context key (:452), the service and
//         operation name (wire.rs :36, :114), the listen address and port in `eprintln!` and the bind-failure
//         `panic!` (main.rs :29-30; prim/test-server/src/main.rs :26-27) or a CBOR decode or encode error
//         (wire.rs :164, :170), and the
//         `{err:?}` in the two test `assert!` messages (wire.rs :199; prim/test-server/src/wire.rs :137). The
//         same grep over prim/test-server finds only the service and operation name and the CBOR errors
//         (wire.rs :34, :72, :99, :105). The server turns a library error into the wire message with
//         `e.to_string()` (the `Display` of the library error, the case H_MESSAGES covers). The text of a CBOR
//         error is a dependency's `Display` and was not read for content (it falls under A_SOURCE_DISPLAY). The
//         claim "no formatter reaches them" is a code reading (H_TEST_SERVERS), checked by grep and not in
//         the model; no EXPECTED_FAIL is due.
//
// INDEX OF HYPOTHESES AND ASSUMPTIONS (definitions in section 4)
//   ASSUMED (premise or definition, not proved here):
//     A_SECRET_SET   which fields are secret (the `Sec` kind) and that no other field is
//     A_CLASS        every field of a public kind (`PName`, `PCount`, `PEc`, `PKey`, `PHdr`, `PCid`, `PEnc`, `PTok`,
//                    `PMsg`) holds nothing secret, for the reason its kind names
//     A_CLASS_GRANT  KMS grant tokens are not secret (the spec is silent; `PTok`)
//     A_EC_PUBLIC    encryption context entries are not secret (spec text, a duty of the user; `PEc`)
//     A_SPEC_READ    provider info is not secret by the spec (a reading, section 3)
//     A_INFO_PRINT   the print of provider info (text or hex) is modeled as the bytes themselves
//     A_TOKENS       the value-level formatters model the output as tokens; two literals with different numbers
//                    are two different texts
//     A_SDK_CLIENT   NOT EXAMINED: what the Debug of an AWS SDK client prints (read by `DynamoDbKeyStoreBuilder`)
//     A_SOURCE_DISPLAY  the `Display` text of a source error that is not a library error holds nothing secret
//   CODE READING (a claim about shipped code or a dependency that Verus does not see, checked by a human at the
//   lines named in section 4):
//     H_MODEL_MATCH  the table and the formatters follow the lines named in section 2
//     H_INVENTORY    the 143 types are the types in mpl/src and prim/src whose `Debug` can reach a secret, a byte
//                    vector, an EDK or an error source, plus the types they delegate to
//     H_FAMILY_UNION the field kinds of each member of a family are among the kinds in the node's list
//     H_FIELD_COUNTS the numbers in `code_field_count` are the field counts read from the structs
//     H_SECRET_COUNTS the numbers in `code_sec_count` are the secret fields listed in section 3
//     H_STD_DEBUG    the std wrappers print through their contents
//     H_DERIVE       a derived `Debug` reads every field; `finish_non_exhaustive` shows none of the rest
//     H_MESSAGES     no `format!` or `write!` in mpl/src or prim/src interpolates a secret-bearing value (101 sites)
//     H_PANIC_MSGS   no `expect`, `assert!` or `debug_assert!` message in mpl/src or prim/src carries a secret
//     H_TEST_SERVERS no formatter in `mpl/test-server` or `prim/test-server` prints a secret-bearing wire type (D11)
//     H_SOURCES      the sources attached to errors are library errors, `uuid`, `Utf8Error`, a time-format error
//                    or an AWS SDK error
//     H_DKI_CALLERS  `DataKeyInfo` values are built from EDKs only by `From<&EncryptedDataKey>`, called at two sites
//     H_BUILDER_CALLERS  no non-test code in mpl/src or prim/src builds an error through a builder
//     H_CACHE_ID     cache identifiers come from `build_cache_identifier`, a SHA-384 of public strings
//     H_DEP_PRK      the `Debug` of `aws_lc_rs::hkdf::Prk` prints the algorithm and the mode, no key bytes
//     H_DEP_ALG      the `Debug` of `aws_lc_rs::digest::Algorithm` prints an algorithm id
//     H_SHARED_DEBUG the `Debug` of the five shared handles is the type name only
//     H_TABLE_MATCH  the type table (sections 1 to 4 of the code) and the value-level formatters (section 5 of
//                    the code) describe the same lines; Verus checks that they list the same secret fields (S6)
//
// NAMING. `theorem_*` is the main result of an item. `lemma_*` is a helper. `witness_*` shows that premises are
// satisfiable, that a definition is not vacuous (controls), or states a fact about the table. Nothing is named
// `*_EXPECTED_FAIL`.
//
// WHAT IS PROVED (relative to the model and to section 4)
//   S1  theorem_no_formatter_reaches_secret (with lemma_no_secret_read)
//                                  for every node and every depth: no formatter reached within that many
//                                  delegation steps reads a secret field verbatim. `Len`, `Lit` and `Omit` reads
//                                  of a secret field are allowed; V1 says what they print.
//   S2  theorem_secret_holders_are_not_derived
//                                  a node with a secret field has a hand-written `Debug` or none.
//   S3  theorem_table_consistent   a hand-written node has one read per field; every node read verbatim by
//                                  another has a `Debug` impl (rustc requires it).
//   S4  theorem_foreign_reads_are_listed
//                                  every field of a dependency's type that a formatter reads is one of 8 listed
//                                  (node, dependency) pairs. They are outside S1: A_SDK_CLIENT, H_DEP_PRK,
//                                  H_DEP_ALG, A_SOURCE_DISPLAY, and O3 (the error builders).
//   S5  theorem_inventory_checksum every node has one index in the list `node_at`, and the member counts add up
//                                  to 143, the number of real types counted in the code (H_INVENTORY). A checksum
//                                  of the copy list; it does not show the list is complete.
//   S6  theorem_every_redacted_read_is_modeled
//                                  every secret field that a hand-written formatter reads in any way (11 fields)
//                                  has a value-level formatter in section 5 of the code. The list `value_modeled`
//                                  also holds the raw AES builder's field, which is not read.
//   S7  theorem_field_counts       the field list of each node has the length in `code_field_count`: the struct's field
//                                  count for a single-type node, the list's own length for a family (H_FIELD_COUNTS).
//   S8  theorem_secret_field_counts
//                                  the number of secret fields of each node equals the number in section 3 (13 in
//                                  all). A checksum on the labelling: relabeling a secret field as public needs a
//                                  second edit in `code_sec_count` to pass (H_SECRET_COUNTS).
//   V1  theorem_formatters_ignore_secret_content, theorem_raw_aes_builder_ignores_wrapping_key
//                                  each of the ten value-level formatters gives the same output for two secrets of
//                                  the same length (for an `Option`: the same presence, for the HMAC keys: the
//                                  same count). The branch key formatter ignores the key entirely; the raw AES
//                                  builder formatter ignores the wrapping key entirely, whatever its length.
//                                  The beacon and HMAC formatters are each used by a type and by its builder.
//   V2  theorem_redacting_outputs_have_no_raw_token
//                                  six formatters write no `Raw` token (no bytes as they are): `fmt_pdk`,
//                                  `fmt_sigkey`, `fmt_symkey`, `fmt_branch_key`, `fmt_wrapping_key` and
//                                  `fmt_beacon_key` on a present key. The theorem says nothing about
//                                  `fmt_branch_key_opt` or `fmt_hmac_keys`, and `fmt_sig_key_pair` and
//                                  `fmt_raw_aes_builder` do write `Raw` tokens, for their public parts.
//   E1  theorem_dki_ignores_ciphertext
//                                  two EDKs with the same id and info give the same `DataKeyInfo`, whatever their
//                                  ciphertexts.
//   E2  theorem_error_keys_ignore_ciphertexts
//                                  for every error and every two lists of EDKs that agree on id and info,
//                                  `with_encrypted_data_keys` gives the same error payload and the same printed
//                                  list.
//   E3  theorem_debug_shows_id_and_info
//                                  two `DataKeyInfo` print the same exactly when their ids and infos are equal.
//   E4  theorem_display_ids_ignore_info, theorem_display_ids_distinct_and_complete
//                                  the provider ids that `Display` shows depend on the ids only; they have no repeat
//                                  and every id of the keys is among them.
//   E5  theorem_only_no_matching_keeps_keys
//                                  only a `NoMatchingDataKey` error keeps the list, and it keeps exactly the list
//                                  it is given.
//   W1  witness_length_is_printed  a 16-byte and a 32-byte key give different output.
//   W2  witness_secret_holders     the eleven nodes that hold secret bytes directly, and their impl: ten
//                                  hand-written, one (`RawAesInner`) without `Debug`.
//   W3  witness_state_is_not_printed
//                                  the hierarchical keyring, its inner struct and the key store inner struct have
//                                  no `Debug`; the cache and key store `Debug` do not read the stored entries.
//   W4  witness_materials_delegate_to_redaction
//                                  the containers of the plaintext data key and the signing keys call the
//                                  redacting formatters (the edges S1 follows).
//   W5  witness_builder_prints_source_directly
//                                  the error builders read their source through its own `Debug` (O3); the error
//                                  data reads it through `Display`.
//   W6  witness_info_shown_ciphertext_not
//                                  on one concrete pair: same id and info with different ciphertexts give one
//                                  `DataKeyInfo`; different info gives different output.
//   W7  witness_controls_for_definitions
//                                  the three definitions that S1, S3 and S4 rest on (`secret_read_in`,
//                                  `delegates_have_debug_in`, `foreign_listed_in`) are run on made-up reads of
//                                  table fields and say yes where they must (a secret read verbatim at the first,
//                                  second and last position; a node without `Debug` read verbatim; an unlisted
//                                  foreign read) and no where they must (a length, a fixed text, an omitted field,
//                                  a node without a secret field). A weakened definition fails here.
//   W8  witness_controls_for_foreign_list
//                                  the foreign list is exact on four pairs.
//   W9  witness_controls_for_depth the delegation step of the depth definition finds a made-up leak one step away
//                                  and four steps away through the error types, none at depth 0, and the error
//                                  types form a cycle (ErrData, ErrEnum, ErrVariant, ErrData).
//
// WHAT IS NOT PROVED / WHAT THIS DOES NOT SHOW
//   * That the shipped code has any of these properties (model level only). The table is a copy; a later edit to
//     mpl/ or prim/ is not detected.
//   * Anything about `mpl/test-server` and `prim/test-server`. S1 and S2 speak only about the types in `mpl/src`
//     and `prim/src`. The wire types of the two test harnesses derive `Debug` over raw key bytes; the grep that
//     finds no formatter reaching them is a code reading (H_TEST_SERVERS, D11), not a proof.
//   * That no secret reaches an `Error` message. H_MESSAGES is code reading over 101 sites: each interpolates a
//     length, a count, an id, a name, an ARN, a version, an attribute name or type, a duration, an algorithm
//     name or an encryption context key. The sites are listed with their reading in the run record.
//   * What the dependencies print: the AWS SDK clients (A_SDK_CLIENT, not examined), the `Display` of a foreign
//     source error (A_SOURCE_DISPLAY), and the error builders' source (O3). `aws-lc-rs` `Prk` and `Algorithm` were
//     read at three versions (H_DEP_PRK, H_DEP_ALG).
//   * That a user-written `Keyring`, `Cmm`, `Cmc` or `KeyStore` redacts, or that a caller does not log a
//     secret it got from an accessor.
//   * That a field labelled public is public (A_CLASS), or that the list of secret fields is complete
//     (A_SECRET_SET). A secret field labelled public in the table and left out of `code_sec_count` passes every
//     check. The labels are in section 3 with their reasons.
//   * `Clone` and `PartialEq`. The MPL secret types derive `Clone` (algorithm_suite.rs :505, :571, :655,
//     branch_key_materials.rs :14, beacon_key_materials.rs :16, raw_aes_keyring.rs :58). That is a different
//     property from this one (O8).
//   * Memory: whether a secret stays in memory after drop (the zeroize crate, VR-010 on the ESDK side).
//   * That TM-MPL-021 is mitigated. The threat also covers what applications log and what AWS SDK errors hold;
//     this proof does not.
//
// =============================================================================
// 1. SOURCE MODELED  (repo esdk-native-mpl, branch MPL-Verus, HEAD f85c419; mpl/, prim/, esdk/ unchanged by this work)
// =============================================================================
//   mpl/src/structures/algorithm_suite.rs   :504-568 PlaintextDataKey, :570-616 SigningKey, :618-620 VerificationKey,
//                                           :654-701 SymmetricSigningKey
//   mpl/src/structures/branch_key_materials.rs, beacon_key_materials.rs, encryption_materials.rs,
//   decryption_materials.rs, encrypted_data_key.rs (:12-26, :147-151)
//   mpl/src/keyring/raw_aes_keyring.rs      :58-92, :226-249, :440-520 (the error with the key list :506-518)
//   mpl/src/cmc/entry.rs, local.rs, storm_tracking.rs, default.rs, operation.rs, fluent_builders.rs
//   mpl/src/keyring/types.rs, mpl/src/cmm/types.rs, mpl/src/key_store/shapes.rs, record.rs, branch_key_store.rs,
//   config.rs, mpl/src/aws_kms/hierarchical_keyring.rs :269-297, :361-378, :779-786, mpl/src/shared.rs :62-110
//   mpl/src/error/generated.rs              :150-171, :246-288, :317-338, :394-424, :429-491, :1062-1070,
//                                           :1509-1600, :2616-3403
//   prim/src/error.rs :362-421, prim/src/error/generated.rs (same shapes), prim/src/ecdsa.rs :20-30, :325-345,
//   prim/src/hkdf.rs :9-12
//   Spec: spec/framework/structures.md :99-112, :125-133, :232, :246, :276, :328, :370; keyring-interface.md
//   :88-96; raw-aes-keyring.md :75; branch-key-store.md :92-94; spec/data-format/message-header.md :10, :221-222,
//   :253-257.
//   Tests (not proofs): mpl/tests/ and esdk/tests/test_error_secrets.rs (section 6).
//
// =============================================================================
// 2. CORRESPONDENCE TABLE (node  <->  real types; struct line, with the derive or the hand-written impl)
// =============================================================================
//   Paths are under mpl/src/ unless they start with prim/. "derive :N" is the `#[derive(.. Debug ..)]` line;
//   "impl :N-M" is the hand-written `impl Debug`. Every line was read by a script
//   (.agents/tasks/mpl-batch6-proofs/t22-inventory-check.py) and the counts are 143 types in 55 nodes.
//   Pdk          PlaintextDataKey structures/algorithm_suite.rs :506 (impl :564-568)
//   SigKey       SigningKey :572 (impl :612-616)
//   SymKey       SymmetricSigningKey :656 (impl :696-701)
//   VerKey       VerificationKey :620 (derive :619; doc :618 "public, not secret")
//   BranchMat    BranchKeyMaterials structures/branch_key_materials.rs :16 (impl :55-64)
//   BranchMatB   BranchKeyMaterialsBuilder :68 (impl :191-203)
//   BeaconMat    BeaconKeyMaterials structures/beacon_key_materials.rs :18 (impl :57-66; redact_key :202-204, redact_keys :206-208)
//   BeaconMatB   BeaconKeyMaterialsBuilder :70 (impl :191-200)
//   RawAes       RawAesKeyring keyring/raw_aes_keyring.rs :59 (impl :80-92)
//   RawAesInner  RawAesKeyringInner :63 (no Debug)
//   RawAesB      RawAesKeyringBuilder :226 (impl :241-249)
//   SigKeyPair   SignatureKeyPair prim/src/ecdsa.rs :326 (impl :335-345)
//   DigestCtx    DigestContext prim/src/ecdsa.rs :22 (impl :26-30)
//   Prk          Prk prim/src/hkdf.rs :10 (derive :9)
//   EncCtx       EncryptionContext structures/encryption_context.rs :16 (impl :18-22)
//   ReqKeys      RequiredEncryptionContextKeys structures/required_encryption_context_keys.rs :26 (impl :28-34)
//   Edk          EncryptedDataKey structures/encrypted_data_key.rs :14 (derive :12), EncryptedDataKeyBuilder :57 (derive :56)
//   EncMats      EncryptionMaterials structures/encryption_materials.rs :21 (derive :19), EncryptionMaterialsBuilder :160 (derive :159)
//   DecMats      DecryptionMaterials structures/decryption_materials.rs :20 (derive :18), DecryptionMaterialsBuilder :129 (derive :128)
//   Cached       CachedMaterials cmc/entry.rs :24 (derive :22)
//   CacheInner   CacheEntryInner cmc/entry.rs :141 (derive :140)
//   CacheEntry   CacheEntry cmc/entry.rs :136 (impl :148-157)
//   CacheEntryB  CacheEntryBuilder cmc/entry.rs :226 (derive :225)
//   CacheEntryIo cmc/operation.rs: PutCacheEntryInput :14 (derive :12), PutCacheEntryInputBuilder :47, GetCacheEntryOutput :205,
//                GetCacheEntryOutputBuilder :231
//   CacheIdIo    cmc/operation.rs: GetCacheEntryInput :138, GetCacheEntryInputBuilder :164, DeleteCacheEntryInput :269,
//                DeleteCacheEntryInputBuilder :295, UpdateUsageMetadataInput :364, UpdateUsageMetadataInputBuilder :391
//   KrEncIo      keyring/types.rs: OnEncryptInput :13, OnEncryptInputBuilder :39, OnEncryptOutput :81, OnEncryptOutputBuilder :107
//   KrDecIo      keyring/types.rs: OnDecryptInput :149, OnDecryptInputBuilder :188, OnDecryptOutput :261, OnDecryptOutputBuilder :287
//   CmmEncOut    cmm/types.rs: GetEncryptionMaterialsOutput :221, GetEncryptionMaterialsOutputBuilder :247
//   CmmDecOut    cmm/types.rs: DecryptMaterialsOutput :501, DecryptMaterialsOutputBuilder :527
//   CmmIn        cmm/types.rs: GetEncryptionMaterialsInput :18, GetEncryptionMaterialsInputBuilder :73, DecryptMaterialsInput :295,
//                DecryptMaterialsInputBuilder :344
//   KsBranchOut  key_store/shapes.rs: GetActiveBranchKeyOutput :650, GetActiveBranchKeyOutputBuilder :676,
//                GetBranchKeyVersionOutput :817, GetBranchKeyVersionOutputBuilder :843
//   KsBeaconOut  key_store/shapes.rs: GetBeaconKeyOutput :953, GetBeaconKeyOutputBuilder :979
//   KsInfoOut    key_store/shapes.rs: GetKeyStoreInfoOutput :42 (derive :40), GetKeyStoreInfoOutputBuilder :90 (derive :89)
//   Fluent       keyring/fluent_builders.rs: OnEncryptFluentBuilder :36, OnDecryptFluentBuilder :91; cmc/fluent_builders.rs:
//                PutCacheEntryFluentBuilder :51, GetCacheEntryFluentBuilder :116, DeleteCacheEntryFluentBuilder :163,
//                UpdateUsageMetadataFluentBuilder :210; cmm/fluent_builders.rs: GetEncryptionMaterialsFluentBuilder :39,
//                DecryptMaterialsFluentBuilder :180
//   SharedHandle SharedKeyring (keyring/mod.rs :176), SharedCmm (cmm/mod.rs :62), SharedCmc (cmc/mod.rs :93), SharedKeyStore
//                (key_store/client_impl.rs :17), SharedBranchKeyIdSupplier (aws_kms/hierarchical_keyring.rs :195); the
//                macro `shared_handle` shared.rs :62-102 writes the struct (:65-66) and its Debug (:83-87)
//   CmcConfig    LocalCmc cmc/local.rs :37 (impl :41-51), LocalCmcBuilder :187 (impl :193-200), StormTrackingCmc
//                cmc/storm_tracking.rs :77 (impl :81-93), StormTrackingCmcBuilder :407 (impl :418-430)
//   Builtin      Builtin<T> shared.rs :110 (derive :109)
//   DefaultCmc   DefaultCmc cmc/default.rs :26 (derive :25), DefaultCmcBuilder :46 (derive :45)
//   HierB        HierarchicalKeyringBuilder aws_kms/hierarchical_keyring.rs :361 (impl :370-378)
//   HierKr       HierarchicalKeyring :270 (no Debug)
//   HierInner    HierarchicalKeyringInner :274 (no Debug)
//   DdbStore     DynamoDbKeyStore key_store/branch_key_store.rs :65 (impl :94-98)
//   DdbStoreInner DynamoDbKeyStoreInner :69 (no Debug)
//   DdbStoreB    DynamoDbKeyStoreBuilder :194 (derive :193)
//   KmsConf      key_store/config.rs: KmsConfiguration :12, KmsKeyArn :119, KmsMrKeyArn :183, Discovery :246, MrDiscovery :275
//   EncRecord    EncryptedRecord key_store/record.rs :20 (derive :19)
//   ErrEnum      Error error/generated.rs :59 (derive :57); Error prim/src/error/generated.rs :39 (derive :37)
//   ErrVariant   error/generated.rs: ValidationError :1186 (impl :1236-1240), InvalidMaterialsError :1288 (:1367-1371),
//                EncryptionContextMismatchError :1410 (:1460-1464), NoMatchingDataKeyError :1509 (:1596-1600),
//                CryptographicError :1640 (:1690-1694), AccessDeniedError :1746 (:1843-1847), ResourceNotFoundError :1897
//                (:1976-1980), ThrottlingError :2031 (:2110-2114), ConflictError :2161 (:2246-2250), ServiceError :2292
//                (:2371-2375), DispatchError :2416 (:2495-2499), InternalError :2538 (:2588-2592); prim/src/error/generated.rs:
//                CryptographicError :709 (:759-763), InternalError :802 (:852-856)
//   ErrData      ErrorData error/generated.rs :160 (method `debug` :246-288), prim/src/error/generated.rs :72 (method :151-187)
//   ErrLevel     Level error/generated.rs :319 with write_level :429-458 and write_chain :461-491; prim/src/error/generated.rs :215,
//                :307
//   SourceText   SourceText error/generated.rs :413 (impl :415-426); prim/src/error/generated.rs :291 (impl :293-304)
//   Dki          DataKeyInfo prim/src/error.rs :378 (derive :376)
//   KeyProviderInfo  KeyProviderInfo prim/src/error.rs :408 (impl :410-421)
//   ErrDetail    prim/src/error.rs: Service :32, Resource :83, KmsKey :125, DynamoDbTable :199, BranchKey :238, Cache :282,
//                KeyringResource :311, CmmResource :338, Collection :462, ConflictReason :476, RetryKind :429; Remote
//                error/generated.rs :151 and prim/src/error/generated.rs :63
//   ErrBuilder   error/generated.rs: the twelve `*ErrorBuilder` structs :2627, :2674, :2746, :2793, :2873, :2920, :2992, :3064,
//                :3136, :3216, :3288, :3360 (derive on the line two above each); prim/src/error/generated.rs: :888, :935
//
//   model item                       shipped
//   -------------------------------  -------------------------------------------------------------------------------
//   Impl::Derived                    `#[derive(Debug)]`
//   Impl::Hand                       an `impl Debug`; for ErrData the method `ErrorData::debug`, called by each variant's
//                                    `Debug` (generated.rs :1596-1600 and the other eleven); for ErrLevel the `Display`
//                                    functions
//   Impl::NoDebug                    no `Debug` impl
//   Rd::Len                          `self.0.len()`, `k.len()`, `m.len()` and `Option` presence in the redacting formatters
//   Rd::Lit                          the fixed text `[REDACTED; 32 bytes]` (branch_key_materials.rs :58, :194-197)
//   Rd::Omit                         a field the formatter does not name, or `finish_non_exhaustive`
//   fmt_pdk, fmt_sigkey, fmt_symkey  algorithm_suite.rs :564-568, :612-616, :696-701
//   fmt_branch_key, _opt             branch_key_materials.rs :55-64 and :191-203
//   fmt_beacon_key, fmt_hmac_keys    beacon_key_materials.rs :202-204 and :206-208
//   fmt_wrapping_key, _raw_aes_builder  raw_aes_keyring.rs :80-92 and :241-249
//   fmt_sig_key_pair                 prim/src/ecdsa.rs :335-345
//   dki_of, dkis_of                  encrypted_data_key.rs :147-151; raw_aes_keyring.rs :517; hierarchical_keyring.rs :784
//   with_keys                        error/generated.rs :1062-1070
//   fmt_dki                          prim/src/error.rs :376 (derive), :410-421 (info)
//   provider_ids_upto                error/generated.rs :330-338
//
// COPIED, RETYPED OR NEW. Nothing is copied from another proof file. Everything in this file is new: the node table,
// the field and read kinds, the ten value-level formatters, `EdkV`, `DkiV`, `ErrV` and the functions of section 6. The model
// types `Seq<u8>` for bytes follow the earlier proofs (A_BYTES of t20, t24) and are not imported.
//
// =============================================================================
// 3. WHAT IS SECRET AND WHAT IS NOT (the inputs A_SECRET_SET, A_CLASS, A_SPEC_READ)
// =============================================================================
//  Secret fields (kind `Sec`, 13: 12 in types with a hand-written `Debug` and `RawAesInner`'s, which has none):
//    PlaintextDataKey, SigningKey, SymmetricSigningKey bytes                     spec: structures.md :232, :246, :276, :328, :370
//    RawAesKeyring / RawAesKeyringInner / RawAesKeyringBuilder `wrapping_key`    spec: raw-aes-keyring.md :75
//    BranchKeyMaterials and builder `branch_key`; BeaconKeyMaterials and builder `beacon_key` and `hmac_keys`
//                                                                               not marked secret by structures.md (no
//                                                                               line after :370 contains the word); labelled
//                                                                               secret here because they are plaintext keys
//    SignatureKeyPair `signing_key` (the DER of the private key)                 prim/src/ecdsa.rs :330-332 doc
//  Foreign: `aws_lc_rs::hkdf::Prk` (H_DEP_PRK).
//  Public kinds, with the reason:
//    PEc     EncryptionContext, RequiredEncryptionContextKeys. structures.md :125 "arbitrary, non-secret" and :133 "Users
//            MUST NOT use the encryption context to store secret data". The `Debug` prints the values. A user who
//            breaks that rule leaks through `Debug` (A_EC_PUBLIC).
//    PHdr    EDK provider id, provider info, ciphertext. They are fields of the message header (message-header.md
//            :221-222, :253-257), which the spec calls authenticated metadata (:10). structures.md :104-112 says the
//            ciphertext is an opaque value from which a key provider can obtain the plaintext data key.
//    PKey    verification keys (algorithm_suite.rs :618), the verification key of `SignatureKeyPair`.
//    PCid    cache identifiers (H_CACHE_ID): hierarchical_keyring.rs :665, :908 call `build_cache_identifier`
//            (cache_entry_identifier.rs :35-66), a SHA-384 of the partition id, the logical key store name, the
//            branch key id and the version.
//    PEnc    `EncryptedRecord.enc`, the KMS ciphertext of the branch key (record.rs :20-23).
//    PTok    KMS grant tokens (A_CLASS_GRANT): branch-key-store.md :92-94 says only that they are a list of tokens.
//    PName, PCount, PMsg   names, ids, ARNs, versions, numbers, durations, algorithm ids; error text (H_MESSAGES).
//  A_SPEC_READ. The spec does not say "provider info is not secret". It says provider info is the keyring's output
//    that "provides necessary information for a keyring to fulfill this decryption contract" (keyring-interface.md
//    :88-96: binary, SHOULD equal the key name), puts it in the EDK structure (structures.md :99-102) and puts the
//    EDK in the message header (message-header.md :221-222). In the spec files read for this (structures.md,
//    keyring-interface.md, raw-aes-keyring.md, branch-key-store.md, message-header.md) the things marked secret are
//    the ones in the first list. This file reads that as "provider info is not secret". If the reading is wrong, E3
//    and the exposure in O1 are the facts to revisit.
//
// =============================================================================
// 4. HYPOTHESES AND EVIDENCE LEVELS
// =============================================================================
//  Evidence levels used in this file:
//    PROVED        machine-checked by Verus in this file, relative to the model and to the hypotheses
//    ASSUMED       taken as a premise or a definition; not proved here (A_*)
//    CODE READING  a claim about shipped code or a dependency that Verus does not see (H_*); checked by a human
//                  reading the source at the lines named
//  No `assume`, `admit`, `external_body`, `external`, `assume_specification` or `#[verifier..]` attribute is
//  written in this file, and there is no uninterpreted spec function. The trusted base is Verus, Z3, the vstd
//  axioms for Seq and Verus's own evaluator. Seven sites use `assert(..) by (compute_only)`, which that evaluator
//  decides instead of Z3: six lemmas (`lemma_no_secret_read` for S1's base case, `lemma_sec_not_derived` for S2,
//  `lemma_delegates_have_debug` for S3, `lemma_foreign_listed` for S4, `lemma_value_model_covers` for S6 and
//  `lemma_sec_count` for S8) and the assert `members_upto(55) == 143` in `theorem_inventory_checksum` (S5). A
//  failing compute check stops Verus before the summary line. The table is data: a wrong entry is a wrong model,
//  found by reading, not by Verus.
//
//  A_SECRET_SET (ASSUMED). The fields of kind `Sec` are the secret ones and no other field holds secret bytes.
//    Section 3 lists them and the reason for each. S8 checks the number of `Sec` fields per node against the list,
//    so a relabel alone is caught; a field that should be `Sec`, labelled otherwise in both places, is not caught
//    (the survivor x06 of the mutation record in the run record).
//  A_CLASS (ASSUMED). A field of a public kind holds nothing secret, for the reason section 3 gives. Not
//    machine-checked.
//  A_CLASS_GRANT (ASSUMED). KMS grant tokens are not secret. The spec is silent (branch-key-store.md :92-94). Three
//    types print them (O4).
//  A_EC_PUBLIC (ASSUMED). Encryption context entries are not secret, because the spec forbids secrets there.
//  A_SPEC_READ (ASSUMED). Provider info is not secret (section 3).
//  A_INFO_PRINT (ASSUMED). The `Debug` of the provider info, text if UTF-8 and hex otherwise (prim/src/error.rs
//    :410-421), is a function of the bytes; the model writes the bytes as a `Raw` token. E3 uses only that the
//    two infos are written as different tokens when they differ. The real printer is not proved injective.
//  A_TOKENS (ASSUMED). Section 5's output is a sequence of tokens. A literal is named by a number; the texts are
//    in the comments. The formatters are modeled from the lines named, not compiled.
//  A_SDK_CLIENT (NOT EXAMINED). `DynamoDbKeyStoreBuilder` derives `Debug` over two AWS SDK clients
//    (branch_key_store.rs :200-201). What an SDK client prints (its config, its credentials provider) was not read
//    beyond one leaf: `aws-credential-types` 1.3.0 `Credentials` prints "** redacted **" for the secret key
//    (credentials_impl.rs :76-82). That is context, not a premise: S1 does not cover these two fields (S4 lists them).
//  A_SOURCE_DISPLAY (ASSUMED). The text of `to_string()` of a source error that is not a library error holds no
//    secret. The code says so for SDK errors (generated.rs :407-412: the `Display` chain "holds neither" a plaintext
//    key nor item attribute values), a claim by the authors that this file did not check. The `Display` text of
//    the other foreign sources of H_SOURCES (`uuid::Error`, `Utf8Error`, the time-format error) was not read.
//  H_MODEL_MATCH (CODE READING). The node fields, the reads and the ten value-level formatters are the ones in the lines of
//    section 2. Checked by reading, for every node; the numbers in `code_field_count` and `members` are a checksum.
//  H_INVENTORY (CODE READING). The 143 real types are the types in mpl/src and prim/src (outside tests) that
//    (a) have a `Debug` impl or derive and (b) hold or can reach a secret, a byte vector, an EDK, an error source or
//    a grant token, plus the types they delegate to, plus the types that hold secrets and have no `Debug`. The scan
//    is `git ls-files` over mpl/src and prim/src, every struct and enum definition parsed for its field types and
//    its derives, and every `impl Debug` found (.agents/tasks/mpl-batch6-proofs/t22-inventory-check.py). It found
//    192 types with a `Debug` impl or derive. 130 are nodes' members and 62 are not (D2). 13 more members are types
//    the scan does not count as having a `Debug` in the code: the five shared handles (their `Debug` is written by
//    a macro), `RawAesKeyringInner`, `HierarchicalKeyring`, `HierarchicalKeyringInner`, `DynamoDbKeyStoreInner`
//    (no `Debug`), and the two `ErrorData` and two `Level` (helpers that the error formatters call). 130 + 13 = 143.
//  H_FAMILY_UNION (CODE READING). The field kinds of each member of a family are among the kinds in the node's
//    list. The list gives each kind that any member has, in a representative order, so its length is not a member's
//    field count: `CmmIn` lists six kinds for members of five fields; `Fluent` lists the handle and the five kinds of
//    input builder that its eight members hold (two fields each); `ErrDetail` lists one kind (a name or id) for
//    13 types that hold only names, ids, ARNs, accounts, regions, codes and fieldless enums; `ErrEnum` and
//    `ErrVariant` list the one thing they hold. Where a member has fewer fields (`OnDecryptOutput` has no EDK
//    list, `GetCacheEntryOutput` has no identifier), the list is larger than the member, so a property that holds
//    for the list holds for the member.
//  H_FIELD_COUNTS (CODE READING). For a node of one real type, `code_field_count` is the number of fields in its
//    struct (a tuple struct counts 1; an enum counts its variants), and the script
//    .agents/tasks/mpl-batch6-proofs/t22-inventory-check.py compares it with the code. Four single-type nodes count
//    something else. `RawAes` and `CacheEntry` count the four values their formatters read from `inner` (each
//    struct has one field, `inner`). `ErrData` counts 11 for 10 struct fields and `ErrLevel` counts 7 for 6,
//    because the model lists the error source (and `Level.collected`) once as a library error and once as a foreign
//    error (generated.rs :274-279, :461-491). For a family, `code_field_count` is the length of the node's list;
//    the script prints the members' counts for reading. So S7 is a checksum on the copy of the table, strong for
//    the single-type nodes and weak for families.
//  H_SECRET_COUNTS (CODE READING). `code_sec_count` is the list of section 3 by node: one for each of the types
//    holding a key (`PlaintextDataKey`, `SigningKey`, `SymmetricSigningKey`, the branch key materials and builder,
//    the raw AES keyring, its inner struct and its builder, `SignatureKeyPair`), two for the beacon key materials
//    and its builder (beacon key and HMAC keys): 13 in all. The list is the author's reading of which fields are
//    key bytes; the counts are not checked against the code by a script.
//  H_STD_DEBUG (CODE READING). `Option`, `Vec`, `BTreeMap`, `BTreeSet`, `Arc`, `Mutex`, `Box` print their contents
//    through the contents' `Debug`. A `Mutex` prints its data or `<locked>`.
//  H_DERIVE (CODE READING). `#[derive(Debug)]` calls `Debug` on every field. `finish_non_exhaustive` writes `..` and
//    no further field.
//  H_MESSAGES (CODE READING). The 101 `format!` and `write!` sites outside tests and comments (79 and 22) in mpl/src
//    and prim/src were read one by one. Each interpolates a length or count (`.len()`), a constant, a name or id
//    (branch key id and version, table name, key namespace, attribute name, `ATTR_*`, keyring and CMM names,
//    operation names), an ARN, a duration or an algorithm, suite or policy identifier through `{:?}`, an
//    encryption context key through `{:?}` (the key, not the value), or a type name (`attribute_type`,
//    branch_key_store.rs :1057-1071). None interpolates a secret-bearing value. The 22 `write!` sites are the
//    formatters themselves: the three redacting `Debug`s, `DigestContext`, `KeyProviderInfo`, the `Display` of
//    `Resource` and `write_level` and `write_chain` of both crates. The list with the reading is in the run record.
//    The doc comment at branch_key_store.rs :1140 says the record errors give "the attribute's name and type,
//    never its value".
//  H_PANIC_MSGS (CODE READING). The 11 `.expect(` calls, 7 `debug_assert!` and 2 `debug_assert_eq!` sites outside
//    tests print constant text, lengths or constants (branch_key_wrap.rs :209-213, :249-256, :261;
//    raw_aes_keyring.rs :130-134; encryption_context.rs :81, :151, :165; kms_ops.rs :70; generated.rs :622;
//    prim/src/error/generated.rs :455). The two `#[expect(` lint attributes (algorithm_suite.rs :112,
//    prim/src/error.rs :287) are not formatters.
//  H_TEST_SERVERS (CODE READING). In `mpl/test-server` and `prim/test-server` (D11, which lists the secret-bearing
//    derives with their lines), the only `{:?}`, `{x:?}`, `format!`, `write!`, `println!`, `eprintln!`, `dbg!`,
//    `tracing`, `panic!` and `.expect(` sites in `src/` are the ones D11 names, plus `.expect("... mutex")` and
//    `.expect("... encoding")` style messages of constant text; none interpolates a wire type or one of its
//    byte fields. The crates have no logging dependency (Cargo.toml). The grep output is saved in
//    .agents/tasks/mpl-batch6-proofs/t22-test-server-grep.txt and repeated in the run record.
//  H_SOURCES (CODE READING). Sources attached by `with_source` and `with_cause` in mpl/src (grep): prim errors,
//    `uuid::Error` (branch_key_wrap.rs :107), `Utf8Error` (encryption_context.rs :233), a time-format error
//    (branch_key_store.rs :1080), AWS SDK errors (error.rs :198, branch_key_store.rs :690, :982, :1028,
//    kms_ops.rs :215), library errors (kms_ops.rs :120, :146, record.rs :182) and the aws-lc-rs errors of prim.
//    `ErrorData::debug` prints a library source through its own `Debug` and any other source through `SourceText`
//    (generated.rs :274-279); `Display` prints it with `{s}` (:487).
//  H_DKI_CALLERS (CODE READING). `DataKeyInfo::from(&EncryptedDataKey)` is called at raw_aes_keyring.rs :517 and
//    hierarchical_keyring.rs :784. The `From` impl itself calls `DataKeyInfo::new` with the id and the info of
//    the EDK (encrypted_data_key.rs :150). Outside that impl, only tests call `DataKeyInfo::new` (error/
//    generated.rs :4173-4181, inside `mod tests` :3424; mpl/tests/test_aws_kms_hierarchical_keyring.rs :1957;
//    prim/tests/test_error.rs :191, :198). `with_encrypted_data_keys` is called at those two sites. The `Error::wrap` and
//    `Error::collect` paths copy a `Vec<DataKeyInfo>` that is already in an error (generated.rs :606, :642).
//    `DataKeyInfo::new` is public, so a caller of the library can put anything in an error it builds.
//  H_BUILDER_CALLERS (CODE READING). No non-test code in mpl/src or prim/src calls `*Error::builder()` (grep
//    `ErrorBuilder`, `::builder()` on the error types): the builders are public API for callers and tests
//    (generated.rs :2612-2615).
//  H_CACHE_ID (CODE READING). All four `identifier(cache_id)` calls (hierarchical_keyring.rs :677, :707, :920, :950)
//    use the value `build_cache_identifier` returned (:665, :908). Other callers of the public cache API may pass any
//    identifier.
//  H_DEP_PRK (CODE READING). `impl Debug for Prk` in aws-lc-rs 1.18.1, 1.18.2 and 1.19.0 (src/hkdf.rs :318-325)
//    writes `algorithm` and `mode`; `PrkMode`'s `Debug` (:268-275) is `finish_non_exhaustive`. prim/Cargo.toml :14
//    asks for `1.18.1`, so any later 1.x release is allowed and is not read. `Prk` is `pub` in prim and is not used
//    by mpl (grep `hkdf_extract`); the esdk/ in this repo calls it (esdk/src/key_derivation.rs :225).
//  H_DEP_ALG (CODE READING). `DigestContext`'s `Debug` writes `self.context.algorithm()`, a `&'static Algorithm`;
//    `Algorithm`'s `Debug` is `derive_debug_via_id!` (aws-lc-rs src/digest.rs :350 in 1.18.1 and 1.18.2, :366 in
//    1.19.0), which prints the `id` field (src/debug.rs :11-19, read in 1.18.1 only).
//  H_SHARED_DEBUG (CODE READING). shared.rs :83-87: `f.debug_struct(stringify!($name)).finish_non_exhaustive()`.
//  H_TABLE_MATCH (CODE READING). See the index. S6 is the machine-checked part.
//
// =============================================================================
// 5. FINDINGS AND OBSERVATIONS
// =============================================================================
//  F0 (no gap). Against the property of this target the code and the model agree: no formatter prints a secret
//    field, and no error payload copies a secret or an EDK ciphertext. No EXPECTED_FAIL obligation exists. None
//    was invented.
//  O1 (what the error exposes; not a finding). See "The question and the answer". The provider info is printed by
//    `Debug` and returned by `encrypted_data_keys()` for every EDK of the message when no EDK was attempted. The
//    threat model's second pass says the same (mpl-threat-model.md TM-MPL-021). It is not secret by A_SPEC_READ;
//    it is attacker-controlled text and can hold an account id.
//  O2 (observation). `EncryptedDataKey` derives `Debug` (encrypted_data_key.rs :12), so `EncryptionMaterials`,
//    `OnDecryptInput`, `DecryptMaterialsInput` and the fluent builders that hold them print the EDK ciphertext,
//    the wrapped data key.
//    `DataKeyInfo` leaves it out. The ciphertext is a message header field (PHdr). A caller who treats it as
//    sensitive gets no redaction there.
//  O3 (observation; the model shows the read, the code does not show a secret). The 14 error builders (section 2) derive
//    `Debug` over `source: Option<ArcError>`, so the source prints through its own `Debug`, not through `SourceText`
//    (W5). The comment at generated.rs :407-412 says an SDK error's `Debug` includes the raw HTTP response, whose
//    body can hold a plaintext key. The builders are public API "for example in tests" (:2612-2615) and no code
//    here builds an error through one (H_BUILDER_CALLERS). So a leak needs a caller that sets an SDK error as the
//    source of a builder and prints the builder. Not recorded as an EXPECTED_FAIL: no secret is shown to reach it,
//    and whether the SDK `Debug` holds one is the authors' comment, not checked here.
//  O4 (observation). `DynamoDbKeyStoreBuilder`, `GetKeyStoreInfoOutput` and its builder derive `Debug` over the KMS
//    grant tokens, so they print them (branch_key_store.rs :199, key_store/shapes.rs :46, :94). The spec does not
//    call grant tokens secret (A_CLASS_GRANT). `DynamoDbKeyStoreBuilder` also prints the two SDK clients
//    (A_SDK_CLIENT, not examined). `DynamoDbKeyStore` itself prints no field (:94-98).
//  O5 (observation). `prim::Prk` derives `Debug` over an `aws_lc_rs` type. That type's `Debug` is safe in the three
//    versions read (H_DEP_PRK); a different release is not read.
//  O6 (observation). The key length is printed (W1): `PlaintextDataKey([REDACTED; 32 bytes])`. The length of a
//    plaintext data key must equal the suite's key length (`check_data_key_length`, algorithm_suite.rs :547-562),
//    so for data keys it follows from the suite id. The signing key, the symmetric signing key and the wrapping key
//    lengths were not related to a public value here.
//  O7 (observation). The cache types do not print their entries: `CmcConfig` reads only counts and durations
//    (W3). `CacheEntry` does print its materials, through the redacting formatters (S1, W4).
//  O8 (relationship, not a gap in T22). The ESDK rule of VR-011 is "no `Clone`, `PartialEq` or `Debug`" (section 6).
//    The MPL secret types are looser: they derive `Clone` and have a redacting `Debug`; they have no `PartialEq` and
//    compare with `ct_eq` (algorithm_suite.rs :541, :607, :691). T22 checks `Debug` only.
//  O9 (observation). `Display` (`{}`) of a `NoMatchingDataKey` error shows the provider ids and not the info
//    (E4); `Debug` (`{:?}`) shows both (E3).
//
// =============================================================================
// 6. RELATIONSHIP TO THE ESDK PROOFS (VR-011) AND OVERLAP
// =============================================================================
//  ESDK VR-011 (Mahnush_Verus, esdk/src/secret.rs, the user's clone at 29c47cd8; esdk/, prim/, verification/ and
//  docs/verus-proofs-report.md are the same trees at 34cf0cc, 7118d038 and 29c47cd8; read-only). It covers four ESDK types:
//  `DataKeyRef` (:85), `MessageKey` (:112), `CommitmentValue` (:147) and `PublicBytes` (:185). The module doc says
//  none derives `Clone`, `PartialEq` or `Debug` (:17), the derives are `Zeroize, ZeroizeOnDrop` only (:111, :146)
//  and the fields are private. The evidence is the compiler and clippy (`esdk/clippy.toml` :4-9 bans the mpl
//  accessors outside `secret.rs`), plus a Verus part for the accessors (report :522-524). The report says the mpl key
//  types and materials are trusted and "Error and `Debug` paths are covered structurally, plus the empirical
//  `esdk/tests/test_error_secrets.rs`" (docs/verus-proofs-report.md :530-535). The report lists the ECDSA signing key
//  as out of scope (:532-533); T22 covers the `Debug` of the prim type that holds it (`SignatureKeyPair`).
//  This file covers 143 MPL types (section 2). No type is covered by both: the VR-011 types are in the esdk crate, the
//  T22 types in mpl and prim. Related, and not the same type:
//    * `DataKeyRef` borrows the bytes of an MPL `PlaintextDataKey` (secret.rs :348-360). VR-011 covers the borrow's
//      lack of `Debug`; T22 covers `PlaintextDataKey`'s own redacting `Debug` (Pdk).
//    * `DataKeyInfo` is defined in prim and re-exported by mpl and by the esdk crate (esdk/src/error.rs :169-172).
//      The ESDK's `from_mpl` copies the list into an ESDK error (esdk/src/error/generated.rs :1073, :1101-1106) and
//      that error's `Debug` prints it (:284-286). T22 covers the prim type and the MPL error; the ESDK copy has
//      its own `ErrorData` that T22 does not model, and no VR covers it.
//    * `esdk/tests/test_error_secrets.rs` (a test, not a proof) checks `Display`, `{:#}` and `{:?}` of ESDK errors
//      from raw AES and hierarchical paths against forbidden byte patterns (:28-47, :132-150). It overlaps with
//      T22 on the question "does error text contain key bytes"; it is empirical and covers some paths, T22 is a
//      model of the formatters and the payload. Neither implies the other.
//  Earlier proofs in this repo. T20 (raw AES provider info) models the provider info bytes the raw AES keyring
//    writes and reads; T22 prints and copies them (E1 to E3) and does not use T20's definitions. T19's model of
//    the hierarchical keyring is not used. T04, T10 and T24 model other codecs. No earlier proof models
//    `Debug` or an error payload (grep `Debug|REDACTED|DataKeyInfo` in verus-proofs/: only comments that leave
//    `Debug` out, c02 :118, c08 :135, t15 :198, t20 :134). T22 duplicates none of them.
//
// =============================================================================
// 7. SECTIONS OF THE CODE BELOW
// =============================================================================
//  The labels `SECTION 1` to `SECTION 7` in the code are separate from the numbered sections of this header. Where
//  this header says "section 2", "section 3" or "section 4" it means a header section; "section 5 of the code" and
//  "section 6 of the code" mean the code labels.
//    1 nodes, field kinds, read kinds and the type table   5 value-level model of the redacting formatters
//    2 what a formatter reads (definitions)                6 the error payload (DataKeyInfo) and its print
//    3 the inventory checksum and field counts             7 witnesses and controls
//    4 theorems about the table (S1 to S7)
// =============================================================================
use vstd::prelude::*;

verus! {

// ============================================================
// SECTION 1: Nodes, field kinds and read kinds (the type table)
// ============================================================

/// One node per formatter shape. Section 2 of the header maps every real type to a node.
/// A node with several real types (a family) stands for all of them; its field list gives each field kind that
/// any member has (H_FAMILY_UNION).
#[derive(PartialEq, Eq)]
pub enum Nd {
    // secret-bearing types of the structures module and of prim
    Pdk,
    SigKey,
    SymKey,
    VerKey,
    BranchMat,
    BranchMatB,
    BeaconMat,
    BeaconMatB,
    RawAes,
    RawAesInner,
    RawAesB,
    SigKeyPair,
    DigestCtx,
    Prk,
    // public-classified structures
    EncCtx,
    ReqKeys,
    Edk,
    // containers of materials
    EncMats,
    DecMats,
    Cached,
    CacheInner,
    CacheEntry,
    CacheEntryB,
    CacheEntryIo,
    CacheIdIo,
    KrEncIo,
    KrDecIo,
    CmmEncOut,
    CmmDecOut,
    CmmIn,
    KsBranchOut,
    KsBeaconOut,
    Fluent,
    SharedHandle,
    CmcConfig,
    Builtin,
    DefaultCmc,
    HierB,
    HierKr,
    HierInner,
    DdbStore,
    DdbStoreInner,
    DdbStoreB,
    KmsConf,
    EncRecord,
    // errors
    ErrEnum,
    ErrVariant,
    ErrData,
    ErrLevel,
    SourceText,
    Dki,
    KeyProviderInfo,
    ErrDetail,
    ErrBuilder,
    // key store info (grant tokens)
    KsInfoOut,
}

/// Which dependency (a type this crate does not define) a field belongs to.
#[derive(PartialEq, Eq)]
pub enum Fgn {
    /// `aws_lc_rs::hkdf::Prk`, printed through its own `Debug` (H_DEP_PRK).
    AwsLcPrk,
    /// `aws_lc_rs::digest::Algorithm`, a `&'static` descriptor (H_DEP_ALG).
    AwsLcAlg,
    /// `aws_sdk_kms::Client` and `aws_sdk_dynamodb::Client` (NOT EXAMINED, A_SDK_CLIENT).
    SdkClient,
    /// The `Display` text of a source error that is not a library error (A_SOURCE_DISPLAY).
    SourceDisplay,
    /// A source error printed through its own `Debug`, not through `SourceText` (O3).
    DynErrorDebug,
}

/// What a field holds, as far as the formatter's reader is concerned. The `P*` kinds are values classified as
/// not secret (A_CLASS); the letter after `P` is the reason.
#[derive(PartialEq, Eq)]
pub enum Fld {
    /// An identifier, a name, an ARN, a version, a table name, a namespace: text that names a thing.
    PName,
    /// A number, a duration, a point in time, an algorithm or policy identifier, a flag.
    PCount,
    /// Encryption context entries and required-key names (spec: arbitrary non-secret strings, structures.md :125).
    PEc,
    /// A public (verification) key.
    PKey,
    /// An encrypted data key's provider id, provider info or ciphertext: fields of the message header.
    PHdr,
    /// A cache identifier: the SHA-384 of public strings (H_CACHE_ID).
    PCid,
    /// The KMS-encrypted branch key held in a key store record.
    PEnc,
    /// A KMS grant token (A_CLASS_GRANT: the spec does not call it secret).
    PTok,
    /// Error message text (H_MESSAGES) and other free text.
    PMsg,
    /// Secret bytes held directly in this field (A_SECRET_SET).
    Sec,
    /// A value of another node. Reading it with `Verbatim` means calling that node's own formatter.
    Ty(Nd),
    /// A value of a dependency's type.
    Foreign(Fgn),
}

/// How a formatter reads a field (hand-written impls only; a derived impl reads every field).
#[derive(PartialEq, Eq)]
pub enum Rd {
    /// The field is not read.
    Omit,
    /// The field is not read; a fixed text is written in its place (for example `[REDACTED; 32 bytes]`).
    Lit,
    /// Only the length, the count or the presence of the field is read.
    Len,
    /// The field's value is formatted: bytes and text as they are, a node through its own formatter.
    Verbatim,
}

#[derive(PartialEq, Eq)]
pub enum Impl {
    /// No `Debug` impl: `{:?}` does not compile for this type.
    NoDebug,
    /// `#[derive(Debug)]`: every field is read `Verbatim`.
    Derived,
    /// A hand-written formatter: an `impl Debug`, the method `ErrorData::debug` that the error variants' `Debug`
    /// calls, or for `ErrLevel` the `Display` functions `write_level` and `write_chain`. `hand_reads` says what each
    /// field gets.
    Hand,
}

pub open spec fn impl_of(n: Nd) -> Impl {
    match n {
        Nd::Pdk => Impl::Hand,
        Nd::SigKey => Impl::Hand,
        Nd::SymKey => Impl::Hand,
        Nd::VerKey => Impl::Derived,
        Nd::BranchMat => Impl::Hand,
        Nd::BranchMatB => Impl::Hand,
        Nd::BeaconMat => Impl::Hand,
        Nd::BeaconMatB => Impl::Hand,
        Nd::RawAes => Impl::Hand,
        Nd::RawAesInner => Impl::NoDebug,
        Nd::RawAesB => Impl::Hand,
        Nd::SigKeyPair => Impl::Hand,
        Nd::DigestCtx => Impl::Hand,
        Nd::Prk => Impl::Derived,
        Nd::EncCtx => Impl::Hand,
        Nd::ReqKeys => Impl::Hand,
        Nd::Edk => Impl::Derived,
        Nd::EncMats => Impl::Derived,
        Nd::DecMats => Impl::Derived,
        Nd::Cached => Impl::Derived,
        Nd::CacheInner => Impl::Derived,
        Nd::CacheEntry => Impl::Hand,
        Nd::CacheEntryB => Impl::Derived,
        Nd::CacheEntryIo => Impl::Derived,
        Nd::CacheIdIo => Impl::Derived,
        Nd::KrEncIo => Impl::Derived,
        Nd::KrDecIo => Impl::Derived,
        Nd::CmmEncOut => Impl::Derived,
        Nd::CmmDecOut => Impl::Derived,
        Nd::CmmIn => Impl::Derived,
        Nd::KsBranchOut => Impl::Derived,
        Nd::KsBeaconOut => Impl::Derived,
        Nd::Fluent => Impl::Derived,
        Nd::SharedHandle => Impl::Hand,
        Nd::CmcConfig => Impl::Hand,
        Nd::Builtin => Impl::Derived,
        Nd::DefaultCmc => Impl::Derived,
        Nd::HierB => Impl::Hand,
        Nd::HierKr => Impl::NoDebug,
        Nd::HierInner => Impl::NoDebug,
        Nd::DdbStore => Impl::Hand,
        Nd::DdbStoreInner => Impl::NoDebug,
        Nd::DdbStoreB => Impl::Derived,
        Nd::KmsConf => Impl::Derived,
        Nd::EncRecord => Impl::Derived,
        Nd::ErrEnum => Impl::Derived,
        Nd::ErrVariant => Impl::Hand,
        Nd::ErrData => Impl::Hand,
        Nd::ErrLevel => Impl::Hand,
        Nd::SourceText => Impl::Hand,
        Nd::Dki => Impl::Derived,
        Nd::KeyProviderInfo => Impl::Hand,
        Nd::ErrDetail => Impl::Derived,
        Nd::ErrBuilder => Impl::Derived,
        Nd::KsInfoOut => Impl::Derived,
    }
}

/// The fields of each node, in declaration order (the union over a family's members).
pub open spec fn fields(n: Nd) -> Seq<Fld> {
    match n {
        // algorithm_suite.rs :506, :572, :656: `struct X(Vec<u8>)`
        Nd::Pdk => seq![Fld::Sec],
        Nd::SigKey => seq![Fld::Sec],
        Nd::SymKey => seq![Fld::Sec],
        // algorithm_suite.rs :620
        Nd::VerKey => seq![Fld::PKey],
        // branch_key_materials.rs :16-21 and :68-73: branch_key, branch_key_id, branch_key_version, encryption_context
        Nd::BranchMat => seq![Fld::Sec, Fld::PName, Fld::PName, Fld::Ty(Nd::EncCtx)],
        Nd::BranchMatB => seq![Fld::Sec, Fld::PName, Fld::PName, Fld::Ty(Nd::EncCtx)],
        // beacon_key_materials.rs :18-23 and :70-75: beacon_key_id, encryption_context, beacon_key, hmac_keys
        Nd::BeaconMat => seq![Fld::PName, Fld::Ty(Nd::EncCtx), Fld::Sec, Fld::Sec],
        Nd::BeaconMatB => seq![Fld::PName, Fld::Ty(Nd::EncCtx), Fld::Sec, Fld::Sec],
        // raw_aes_keyring.rs :80-92 reads key_namespace, key_name, wrapping_key, wrapping_alg of `inner`
        Nd::RawAes => seq![Fld::PName, Fld::PName, Fld::Sec, Fld::PCount],
        // raw_aes_keyring.rs :63-70: name, key_namespace, key_name, wrapping_key, wrapping_alg
        Nd::RawAesInner => seq![Fld::PName, Fld::PName, Fld::PName, Fld::Sec, Fld::PCount],
        // raw_aes_keyring.rs :226-231: key_namespace, key_name, wrapping_key, wrapping_alg
        Nd::RawAesB => seq![Fld::PName, Fld::PName, Fld::Sec, Fld::PCount],
        // prim/src/ecdsa.rs :326-333: verification_key, signing_key
        Nd::SigKeyPair => seq![Fld::PKey, Fld::Sec],
        // prim/src/ecdsa.rs :22-24: context (hash state); the formatter reads context.algorithm()
        Nd::DigestCtx => seq![Fld::Foreign(Fgn::AwsLcAlg)],
        // prim/src/hkdf.rs :10-12
        Nd::Prk => seq![Fld::Foreign(Fgn::AwsLcPrk)],
        // encryption_context.rs :16 (BTreeMap<String, String>); required_encryption_context_keys.rs :26
        Nd::EncCtx => seq![Fld::PEc],
        Nd::ReqKeys => seq![Fld::PEc],
        // encrypted_data_key.rs :14-26, :57-61: key_provider_id, key_provider_info, ciphertext
        Nd::Edk => seq![Fld::PHdr, Fld::PHdr, Fld::PHdr],
        // encryption_materials.rs :21-29 and :160-168
        Nd::EncMats => seq![
            Fld::PCount,
            Fld::Ty(Nd::Edk),
            Fld::Ty(Nd::EncCtx),
            Fld::Ty(Nd::ReqKeys),
            Fld::Ty(Nd::Pdk),
            Fld::Ty(Nd::SigKey),
            Fld::Ty(Nd::SymKey),
        ],
        // decryption_materials.rs :20-27 and :129-136
        Nd::DecMats => seq![
            Fld::PCount,
            Fld::Ty(Nd::EncCtx),
            Fld::Ty(Nd::ReqKeys),
            Fld::Ty(Nd::Pdk),
            Fld::Ty(Nd::VerKey),
            Fld::Ty(Nd::SymKey),
        ],
        // cmc/entry.rs :24-33
        Nd::Cached => seq![
            Fld::Ty(Nd::EncMats),
            Fld::Ty(Nd::DecMats),
            Fld::Ty(Nd::BranchMat),
            Fld::Ty(Nd::BeaconMat),
        ],
        // cmc/entry.rs :141-146: materials, creation_time, expiry_time, usage_metadata
        Nd::CacheInner => seq![Fld::Ty(Nd::Cached), Fld::PCount, Fld::PCount, Fld::PCount],
        // cmc/entry.rs :148-157 reads inner.materials, creation_time, expiry_time and usage_metadata()
        Nd::CacheEntry => seq![Fld::Ty(Nd::Cached), Fld::PCount, Fld::PCount, Fld::PCount],
        // cmc/entry.rs :226-231
        Nd::CacheEntryB => seq![Fld::Ty(Nd::Cached), Fld::PCount, Fld::PCount, Fld::PCount],
        // cmc/operation.rs :14-17, :47-50, :205-207, :231-233: identifier, entry
        Nd::CacheEntryIo => seq![Fld::PCid, Fld::Ty(Nd::CacheEntry)],
        // cmc/operation.rs :138-140, :164-166, :269-271, :295-297, :364-367, :391-394: identifier, bytes_used
        Nd::CacheIdIo => seq![Fld::PCid, Fld::PCount],
        // keyring/types.rs :13-15, :39-41, :81-83, :107-109
        Nd::KrEncIo => seq![Fld::Ty(Nd::EncMats)],
        // keyring/types.rs :149-152, :188-191, :261-263, :287-289
        Nd::KrDecIo => seq![Fld::Ty(Nd::DecMats), Fld::Ty(Nd::Edk)],
        // cmm/types.rs :221-223, :247-249 and :501-503, :527-529
        Nd::CmmEncOut => seq![Fld::Ty(Nd::EncMats)],
        Nd::CmmDecOut => seq![Fld::Ty(Nd::DecMats)],
        // cmm/types.rs :18-24, :73-79, :295-301, :344-350
        Nd::CmmIn => seq![
            Fld::Ty(Nd::EncCtx),
            Fld::PCount,
            Fld::PCount,
            Fld::Ty(Nd::ReqKeys),
            Fld::PCount,
            Fld::Ty(Nd::Edk),
        ],
        // key_store/shapes.rs :650-652, :676-678, :817-819, :843-845 and :953-955, :979-981
        Nd::KsBranchOut => seq![Fld::Ty(Nd::BranchMat)],
        Nd::KsBeaconOut => seq![Fld::Ty(Nd::BeaconMat)],
        // keyring/fluent_builders.rs :36-39, :91-94; cmc/fluent_builders.rs :51-54, :116-119, :163-166, :210-213;
        // cmm/fluent_builders.rs :39-42, :180-183: handle, inner (the member's input builder)
        Nd::Fluent => seq![
            Fld::Ty(Nd::SharedHandle),
            Fld::Ty(Nd::KrEncIo),
            Fld::Ty(Nd::KrDecIo),
            Fld::Ty(Nd::CacheEntryIo),
            Fld::Ty(Nd::CacheIdIo),
            Fld::Ty(Nd::CmmIn),
        ],
        // shared.rs :66: `struct X(Arc<dyn Trait>)`; the formatter reads nothing of it
        Nd::SharedHandle => seq![Fld::PName],
        // cmc/local.rs :37-39 and :187-191; cmc/storm_tracking.rs :77-79 and :407-416.
        // entry_capacity, entry_pruning_tail_size, grace_period, grace_interval, fan_out, in_flight_ttl, sleep,
        // and the stored entries behind `inner` (or the builder's clock)
        Nd::CmcConfig => seq![
            Fld::PCount,
            Fld::PCount,
            Fld::PCount,
            Fld::PCount,
            Fld::PCount,
            Fld::PCount,
            Fld::PCount,
            Fld::Ty(Nd::CacheEntry),
        ],
        // shared.rs :109-110 `Builtin<T>(T)`, instantiated at StormTrackingCmc (cmc/default.rs :26-28)
        Nd::Builtin => seq![Fld::Ty(Nd::CmcConfig)],
        // cmc/default.rs :26-28 (inner) and :46-48 (entry_capacity)
        Nd::DefaultCmc => seq![Fld::Ty(Nd::Builtin), Fld::PCount],
        // hierarchical_keyring.rs :361-368: key_store, ttl, branch_key_id, branch_key_id_supplier, cache, partition_id
        Nd::HierB => seq![
            Fld::Ty(Nd::SharedHandle),
            Fld::PCount,
            Fld::PName,
            Fld::Ty(Nd::SharedHandle),
            Fld::Ty(Nd::SharedHandle),
            Fld::PName,
        ],
        Nd::HierKr => seq![Fld::Ty(Nd::HierInner)],
        // hierarchical_keyring.rs :274-297: key_store, ttl, branch_key_id, supplier, partition_id_bytes,
        // logical_key_store_name, cache
        Nd::HierInner => seq![
            Fld::Ty(Nd::SharedHandle),
            Fld::PCount,
            Fld::PName,
            Fld::Ty(Nd::SharedHandle),
            Fld::PName,
            Fld::PName,
            Fld::Ty(Nd::SharedHandle),
        ],
        // branch_key_store.rs :65-67
        Nd::DdbStore => seq![Fld::Ty(Nd::DdbStoreInner)],
        // branch_key_store.rs :69-80: table name, logical name, kms_configuration, grant_tokens, kms_client,
        // ddb_client, key_store_id
        Nd::DdbStoreInner => seq![
            Fld::PName,
            Fld::PName,
            Fld::Ty(Nd::KmsConf),
            Fld::PTok,
            Fld::Foreign(Fgn::SdkClient),
            Fld::Foreign(Fgn::SdkClient),
            Fld::PName,
        ],
        // branch_key_store.rs :194-202: ddb_table_name, logical_key_store_name, kms_configuration, id,
        // grant_tokens, kms_client, ddb_client
        Nd::DdbStoreB => seq![
            Fld::PName,
            Fld::PName,
            Fld::Ty(Nd::KmsConf),
            Fld::PName,
            Fld::PTok,
            Fld::Foreign(Fgn::SdkClient),
            Fld::Foreign(Fgn::SdkClient),
        ],
        // key_store/config.rs :12, :119, :183, :246, :275 (ARNs, a region)
        Nd::KmsConf => seq![Fld::PName],
        // key_store/record.rs :20-23: attributes (ids, versions, ARNs, times and prefixed encryption context
        // entries), enc
        Nd::EncRecord => seq![Fld::PName, Fld::PEnc],
        // error/generated.rs :57-72: `enum Error` over the variant structs
        Nd::ErrEnum => seq![Fld::Ty(Nd::ErrVariant)],
        // each variant struct: `data: Box<ErrorData>`
        Nd::ErrVariant => seq![Fld::Ty(Nd::ErrData)],
        // error/generated.rs :160-171 (mpl) and :72-80 (prim): message, retry, remote, reason, data_keys, meta,
        // source, collection, collected, backtrace. `source` is listed twice, once as a library error and once
        // as a foreign error (the code prints it as one or the other, :274-279): 11 model fields, 10 in the struct
        Nd::ErrData => seq![
            Fld::PMsg,
            Fld::PCount,
            Fld::Ty(Nd::ErrDetail),
            Fld::Ty(Nd::ErrDetail),
            Fld::Ty(Nd::Dki),
            Fld::PMsg,
            Fld::Ty(Nd::ErrEnum),
            Fld::Foreign(Fgn::SourceDisplay),
            Fld::Ty(Nd::ErrDetail),
            Fld::Ty(Nd::ErrEnum),
            Fld::PMsg,
        ],
        // error/generated.rs :319-327: name, message, details, data_keys (provider IDs), tried, collected.
        // `collected` and the source chain are listed as a library error's level and as a foreign error's
        // `Display` (:461-491): 7 model fields, 6 in the struct
        Nd::ErrLevel => seq![
            Fld::PName,
            Fld::PMsg,
            Fld::PName,
            Fld::PName,
            Fld::PName,
            Fld::Ty(Nd::ErrLevel),
            Fld::Foreign(Fgn::SourceDisplay),
        ],
        // error/generated.rs :413 `struct SourceText<'a>(&dyn Error)`
        Nd::SourceText => seq![Fld::Foreign(Fgn::SourceDisplay)],
        // prim/src/error.rs :378-381: key_provider_id, key_provider_info
        Nd::Dki => seq![Fld::PHdr, Fld::Ty(Nd::KeyProviderInfo)],
        // prim/src/error.rs :408: `struct KeyProviderInfo(Vec<u8>)`
        Nd::KeyProviderInfo => seq![Fld::PHdr],
        // prim/src/error.rs: Service, Resource and its structs, Collection, ConflictReason, RetryKind; Remote
        Nd::ErrDetail => seq![Fld::PName],
        // error/generated.rs :2793-2799 (NoMatchingDataKeyErrorBuilder, the largest): message, source, retry, remote,
        // data_keys
        Nd::ErrBuilder => seq![
            Fld::PMsg,
            Fld::Foreign(Fgn::DynErrorDebug),
            Fld::PCount,
            Fld::Ty(Nd::ErrDetail),
            Fld::Ty(Nd::Dki),
        ],
        // key_store/shapes.rs :42-48 and :90-96: key_store_id, key_store_name, logical_key_store_name,
        // grant_tokens, kms_configuration
        Nd::KsInfoOut => seq![Fld::PName, Fld::PName, Fld::PName, Fld::PTok, Fld::Ty(Nd::KmsConf)],
    }
}

/// What a hand-written formatter does with each field, in the order of `fields`. Empty for the other impls.
pub open spec fn hand_reads(n: Nd) -> Seq<Rd> {
    match n {
        // :564-568, :612-616, :696-701: `write!(f, "..([REDACTED; {} bytes])", self.0.len())`
        Nd::Pdk => seq![Rd::Len],
        Nd::SigKey => seq![Rd::Len],
        Nd::SymKey => seq![Rd::Len],
        // branch_key_materials.rs :55-64 and :191-203: branch_key is the text "[REDACTED; 32 bytes]"
        // (the builder shows it only when the Option is Some)
        Nd::BranchMat => seq![Rd::Lit, Rd::Verbatim, Rd::Verbatim, Rd::Verbatim],
        Nd::BranchMatB => seq![Rd::Lit, Rd::Verbatim, Rd::Verbatim, Rd::Verbatim],
        // beacon_key_materials.rs :57-66 and :191-200: redact_key (:202-204) and redact_keys (:206-208)
        Nd::BeaconMat => seq![Rd::Verbatim, Rd::Verbatim, Rd::Len, Rd::Len],
        Nd::BeaconMatB => seq![Rd::Verbatim, Rd::Verbatim, Rd::Len, Rd::Len],
        // raw_aes_keyring.rs :80-92: wrapping_key as `format_args!("[REDACTED; {} bytes]", len)`
        Nd::RawAes => seq![Rd::Verbatim, Rd::Verbatim, Rd::Len, Rd::Verbatim],
        // raw_aes_keyring.rs :241-249: no wrapping_key field; `finish_non_exhaustive`
        Nd::RawAesB => seq![Rd::Verbatim, Rd::Verbatim, Rd::Omit, Rd::Verbatim],
        // prim/src/ecdsa.rs :335-345: verification_key as it is, signing_key as `[REDACTED; {} bytes]`
        Nd::SigKeyPair => seq![Rd::Verbatim, Rd::Len],
        // prim/src/ecdsa.rs :26-30: `write!(f, "DigestContext {:?}", self.context.algorithm())`
        Nd::DigestCtx => seq![Rd::Verbatim],
        // encryption_context.rs :18-22; required_encryption_context_keys.rs :28-33
        Nd::EncCtx => seq![Rd::Verbatim],
        Nd::ReqKeys => seq![Rd::Verbatim],
        // cmc/entry.rs :148-157
        Nd::CacheEntry => seq![Rd::Verbatim, Rd::Verbatim, Rd::Verbatim, Rd::Verbatim],
        // shared.rs :83-87: `f.debug_struct(stringify!($name)).finish_non_exhaustive()`
        Nd::SharedHandle => seq![Rd::Omit],
        // cmc/local.rs :41-51, :193-200; cmc/storm_tracking.rs :81-93, :418-430: the entries and the clock
        // are not read
        Nd::CmcConfig => seq![
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Omit,
        ],
        // hierarchical_keyring.rs :370-378: ttl, branch_key_id, partition_id
        Nd::HierB => seq![Rd::Omit, Rd::Verbatim, Rd::Verbatim, Rd::Omit, Rd::Omit, Rd::Verbatim],
        // branch_key_store.rs :94-98: no field is read
        Nd::DdbStore => seq![Rd::Omit],
        // error/generated.rs :1596-1600 and the other eleven; prim :759-763, :852-856
        Nd::ErrVariant => seq![Rd::Verbatim],
        // error/generated.rs :246-288: meta and backtrace are not read
        Nd::ErrData => seq![
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Omit,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Omit,
        ],
        // error/generated.rs :429-458 (write_level), :461-491 (write_chain)
        Nd::ErrLevel => seq![
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
            Rd::Verbatim,
        ],
        // error/generated.rs :415-424: `self.0.to_string()` and the `source()` chain's `to_string()`
        Nd::SourceText => seq![Rd::Verbatim],
        // prim/src/error.rs :410-421: text if UTF-8, else hex
        Nd::KeyProviderInfo => seq![Rd::Verbatim],
        _ => seq![],
    }
}

/// How node `n` reads its field `i`: every field for a derived impl, `hand_reads` for a hand-written one,
/// none for a type without `Debug`.
pub open spec fn rd(n: Nd, i: int) -> Rd {
    match impl_of(n) {
        Impl::Derived => Rd::Verbatim,
        Impl::NoDebug => Rd::Omit,
        Impl::Hand => hand_reads(n)[i],
    }
}

// ============================================================
// SECTION 2: What a formatter reads
// ============================================================

/// Does one of the first `k` fields in `fs` hold secret bytes and get formatted as they are? `r(i)` is how
/// field `i` is read. Generic in the field list and the read function so that section 7 can run it on
/// fields that are not in the table (controls).
pub open spec fn secret_read_in(fs: Seq<Fld>, r: spec_fn(int) -> Rd, k: nat) -> bool
    decreases k,
{
    if k == 0 {
        false
    } else {
        secret_read_in(fs, r, (k - 1) as nat) || (fs[(k - 1) as int] == Fld::Sec && r((k - 1) as int)
            == Rd::Verbatim)
    }
}

/// The fields of `n`, read as `r` says (section 7 runs it on made-up reads as a control).
pub open spec fn reads_secret_under(n: Nd, r: spec_fn(int) -> Rd) -> bool {
    secret_read_in(fields(n), r, fields(n).len())
}

/// `n`'s formatter reads a secret field verbatim.
pub open spec fn reads_secret(n: Nd) -> bool {
    reads_secret_under(n, |i: int| rd(n, i))
}

/// Does `n`'s formatter, in its first `k` fields, call the formatter of node `m`?
pub open spec fn delegates_to(n: Nd, m: Nd, k: nat) -> bool
    decreases k,
{
    if k == 0 {
        false
    } else {
        delegates_to(n, m, (k - 1) as nat) || (fields(n)[(k - 1) as int] == Fld::Ty(m) && rd(n, (k - 1) as int)
            == Rd::Verbatim)
    }
}

pub open spec fn delegates(n: Nd, m: Nd) -> bool {
    delegates_to(n, m, fields(n).len())
}

/// Within `depth` delegation steps from `n` (any depth, including the cycles of the error type), is there a
/// node for which `direct` holds? A delegation step is a field read `Verbatim` that is another node.
pub open spec fn leaks_within_under(n: Nd, depth: nat, direct: spec_fn(Nd) -> bool) -> bool
    decreases depth,
{
    direct(n) || (depth > 0 && exists|m: Nd|
        #![trigger delegates(n, m)]
        delegates(n, m) && leaks_within_under(m, (depth - 1) as nat, direct))
}

/// Within `depth` delegation steps from `n`, is there a node whose formatter reads a secret field verbatim?
pub open spec fn leaks_within(n: Nd, depth: nat) -> bool {
    leaks_within_under(n, depth, |m: Nd| reads_secret(m))
}

/// Does `n` have a field that holds secret bytes?
pub open spec fn has_sec_upto(n: Nd, k: nat) -> bool
    decreases k,
{
    if k == 0 {
        false
    } else {
        has_sec_upto(n, (k - 1) as nat) || fields(n)[(k - 1) as int] == Fld::Sec
    }
}

pub open spec fn has_sec(n: Nd) -> bool {
    has_sec_upto(n, fields(n).len())
}

/// Among the first `k` fields in `fs`, every one that is a node and is read `Verbatim` has a `Debug` impl
/// (rustc requires it of a derive, and of a hand-written `{:?}` of the field).
pub open spec fn delegates_have_debug_in(fs: Seq<Fld>, r: spec_fn(int) -> Rd, k: nat) -> bool
    decreases k,
{
    if k == 0 {
        true
    } else {
        delegates_have_debug_in(fs, r, (k - 1) as nat) && (match fs[(k - 1) as int] {
            Fld::Ty(m) => r((k - 1) as int) == Rd::Verbatim ==> impl_of(m) != Impl::NoDebug,
            _ => true,
        })
    }
}

pub open spec fn delegates_have_debug_under(n: Nd, r: spec_fn(int) -> Rd) -> bool {
    delegates_have_debug_in(fields(n), r, fields(n).len())
}

pub open spec fn delegates_have_debug(n: Nd) -> bool {
    delegates_have_debug_under(n, |i: int| rd(n, i))
}

/// The foreign reads that are allowed: (node, dependency) pairs. Each carries a hypothesis or an
/// observation in the header (section 4 and 5).
pub open spec fn listed_foreign(n: Nd, g: Fgn) -> bool {
    match (n, g) {
        (Nd::Prk, Fgn::AwsLcPrk) => true,
        (Nd::DigestCtx, Fgn::AwsLcAlg) => true,
        (Nd::DdbStoreB, Fgn::SdkClient) => true,
        (Nd::DdbStoreInner, Fgn::SdkClient) => true,
        (Nd::ErrData, Fgn::SourceDisplay) => true,
        (Nd::ErrLevel, Fgn::SourceDisplay) => true,
        (Nd::SourceText, Fgn::SourceDisplay) => true,
        (Nd::ErrBuilder, Fgn::DynErrorDebug) => true,
        _ => false,
    }
}

/// Every foreign field among the first `k` fields in `fs` (the fields of `n`) that is read is listed.
pub open spec fn foreign_listed_in(n: Nd, fs: Seq<Fld>, r: spec_fn(int) -> Rd, k: nat) -> bool
    decreases k,
{
    if k == 0 {
        true
    } else {
        foreign_listed_in(n, fs, r, (k - 1) as nat) && (match fs[(k - 1) as int] {
            Fld::Foreign(g) => r((k - 1) as int) == Rd::Verbatim ==> listed_foreign(n, g),
            _ => true,
        })
    }
}

pub open spec fn foreign_listed_under(n: Nd, r: spec_fn(int) -> Rd) -> bool {
    foreign_listed_in(n, fields(n), r, fields(n).len())
}

pub open spec fn foreign_listed(n: Nd) -> bool {
    foreign_listed_under(n, |i: int| rd(n, i))
}

/// The secret fields whose reads section 5 models by a value-level formatter: (node, field index).
pub open spec fn value_modeled(n: Nd, i: int) -> bool {
    match n {
        Nd::Pdk => i == 0,
        Nd::SigKey => i == 0,
        Nd::SymKey => i == 0,
        Nd::BranchMat => i == 0,
        Nd::BranchMatB => i == 0,
        Nd::BeaconMat => i == 2 || i == 3,
        Nd::BeaconMatB => i == 2 || i == 3,
        Nd::RawAes => i == 2,
        Nd::RawAesB => i == 2,
        Nd::SigKeyPair => i == 1,
        _ => false,
    }
}

/// Among the first `k` fields of `n`, every secret field that a formatter reads in any way (length, count,
/// presence or a fixed text) has a value-level model in section 5.
pub open spec fn value_model_covers_upto(n: Nd, k: nat) -> bool
    decreases k,
{
    if k == 0 {
        true
    } else {
        value_model_covers_upto(n, (k - 1) as nat) && (fields(n)[(k - 1) as int] == Fld::Sec && rd(n, (k - 1) as int)
            != Rd::Omit ==> value_modeled(n, (k - 1) as int))
    }
}

pub open spec fn value_model_covers(n: Nd) -> bool {
    value_model_covers_upto(n, fields(n).len())
}

/// The number of fields of each node: for a node of one real type, the number in its struct (checked against
/// the code by .agents/tasks/mpl-batch6-proofs/t22-inventory-check.py); for a family, the length of its list.
/// A checksum on `fields` against a dropped or added field (H_FIELD_COUNTS). `RawAes` and `CacheEntry` count the
/// values their formatter reads from `inner`; `ErrData` and `ErrLevel` list the error source twice.
pub open spec fn code_field_count(n: Nd) -> nat {
    match n {
        Nd::Pdk => 1,
        Nd::SigKey => 1,
        Nd::SymKey => 1,
        Nd::VerKey => 1,
        Nd::BranchMat => 4,
        Nd::BranchMatB => 4,
        Nd::BeaconMat => 4,
        Nd::BeaconMatB => 4,
        Nd::RawAes => 4,
        Nd::RawAesInner => 5,
        Nd::RawAesB => 4,
        Nd::SigKeyPair => 2,
        Nd::DigestCtx => 1,
        Nd::Prk => 1,
        Nd::EncCtx => 1,
        Nd::ReqKeys => 1,
        Nd::Edk => 3,
        Nd::EncMats => 7,
        Nd::DecMats => 6,
        Nd::Cached => 4,
        Nd::CacheInner => 4,
        Nd::CacheEntry => 4,
        Nd::CacheEntryB => 4,
        Nd::CacheEntryIo => 2,
        Nd::CacheIdIo => 2,
        Nd::KrEncIo => 1,
        Nd::KrDecIo => 2,
        Nd::CmmEncOut => 1,
        Nd::CmmDecOut => 1,
        Nd::CmmIn => 6,
        Nd::KsBranchOut => 1,
        Nd::KsBeaconOut => 1,
        Nd::Fluent => 6,
        Nd::SharedHandle => 1,
        Nd::CmcConfig => 8,
        Nd::Builtin => 1,
        Nd::DefaultCmc => 2,
        Nd::HierB => 6,
        Nd::HierKr => 1,
        Nd::HierInner => 7,
        Nd::DdbStore => 1,
        Nd::DdbStoreInner => 7,
        Nd::DdbStoreB => 7,
        Nd::KmsConf => 1,
        Nd::EncRecord => 2,
        Nd::ErrEnum => 1,
        Nd::ErrVariant => 1,
        Nd::ErrData => 11,
        Nd::ErrLevel => 7,
        Nd::SourceText => 1,
        Nd::Dki => 2,
        Nd::KeyProviderInfo => 1,
        Nd::ErrDetail => 1,
        Nd::ErrBuilder => 5,
        Nd::KsInfoOut => 5,
    }
}

/// The number of fields of `n` that hold secret bytes among its first `k` fields.
pub open spec fn sec_count_upto(n: Nd, k: nat) -> nat
    decreases k,
{
    if k == 0 {
        0
    } else {
        sec_count_upto(n, (k - 1) as nat) + (if fields(n)[(k - 1) as int] == Fld::Sec {
            1nat
        } else {
            0nat
        })
    }
}

pub open spec fn sec_count(n: Nd) -> nat {
    sec_count_upto(n, fields(n).len())
}

/// The number of secret fields of each node, as section 3 of the header lists them: 13 in all. A checksum on the
/// labelling: relabeling a secret field needs a second edit here (H_SECRET_COUNTS).
pub open spec fn code_sec_count(n: Nd) -> nat {
    match n {
        Nd::Pdk => 1,
        Nd::SigKey => 1,
        Nd::SymKey => 1,
        Nd::BranchMat => 1,
        Nd::BranchMatB => 1,
        Nd::BeaconMat => 2,
        Nd::BeaconMatB => 2,
        Nd::RawAes => 1,
        Nd::RawAesInner => 1,
        Nd::RawAesB => 1,
        Nd::SigKeyPair => 1,
        _ => 0,
    }
}

/// The table is well formed: a hand-written node has one read per field, the other nodes have none.
pub open spec fn well_formed(n: Nd) -> bool {
    match impl_of(n) {
        Impl::Hand => hand_reads(n).len() == fields(n).len(),
        _ => hand_reads(n).len() == 0,
    }
}

// ============================================================
// SECTION 3: The inventory checksum (a copy-list check, not a completeness proof)
// ============================================================

/// The number of nodes.
pub open spec fn n_nodes() -> nat {
    55
}

/// The number of real types the nodes stand for (H_INVENTORY).
pub open spec fn n_real_types() -> nat {
    143
}

pub open spec fn node_at(i: usize) -> Nd {
    match i {
        0 => Nd::Pdk,
        1 => Nd::SigKey,
        2 => Nd::SymKey,
        3 => Nd::VerKey,
        4 => Nd::BranchMat,
        5 => Nd::BranchMatB,
        6 => Nd::BeaconMat,
        7 => Nd::BeaconMatB,
        8 => Nd::RawAes,
        9 => Nd::RawAesInner,
        10 => Nd::RawAesB,
        11 => Nd::SigKeyPair,
        12 => Nd::DigestCtx,
        13 => Nd::Prk,
        14 => Nd::EncCtx,
        15 => Nd::ReqKeys,
        16 => Nd::Edk,
        17 => Nd::EncMats,
        18 => Nd::DecMats,
        19 => Nd::Cached,
        20 => Nd::CacheInner,
        21 => Nd::CacheEntry,
        22 => Nd::CacheEntryB,
        23 => Nd::CacheEntryIo,
        24 => Nd::CacheIdIo,
        25 => Nd::KrEncIo,
        26 => Nd::KrDecIo,
        27 => Nd::CmmEncOut,
        28 => Nd::CmmDecOut,
        29 => Nd::CmmIn,
        30 => Nd::KsBranchOut,
        31 => Nd::KsBeaconOut,
        32 => Nd::Fluent,
        33 => Nd::SharedHandle,
        34 => Nd::CmcConfig,
        35 => Nd::Builtin,
        36 => Nd::DefaultCmc,
        37 => Nd::HierB,
        38 => Nd::HierKr,
        39 => Nd::HierInner,
        40 => Nd::DdbStore,
        41 => Nd::DdbStoreInner,
        42 => Nd::DdbStoreB,
        43 => Nd::KmsConf,
        44 => Nd::EncRecord,
        45 => Nd::ErrEnum,
        46 => Nd::ErrVariant,
        47 => Nd::ErrData,
        48 => Nd::ErrLevel,
        49 => Nd::SourceText,
        50 => Nd::Dki,
        51 => Nd::KeyProviderInfo,
        52 => Nd::ErrDetail,
        53 => Nd::ErrBuilder,
        54 => Nd::KsInfoOut,
        _ => Nd::Pdk,
    }
}

pub open spec fn idx(n: Nd) -> usize {
    match n {
        Nd::Pdk => 0,
        Nd::SigKey => 1,
        Nd::SymKey => 2,
        Nd::VerKey => 3,
        Nd::BranchMat => 4,
        Nd::BranchMatB => 5,
        Nd::BeaconMat => 6,
        Nd::BeaconMatB => 7,
        Nd::RawAes => 8,
        Nd::RawAesInner => 9,
        Nd::RawAesB => 10,
        Nd::SigKeyPair => 11,
        Nd::DigestCtx => 12,
        Nd::Prk => 13,
        Nd::EncCtx => 14,
        Nd::ReqKeys => 15,
        Nd::Edk => 16,
        Nd::EncMats => 17,
        Nd::DecMats => 18,
        Nd::Cached => 19,
        Nd::CacheInner => 20,
        Nd::CacheEntry => 21,
        Nd::CacheEntryB => 22,
        Nd::CacheEntryIo => 23,
        Nd::CacheIdIo => 24,
        Nd::KrEncIo => 25,
        Nd::KrDecIo => 26,
        Nd::CmmEncOut => 27,
        Nd::CmmDecOut => 28,
        Nd::CmmIn => 29,
        Nd::KsBranchOut => 30,
        Nd::KsBeaconOut => 31,
        Nd::Fluent => 32,
        Nd::SharedHandle => 33,
        Nd::CmcConfig => 34,
        Nd::Builtin => 35,
        Nd::DefaultCmc => 36,
        Nd::HierB => 37,
        Nd::HierKr => 38,
        Nd::HierInner => 39,
        Nd::DdbStore => 40,
        Nd::DdbStoreInner => 41,
        Nd::DdbStoreB => 42,
        Nd::KmsConf => 43,
        Nd::EncRecord => 44,
        Nd::ErrEnum => 45,
        Nd::ErrVariant => 46,
        Nd::ErrData => 47,
        Nd::ErrLevel => 48,
        Nd::SourceText => 49,
        Nd::Dki => 50,
        Nd::KeyProviderInfo => 51,
        Nd::ErrDetail => 52,
        Nd::ErrBuilder => 53,
        Nd::KsInfoOut => 54,
    }
}

/// How many real types the node stands for (section 2 of the header lists them).
pub open spec fn members(n: Nd) -> nat {
    match n {
        Nd::Edk => 2,
        Nd::EncMats => 2,
        Nd::DecMats => 2,
        Nd::CacheEntryIo => 4,
        Nd::CacheIdIo => 6,
        Nd::KrEncIo => 4,
        Nd::KrDecIo => 4,
        Nd::CmmEncOut => 2,
        Nd::CmmDecOut => 2,
        Nd::CmmIn => 4,
        Nd::KsBranchOut => 4,
        Nd::KsBeaconOut => 2,
        Nd::Fluent => 8,
        Nd::SharedHandle => 5,
        Nd::CmcConfig => 4,
        Nd::DefaultCmc => 2,
        Nd::KmsConf => 5,
        Nd::ErrEnum => 2,
        Nd::ErrVariant => 14,
        Nd::ErrData => 2,
        Nd::ErrLevel => 2,
        Nd::SourceText => 2,
        Nd::ErrDetail => 13,
        Nd::ErrBuilder => 14,
        Nd::KsInfoOut => 2,
        _ => 1,
    }
}

/// The sum of `members` over the first `k` nodes of the inventory.
pub open spec fn members_upto(k: nat) -> nat
    decreases k,
{
    if k == 0 {
        0
    } else {
        members_upto((k - 1) as nat) + members(node_at((k - 1) as usize))
    }
}

// ============================================================
// SECTION 4: Theorems about the table (structural)
// ============================================================

/// The checks of the table, one node at a time. A wrong table entry makes exactly the lemma it breaks fail.
proof fn lemma_no_secret_read(n: Nd)
    ensures
        !reads_secret(n),
{
    match n {
        Nd::Pdk => {
            assert(!reads_secret(Nd::Pdk)) by (compute_only);
        },
        Nd::SigKey => {
            assert(!reads_secret(Nd::SigKey)) by (compute_only);
        },
        Nd::SymKey => {
            assert(!reads_secret(Nd::SymKey)) by (compute_only);
        },
        Nd::VerKey => {
            assert(!reads_secret(Nd::VerKey)) by (compute_only);
        },
        Nd::BranchMat => {
            assert(!reads_secret(Nd::BranchMat)) by (compute_only);
        },
        Nd::BranchMatB => {
            assert(!reads_secret(Nd::BranchMatB)) by (compute_only);
        },
        Nd::BeaconMat => {
            assert(!reads_secret(Nd::BeaconMat)) by (compute_only);
        },
        Nd::BeaconMatB => {
            assert(!reads_secret(Nd::BeaconMatB)) by (compute_only);
        },
        Nd::RawAes => {
            assert(!reads_secret(Nd::RawAes)) by (compute_only);
        },
        Nd::RawAesInner => {
            assert(!reads_secret(Nd::RawAesInner)) by (compute_only);
        },
        Nd::RawAesB => {
            assert(!reads_secret(Nd::RawAesB)) by (compute_only);
        },
        Nd::SigKeyPair => {
            assert(!reads_secret(Nd::SigKeyPair)) by (compute_only);
        },
        Nd::DigestCtx => {
            assert(!reads_secret(Nd::DigestCtx)) by (compute_only);
        },
        Nd::Prk => {
            assert(!reads_secret(Nd::Prk)) by (compute_only);
        },
        Nd::EncCtx => {
            assert(!reads_secret(Nd::EncCtx)) by (compute_only);
        },
        Nd::ReqKeys => {
            assert(!reads_secret(Nd::ReqKeys)) by (compute_only);
        },
        Nd::Edk => {
            assert(!reads_secret(Nd::Edk)) by (compute_only);
        },
        Nd::EncMats => {
            assert(!reads_secret(Nd::EncMats)) by (compute_only);
        },
        Nd::DecMats => {
            assert(!reads_secret(Nd::DecMats)) by (compute_only);
        },
        Nd::Cached => {
            assert(!reads_secret(Nd::Cached)) by (compute_only);
        },
        Nd::CacheInner => {
            assert(!reads_secret(Nd::CacheInner)) by (compute_only);
        },
        Nd::CacheEntry => {
            assert(!reads_secret(Nd::CacheEntry)) by (compute_only);
        },
        Nd::CacheEntryB => {
            assert(!reads_secret(Nd::CacheEntryB)) by (compute_only);
        },
        Nd::CacheEntryIo => {
            assert(!reads_secret(Nd::CacheEntryIo)) by (compute_only);
        },
        Nd::CacheIdIo => {
            assert(!reads_secret(Nd::CacheIdIo)) by (compute_only);
        },
        Nd::KrEncIo => {
            assert(!reads_secret(Nd::KrEncIo)) by (compute_only);
        },
        Nd::KrDecIo => {
            assert(!reads_secret(Nd::KrDecIo)) by (compute_only);
        },
        Nd::CmmEncOut => {
            assert(!reads_secret(Nd::CmmEncOut)) by (compute_only);
        },
        Nd::CmmDecOut => {
            assert(!reads_secret(Nd::CmmDecOut)) by (compute_only);
        },
        Nd::CmmIn => {
            assert(!reads_secret(Nd::CmmIn)) by (compute_only);
        },
        Nd::KsBranchOut => {
            assert(!reads_secret(Nd::KsBranchOut)) by (compute_only);
        },
        Nd::KsBeaconOut => {
            assert(!reads_secret(Nd::KsBeaconOut)) by (compute_only);
        },
        Nd::Fluent => {
            assert(!reads_secret(Nd::Fluent)) by (compute_only);
        },
        Nd::SharedHandle => {
            assert(!reads_secret(Nd::SharedHandle)) by (compute_only);
        },
        Nd::CmcConfig => {
            assert(!reads_secret(Nd::CmcConfig)) by (compute_only);
        },
        Nd::Builtin => {
            assert(!reads_secret(Nd::Builtin)) by (compute_only);
        },
        Nd::DefaultCmc => {
            assert(!reads_secret(Nd::DefaultCmc)) by (compute_only);
        },
        Nd::HierB => {
            assert(!reads_secret(Nd::HierB)) by (compute_only);
        },
        Nd::HierKr => {
            assert(!reads_secret(Nd::HierKr)) by (compute_only);
        },
        Nd::HierInner => {
            assert(!reads_secret(Nd::HierInner)) by (compute_only);
        },
        Nd::DdbStore => {
            assert(!reads_secret(Nd::DdbStore)) by (compute_only);
        },
        Nd::DdbStoreInner => {
            assert(!reads_secret(Nd::DdbStoreInner)) by (compute_only);
        },
        Nd::DdbStoreB => {
            assert(!reads_secret(Nd::DdbStoreB)) by (compute_only);
        },
        Nd::KmsConf => {
            assert(!reads_secret(Nd::KmsConf)) by (compute_only);
        },
        Nd::EncRecord => {
            assert(!reads_secret(Nd::EncRecord)) by (compute_only);
        },
        Nd::ErrEnum => {
            assert(!reads_secret(Nd::ErrEnum)) by (compute_only);
        },
        Nd::ErrVariant => {
            assert(!reads_secret(Nd::ErrVariant)) by (compute_only);
        },
        Nd::ErrData => {
            assert(!reads_secret(Nd::ErrData)) by (compute_only);
        },
        Nd::ErrLevel => {
            assert(!reads_secret(Nd::ErrLevel)) by (compute_only);
        },
        Nd::SourceText => {
            assert(!reads_secret(Nd::SourceText)) by (compute_only);
        },
        Nd::Dki => {
            assert(!reads_secret(Nd::Dki)) by (compute_only);
        },
        Nd::KeyProviderInfo => {
            assert(!reads_secret(Nd::KeyProviderInfo)) by (compute_only);
        },
        Nd::ErrDetail => {
            assert(!reads_secret(Nd::ErrDetail)) by (compute_only);
        },
        Nd::ErrBuilder => {
            assert(!reads_secret(Nd::ErrBuilder)) by (compute_only);
        },
        Nd::KsInfoOut => {
            assert(!reads_secret(Nd::KsInfoOut)) by (compute_only);
        },
    }
}

proof fn lemma_well_formed(n: Nd)
    ensures
        well_formed(n),
{

    match n {
        Nd::Pdk => {},
        Nd::SigKey => {},
        Nd::SymKey => {},
        Nd::VerKey => {},
        Nd::BranchMat => {},
        Nd::BranchMatB => {},
        Nd::BeaconMat => {},
        Nd::BeaconMatB => {},
        Nd::RawAes => {},
        Nd::RawAesInner => {},
        Nd::RawAesB => {},
        Nd::SigKeyPair => {},
        Nd::DigestCtx => {},
        Nd::Prk => {},
        Nd::EncCtx => {},
        Nd::ReqKeys => {},
        Nd::Edk => {},
        Nd::EncMats => {},
        Nd::DecMats => {},
        Nd::Cached => {},
        Nd::CacheInner => {},
        Nd::CacheEntry => {},
        Nd::CacheEntryB => {},
        Nd::CacheEntryIo => {},
        Nd::CacheIdIo => {},
        Nd::KrEncIo => {},
        Nd::KrDecIo => {},
        Nd::CmmEncOut => {},
        Nd::CmmDecOut => {},
        Nd::CmmIn => {},
        Nd::KsBranchOut => {},
        Nd::KsBeaconOut => {},
        Nd::Fluent => {},
        Nd::SharedHandle => {},
        Nd::CmcConfig => {},
        Nd::Builtin => {},
        Nd::DefaultCmc => {},
        Nd::HierB => {},
        Nd::HierKr => {},
        Nd::HierInner => {},
        Nd::DdbStore => {},
        Nd::DdbStoreInner => {},
        Nd::DdbStoreB => {},
        Nd::KmsConf => {},
        Nd::EncRecord => {},
        Nd::ErrEnum => {},
        Nd::ErrVariant => {},
        Nd::ErrData => {},
        Nd::ErrLevel => {},
        Nd::SourceText => {},
        Nd::Dki => {},
        Nd::KeyProviderInfo => {},
        Nd::ErrDetail => {},
        Nd::ErrBuilder => {},
        Nd::KsInfoOut => {},
    }
}

proof fn lemma_delegates_have_debug(n: Nd)
    ensures
        delegates_have_debug(n),
{
    match n {
        Nd::Pdk => {
            assert(delegates_have_debug(Nd::Pdk)) by (compute_only);
        },
        Nd::SigKey => {
            assert(delegates_have_debug(Nd::SigKey)) by (compute_only);
        },
        Nd::SymKey => {
            assert(delegates_have_debug(Nd::SymKey)) by (compute_only);
        },
        Nd::VerKey => {
            assert(delegates_have_debug(Nd::VerKey)) by (compute_only);
        },
        Nd::BranchMat => {
            assert(delegates_have_debug(Nd::BranchMat)) by (compute_only);
        },
        Nd::BranchMatB => {
            assert(delegates_have_debug(Nd::BranchMatB)) by (compute_only);
        },
        Nd::BeaconMat => {
            assert(delegates_have_debug(Nd::BeaconMat)) by (compute_only);
        },
        Nd::BeaconMatB => {
            assert(delegates_have_debug(Nd::BeaconMatB)) by (compute_only);
        },
        Nd::RawAes => {
            assert(delegates_have_debug(Nd::RawAes)) by (compute_only);
        },
        Nd::RawAesInner => {
            assert(delegates_have_debug(Nd::RawAesInner)) by (compute_only);
        },
        Nd::RawAesB => {
            assert(delegates_have_debug(Nd::RawAesB)) by (compute_only);
        },
        Nd::SigKeyPair => {
            assert(delegates_have_debug(Nd::SigKeyPair)) by (compute_only);
        },
        Nd::DigestCtx => {
            assert(delegates_have_debug(Nd::DigestCtx)) by (compute_only);
        },
        Nd::Prk => {
            assert(delegates_have_debug(Nd::Prk)) by (compute_only);
        },
        Nd::EncCtx => {
            assert(delegates_have_debug(Nd::EncCtx)) by (compute_only);
        },
        Nd::ReqKeys => {
            assert(delegates_have_debug(Nd::ReqKeys)) by (compute_only);
        },
        Nd::Edk => {
            assert(delegates_have_debug(Nd::Edk)) by (compute_only);
        },
        Nd::EncMats => {
            assert(delegates_have_debug(Nd::EncMats)) by (compute_only);
        },
        Nd::DecMats => {
            assert(delegates_have_debug(Nd::DecMats)) by (compute_only);
        },
        Nd::Cached => {
            assert(delegates_have_debug(Nd::Cached)) by (compute_only);
        },
        Nd::CacheInner => {
            assert(delegates_have_debug(Nd::CacheInner)) by (compute_only);
        },
        Nd::CacheEntry => {
            assert(delegates_have_debug(Nd::CacheEntry)) by (compute_only);
        },
        Nd::CacheEntryB => {
            assert(delegates_have_debug(Nd::CacheEntryB)) by (compute_only);
        },
        Nd::CacheEntryIo => {
            assert(delegates_have_debug(Nd::CacheEntryIo)) by (compute_only);
        },
        Nd::CacheIdIo => {
            assert(delegates_have_debug(Nd::CacheIdIo)) by (compute_only);
        },
        Nd::KrEncIo => {
            assert(delegates_have_debug(Nd::KrEncIo)) by (compute_only);
        },
        Nd::KrDecIo => {
            assert(delegates_have_debug(Nd::KrDecIo)) by (compute_only);
        },
        Nd::CmmEncOut => {
            assert(delegates_have_debug(Nd::CmmEncOut)) by (compute_only);
        },
        Nd::CmmDecOut => {
            assert(delegates_have_debug(Nd::CmmDecOut)) by (compute_only);
        },
        Nd::CmmIn => {
            assert(delegates_have_debug(Nd::CmmIn)) by (compute_only);
        },
        Nd::KsBranchOut => {
            assert(delegates_have_debug(Nd::KsBranchOut)) by (compute_only);
        },
        Nd::KsBeaconOut => {
            assert(delegates_have_debug(Nd::KsBeaconOut)) by (compute_only);
        },
        Nd::Fluent => {
            assert(delegates_have_debug(Nd::Fluent)) by (compute_only);
        },
        Nd::SharedHandle => {
            assert(delegates_have_debug(Nd::SharedHandle)) by (compute_only);
        },
        Nd::CmcConfig => {
            assert(delegates_have_debug(Nd::CmcConfig)) by (compute_only);
        },
        Nd::Builtin => {
            assert(delegates_have_debug(Nd::Builtin)) by (compute_only);
        },
        Nd::DefaultCmc => {
            assert(delegates_have_debug(Nd::DefaultCmc)) by (compute_only);
        },
        Nd::HierB => {
            assert(delegates_have_debug(Nd::HierB)) by (compute_only);
        },
        Nd::HierKr => {
            assert(delegates_have_debug(Nd::HierKr)) by (compute_only);
        },
        Nd::HierInner => {
            assert(delegates_have_debug(Nd::HierInner)) by (compute_only);
        },
        Nd::DdbStore => {
            assert(delegates_have_debug(Nd::DdbStore)) by (compute_only);
        },
        Nd::DdbStoreInner => {
            assert(delegates_have_debug(Nd::DdbStoreInner)) by (compute_only);
        },
        Nd::DdbStoreB => {
            assert(delegates_have_debug(Nd::DdbStoreB)) by (compute_only);
        },
        Nd::KmsConf => {
            assert(delegates_have_debug(Nd::KmsConf)) by (compute_only);
        },
        Nd::EncRecord => {
            assert(delegates_have_debug(Nd::EncRecord)) by (compute_only);
        },
        Nd::ErrEnum => {
            assert(delegates_have_debug(Nd::ErrEnum)) by (compute_only);
        },
        Nd::ErrVariant => {
            assert(delegates_have_debug(Nd::ErrVariant)) by (compute_only);
        },
        Nd::ErrData => {
            assert(delegates_have_debug(Nd::ErrData)) by (compute_only);
        },
        Nd::ErrLevel => {
            assert(delegates_have_debug(Nd::ErrLevel)) by (compute_only);
        },
        Nd::SourceText => {
            assert(delegates_have_debug(Nd::SourceText)) by (compute_only);
        },
        Nd::Dki => {
            assert(delegates_have_debug(Nd::Dki)) by (compute_only);
        },
        Nd::KeyProviderInfo => {
            assert(delegates_have_debug(Nd::KeyProviderInfo)) by (compute_only);
        },
        Nd::ErrDetail => {
            assert(delegates_have_debug(Nd::ErrDetail)) by (compute_only);
        },
        Nd::ErrBuilder => {
            assert(delegates_have_debug(Nd::ErrBuilder)) by (compute_only);
        },
        Nd::KsInfoOut => {
            assert(delegates_have_debug(Nd::KsInfoOut)) by (compute_only);
        },
    }
}

proof fn lemma_foreign_listed(n: Nd)
    ensures
        foreign_listed(n),
{
    match n {
        Nd::Pdk => {
            assert(foreign_listed(Nd::Pdk)) by (compute_only);
        },
        Nd::SigKey => {
            assert(foreign_listed(Nd::SigKey)) by (compute_only);
        },
        Nd::SymKey => {
            assert(foreign_listed(Nd::SymKey)) by (compute_only);
        },
        Nd::VerKey => {
            assert(foreign_listed(Nd::VerKey)) by (compute_only);
        },
        Nd::BranchMat => {
            assert(foreign_listed(Nd::BranchMat)) by (compute_only);
        },
        Nd::BranchMatB => {
            assert(foreign_listed(Nd::BranchMatB)) by (compute_only);
        },
        Nd::BeaconMat => {
            assert(foreign_listed(Nd::BeaconMat)) by (compute_only);
        },
        Nd::BeaconMatB => {
            assert(foreign_listed(Nd::BeaconMatB)) by (compute_only);
        },
        Nd::RawAes => {
            assert(foreign_listed(Nd::RawAes)) by (compute_only);
        },
        Nd::RawAesInner => {
            assert(foreign_listed(Nd::RawAesInner)) by (compute_only);
        },
        Nd::RawAesB => {
            assert(foreign_listed(Nd::RawAesB)) by (compute_only);
        },
        Nd::SigKeyPair => {
            assert(foreign_listed(Nd::SigKeyPair)) by (compute_only);
        },
        Nd::DigestCtx => {
            assert(foreign_listed(Nd::DigestCtx)) by (compute_only);
        },
        Nd::Prk => {
            assert(foreign_listed(Nd::Prk)) by (compute_only);
        },
        Nd::EncCtx => {
            assert(foreign_listed(Nd::EncCtx)) by (compute_only);
        },
        Nd::ReqKeys => {
            assert(foreign_listed(Nd::ReqKeys)) by (compute_only);
        },
        Nd::Edk => {
            assert(foreign_listed(Nd::Edk)) by (compute_only);
        },
        Nd::EncMats => {
            assert(foreign_listed(Nd::EncMats)) by (compute_only);
        },
        Nd::DecMats => {
            assert(foreign_listed(Nd::DecMats)) by (compute_only);
        },
        Nd::Cached => {
            assert(foreign_listed(Nd::Cached)) by (compute_only);
        },
        Nd::CacheInner => {
            assert(foreign_listed(Nd::CacheInner)) by (compute_only);
        },
        Nd::CacheEntry => {
            assert(foreign_listed(Nd::CacheEntry)) by (compute_only);
        },
        Nd::CacheEntryB => {
            assert(foreign_listed(Nd::CacheEntryB)) by (compute_only);
        },
        Nd::CacheEntryIo => {
            assert(foreign_listed(Nd::CacheEntryIo)) by (compute_only);
        },
        Nd::CacheIdIo => {
            assert(foreign_listed(Nd::CacheIdIo)) by (compute_only);
        },
        Nd::KrEncIo => {
            assert(foreign_listed(Nd::KrEncIo)) by (compute_only);
        },
        Nd::KrDecIo => {
            assert(foreign_listed(Nd::KrDecIo)) by (compute_only);
        },
        Nd::CmmEncOut => {
            assert(foreign_listed(Nd::CmmEncOut)) by (compute_only);
        },
        Nd::CmmDecOut => {
            assert(foreign_listed(Nd::CmmDecOut)) by (compute_only);
        },
        Nd::CmmIn => {
            assert(foreign_listed(Nd::CmmIn)) by (compute_only);
        },
        Nd::KsBranchOut => {
            assert(foreign_listed(Nd::KsBranchOut)) by (compute_only);
        },
        Nd::KsBeaconOut => {
            assert(foreign_listed(Nd::KsBeaconOut)) by (compute_only);
        },
        Nd::Fluent => {
            assert(foreign_listed(Nd::Fluent)) by (compute_only);
        },
        Nd::SharedHandle => {
            assert(foreign_listed(Nd::SharedHandle)) by (compute_only);
        },
        Nd::CmcConfig => {
            assert(foreign_listed(Nd::CmcConfig)) by (compute_only);
        },
        Nd::Builtin => {
            assert(foreign_listed(Nd::Builtin)) by (compute_only);
        },
        Nd::DefaultCmc => {
            assert(foreign_listed(Nd::DefaultCmc)) by (compute_only);
        },
        Nd::HierB => {
            assert(foreign_listed(Nd::HierB)) by (compute_only);
        },
        Nd::HierKr => {
            assert(foreign_listed(Nd::HierKr)) by (compute_only);
        },
        Nd::HierInner => {
            assert(foreign_listed(Nd::HierInner)) by (compute_only);
        },
        Nd::DdbStore => {
            assert(foreign_listed(Nd::DdbStore)) by (compute_only);
        },
        Nd::DdbStoreInner => {
            assert(foreign_listed(Nd::DdbStoreInner)) by (compute_only);
        },
        Nd::DdbStoreB => {
            assert(foreign_listed(Nd::DdbStoreB)) by (compute_only);
        },
        Nd::KmsConf => {
            assert(foreign_listed(Nd::KmsConf)) by (compute_only);
        },
        Nd::EncRecord => {
            assert(foreign_listed(Nd::EncRecord)) by (compute_only);
        },
        Nd::ErrEnum => {
            assert(foreign_listed(Nd::ErrEnum)) by (compute_only);
        },
        Nd::ErrVariant => {
            assert(foreign_listed(Nd::ErrVariant)) by (compute_only);
        },
        Nd::ErrData => {
            assert(foreign_listed(Nd::ErrData)) by (compute_only);
        },
        Nd::ErrLevel => {
            assert(foreign_listed(Nd::ErrLevel)) by (compute_only);
        },
        Nd::SourceText => {
            assert(foreign_listed(Nd::SourceText)) by (compute_only);
        },
        Nd::Dki => {
            assert(foreign_listed(Nd::Dki)) by (compute_only);
        },
        Nd::KeyProviderInfo => {
            assert(foreign_listed(Nd::KeyProviderInfo)) by (compute_only);
        },
        Nd::ErrDetail => {
            assert(foreign_listed(Nd::ErrDetail)) by (compute_only);
        },
        Nd::ErrBuilder => {
            assert(foreign_listed(Nd::ErrBuilder)) by (compute_only);
        },
        Nd::KsInfoOut => {
            assert(foreign_listed(Nd::KsInfoOut)) by (compute_only);
        },
    }
}

proof fn lemma_sec_not_derived(n: Nd)
    ensures
        has_sec(n) ==> impl_of(n) != Impl::Derived,
{
    match n {
        Nd::Pdk => {
            assert(has_sec(Nd::Pdk) ==> impl_of(Nd::Pdk) != Impl::Derived) by (compute_only);
        },
        Nd::SigKey => {
            assert(has_sec(Nd::SigKey) ==> impl_of(Nd::SigKey) != Impl::Derived) by (compute_only);
        },
        Nd::SymKey => {
            assert(has_sec(Nd::SymKey) ==> impl_of(Nd::SymKey) != Impl::Derived) by (compute_only);
        },
        Nd::VerKey => {
            assert(has_sec(Nd::VerKey) ==> impl_of(Nd::VerKey) != Impl::Derived) by (compute_only);
        },
        Nd::BranchMat => {
            assert(has_sec(Nd::BranchMat) ==> impl_of(Nd::BranchMat) != Impl::Derived) by (compute_only);
        },
        Nd::BranchMatB => {
            assert(has_sec(Nd::BranchMatB) ==> impl_of(Nd::BranchMatB) != Impl::Derived) by (compute_only);
        },
        Nd::BeaconMat => {
            assert(has_sec(Nd::BeaconMat) ==> impl_of(Nd::BeaconMat) != Impl::Derived) by (compute_only);
        },
        Nd::BeaconMatB => {
            assert(has_sec(Nd::BeaconMatB) ==> impl_of(Nd::BeaconMatB) != Impl::Derived) by (compute_only);
        },
        Nd::RawAes => {
            assert(has_sec(Nd::RawAes) ==> impl_of(Nd::RawAes) != Impl::Derived) by (compute_only);
        },
        Nd::RawAesInner => {
            assert(has_sec(Nd::RawAesInner) ==> impl_of(Nd::RawAesInner) != Impl::Derived) by (compute_only);
        },
        Nd::RawAesB => {
            assert(has_sec(Nd::RawAesB) ==> impl_of(Nd::RawAesB) != Impl::Derived) by (compute_only);
        },
        Nd::SigKeyPair => {
            assert(has_sec(Nd::SigKeyPair) ==> impl_of(Nd::SigKeyPair) != Impl::Derived) by (compute_only);
        },
        Nd::DigestCtx => {
            assert(has_sec(Nd::DigestCtx) ==> impl_of(Nd::DigestCtx) != Impl::Derived) by (compute_only);
        },
        Nd::Prk => {
            assert(has_sec(Nd::Prk) ==> impl_of(Nd::Prk) != Impl::Derived) by (compute_only);
        },
        Nd::EncCtx => {
            assert(has_sec(Nd::EncCtx) ==> impl_of(Nd::EncCtx) != Impl::Derived) by (compute_only);
        },
        Nd::ReqKeys => {
            assert(has_sec(Nd::ReqKeys) ==> impl_of(Nd::ReqKeys) != Impl::Derived) by (compute_only);
        },
        Nd::Edk => {
            assert(has_sec(Nd::Edk) ==> impl_of(Nd::Edk) != Impl::Derived) by (compute_only);
        },
        Nd::EncMats => {
            assert(has_sec(Nd::EncMats) ==> impl_of(Nd::EncMats) != Impl::Derived) by (compute_only);
        },
        Nd::DecMats => {
            assert(has_sec(Nd::DecMats) ==> impl_of(Nd::DecMats) != Impl::Derived) by (compute_only);
        },
        Nd::Cached => {
            assert(has_sec(Nd::Cached) ==> impl_of(Nd::Cached) != Impl::Derived) by (compute_only);
        },
        Nd::CacheInner => {
            assert(has_sec(Nd::CacheInner) ==> impl_of(Nd::CacheInner) != Impl::Derived) by (compute_only);
        },
        Nd::CacheEntry => {
            assert(has_sec(Nd::CacheEntry) ==> impl_of(Nd::CacheEntry) != Impl::Derived) by (compute_only);
        },
        Nd::CacheEntryB => {
            assert(has_sec(Nd::CacheEntryB) ==> impl_of(Nd::CacheEntryB) != Impl::Derived) by (compute_only);
        },
        Nd::CacheEntryIo => {
            assert(has_sec(Nd::CacheEntryIo) ==> impl_of(Nd::CacheEntryIo) != Impl::Derived) by (compute_only);
        },
        Nd::CacheIdIo => {
            assert(has_sec(Nd::CacheIdIo) ==> impl_of(Nd::CacheIdIo) != Impl::Derived) by (compute_only);
        },
        Nd::KrEncIo => {
            assert(has_sec(Nd::KrEncIo) ==> impl_of(Nd::KrEncIo) != Impl::Derived) by (compute_only);
        },
        Nd::KrDecIo => {
            assert(has_sec(Nd::KrDecIo) ==> impl_of(Nd::KrDecIo) != Impl::Derived) by (compute_only);
        },
        Nd::CmmEncOut => {
            assert(has_sec(Nd::CmmEncOut) ==> impl_of(Nd::CmmEncOut) != Impl::Derived) by (compute_only);
        },
        Nd::CmmDecOut => {
            assert(has_sec(Nd::CmmDecOut) ==> impl_of(Nd::CmmDecOut) != Impl::Derived) by (compute_only);
        },
        Nd::CmmIn => {
            assert(has_sec(Nd::CmmIn) ==> impl_of(Nd::CmmIn) != Impl::Derived) by (compute_only);
        },
        Nd::KsBranchOut => {
            assert(has_sec(Nd::KsBranchOut) ==> impl_of(Nd::KsBranchOut) != Impl::Derived) by (compute_only);
        },
        Nd::KsBeaconOut => {
            assert(has_sec(Nd::KsBeaconOut) ==> impl_of(Nd::KsBeaconOut) != Impl::Derived) by (compute_only);
        },
        Nd::Fluent => {
            assert(has_sec(Nd::Fluent) ==> impl_of(Nd::Fluent) != Impl::Derived) by (compute_only);
        },
        Nd::SharedHandle => {
            assert(has_sec(Nd::SharedHandle) ==> impl_of(Nd::SharedHandle) != Impl::Derived) by (compute_only);
        },
        Nd::CmcConfig => {
            assert(has_sec(Nd::CmcConfig) ==> impl_of(Nd::CmcConfig) != Impl::Derived) by (compute_only);
        },
        Nd::Builtin => {
            assert(has_sec(Nd::Builtin) ==> impl_of(Nd::Builtin) != Impl::Derived) by (compute_only);
        },
        Nd::DefaultCmc => {
            assert(has_sec(Nd::DefaultCmc) ==> impl_of(Nd::DefaultCmc) != Impl::Derived) by (compute_only);
        },
        Nd::HierB => {
            assert(has_sec(Nd::HierB) ==> impl_of(Nd::HierB) != Impl::Derived) by (compute_only);
        },
        Nd::HierKr => {
            assert(has_sec(Nd::HierKr) ==> impl_of(Nd::HierKr) != Impl::Derived) by (compute_only);
        },
        Nd::HierInner => {
            assert(has_sec(Nd::HierInner) ==> impl_of(Nd::HierInner) != Impl::Derived) by (compute_only);
        },
        Nd::DdbStore => {
            assert(has_sec(Nd::DdbStore) ==> impl_of(Nd::DdbStore) != Impl::Derived) by (compute_only);
        },
        Nd::DdbStoreInner => {
            assert(has_sec(Nd::DdbStoreInner) ==> impl_of(Nd::DdbStoreInner) != Impl::Derived) by (compute_only);
        },
        Nd::DdbStoreB => {
            assert(has_sec(Nd::DdbStoreB) ==> impl_of(Nd::DdbStoreB) != Impl::Derived) by (compute_only);
        },
        Nd::KmsConf => {
            assert(has_sec(Nd::KmsConf) ==> impl_of(Nd::KmsConf) != Impl::Derived) by (compute_only);
        },
        Nd::EncRecord => {
            assert(has_sec(Nd::EncRecord) ==> impl_of(Nd::EncRecord) != Impl::Derived) by (compute_only);
        },
        Nd::ErrEnum => {
            assert(has_sec(Nd::ErrEnum) ==> impl_of(Nd::ErrEnum) != Impl::Derived) by (compute_only);
        },
        Nd::ErrVariant => {
            assert(has_sec(Nd::ErrVariant) ==> impl_of(Nd::ErrVariant) != Impl::Derived) by (compute_only);
        },
        Nd::ErrData => {
            assert(has_sec(Nd::ErrData) ==> impl_of(Nd::ErrData) != Impl::Derived) by (compute_only);
        },
        Nd::ErrLevel => {
            assert(has_sec(Nd::ErrLevel) ==> impl_of(Nd::ErrLevel) != Impl::Derived) by (compute_only);
        },
        Nd::SourceText => {
            assert(has_sec(Nd::SourceText) ==> impl_of(Nd::SourceText) != Impl::Derived) by (compute_only);
        },
        Nd::Dki => {
            assert(has_sec(Nd::Dki) ==> impl_of(Nd::Dki) != Impl::Derived) by (compute_only);
        },
        Nd::KeyProviderInfo => {
            assert(has_sec(Nd::KeyProviderInfo) ==> impl_of(Nd::KeyProviderInfo) != Impl::Derived) by (compute_only);
        },
        Nd::ErrDetail => {
            assert(has_sec(Nd::ErrDetail) ==> impl_of(Nd::ErrDetail) != Impl::Derived) by (compute_only);
        },
        Nd::ErrBuilder => {
            assert(has_sec(Nd::ErrBuilder) ==> impl_of(Nd::ErrBuilder) != Impl::Derived) by (compute_only);
        },
        Nd::KsInfoOut => {
            assert(has_sec(Nd::KsInfoOut) ==> impl_of(Nd::KsInfoOut) != Impl::Derived) by (compute_only);
        },
    }
}


proof fn lemma_value_model_covers(n: Nd)
    ensures
        value_model_covers(n),
{
    match n {
        Nd::Pdk => {
            assert(value_model_covers(Nd::Pdk)) by (compute_only);
        },
        Nd::SigKey => {
            assert(value_model_covers(Nd::SigKey)) by (compute_only);
        },
        Nd::SymKey => {
            assert(value_model_covers(Nd::SymKey)) by (compute_only);
        },
        Nd::VerKey => {
            assert(value_model_covers(Nd::VerKey)) by (compute_only);
        },
        Nd::BranchMat => {
            assert(value_model_covers(Nd::BranchMat)) by (compute_only);
        },
        Nd::BranchMatB => {
            assert(value_model_covers(Nd::BranchMatB)) by (compute_only);
        },
        Nd::BeaconMat => {
            assert(value_model_covers(Nd::BeaconMat)) by (compute_only);
        },
        Nd::BeaconMatB => {
            assert(value_model_covers(Nd::BeaconMatB)) by (compute_only);
        },
        Nd::RawAes => {
            assert(value_model_covers(Nd::RawAes)) by (compute_only);
        },
        Nd::RawAesInner => {
            assert(value_model_covers(Nd::RawAesInner)) by (compute_only);
        },
        Nd::RawAesB => {
            assert(value_model_covers(Nd::RawAesB)) by (compute_only);
        },
        Nd::SigKeyPair => {
            assert(value_model_covers(Nd::SigKeyPair)) by (compute_only);
        },
        Nd::DigestCtx => {
            assert(value_model_covers(Nd::DigestCtx)) by (compute_only);
        },
        Nd::Prk => {
            assert(value_model_covers(Nd::Prk)) by (compute_only);
        },
        Nd::EncCtx => {
            assert(value_model_covers(Nd::EncCtx)) by (compute_only);
        },
        Nd::ReqKeys => {
            assert(value_model_covers(Nd::ReqKeys)) by (compute_only);
        },
        Nd::Edk => {
            assert(value_model_covers(Nd::Edk)) by (compute_only);
        },
        Nd::EncMats => {
            assert(value_model_covers(Nd::EncMats)) by (compute_only);
        },
        Nd::DecMats => {
            assert(value_model_covers(Nd::DecMats)) by (compute_only);
        },
        Nd::Cached => {
            assert(value_model_covers(Nd::Cached)) by (compute_only);
        },
        Nd::CacheInner => {
            assert(value_model_covers(Nd::CacheInner)) by (compute_only);
        },
        Nd::CacheEntry => {
            assert(value_model_covers(Nd::CacheEntry)) by (compute_only);
        },
        Nd::CacheEntryB => {
            assert(value_model_covers(Nd::CacheEntryB)) by (compute_only);
        },
        Nd::CacheEntryIo => {
            assert(value_model_covers(Nd::CacheEntryIo)) by (compute_only);
        },
        Nd::CacheIdIo => {
            assert(value_model_covers(Nd::CacheIdIo)) by (compute_only);
        },
        Nd::KrEncIo => {
            assert(value_model_covers(Nd::KrEncIo)) by (compute_only);
        },
        Nd::KrDecIo => {
            assert(value_model_covers(Nd::KrDecIo)) by (compute_only);
        },
        Nd::CmmEncOut => {
            assert(value_model_covers(Nd::CmmEncOut)) by (compute_only);
        },
        Nd::CmmDecOut => {
            assert(value_model_covers(Nd::CmmDecOut)) by (compute_only);
        },
        Nd::CmmIn => {
            assert(value_model_covers(Nd::CmmIn)) by (compute_only);
        },
        Nd::KsBranchOut => {
            assert(value_model_covers(Nd::KsBranchOut)) by (compute_only);
        },
        Nd::KsBeaconOut => {
            assert(value_model_covers(Nd::KsBeaconOut)) by (compute_only);
        },
        Nd::Fluent => {
            assert(value_model_covers(Nd::Fluent)) by (compute_only);
        },
        Nd::SharedHandle => {
            assert(value_model_covers(Nd::SharedHandle)) by (compute_only);
        },
        Nd::CmcConfig => {
            assert(value_model_covers(Nd::CmcConfig)) by (compute_only);
        },
        Nd::Builtin => {
            assert(value_model_covers(Nd::Builtin)) by (compute_only);
        },
        Nd::DefaultCmc => {
            assert(value_model_covers(Nd::DefaultCmc)) by (compute_only);
        },
        Nd::HierB => {
            assert(value_model_covers(Nd::HierB)) by (compute_only);
        },
        Nd::HierKr => {
            assert(value_model_covers(Nd::HierKr)) by (compute_only);
        },
        Nd::HierInner => {
            assert(value_model_covers(Nd::HierInner)) by (compute_only);
        },
        Nd::DdbStore => {
            assert(value_model_covers(Nd::DdbStore)) by (compute_only);
        },
        Nd::DdbStoreInner => {
            assert(value_model_covers(Nd::DdbStoreInner)) by (compute_only);
        },
        Nd::DdbStoreB => {
            assert(value_model_covers(Nd::DdbStoreB)) by (compute_only);
        },
        Nd::KmsConf => {
            assert(value_model_covers(Nd::KmsConf)) by (compute_only);
        },
        Nd::EncRecord => {
            assert(value_model_covers(Nd::EncRecord)) by (compute_only);
        },
        Nd::ErrEnum => {
            assert(value_model_covers(Nd::ErrEnum)) by (compute_only);
        },
        Nd::ErrVariant => {
            assert(value_model_covers(Nd::ErrVariant)) by (compute_only);
        },
        Nd::ErrData => {
            assert(value_model_covers(Nd::ErrData)) by (compute_only);
        },
        Nd::ErrLevel => {
            assert(value_model_covers(Nd::ErrLevel)) by (compute_only);
        },
        Nd::SourceText => {
            assert(value_model_covers(Nd::SourceText)) by (compute_only);
        },
        Nd::Dki => {
            assert(value_model_covers(Nd::Dki)) by (compute_only);
        },
        Nd::KeyProviderInfo => {
            assert(value_model_covers(Nd::KeyProviderInfo)) by (compute_only);
        },
        Nd::ErrDetail => {
            assert(value_model_covers(Nd::ErrDetail)) by (compute_only);
        },
        Nd::ErrBuilder => {
            assert(value_model_covers(Nd::ErrBuilder)) by (compute_only);
        },
        Nd::KsInfoOut => {
            assert(value_model_covers(Nd::KsInfoOut)) by (compute_only);
        },
    }
}

proof fn lemma_field_count(n: Nd)
    ensures
        fields(n).len() == code_field_count(n),
{
    match n {
        Nd::Pdk => {},
        Nd::SigKey => {},
        Nd::SymKey => {},
        Nd::VerKey => {},
        Nd::BranchMat => {},
        Nd::BranchMatB => {},
        Nd::BeaconMat => {},
        Nd::BeaconMatB => {},
        Nd::RawAes => {},
        Nd::RawAesInner => {},
        Nd::RawAesB => {},
        Nd::SigKeyPair => {},
        Nd::DigestCtx => {},
        Nd::Prk => {},
        Nd::EncCtx => {},
        Nd::ReqKeys => {},
        Nd::Edk => {},
        Nd::EncMats => {},
        Nd::DecMats => {},
        Nd::Cached => {},
        Nd::CacheInner => {},
        Nd::CacheEntry => {},
        Nd::CacheEntryB => {},
        Nd::CacheEntryIo => {},
        Nd::CacheIdIo => {},
        Nd::KrEncIo => {},
        Nd::KrDecIo => {},
        Nd::CmmEncOut => {},
        Nd::CmmDecOut => {},
        Nd::CmmIn => {},
        Nd::KsBranchOut => {},
        Nd::KsBeaconOut => {},
        Nd::Fluent => {},
        Nd::SharedHandle => {},
        Nd::CmcConfig => {},
        Nd::Builtin => {},
        Nd::DefaultCmc => {},
        Nd::HierB => {},
        Nd::HierKr => {},
        Nd::HierInner => {},
        Nd::DdbStore => {},
        Nd::DdbStoreInner => {},
        Nd::DdbStoreB => {},
        Nd::KmsConf => {},
        Nd::EncRecord => {},
        Nd::ErrEnum => {},
        Nd::ErrVariant => {},
        Nd::ErrData => {},
        Nd::ErrLevel => {},
        Nd::SourceText => {},
        Nd::Dki => {},
        Nd::KeyProviderInfo => {},
        Nd::ErrDetail => {},
        Nd::ErrBuilder => {},
        Nd::KsInfoOut => {},
    }
}

proof fn lemma_sec_count(n: Nd)
    ensures
        sec_count(n) == code_sec_count(n),
{
    match n {
        Nd::Pdk => {
            assert(sec_count(Nd::Pdk) == code_sec_count(Nd::Pdk)) by (compute_only);
        },
        Nd::SigKey => {
            assert(sec_count(Nd::SigKey) == code_sec_count(Nd::SigKey)) by (compute_only);
        },
        Nd::SymKey => {
            assert(sec_count(Nd::SymKey) == code_sec_count(Nd::SymKey)) by (compute_only);
        },
        Nd::VerKey => {
            assert(sec_count(Nd::VerKey) == code_sec_count(Nd::VerKey)) by (compute_only);
        },
        Nd::BranchMat => {
            assert(sec_count(Nd::BranchMat) == code_sec_count(Nd::BranchMat)) by (compute_only);
        },
        Nd::BranchMatB => {
            assert(sec_count(Nd::BranchMatB) == code_sec_count(Nd::BranchMatB)) by (compute_only);
        },
        Nd::BeaconMat => {
            assert(sec_count(Nd::BeaconMat) == code_sec_count(Nd::BeaconMat)) by (compute_only);
        },
        Nd::BeaconMatB => {
            assert(sec_count(Nd::BeaconMatB) == code_sec_count(Nd::BeaconMatB)) by (compute_only);
        },
        Nd::RawAes => {
            assert(sec_count(Nd::RawAes) == code_sec_count(Nd::RawAes)) by (compute_only);
        },
        Nd::RawAesInner => {
            assert(sec_count(Nd::RawAesInner) == code_sec_count(Nd::RawAesInner)) by (compute_only);
        },
        Nd::RawAesB => {
            assert(sec_count(Nd::RawAesB) == code_sec_count(Nd::RawAesB)) by (compute_only);
        },
        Nd::SigKeyPair => {
            assert(sec_count(Nd::SigKeyPair) == code_sec_count(Nd::SigKeyPair)) by (compute_only);
        },
        Nd::DigestCtx => {
            assert(sec_count(Nd::DigestCtx) == code_sec_count(Nd::DigestCtx)) by (compute_only);
        },
        Nd::Prk => {
            assert(sec_count(Nd::Prk) == code_sec_count(Nd::Prk)) by (compute_only);
        },
        Nd::EncCtx => {
            assert(sec_count(Nd::EncCtx) == code_sec_count(Nd::EncCtx)) by (compute_only);
        },
        Nd::ReqKeys => {
            assert(sec_count(Nd::ReqKeys) == code_sec_count(Nd::ReqKeys)) by (compute_only);
        },
        Nd::Edk => {
            assert(sec_count(Nd::Edk) == code_sec_count(Nd::Edk)) by (compute_only);
        },
        Nd::EncMats => {
            assert(sec_count(Nd::EncMats) == code_sec_count(Nd::EncMats)) by (compute_only);
        },
        Nd::DecMats => {
            assert(sec_count(Nd::DecMats) == code_sec_count(Nd::DecMats)) by (compute_only);
        },
        Nd::Cached => {
            assert(sec_count(Nd::Cached) == code_sec_count(Nd::Cached)) by (compute_only);
        },
        Nd::CacheInner => {
            assert(sec_count(Nd::CacheInner) == code_sec_count(Nd::CacheInner)) by (compute_only);
        },
        Nd::CacheEntry => {
            assert(sec_count(Nd::CacheEntry) == code_sec_count(Nd::CacheEntry)) by (compute_only);
        },
        Nd::CacheEntryB => {
            assert(sec_count(Nd::CacheEntryB) == code_sec_count(Nd::CacheEntryB)) by (compute_only);
        },
        Nd::CacheEntryIo => {
            assert(sec_count(Nd::CacheEntryIo) == code_sec_count(Nd::CacheEntryIo)) by (compute_only);
        },
        Nd::CacheIdIo => {
            assert(sec_count(Nd::CacheIdIo) == code_sec_count(Nd::CacheIdIo)) by (compute_only);
        },
        Nd::KrEncIo => {
            assert(sec_count(Nd::KrEncIo) == code_sec_count(Nd::KrEncIo)) by (compute_only);
        },
        Nd::KrDecIo => {
            assert(sec_count(Nd::KrDecIo) == code_sec_count(Nd::KrDecIo)) by (compute_only);
        },
        Nd::CmmEncOut => {
            assert(sec_count(Nd::CmmEncOut) == code_sec_count(Nd::CmmEncOut)) by (compute_only);
        },
        Nd::CmmDecOut => {
            assert(sec_count(Nd::CmmDecOut) == code_sec_count(Nd::CmmDecOut)) by (compute_only);
        },
        Nd::CmmIn => {
            assert(sec_count(Nd::CmmIn) == code_sec_count(Nd::CmmIn)) by (compute_only);
        },
        Nd::KsBranchOut => {
            assert(sec_count(Nd::KsBranchOut) == code_sec_count(Nd::KsBranchOut)) by (compute_only);
        },
        Nd::KsBeaconOut => {
            assert(sec_count(Nd::KsBeaconOut) == code_sec_count(Nd::KsBeaconOut)) by (compute_only);
        },
        Nd::Fluent => {
            assert(sec_count(Nd::Fluent) == code_sec_count(Nd::Fluent)) by (compute_only);
        },
        Nd::SharedHandle => {
            assert(sec_count(Nd::SharedHandle) == code_sec_count(Nd::SharedHandle)) by (compute_only);
        },
        Nd::CmcConfig => {
            assert(sec_count(Nd::CmcConfig) == code_sec_count(Nd::CmcConfig)) by (compute_only);
        },
        Nd::Builtin => {
            assert(sec_count(Nd::Builtin) == code_sec_count(Nd::Builtin)) by (compute_only);
        },
        Nd::DefaultCmc => {
            assert(sec_count(Nd::DefaultCmc) == code_sec_count(Nd::DefaultCmc)) by (compute_only);
        },
        Nd::HierB => {
            assert(sec_count(Nd::HierB) == code_sec_count(Nd::HierB)) by (compute_only);
        },
        Nd::HierKr => {
            assert(sec_count(Nd::HierKr) == code_sec_count(Nd::HierKr)) by (compute_only);
        },
        Nd::HierInner => {
            assert(sec_count(Nd::HierInner) == code_sec_count(Nd::HierInner)) by (compute_only);
        },
        Nd::DdbStore => {
            assert(sec_count(Nd::DdbStore) == code_sec_count(Nd::DdbStore)) by (compute_only);
        },
        Nd::DdbStoreInner => {
            assert(sec_count(Nd::DdbStoreInner) == code_sec_count(Nd::DdbStoreInner)) by (compute_only);
        },
        Nd::DdbStoreB => {
            assert(sec_count(Nd::DdbStoreB) == code_sec_count(Nd::DdbStoreB)) by (compute_only);
        },
        Nd::KmsConf => {
            assert(sec_count(Nd::KmsConf) == code_sec_count(Nd::KmsConf)) by (compute_only);
        },
        Nd::EncRecord => {
            assert(sec_count(Nd::EncRecord) == code_sec_count(Nd::EncRecord)) by (compute_only);
        },
        Nd::ErrEnum => {
            assert(sec_count(Nd::ErrEnum) == code_sec_count(Nd::ErrEnum)) by (compute_only);
        },
        Nd::ErrVariant => {
            assert(sec_count(Nd::ErrVariant) == code_sec_count(Nd::ErrVariant)) by (compute_only);
        },
        Nd::ErrData => {
            assert(sec_count(Nd::ErrData) == code_sec_count(Nd::ErrData)) by (compute_only);
        },
        Nd::ErrLevel => {
            assert(sec_count(Nd::ErrLevel) == code_sec_count(Nd::ErrLevel)) by (compute_only);
        },
        Nd::SourceText => {
            assert(sec_count(Nd::SourceText) == code_sec_count(Nd::SourceText)) by (compute_only);
        },
        Nd::Dki => {
            assert(sec_count(Nd::Dki) == code_sec_count(Nd::Dki)) by (compute_only);
        },
        Nd::KeyProviderInfo => {
            assert(sec_count(Nd::KeyProviderInfo) == code_sec_count(Nd::KeyProviderInfo)) by (compute_only);
        },
        Nd::ErrDetail => {
            assert(sec_count(Nd::ErrDetail) == code_sec_count(Nd::ErrDetail)) by (compute_only);
        },
        Nd::ErrBuilder => {
            assert(sec_count(Nd::ErrBuilder) == code_sec_count(Nd::ErrBuilder)) by (compute_only);
        },
        Nd::KsInfoOut => {
            assert(sec_count(Nd::KsInfoOut) == code_sec_count(Nd::KsInfoOut)) by (compute_only);
        },
    }
}

/// S1. No node's formatter reads a secret field verbatim, at any delegation depth, including through the
/// cycles of the error type (`collected`, `source`). Structural: it is a statement about the table.
pub proof fn theorem_no_formatter_reaches_secret(n: Nd, depth: nat)
    ensures
        !leaks_within(n, depth),
    decreases depth,
{
    lemma_no_secret_read(n);
    if depth > 0 {
        assert forall|m: Nd| !(#[trigger] delegates(n, m) && leaks_within(m, (depth - 1) as nat)) by {
            theorem_no_formatter_reaches_secret(m, (depth - 1) as nat);
        }
    }
}

/// S2. A type with a secret field never has a derived `Debug`: it has a hand-written one or none. (With S1, the
/// hand-written ones do not read the secret field verbatim.)
pub proof fn theorem_secret_holders_are_not_derived(n: Nd)
    ensures
        has_sec(n) ==> (impl_of(n) == Impl::Hand || impl_of(n) == Impl::NoDebug),
{
    lemma_sec_not_derived(n);
}

/// S3. The table is internally consistent: a hand-written node has one read per field, and every node that
/// a formatter calls has a `Debug` impl.
pub proof fn theorem_table_consistent(n: Nd)
    ensures
        well_formed(n),
        delegates_have_debug(n),
{
    lemma_well_formed(n);
    lemma_delegates_have_debug(n);
}

/// S4. Every foreign (dependency) field that a formatter reads is on the list `listed_foreign`. Those are the
/// reads the structural claim S1 does not cover (A_SDK_CLIENT, H_DEP_PRK, H_DEP_ALG, A_SOURCE_DISPLAY, O3).
pub proof fn theorem_foreign_reads_are_listed(n: Nd)
    ensures
        foreign_listed(n),
{
    lemma_foreign_listed(n);
}

/// S6. Every secret field that a hand-written formatter reads in any way (length, count, presence, a fixed text)
/// has its value-level model in section 5. A check that the two models list the same fields.
pub proof fn theorem_every_redacted_read_is_modeled(n: Nd)
    ensures
        value_model_covers(n),
{
    lemma_value_model_covers(n);
}

/// S7. The number of fields of each node equals `code_field_count`: the struct's field count for a node of one
/// type, the list's own length for a family (a checksum on the copy of the field lists; it does not check their
/// kinds).
pub proof fn theorem_field_counts(n: Nd)
    ensures
        fields(n).len() == code_field_count(n),
{
    lemma_field_count(n);
}

/// S8. The number of secret fields of each node equals the number in section 3 of the header (13 in all). A
/// checksum on the labelling of the table: relabeling a secret field as public is caught unless `code_sec_count`
/// is edited too. It does not show that the labelling is right (A_SECRET_SET).
pub proof fn theorem_secret_field_counts(n: Nd)
    ensures
        sec_count(n) == code_sec_count(n),
{
    lemma_sec_count(n);
}

proof fn lemma_idx_roundtrip(n: Nd)
    ensures
        idx(n) < n_nodes(),
        node_at(idx(n)) == n,
{
    match n {
        Nd::Pdk => {},
        Nd::SigKey => {},
        Nd::SymKey => {},
        Nd::VerKey => {},
        Nd::BranchMat => {},
        Nd::BranchMatB => {},
        Nd::BeaconMat => {},
        Nd::BeaconMatB => {},
        Nd::RawAes => {},
        Nd::RawAesInner => {},
        Nd::RawAesB => {},
        Nd::SigKeyPair => {},
        Nd::DigestCtx => {},
        Nd::Prk => {},
        Nd::EncCtx => {},
        Nd::ReqKeys => {},
        Nd::Edk => {},
        Nd::EncMats => {},
        Nd::DecMats => {},
        Nd::Cached => {},
        Nd::CacheInner => {},
        Nd::CacheEntry => {},
        Nd::CacheEntryB => {},
        Nd::CacheEntryIo => {},
        Nd::CacheIdIo => {},
        Nd::KrEncIo => {},
        Nd::KrDecIo => {},
        Nd::CmmEncOut => {},
        Nd::CmmDecOut => {},
        Nd::CmmIn => {},
        Nd::KsBranchOut => {},
        Nd::KsBeaconOut => {},
        Nd::Fluent => {},
        Nd::SharedHandle => {},
        Nd::CmcConfig => {},
        Nd::Builtin => {},
        Nd::DefaultCmc => {},
        Nd::HierB => {},
        Nd::HierKr => {},
        Nd::HierInner => {},
        Nd::DdbStore => {},
        Nd::DdbStoreInner => {},
        Nd::DdbStoreB => {},
        Nd::KmsConf => {},
        Nd::EncRecord => {},
        Nd::ErrEnum => {},
        Nd::ErrVariant => {},
        Nd::ErrData => {},
        Nd::ErrLevel => {},
        Nd::SourceText => {},
        Nd::Dki => {},
        Nd::KeyProviderInfo => {},
        Nd::ErrDetail => {},
        Nd::ErrBuilder => {},
        Nd::KsInfoOut => {},
    }
}

/// S5. The inventory checksum. Every node has one index below `n_nodes()` that gives it back, so the list
/// `node_at` and the enum agree, and the member counts add up to the number of real types counted in the
/// code (H_INVENTORY). A checksum of the copy list; it does not show the list is complete.
pub proof fn theorem_inventory_checksum()
    ensures
        forall|n: Nd| #![trigger idx(n)] idx(n) < n_nodes() && node_at(idx(n)) == n,
        members_upto(n_nodes()) == n_real_types(),
{
    assert forall|n: Nd| #![trigger idx(n)] idx(n) < n_nodes() && node_at(idx(n)) == n by {
        lemma_idx_roundtrip(n);
    }
    assert(members_upto(55) == 143) by (compute_only);
}

// ============================================================
// SECTION 5: A value-level model of the redacting formatters
// ============================================================
// The table above says which fields a formatter reads. This section says, for the ten formatters that sit on a
// secret field, what they print, as a function of the secret. The output is a sequence of tokens: a fixed text, a
// number, or bytes shown as they are. The literal texts are named by number; two literals with different numbers
// are different texts. The one check that links this section to the table is S6 (they list the same secret
// fields); that the two describe the same lines of code is H_TABLE_MATCH, read by a human.

pub enum Tok {
    /// A fixed text, named by its number (the list is in the comment of each formatter).
    Lit(nat),
    /// A number written in decimal.
    Num(nat),
    /// Bytes written as they are (as text, hex or a list of numbers; the model does not say which).
    Raw(Seq<u8>),
}

pub type Toks = Seq<Tok>;

/// `PlaintextDataKey` (algorithm_suite.rs :564-568): `write!(f, "PlaintextDataKey([REDACTED; {} bytes])", len)`.
/// Literals: 1 = `PlaintextDataKey([REDACTED; `, 2 = ` bytes])`.
pub open spec fn fmt_pdk(k: Seq<u8>) -> Toks {
    seq![Tok::Lit(1), Tok::Num(k.len()), Tok::Lit(2)]
}

/// `SigningKey` (:612-616). Literals: 3 = `SigningKey([REDACTED; `, 2 = ` bytes])`.
pub open spec fn fmt_sigkey(k: Seq<u8>) -> Toks {
    seq![Tok::Lit(3), Tok::Num(k.len()), Tok::Lit(2)]
}

/// `SymmetricSigningKey` (:696-701). Literals: 4 = `SymmetricSigningKey([REDACTED; `, 2 = ` bytes])`.
pub open spec fn fmt_symkey(k: Seq<u8>) -> Toks {
    seq![Tok::Lit(4), Tok::Num(k.len()), Tok::Lit(2)]
}

/// The `branch_key` field of `BranchKeyMaterials` (branch_key_materials.rs :58): the text
/// `[REDACTED; 32 bytes]`, whatever the key is. Literal 5.
pub open spec fn fmt_branch_key(k: Seq<u8>) -> Toks {
    seq![Tok::Lit(5)]
}

/// The `branch_key` field of `BranchKeyMaterialsBuilder` (:191-203): `self.branch_key.map(|_| "[REDACTED; 32 bytes]")`,
/// shown as `None` or `Some("[REDACTED; 32 bytes]")`. Literals: 6 = `None`, 7 = `Some("[REDACTED; 32 bytes]")`.
pub open spec fn fmt_branch_key_opt(k: Option<Seq<u8>>) -> Toks {
    match k {
        None => seq![Tok::Lit(6)],
        Some(_) => seq![Tok::Lit(7)],
    }
}

/// `redact_key` (beacon_key_materials.rs :202-204): `Option<String>` of `[REDACTED; {len} bytes]`.
/// Literals: 6 = `None`, 8 = `Some("[REDACTED; `, 9 = ` bytes]")`.
pub open spec fn fmt_beacon_key(k: Option<Seq<u8>>) -> Toks {
    match k {
        None => seq![Tok::Lit(6)],
        Some(b) => seq![Tok::Lit(8), Tok::Num(b.len()), Tok::Lit(9)],
    }
}

/// `redact_keys` (:206-208): `Option<String>` of `[{count} keys; REDACTED]`. The shipped value is a map from
/// names to key bytes; only its length is read, so the model takes the sequence of key values.
/// Literals: 6 = `None`, 10 = `Some("[`, 11 = ` keys; REDACTED]")`.
pub open spec fn fmt_hmac_keys(m: Option<Seq<Seq<u8>>>) -> Toks {
    match m {
        None => seq![Tok::Lit(6)],
        Some(ks) => seq![Tok::Lit(10), Tok::Num(ks.len()), Tok::Lit(11)],
    }
}

/// The `wrapping_key` field of `RawAesKeyring` (raw_aes_keyring.rs :80-92): `format_args!("[REDACTED; {} bytes]", len)`.
/// Literals: 12 = `[REDACTED; `, 13 = ` bytes]`.
pub open spec fn fmt_wrapping_key(k: Seq<u8>) -> Toks {
    seq![Tok::Lit(12), Tok::Num(k.len()), Tok::Lit(13)]
}

/// `RawAesKeyringBuilder` (:241-249): namespace, name and algorithm, then `finish_non_exhaustive`. The
/// wrapping key is a parameter that the formatter does not use. Literals: 14 = `RawAesKeyringBuilder { key_namespace: `,
/// 15 = `, key_name: `, 16 = `, wrapping_alg: `, 17 = `, .. }`.
pub open spec fn fmt_raw_aes_builder(ns: Seq<u8>, name: Seq<u8>, alg: nat, wk: Option<Seq<u8>>) -> Toks {
    seq![Tok::Lit(14), Tok::Raw(ns), Tok::Lit(15), Tok::Raw(name), Tok::Lit(16), Tok::Num(alg), Tok::Lit(17)]
}

/// `SignatureKeyPair` (prim/src/ecdsa.rs :335-345): the verification key as it is (public), the signing key
/// as `[REDACTED; {} bytes]`. Literals: 18 = `SignatureKeyPair { verification_key: `, 19 = `, signing_key: `,
/// 12 and 13 as above, 20 = ` }`.
pub open spec fn fmt_sig_key_pair(vk: Seq<u8>, sk: Seq<u8>) -> Toks {
    seq![Tok::Lit(18), Tok::Raw(vk), Tok::Lit(19), Tok::Lit(12), Tok::Num(sk.len()), Tok::Lit(13), Tok::Lit(20)]
}

/// V1. Each formatter's output depends on the secret only through its length (a count for the HMAC keys, its
/// presence for the branch key builder, nothing for the branch key and the raw AES builder).
pub proof fn theorem_formatters_ignore_secret_content(
    a: Seq<u8>,
    b: Seq<u8>,
    oa: Option<Seq<u8>>,
    ob: Option<Seq<u8>>,
    ma: Option<Seq<Seq<u8>>>,
    mb: Option<Seq<Seq<u8>>>,
    other: Seq<u8>,
)
    requires
        a.len() == b.len(),
        oa.is_some() == ob.is_some(),
        oa.is_some() ==> oa.unwrap().len() == ob.unwrap().len(),
        ma.is_some() == mb.is_some(),
        ma.is_some() ==> ma.unwrap().len() == mb.unwrap().len(),
    ensures
        fmt_pdk(a) == fmt_pdk(b),
        fmt_sigkey(a) == fmt_sigkey(b),
        fmt_symkey(a) == fmt_symkey(b),
        fmt_branch_key(a) == fmt_branch_key(b),
        fmt_branch_key_opt(oa) == fmt_branch_key_opt(ob),
        fmt_beacon_key(oa) == fmt_beacon_key(ob),
        fmt_hmac_keys(ma) == fmt_hmac_keys(mb),
        fmt_wrapping_key(a) == fmt_wrapping_key(b),
        fmt_raw_aes_builder(other, other, 0, oa) == fmt_raw_aes_builder(other, other, 0, ob),
        fmt_sig_key_pair(other, a) == fmt_sig_key_pair(other, b),
{
    assert(fmt_pdk(a) =~= fmt_pdk(b));
    assert(fmt_sigkey(a) =~= fmt_sigkey(b));
    assert(fmt_symkey(a) =~= fmt_symkey(b));
    assert(fmt_branch_key(a) =~= fmt_branch_key(b));
    assert(fmt_wrapping_key(a) =~= fmt_wrapping_key(b));
    assert(fmt_sig_key_pair(other, a) =~= fmt_sig_key_pair(other, b));
}

/// V1 for the raw AES builder with the wrapping key as the only difference: the key may differ in length too,
/// because the builder formatter does not read it.
pub proof fn theorem_raw_aes_builder_ignores_wrapping_key(
    ns: Seq<u8>,
    name: Seq<u8>,
    alg: nat,
    wk1: Option<Seq<u8>>,
    wk2: Option<Seq<u8>>,
)
    ensures
        fmt_raw_aes_builder(ns, name, alg, wk1) == fmt_raw_aes_builder(ns, name, alg, wk2),
{
}

/// V2. The six formatters that print only a length, a count, a presence or a fixed text (`fmt_pdk`, `fmt_sigkey`,
/// `fmt_symkey`, `fmt_branch_key`, `fmt_wrapping_key` and `fmt_beacon_key` on a present key) write no `Raw` token,
/// that is, no bytes as they are.
pub proof fn theorem_redacting_outputs_have_no_raw_token(k: Seq<u8>)
    ensures
        forall|i: int| 0 <= i < fmt_pdk(k).len() ==> !(fmt_pdk(k)[i] is Raw),
        forall|i: int| 0 <= i < fmt_sigkey(k).len() ==> !(fmt_sigkey(k)[i] is Raw),
        forall|i: int| 0 <= i < fmt_symkey(k).len() ==> !(fmt_symkey(k)[i] is Raw),
        forall|i: int| 0 <= i < fmt_branch_key(k).len() ==> !(fmt_branch_key(k)[i] is Raw),
        forall|i: int| 0 <= i < fmt_wrapping_key(k).len() ==> !(fmt_wrapping_key(k)[i] is Raw),
        forall|i: int| 0 <= i < fmt_beacon_key(Some(k)).len() ==> !(fmt_beacon_key(Some(k))[i] is Raw),
{
}

/// W1. The length is printed. A 16-byte key and a 32-byte key give different output, so the claim is
/// "independent of the contents", not "independent of the length".
pub proof fn witness_length_is_printed()
    ensures
        fmt_pdk(Seq::new(16, |i: int| 0u8)) != fmt_pdk(Seq::new(32, |i: int| 0u8)),
{
    let a = Seq::new(16, |i: int| 0u8);
    let b = Seq::new(32, |i: int| 0u8);
    assert(a.len() == 16);
    assert(b.len() == 32);
    assert(fmt_pdk(a)[1] == Tok::Num(16));
    assert(fmt_pdk(b)[1] == Tok::Num(32));
}

// ============================================================
// SECTION 6: The error payload (DataKeyInfo) and what Debug and Display show of it
// ============================================================

/// An encrypted data key as the keyring sees it (encrypted_data_key.rs :14-26).
pub struct EdkV {
    pub id: Seq<u8>,
    pub info: Seq<u8>,
    pub ct: Seq<u8>,
}

/// `DataKeyInfo` (prim/src/error.rs :378-381): provider id and provider info only.
pub struct DkiV {
    pub id: Seq<u8>,
    pub info: Seq<u8>,
}

/// `impl From<&EncryptedDataKey> for DataKeyInfo` (encrypted_data_key.rs :147-151): `Self::new(id.clone(), info.clone())`.
pub open spec fn dki_of(e: EdkV) -> DkiV {
    DkiV { id: e.id, info: e.info }
}

/// `encrypted_data_keys.iter().map(DataKeyInfo::from)` (raw_aes_keyring.rs :517, hierarchical_keyring.rs :784).
pub open spec fn dkis_of(es: Seq<EdkV>) -> Seq<DkiV> {
    es.map_values(|e: EdkV| dki_of(e))
}

#[derive(PartialEq, Eq)]
pub enum EKind {
    NoMatchingDataKey,
    Other,
}

/// The part of an error that `encrypted_data_keys()` returns.
pub struct ErrV {
    pub kind: EKind,
    pub keys: Seq<DkiV>,
}

/// `Error::with_encrypted_data_keys` (error/generated.rs :1064-1069): only a `NoMatchingDataKey` keeps the keys.
pub open spec fn with_keys(e: ErrV, keys: Seq<DkiV>) -> ErrV {
    if e.kind == EKind::NoMatchingDataKey {
        ErrV { kind: e.kind, keys }
    } else {
        e
    }
}

/// The `Debug` of one `DataKeyInfo` (prim/src/error.rs :376 derive, :410-421 for the info): the id, then the info
/// as text or hex. The model writes the info as `Raw` (A_INFO_PRINT). Literals: 21 = `DataKeyInfo { key_provider_id: `,
/// 22 = `, key_provider_info: `, 20 = ` }`.
pub open spec fn fmt_dki(d: DkiV) -> Toks {
    seq![Tok::Lit(21), Tok::Raw(d.id), Tok::Lit(22), Tok::Raw(d.info), Tok::Lit(20)]
}

/// The printed list (error/generated.rs :270-272: `encrypted_data_keys` is shown when it is not empty).
pub open spec fn fmt_err_keys(e: ErrV) -> Seq<Toks> {
    e.keys.map_values(|d: DkiV| fmt_dki(d))
}

/// E1. A `DataKeyInfo` made from an encrypted data key does not depend on its ciphertext.
pub proof fn theorem_dki_ignores_ciphertext(e1: EdkV, e2: EdkV)
    requires
        e1.id == e2.id,
        e1.info == e2.info,
    ensures
        dki_of(e1) == dki_of(e2),
{
}

/// E2. The key list of an error built from encrypted data keys does not depend on their ciphertexts: for every
/// kind of error and every two lists of EDKs that agree on ids and infos.
pub proof fn theorem_error_keys_ignore_ciphertexts(e: ErrV, es1: Seq<EdkV>, es2: Seq<EdkV>)
    requires
        es1.len() == es2.len(),
        forall|i: int| 0 <= i < es1.len() ==> (#[trigger] es1[i]).id == es2[i].id && es1[i].info == es2[i].info,
    ensures
        with_keys(e, dkis_of(es1)) == with_keys(e, dkis_of(es2)),
        fmt_err_keys(with_keys(e, dkis_of(es1))) == fmt_err_keys(with_keys(e, dkis_of(es2))),
{
    assert(dkis_of(es1) =~= dkis_of(es2)) by {
        assert forall|i: int| 0 <= i < es1.len() implies dkis_of(es1)[i] == dkis_of(es2)[i] by {
            assert(dkis_of(es1)[i] == dki_of(es1[i]));
            assert(dkis_of(es2)[i] == dki_of(es2[i]));
        }
    }
}

/// E3. What `Debug` shows of a `DataKeyInfo` is its id and its info: two values print the same exactly when
/// both are equal. (Model: A_INFO_PRINT.) In the model, then, the info is printed, and `DkiV` has no field for
/// the ciphertext.
pub proof fn theorem_debug_shows_id_and_info(d1: DkiV, d2: DkiV)
    ensures
        (fmt_dki(d1) == fmt_dki(d2)) <==> (d1.id == d2.id && d1.info == d2.info),
{
    if fmt_dki(d1) == fmt_dki(d2) {
        assert(fmt_dki(d1)[1] == fmt_dki(d2)[1]);
        assert(fmt_dki(d1)[3] == fmt_dki(d2)[3]);
    }
}

/// E5. Only a `NoMatchingDataKey` error keeps the key list; every other kind comes back unchanged, and a
/// `NoMatchingDataKey` error gets exactly the list it is given.
pub proof fn theorem_only_no_matching_keeps_keys(e: ErrV, keys: Seq<DkiV>)
    ensures
        e.kind == EKind::Other ==> with_keys(e, keys) == e,
        e.kind == EKind::NoMatchingDataKey ==> with_keys(e, keys).keys == keys,
{
}

/// `provider_ids` (error/generated.rs :330-338): the distinct provider ids of the first `k` keys, in order.
/// `Display` writes these and not the info (Level.data_keys, :319-327, :448-450).
pub open spec fn provider_ids_upto(keys: Seq<DkiV>, k: nat) -> Seq<Seq<u8>>
    decreases k,
{
    if k == 0 {
        Seq::empty()
    } else {
        let acc = provider_ids_upto(keys, (k - 1) as nat);
        let id = keys[(k - 1) as int].id;
        if acc.contains(id) {
            acc
        } else {
            acc.push(id)
        }
    }
}

proof fn lemma_provider_ids_depend_on_ids_only(k1: Seq<DkiV>, k2: Seq<DkiV>, k: nat)
    requires
        k <= k1.len(),
        k <= k2.len(),
        forall|i: int| 0 <= i < k ==> (#[trigger] k1[i]).id == k2[i].id,
    ensures
        provider_ids_upto(k1, k) == provider_ids_upto(k2, k),
    decreases k,
{
    if k > 0 {
        lemma_provider_ids_depend_on_ids_only(k1, k2, (k - 1) as nat);
    }
}

/// E4. The provider ids that `Display` shows depend on the ids of the keys and not on their info.
pub proof fn theorem_display_ids_ignore_info(k1: Seq<DkiV>, k2: Seq<DkiV>)
    requires
        k1.len() == k2.len(),
        forall|i: int| 0 <= i < k1.len() ==> (#[trigger] k1[i]).id == k2[i].id,
    ensures
        provider_ids_upto(k1, k1.len()) == provider_ids_upto(k2, k2.len()),
{
    lemma_provider_ids_depend_on_ids_only(k1, k2, k1.len());
}

proof fn lemma_provider_ids_distinct_and_complete(keys: Seq<DkiV>, k: nat)
    requires
        k <= keys.len(),
    ensures
        forall|i: int, j: int|
            0 <= i < j < provider_ids_upto(keys, k).len() ==> provider_ids_upto(keys, k)[i] != provider_ids_upto(
                keys,
                k,
            )[j],
        forall|i: int| 0 <= i < k ==> provider_ids_upto(keys, k).contains((#[trigger] keys[i]).id),
    decreases k,
{
    if k > 0 {
        lemma_provider_ids_distinct_and_complete(keys, (k - 1) as nat);
        let acc = provider_ids_upto(keys, (k - 1) as nat);
        let id = keys[(k - 1) as int].id;
        if !acc.contains(id) {
            let r = acc.push(id);
            assert forall|i: int, j: int| 0 <= i < j < r.len() implies r[i] != r[j] by {
                if j == acc.len() as int {
                    assert(r[j] == id);
                    assert(r[i] == acc[i]);
                    assert(!acc.contains(id));
                    if acc[i] == id {
                        assert(acc.contains(id));
                    }
                }
            }
            assert forall|i: int| 0 <= i < k implies r.contains((#[trigger] keys[i]).id) by {
                if i == (k - 1) as int {
                    assert(r[acc.len() as int] == id);
                } else {
                    assert(acc.contains(keys[i].id));
                    let w = choose|w: int| 0 <= w < acc.len() && acc[w] == keys[i].id;
                    assert(r[w] == keys[i].id);
                }
            }
        } else {
            assert forall|i: int| 0 <= i < k implies acc.contains((#[trigger] keys[i]).id) by {
                if i == (k - 1) as int {
                } else {
                    assert(acc.contains(keys[i].id));
                }
            }
        }
    }
}

/// E4b. The distinct provider ids that `Display` shows have no repeat, and every id of the keys is among them
/// (`provider_ids`, error/generated.rs :330-338).
pub proof fn theorem_display_ids_distinct_and_complete(keys: Seq<DkiV>)
    ensures
        forall|i: int, j: int|
            0 <= i < j < provider_ids_upto(keys, keys.len()).len() ==> provider_ids_upto(keys, keys.len())[i]
                != provider_ids_upto(keys, keys.len())[j],
        forall|i: int| 0 <= i < keys.len() ==> provider_ids_upto(keys, keys.len()).contains((#[trigger] keys[i]).id),
{
    lemma_provider_ids_distinct_and_complete(keys, keys.len());
}

// ============================================================
// SECTION 7: Witnesses (the premises are satisfiable and the theorems are not vacuous)
// ============================================================

/// W2. The eleven nodes that hold secret bytes directly, and what impl each has.
pub proof fn witness_secret_holders()
    ensures
        has_sec(Nd::Pdk) && impl_of(Nd::Pdk) == Impl::Hand,
        has_sec(Nd::SigKey) && impl_of(Nd::SigKey) == Impl::Hand,
        has_sec(Nd::SymKey) && impl_of(Nd::SymKey) == Impl::Hand,
        has_sec(Nd::BranchMat) && impl_of(Nd::BranchMat) == Impl::Hand,
        has_sec(Nd::BranchMatB) && impl_of(Nd::BranchMatB) == Impl::Hand,
        has_sec(Nd::BeaconMat) && impl_of(Nd::BeaconMat) == Impl::Hand,
        has_sec(Nd::BeaconMatB) && impl_of(Nd::BeaconMatB) == Impl::Hand,
        has_sec(Nd::RawAes) && impl_of(Nd::RawAes) == Impl::Hand,
        has_sec(Nd::RawAesB) && impl_of(Nd::RawAesB) == Impl::Hand,
        has_sec(Nd::SigKeyPair) && impl_of(Nd::SigKeyPair) == Impl::Hand,
        has_sec(Nd::RawAesInner) && impl_of(Nd::RawAesInner) == Impl::NoDebug,
{
    reveal_with_fuel(has_sec_upto, 12);
}

/// W3. `HierarchicalKeyring`, `HierarchicalKeyringInner` and `DynamoDbKeyStoreInner` have no `Debug`; the
/// `Debug` of the cache types (`CmcConfig`) omits the stored entries, and that of `DynamoDbKeyStore` omits its
/// inner struct.
pub proof fn witness_state_is_not_printed()
    ensures
        impl_of(Nd::HierKr) == Impl::NoDebug,
        impl_of(Nd::HierInner) == Impl::NoDebug,
        impl_of(Nd::DdbStoreInner) == Impl::NoDebug,
        fields(Nd::CmcConfig)[7] == Fld::Ty(Nd::CacheEntry),
        rd(Nd::CmcConfig, 7) == Rd::Omit,
        fields(Nd::DdbStore)[0] == Fld::Ty(Nd::DdbStoreInner),
        rd(Nd::DdbStore, 0) == Rd::Omit,
{
}

/// W4. These containers call the formatters of the secret types, that is, the redacting ones (the delegation
/// edges that S1 follows): the encryption and decryption materials call those of the plaintext data key and the
/// signing keys, the cached materials and the key store outputs call those of the branch and beacon key materials.
pub proof fn witness_materials_delegate_to_redaction()
    ensures
        delegates(Nd::EncMats, Nd::Pdk),
        delegates(Nd::EncMats, Nd::SigKey),
        delegates(Nd::EncMats, Nd::SymKey),
        delegates(Nd::DecMats, Nd::Pdk),
        delegates(Nd::DecMats, Nd::SymKey),
        delegates(Nd::Cached, Nd::BranchMat),
        delegates(Nd::Cached, Nd::BeaconMat),
        delegates(Nd::KsBranchOut, Nd::BranchMat),
{
    reveal_with_fuel(delegates_to, 12);
}

/// W5. O3: the error builders print their `source` through the source's own `Debug`, not through `SourceText`.
/// A fact about the table, shown so that S4 is not a vacuous list.
pub proof fn witness_builder_prints_source_directly()
    ensures
        fields(Nd::ErrBuilder)[1] == Fld::Foreign(Fgn::DynErrorDebug),
        rd(Nd::ErrBuilder, 1) == Rd::Verbatim,
        fields(Nd::ErrData)[7] == Fld::Foreign(Fgn::SourceDisplay),
        rd(Nd::ErrData, 7) == Rd::Verbatim,
{
}

/// W6. The provider info is shown and the ciphertext is not, on one concrete pair of keys: the two keys differ
/// in their ciphertext only and give one `DataKeyInfo`; two keys that differ in their info give two.
pub proof fn witness_info_shown_ciphertext_not()
    ensures
        ({
            let a = EdkV { id: seq![1u8], info: seq![2u8], ct: seq![3u8] };
            let b = EdkV { id: seq![1u8], info: seq![2u8], ct: seq![4u8, 5u8] };
            let c = EdkV { id: seq![1u8], info: seq![9u8], ct: seq![3u8] };
            &&& a.ct != b.ct
            &&& dki_of(a) == dki_of(b)
            &&& fmt_dki(dki_of(a)) == fmt_dki(dki_of(b))
            &&& fmt_dki(dki_of(a)) != fmt_dki(dki_of(c))
        }),
{
    let a = EdkV { id: seq![1u8], info: seq![2u8], ct: seq![3u8] };
    let b = EdkV { id: seq![1u8], info: seq![2u8], ct: seq![4u8, 5u8] };
    let c = EdkV { id: seq![1u8], info: seq![9u8], ct: seq![3u8] };
    assert(a.ct != b.ct) by {
        assert(a.ct.len() != b.ct.len());
    }
    assert(fmt_dki(dki_of(a))[3] == Tok::Raw(seq![2u8]));
    assert(fmt_dki(dki_of(c))[3] == Tok::Raw(seq![9u8]));
    assert(seq![2u8] != seq![9u8]) by {
        assert(seq![2u8][0] != seq![9u8][0]);
    }
}

/// W7. Controls for the definitions that S1, S3 and S4 rest on, run on made-up reads of table fields. Each says
/// yes where it must and no where it must, so a definition that was weakened (a field skipped, a case dropped)
/// fails here even though the table itself is clean.
pub proof fn witness_controls_for_definitions()
    ensures
        // reads_secret: a secret field read verbatim, at the first, the second and the last position
        reads_secret_under(Nd::Pdk, |i: int| Rd::Verbatim),
        reads_secret_under(Nd::SigKeyPair, |i: int| if i == 1 { Rd::Verbatim } else { Rd::Omit }),
        reads_secret_under(Nd::BeaconMat, |i: int| if i == 3 { Rd::Verbatim } else { Rd::Omit }),
        reads_secret_under(Nd::RawAesInner, |i: int| if i == 3 { Rd::Verbatim } else { Rd::Omit }),
        // reads_secret: the other ways of reading a secret field, and a node with no secret field
        !reads_secret_under(Nd::Pdk, |i: int| Rd::Len),
        !reads_secret_under(Nd::BranchMat, |i: int| if i == 0 { Rd::Lit } else { Rd::Verbatim }),
        !reads_secret_under(Nd::BeaconMat, |i: int| if i < 2 { Rd::Verbatim } else { Rd::Len }),
        !reads_secret_under(Nd::RawAesB, |i: int| if i == 2 { Rd::Omit } else { Rd::Verbatim }),
        !reads_secret_under(Nd::EncMats, |i: int| Rd::Verbatim),
        // delegates_have_debug: a node read verbatim without a Debug impl, and the same field not read
        delegates_have_debug_under(Nd::EncMats, |i: int| Rd::Verbatim),
        !delegates_have_debug_under(Nd::HierKr, |i: int| Rd::Verbatim),
        delegates_have_debug_under(Nd::HierKr, |i: int| Rd::Omit),
        // foreign_listed: a foreign field read verbatim that is on the list, one that is not, and one not read
        foreign_listed_under(Nd::Prk, |i: int| Rd::Verbatim),
        !foreign_listed_in(Nd::Pdk, seq![Fld::Foreign(Fgn::AwsLcPrk)], |i: int| Rd::Verbatim, 1),
        !foreign_listed_in(Nd::Prk, seq![Fld::Foreign(Fgn::SdkClient)], |i: int| Rd::Verbatim, 1),
        foreign_listed_in(Nd::Pdk, seq![Fld::Foreign(Fgn::AwsLcPrk)], |i: int| Rd::Omit, 1),
{
    reveal_with_fuel(secret_read_in, 12);
    reveal_with_fuel(delegates_have_debug_in, 12);
    reveal_with_fuel(foreign_listed_in, 12);
}

/// W8. Controls for the foreign list: a read that is not on it is not listed.
pub proof fn witness_controls_for_foreign_list()
    ensures
        listed_foreign(Nd::Prk, Fgn::AwsLcPrk),
        !listed_foreign(Nd::Prk, Fgn::SdkClient),
        !listed_foreign(Nd::EncMats, Fgn::DynErrorDebug),
        !listed_foreign(Nd::ErrBuilder, Fgn::SourceDisplay),
{
}

/// W9. Controls for the delegation step of `leaks_within_under` (the definition S1 quantifies over): with a
/// made-up `direct` predicate it finds a leak one step away, four steps away through the error types, and none
/// at depth 0. The last three lines say the error types form a cycle (data, enum, variant, data), which is why
/// S1 is stated for every depth.
pub proof fn witness_controls_for_depth()
    ensures
        leaks_within_under(Nd::EncMats, 1, |m: Nd| m == Nd::Pdk),
        !leaks_within_under(Nd::EncMats, 0, |m: Nd| m == Nd::Pdk),
        leaks_within_under(Nd::ErrEnum, 4, |m: Nd| m == Nd::KeyProviderInfo),
        leaks_within_under(Nd::ErrData, 5, |m: Nd| m == Nd::KeyProviderInfo),
        delegates(Nd::ErrData, Nd::ErrEnum),
        delegates(Nd::ErrEnum, Nd::ErrVariant),
        delegates(Nd::ErrVariant, Nd::ErrData),
{
    reveal_with_fuel(delegates_to, 12);
    reveal_with_fuel(leaks_within_under, 6);
    assert(delegates(Nd::EncMats, Nd::Pdk));
    assert(delegates(Nd::ErrEnum, Nd::ErrVariant));
    assert(delegates(Nd::ErrVariant, Nd::ErrData));
    assert(delegates(Nd::ErrData, Nd::Dki));
    assert(delegates(Nd::Dki, Nd::KeyProviderInfo));
    assert(delegates(Nd::ErrData, Nd::ErrEnum));
}

} // verus!
fn main() {}
