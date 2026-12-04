// =============================================================================
// VR-2026-T15 (rank 18 of the threat-driven table, TM-MPL-013, TM-MPL-017): the encryption context
//   codec, `EncryptionContext::to_bytes` and `EncryptionContext::from_bytes`
//   (mpl/src/structures/encryption_context.rs :91-137 and :145-226, with `utf8` at :230-239)
//
// Run:  ~/verus/verus verus-proofs/t15_encryption_context_codec.rs
// This file is NOT part of any cargo build (it lives outside mpl/, prim/, esdk/).
// Numbers like "header section 4" name sections of this comment. Names like "SECTION 7" name the
// banner sections of the code below it.
//
// =============================================================================
// 0. WHAT THIS FILE IS (read this first)
// =============================================================================
// THIS IS A MODEL-LEVEL PROOF, NOT A PROOF OF THE SHIPPED CODE.
// It proves facts about a hand-written, re-typed model of two small functions. The shipped functions
// are native Rust over `BTreeMap<String, String>`, `Vec<u8>` and `&[u8]`, outside `verus!`, and are not
// compiled by Verus. Nothing here detects a later edit to encryption_context.rs. The link between the
// model and the code is the correspondence table in header section 2, reviewed by a human, plus one
// differential code run (header section 8). The behavior of `std` calls (`u16::from_be_bytes`,
// `u16::try_from`, `std::str::from_utf8`, `String` comparison, `BTreeMap`) is read from std (A_STD,
// A_UTF8_HOOK, A_STR_ORD, H_BTREE_LIST), not proved.
//
// STATUS: PROVED relative to the model and to the hypotheses in header section 4:
//     `verification results:: 84 verified, 0 errors`
// Nothing is left failing on purpose. In the model (R3), and in the differential run of header
// section 8 on 31.9 million inputs, `from_bytes` accepts no input that `to_bytes` would not write
// back unchanged; so no EXPECTED_FAIL obligation was written and none was invented (header section 5,
// F0).
//
// HOW MUCH THIS PROOF IS WORTH (stated plainly).
//   * Part of the result is a consistency check against the spec text. `ser` is the layout of
//     structures.md :137-141, :143-146 and :165-170 (the same function T10 wrote); `theorem_dec_iff` says the
//     decoder accepts exactly the images of well-formed contexts under it. Both sides use the same
//     typed layout, so a layout typed wrongly in `ser` (a wrong width, a wrong field order) would be
//     wrong in both and would survive, except where `witness_single_entry` and the BUG-03 witness fix
//     concrete bytes that were typed from the spec table and the BUG-03 report by hand.
//   * The parts with more weight: (a) `from_bytes_exec`, the executable model of the decoder, takes ANY
//     byte string, and Verus checks that every index and slice range is in bounds, that no `+`
//     overflows (given H_SLICE_LEN), that the left-over subtraction at :220 cannot underflow, and that
//     the result equals the specification `dec`. That is what "total, never panics" means here.
//     (b) The accept set is exact (`theorem_dec_iff`), so the interaction of the individual checks is
//     covered: the code compares each key with the previous key only (:198-211), and
//     `lemma_chain_iff` shows that this is the same as strict ascent over all keys, so a repeated key
//     that is not adjacent, and any out-of-order pair, are rejected too. (c) Each kind of non-canonical
//     input is stated by name (SECTION 8). (d) The two executable round trips compose the models of
//     `to_bytes` and `from_bytes`.
//   None of this shows that the shipped code, or the system around it, is safe.
//
// =============================================================================
// WHAT IS NEW IN T15 (against T10, T20 and T12)
// =============================================================================
// T10 (t10_compute_aad_uuid.rs) models `to_bytes` and proves it injective on the lists it can
//   serialize (its R1, `lemma_ser_inj`; sorted or not). T15 COPIES T10's definitions of the encoding
//   (`EcList`, `be16`, `enc_entry`, `entries_ok`, `ser_entries`, `ser_ok`, `ser`), its executable
//   `to_bytes_exec` with `ec_view` and `push_be16`, and its lemma `lemma_ser_entries_append` (list in
//   header section 2). T15 does NOT re-prove `lemma_ser_inj`. It proves injectivity on well-formed
//   lists by a different route, as a corollary of the round trip (`theorem_ser_injective_wf`).
// T20 (t20_raw_aes_provider_info.rs) proves totality for a different codec (the raw AES provider
//   info). T15 copies only its `bytes_eq` and reuses no theorem.
// T12 (t12_merge_reproduced_ec.rs) models the merge of two contexts as maps. T15 does not model a
//   merge and uses nothing of T12.
// New in T15:
//   * the decoder: a code-shaped specification (`dec`), an executable model with loops
//     (`from_bytes_exec`), proved total and equal to the specification;
//   * the exact accept set: `dec(b) == Some(l)` if and only if `l` is well-formed, `to_bytes` can write
//     it, and `b` is what `to_bytes` writes (`theorem_dec_iff`);
//   * the canonical form in both directions: decode then encode is the identity on accepted bytes
//     (`theorem_canonical`, `decode_then_encode_exec`), encode then decode is the identity on well-formed
//     contexts (`theorem_roundtrip`, `encode_then_decode_exec`), one context has one accepted byte
//     string (`theorem_one_encoding_per_context`);
//   * the rejection of each kind of non-canonical input: out-of-order keys, a repeated key, a key or
//     value that fails the UTF-8 hook, trailing bytes, a truncated input, a count of zero, a count that
//     is too large or too small, a length field that claims more bytes than there are, one byte only;
//   * the link between the sorted entry list and the context: two well-formed lists with the same
//     lookups are equal (`theorem_wf_lists_equal_by_lookup`);
//   * the order on keys (`lex_lt`) as a strict total order, so that comparing with the previous key
//     only is enough (`lemma_chain_iff`).
//
// =============================================================================
// WHAT THE CODE DOES (code reading, mpl/src/structures/encryption_context.rs)
// =============================================================================
// The context is `struct EncryptionContext(BTreeMap<String, String>)` (:16), with a private field.
// ENCODE `to_bytes(&self) -> Result<Vec<u8>, Error>` (:91-137):
//   :92-94    empty map -> Ok(empty Vec)
//   :100-108  count = u16::try_from(len), Err if len > 65535      :109  count as two big-endian bytes
//   :111-135  for (key, value) in &self.0, in the map's ascending key order:
//     :112-120  key_len = u16::try_from(key.len()), Err if > 65535   :121  two bytes   :122  key bytes
//     :124-132  val_len = u16::try_from(value.len()), Err if > 65535 :133  two bytes   :134  value bytes
//   :136      Ok(result)
// DECODE `from_bytes(bytes: &[u8]) -> Result<Self, Error>` (:145-226):
//   :146-148  empty input -> Ok(empty context)
//   :150-152  one byte -> Err
//   :154-160  count = first two bytes, big-endian; count == 0 -> Err
//   :162-163  map = empty BTreeMap; offset = 2
//   :165-213  `for _ in 0..count`:
//     :166-173  fewer than 2 bytes left -> Err; key_len from two bytes; offset += 2
//     :175-178  key_end = offset + key_len; key_end > len -> Err
//     :179-180  key = utf8(bytes[offset..key_end])? (Err if not UTF-8); offset = key_end
//     :182-189  fewer than 2 bytes left -> Err; val_len from two bytes; offset += 2
//     :191-194  val_end = offset + val_len; val_end > len -> Err
//     :195-196  value = utf8(bytes[offset..val_end])?; offset = val_end
//     :198-211  if the map has a last key: key == last -> Err (duplicate); key < last -> Err (order)
//     :212      map.insert(key, value)
//   :215-223  offset != len -> Err (trailing bytes)
//   :225      Ok(Self(map))
// `utf8` (:230-239) is `std::str::from_utf8(bytes)` then `to_owned`, or a Validation error.
// Every `Err` in both functions has `Kind::Validation` (the `Err` returns at :101, :113, :125, :151,
// :156, :167, :177, :183, :193, :200, :206, :216, and in `utf8` :233).
// Code reading (part of H_MODEL_MATCH): in these two functions there is no `unsafe`, no `unwrap` or
// `expect`, and no `[..]` index that is not guarded by a length test earlier in the same iteration;
// the guards are the tests the executable model checks. This is not a panic-freedom claim for the
// shipped code.
// Other ways in: `insert` (:31) and the `From<..String..>` impls take `String`s; `try_insert_utf8` (:40) and
// `TryFrom<BTreeMap<Vec<u8>, Vec<u8>>>` (:241-253) validate UTF-8 through `utf8`. Callers
// (code reading, grep): `to_bytes` in `compute_aad` (branch_key_wrap.rs :68) and in the raw AES keyring
// (raw_aes_keyring.rs :405, :438); `from_bytes` in the ESDK header reader (esdk/src/message/
// encryption_context.rs :19, called at v1_header_body.rs :231 and v2_header_body.rs :157).
//
// =============================================================================
// WHAT IS PROVED (relative to the model and to header section 4). Evidence level: PROVED (model).
// =============================================================================
// `U` below is any type that implements the UTF-8 hook `Utf8Check` (A_UTF8_HOOK): the statements hold
// for every hook, so for std's test too, if std's test is a pure function of the bytes.
//   R1  theorem_dec_iff                 for every byte string b and list l: dec(b) == Some(l) exactly
//                                       when ctx_wf(l), ser_ok(l) and b == ser(l). (`ctx_wf`: every
//                                       key and value passes the hook, and the keys are strictly
//                                       ascending, so no key repeats. `ser_ok`: count, key lengths
//                                       and value lengths are below 2^16.)
//   R2  theorem_roundtrip               ctx_wf(l) and ser_ok(l) give dec(ser(l)) == Some(l).
//   R3  theorem_canonical               dec(b) == Some(l) gives ctx_wf(l), ser_ok(l) and ser(l) == b:
//                                       the accepted bytes are the bytes `to_bytes` writes back.
//   R4  theorem_one_encoding_per_context  two inputs that decode to the same list are equal.
//       theorem_ser_injective_wf        ser is injective on well-formed encodable lists.
//   R5  theorem_empty_context           the empty context decodes from the empty input and from no
//                                       other input; `00 00` is rejected.
//       theorem_decoded_is_encodable    whatever `dec` returns, `to_bytes` can write.
//   R6  theorem_encoded_list_accepted_iff_wf   for an encodable list l, dec(ser(l)) is Some(l) when l
//                                       is well-formed and None when it is not. This covers every
//                                       violation of the context rules in any position. Named cases:
//       lemma_reject_repeated_key       a repeated key at any two positions        (code :199, :205)
//       lemma_reject_descending_pair    a key below an earlier key, adjacent or not (code :205)
//       lemma_reject_bad_utf8           a key or a value that fails the hook        (code :179, :195)
//   R7  inputs that are not the encoding of any list, by kind
//       lemma_reject_trailing_bytes     bytes after the last entry (non-empty list)  (code :215-223)
//       lemma_reject_truncated          every proper non-empty prefix of the encoding of a non-empty
//                                       well-formed encodable context
//       lemma_reject_zero_count         a count of 0 followed by anything            (code :155-160)
//       lemma_reject_one_byte           a single byte                                (code :150-152)
//       lemma_reject_count_too_large    a count above the number of entries present  (code :166-171)
//       lemma_reject_count_too_small    a count below the number of entries present  (code :215-223)
//       lemma_reject_key_length_overflow, lemma_reject_value_length_overflow,
//       lemma_reject_first_key_length_overflow, lemma_reject_max_key_length
//                                       a length field that claims more bytes than the input has,
//                                       including 65535                              (code :176, :192)
//   R8  the key order. lemma_lex_irrefl, lemma_lex_asymm, lemma_lex_trans, lemma_lex_total: `lex_lt` is
//       a strict total order. lemma_order_ok_iff_above: the code's two rejections (equal, smaller)
//       leave exactly "above the previous key". lemma_chain_iff: the loop's per-entry tests passed
//       exactly when the list is well-formed and every key is above the previous key before the first.
//   R9  theorem_wf_lists_equal_by_lookup   two well-formed lists that give the same value for every
//       lookup key are equal; lemma_lookup_finds_entry: in a well-formed list each entry is found by
//       its key.
//   R10 executable models, checked by Verus against the specs (`from_bytes_exec` and
//       `decode_then_encode_exec` have no precondition except H_SLICE_LEN on the length of the input
//       slice; `to_bytes_exec` has none):
//       from_bytes_exec                 any bytes: no panic, no out-of-range index, no overflow, no
//                                       underflow; Some(v) exactly when dec is Some, with the same
//                                       entries, None exactly when dec is None.
//       to_bytes_exec (COPY from T10)   Some exactly when ser_ok, with bytes ser(list).
//       lex_lt_exec                     returns lex_lt on two slices.
//       decode_then_encode_exec         accepted bytes come back unchanged through `to_bytes_exec`.
//       encode_then_decode_exec         a well-formed encodable list comes back through
//                                       `from_bytes_exec` with the same entries.
//   R11 witness_* (SECTION 12)          the statements are not vacuous: `AsciiCheck` is a concrete
//                                       hook; concrete accepted and rejected inputs, among them the
//                                       two BUG-03 reproducer byte strings, the empty key and value,
//                                       trailing byte, bad UTF-8 (0xFF), duplicate key, count too
//                                       large, key length 65535, and the limits of `ser_ok`.
//
// =============================================================================
// WHAT IS NOT PROVED / WHAT THIS DOES NOT SHOW
// =============================================================================
//   * That the shipped code has any of these properties (model level only). H_MODEL_MATCH is code
//     reading. The code run in header section 8 is evidence on 31.9 million inputs, not a proof.
//   * That TM-MPL-013 or TM-MPL-017 is mitigated. TM-MPL-013 (AAD consistency depends on the
//     serialization being deterministic): the model encoder is a function and the decoder accepts only
//     its output; that does not show that wrap and unwrap are given the same context, or that AES-GCM
//     binds it (T10 and T04 areas). TM-MPL-017 (bound context must survive the round trip): the model
//     round trip loses nothing of a well-formed context; it does not show that the reproduced context,
//     the merge (T12), the ESDK header or the AAD of any message equals the encrypt-side context.
//   * What `std::str::from_utf8` accepts. The model does not define UTF-8 (A_UTF8_HOOK). "Invalid UTF-8
//     is rejected" is proved as "whatever the hook rejects is rejected". The concrete `AsciiCheck` is
//     not UTF-8.
//   * `BTreeMap`, `String` comparison and equality, `insert`, `last_key_value` and iteration order
//     (H_BTREE_LIST, A_STR_ORD): read from std, not proved. Equality of two contexts (`BTreeMap ==`)
//     is taken to be equality of their entry lists (H_BTREE_LIST); `theorem_wf_lists_equal_by_lookup`
//     adds that such lists are also determined by `get`.
//   * The other `EncryptionContext` API (`insert`, `remove`, `extend`, the `From` and `TryFrom`
//     impls, `iter`, `Debug`). H_STRING_VALID reads that each yields `String` keys and values.
//   * Error kind, error text, error cause, and which error is returned when several checks fail: the
//     model has one failure value, `None` (H_ERR_ONE_KIND).
//   * The ESDK's own serializer `write_aad` (esdk/src/message/encryption_context.rs :87-122), which
//     writes the same layout without calling `to_bytes`, and the ESDK header length field. The round
//     trip here is `to_bytes` then `from_bytes`, not `write_aad` then `from_bytes`.
//   * Panic freedom, memory use or run time of the shipped functions. Allocation failure (A_ALLOC).
//   * That the spec is right. Whether keys may be empty (observation O1).
//   * Timing. Contexts are not secret; comparison time is not considered.
//
// =============================================================================
// 1. SOURCE MODELED  (repo esdk-native-mpl, branch MPL-Verus, HEAD 8ab6f59; mpl/, prim/, esdk/ unchanged by this work)
// =============================================================================
//   mpl/src/structures/encryption_context.rs (md5 27cf55faba5c8f4fbc4c391aa527defd)
//     :14-16    `#[derive(Clone, Default, PartialEq, Eq)] pub struct EncryptionContext(BTreeMap<String, String>)`, private field
//     :91-137   to_bytes     :145-226 from_bytes     :230-239 utf8
//   mpl/tests/test_encryption_context.rs (md5 11867e5289066c02996ea5b687f1637e), 45 tests (run: 45
//     passed). Tests, not proofs: the BUG-03 regression tests are listed in header section 6.
//   spec/framework/structures.md (md5 b1613175d19ab201486fc6383aba70f0; spec submodule e833453)
//     :135-146 Serialization (empty -> empty :137-138; the form :140-146), :148-151 count (MUST be
//     greater than 0), :153-160 entries (:157 no duplicate entries, :159-160 sorted by key, ascending,
//     by UTF-8 binary value), :162-170 the entry table (2-byte length, bytes, 2-byte length, bytes)
//   Read for callers only (not modeled): mpl/src/aws_kms/branch_key_wrap.rs :68; mpl/src/keyring/
//     raw_aes_keyring.rs :405, :438; esdk/src/message/encryption_context.rs :13-21 (`read_encryption_context`,
//     md5 fe1dfaeebbea1f88a1313b7f92e3543e) and :87-122 (`write_aad`)
//   Models copied from earlier proofs: t10_compute_aad_uuid.rs (md5 recorded in the run notes),
//     t20_raw_aes_provider_info.rs (`bytes_eq`)
//
// =============================================================================
// 2. CORRESPONDENCE TABLE (model item  <->  shipped code), copies, and dropped branches
// =============================================================================
//   model                     shipped
//   ------------------------  -------------------------------------------------------------------
//   Bytes = Seq<u8>           `&[u8]`, `Vec<u8>`, and `String` through `as_bytes()` (A_BYTES)
//   EcList                    the (key, value) pairs of `for (key, value) in &self.0` (:111), in
//                             ascending key order (H_BTREE_LIST)
//   Utf8Check::ok / check     `utf8` (:230-239), `std::str::from_utf8` (A_UTF8_HOOK)
//   be16_val                  `u16::from_be_bytes([a, b])` (:154, :172, :188). New. Proved the
//                             inverse of `be16` (lemma_be16_val_of_be16, lemma_be16_of_be16_val)
//   be16                      `u16::to_be_bytes` (:109, :121, :133). COPIED from t10 :323
//   enc_entry                 one loop pass of to_bytes (:112-134). COPIED from t10 :329
//   entries_ok, ser_ok        the three `u16::try_from` tests (:100, :112, :124). COPIED from t10 :334, :351
//   ser_entries, ser          to_bytes on Ok (:91-137). COPIED from t10 :340, :357
//   lex_lt                    `key < *previous` on `String`s (:205) (A_STR_ORD). New
//   order_ok                  the two rejections :199 (equal) and :205 (smaller). New. `above` is the
//                             mathematical form, equal to it (lemma_order_ok_iff_above)
//   parse_entry               one loop pass of from_bytes up to the order test (:166-196). New
//   parse_n                   the loop :165-213; `map.insert` (:212) is `seq![e] + ..`. New
//   dec                       from_bytes (:145-226), `None` is any `Err`. New
//   chain, ctx_wf             the per-pass tests as a predicate; the shape of a `BTreeMap<String,
//                             String>` read as its list (H_BTREE_LIST, H_STRING_VALID). New
//   lookup                    `BTreeMap::get`. New
//   from_bytes_exec           from_bytes :145-226. `bytes[offset..key_end]` is vstd `slice_subrange`;
//                             `utf8(..)?` is `U::check`; `map.insert` is `Vec::push`;
//                             `map.last_key_value()` is the last Vec element; `key == *previous` is
//                             `bytes_eq`; `key < *previous` is `lex_lt_exec`; `for _ in 0..count` is a
//                             `while` over `usize`. New
//   to_bytes_exec             to_bytes :91-137. COPIED from t10 :1598 (body unchanged, `pub` added)
//   ec_view, push_be16        COPIED from t10 :1580, :1584 (unchanged)
//   bytes_eq                  COPIED from t20 :840 (unchanged)
//   lemma_ser_entries_append  COPIED from t10 :418 (unchanged)
//   Copies are text-compared to their sources by .agents/tasks/mpl-batch5-proofs/t15-copy-check.py.
//   DROPPED OR ABSTRACTED branches (every one):
//     * every `Err(..)` is `None`: error kind, text and cause are not modeled (H_ERR_ONE_KIND)
//     * the error text `format!` calls (:103-106, :115-118, :127-130, :202, :218-221). Only the
//       arithmetic `bytes.len() - offset` of :220 is kept (`_left` in from_bytes_exec) so that Verus
//       checks it cannot underflow
//     * `utf8` is the hook, not UTF-8 (A_UTF8_HOOK)
//     * `BTreeMap` is a list; `map.insert` is an append, valid because the key is strictly above the
//       last one by then (so `insert` never replaces a value) (H_BTREE_LIST)
//     * `u16::try_from(len)` is a comparison with 65535; `Vec::new` and `Vec::extend_from_slice` are
//       vstd's (A_VSTD, A_ALLOC)
//     * `Self::new()` and the wrapper `Self(map)` are the list itself
//     * the rest of the type (`insert`, `try_insert_utf8`, `get`, `remove`, `iter`, the conversions)
//
// =============================================================================
// 3. WHAT IS SPEC-DERIVED AND WHAT IS CODE-DERIVED
// =============================================================================
// Spec-derived (spec/framework/structures.md):
//   :137-138  empty context -> empty bytes                          -> R5, `ser`
//   :140-146  non-empty: 2-byte count, then the entries             -> `ser`
//   :150-151  count MUST be greater than 0                          -> R7 (zero count), R5 (`00 00`)
//   :155-160  one or more entries, no duplicate entries, sorted by key ascending by UTF-8 binary value
//                                                                    -> `ctx_wf`, R6
//   :162-170  each entry: 2-byte key length, key, 2-byte value length, value, keys and values UTF-8
//                                                                    -> `enc_entry`, hook
// Code-derived, with no spec sentence: that the decoder must REJECT non-canonical input (the spec says
// what a serialization MUST be; a strict decoder is one reading, A_SPEC_STRICT); that trailing bytes
// are an error; that a count larger or smaller than the entries present is an error; that "no
// duplicate entries" means no repeated KEY (two entries with one key and different values are also
// rejected); that all failures are Validation errors; the order of the checks.
// So R1 to R5 are partly consistency checks of the model against the spec text. That the model is a
// correct transcription of :91-137 and :145-226 is not machine-checked (H_MODEL_MATCH); header section 8
// is a differential run of the shipped code against a Rust transliteration of `dec`.
//
// =============================================================================
// 4. HYPOTHESES AND EVIDENCE LEVELS
// =============================================================================
//  Evidence levels used in this file:
//    PROVED        machine-checked by Verus in this file, relative to the model and to the hypotheses
//    ASSUMED       taken as a premise or a definition; not proved here (A_*)
//    CODE READING  a claim about shipped code or std that Verus does not see (H_*); checked by a human
//                  reading the source at the lines named
//  No `assume`, `admit`, `external_body`, `external`, `assume_specification` or `#[verifier..]`
//  attribute is written in this file, and there is no uninterpreted spec function. The UTF-8 hook is
//  a trait, so the theorems quantify over every implementation; `AsciiCheck` is one implementation.
//  The trusted base is Verus, Z3, the vstd axioms for Seq and the vstd specs of `Vec::new`,
//  `Vec::push`, `Vec::extend_from_slice`, `Vec::as_slice`, `slice_subrange`, `slice_to_vec` and
//  indexing.
//
//  A_BYTES (ASSUMED, inherited from T10, T20, C01). Keys and values are `Seq<u8>`, the UTF-8 bytes of
//    a `String`; `String` equality is byte equality. Not machine-checked.
//  A_UTF8_HOOK (ASSUMED). `std::str::from_utf8` is a pure function of its argument bytes: it accepts a
//    fixed set of byte strings, and `to_owned` keeps the bytes. The model does not say which set. The
//    trait `Utf8Check` is that set (`ok`) and a function that computes it (`check`). Every theorem is
//    stated for every implementation, so none depends on how UTF-8 is defined. That std's test is
//    correct is std's, not shown.
//  A_STR_ORD (ASSUMED, from the std documentation). `String` `==` and `<` compare the UTF-8 bytes,
//    lexicographically, with a proper prefix smaller (`lex_lt`, `bytes_eq`). `BTreeMap<String, _>`
//    orders by the same relation. Test :485 (`test_serialize_orders_by_utf8_bytes_not_utf16_code_units`)
//    pins it for one pair of keys.
//  A_STD (ASSUMED). `u16::from_be_bytes` and `u16::to_be_bytes` are the big-endian value and its
//    inverse (the models `be16_val` and `be16` are proved inverse to each other, std is not proved);
//    `u16::try_from(usize)` is Ok exactly for values up to 65535; `usize::from(u16)` is the value.
//  A_ALLOC (ASSUMED). Allocation succeeds. `Vec::new` and `Vec::push` are as vstd specifies.
//  A_VSTD (ASSUMED). Verus, Z3, the vstd Seq axioms and the vstd specs named above.
//  A_SPEC_STRICT (ASSUMED reading of the spec, not proved). "MUST NOT contain duplicate entries" is
//    read as "no repeated key", and "sorted, in ascending order" as strictly ascending. The code is at
//    least this strict (:199, :205). No theorem depends on how the spec is read; `ctx_wf` is defined by
//    the code's behavior and compared with the spec in header section 3.
//  H_MODEL_MATCH (CODE READING). `dec`, `parse_n`, `parse_entry`, `ser` and the two executable functions
//    perform, in the same order, the operations of :91-137 and :145-226. This includes the reading that
//    the two functions have no `unsafe`, no `unwrap` or `expect`, and no `[..]` index without an earlier
//    length test (see "WHAT THE CODE DOES"); that reading is not a panic-freedom claim for the shipped code.
//    Checked by reading, and by the differential run of header section 8 (31.9 million inputs, no
//    difference); not machine-checked.
//  H_BTREE_LIST (CODE READING). `BTreeMap<String, String>` keeps unique keys and iterates in ascending
//    key order. So `to_bytes` walks the sorted entry list of the context; `map.last_key_value()` is the
//    entry with the largest key; `map.insert(key, value)` for a key above the largest key puts the
//    entry at the end; `==` on two maps compares their entry lists in order. Hence a context IS its
//    strictly ascending list, and the list `from_bytes` builds is the list of entries it read.
//  H_STRING_VALID (CODE READING). Every key and value inside a context is a Rust `String`, so valid
//    UTF-8, so it passes the real UTF-8 test. The struct field is private (:16). Every way to add an entry
//    takes `String`s (`insert` :31, the `From<..>` impls, `Extend`) or validates bytes with `utf8`
//    (`try_insert_utf8` :40-44, `TryFrom<BTreeMap<Vec<u8>, Vec<u8>>>` :241-253). This is why the
//    well-formedness predicate `ctx_wf` can require the hook on every entry.
//  H_SLICE_LEN (CODE READING, Rust). A slice or a `Vec` has at most isize::MAX bytes. This is the
//    `requires` of `from_bytes_exec` and of `encode_then_decode_exec`. With it, `offset + 2` and
//    `offset + 65535` cannot overflow `usize`. It is a precondition of the model, not a proof about the
//    allocator.
//  H_PURE (CODE READING). `to_bytes` and `from_bytes` read no state (no global, no clock, no I/O); the
//    result depends only on the argument. So "one byte string gives at most one context" holds for the
//    shipped function as it does for the model function `dec`.
//  H_ERR_ONE_KIND (CODE READING). The `Err` returns listed in "WHAT THE CODE DOES" are all
//    `Kind::Validation`; the model has one failure value. Read at the lines named there.
//
// =============================================================================
// 5. FINDINGS AND OBSERVATIONS
// =============================================================================
//  F0 (no gap). The fixed `from_bytes` accepts no input that is not the exact output of `to_bytes` for
//    the context it returns (R3), for the model, and the differential run found no input where the
//    shipped function differs from the model or where an accepted input does not re-encode to itself.
//    No EXPECTED_FAIL obligation exists. None was invented. BUG-03 was fixed in the code (e9bde48):
//    the fix added the order check (:205); the repeated-key check (:199) was there before; UTF-8
//    rejection is the related observation in the BUG-03 report. R6 states these rejections for the
//    model; it does not fix or close anything in the code.
//  O1 (observation, not a gap). The empty key and the empty value are accepted (key length 0:
//    `witness_empty_key_and_value`; test :468 `test_deserialize_accepts_empty_key_length_currently_unenforced`).
//    The spec table does not require a non-empty key. Each has exactly one encoding, so canonicity is
//    not affected. Whether empty keys should be allowed is a question for the spec owner.
//  O2 (observation). "No duplicate entries" is enforced as "no repeated key": two entries with the same
//    key and different values are rejected (:199 compares keys only). A map cannot hold two values for
//    one key, so this is the reading a map-valued context needs.
//  O3 (observation, scope). The decoder has a production caller: the ESDK header reader
//    (esdk/src/message/encryption_context.rs :19), reached from both header versions
//    (v1_header_body.rs :231, v2_header_body.rs :157). `to_bytes` has three: `compute_aad`
//    (branch_key_wrap.rs :68) and the raw AES keyring's `on_encrypt` and `on_decrypt` (:405, :438). The
//    ESDK writes its header context with its own function (`write_aad`, not modeled), so the
//    `to_bytes`/`from_bytes` round trip is not the header's write-then-read path. This is a limit of
//    what T15 covers, not a gap in the code.
//  O4 (observation). A context that `to_bytes` cannot write (more than 65535 entries, or a key or value
//    above 65535 bytes) is an `Err` from `to_bytes`, never a truncated byte string (R10, `to_bytes_exec`;
//    `witness_unencodable`). Such a context can be built through `insert`; the decoder never returns one
//    (`theorem_decoded_is_encodable`).
//  O5 (observation). The key order is the order of the UTF-8 bytes. Test :485 pins one pair of keys
//    where that order differs from the order of UTF-16 code units. The model orders raw bytes (A_STR_ORD).
//  Target-text check (YAML VR-2026-T15): "to_bytes returns Ok exactly when |ec| <= 65535 and every key
//    and value <= 65535 bytes" is `to_bytes_exec` (R10). "to_bytes is injective" is `theorem_ser_injective_wf`
//    for well-formed lists and T10's R1 for all lists. "from_bytes(to_bytes(ec)) == Ok(ec)" is R2. "from_bytes(b)
//    == Ok(ec) => ser(ec) == b" is R3. "from_bytes accepts empty keys" is O1, an open question for the
//    owner, as the YAML says.
//
// =============================================================================
// 6. BUG-03 AND ITS REGRESSION TESTS
// =============================================================================
// docs/mpl-bug-reports/BUG-03-encryption-context-deserialize-accepts-unsorted.md: `from_bytes` once
// accepted entries in any order, so two byte strings gave one context. Fixed on main in e9bde48 (#98).
// The fix added the order check (smaller key, :205). The repeated-key check (:199) was already there
// before the fix, and the report names non-UTF-8 input (`utf8`) as a related observation, not as part
// of the finding. The model has the fixed behavior (all three checks). The
// report's two byte strings are `witness_bug03_unsorted_and_sorted` (descending rejected, ascending
// accepted). Tests in mpl/tests/test_encryption_context.rs that pin the fixed behavior (run: all 45
// pass): :46 `test_duplicate_key_rejected_on_deserialize`, :68 `test_out_of_order_keys_rejected_on_deserialize`,
// :92 `test_key_value_pair_count_must_be_greater_than_zero`, :409 and :420 `test_deserialize_rejects_trailing_bytes*`,
// :502 and :509 `test_deserialize_rejects_invalid_utf8_key` and `..._value`, :79 `test_round_trip_preserves_all_entries`,
// :485 `test_serialize_orders_by_utf8_bytes_not_utf16_code_units`. R6 and R7 state these cases for all
// inputs of the kind, not for one example each.
//
// =============================================================================
// 7. OVERLAP
// =============================================================================
//  Mahnush_Verus (origin/Mahnush_Verus, tip 8d6381e; .agents/tasks/mpl-batch5-proofs/t15-run-notes.md): no
//    duplicate. The ref has no `verus!` in mpl/, no verus-proofs/ directory and no T15 entry, and
//    encryption_context.rs and its tests are identical to this branch (plain Rust there). Closest item:
//    verification/io_stream_aligned.rs SECTION 8 (:782-899), a Verus model of the ESDK's OLD stream parser
//    `read_canonical_ec` (a function that no longer exists in the code: header reading now calls
//    `EncryptionContext::from_bytes`, and the ref's own docs call that model obsolete). It reads a stream
//    through a `ByteReader`, models UTF-8 as an uninterpreted predicate `utf8_valid` behind an
//    `external_body` wrapper `utf8_check` (:840). It proves totality, the empty-context short-circuit,
//    rejection of non-UTF-8 input and that the pair loop ends, and keeps no entries. It has no order,
//    repeated-key, trailing-bytes or count check, no encoder and no round trip. It is a different function and a
//    different property. T15 models `from_bytes` and `to_bytes` themselves.
//  This repository: T10 (copies of the encoding model and `to_bytes_exec`, header section "NEW IN T15"),
//    T20 (`bytes_eq` only), T12 (none). T13 and T14 do not model this codec. T15 duplicates none of them.
//
// =============================================================================
// 8. CODE RUN (evidence, not a proof)
// =============================================================================
// A scratch crate outside the repository (.agents/tasks/mpl-batch5-proofs/t15-diff-run.rs, with its
// Cargo.toml and output) links the shipped crate and compares `EncryptionContext::from_bytes` and
// `to_bytes` with a Rust transliteration of `dec` and `ser` written from this file's specification, on
// 31,936,244 inputs: every byte string up to length 9 over {00, 01, 02, 61, 62, FF}, every byte string up
// to length 3, 3,000,000 random sorted or unsorted lists serialized and then mutated (flip, delete,
// insert, append, truncate), plus 500,000 contexts built through the API and the u16 limits (65535 and
// 65536 byte values, 65535 entries and one more). Result: shipped and model agree on every input; every
// accepted input re-encodes to itself; every context round trips; 504,754 inputs were accepted and
// 31,431,490 rejected. The transliteration was written from the model, so this checks that the model and
// the shipped code agree on those inputs; it does not check the model against the spec.
// =============================================================================
use vstd::prelude::*;
verus! {
// ============================================================
// SECTION 1: Types, the UTF-8 hook, and the byte-level definitions
// ============================================================
/// A byte string. Keys and values are `String`s in the code and are modeled as their bytes (A_BYTES).
pub type Bytes = Seq<u8>;
/// The encryption context as the list of (key, value) pairs that `to_bytes` walks, in the order it
/// walks them (H_BTREE_LIST). COPIED from t10_compute_aad_uuid.rs :312 (`EcList`), same shape.
pub type EcList = Seq<(Bytes, Bytes)>;
/// The UTF-8 test `utf8()` (:230-239, `std::str::from_utf8`) is a hook (A_UTF8_HOOK). The model does not
/// define UTF-8. Every statement about the decoder is made for EVERY type `U` that implements this
/// trait, so it holds for the real UTF-8 test and for any other test. `ok` is the set of byte strings
/// the test accepts; `check` is a function that computes it. The trait promises only that `check`
/// agrees with `ok`. `ok` is a pure function of the bytes (A_UTF8_HOOK). It is used for keys and values
/// alike, as in the code (the two calls at :179 and :195 differ only in the field name in the error).
pub trait Utf8Check {
    spec fn ok(b: Bytes) -> bool;
    fn check(b: &[u8]) -> (r: bool)
        ensures
            r == Self::ok(b@),
    ;
}
/// `u16::to_be_bytes` for 0 <= n < 65536. COPIED from t10_compute_aad_uuid.rs :323 (`be16`), unchanged.
pub open spec fn be16(n: int) -> Bytes {
    seq![(n / 256) as u8, (n % 256) as u8]
}
/// `u16::from_be_bytes([a, b])` (:154, :172, :188): the value of two bytes read big-endian. New here.
/// Defined for every sequence; the result is meaningful only when `s.len() == 2`.
pub open spec fn be16_val(s: Bytes) -> int
    recommends
        s.len() == 2,
{
    (s[0] as int) * 256 + (s[1] as int)
}
/// One entry as `to_bytes` writes it: key_len (2) || key || val_len (2) || value (:111-134).
/// COPIED from t10_compute_aad_uuid.rs :329 (`enc_entry`), unchanged.
pub open spec fn enc_entry(e: (Bytes, Bytes)) -> Bytes {
    be16(e.0.len() as int) + (e.0 + (be16(e.1.len() as int) + e.1))
}
/// Every key and value is shorter than 2^16 (the two `u16::try_from` checks, :112, :124).
/// COPIED from t10 :334 (`entries_ok`), unchanged.
pub open spec fn entries_ok(ec: EcList) -> bool {
    forall|i: int|
        0 <= i < ec.len() ==> (#[trigger] ec[i]).0.len() < 65536 && ec[i].1.len() < 65536
}
/// The entries, in order, one after the other. COPIED from t10 :340 (`ser_entries`), unchanged.
pub open spec fn ser_entries(ec: EcList) -> Bytes
    decreases ec.len(),
{
    if ec.len() == 0 {
        Seq::empty()
    } else {
        enc_entry(ec[0]) + ser_entries(ec.skip(1))
    }
}
/// `to_bytes` returns Ok exactly when the count and every length fit in u16 (:100, :112, :124).
/// COPIED from t10 :351 (`ser_ok`), unchanged.
pub open spec fn ser_ok(ec: EcList) -> bool {
    ec.len() < 65536 && entries_ok(ec)
}
/// `to_bytes` on Ok (:91-137): empty for an empty context (:92-94), otherwise count (2) then the
/// entries. COPIED from t10 :357 (`ser`), unchanged. This is also the layout of the spec table
/// (structures.md :137-141, :143-146, :165-170), see the correspondence table.
pub open spec fn ser(ec: EcList) -> Bytes {
    if ec.len() == 0 {
        Seq::empty()
    } else {
        be16(ec.len() as int) + ser_entries(ec)
    }
}
// ============================================================
// SECTION 2: The key order (std `str` comparison, A_STR_ORD)
// ============================================================
/// `a < b` on `String` (:205): lexicographic on the UTF-8 bytes, a proper prefix is smaller.
/// A_STR_ORD: this is what `impl Ord for str` does (std documentation), and it is also what the
/// `BTreeMap<String, _>` iterates in (H_BTREE_LIST). New here.
pub open spec fn lex_lt(a: Bytes, b: Bytes) -> bool
    decreases a.len(),
{
    if a.len() == 0 {
        b.len() > 0
    } else if b.len() == 0 {
        false
    } else if a[0] < b[0] {
        true
    } else if a[0] > b[0] {
        false
    } else {
        lex_lt(a.skip(1), b.skip(1))
    }
}
/// The acceptance test of one entry against the previous key (:198-211): the code rejects when
/// `key == *previous` (:199) and when `key < *previous` (:205), and accepts otherwise. With no previous
/// entry (`map.last_key_value()` is `None`) there is no check. New here, written the way the code is.
pub open spec fn order_ok(prev: Option<Bytes>, k: Bytes) -> bool {
    match prev {
        None => true,
        Some(p) => !(k == p) && !lex_lt(k, p),
    }
}
/// `k` is above `prev` in the key order (no previous key: always true). The mathematical form of
/// `order_ok`, equal to it by `lemma_order_ok_iff_above`.
pub open spec fn above(prev: Option<Bytes>, k: Bytes) -> bool {
    match prev {
        None => true,
        Some(p) => lex_lt(p, k),
    }
}
// ============================================================
// SECTION 3: The decoder as a specification (code-shaped), and the well-formed contexts
// ============================================================
/// Both strings of an entry pass the UTF-8 hook.
pub open spec fn entry_ok<U: Utf8Check>(e: (Bytes, Bytes)) -> bool {
    U::ok(e.0) && U::ok(e.1)
}
/// One entry read from the front of `b` (:166-196): key length (:166-173), key (:175-180: length
/// check :176, then the UTF-8 hook :179), value length (:182-189), value (:191-196: length check
/// :192, then the UTF-8 hook :195). Returns the entry and the rest of `b`. `None` is each `return Err`
/// or `?` in that stretch. Each test on `offset` and `bytes.len()` (:166, :176, :182, :192) is written
/// on the remaining bytes (`b.len() < k`), the same test when `b` is `bytes[offset..]`.
pub open spec fn parse_entry<U: Utf8Check>(b: Bytes) -> Option<((Bytes, Bytes), Bytes)> {
    if b.len() < 2 {
        None
    } else {
        let kl = be16_val(b.subrange(0, 2));
        if b.len() < 2 + kl {
            None
        } else {
            let key = b.subrange(2, 2 + kl);
            if !U::ok(key) {
                None
            } else {
                let r1 = b.subrange(2 + kl, b.len() as int);
                if r1.len() < 2 {
                    None
                } else {
                    let vl = be16_val(r1.subrange(0, 2));
                    if r1.len() < 2 + vl {
                        None
                    } else {
                        let val = r1.subrange(2, 2 + vl);
                        if !U::ok(val) {
                            None
                        } else {
                            Some(((key, val), r1.subrange(2 + vl, r1.len() as int)))
                        }
                    }
                }
            }
        }
    }
}
/// The loop of `from_bytes` (:165-213) run for `n` more entries from `b`, with `prev` the last key
/// inserted so far (`map.last_key_value()`, :198). Returns the entries read, in order, and the rest of
/// `b`. After `parse_entry` comes the order test, then the next iteration. `map.insert` (:212) of a key
/// above the last one appends it (H_BTREE_LIST), so the map is the list of entries in read order.
pub open spec fn parse_n<U: Utf8Check>(b: Bytes, n: nat, prev: Option<Bytes>) -> Option<
    (EcList, Bytes),
>
    decreases n,
{
    if n == 0 {
        Some((Seq::empty(), b))
    } else {
        match parse_entry::<U>(b) {
            None => None,
            Some((e, rest)) => {
                if !order_ok(prev, e.0) {
                    None
                } else {
                    match parse_n::<U>(rest, (n - 1) as nat, Some(e.0)) {
                        None => None,
                        Some((l, r)) => Some((seq![e] + l, r)),
                    }
                }
            },
        }
    }
}
/// `EncryptionContext::from_bytes` (:145-226) as one function of the input bytes. `None` is any
/// `Err`. `Some(l)` is `Ok` with the context whose sorted entry list is `l`. Branches:
///   :146-148  empty input -> the empty context
///   :150-152  fewer than 2 bytes -> Err
///   :154-160  count = first two bytes; count == 0 -> Err
///   :162-213  the loop (`parse_n`)
///   :215-223  bytes left over -> Err
///   :225      Ok
pub open spec fn dec<U: Utf8Check>(b: Bytes) -> Option<EcList> {
    if b.len() == 0 {
        Some(Seq::empty())
    } else if b.len() < 2 {
        None
    } else {
        let c = be16_val(b.subrange(0, 2));
        if c == 0 {
            None
        } else {
            match parse_n::<U>(b.subrange(2, b.len() as int), c as nat, None) {
                None => None,
                Some((l, rest)) => if rest.len() == 0 {
                    Some(l)
                } else {
                    None
                },
            }
        }
    }
}
/// The chain of per-entry tests of the loop, as a predicate on the entry list: from the previous key
/// `prev`, every entry passes the UTF-8 hook and the order test, one after the other.
pub open spec fn chain<U: Utf8Check>(prev: Option<Bytes>, l: EcList) -> bool
    decreases l.len(),
{
    if l.len() == 0 {
        true
    } else {
        entry_ok::<U>(l[0]) && order_ok(prev, l[0].0) && chain::<U>(Some(l[0].0), l.skip(1))
    }
}
/// A well-formed context, stated directly: every key and value passes the UTF-8 hook (a `String` is
/// valid UTF-8, H_STRING_VALID) and the keys are strictly ascending, so no key repeats
/// (H_BTREE_LIST). This is the shape of a `BTreeMap<String, String>` read as its entry list.
pub open spec fn ctx_wf<U: Utf8Check>(l: EcList) -> bool {
    &&& forall|i: int| 0 <= i < l.len() ==> entry_ok::<U>(#[trigger] l[i])
    &&& forall|i: int, j: int|
        0 <= i < j < l.len() ==> lex_lt((#[trigger] l[i]).0, (#[trigger] l[j]).0)
}
/// The list as a lookup, `BTreeMap::get` (first match; for a well-formed list there is at most one).
pub open spec fn lookup(l: EcList, k: Bytes) -> Option<Bytes>
    decreases l.len(),
{
    if l.len() == 0 {
        None
    } else if l[0].0 == k {
        Some(l[0].1)
    } else {
        lookup(l.skip(1), k)
    }
}
// ============================================================
// SECTION 4: Lemmas about the key order
// ============================================================
pub proof fn lemma_lex_irrefl(a: Bytes)
    ensures
        !lex_lt(a, a),
    decreases a.len(),
{
    if a.len() > 0 {
        lemma_lex_irrefl(a.skip(1));
    }
}
pub proof fn lemma_lex_trans(a: Bytes, b: Bytes, c: Bytes)
    requires
        lex_lt(a, b),
        lex_lt(b, c),
    ensures
        lex_lt(a, c),
    decreases a.len(),
{
    if a.len() > 0 && b.len() > 0 && c.len() > 0 {
        if a[0] == b[0] && b[0] == c[0] {
            lemma_lex_trans(a.skip(1), b.skip(1), c.skip(1));
        }
    }
}
/// Either `a < b`, `a == b` or `b < a`.
pub proof fn lemma_lex_total(a: Bytes, b: Bytes)
    ensures
        lex_lt(a, b) || a == b || lex_lt(b, a),
    decreases a.len(),
{
    if a.len() > 0 && b.len() > 0 && a[0] == b[0] {
        lemma_lex_total(a.skip(1), b.skip(1));
        if a.skip(1) == b.skip(1) {
            assert(a =~= b) by {
                assert(a[0] == b[0]);
                assert(a.skip(1) =~= b.skip(1));
                assert forall|i: int| 0 <= i < a.len() implies a[i] == b[i] by {
                    if i > 0 {
                        assert(a.skip(1)[i - 1] == a[i]);
                        assert(b.skip(1)[i - 1] == b[i]);
                    }
                }
            }
        }
    }
}
pub proof fn lemma_lex_asymm(a: Bytes, b: Bytes)
    requires
        lex_lt(a, b),
    ensures
        !lex_lt(b, a),
{
    if lex_lt(b, a) {
        lemma_lex_trans(a, b, a);
        lemma_lex_irrefl(a);
    }
}
/// The code's two rejections (equal, smaller) leave exactly "above": `order_ok` is `above`.
pub proof fn lemma_order_ok_iff_above(prev: Option<Bytes>, k: Bytes)
    ensures
        order_ok(prev, k) == above(prev, k),
{
    if let Some(p) = prev {
        lemma_lex_total(p, k);
        if lex_lt(p, k) {
            lemma_lex_asymm(p, k);
            lemma_lex_irrefl(p);
            assert(k != p) by {
                if k == p {
                    lemma_lex_irrefl(p);
                }
            }
        }
        if k == p {
            lemma_lex_irrefl(p);
        }
        if lex_lt(k, p) {
            lemma_lex_asymm(k, p);
        }
    }
}
// ============================================================
// SECTION 5: Lemmas about the byte codec
// ============================================================
pub proof fn lemma_be16_val_of_be16(n: int)
    requires
        0 <= n < 65536,
    ensures
        be16(n).len() == 2,
        be16_val(be16(n)) == n,
{
    assert((n / 256) as u8 as int == n / 256) by (nonlinear_arith)
        requires
            0 <= n < 65536,
    ;
    assert((n % 256) as u8 as int == n % 256) by (nonlinear_arith)
        requires
            0 <= n < 65536,
    ;
    assert((n / 256) * 256 + (n % 256) == n) by (nonlinear_arith);
}
/// Two bytes are the encoding of the number they read as.
pub proof fn lemma_be16_of_be16_val(s: Bytes)
    requires
        s.len() == 2,
    ensures
        0 <= be16_val(s) < 65536,
        be16(be16_val(s)) == s,
{
    let v = be16_val(s);
    assert(0 <= v < 65536) by (nonlinear_arith)
        requires
            v == (s[0] as int) * 256 + (s[1] as int),
            0 <= s[0] as int <= 255,
            0 <= s[1] as int <= 255,
    ;
    assert(v / 256 == s[0] as int) by (nonlinear_arith)
        requires
            v == (s[0] as int) * 256 + (s[1] as int),
            0 <= s[0] as int <= 255,
            0 <= s[1] as int <= 255,
    ;
    assert(v % 256 == s[1] as int) by (nonlinear_arith)
        requires
            v == (s[0] as int) * 256 + (s[1] as int),
            0 <= s[0] as int <= 255,
            0 <= s[1] as int <= 255,
    ;
    assert(be16(v) =~= s);
}
/// The decoder's `parse_entry` on the bytes of one entry followed by anything: it returns that entry
/// and the rest when both strings pass the hook, and None when one does not.
pub proof fn lemma_parse_entry_encoded<U: Utf8Check>(e: (Bytes, Bytes), t: Bytes)
    requires
        e.0.len() < 65536,
        e.1.len() < 65536,
    ensures
        parse_entry::<U>(enc_entry(e) + t) == (if entry_ok::<U>(e) {
            Some((e, t))
        } else {
            None::<((Bytes, Bytes), Bytes)>
        }),
{
    let k = e.0;
    let v = e.1;
    let kl = k.len() as int;
    let vl = v.len() as int;
    let b = enc_entry(e) + t;
    let r1 = be16(vl) + (v + t);
    assert(b =~= be16(kl) + (k + r1));
    assert(b.len() == 2 + kl + r1.len());
    assert(r1.len() == 2 + vl + t.len());
    lemma_be16_val_of_be16(kl);
    lemma_be16_val_of_be16(vl);
    assert(b.subrange(0, 2) =~= be16(kl));
    assert(b.subrange(2, 2 + kl) =~= k);
    assert(b.subrange(2 + kl, b.len() as int) =~= r1);
    assert(r1.subrange(0, 2) =~= be16(vl));
    assert(r1.subrange(2, 2 + vl) =~= v);
    assert(r1.subrange(2 + vl, r1.len() as int) =~= t);
}
/// If `parse_entry` returns an entry, the bytes were that entry followed by the rest, both strings
/// passed the hook, and both lengths are below 2^16 (so the entry is one `to_bytes` can write).
pub proof fn lemma_parse_entry_accepts<U: Utf8Check>(b: Bytes, e: (Bytes, Bytes), rest: Bytes)
    requires
        parse_entry::<U>(b) == Some((e, rest)),
    ensures
        b == enc_entry(e) + rest,
        e.0.len() < 65536,
        e.1.len() < 65536,
        entry_ok::<U>(e),
{
    let kl = be16_val(b.subrange(0, 2));
    lemma_be16_of_be16_val(b.subrange(0, 2));
    let r1 = b.subrange(2 + kl, b.len() as int);
    let vl = be16_val(r1.subrange(0, 2));
    lemma_be16_of_be16_val(r1.subrange(0, 2));
    assert(e.0 == b.subrange(2, 2 + kl));
    assert(e.1 == r1.subrange(2, 2 + vl));
    assert(rest == r1.subrange(2 + vl, r1.len() as int));
    assert(e.0.len() == kl);
    assert(e.1.len() == vl);
    assert(b =~= enc_entry(e) + rest) by {
        assert(be16(kl) == b.subrange(0, 2));
        assert(be16(vl) == r1.subrange(0, 2));
        assert(r1 =~= be16(vl) + (e.1 + rest));
        assert(b =~= be16(kl) + (e.0 + r1));
    }
}
/// The loop on an encoded list: `parse_n` over the entries of `l` followed by anything `t` returns
/// `l` and `t` when every test of the loop passes (`chain`), and None otherwise.
pub proof fn lemma_parse_n_encoded<U: Utf8Check>(l: EcList, t: Bytes, prev: Option<Bytes>)
    requires
        entries_ok(l),
    ensures
        parse_n::<U>(ser_entries(l) + t, l.len(), prev) == (if chain::<U>(prev, l) {
            Some((l, t))
        } else {
            None::<(EcList, Bytes)>
        }),
    decreases l.len(),
{
    if l.len() == 0 {
        assert(ser_entries(l) =~= Seq::<u8>::empty());
        assert(ser_entries(l) + t =~= t);
    } else {
        let e = l[0];
        let tail = l.skip(1);
        assert(e.0.len() < 65536 && e.1.len() < 65536);
        assert(entries_ok(tail)) by {
            assert forall|i: int| 0 <= i < tail.len() implies (#[trigger] tail[i]).0.len() < 65536
                && tail[i].1.len() < 65536 by {
                assert(tail[i] == l[i + 1]);
            }
        }
        assert(ser_entries(l) + t =~= enc_entry(e) + (ser_entries(tail) + t));
        lemma_parse_entry_encoded::<U>(e, ser_entries(tail) + t);
        lemma_parse_n_encoded::<U>(tail, t, Some(e.0));
        if entry_ok::<U>(e) && order_ok(prev, e.0) && chain::<U>(Some(e.0), tail) {
            assert(seq![e] + tail =~= l);
        }
    }
}
/// What the loop returns is what `to_bytes` would have written: the entries read, in order, are an
/// encodable list (`entries_ok`), the loop passed every test (`chain`), and the input was exactly those
/// entries followed by the rest.
pub proof fn lemma_parse_n_accepts<U: Utf8Check>(
    b: Bytes,
    n: nat,
    prev: Option<Bytes>,
    l: EcList,
    r: Bytes,
)
    requires
        parse_n::<U>(b, n, prev) == Some((l, r)),
    ensures
        l.len() == n,
        entries_ok(l),
        chain::<U>(prev, l),
        b == ser_entries(l) + r,
    decreases n,
{
    if n == 0 {
        assert(l =~= Seq::<(Bytes, Bytes)>::empty());
        assert(ser_entries(l) + r =~= r);
    } else {
        let (e, rest) = parse_entry::<U>(b).unwrap();
        let (l2, r2) = parse_n::<U>(rest, (n - 1) as nat, Some(e.0)).unwrap();
        lemma_parse_entry_accepts::<U>(b, e, rest);
        lemma_parse_n_accepts::<U>(rest, (n - 1) as nat, Some(e.0), l2, r2);
        assert(l =~= seq![e] + l2);
        assert(r == r2);
        assert(l.skip(1) =~= l2);
        assert(l[0] == e);
        assert(entries_ok(l)) by {
            assert forall|i: int| 0 <= i < l.len() implies (#[trigger] l[i]).0.len() < 65536
                && l[i].1.len() < 65536 by {
                if i > 0 {
                    assert(l[i] == l2[i - 1]);
                }
            }
        }
        assert(ser_entries(l) =~= enc_entry(e) + ser_entries(l2)) by {
            assert(ser_entries(l) == enc_entry(l[0]) + ser_entries(l.skip(1)));
        }
        assert(b =~= (enc_entry(e) + rest));
        assert(enc_entry(e) + (ser_entries(l2) + r) =~= (enc_entry(e) + ser_entries(l2)) + r);
    }
}
// ============================================================
// SECTION 6: The loop's tests are "well-formed context"
// ============================================================
/// `chain` is `ctx_wf` plus "every key is above the previous key `prev`". With no previous key,
/// `chain(None, l)` is exactly `ctx_wf(l)`. The step that matters: the code compares each key with
/// the one before it only, and strict ascent against the previous key is strict ascent against all
/// earlier keys (transitivity, `lemma_lex_trans`).
pub proof fn lemma_chain_iff<U: Utf8Check>(prev: Option<Bytes>, l: EcList)
    ensures
        chain::<U>(prev, l) <==> (ctx_wf::<U>(l) && (forall|i: int|
            0 <= i < l.len() ==> above(prev, (#[trigger] l[i]).0))),
    decreases l.len(),
{
    if l.len() > 0 {
        let tail = l.skip(1);
        lemma_chain_iff::<U>(Some(l[0].0), tail);
        lemma_order_ok_iff_above(prev, l[0].0);
        if chain::<U>(prev, l) {
            assert(ctx_wf::<U>(l)) by {
                assert forall|i: int| 0 <= i < l.len() implies entry_ok::<U>(#[trigger] l[i]) by {
                    if i > 0 {
                        assert(tail[i - 1] == l[i]);
                    }
                }
                assert forall|i: int, j: int| 0 <= i < j < l.len() implies lex_lt(
                    (#[trigger] l[i]).0,
                    (#[trigger] l[j]).0,
                ) by {
                    if i == 0 {
                        assert(tail[j - 1] == l[j]);
                    } else {
                        assert(tail[i - 1] == l[i]);
                        assert(tail[j - 1] == l[j]);
                    }
                }
            }
            assert forall|i: int| 0 <= i < l.len() implies above(prev, (#[trigger] l[i]).0) by {
                if i > 0 {
                    assert(tail[i - 1] == l[i]);
                    if let Some(p) = prev {
                        lemma_lex_trans(p, l[0].0, l[i].0);
                    }
                }
            }
        }
        if ctx_wf::<U>(l) && (forall|i: int|
            0 <= i < l.len() ==> above(prev, (#[trigger] l[i]).0)) {
            assert(ctx_wf::<U>(tail)) by {
                assert forall|i: int| 0 <= i < tail.len() implies entry_ok::<U>(
                    #[trigger] tail[i],
                ) by {
                    assert(tail[i] == l[i + 1]);
                }
                assert forall|i: int, j: int| 0 <= i < j < tail.len() implies lex_lt(
                    (#[trigger] tail[i]).0,
                    (#[trigger] tail[j]).0,
                ) by {
                    assert(tail[i] == l[i + 1]);
                    assert(tail[j] == l[j + 1]);
                }
            }
            assert forall|i: int| 0 <= i < tail.len() implies above(
                Some(l[0].0),
                (#[trigger] tail[i]).0,
            ) by {
                assert(tail[i] == l[i + 1]);
            }
            assert(above(prev, l[0].0));
            assert(entry_ok::<U>(l[0]));
        }
    }
}
pub proof fn lemma_chain_none_iff_wf<U: Utf8Check>(l: EcList)
    ensures
        chain::<U>(None, l) <==> ctx_wf::<U>(l),
{
    lemma_chain_iff::<U>(None, l);
}
// ============================================================
// SECTION 7: The accept set of the decoder (the canonical form)
// ============================================================
/// `dec` returns `Some(l)` exactly when `l` is a well-formed context that `to_bytes` can write and the
/// input is the bytes `to_bytes` writes for it. Both directions are the point:
///   (=>) every accepted input is the canonical encoding of the context it decodes to;
///   (<=) every canonical encoding of a well-formed context is accepted.
pub proof fn theorem_dec_iff<U: Utf8Check>(b: Bytes, l: EcList)
    ensures
        dec::<U>(b) == Some(l) <==> (ctx_wf::<U>(l) && ser_ok(l) && b == ser(l)),
{
    if dec::<U>(b) == Some(l) {
        lemma_dec_some_implies_canonical::<U>(b, l);
    }
    if ctx_wf::<U>(l) && ser_ok(l) && b == ser(l) {
        lemma_canonical_implies_dec_some::<U>(b, l);
    }
}
proof fn lemma_dec_some_implies_canonical<U: Utf8Check>(b: Bytes, l: EcList)
    requires
        dec::<U>(b) == Some(l),
    ensures
        ctx_wf::<U>(l),
        ser_ok(l),
        b == ser(l),
{
    if b.len() == 0 {
        assert(l =~= Seq::<(Bytes, Bytes)>::empty());
        assert(b =~= ser(l));
    } else {
        assert(b.len() >= 2);
        let c = be16_val(b.subrange(0, 2));
        assert(c != 0);
        lemma_be16_of_be16_val(b.subrange(0, 2));
        let body = b.subrange(2, b.len() as int);
        let r = parse_n::<U>(body, c as nat, None);
        assert(r is Some);
        let (l2, rest) = r.unwrap();
        assert(rest.len() == 0);
        assert(l2 == l);
        lemma_parse_n_accepts::<U>(body, c as nat, None, l2, rest);
        assert(ser_entries(l) + rest =~= ser_entries(l));
        assert(body == ser_entries(l));
        lemma_chain_none_iff_wf::<U>(l);
        assert(l.len() == c);
        assert(l.len() > 0);
        assert(b =~= b.subrange(0, 2) + body);
        assert(b.subrange(0, 2) == be16(c));
        assert(b =~= ser(l));
    }
}
proof fn lemma_canonical_implies_dec_some<U: Utf8Check>(b: Bytes, l: EcList)
    requires
        ctx_wf::<U>(l),
        ser_ok(l),
        b == ser(l),
    ensures
        dec::<U>(b) == Some(l),
{
    if l.len() == 0 {
        assert(ser(l) =~= Seq::<u8>::empty());
    } else {
        lemma_be16_val_of_be16(l.len() as int);
        let body = ser_entries(l);
        assert(b.len() >= 2);
        assert(b.subrange(0, 2) =~= be16(l.len() as int));
        assert(be16_val(b.subrange(0, 2)) == l.len());
        assert(b.subrange(2, b.len() as int) =~= body);
        lemma_chain_none_iff_wf::<U>(l);
        assert(entries_ok(l));
        lemma_parse_n_encoded::<U>(l, Seq::empty(), None);
        assert(body + Seq::<u8>::empty() =~= body);
    }
}
/// decode(encode(x)) = x, for every well-formed context that `to_bytes` can write.
pub proof fn theorem_roundtrip<U: Utf8Check>(l: EcList)
    requires
        ctx_wf::<U>(l),
        ser_ok(l),
    ensures
        dec::<U>(ser(l)) == Some(l),
{
    theorem_dec_iff::<U>(ser(l), l);
}
/// Accepted bytes are canonical: if `from_bytes(b)` is Ok(x), then `to_bytes(x)` is Ok and equals `b`.
pub proof fn theorem_canonical<U: Utf8Check>(b: Bytes, l: EcList)
    requires
        dec::<U>(b) == Some(l),
    ensures
        ctx_wf::<U>(l),
        ser_ok(l),
        ser(l) == b,
{
    theorem_dec_iff::<U>(b, l);
}
/// One context has at most one accepted byte string: two inputs that decode to the same context are
/// the same input. (That one input gives at most one context is the definition of `dec` as a function.)
pub proof fn theorem_one_encoding_per_context<U: Utf8Check>(a: Bytes, b: Bytes, l: EcList)
    requires
        dec::<U>(a) == Some(l),
        dec::<U>(b) == Some(l),
    ensures
        a == b,
{
    theorem_canonical::<U>(a, l);
    theorem_canonical::<U>(b, l);
}
/// `to_bytes` is injective on well-formed contexts. (T10 proves injectivity on all lists it can
/// serialize, sorted or not; this one follows from the round trip and is stated for well-formed lists.)
pub proof fn theorem_ser_injective_wf<U: Utf8Check>(x: EcList, y: EcList)
    requires
        ctx_wf::<U>(x),
        ctx_wf::<U>(y),
        ser_ok(x),
        ser_ok(y),
        ser(x) == ser(y),
    ensures
        x == y,
{
    theorem_roundtrip::<U>(x);
    theorem_roundtrip::<U>(y);
}
/// The empty context has exactly one accepted byte string, the empty one (structures.md :137-138),
/// and the two-byte string `00 00` is not it.
pub proof fn theorem_empty_context<U: Utf8Check>(b: Bytes)
    ensures
        dec::<U>(Seq::empty()) == Some(Seq::<(Bytes, Bytes)>::empty()),
        ser(Seq::<(Bytes, Bytes)>::empty()) == Seq::<u8>::empty(),
        dec::<U>(b) == Some(Seq::<(Bytes, Bytes)>::empty()) ==> b.len() == 0,
        dec::<U>(be16(0)) is None,
{
    if dec::<U>(b) == Some(Seq::<(Bytes, Bytes)>::empty()) {
        theorem_canonical::<U>(b, Seq::empty());
    }
    assert(be16(0).len() == 2);
    assert(be16_val(be16(0).subrange(0, 2)) == 0);
}
/// The decoder never accepts a context that the encoder could not write (the list is within the u16
/// limits). So whatever `from_bytes` returns, `to_bytes` accepts.
pub proof fn theorem_decoded_is_encodable<U: Utf8Check>(b: Bytes, l: EcList)
    requires
        dec::<U>(b) == Some(l),
    ensures
        l.len() < 65536,
        entries_ok(l),
{
    theorem_canonical::<U>(b, l);
}
// ============================================================
// SECTION 8: What happens to each kind of non-canonical input
// ============================================================
/// An encodable list (lengths below 2^16) whose bytes are decoded: the decoder returns the list when
/// it is well-formed and None when it is not. This one statement covers every violation of the context
/// rules at once (unsorted, repeated key, invalid UTF-8, in any position); the lemmas below name them.
pub proof fn theorem_encoded_list_accepted_iff_wf<U: Utf8Check>(l: EcList)
    requires
        ser_ok(l),
    ensures
        dec::<U>(ser(l)) == (if ctx_wf::<U>(l) {
            Some(l)
        } else {
            None::<EcList>
        }),
{
    if ctx_wf::<U>(l) {
        theorem_roundtrip::<U>(l);
    } else if dec::<U>(ser(l)) is Some {
        let l2 = dec::<U>(ser(l)).unwrap();
        theorem_canonical::<U>(ser(l), l2);
        // The decoder read some l2 from ser(l). The loop on the encoded list returns l itself
        // (`lemma_parse_n_encoded`), so l2 == l, and then the loop's tests passed, so l is well-formed.
        lemma_dec_of_ser_is_list::<U>(l, l2);
        assert(false);
    }
}
/// If `dec(ser(l))` is Some(l2) for an encodable l, then l2 == l and l is well-formed.
proof fn lemma_dec_of_ser_is_list<U: Utf8Check>(l: EcList, l2: EcList)
    requires
        ser_ok(l),
        dec::<U>(ser(l)) == Some(l2),
    ensures
        l2 == l,
        ctx_wf::<U>(l),
{
    if l.len() == 0 {
        assert(ser(l) =~= Seq::<u8>::empty());
        theorem_canonical::<U>(ser(l), l2);
        assert(l2 =~= l) by {
            assert(l2.len() == 0) by {
                if l2.len() > 0 {
                    assert(ser(l2).len() >= 2);
                }
            }
        }
        assert(ctx_wf::<U>(l));
    } else {
        lemma_be16_val_of_be16(l.len() as int);
        let b = ser(l);
        assert(b.subrange(0, 2) =~= be16(l.len() as int));
        let c = be16_val(b.subrange(0, 2));
        assert(c == l.len());
        assert(b.subrange(2, b.len() as int) =~= ser_entries(l));
        lemma_parse_n_encoded::<U>(l, Seq::empty(), None);
        assert(ser_entries(l) + Seq::<u8>::empty() =~= ser_entries(l));
        lemma_chain_none_iff_wf::<U>(l);
    }
}
/// A repeated key, anywhere in the list: rejected. Covers the adjacent case (the code's
/// `key == *previous` at :199) and the non-adjacent case (which the code meets as an out-of-order
/// pair).
pub proof fn lemma_reject_repeated_key<U: Utf8Check>(l: EcList, i: int, j: int)
    requires
        ser_ok(l),
        0 <= i < j < l.len(),
        l[i].0 == l[j].0,
    ensures
        dec::<U>(ser(l)) is None,
{
    theorem_encoded_list_accepted_iff_wf::<U>(l);
    if ctx_wf::<U>(l) {
        lemma_lex_irrefl(l[i].0);
    }
}
/// A key that is lower than an earlier key (descending pair, adjacent or not): rejected.
pub proof fn lemma_reject_descending_pair<U: Utf8Check>(l: EcList, i: int, j: int)
    requires
        ser_ok(l),
        0 <= i < j < l.len(),
        lex_lt(l[j].0, l[i].0),
    ensures
        dec::<U>(ser(l)) is None,
{
    theorem_encoded_list_accepted_iff_wf::<U>(l);
    if ctx_wf::<U>(l) {
        lemma_lex_asymm(l[i].0, l[j].0);
    }
}
/// A key or a value that fails the UTF-8 hook, in any entry: rejected.
pub proof fn lemma_reject_bad_utf8<U: Utf8Check>(l: EcList, i: int)
    requires
        ser_ok(l),
        0 <= i < l.len(),
        !entry_ok::<U>(l[i]),
    ensures
        dec::<U>(ser(l)) is None,
{
    theorem_encoded_list_accepted_iff_wf::<U>(l);
}
/// Bytes left over after the last entry: rejected. For the empty context there is nothing to leave
/// over (`ser` is empty, and `t` alone is a fresh input), so the list is non-empty.
pub proof fn lemma_reject_trailing_bytes<U: Utf8Check>(l: EcList, t: Bytes)
    requires
        ser_ok(l),
        l.len() > 0,
        t.len() > 0,
    ensures
        dec::<U>(ser(l) + t) is None,
{
    lemma_be16_val_of_be16(l.len() as int);
    let b = ser(l) + t;
    assert(b.subrange(0, 2) =~= be16(l.len() as int));
    assert(b.subrange(2, b.len() as int) =~= ser_entries(l) + t);
    lemma_parse_n_encoded::<U>(l, t, None);
}
/// A proper prefix of the encoding of a non-empty well-formed context is rejected (a truncated input).
pub proof fn lemma_reject_truncated<U: Utf8Check>(l: EcList, k: int)
    requires
        ctx_wf::<U>(l),
        ser_ok(l),
        l.len() > 0,
        0 < k < ser(l).len(),
    ensures
        dec::<U>(ser(l).take(k)) is None,
{
    let p = ser(l).take(k);
    let t = ser(l).skip(k);
    if dec::<U>(p) is Some {
        let l2 = dec::<U>(p).unwrap();
        theorem_canonical::<U>(p, l2);
        assert(l2.len() > 0) by {
            if l2.len() == 0 {
                assert(ser(l2) =~= Seq::<u8>::empty());
            }
        }
        assert(p + t =~= ser(l));
        lemma_reject_trailing_bytes::<U>(l2, t);
        theorem_roundtrip::<U>(l);
        assert(ser(l2) + t =~= ser(l)) by {
            assert(ser(l2) == p);
        }
    }
}
/// A count of zero followed by anything: rejected (structures.md :150-151, code :155-160).
pub proof fn lemma_reject_zero_count<U: Utf8Check>(t: Bytes)
    ensures
        dec::<U>(be16(0) + t) is None,
{
    let b = be16(0) + t;
    assert(b.len() >= 2);
    assert(b.subrange(0, 2) =~= be16(0));
}
/// One byte alone: rejected (code :150-152).
pub proof fn lemma_reject_one_byte<U: Utf8Check>(x: u8)
    ensures
        dec::<U>(seq![x]) is None,
{
}
/// `parse_n` fails whenever the next entry cannot be read, whatever the count and the previous key.
pub proof fn lemma_parse_n_fails_with_entry<U: Utf8Check>(b: Bytes, n: nat, prev: Option<Bytes>)
    requires
        n > 0,
        parse_entry::<U>(b) is None,
    ensures
        parse_n::<U>(b, n, prev) is None,
{
}
/// A key length that claims more bytes than the input has: the entry cannot be read. `t` is everything
/// after the two length bytes.
pub proof fn lemma_reject_key_length_overflow<U: Utf8Check>(kl: int, t: Bytes)
    requires
        0 <= kl < 65536,
        t.len() < kl,
    ensures
        parse_entry::<U>(be16(kl) + t) is None,
{
    let b = be16(kl) + t;
    lemma_be16_val_of_be16(kl);
    assert(b.subrange(0, 2) =~= be16(kl));
}
/// A value length that claims more bytes than the input has, after a key that is readable.
pub proof fn lemma_reject_value_length_overflow<U: Utf8Check>(k: Bytes, vl: int, t: Bytes)
    requires
        k.len() < 65536,
        U::ok(k),
        0 <= vl < 65536,
        t.len() < vl,
    ensures
        parse_entry::<U>(be16(k.len() as int) + (k + (be16(vl) + t))) is None,
{
    let b = be16(k.len() as int) + (k + (be16(vl) + t));
    lemma_be16_val_of_be16(k.len() as int);
    lemma_be16_val_of_be16(vl);
    assert(b.subrange(0, 2) =~= be16(k.len() as int));
    assert(b.subrange(2, 2 + k.len() as int) =~= k);
    let r1 = b.subrange(2 + k.len() as int, b.len() as int);
    assert(r1 =~= be16(vl) + t);
    assert(r1.subrange(0, 2) =~= be16(vl));
}
/// The whole input: a non-zero count, then a first key length that claims more than is there.
pub proof fn lemma_reject_first_key_length_overflow<U: Utf8Check>(c: int, kl: int, t: Bytes)
    requires
        0 < c < 65536,
        0 <= kl < 65536,
        t.len() < kl,
    ensures
        dec::<U>(be16(c) + (be16(kl) + t)) is None,
{
    let b = be16(c) + (be16(kl) + t);
    lemma_be16_val_of_be16(c);
    assert(b.subrange(0, 2) =~= be16(c));
    assert(b.subrange(2, b.len() as int) =~= be16(kl) + t);
    lemma_reject_key_length_overflow::<U>(kl, t);
}
/// The largest key length, 65535, with a short input.
pub proof fn lemma_reject_max_key_length<U: Utf8Check>(t: Bytes)
    requires
        t.len() < 65535,
    ensures
        dec::<U>(be16(1) + (be16(65535) + t)) is None,
{
    lemma_reject_first_key_length_overflow::<U>(1, 65535, t);
}
/// A count above the number of entries present: the loop runs out of input (n > l.len() entries
/// wanted, the encoded list followed by nothing).
proof fn lemma_parse_n_overcount<U: Utf8Check>(l: EcList, n: nat, prev: Option<Bytes>)
    requires
        entries_ok(l),
        n > l.len(),
    ensures
        parse_n::<U>(ser_entries(l), n, prev) is None,
    decreases l.len(),
{
    if l.len() == 0 {
        assert(ser_entries(l) =~= Seq::<u8>::empty());
        assert(parse_entry::<U>(Seq::empty()) is None);
    } else {
        let e = l[0];
        let tail = l.skip(1);
        assert(entries_ok(tail)) by {
            assert forall|i: int| 0 <= i < tail.len() implies (#[trigger] tail[i]).0.len() < 65536
                && tail[i].1.len() < 65536 by {
                assert(tail[i] == l[i + 1]);
            }
        }
        assert(e.0.len() < 65536 && e.1.len() < 65536);
        assert(ser_entries(l) =~= enc_entry(e) + ser_entries(tail));
        lemma_parse_entry_encoded::<U>(e, ser_entries(tail));
        lemma_parse_n_overcount::<U>(tail, (n - 1) as nat, Some(e.0));
    }
}
/// A count that is too large for the entries that follow: rejected.
pub proof fn lemma_reject_count_too_large<U: Utf8Check>(l: EcList, c: int)
    requires
        ser_ok(l),
        l.len() > 0,
        l.len() < c < 65536,
    ensures
        dec::<U>(be16(c) + ser_entries(l)) is None,
{
    let b = be16(c) + ser_entries(l);
    lemma_be16_val_of_be16(c);
    assert(b.subrange(0, 2) =~= be16(c));
    assert(b.subrange(2, b.len() as int) =~= ser_entries(l));
    lemma_parse_n_overcount::<U>(l, c as nat, None);
}
/// ser_entries distributes over concatenation. COPIED from t10_compute_aad_uuid.rs :418
/// (`lemma_ser_entries_append`), body unchanged.
proof fn lemma_ser_entries_append(a: EcList, b: EcList)
    ensures
        ser_entries(a + b) == ser_entries(a) + ser_entries(b),
    decreases a.len(),
{
    if a.len() == 0 {
        assert(a + b =~= b);
    } else {
        assert((a + b)[0] == a[0]);
        assert((a + b).skip(1) =~= a.skip(1) + b);
        lemma_ser_entries_append(a.skip(1), b);
        assert(enc_entry(a[0]) + (ser_entries(a.skip(1)) + ser_entries(b)) =~= (enc_entry(a[0])
            + ser_entries(a.skip(1))) + ser_entries(b));
    }
}
/// One entry takes at least four bytes (two length fields), so a non-empty list has a non-empty encoding.
proof fn lemma_ser_entries_nonempty(l: EcList)
    requires
        l.len() > 0,
    ensures
        ser_entries(l).len() >= 4,
{
    assert(ser_entries(l) == enc_entry(l[0]) + ser_entries(l.skip(1)));
    assert(enc_entry(l[0]).len() >= 4);
}
/// A count that is too small for the entries that follow: rejected (the entries after the count-th
/// are bytes left over).
pub proof fn lemma_reject_count_too_small<U: Utf8Check>(l: EcList, c: int)
    requires
        ser_ok(l),
        0 < c < l.len(),
    ensures
        dec::<U>(be16(c) + ser_entries(l)) is None,
{
    let pre = l.take(c);
    let post = l.skip(c);
    assert(l =~= pre + post);
    lemma_ser_entries_append(pre, post);
    lemma_ser_entries_nonempty(post);
    assert(entries_ok(pre)) by {
        assert forall|i: int| 0 <= i < pre.len() implies (#[trigger] pre[i]).0.len() < 65536
            && pre[i].1.len() < 65536 by {
            assert(pre[i] == l[i]);
        }
    }
    let b = be16(c) + ser_entries(l);
    lemma_be16_val_of_be16(c);
    assert(b.subrange(0, 2) =~= be16(c));
    assert(b.subrange(2, b.len() as int) =~= ser_entries(pre) + ser_entries(post));
    lemma_parse_n_encoded::<U>(pre, ser_entries(post), None);
}
// ============================================================
// SECTION 9: A context is its sorted entry list (the BTreeMap link)
// ============================================================
/// In a well-formed list, each entry is found by its key: `BTreeMap::get` on the context gives the
/// value of that entry.
pub proof fn lemma_lookup_finds_entry<U: Utf8Check>(l: EcList, i: int)
    requires
        ctx_wf::<U>(l),
        0 <= i < l.len(),
    ensures
        lookup(l, l[i].0) == Some(l[i].1),
    decreases i,
{
    if i > 0 {
        let tail = l.skip(1);
        lemma_lex_irrefl(l[i].0);
        assert(l[0].0 != l[i].0) by {
            if l[0].0 == l[i].0 {
                assert(lex_lt(l[0].0, l[i].0));
                lemma_lex_irrefl(l[0].0);
            }
        }
        assert(ctx_wf::<U>(tail)) by {
            assert forall|a: int| 0 <= a < tail.len() implies entry_ok::<U>(#[trigger] tail[a]) by {
                assert(tail[a] == l[a + 1]);
            }
            assert forall|a: int, b: int| 0 <= a < b < tail.len() implies lex_lt(
                (#[trigger] tail[a]).0,
                (#[trigger] tail[b]).0,
            ) by {
                assert(tail[a] == l[a + 1]);
                assert(tail[b] == l[b + 1]);
            }
        }
        assert(tail[i - 1] == l[i]);
        lemma_lookup_finds_entry::<U>(tail, i - 1);
    }
}
/// A lookup that finds a value points at an entry with that key.
proof fn lemma_lookup_some_has_index(l: EcList, k: Bytes, v: Bytes)
    requires
        lookup(l, k) == Some(v),
    ensures
        exists|i: int| 0 <= i < l.len() && (#[trigger] l[i]).0 == k && l[i].1 == v,
    decreases l.len(),
{
    if l.len() > 0 && l[0].0 != k {
        lemma_lookup_some_has_index(l.skip(1), k, v);
        let j = choose|j: int| 0 <= j < l.skip(1).len() && (#[trigger] l.skip(1)[j]).0 == k && l.skip(
            1,
        )[j].1 == v;
        assert(l.skip(1)[j] == l[j + 1]);
    }
}
/// In a well-formed list the first key is not found in the rest.
proof fn lemma_lookup_tail_misses_head<U: Utf8Check>(l: EcList)
    requires
        ctx_wf::<U>(l),
        l.len() > 0,
    ensures
        lookup(l.skip(1), l[0].0) is None,
{
    let tail = l.skip(1);
    if lookup(tail, l[0].0) is Some {
        lemma_lookup_some_has_index(tail, l[0].0, lookup(tail, l[0].0).unwrap());
        let j = choose|j: int| 0 <= j < tail.len() && (#[trigger] tail[j]).0 == l[0].0;
        assert(tail[j] == l[j + 1]);
        assert(lex_lt(l[0].0, l[j + 1].0));
        lemma_lex_irrefl(l[0].0);
    }
}
proof fn lemma_wf_tail<U: Utf8Check>(l: EcList)
    requires
        ctx_wf::<U>(l),
        l.len() > 0,
    ensures
        ctx_wf::<U>(l.skip(1)),
{
    let tail = l.skip(1);
    assert forall|a: int| 0 <= a < tail.len() implies entry_ok::<U>(#[trigger] tail[a]) by {
        assert(tail[a] == l[a + 1]);
    }
    assert forall|a: int, b: int| 0 <= a < b < tail.len() implies lex_lt(
        (#[trigger] tail[a]).0,
        (#[trigger] tail[b]).0,
    ) by {
        assert(tail[a] == l[a + 1]);
        assert(tail[b] == l[b + 1]);
    }
}
/// Two well-formed lists that answer every lookup the same way are the same list. So the sorted list
/// loses nothing of the `BTreeMap` it stands for (equal maps give equal lists), which is what lets
/// "x" in `decode(encode(x)) = x` be the context and not only its list.
pub proof fn theorem_wf_lists_equal_by_lookup<U: Utf8Check>(a: EcList, b: EcList)
    requires
        ctx_wf::<U>(a),
        ctx_wf::<U>(b),
        forall|k: Bytes| lookup(a, k) == lookup(b, k),
    ensures
        a == b,
    decreases a.len(),
{
    if a.len() == 0 {
        if b.len() > 0 {
            lemma_lookup_finds_entry::<U>(b, 0);
            assert(lookup(a, b[0].0) == lookup(b, b[0].0));
            assert(false);
        }
        assert(a =~= b);
    } else if b.len() == 0 {
        lemma_lookup_finds_entry::<U>(a, 0);
        assert(lookup(b, a[0].0) == lookup(a, a[0].0));
        assert(false);
    } else {
        lemma_lookup_finds_entry::<U>(a, 0);
        lemma_lookup_finds_entry::<U>(b, 0);
        let ka = a[0].0;
        let kb = b[0].0;
        // the head key of each list is a key of the other list
        assert(lookup(b, ka) == Some(a[0].1));
        assert(lookup(a, kb) == Some(b[0].1));
        lemma_lookup_some_has_index(b, ka, a[0].1);
        lemma_lookup_some_has_index(a, kb, b[0].1);
        let j = choose|j: int| 0 <= j < b.len() && (#[trigger] b[j]).0 == ka && b[j].1 == a[0].1;
        let i = choose|i: int| 0 <= i < a.len() && (#[trigger] a[i]).0 == kb && a[i].1 == b[0].1;
        if j > 0 {
            assert(lex_lt(b[0].0, b[j].0));
        }
        if i > 0 {
            assert(lex_lt(a[0].0, a[i].0));
        }
        if i > 0 && j > 0 {
            lemma_lex_asymm(kb, ka);
        } else if i > 0 {
            lemma_lex_irrefl(ka);
        } else if j > 0 {
            lemma_lex_irrefl(ka);
        }
        assert(i == 0 && j == 0);
        assert(ka == kb);
        assert(a[0] == b[0]);
        let ta = a.skip(1);
        let tb = b.skip(1);
        lemma_wf_tail::<U>(a);
        lemma_wf_tail::<U>(b);
        lemma_lookup_tail_misses_head::<U>(a);
        lemma_lookup_tail_misses_head::<U>(b);
        assert forall|k: Bytes| lookup(ta, k) == lookup(tb, k) by {
            if k == ka {
                assert(lookup(ta, k) is None);
                assert(lookup(tb, k) is None);
            } else {
                assert(lookup(a, k) == lookup(ta, k));
                assert(lookup(b, k) == lookup(tb, k));
            }
        }
        theorem_wf_lists_equal_by_lookup::<U>(ta, tb);
        assert(a =~= seq![a[0]] + ta);
        assert(b =~= seq![b[0]] + tb);
    }
}
// ============================================================
// SECTION 10: Executable models (no panic, no out-of-range index, no overflow, agree with the specs)
// ============================================================
/// The view of a vector of (key, value) byte vectors as the entry list. COPIED from
/// t10_compute_aad_uuid.rs :1580 (`ec_view`), unchanged.
pub open spec fn ec_view(v: Seq<(Vec<u8>, Vec<u8>)>) -> EcList {
    Seq::new(v.len(), |i: int| (v[i].0@, v[i].1@))
}
/// Slice equality as a loop. COPIED from t20_raw_aes_provider_info.rs :840 (`bytes_eq`), body unchanged.
/// Models `key == *previous` (:199) on two `String`s (A_STR_ORD: `String` equality is byte equality).
pub fn bytes_eq(a: &[u8], b: &[u8]) -> (r: bool)
    ensures
        r == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            a@.len() == b@.len(),
            i <= a@.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases a@.len() - i,
    {
        if a[i] != b[i] {
            assert(a@ != b@);
            return false;
        }
        i += 1;
    }
    assert(a@ =~= b@);
    true
}
/// `a < b` on two `String`s (:205) as a loop over the bytes (A_STR_ORD). New here.
pub fn lex_lt_exec(a: &[u8], b: &[u8]) -> (r: bool)
    ensures
        r == lex_lt(a@, b@),
{
    let mut i: usize = 0;
    proof {
        assert(a@.skip(0) =~= a@);
        assert(b@.skip(0) =~= b@);
    }
    while i < a.len() && i < b.len()
        invariant
            i <= a@.len(),
            i <= b@.len(),
            lex_lt(a@, b@) == lex_lt(a@.skip(i as int), b@.skip(i as int)),
        decreases a@.len() - i,
    {
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
        proof {
            assert(a@.skip(i as int).skip(1) =~= a@.skip(i as int + 1));
            assert(b@.skip(i as int).skip(1) =~= b@.skip(i as int + 1));
            assert(a@.skip(i as int)[0] == a@[i as int]);
            assert(b@.skip(i as int)[0] == b@[i as int]);
        }
        i += 1;
    }
    proof {
        if i == a@.len() {
            assert(a@.skip(i as int).len() == 0);
        }
    }
    a.len() < b.len()
}
/// `u16::to_be_bytes` as two pushes (the two `result.extend_from_slice(&..to_be_bytes())` of :109,
/// :121, :133). COPIED from t10_compute_aad_uuid.rs :1584 (`push_be16`), body unchanged.
fn push_be16(out: &mut Vec<u8>, n: usize)
    requires
        n < 65536,
    ensures
        final(out)@ == old(out)@ + be16(n as int),
{
    out.push((n / 256) as u8);
    out.push((n % 256) as u8);
    proof {
        assert(out@ =~= old(out)@ + be16(n as int));
    }
}
/// `EncryptionContext::to_bytes` (:91-137). COPIED from t10_compute_aad_uuid.rs :1598 (`to_bytes_exec`),
/// body unchanged (`pub` added); T10's `lemma_ser_entries_append` is the copy in SECTION 8 of this file.
pub fn to_bytes_exec(ec: &Vec<(Vec<u8>, Vec<u8>)>) -> (r: Option<Vec<u8>>)
    ensures
        match r {
            Some(x) => ser_ok(ec_view(ec@)) && x@ == ser(ec_view(ec@)),
            None => !ser_ok(ec_view(ec@)),
        },
{
    let view = Ghost(ec_view(ec@));
    if ec.len() == 0 {
        proof {
            assert(ser(view@) =~= Seq::<u8>::empty());
            assert(view@.len() == 0);
        }
        return Some(Vec::new());
    }
    if ec.len() > 65535 {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    push_be16(&mut out, ec.len());
    let mut i: usize = 0;
    while i < ec.len()
        invariant
            i <= ec.len(),
            ec.len() < 65536,
            view@ == ec_view(ec@),
            out@ == be16(ec.len() as int) + ser_entries(view@.take(i as int)),
            forall|m: int|
                0 <= m < i ==> (#[trigger] view@[m]).0.len() < 65536 && view@[m].1.len() < 65536,
        decreases ec.len() - i,
    {
        let klen = ec[i].0.len();
        if klen > 65535 {
            proof {
                assert(!entries_ok(view@)) by {
                    assert(view@[i as int].0.len() >= 65536);
                }
            }
            return None;
        }
        let vlen = ec[i].1.len();
        if vlen > 65535 {
            proof {
                assert(!entries_ok(view@)) by {
                    assert(view@[i as int].1.len() >= 65536);
                }
            }
            return None;
        }
        let ghost before = out@;
        push_be16(&mut out, klen);
        out.extend_from_slice(ec[i].0.as_slice());
        push_be16(&mut out, vlen);
        out.extend_from_slice(ec[i].1.as_slice());
        proof {
            let t = view@.take(i as int);
            let e = view@[i as int];
            assert(view@.take(i as int + 1) =~= t + seq![e]);
            lemma_ser_entries_append(t, seq![e]);
            reveal_with_fuel(ser_entries, 2);
            assert(seq![e].skip(1) =~= Seq::<(Bytes, Bytes)>::empty());
            assert(ser_entries(seq![e]) =~= enc_entry(e));
            assert(out@ =~= before + enc_entry(e));
            assert(out@ =~= be16(ec.len() as int) + ser_entries(view@.take(i as int + 1)));
        }
        i = i + 1;
    }
    proof {
        assert(view@.take(ec.len() as int) =~= view@);
        assert(entries_ok(view@));
        assert(ser_ok(view@));
    }
    Some(out)
}
/// What the first `i` loop passes have read: the entries so far, then what the rest of the loop gives.
pub open spec fn prepend(pre: EcList, o: Option<(EcList, Bytes)>) -> Option<(EcList, Bytes)> {
    match o {
        None => None,
        Some((l, r)) => Some((pre + l, r)),
    }
}
/// The key of the last entry read so far (`map.last_key_value()`, :198), None before the first.
pub open spec fn last_key(pre: EcList) -> Option<Bytes> {
    if pre.len() == 0 {
        None
    } else {
        Some(pre[pre.len() - 1].0)
    }
}
proof fn lemma_prepend_empty(o: Option<(EcList, Bytes)>)
    ensures
        prepend(Seq::empty(), o) == o,
{
    if let Some((l, r)) = o {
        assert(Seq::<(Bytes, Bytes)>::empty() + l =~= l);
    }
}
/// One loop pass in the spec: the entry `e` read from `rb` (the bytes from the current offset) moves
/// from the front of what is left to the end of what is read.
proof fn lemma_prepend_step(
    pre: EcList,
    e: (Bytes, Bytes),
    l: EcList,
    r: Bytes,
)
    ensures
        prepend(pre, Some((seq![e] + l, r))) == prepend(pre + seq![e], Some((l, r))),
{
    assert(pre + (seq![e] + l) =~= (pre + seq![e]) + l);
}
/// `dec` unfolded for an input of two or more bytes whose count field is non-zero.
proof fn lemma_dec_unfold<U: Utf8Check>(bs: Bytes, count: int)
    requires
        bs.len() >= 2,
        be16_val(bs.subrange(0, 2)) == count,
        count != 0,
    ensures
        dec::<U>(bs) == (match parse_n::<U>(bs.subrange(2, bs.len() as int), count as nat, None) {
            None => None::<EcList>,
            Some((l, rest)) => if rest.len() == 0 {
                Some(l)
            } else {
                None
            },
        }),
{
}
/// A failed pass of the loop (the next entry cannot be read, or its order or UTF-8 test fails) makes
/// the whole decode fail: the part already read is prepended to a failure.
proof fn lemma_loop_exit_none<U: Utf8Check>(
    bs: Bytes,
    count: int,
    pre: EcList,
    rb: Bytes,
    n: nat,
)
    requires
        bs.len() >= 2,
        be16_val(bs.subrange(0, 2)) == count,
        0 < count,
        parse_n::<U>(bs.subrange(2, bs.len() as int), count as nat, None) == prepend(
            pre,
            parse_n::<U>(rb, n, last_key(pre)),
        ),
        parse_n::<U>(rb, n, last_key(pre)) is None,
    ensures
        dec::<U>(bs) is None,
{
    lemma_dec_unfold::<U>(bs, count);
}
/// `EncryptionContext::from_bytes` (:145-226) on a slice. The result is the entry list as a vector of
/// (key, value) byte vectors, in the order read, which is the order of the `BTreeMap` the code builds
/// (H_BTREE_LIST). `requires` is H_SLICE_LEN. There is no other precondition: any bytes.
/// `bytes[offset..key_end]` is vstd `slice_subrange` (:179, :195); `utf8(..)?` is `U::check`;
/// `map.insert(key, value)` (:212) is `Vec::push` (the key is above the last one by then);
/// `map.last_key_value()` (:198) is the last element of the vector.
pub fn from_bytes_exec<U: Utf8Check>(bytes: &[u8]) -> (r: Option<Vec<(Vec<u8>, Vec<u8>)>>)
    requires
        bytes@.len() <= isize::MAX,
    ensures
        match r {
            Some(v) => dec::<U>(bytes@) == Some(ec_view(v@)),
            None => dec::<U>(bytes@) is None,
        },
{
    // :146-148
    if bytes.len() == 0 {
        let v: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        proof {
            assert(ec_view(v@) =~= Seq::<(Bytes, Bytes)>::empty());
        }
        return Some(v);
    }
    // :150-152
    if bytes.len() < 2 {
        return None;
    }
    // :154 `u16::from_be_bytes([bytes[0], bytes[1]])`
    let count: usize = (bytes[0] as usize) * 256 + (bytes[1] as usize);
    proof {
        assert(count as int == be16_val(bytes@.subrange(0, 2)));
    }
    // :155-160
    if count == 0 {
        return None;
    }
    let ghost bs = bytes@;
    let ghost body = bs.subrange(2, bs.len() as int);
    let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    // :162-163
    let mut offset: usize = 2;
    let mut i: usize = 0;
    proof {
        assert(ec_view(entries@) =~= Seq::<(Bytes, Bytes)>::empty());
        lemma_prepend_empty(parse_n::<U>(body, count as nat, None));
        assert(bs.subrange(offset as int, bs.len() as int) =~= body);
    }
    // :165
    while i < count
        invariant
            bs == bytes@,
            body == bs.subrange(2, bs.len() as int),
            be16_val(bs.subrange(0, 2)) == count as int,
            bytes@.len() <= isize::MAX,
            bytes@.len() >= 2,
            0 < count,
            i <= count,
            2 <= offset <= bytes@.len(),
            ec_view(entries@).len() == i,
            parse_n::<U>(body, count as nat, None) == prepend(
                ec_view(entries@),
                parse_n::<U>(
                    bs.subrange(offset as int, bs.len() as int),
                    (count - i) as nat,
                    last_key(ec_view(entries@)),
                ),
            ),
        decreases count - i,
    {
        let ghost pre = ec_view(entries@);
        let ghost rb = bs.subrange(offset as int, bs.len() as int);
        let ghost n = (count - i) as nat;
        // :166-171
        if offset + 2 > bytes.len() {
            proof {
                assert(parse_entry::<U>(rb) is None);
                lemma_parse_n_fails_with_entry::<U>(rb, n, last_key(pre));
                lemma_loop_exit_none::<U>(bs, count as int, pre, rb, n);
            }
            return None;
        }
        // :172-173
        let key_len: usize = (bytes[offset] as usize) * 256 + (bytes[offset + 1] as usize);
        proof {
            assert(rb.subrange(0, 2) =~= bs.subrange(offset as int, offset as int + 2));
            assert(key_len as int == be16_val(rb.subrange(0, 2)));
        }
        let off_k: usize = offset + 2;
        // :175-178
        let key_end: usize = off_k + key_len;
        if key_end > bytes.len() {
            proof {
                assert(rb.len() < 2 + key_len);
                assert(parse_entry::<U>(rb) is None);
                lemma_parse_n_fails_with_entry::<U>(rb, n, last_key(pre));
                lemma_loop_exit_none::<U>(bs, count as int, pre, rb, n);
            }
            return None;
        }
        // :179
        let key_slice = vstd::slice::slice_subrange(bytes, off_k, key_end);
        let key_ok = U::check(key_slice);
        proof {
            assert(key_slice@ =~= rb.subrange(2, 2 + key_len as int));
        }
        if !key_ok {
            proof {
                assert(parse_entry::<U>(rb) is None);
                lemma_parse_n_fails_with_entry::<U>(rb, n, last_key(pre));
                lemma_loop_exit_none::<U>(bs, count as int, pre, rb, n);
            }
            return None;
        }
        let key: Vec<u8> = vstd::slice::slice_to_vec(key_slice);
        // :180
        let off_v: usize = key_end;
        // :182-187
        if off_v + 2 > bytes.len() {
            proof {
                let r1 = rb.subrange(2 + key_len as int, rb.len() as int);
                assert(r1 =~= bs.subrange(off_v as int, bs.len() as int));
                assert(r1.len() < 2);
                assert(parse_entry::<U>(rb) is None);
                lemma_parse_n_fails_with_entry::<U>(rb, n, last_key(pre));
                lemma_loop_exit_none::<U>(bs, count as int, pre, rb, n);
            }
            return None;
        }
        // :188-189
        let val_len: usize = (bytes[off_v] as usize) * 256 + (bytes[off_v + 1] as usize);
        let off_val: usize = off_v + 2;
        proof {
            let r1 = rb.subrange(2 + key_len as int, rb.len() as int);
            assert(r1 =~= bs.subrange(off_v as int, bs.len() as int));
            assert(r1.subrange(0, 2) =~= bs.subrange(off_v as int, off_v as int + 2));
            assert(val_len as int == be16_val(r1.subrange(0, 2)));
        }
        // :191-194
        let val_end: usize = off_val + val_len;
        if val_end > bytes.len() {
            proof {
                let r1 = rb.subrange(2 + key_len as int, rb.len() as int);
                assert(r1 =~= bs.subrange(off_v as int, bs.len() as int));
                assert(r1.len() < 2 + val_len);
                assert(parse_entry::<U>(rb) is None);
                lemma_parse_n_fails_with_entry::<U>(rb, n, last_key(pre));
                lemma_loop_exit_none::<U>(bs, count as int, pre, rb, n);
            }
            return None;
        }
        // :195
        let val_slice = vstd::slice::slice_subrange(bytes, off_val, val_end);
        let val_ok = U::check(val_slice);
        proof {
            let r1 = rb.subrange(2 + key_len as int, rb.len() as int);
            assert(r1 =~= bs.subrange(off_v as int, bs.len() as int));
            assert(val_slice@ =~= r1.subrange(2, 2 + val_len as int));
        }
        if !val_ok {
            proof {
                assert(parse_entry::<U>(rb) is None);
                lemma_parse_n_fails_with_entry::<U>(rb, n, last_key(pre));
                lemma_loop_exit_none::<U>(bs, count as int, pre, rb, n);
            }
            return None;
        }
        let value: Vec<u8> = vstd::slice::slice_to_vec(val_slice);
        // :196
        let new_offset: usize = val_end;
        let ghost e = (key@, value@);
        let ghost rest = bs.subrange(new_offset as int, bs.len() as int);
        proof {
            let r1 = rb.subrange(2 + key_len as int, rb.len() as int);
            assert(r1 =~= bs.subrange(off_v as int, bs.len() as int));
            assert(r1.subrange(2 + val_len as int, r1.len() as int) =~= rest);
            assert(parse_entry::<U>(rb) == Some((e, rest)));
        }
        // :198-211
        if entries.len() > 0 {
            let last = entries.len() - 1;
            let same = bytes_eq(key.as_slice(), entries[last].0.as_slice());
            if same {
                proof {
                    assert(!order_ok(last_key(pre), e.0));
                    assert(parse_n::<U>(rb, n, last_key(pre)) is None);
                    lemma_loop_exit_none::<U>(bs, count as int, pre, rb, n);
                }
                return None;
            }
            let below = lex_lt_exec(key.as_slice(), entries[last].0.as_slice());
            if below {
                proof {
                    assert(!order_ok(last_key(pre), e.0));
                    assert(parse_n::<U>(rb, n, last_key(pre)) is None);
                    lemma_loop_exit_none::<U>(bs, count as int, pre, rb, n);
                }
                return None;
            }
        }
        proof {
            assert(order_ok(last_key(pre), e.0));
        }
        // :212
        entries.push((key, value));
        proof {
            let pre2 = ec_view(entries@);
            assert(pre2 =~= pre + seq![e]);
            assert(last_key(pre2) == Some(e.0));
            let tailr = parse_n::<U>(rest, (n - 1) as nat, Some(e.0));
            // the unfolded definition of parse_n at n > 0, with parse_entry(rb) == Some((e, rest)) and
            // order_ok: parse_n(rb, n, last) = the entry e, then parse_n(rest, n-1, Some(e.0)).
            assert(parse_n::<U>(rb, n, last_key(pre)) == (match tailr {
                None => None::<(EcList, Bytes)>,
                Some((l, r)) => Some((seq![e] + l, r)),
            }));
            match tailr {
                None => {},
                Some((l, r)) => {
                    lemma_prepend_step(pre, e, l, r);
                },
            }
        }
        offset = new_offset;
        i += 1;
    }
    proof {
        let rb = bs.subrange(offset as int, bs.len() as int);
        assert(parse_n::<U>(rb, 0nat, last_key(ec_view(entries@))) == Some(
            (Seq::<(Bytes, Bytes)>::empty(), rb),
        ));
        assert(ec_view(entries@) + Seq::<(Bytes, Bytes)>::empty() =~= ec_view(entries@));
        lemma_dec_unfold::<U>(bs, count as int);
    }
    // :215-223 (the left-over count in the error text, `bytes.len() - offset` at :220, is computed
    // here so that Verus checks it cannot underflow)
    if offset != bytes.len() {
        let _left: usize = bytes.len() - offset;
        proof {
            let rb = bs.subrange(offset as int, bs.len() as int);
            assert(rb.len() != 0);
        }
        return None;
    }
    proof {
        let rb = bs.subrange(offset as int, bs.len() as int);
        assert(rb.len() == 0);
    }
    // :225
    Some(entries)
}
// ============================================================
// SECTION 11: The executable models together
// ============================================================
/// decode then encode, on the executable models: if the decoder accepts, the encoder returns the input
/// bytes unchanged. If the decoder rejects, the spec decoder rejects. Any input (H_SLICE_LEN only).
pub fn decode_then_encode_exec<U: Utf8Check>(bytes: &[u8]) -> (r: Option<Vec<u8>>)
    requires
        bytes@.len() <= isize::MAX,
    ensures
        match r {
            Some(x) => x@ == bytes@ && dec::<U>(bytes@) is Some,
            None => dec::<U>(bytes@) is None,
        },
{
    match from_bytes_exec::<U>(bytes) {
        None => None,
        Some(v) => {
            proof {
                theorem_canonical::<U>(bytes@, ec_view(v@));
            }
            match to_bytes_exec(&v) {
                Some(x) => Some(x),
                None => {
                    proof {
                        assert(false);
                    }
                    None
                },
            }
        },
    }
}
/// encode then decode, on the executable models: for a well-formed context the encoder can write, the
/// decoder returns the same entries. `requires` on the length is H_SLICE_LEN for the encoder's output.
pub fn encode_then_decode_exec<U: Utf8Check>(v: &Vec<(Vec<u8>, Vec<u8>)>) -> (r: Option<
    Vec<(Vec<u8>, Vec<u8>)>,
>)
    requires
        ctx_wf::<U>(ec_view(v@)),
        ser_ok(ec_view(v@)),
        ser(ec_view(v@)).len() <= isize::MAX,
    ensures
        r is Some,
        ec_view(r->Some_0@) == ec_view(v@),
{
    match to_bytes_exec(v) {
        None => {
            proof {
                assert(false);
            }
            None
        },
        Some(b) => {
            proof {
                theorem_roundtrip::<U>(ec_view(v@));
                assert(b@ == ser(ec_view(v@)));
            }
            match from_bytes_exec::<U>(b.as_slice()) {
                Some(w) => Some(w),
                None => {
                    proof {
                        assert(false);
                    }
                    None
                },
            }
        },
    }
}
// ============================================================
// SECTION 12: One concrete UTF-8 hook, and witnesses (the statements are not vacuous)
// ============================================================
/// A concrete instance of the hook, so that the witnesses are about a real function: a byte string is
/// accepted when every byte is below 128 (ASCII). It is NOT the std UTF-8 test and is used only to show
/// that the trait can be implemented and that each theorem has a satisfying instance. The theorems
/// above hold for every instance, including std's test (A_UTF8_HOOK).
pub struct AsciiCheck;
impl Utf8Check for AsciiCheck {
    open spec fn ok(b: Bytes) -> bool {
        forall|i: int| 0 <= i < b.len() ==> (#[trigger] b[i]) < 128
    }
    fn check(b: &[u8]) -> (r: bool) {
        let mut i: usize = 0;
        while i < b.len()
            invariant
                i <= b@.len(),
                forall|j: int| 0 <= j < i ==> (#[trigger] b@[j]) < 128,
            decreases b@.len() - i,
        {
            if b[i] >= 128 {
                return false;
            }
            i += 1;
        }
        true
    }
}
/// The empty context and the byte string that is empty.
proof fn witness_empty()
    ensures
        dec::<AsciiCheck>(Seq::empty()) == Some(Seq::<(Bytes, Bytes)>::empty()),
        dec::<AsciiCheck>(seq![0u8, 0u8]) is None,
        dec::<AsciiCheck>(seq![7u8]) is None,
{
    assert(seq![0u8, 0u8].subrange(0, 2) =~= seq![0u8, 0u8]);
}
/// {"a": "1"} is accepted, and its bytes are the encoding.
proof fn witness_single_entry()
    ensures
        ser(seq![(seq![97u8], seq![49u8])]) =~= seq![0u8, 1u8, 0u8, 1u8, 97u8, 0u8, 1u8, 49u8],
        dec::<AsciiCheck>(seq![0u8, 1u8, 0u8, 1u8, 97u8, 0u8, 1u8, 49u8]) == Some(
            seq![(seq![97u8], seq![49u8])],
        ),
{
    let l = seq![(seq![97u8], seq![49u8])];
    reveal_with_fuel(ser_entries, 2);
    assert(l.skip(1) =~= Seq::<(Bytes, Bytes)>::empty());
    assert(ser(l) =~= seq![0u8, 1u8, 0u8, 1u8, 97u8, 0u8, 1u8, 49u8]);
    assert(ctx_wf::<AsciiCheck>(l)) by {
        assert forall|i: int| 0 <= i < l.len() implies entry_ok::<AsciiCheck>(#[trigger] l[i]) by {
            assert(AsciiCheck::ok(seq![97u8]));
            assert(AsciiCheck::ok(seq![49u8]));
        }
    }
    assert(ser_ok(l)) by {
        assert(entries_ok(l));
    }
    theorem_roundtrip::<AsciiCheck>(l);
}
/// The BUG-03 reproducer (BUG-03 report, `zz_bugrepro_03_ec_unsorted.rs`): the same two pairs in
/// descending order are rejected, in ascending order are accepted. Both byte strings are the report's.
proof fn witness_bug03_unsorted_and_sorted()
    ensures
        dec::<AsciiCheck>(
            seq![0u8, 2u8, 0u8, 1u8, 98u8, 0u8, 1u8, 49u8, 0u8, 1u8, 97u8, 0u8, 1u8, 50u8],
        ) is None,
        dec::<AsciiCheck>(
            seq![0u8, 2u8, 0u8, 1u8, 97u8, 0u8, 1u8, 50u8, 0u8, 1u8, 98u8, 0u8, 1u8, 49u8],
        ) == Some(seq![(seq![97u8], seq![50u8]), (seq![98u8], seq![49u8])]),
{
    let down = seq![(seq![98u8], seq![49u8]), (seq![97u8], seq![50u8])];
    let up = seq![(seq![97u8], seq![50u8]), (seq![98u8], seq![49u8])];
    reveal_with_fuel(ser_entries, 3);
    assert(down.skip(1).skip(1) =~= Seq::<(Bytes, Bytes)>::empty());
    assert(up.skip(1).skip(1) =~= Seq::<(Bytes, Bytes)>::empty());
    assert(ser(down) =~= seq![
        0u8, 2u8, 0u8, 1u8, 98u8, 0u8, 1u8, 49u8, 0u8, 1u8, 97u8, 0u8, 1u8, 50u8,
    ]);
    assert(ser(up) =~= seq![
        0u8, 2u8, 0u8, 1u8, 97u8, 0u8, 1u8, 50u8, 0u8, 1u8, 98u8, 0u8, 1u8, 49u8,
    ]);
    assert(entries_ok(down));
    assert(entries_ok(up));
    assert(ser_ok(down));
    assert(ser_ok(up));
    // 'b' (98) is above 'a' (97): down has key 1 < key 0
    assert(lex_lt(seq![97u8], seq![98u8]));
    lemma_reject_descending_pair::<AsciiCheck>(down, 0, 1);
    assert(AsciiCheck::ok(seq![97u8]));
    assert(AsciiCheck::ok(seq![98u8]));
    assert(AsciiCheck::ok(seq![49u8]));
    assert(AsciiCheck::ok(seq![50u8]));
    assert(ctx_wf::<AsciiCheck>(up)) by {
        assert forall|i: int| 0 <= i < up.len() implies entry_ok::<AsciiCheck>(#[trigger] up[i]) by {}
        assert forall|i: int, j: int| 0 <= i < j < up.len() implies lex_lt(
            (#[trigger] up[i]).0,
            (#[trigger] up[j]).0,
        ) by {
            assert(i == 0 && j == 1);
        }
    }
    theorem_roundtrip::<AsciiCheck>(up);
}
/// Two entries with the same key: rejected.
proof fn witness_duplicate_key()
    ensures
        dec::<AsciiCheck>(
            seq![0u8, 2u8, 0u8, 1u8, 97u8, 0u8, 1u8, 49u8, 0u8, 1u8, 97u8, 0u8, 1u8, 50u8],
        ) is None,
{
    let dup = seq![(seq![97u8], seq![49u8]), (seq![97u8], seq![50u8])];
    reveal_with_fuel(ser_entries, 3);
    assert(dup.skip(1).skip(1) =~= Seq::<(Bytes, Bytes)>::empty());
    assert(ser(dup) =~= seq![
        0u8, 2u8, 0u8, 1u8, 97u8, 0u8, 1u8, 49u8, 0u8, 1u8, 97u8, 0u8, 1u8, 50u8,
    ]);
    assert(entries_ok(dup));
    assert(ser_ok(dup));
    lemma_reject_repeated_key::<AsciiCheck>(dup, 0, 1);
}
/// Bytes after the last entry: rejected. {"a": "1"} followed by 0xFF.
proof fn witness_trailing_byte()
    ensures
        dec::<AsciiCheck>(seq![0u8, 1u8, 0u8, 1u8, 97u8, 0u8, 1u8, 49u8, 255u8]) is None,
{
    let l = seq![(seq![97u8], seq![49u8])];
    reveal_with_fuel(ser_entries, 2);
    assert(l.skip(1) =~= Seq::<(Bytes, Bytes)>::empty());
    assert(ser(l) =~= seq![0u8, 1u8, 0u8, 1u8, 97u8, 0u8, 1u8, 49u8]);
    assert(entries_ok(l));
    assert(ser_ok(l));
    lemma_reject_trailing_bytes::<AsciiCheck>(l, seq![255u8]);
    assert(ser(l) + seq![255u8] =~= seq![0u8, 1u8, 0u8, 1u8, 97u8, 0u8, 1u8, 49u8, 255u8]);
}
/// A key that the hook rejects (0xFF is not ASCII; it is also not valid UTF-8, A_UTF8_HOOK), and a
/// value that it rejects: both rejected.
proof fn witness_bad_utf8()
    ensures
        dec::<AsciiCheck>(seq![0u8, 1u8, 0u8, 1u8, 255u8, 0u8, 1u8, 49u8]) is None,
        dec::<AsciiCheck>(seq![0u8, 1u8, 0u8, 1u8, 97u8, 0u8, 1u8, 255u8]) is None,
{
    let lk = seq![(seq![255u8], seq![49u8])];
    let lv = seq![(seq![97u8], seq![255u8])];
    reveal_with_fuel(ser_entries, 2);
    assert(lk.skip(1) =~= Seq::<(Bytes, Bytes)>::empty());
    assert(lv.skip(1) =~= Seq::<(Bytes, Bytes)>::empty());
    assert(ser(lk) =~= seq![0u8, 1u8, 0u8, 1u8, 255u8, 0u8, 1u8, 49u8]);
    assert(ser(lv) =~= seq![0u8, 1u8, 0u8, 1u8, 97u8, 0u8, 1u8, 255u8]);
    assert(entries_ok(lk));
    assert(entries_ok(lv));
    assert(ser_ok(lk));
    assert(ser_ok(lv));
    assert(!AsciiCheck::ok(seq![255u8])) by {
        assert(seq![255u8][0] == 255u8);
    }
    lemma_reject_bad_utf8::<AsciiCheck>(lk, 0);
    lemma_reject_bad_utf8::<AsciiCheck>(lv, 0);
}
/// The empty key and the empty value are accepted. By `theorem_one_encoding_per_context` no other byte
/// string decodes to the same context. Not a gap in canonicity; the spec table does not require a
/// non-empty key.
proof fn witness_empty_key_and_value()
    ensures
        dec::<AsciiCheck>(seq![0u8, 1u8, 0u8, 0u8, 0u8, 1u8, 49u8]) == Some(
            seq![(Seq::<u8>::empty(), seq![49u8])],
        ),
        dec::<AsciiCheck>(seq![0u8, 1u8, 0u8, 0u8, 0u8, 0u8]) == Some(
            seq![(Seq::<u8>::empty(), Seq::<u8>::empty())],
        ),
{
    let l1 = seq![(Seq::<u8>::empty(), seq![49u8])];
    let l2 = seq![(Seq::<u8>::empty(), Seq::<u8>::empty())];
    reveal_with_fuel(ser_entries, 2);
    assert(l1.skip(1) =~= Seq::<(Bytes, Bytes)>::empty());
    assert(l2.skip(1) =~= Seq::<(Bytes, Bytes)>::empty());
    assert(ser(l1) =~= seq![0u8, 1u8, 0u8, 0u8, 0u8, 1u8, 49u8]);
    assert(ser(l2) =~= seq![0u8, 1u8, 0u8, 0u8, 0u8, 0u8]);
    assert(AsciiCheck::ok(Seq::<u8>::empty()));
    assert(AsciiCheck::ok(seq![49u8]));
    assert(entries_ok(l1));
    assert(entries_ok(l2));
    assert(ser_ok(l1));
    assert(ser_ok(l2));
    assert(ctx_wf::<AsciiCheck>(l1)) by {
        assert forall|i: int| 0 <= i < l1.len() implies entry_ok::<AsciiCheck>(#[trigger] l1[i]) by {}
    }
    assert(ctx_wf::<AsciiCheck>(l2)) by {
        assert forall|i: int| 0 <= i < l2.len() implies entry_ok::<AsciiCheck>(#[trigger] l2[i]) by {}
    }
    theorem_roundtrip::<AsciiCheck>(l1);
    theorem_roundtrip::<AsciiCheck>(l2);
}
/// A key that is a proper prefix of the next key sorts first ("a" before "ab"): accepted in that
/// order, rejected in the other order. Checks the prefix rule of `lex_lt`.
proof fn witness_prefix_order()
    ensures
        lex_lt(seq![97u8], seq![97u8, 98u8]),
        !lex_lt(seq![97u8, 98u8], seq![97u8]),
{
    reveal_with_fuel(lex_lt, 3);
    assert(seq![97u8, 98u8].skip(1) =~= seq![98u8]);
    assert(seq![97u8].skip(1) =~= Seq::<u8>::empty());
}
/// A count that claims two entries when one is present, and a first key length of 65535 with a short
/// input: both rejected (a length field larger than the bytes left is rejected before any read; the
/// general case is `lemma_reject_key_length_overflow` and `from_bytes_exec`).
proof fn witness_length_claims()
    ensures
        dec::<AsciiCheck>(seq![0u8, 2u8, 0u8, 1u8, 97u8, 0u8, 1u8, 49u8]) is None,
        dec::<AsciiCheck>(seq![0u8, 1u8, 255u8, 255u8, 97u8]) is None,
{
    let l = seq![(seq![97u8], seq![49u8])];
    reveal_with_fuel(ser_entries, 2);
    assert(l.skip(1) =~= Seq::<(Bytes, Bytes)>::empty());
    assert(ser_entries(l) =~= seq![0u8, 1u8, 97u8, 0u8, 1u8, 49u8]);
    assert(entries_ok(l));
    assert(ser_ok(l));
    lemma_reject_count_too_large::<AsciiCheck>(l, 2);
    assert(be16(2) =~= seq![0u8, 2u8]);
    assert(be16(2) + ser_entries(l) =~= seq![0u8, 2u8, 0u8, 1u8, 97u8, 0u8, 1u8, 49u8]);
    lemma_reject_max_key_length::<AsciiCheck>(seq![97u8]);
    assert(be16(1) =~= seq![0u8, 1u8]);
    assert(be16(65535) =~= seq![255u8, 255u8]);
    assert(be16(1) + (be16(65535) + seq![97u8]) =~= seq![0u8, 1u8, 255u8, 255u8, 97u8]);
}
/// The limits of `ser_ok`: a list with 65536 or more entries, or one with a key or a value of 65536 or
/// more bytes, is not `ser_ok`. `to_bytes_exec`'s postcondition (a `Some` result implies `ser_ok`) then
/// means it returns None (an error) for such a list and never a truncated encoding.
proof fn witness_unencodable()
    ensures
        forall|l: EcList| l.len() >= 65536 ==> !(#[trigger] ser_ok(l)),
        forall|l: EcList, i: int|
            0 <= i < l.len() && (#[trigger] l[i]).0.len() >= 65536 ==> !ser_ok(l),
        forall|l: EcList, i: int|
            0 <= i < l.len() && (#[trigger] l[i]).1.len() >= 65536 ==> !ser_ok(l),
{
}
} // verus!
fn main() {}
