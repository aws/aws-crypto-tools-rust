// =============================================================================
// VR-2026-T07 (TM-MPL-011, priority 3.84): IV draw, IV flow and length preconditions of the raw AES
//   keyring's wrap and unwrap, and of the `prim::aes_encrypt` / `prim::aes_decrypt` calls under them
//   (RawAesKeyring::wrap_data_key, the EDK loop of on_decrypt, RawAesKeyringBuilder::build's key gate)
//
// Run:  ~/verus/verus verus-proofs/t07_raw_aes_wrap.rs
// This file is NOT part of any cargo build (it lives outside mpl/, prim/, esdk/).
//
// =============================================================================
// 0. WHAT THIS FILE IS (read this first)
// =============================================================================
// Numbering. "Header section N" means the numbered blocks of this comment (0 to 8). "Code SECTION N"
// means the `// SECTION N:` banners inside `verus! { }`. Names in the form "t20 section N" and
// "t04 section N" point into those files.
//
// THIS IS A MODEL-LEVEL PROOF, NOT A PROOF OF THE SHIPPED CODE.
// It proves facts about a hand-written, re-typed model of three keyring functions. The shipped
// functions are native Rust over `Vec<u8>`, `String`, `Arc`, the crate's `Error` and
// `aws_mpl_primitives` (which wraps aws-lc-rs). None of that compiles under Verus. The model re-types
// the control flow and the byte assembly. It hides every primitive behind a contract (trait `Prim`,
// code SECTION 4). Nothing here detects a later edit to mpl/ or prim/. The link between model and code
// is the correspondence table in header section 2. A human reviewed it. No tool checks it.
//
// STATUS: PROVED at model level: `verification results:: 53 verified, 0 errors`, relative to the
// hypotheses in header section 4. No obligation is left failing on purpose (header section 8).
//
// WHAT THIS FILE DOES NOT PROVE (stated first because TM-MPL-011 is about it):
//   * It does NOT prove that the IV is fresh, random, unpredictable or unique.
//   * It does NOT prove that two calls to `wrap_data_key` use different IVs.
//   * It does NOT prove that the wrapping key is used fewer than 2^32 times, or that the birthday
//     bound for 96-bit random nonces is respected. The keyring keeps no counter (H_NO_STATE).
//   Freshness comes from the random number generator inside aws-lc-rs (`rand::fill`, called by prim
//   `generate_random_bytes`). A model cannot prove it. The model ASSUMES only a weak contract for the
//   generator (A_RNG, copied from T04). A call keeps the length of its buffer. A successful call is
//   appended to a ghost log once, and the log entry equals the buffer. A failed call leaves the log
//   unchanged. The contract says nothing about which bytes are written. A generator that returns
//   zeros every time meets it (`toy_generate_random_bytes`). The collision bound and the rotation
//   advice of TM-MPL-011 stay a probabilistic and operational argument. This file does not touch them.
//   What it DOES prove is the structure around the draw:
//     * one generator call per wrap, made inside `wrap_data_key`, 12 bytes. With no supplied data key,
//       `on_encrypt` makes one more call before it (the data key), as a separate log entry. "One
//       call" counts the model's two call sites and rests on H_NO_DRAW_PRIM;
//     * the bytes of that draw are the IV passed to AES-GCM and the IV written into the provider info;
//     * the length preconditions of the prim calls (wrapping key length, IV 12, tag 16, plaintext
//       buffer = ciphertext length) hold on every path that reaches the call. Verus checks them at
//       each call. The key-length one is the keyring invariant `inv`. `build_model` establishes
//       `inv`, and `build_then_wrap` shows the composition in the model. The link to the shipped
//       `build` is code reading (H_BUILD_ONLY, H_KEY_IMMUTABLE);
//     * the EDK layout, and that the unwrap path parses the same layout and reaches `aes_decrypt` with
//       the IV, key, ciphertext and tag that `wrap_data_key` used.
//   One conditional lemma (`wrap_twice`, last `ensures`): IF the draws of two calls differ (premise
//   A_RNG_DIFFERS, never proved), THEN the two provider infos differ.
//
// WHAT T07 ADDS OVER THE IN-CRATE PROOFS ON Mahnush_Verus (VR-013(d), VR-014; read-only comparison
// in .agents/tasks/mpl-batch4-proofs/dup-t07.md). VR-013(d) proves for `fill_random_core` that it
// returns and keeps the buffer length, and it says nothing about the bytes. VR-014 proves buffer
// effects of `aes_encrypt_core` and `aes_decrypt_core` inside prim, under its own assumptions (A19 for
// the `+ 16`, A20 for the equal buffer lengths). Those proofs have no keyring and no call count. This
// file takes the same facts as contracts (A_RNG, A_AES, A_AESD). It adds what only the caller shows.
//   * The draw is a separate generator call. Its buffer is the IV given to AES-GCM and also the IV
//     written into the provider info.
//   * The argument shapes at both AES call sites meet the `requires` of the contracts.
//   * The EDK has a fixed layout, and the unwrap path parses the layout the wrap wrote.
// T07 does not restate or use those proofs.
//
// =============================================================================
// 1. SOURCE MODELED  (repo esdk-native-mpl, branch MPL-Verus, HEAD 6dbbf90; mpl/, prim/, esdk/ unchanged by this work)
// =============================================================================
//   mpl/src/keyring/raw_aes_keyring.rs
//     :21-43    constants AUTH_TAG_LEN_LEN, IV_LEN_LEN, IV_LENGTH, IV_LENGTH_FIELD, TAG_LENGTH, TAG_LENGTH_BITS
//     :63-70    RawAesKeyringInner (name, key_namespace, key_name, wrapping_key, wrapping_alg)
//     :129-142  serialize_provider_info   (copied from T20, see header section 2; the `debug_assert!`
//               on the IV length, :130-134, is not modeled, see header section 6)
//     :146-184  wrap_data_key   (iv :151, draw :152-158, ciphertext :162, aes_encrypt :163-170,
//               EDK :179-183: id :180, info :181, ciphertext :182)
//     :191-219  decryptable_edk_iv   (copied from T20)
//     :350-390  build   (key-length gate :369-379, key moved in :386)
//     :399-420  on_encrypt   (Some :409-411, None :413-416)
//     :422-530  on_decrypt; loop body :448-495 (filter :449, tag gate :460-466, split :467-469,
//               buffer :471, aes_decrypt :472-487, length check :489-495)
//     :535-545  generate_random_data_key
//   mpl/src/structures/aes_wrapping_alg.rs :12-35   three variants; key_length :24-26; primitive :29-35
//   mpl/src/structures/encrypted_data_key.rs :57-145   builder and `build` (:135), which fails only on an unset field
//   prim/src/lib.rs
//     :128-132  generate_random_bytes(bytes) -> Result<(), Error>   (aws_lc_rs::rand::fill)
//     :138-155  AesGcm and key_length
//     :175-197  aes_encrypt   (extend :185, UnboundKey::new :187, Nonce :188-189, seal :193, tag :195)
//     :206-231  aes_decrypt   (length guard :215-221, key :223, nonce :224-225, open :228)
//   aws-lc-rs 1.18.1 (read from ~/.cargo registry, not proved): `Nonce::try_assume_unique_for_key`
//     (aead/nonce.rs:26) fails unless the slice has 12 bytes; `UnboundKey::new` (aead/unbound_key.rs:46)
//     fails unless the key has `key_len` bytes; `open_separate_gather_impl` (aead/unbound_key.rs:127, check at :140)
//     fails when `in_ciphertext_len != out_plaintext_len`; `rand::fill` (rand.rs:205) fails when
//     RAND_bytes does not return 1.
//
// Call sites (checked with grep over mpl/src and esdk/src): `wrap_data_key` is private and called at
// :410 and :415 only. `decryptable_edk_iv` is called at :449 only. Inside raw_aes_keyring.rs
// `generate_random_bytes` is called at :152 and :537 only, `aes_encrypt` at :163 only and
// `aes_decrypt` at :472 only. raw_aes_keyring.rs contains no `static`, `thread_local`, `unsafe`,
// `Mutex`, `RefCell` or `Cell`, and no `Arc::get_mut` or `make_mut`.
//
// =============================================================================
// 2. CORRESPONDENCE TABLE (model  <->  shipped code)
// =============================================================================
//  shipped                                           | model (this file)
//  --------------------------------------------------+--------------------------------------------
//  :63-70 RawAesKeyringInner (name, key_namespace,   | `RawAes` {ns, key_name, key, alg}; `inv` = key length
//    key_name, wrapping_key, wrapping_alg)           |   equals the algorithm's key length. `Arc` dropped.
//                                                    |   `ns` is `key_namespace`, `key_name` is `key_name`.
//                                                    |   The shipped field `name` (`{ns}/{name}`, returned
//                                                    |   by `name()`) is dropped: no modeled path reads it.
//  aes_wrapping_alg.rs:12-35, prim :138-155          | AesWrappingAlg, AesGcm, primitive, key_len_spec,
//                                                    |   wrapping_key_length
//  :350-390 build                                    | build_model: only the length gate (:369-379). The
//                                                    |   required-field checks (:351-354) and the namespace
//                                                    |   prefix check (:360-367, T24) are left out: they can
//                                                    |   only add Err paths. `build_then_wrap` composes it
//                                                    |   with `wrap_data_key`.
//  :129-142 serialize_provider_info                  | serialize_provider_info_exec, copied from T20. The
//                                                    |   `debug_assert!` on the IV length (:130-134) is left
//                                                    |   out, as in T20; it cannot fire on the modeled path
//                                                    |   (the IV has 12 bytes, R2).
//  :191-219 decryptable_edk_iv                       | decryptable_edk_iv_exec and `decode`, copied from T20
//  :146-184 wrap_data_key(&PlaintextDataKey, aad)    | wrap_data_key<P>(kr, rng, pt, aad)
//    -> Result<EncryptedDataKey, Error>              |   `pt`: plaintext_dk.as_bytes() (:167); `aad`: the result
//                                                    |   of to_bytes() computed by the caller (:403-406, H_AAD)
//  :151 let mut iv = vec![0u8; IV_LENGTH];           | let mut iv: Vec<u8> = vec![0u8; IV_LENGTH];
//  :152-158 generate_random_bytes(&mut iv).map_err   | match P::generate_random_bytes(rng, iv.as_mut_slice())
//    (.. Kind::Cryptographic ..)?                    |   { Ok => .., Err => return Err(Cryptographic) }
//  :162 let mut ciphertext = Vec::new();             | same
//  :163-175 aes_encrypt(alg.primitive(), &iv,        | P::aes_encrypt(primitive(kr.alg), iv.as_slice(),
//    &wrapping_key, pt, aad, &mut ciphertext)        |   kr.key.as_slice(), pt, aad, &mut ciphertext),
//    .map_err(..Cryptographic..)?                    |   Err -> Cryptographic
//  :179-183 EncryptedDataKey::builder()...build()    | Edk { id: ns, info: serialize(name, iv), ct: ciphertext }
//    (:180 id, :181 info, :182 ciphertext)           |   `build` Err (:183, encrypted_data_key.rs:135) is
//                                                    |   left out: all three fields are set (H_EDK_BUILD)
//  :399-420 on_encrypt                               | on_encrypt_edk<P>(kr, rng, pdk, dk_len, aad): the
//                                                    |   generator calls and the EDK; the materials updates
//                                                    |   (:411, :416, :419) are left out (H_MATERIALS)
//  :535-545 generate_random_data_key                 | the `None` arm: vec![0u8; dk_len] and one generator call
//  :427-432 on_decrypt, plaintext key already set    | left out: it returns Err(InvalidMaterials) before the
//                                                    |   AAD serialization and the loop, so it can only add
//                                                    |   an Err path (header section 6)
//  :448-495 on_decrypt loop body                     | unwrap_edk<P>(kr, pid, info, ct, aad, expected_dk_len);
//                                                    |   the `for` loop, `collected_errors` and :497-498 are
//                                                    |   left out. Each `continue` is one `UnwrapErr`.
//  generate_random_bytes (prim :128-132), a global   | trait method with a `&mut Rng` argument whose ghost
//    generator inside aws-lc-rs                      |   `log` lists every buffer handed out (copied from T04)
//
// COPIED items (body unchanged, apart from blank lines). From t04_branch_key_wrap.rs: `Rng` (:532), the
// trait shape of `Prim` and its A_RNG and A_AES clauses (:559), `seal_spec` (:538),
// `toy_generate_random_bytes` (:593), `log_extends` and the four `lemma_extends_*` (:727, :795-827),
// `be32` (:353), `u32_to_be_bytes` (:622). From t20_raw_aes_provider_info.rs: the constants
// (:305-312), `be32`, `be32_val`, `info_of`, `info_len`, `decode`, `spec_accepts` (:318-374),
// `lemma_be32_value`, `lemma_val_injective`, `lemma_val_eq_iff`, `lemma_layout`, `theorem_decode_iff`
// (:384-480), `theorem_roundtrip` (:557, renamed `theorem_codec_roundtrip`), `u32_to_be_bytes`,
// `u32_from_be_bytes`, `array4_from_slice`, `bytes_eq`, `serialize_provider_info_exec`,
// `decryptable_edk_iv_exec` (:774-896).
// ADAPTED items. From t04: `ErrKind` (:309; T04's second kind `Other` is replaced by `Validation`),
// `Error` (:317) and `AesGcm` (:510) are re-typed; `key_length` (:517) is renamed `key_len_spec`.
// NEW in this file: `TAG_LENGTH`, `lemma_constants` (not T04's item of that name), `open_spec`,
// the `aes_decrypt` contract (A_AESD), `AesWrappingAlg`, `primitive_spec`, `primitive`,
// `wrapping_key_length`, `aes_key_length`, `RawAes`, `Edk`, `UnwrapErr`, `first_draw`, `second_draw`,
// `wrap_sealed` (T04 has an item of that name with other arguments), `build_model`, `build_then_wrap`,
// `wrap_data_key`, `on_encrypt_edk`, `unwrap_edk`, `wrap_then_unwrap_layout`, `wrap_twice`,
// `theorem_wrap_unwrap_layout`, `lemma_alg_table` and the witnesses.
// Errors: the model keeps only the error KIND. Messages, causes and `Error::with_cause` are dropped.
//
// =============================================================================
// 3. WHAT IS SPEC-DERIVED AND WHAT IS CODE-DERIVED
// =============================================================================
// Spec text: spec/framework/raw-aes-keyring.md, "Key Provider Information" (:90-127), "OnEncrypt"
// (:153-186) and "OnDecrypt" (:188-229).
//   SPEC-DERIVED:
//     S1  OnEncrypt MUST use a cryptographically random generated IV of the wrapping algorithm's length (:171)
//     S2  the provider info IV field is "the bytes to use as the IV in the AES-GCM encryption" (:125-127)
//     S3  AES-GCM with the wrapping key as cipher key and the serialized encryption context as AAD (:169-170)
//     S4  OnDecrypt uses the encrypted key, the tag and the IV obtained from deserialization as AES-GCM
//         input, the wrapping key and the serialized encryption context as AAD (:220-224)
//     S5  the key provider ID is the key namespace (:177)
//   CODE-DERIVED (not stated by the spec): the IV is drawn by its own generator call inside
//   `wrap_data_key`; the data key (when absent) is drawn by a separate call before it; the output Vec
//   is built by `aes_encrypt` into an empty Vec; the ciphertext is split at `len - 16`; the key length
//   is checked once, in `build`, and not at the AES call sites.
//   The spec says "cryptographically random". Whether `aws_lc_rs::rand::fill` is one is a fact about
//   aws-lc-rs (A_RNG_FRESH, not used here). S2 is what makes "the IV in the info is the IV used" a
//   spec property; S1 is not proved (R1 shows the draw is a separate call, nothing about its quality).
//
// =============================================================================
// 4. HYPOTHESES AND EVIDENCE LEVELS
// =============================================================================
//  Evidence levels used in this file:
//    PROVED        machine-checked by Verus in this file, relative to the model and to the hypotheses
//    ASSUMED       taken as a premise or as a contract; not proved here (A_*)
//    CODE READING  a claim about the shipped code, std or aws-lc-rs that Verus does not see (H_*);
//                  checked by a human reading the source at the lines named
//  No `assume`, `admit`, `external_body`, `external`, `assume_specification` or `#[verifier...]`
//  attribute is written in this file (grep outside comments, no hits). The uninterpreted spec
//  functions are `seal_spec` and `open_spec`; both have no axioms.
//
//  Model boundary (decided here). Inside: the draw-and-wrap sequence of `wrap_data_key`, the
//  generator calls of `on_encrypt` around it, the build-time key gate, the body of the EDK loop of
//  `on_decrypt` up to the plaintext buffer, the three prim calls as contracts. Outside: the
//  encryption-context serialization, the materials updates, the early plaintext-key check of
//  `on_decrypt` (:427-432), the loop and the error collection, the builder checks other than the
//  key gate (T24 for the namespace), AES-GCM and the generator
//  themselves, zeroization, threads.
//
//  A_RNG  (ASSUMED, contract of `Prim::generate_random_bytes`; copied from T04). The buffer keeps its
//         length. On Ok the call is appended to the ghost log exactly once and the new log entry
//         equals the buffer. On Err the log is unchanged. NOTHING is assumed about the VALUES, not
//         even that every byte of the buffer is written.
//  A_RNG_FRESH  (NOT ASSUMED, NOT USED, NOT PROVED). That the draws are uniformly random and
//         independent. TM-MPL-011's mitigation depends on it. It is the aws-lc-rs trusted base.
//  A_AES  (ASSUMED, contract of `Prim::aes_encrypt`; copied from T04). On Ok the Vec grows by exactly
//         `seal_spec(alg, iv, key, message, aad)`, and that has message.len() + 16 bytes. `requires`:
//         key length equals `key_len_spec(alg)` and IV length 12. These are the two argument-shape
//         checks at prim :187-189. The shipped function returns Err when they fail, so the model asks
//         the caller to establish them, and Verus checks that at each call. On this branch prim/ has
//         no proof. The buffer effects of `aes_encrypt` are proved only in-crate on Mahnush_Verus
//         (VR-014). That proof relies on its own assumption A19 for the `+ 16`.
//  A_AESD (ASSUMED, contract of `Prim::aes_decrypt`; new). On Ok the plaintext buffer equals
//         `open_spec(alg, key, iv, aad, ciphertext, tag)`. The buffer keeps its length on every path.
//         `requires`: key length equals `key_len_spec(alg)`, IV 12, tag 16, and
//         `plain_text.len() == cipher_text.len()`. The first two are the shape checks at prim
//         :223-225. The last two are not argument-shape checks of prim itself. Prim only rejects
//         `plain < cipher` (:215-221). The equality is the aws-lc-rs check
//         (`open_separate_gather_impl`, 1.18.1, read; it is Mahnush_Verus's A20). The tag length is
//         checked below prim, on the C side, which was not read. Nothing is said about the plaintext
//         buffer on Err (aws-lc-rs documents it as possibly overwritten).
//  A_AEAD_RT  (NOT ASSUMED, NOT USED). `open(seal(m)) == m` and the integrity property of AES-GCM.
//         `seal_spec` and `open_spec` are unrelated uninterpreted functions, so the plaintext round
//         trip is NOT a result of this file.
//  A_STD, A_VSTD, A_BYTES  as in T20 and T04: big-endian `to_be_bytes` and `from_be_bytes`,
//         `split_at`, `try_into` and slice equality behave as modeled; vstd's specs for Vec, slices and
//         `vec![0u8; n]`; key names, ids and info are arbitrary byte sequences.
//  A_ALLOC (ASSUMED). Allocation succeeds. Rust aborts otherwise; it does not return Err.
//  H_MODEL_MATCH (CODE READING). The model's control flow and byte assembly equal the shipped code at
//         the lines in header section 2. Not machine-checked.
//  H_KEY_IMMUTABLE (CODE READING). After `build`, `wrapping_key` is never changed: `inner` is an
//         `Arc` of a struct with private fields, no setter, no interior mutability, and the only
//         writes to the field are the move at :386 and the `zeroize` in `Drop` (:74), after which the
//         keyring is gone. So `inv`, which `build_model` establishes, holds at every later call.
//         `wrapping_alg` is `Copy` and never changed either. The same `wrapping_alg` gives both the
//         key length (:369) and the primitive (:163, :473).
//  H_BUILD_ONLY (CODE READING). `RawAesKeyringInner` is constructed at one place only, :382 inside
//         `build`, and that construction comes after the gate at :370-379. Evidence: grep over
//         mpl/src and esdk/src finds the type defined at :63 and its struct literal only at :382.
//         So every keyring that `wrap_data_key` and `on_decrypt` see came through the gate.
//         Verus checks the composition only for the MODEL
//         (`build_then_wrap`: `build_model` Ok gives `inv`, which `wrap_data_key` requires). That the
//         shipped `inv` `requires` is met rests on H_BUILD_ONLY and H_KEY_IMMUTABLE together.
//  H_NO_STATE (CODE READING). `wrap_data_key` reads no `static`, `thread_local` or other cross-call
//         state. `iv` is a fresh local filled by the generator (:151-152). The only shared thing is
//         the generator, which the model makes visible as `Rng`. The log lists the draws of this call
//         chain only; draws by other threads (the aws-lc-rs generator is process-global) are not
//         modeled. This does not affect the per-call structure proved. It also means there is no wrap
//         counter, so nothing in the code bounds the number of wraps under one key.
//  H_NO_DRAW_DECRYPT (CODE READING). `on_decrypt` and `decryptable_edk_iv` call no generator
//         (grep: `generate_random_bytes` appears in raw_aes_keyring.rs only at :152 and :537). So
//         `unwrap_edk` takes no `Rng`.
//  H_NO_DRAW_PRIM (CODE READING). Nothing but the two modeled call sites draws from the generator
//         during a wrap. `aes_encrypt`, `aes_decrypt` (prim/src/lib.rs:175-231), `serialize_provider_info`
//         (:129-142) and `EncryptedDataKey::build` (encrypted_data_key.rs:133-145) call no generator.
//         Grep over prim/src and mpl/src: `generate_random_bytes` is defined at prim/src/lib.rs:128
//         with its one `rand::fill` at :129 and has no caller inside prim. The Rust signatures
//         of the model's `Prim::aes_encrypt`, `Prim::aes_decrypt` and the serializer take no `Rng`
//         and so bake this in. R1 and R6 ("exactly one call per wrap") depend on it. The log counts
//         calls of `generate_random_bytes` only. Any draw inside AWS-LC below the AEAD API is not
//         counted, and aws-lc-rs below `Nonce` and `UnboundKey` was not read for draws.
//  H_EDK_BUILD (CODE READING). `EncryptedDataKey::builder()...build()` (:179-183) fails only when a
//         field is unset (encrypted_data_key.rs:133-145, Kind::Validation). All three fields are set
//         before `build`, so the Err arm at :183 is unreachable and the model omits it. The
//         `ensures` "every Err is Cryptographic" of `wrap_data_key` depends on this.
//  H_PDK_BYTES (CODE READING). `PlaintextDataKey::new(bytes).as_bytes()` returns `bytes`
//         (algorithm_suite.rs:517-525), so the data key that `generate_random_data_key` draws is the
//         message `wrap_data_key` encrypts (:414-415).
//  H_MATERIALS (CODE READING). `add_encrypted_data_key`, `add_data_key` and the output builder
//         (:411, :416, :419, :497-498) make no generator call and do not touch the EDK bytes.
//  H_AAD (CODE READING). The AAD at encrypt and decrypt is `encryption_context().to_bytes()` of the
//         respective materials (:403-406, :436-439). Whether the two contexts are equal is a protocol
//         property outside this file; `wrap_then_unwrap_layout` passes one `aad` to both sides by hypothesis.
//  H_NO_OVERFLOW (CODE READING + Rust, as in T20). `name.len() + 20` does not exceed usize::MAX at the
//         real call sites: a `String` is at most isize::MAX bytes. It is a `requires` of the model.
//  H_ALG_CONSTANTS (CODE READING, as in T20). All three `AesWrappingAlg` variants have a 12-byte IV and
//         a 16-byte tag (aes_wrapping_alg.rs:8, raw_aes_keyring.rs:28-39). The IV and tag lengths do
//         not depend on the algorithm: the model has one `IV_LENGTH` and one `TAG_LENGTH`, and no
//         per-algorithm function for them. Only the key length depends on the algorithm
//         (`lemma_alg_table` proves that table). The enum is `#[non_exhaustive]`: a later variant
//         with other lengths needs a code change here, and this proof would not notice.
//  A_RNG_DIFFERS (ASSUMED, as the premise of one conditional `ensures`). "The draws of two calls
//         differ." It is the antecedent of the last `ensures` line of `wrap_twice`. It is never
//         established, and nothing here says it holds. (Named A_ because it is not a claim about
//         the code.)
//
// =============================================================================
// 5. MODEL-vs-CODE GAP
// =============================================================================
//  The shipped functions are not inside `verus!`, are not compiled here, and nothing detects a later
//  edit to raw_aes_keyring.rs or prim/src/lib.rs. To close the gap one needs ALL of:
//   1. `wrap_data_key`, `on_encrypt`, `on_decrypt`, `build` and `serialize_provider_info` moved into
//      `verus!`, or `cargo verus` on the crates (the Mahnush_Verus branch does this for prim only);
//   2. `assume_specification` for `Vec`, `String`, `Arc`, `Zeroizing`, `Error::with_cause` and
//      `u32::to_be_bytes`;
//   3. `generate_random_bytes`, `aes_encrypt` and `aes_decrypt` given contracts exactly as in trait
//      `Prim` (that is where the aws-lc-rs trusted base would be written down), and a ghost generator
//      log that the real global generator does not have;
//   4. the async trait methods `on_encrypt` and `on_decrypt` and the materials types specified.
//  Until then the evidence level is: hand-checked model + machine-checked logic.
//
// =============================================================================
// 6. NOT COVERED
// =============================================================================
//  * Termination with Ok. All `ensures` are partial correctness (`r is Ok ==> ...`). Nothing proves
//    that `wrap_data_key` returns Ok for any input; a model that always returned Err satisfies them.
//  * Freshness, randomness and uniqueness of the IV, the birthday bound, the usage bound of 2^32
//    wraps per key, and the quality of the data key draw.
//  * AES-GCM itself: confidentiality, authenticity and the plaintext round trip (A_AEAD_RT). The
//    round trip proved here is the round trip of the LAYOUT and of the call ARGUMENTS.
//  * The `for` loop of `on_decrypt`: ordering, error collection, the `attempted_decryption` flag and
//    the final error choice (:499-528).
//  * The encryption-context serialization and its equality across encrypt and decrypt (H_AAD).
//  * The materials updates and the output builders; the namespace and field checks of `build`.
//  * Dropped branches that are not on a modeled path. The `debug_assert!` on the IV length in
//    `serialize_provider_info` (:130-134): it cannot fire here, because R2 gives the IV 12 bytes,
//    and the model has no panics. The Err arm of `EncryptedDataKey::build` (:183,
//    encrypted_data_key.rs:135): unreachable because all three fields are set (H_EDK_BUILD). The
//    early `Err(InvalidMaterials)` of `on_decrypt` (:427-432), taken when the materials already hold
//    a plaintext data key: it runs before the AAD serialization and the loop, so it weakens no
//    length claim, but it is a branch the model does not have.
//  * Error causes. The model keeps the error kind only. Messages, `Error::with_cause` and the
//    cause chain are dropped. Which of several failing steps a real call reports is not modeled
//    beyond the kind.
//  * Zeroization. See O1 and O2 below: they are reported here only.
//  * Whether the generator or the seal can fail at all. The model lets each fail and proves the shape
//    of the failure, not its absence. The `Err` of `aes_decrypt` (tag mismatch) is not analyzed.
//  * Threads and the process-global generator state; timing and side channels.
//  * The length of the key in the `PlaintextDataKey` against the suite (the `Some` arm does not check
//    it here; `expected_dk_len` is checked on the decrypt side only).
//  * Allocation failure and the size limit of the output Vecs (A_ALLOC).
//
//  OBSERVATION O1 (code reading, Low, not a proof obligation; BUG-07(a) caller impact, T26 owns it).
//  `aes_encrypt` appends the message to the caller's Vec first (prim :185) and seals after.
//  In `wrap_data_key` the Vec is `ciphertext` (:162), a plain `Vec<u8>`. An Err after prim :185
//  returns with the clear data key at its tail, and `?` drops it without wiping. In `wrap_data_key`
//  the two shape checks (:187-189) cannot fail (this file, R3). So only a failing seal reaches it.
//  The proof of the prim-side buffer effect exists only on Mahnush_Verus (VR-014). The model has no
//  memory contents, so no honest expected-FAIL obligation can be written for it.
//  OBSERVATION O2 (code reading, Low, not a proof obligation; BUG-10, T26 owns it). In the EDK loop,
//  `plaintext_dk` (:471) is a plain `Vec<u8>`. After `aes_decrypt` returns Err (:481-486) it is
//  dropped un-wiped. aws-lc-rs may have partly written it. After Ok with a wrong length
//  (:489-494) an authenticated plaintext data key is dropped un-wiped. This file proves nothing
//  about wiping.
//  OBSERVATION O3 (not a gap). The tag-length and plaintext-buffer-length preconditions of
//  `aes_decrypt` are not guarded by prim itself (prim guards only `plain < cipher`, :215-221). The
//  keyring meets them by construction. The split at :467-469 gives a 16-byte tag, and the buffer is
//  sized from `encrypted_key.len()` at :471. R3 shows both for the model. A second caller of
//  `aes_decrypt` would have to do the same. This is not a problem of this caller.
//  OBSERVATION O4 (not a gap). The key length is checked once, in `build` (:369-379), and relied on
//  at both AES call sites. R3, R4 and R12 show the reliance is sound for the model, given
//  H_KEY_IMMUTABLE and H_BUILD_ONLY.
//  Mahnush_Verus's BUG-07 report reaches the same conclusion by code reading
//  (docs/verus-proofs-report.md :660-664).
//
// =============================================================================
// 7. RESULTS  (PROVED relative to the model and the hypotheses of header section 4)
// =============================================================================
//  R1  wrap_data_key, log      the generator log only grows, by at most one entry. On Ok it grows by
//                              exactly one, a 12-byte entry: one generator call per wrap, made inside
//                              the call. On Err the log is a prefix-extension of the old log. The
//                              count is a count of the model's call sites, given H_NO_DRAW_PRIM.
//  R2  wrap_data_key, IV flow  on Ok: ct == seal(alg, DRAW, key, pt, aad) and info == info_of(name,
//                              DRAW), where DRAW is that log entry; id == namespace. Verus accepts this
//                              only because the array passed to `aes_encrypt` and to the serializer
//                              is the array the generator filled (S2). The same keyring's `decode`
//                              accepts the EDK and returns exactly DRAW.
//  R3  prim preconditions      the `requires` of A_AES hold at the `aes_encrypt` call (key length
//                              from `inv`, IV 12 from `vec![0u8; 12]`) and the four `requires` of
//                              A_AESD hold at the `aes_decrypt` call (key length from `inv`, IV 12
//                              from `decode`, tag 16 from the split, plaintext buffer = ciphertext
//                              length from the allocation; the 12 comes from the `ensures` of the
//                              copied `decryptable_edk_iv_exec`). Verus checks all of them at the calls.
//                              The same facts are also written out as asserts before each call.
//  R4  build                   `build_model` returns Ok exactly when the key has the algorithm's
//                              length (16, 24 or 32). The Ok keyring satisfies `inv` and holds the
//                              checked key. The only Err is Validation. Caveat: that is the
//                              MODEL, which has only the length gate. The shipped `build` also
//                              returns Err for an unset field (:351-354) and a reserved namespace
//                              (:360-367, T24). Only "Ok implies the length matches" carries over to
//                              the shipped code, not "Ok exactly when".
//  R5  EDK shape               |ct| == |pt| + 16 (rests on A_AES); the info has name + 20 bytes
//                              (`lemma_layout`); the IV sits in the last 12 bytes.
//  R6  on_encrypt_edk          Some(p): one draw (the IV), the EDK wraps `p`. None: two draws, in this
//                              order, as two separate log entries: the data key (dk_len bytes), then the
//                              IV (12 bytes); the EDK wraps the first and carries the second. This is
//                              a statement about call structure. A_RNG leaves both values free, so it
//                              does not say the two values differ. Counts rest on H_NO_DRAW_PRIM.
//  R7  unwrap_edk              NotForKeyring exactly when `decode` rejects; CiphertextTooShort only
//                              when `decode` accepts and |ct| < 16; on Ok the plaintext buffer is
//                              `open(alg, key, IV, aad, ct[0..n], ct[n..n+16])` with IV the 12 bytes
//                              `decode` returns, n = |ct| - 16, and its length is n == expected_dk_len.
//  R8  wrap_then_unwrap_layout for the EDK that `wrap_data_key` just built, `unwrap_edk` never ends in
//                              NotForKeyring or CiphertextTooShort; on Ok the plaintext buffer is
//                              `open(alg, key, DRAW, aad, sealed[0..n], sealed[n..n+16])`, n = |pt|,
//                              where `sealed` is the seal that `wrap_data_key` produced. That is: the
//                              unwrap reads the layout the wrap wrote and reaches `aes_decrypt` with
//                              the wrap's IV, key, ciphertext and tag. It is not a plaintext round
//                              trip (A_AEAD_RT).
//  R9  wrap_twice              two calls make two log entries, one per call; each EDK carries and was
//                              sealed with ITS OWN call's draw. IF the draws differ (A_RNG_DIFFERS),
//                              THEN the two provider infos differ. The premise is never proved.
//  R10 spec-level layout       `theorem_wrap_unwrap_layout`: for any 12-byte IV and any sealed part of
//                              |msg| + 16 bytes, `decode` accepts the info and returns the IV, the
//                              length gate accepts, and the split at |msg| gives a |msg|-byte
//                              ciphertext and a 16-byte tag that recombine to the sealed part.
//  R11 witnesses               `toy_generate_random_bytes` meets A_RNG (the contract is consistent
//                              and does not force randomness); a concrete EDK shape for a 32-byte
//                              key (21-byte info, 48-byte ciphertext, 32 + 16 split); two concrete
//                              distinct draws give distinct infos; `lemma_constants` and
//                              `lemma_alg_table` pin the numbers.
//  R12 build_then_wrap         the model composition of the gate and the wrap. For any key,
//                              `build_model` then `wrap_data_key` makes NO generator call when the
//                              key length is not the algorithm's (the wrap is not reached). When it
//                              is, the keyring that `build_model` returned meets the `inv`
//                              `requires` of `wrap_data_key`, and the result is the R2 result for
//                              that keyring and that key. Whether the shipped keyrings all came
//                              through the gate is H_BUILD_ONLY and H_KEY_IMMUTABLE, code reading.
//
// =============================================================================
// 8. FINDINGS AND EXPECTED-FAIL OBLIGATIONS
// =============================================================================
//  No expected-FAIL obligation is included. Every property stated here that the code can meet at
//  model level, it meets. A comparison of the code with S1-S5 and with the length preconditions of
//  the prim calls found no gap: one draw per wrap, into the buffer that is passed on, the right
//  lengths on every path, every failing step returns Err. A failing obligation would have to be
//  invented. The points found are O1 and O2 (wiping, already recorded as BUG-07(a) and BUG-10, not
//  expressible in a model without memory contents) and O3 and O4 (observations).
//  One caveat on R5 and R10: the length |pt| + 16 rests on A_AES, which prim's own code supports
//  (prim :183-196) given two aws-lc-rs facts. On this branch nothing checks it.
// =============================================================================
use vstd::prelude::*;

verus! {

// ============================================================
// SECTION 1: Types and constants
// ============================================================

/// A byte string. Key names, provider ids, provider info and keys are byte sequences (A_BYTES).
pub type Bytes = Seq<u8>;

/// raw_aes_keyring.rs:23 `AUTH_TAG_LEN_LEN` and :26 `IV_LEN_LEN`: width of each length field.
/// COPIED from t20_raw_aes_provider_info.rs (section 1).
pub const AUTH_TAG_LEN_LEN: usize = 4;

pub const IV_LEN_LEN: usize = 4;

/// :31 `IV_LENGTH`, the IV length in bytes. The shipped constant is documented as the IV length
/// of all three wrapping algorithms (:28-30).
pub const IV_LENGTH: usize = 12;

/// :35 `IV_LENGTH_FIELD`, the value written into and read from the IV-length field.
pub const IV_LENGTH_FIELD: u32 = 12;

/// :39 `TAG_LENGTH`, the authentication tag length in bytes (16 for all three algorithms).
pub const TAG_LENGTH: usize = 16;

/// :43 `TAG_LENGTH_BITS`, the tag length in bits, as serialized.
pub const TAG_LENGTH_BITS: u32 = 128;

/// Error kind. `wrap_data_key` produces only `Cryptographic` (:153, :171); `build` produces
/// `Validation` (:371-378). The unwrap errors are separate (`UnwrapErr`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ErrKind {
    Cryptographic,
    Validation,
}

/// Model of crate::Error. Message and cause are dropped.
pub struct Error {
    pub kind: ErrKind,
}

/// prim::AesGcm (prim/src/lib.rs:134-143).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AesGcm {
    Aes128Gcm,
    Aes192Gcm,
    Aes256Gcm,
}

/// prim::AesGcm::key_length (prim/src/lib.rs:148-154).
pub open spec fn key_len_spec(alg: AesGcm) -> nat {
    match alg {
        AesGcm::Aes128Gcm => 16,
        AesGcm::Aes192Gcm => 24,
        AesGcm::Aes256Gcm => 32,
    }
}

pub fn aes_key_length(alg: AesGcm) -> (r: usize)
    ensures
        r == key_len_spec(alg),
{
    match alg {
        AesGcm::Aes128Gcm => 16,
        AesGcm::Aes192Gcm => 24,
        AesGcm::Aes256Gcm => 32,
    }
}

/// mpl/src/structures/aes_wrapping_alg.rs:12-19 (three variants, each "12-byte IV and 16-byte tag").
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AesWrappingAlg {
    AlgAes128GcmIv12Tag16,
    AlgAes192GcmIv12Tag16,
    AlgAes256GcmIv12Tag16,
}

/// aes_wrapping_alg.rs:29-35 `primitive`.
pub open spec fn primitive_spec(a: AesWrappingAlg) -> AesGcm {
    match a {
        AesWrappingAlg::AlgAes128GcmIv12Tag16 => AesGcm::Aes128Gcm,
        AesWrappingAlg::AlgAes192GcmIv12Tag16 => AesGcm::Aes192Gcm,
        AesWrappingAlg::AlgAes256GcmIv12Tag16 => AesGcm::Aes256Gcm,
    }
}

pub fn primitive(a: AesWrappingAlg) -> (r: AesGcm)
    ensures
        r == primitive_spec(a),
{
    match a {
        AesWrappingAlg::AlgAes128GcmIv12Tag16 => AesGcm::Aes128Gcm,
        AesWrappingAlg::AlgAes192GcmIv12Tag16 => AesGcm::Aes192Gcm,
        AesWrappingAlg::AlgAes256GcmIv12Tag16 => AesGcm::Aes256Gcm,
    }
}

/// aes_wrapping_alg.rs:24-26 `key_length` = `self.primitive().key_length()`.
pub open spec fn wrapping_key_length(a: AesWrappingAlg) -> nat {
    key_len_spec(primitive_spec(a))
}

/// The keyring state the three functions read: `RawAesKeyringInner` (raw_aes_keyring.rs:63-70),
/// flattened (the `Arc` is dropped). `ns` is `key_namespace` and `key_name` is `key_name`; the
/// shipped `name` field (`{ns}/{key_name}`) is not modeled. The shipped fields are private and
/// never mutated after `build` (H_KEY_IMMUTABLE). `inv` is the one fact the model needs from `build`.
pub struct RawAes {
    pub ns: Vec<u8>,
    pub key_name: Vec<u8>,
    pub key: Vec<u8>,
    pub alg: AesWrappingAlg,
}

impl RawAes {
    /// The invariant `build` establishes: the wrapping key has the length of the algorithm's key.
    pub open spec fn inv(&self) -> bool {
        self.key@.len() == wrapping_key_length(self.alg)
    }
}

/// Model of `EncryptedDataKey` (encrypted_data_key.rs:12-24): provider id, provider info, ciphertext.
pub struct Edk {
    pub id: Vec<u8>,
    pub info: Vec<u8>,
    pub ct: Vec<u8>,
}

/// The constants agree with each other and with the values the model's contracts rely on:
/// a 12-byte IV (aws-lc-rs `NONCE_LEN`, read from `Nonce::try_assume_unique_for_key`), a 16-byte tag
/// and its length in bits (128), two 4-byte length fields. Pins the numbers, so that a change of one
/// constant is caught here and not only by the lemmas that happen to use it.
pub proof fn lemma_constants()
    ensures
        IV_LENGTH == 12,
        IV_LENGTH_FIELD as int == IV_LENGTH as int,
        TAG_LENGTH == 16,
        TAG_LENGTH_BITS as int == 8 * (TAG_LENGTH as int),
        AUTH_TAG_LEN_LEN == 4,
        IV_LEN_LEN == 4,
{
}

// ============================================================
// SECTION 2: Specification functions
// ============================================================

/// 4-byte big-endian encoding of x, stated arithmetically (most significant byte first).
/// COPIED from t20_raw_aes_provider_info.rs (section 2), which copied it from t04_branch_key_wrap.rs.
/// Models `u32::to_be_bytes` (:138, :139).
pub open spec fn be32(x: u32) -> Bytes {
    seq![
        ((x / 0x1000000u32) % 256u32) as u8,
        ((x / 0x10000u32) % 256u32) as u8,
        ((x / 0x100u32) % 256u32) as u8,
        (x % 256u32) as u8,
    ]
}

/// The value of four bytes read as a big-endian unsigned integer. COPIED from t20. Models
/// `u32::from_be_bytes` (:208, :214).
pub open spec fn be32_val(s: Bytes) -> int
    recommends
        s.len() == 4,
{
    (s[0] as int) * 16777216 + (s[1] as int) * 65536 + (s[2] as int) * 256 + (s[3] as int)
}

/// The provider info written by `serialize_provider_info` (:129-142), for any IV length:
/// `key_name || be32(128) || be32(12) || iv`. COPIED from t20 (section 2).
pub open spec fn info_of(name: Bytes, iv: Bytes) -> Bytes {
    name + be32(TAG_LENGTH_BITS) + be32(IV_LENGTH_FIELD) + iv
}

/// The length `decryptable_edk_iv` requires of the info (:198). COPIED from t20.
pub open spec fn info_len(name: Bytes) -> int {
    name.len() + (AUTH_TAG_LEN_LEN as int) + (IV_LEN_LEN as int) + (IV_LENGTH as int)
}

/// `decryptable_edk_iv` (:191-219), same checks in the same order. COPIED from t20 (section 2).
pub open spec fn decode(ns: Bytes, name: Bytes, pid: Bytes, info: Bytes) -> Option<Bytes> {
    if pid != ns {
        None
    } else if info.len() != info_len(name) {
        None
    } else {
        let n = name.len() as int;
        if info.subrange(0, n) != name {
            None
        } else if be32_val(info.subrange(n, n + 4)) != TAG_LENGTH_BITS as int {
            None
        } else if be32_val(info.subrange(n + 4, n + 8)) != IV_LENGTH_FIELD as int {
            None
        } else {
            Some(info.subrange(n + 8, info.len() as int))
        }
    }
}

/// The spec sentences for the attempt condition, without the sequence of checks. COPIED from t20.
pub open spec fn spec_accepts(ns: Bytes, name: Bytes, pid: Bytes, info: Bytes, iv: Bytes) -> bool {
    &&& pid == ns
    &&& iv.len() == IV_LENGTH
    &&& info == info_of(name, iv)
}

/// The AES-GCM seal of `msg` under (alg, key, iv, aad): ciphertext followed by the 16-byte tag.
/// UNINTERPRETED: no definition and no axiom. Used only through the contract of `Prim::aes_encrypt`.
/// (Same item as in t04_branch_key_wrap.rs section 4.)
pub uninterp spec fn seal_spec(alg: AesGcm, iv: Seq<u8>, key: Seq<u8>, msg: Seq<u8>, aad: Seq<u8>) -> Seq<u8>;

/// The AES-GCM open of (ciphertext, tag) under (alg, key, iv, aad): the plaintext buffer that
/// `aes_decrypt` fills on Ok. UNINTERPRETED: no definition and no axiom. In particular there is NO
/// axiom `open(seal(m)) == m`, so the plaintext round trip is not a result of this file.
pub uninterp spec fn open_spec(
    alg: AesGcm,
    key: Seq<u8>,
    iv: Seq<u8>,
    aad: Seq<u8>,
    ct: Seq<u8>,
    tag: Seq<u8>,
) -> Seq<u8>;

/// The EDK ciphertext `wrap_data_key` produces: `seal(alg, iv, key, message, aad)` (:163-170,
/// into an empty Vec, :162).
pub open spec fn wrap_sealed(alg: AesWrappingAlg, iv: Seq<u8>, key: Seq<u8>, msg: Seq<u8>, aad: Seq<u8>) -> Seq<u8> {
    seal_spec(primitive_spec(alg), iv, key, msg, aad)
}

// ============================================================
// SECTION 3: Lemmas on the provider-info codec (COPIED from t20, section 3 to 5)
// ============================================================

/// be32 is a big-endian encoding: the four bytes read back to x. COPIED from t20 (proof body unchanged).
pub proof fn lemma_be32_value(x: u32)
    ensures
        be32_val(be32(x)) == x as int,
{
    let a = x / 0x1000000u32;
    let b = (x / 0x10000u32) % 256u32;
    let c = (x / 0x100u32) % 256u32;
    let d = x % 256u32;
    assert(a < 256) by (nonlinear_arith)
        requires
            a == x / 0x1000000u32,
    ;
    assert(((x / 0x1000000u32) % 256u32) == a) by (nonlinear_arith)
        requires
            a == x / 0x1000000u32,
            a < 256,
    ;
    assert((a as int) * 16777216 + (b as int) * 65536 + (c as int) * 256 + (d as int) == x as int)
        by (bit_vector)
        requires
            a == x / 0x1000000u32,
            b == (x / 0x10000u32) % 256u32,
            c == (x / 0x100u32) % 256u32,
            d == x % 256u32,
    ;
}

/// Four bytes with the same big-endian value are the same four bytes. COPIED from t20.
pub proof fn lemma_val_injective(s: Bytes, t: Bytes)
    requires
        s.len() == 4,
        t.len() == 4,
        be32_val(s) == be32_val(t),
    ensures
        s == t,
{
    assert(s[0] == t[0] && s[1] == t[1] && s[2] == t[2] && s[3] == t[3]) by (nonlinear_arith)
        requires
            s.len() == 4,
            t.len() == 4,
            0 <= s[0] <= 255 && 0 <= s[1] <= 255 && 0 <= s[2] <= 255 && 0 <= s[3] <= 255,
            0 <= t[0] <= 255 && 0 <= t[1] <= 255 && 0 <= t[2] <= 255 && 0 <= t[3] <= 255,
            be32_val(s) == be32_val(t),
    ;
    assert(s =~= t);
}

/// Reading four bytes as a big-endian integer gives x exactly when the bytes are `be32(x)`. COPIED from t20.
pub proof fn lemma_val_eq_iff(s: Bytes, x: u32)
    requires
        s.len() == 4,
    ensures
        (be32_val(s) == x as int) <==> (s == be32(x)),
{
    lemma_be32_value(x);
    if be32_val(s) == x as int {
        assert(be32(x).len() == 4);
        lemma_val_injective(s, be32(x));
    }
}

/// Layout of the provider info: fields in order, at these offsets. COPIED from t20 (`lemma_layout`).
pub proof fn lemma_layout(name: Bytes, iv: Bytes)
    ensures
        info_of(name, iv).len() == name.len() + 4 + 4 + iv.len(),
        info_of(name, iv).subrange(0, name.len() as int) == name,
        info_of(name, iv).subrange(name.len() as int, name.len() as int + 4) == be32(TAG_LENGTH_BITS),
        info_of(name, iv).subrange(name.len() as int + 4, name.len() as int + 8) == be32(IV_LENGTH_FIELD),
        info_of(name, iv).subrange(name.len() as int + 8, info_of(name, iv).len() as int) == iv,
        be32(TAG_LENGTH_BITS) == seq![0u8, 0u8, 0u8, 128u8],
        be32(IV_LENGTH_FIELD) == seq![0u8, 0u8, 0u8, 12u8],
{
    let i = info_of(name, iv);
    let n = name.len() as int;
    assert(be32(TAG_LENGTH_BITS) =~= seq![0u8, 0u8, 0u8, 128u8]);
    assert(be32(IV_LENGTH_FIELD) =~= seq![0u8, 0u8, 0u8, 12u8]);
    assert(i.len() == n + 8 + iv.len());
    assert(i.subrange(0, n) =~= name);
    assert(i.subrange(n, n + 4) =~= be32(TAG_LENGTH_BITS));
    assert(i.subrange(n + 4, n + 8) =~= be32(IV_LENGTH_FIELD));
    assert(i.subrange(n + 8, i.len() as int) =~= iv);
}

/// `decode` returns `Some(iv)` exactly when `spec_accepts`. COPIED from t20 (`theorem_decode_iff`).
pub proof fn theorem_decode_iff(ns: Bytes, name: Bytes, pid: Bytes, info: Bytes, iv: Bytes)
    ensures
        (decode(ns, name, pid, info) == Some(iv)) <==> spec_accepts(ns, name, pid, info, iv),
{
    let n = name.len() as int;
    if decode(ns, name, pid, info) == Some(iv) {
        assert(pid == ns);
        assert(info.len() == info_len(name));
        assert(info.subrange(0, n) == name);
        assert(be32_val(info.subrange(n, n + 4)) == TAG_LENGTH_BITS as int);
        assert(be32_val(info.subrange(n + 4, n + 8)) == IV_LENGTH_FIELD as int);
        assert(iv == info.subrange(n + 8, info.len() as int));
        assert(info.subrange(n, n + 4).len() == 4);
        assert(info.subrange(n + 4, n + 8).len() == 4);
        lemma_val_eq_iff(info.subrange(n, n + 4), TAG_LENGTH_BITS);
        lemma_val_eq_iff(info.subrange(n + 4, n + 8), IV_LENGTH_FIELD);
        assert(iv.len() == IV_LENGTH);
        assert(info =~= info_of(name, iv));
    }
    if spec_accepts(ns, name, pid, info, iv) {
        lemma_layout(name, iv);
        lemma_be32_value(TAG_LENGTH_BITS);
        lemma_be32_value(IV_LENGTH_FIELD);
        assert(info.len() == info_len(name));
        assert(info.subrange(0, n) == name);
        assert(info.subrange(n, n + 4) == be32(TAG_LENGTH_BITS));
        assert(info.subrange(n + 4, n + 8) == be32(IV_LENGTH_FIELD));
        assert(info.subrange(n + 8, info.len() as int) == iv);
    }
}

/// Round trip of the codec, for a 12-byte IV. COPIED from t20 (`theorem_roundtrip`).
pub proof fn theorem_codec_roundtrip(ns: Bytes, name: Bytes, iv: Bytes)
    requires
        iv.len() == IV_LENGTH,
    ensures
        decode(ns, name, ns, info_of(name, iv)) == Some(iv),
{
    theorem_decode_iff(ns, name, ns, info_of(name, iv), iv);
}

// ============================================================
// SECTION 4: The primitives as contracts. THIS IS THE TRUSTED BASE OF THE MODEL.
// ============================================================

/// Ghost model of the random number generator behind `generate_random_bytes`
/// (prim/src/lib.rs:128-132, which calls `aws_lc_rs::rand::fill`). The shipped function has no such
/// parameter: the generator is process-global state inside aws-lc-rs. The model threads it as an
/// explicit `&mut Rng` so that the proof can SEE how many draws a call makes. `log` records every
/// buffer the generator has handed out, in call order. It says nothing about the VALUES (A_RNG).
/// COPIED from t04_branch_key_wrap.rs section 4.
pub struct Rng {
    pub log: Ghost<Seq<Seq<u8>>>,
}

/// Stands for the three `aws_mpl_primitives` functions the keyring calls (prim/src/lib.rs:128-132
/// `generate_random_bytes`, :175-197 `aes_encrypt`, :206-231 `aes_decrypt`), argument order as in
/// the shipped signatures. Every contract below is a HYPOTHESIS on any implementation, not a proved fact:
///   A_RNG   `generate_random_bytes`: the buffer keeps its length; on Ok the call is recorded in the
///           log exactly once and the buffer equals the recorded entry; on Err the log is unchanged.
///           NOTHING is said about which bytes are drawn. COPIED from T04.
///   A_AES   `aes_encrypt`: on Ok the Vec grows by exactly `seal_spec(..)`, and that has
///           `message.len() + 16` bytes. COPIED from T04. The `requires` (key length for `alg`, IV
///           length 12) are the two argument-shape checks at :187-189; the shipped function returns
///           Err when they fail, so the model asks the CALLER to establish them. Nothing is said
///           about the Vec on Err.
///   A_AESD  `aes_decrypt`: on Ok the plaintext buffer equals `open_spec(..)` of the arguments, and
///           the buffer keeps its length. The `requires` are: key length for `alg` and IV length 12
///           (the checks at :223-225, which return Err in the shipped function); tag length 16 and
///           `plain_text.len() == cipher_text.len()`. The last one is the aws-lc-rs equality check
///           (`open_separate_gather_impl`, aws-lc-rs 1.18.1, read, not proved; this is A20 of
///           Mahnush_Verus). The shipped function returns Err when a precondition fails. Nothing is
///           said about the buffer contents on Err.
pub trait Prim {
    fn generate_random_bytes(rng: &mut Rng, bytes: &mut [u8]) -> (r: Result<(), Error>)
        ensures
            final(bytes)@.len() == old(bytes)@.len(),
            r is Ok ==> final(rng).log@ == old(rng).log@.push(final(bytes)@),
            r is Err ==> final(rng).log@ == old(rng).log@,
    ;

    fn aes_encrypt(
        alg: AesGcm,
        iv: &[u8],
        key: &[u8],
        message: &[u8],
        aad: &[u8],
        cipher_text: &mut Vec<u8>,
    ) -> (r: Result<(), Error>)
        requires
            key@.len() == key_len_spec(alg),
            iv@.len() == IV_LENGTH,
        ensures
            r is Ok ==> final(cipher_text)@ == old(cipher_text)@ + seal_spec(alg, iv@, key@, message@, aad@),
            r is Ok ==> seal_spec(alg, iv@, key@, message@, aad@).len() == message@.len() + TAG_LENGTH,
    ;

    fn aes_decrypt(
        alg: AesGcm,
        key: &[u8],
        cipher_text: &[u8],
        auth_tag: &[u8],
        iv: &[u8],
        aad: &[u8],
        plain_text: &mut [u8],
    ) -> (r: Result<(), Error>)
        requires
            key@.len() == key_len_spec(alg),
            iv@.len() == IV_LENGTH,
            auth_tag@.len() == TAG_LENGTH,
            plain_text@.len() == cipher_text@.len(),
        ensures
            final(plain_text)@.len() == old(plain_text)@.len(),
            r is Ok ==> final(plain_text)@ == open_spec(alg, key@, iv@, aad@, cipher_text@, auth_tag@),
    ;
}

/// Satisfiability of A_RNG: a generator that fills zeros and records the call meets the contract.
/// It shows the contract is consistent, and that it does not force randomness. COPIED from T04.
pub fn toy_generate_random_bytes(rng: &mut Rng, bytes: &mut [u8]) -> (r: Result<(), Error>)
    ensures
        final(bytes)@.len() == old(bytes)@.len(),
        r is Ok ==> final(rng).log@ == old(rng).log@.push(final(bytes)@),
        r is Err ==> final(rng).log@ == old(rng).log@,
{
    let mut i: usize = 0;
    let n = bytes.len();
    while i < n
        invariant
            n == bytes@.len(),
            n == old(bytes)@.len(),
            i <= n,
        decreases n - i,
    {
        bytes[i] = 0u8;
        i += 1;
    }
    let ghost new_log = rng.log@.push(bytes@);
    rng.log = Ghost(new_log);
    Ok(())
}

// ============================================================
// SECTION 5: Executable models of the provider-info codec (COPIED from t20, section 8)
// ============================================================

/// Model of `u32::to_be_bytes` (A_STD). COPIED from t20 (body unchanged), which copied it from T04.
pub fn u32_to_be_bytes(x: u32) -> (r: [u8; 4])
    ensures
        r@ == be32(x),
{
    proof {
        assert((x >> 24u32) == x / 0x1000000u32) by (bit_vector);
        assert(((x >> 16u32) & 0xffu32) == (x / 0x10000u32) % 256u32) by (bit_vector);
        assert(((x >> 8u32) & 0xffu32) == (x / 0x100u32) % 256u32) by (bit_vector);
        assert((x & 0xffu32) == x % 256u32) by (bit_vector);
    }
    let r = [
        (x >> 24) as u8,
        ((x >> 16) & 0xff) as u8,
        ((x >> 8) & 0xff) as u8,
        (x & 0xff) as u8,
    ];
    assert(r@ =~= be32(x));
    r
}

/// Model of `u32::from_be_bytes` (A_STD). COPIED from t20 (body unchanged).
pub fn u32_from_be_bytes(a: [u8; 4]) -> (r: u32)
    ensures
        r as int == be32_val(a@),
{
    let b0 = a[0] as u32;
    let b1 = a[1] as u32;
    let b2 = a[2] as u32;
    let b3 = a[3] as u32;
    proof {
        assert(b0 <= 255 && b1 <= 255 && b2 <= 255 && b3 <= 255);
    }
    let r: u32 = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
    proof {
        assert(((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) == b0 * 0x1000000u32 + b1 * 0x10000u32
            + b2 * 0x100u32 + b3) by (bit_vector)
            requires
                b0 <= 255 && b1 <= 255 && b2 <= 255 && b3 <= 255,
        ;
        assert(a@[0] as int == b0 as int);
        assert(a@[1] as int == b1 as int);
        assert(a@[2] as int == b2 as int);
        assert(a@[3] as int == b3 as int);
        assert(r as int == (b0 as int) * 16777216 + (b1 as int) * 65536 + (b2 as int) * 256 + (b3
            as int)) by (nonlinear_arith)
            requires
                r == b0 * 0x1000000u32 + b1 * 0x10000u32 + b2 * 0x100u32 + b3,
                b0 <= 255 && b1 <= 255 && b2 <= 255 && b3 <= 255,
        ;
    }
    r
}

/// Model of "copy a 4-byte slice into a [u8;4]" = `try_into().ok()?` at :207 and :213. COPIED from t20.
pub fn array4_from_slice(s: &[u8]) -> (r: [u8; 4])
    requires
        s@.len() == 4,
    ensures
        r@ == s@,
{
    let r = [s[0], s[1], s[2], s[3]];
    assert(r@ =~= s@);
    r
}

/// Model of `<[u8] as PartialEq>::eq` (`!=` at :192 and :202), A_STD. COPIED from t20.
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

/// `serialize_provider_info` (:129-142), for any IV length. COPIED from t20 (`requires` is H_NO_OVERFLOW).
pub fn serialize_provider_info_exec(name: &[u8], iv: &[u8]) -> (r: Vec<u8>)
    requires
        name@.len() + iv@.len() + 8 <= usize::MAX,
    ensures
        r@ == info_of(name@, iv@),
{
    let mut info: Vec<u8> = Vec::with_capacity(name.len() + AUTH_TAG_LEN_LEN + IV_LEN_LEN + iv.len());
    info.extend_from_slice(name);
    let t = u32_to_be_bytes(TAG_LENGTH_BITS);
    info.extend_from_slice(&t);
    let l = u32_to_be_bytes(IV_LENGTH_FIELD);
    info.extend_from_slice(&l);
    info.extend_from_slice(iv);
    proof {
        assert(info@ =~= info_of(name@, iv@));
    }
    info
}

/// `decryptable_edk_iv` (:191-219). COPIED from t20 (body and contract unchanged).
pub fn decryptable_edk_iv_exec<'e>(ns: &[u8], name: &[u8], pid: &[u8], info: &'e [u8]) -> (r: Option<
    &'e [u8],
>)
    requires
        name@.len() + 20 <= usize::MAX,
    ensures
        match r {
            Some(iv) => decode(ns@, name@, pid@, info@) == Some(iv@) && iv@.len() == IV_LENGTH,
            None => decode(ns@, name@, pid@, info@) is None,
        },
{
    if !bytes_eq(pid, ns) {
        return None;
    }
    let n = name.len();
    if info.len() != n + AUTH_TAG_LEN_LEN + IV_LEN_LEN + IV_LENGTH {
        return None;
    }
    let info_name = &info[0..n];
    let rest = &info[n..info.len()];
    if !bytes_eq(info_name, name) {
        return None;
    }
    let tag_bits_s = &rest[0..AUTH_TAG_LEN_LEN];
    let rest2 = &rest[AUTH_TAG_LEN_LEN..rest.len()];
    let tag_bits = array4_from_slice(tag_bits_s);
    if u32_from_be_bytes(tag_bits) != TAG_LENGTH_BITS {
        return None;
    }
    let iv_len_s = &rest2[0..IV_LEN_LEN];
    let iv = &rest2[IV_LEN_LEN..rest2.len()];
    let iv_len = array4_from_slice(iv_len_s);
    if u32_from_be_bytes(iv_len) != IV_LENGTH_FIELD {
        return None;
    }
    proof {
        let ni = n as int;
        assert(info_name@ =~= info@.subrange(0, ni));
        assert(tag_bits_s@ =~= info@.subrange(ni, ni + 4));
        assert(iv_len_s@ =~= info@.subrange(ni + 4, ni + 8));
        assert(iv@ =~= info@.subrange(ni + 8, info@.len() as int));
    }
    Some(iv)
}

// ============================================================
// SECTION 6: Specification of the generator log
// ============================================================

/// `new` is `old` followed by zero or more entries. (The generator only ever appends.) Same item as in T04.
pub open spec fn log_extends(old: Seq<Seq<u8>>, new: Seq<Seq<u8>>) -> bool {
    &&& old.len() <= new.len()
    &&& new.subrange(0, old.len() as int) == old
}

/// The buffer of the first generator call made after `old`.
pub open spec fn first_draw(old: Seq<Seq<u8>>, new: Seq<Seq<u8>>) -> Seq<u8> {
    new[old.len() as int]
}

/// The buffer of the second generator call made after `old`.
pub open spec fn second_draw(old: Seq<Seq<u8>>, new: Seq<Seq<u8>>) -> Seq<u8> {
    new[old.len() as int + 1]
}

pub proof fn lemma_extends_refl(a: Seq<Seq<u8>>)
    ensures
        log_extends(a, a),
{
    assert(a.subrange(0, a.len() as int) =~= a);
}

pub proof fn lemma_extends_push(a: Seq<Seq<u8>>, x: Seq<u8>)
    ensures
        log_extends(a, a.push(x)),
        a.push(x).len() == a.len() + 1,
        a.push(x)[a.len() as int] == x,
{
    assert(a.push(x).subrange(0, a.len() as int) =~= a);
}

pub proof fn lemma_extends_trans(a: Seq<Seq<u8>>, b: Seq<Seq<u8>>, c: Seq<Seq<u8>>)
    requires
        log_extends(a, b),
        log_extends(b, c),
    ensures
        log_extends(a, c),
{
    assert(c.subrange(0, a.len() as int) =~= a) by {
        assert forall|i: int| #![auto] 0 <= i < a.len() implies c.subrange(0, a.len() as int)[i] == a[i] by {
            assert(c.subrange(0, b.len() as int)[i] == b[i]);
            assert(b.subrange(0, a.len() as int)[i] == a[i]);
        }
    }
}

/// An entry that is in `old` stays at the same index in any extension of `old`.
pub proof fn lemma_extends_index(old: Seq<Seq<u8>>, new: Seq<Seq<u8>>, k: int)
    requires
        log_extends(old, new),
        0 <= k < old.len(),
    ensures
        new[k] == old[k],
{
    assert(new.subrange(0, old.len() as int)[k] == old[k]);
}

// ============================================================
// SECTION 7: build (raw_aes_keyring.rs:350-390), the wrapping-key length gate only
// ============================================================

/// Model of the key-length gate of `RawAesKeyringBuilder::build` (:369-379). Only this check is
/// modeled: the required-field checks (:351-354) and the reserved namespace prefix (:360-367, T24)
/// can only add Err paths, so leaving them out cannot make the model accept a key the shipped
/// function rejects for its length. `wrapping_key` is moved into the keyring unchanged (:386,
/// `mem::take`), so the stored key is the checked key.
///
/// `ensures`: Ok exactly when the key length equals the algorithm's key length. That "exactly when"
/// holds for the model only. The shipped function has further Err sources, so only "Ok implies the
/// length matches" carries over. An Ok keyring satisfies `inv`. The only Err is Validation.
/// `build_then_wrap` below uses `Ok ==> inv`, so a weaker claim here is rejected.
pub fn build_model(ns: Vec<u8>, name: Vec<u8>, wrapping_key: Vec<u8>, alg: AesWrappingAlg) -> (r: Result<RawAes, Error>)
    ensures
        r is Ok <==> wrapping_key@.len() == wrapping_key_length(alg),
        r is Ok ==> r->Ok_0.inv(),
        r is Ok ==> r->Ok_0.key@ == wrapping_key@,
        r is Ok ==> r->Ok_0.alg == alg,
        r is Ok ==> r->Ok_0.ns@ == ns@,
        r is Ok ==> r->Ok_0.key_name@ == name@,
        r is Err ==> r->Err_0.kind == ErrKind::Validation,
{
    // :369
    let expected_key_len = aes_key_length(primitive(alg));
    // :370-379
    if wrapping_key.len() != expected_key_len {
        return Err(Error { kind: ErrKind::Validation });
    }
    // :381-389
    Ok(RawAes { ns, key_name: name, key: wrapping_key, alg })
}

/// The model composition of the build gate and the wrap: build a keyring from a candidate key, then
/// wrap with it. This is what lets Verus check that `Ok ==> inv` of `build_model` is what
/// `wrap_data_key` `requires`. It is a model of "every keyring came from `build`", not a proof of
/// it. In the shipped code that rests on H_BUILD_ONLY (the only constructor is :382) and
/// H_KEY_IMMUTABLE. Shown, for the model:
///   * a key whose length is not the algorithm's never reaches the AES call: `build_model` returns
///     Err, and the generator log is unchanged (no IV is drawn);
///   * on Ok the key had the algorithm's length, one 12-byte draw was made, and the EDK is the
///     R2 result for the key that was passed in.
pub fn build_then_wrap<P: Prim>(
    ns: Vec<u8>,
    name: Vec<u8>,
    wrapping_key: Vec<u8>,
    alg: AesWrappingAlg,
    rng: &mut Rng,
    pt: &[u8],
    aad: &[u8],
) -> (r: Result<Edk, Error>)
    requires
        name@.len() + 20 <= usize::MAX,
    ensures
        log_extends(old(rng).log@, final(rng).log@),
        wrapping_key@.len() != wrapping_key_length(alg) ==> (r is Err && final(rng).log@ == old(rng).log@),
        r is Ok ==> wrapping_key@.len() == wrapping_key_length(alg),
        r is Ok ==> final(rng).log@.len() == old(rng).log@.len() + 1,
        r is Ok ==> first_draw(old(rng).log@, final(rng).log@).len() == IV_LENGTH,
        r is Ok ==> r->Ok_0.id@ == ns@,
        r is Ok ==> r->Ok_0.info@ == info_of(name@, first_draw(old(rng).log@, final(rng).log@)),
        r is Ok ==> r->Ok_0.ct@ == wrap_sealed(
            alg,
            first_draw(old(rng).log@, final(rng).log@),
            wrapping_key@,
            pt@,
            aad@,
        ),
{
    let ghost log0 = rng.log@;
    proof {
        lemma_extends_refl(log0);
    }
    let kr = match build_model(ns, name, wrapping_key, alg) {
        Ok(k) => k,
        Err(e) => {
            return Err(e);
        },
    };
    // `kr.inv()` is the `requires` of `wrap_data_key`; Verus takes it from `build_model`'s `ensures`.
    wrap_data_key::<P>(&kr, rng, pt, aad)
}

// ============================================================
// SECTION 8: wrap_data_key (raw_aes_keyring.rs:146-184)
// ============================================================

/// Model of `RawAesKeyring::wrap_data_key`. Inputs that are not code in the model:
///   * `rng`: the global generator as a ghost log (see `Rng`). No other state is read (H_NO_STATE).
///   * `pt`: `plaintext_dk.as_bytes()` (:167).
///   * `aad`: the serialized encryption context, computed by the caller (:403-406, H_AAD).
///
/// `ensures`, in words:
///   1. The generator log only grows, by at most one entry.
///   2. On Ok it grew by exactly one entry of 12 bytes: one generator call, made inside this call.
///   3. On Ok the EDK is (namespace, info_of(name, DRAW), seal(alg, DRAW, key, pt, aad)): the draw is
///      the IV passed to AES-GCM and the IV written into the provider info (:165 and :181). The
///      ciphertext has |pt| + 16 bytes (rests on A_AES).
///   4. On Ok the same keyring's `decode` accepts the EDK and returns exactly the draw.
///   5. Every Err is Cryptographic. On Err the caller gets no EDK: the only value returned is an `Error`.
/// `requires`: `inv` (from `build`, see `build_model`) and H_NO_OVERFLOW (the sum at :136).
pub fn wrap_data_key<P: Prim>(kr: &RawAes, rng: &mut Rng, pt: &[u8], aad: &[u8]) -> (r: Result<Edk, Error>)
    requires
        kr.inv(),
        kr.key_name@.len() + 20 <= usize::MAX,
    ensures
        log_extends(old(rng).log@, final(rng).log@),
        final(rng).log@.len() <= old(rng).log@.len() + 1,
        r is Ok ==> final(rng).log@.len() == old(rng).log@.len() + 1,
        r is Ok ==> first_draw(old(rng).log@, final(rng).log@).len() == IV_LENGTH,
        r is Ok ==> r->Ok_0.id@ == kr.ns@,
        r is Ok ==> r->Ok_0.info@ == info_of(kr.key_name@, first_draw(old(rng).log@, final(rng).log@)),
        r is Ok ==> r->Ok_0.ct@ == wrap_sealed(
            kr.alg,
            first_draw(old(rng).log@, final(rng).log@),
            kr.key@,
            pt@,
            aad@,
        ),
        r is Ok ==> r->Ok_0.ct@.len() == pt@.len() + TAG_LENGTH,
        r is Ok ==> decode(kr.ns@, kr.key_name@, r->Ok_0.id@, r->Ok_0.info@) == Some(
            first_draw(old(rng).log@, final(rng).log@),
        ),
        r is Err ==> r->Err_0.kind == ErrKind::Cryptographic,
{
    let ghost log0 = rng.log@;
    proof {
        lemma_extends_refl(log0);
    }
    // :151  let mut iv = vec![0u8; IV_LENGTH];   a fresh local, 12 bytes
    let mut iv: Vec<u8> = vec![0u8; IV_LENGTH];
    // :152-158  generate_random_bytes(&mut iv).map_err(..)?   one generator call
    match P::generate_random_bytes(rng, iv.as_mut_slice()) {
        Ok(()) => {},
        Err(_) => {
            return Err(Error { kind: ErrKind::Cryptographic });
        },
    }
    let ghost log1 = rng.log@;
    proof {
        assert(log1 == log0.push(iv@));
        lemma_extends_push(log0, iv@);
        assert(iv@.len() == IV_LENGTH);
        assert(first_draw(log0, log1) == iv@);
    }
    // :162  let mut ciphertext = Vec::new();
    let mut ciphertext: Vec<u8> = Vec::new();
    let alg_arg = primitive(kr.alg);
    let iv_arg = iv.as_slice();
    let key_arg = kr.key.as_slice();
    proof {
        lemma_constants();
        // The two length preconditions of A_AES, written out on the actual arguments (they are also
        // the `requires` of the call, so a weaker contract would not hide a wrong argument here).
        assert(iv_arg@.len() == 12);
        assert(key_arg@.len() == key_len_spec(alg_arg));
    }
    // :163-170  aes_encrypt(alg.primitive(), &iv, &wrapping_key, pt, aad, &mut ciphertext)?
    //           key length: `kr.inv()`. IV length: `iv` has 12 bytes (vec![0u8; 12], one call).
    //           Verus checks both `requires` of A_AES at this call.
    match P::aes_encrypt(
        alg_arg,
        iv_arg,
        key_arg,
        pt,
        aad,
        &mut ciphertext,
    ) {
        Ok(()) => {},
        Err(_) => {
            // :171-175  `?` returns; `ciphertext` is dropped and never returned (see O1).
            return Err(Error { kind: ErrKind::Cryptographic });
        },
    }
    // :179-183  EncryptedDataKey::builder().key_provider_id(ns).key_provider_info(serialize(&iv))
    //           .ciphertext(ciphertext).build()   (every field is set, so `build` is Ok, H_EDK_BUILD)
    let info = serialize_provider_info_exec(kr.key_name.as_slice(), iv.as_slice());
    let id = kr.ns.clone();
    proof {
        assert(ciphertext@ == Seq::<u8>::empty() + seal_spec(primitive_spec(kr.alg), iv@, kr.key@, pt@, aad@));
        assert(ciphertext@ =~= wrap_sealed(kr.alg, iv@, kr.key@, pt@, aad@));
        theorem_codec_roundtrip(kr.ns@, kr.key_name@, iv@);
    }
    Ok(Edk { id, info, ct: ciphertext })
}

// ============================================================
// SECTION 9: on_encrypt, the generator calls around wrap_data_key (:399-420, :535-545)
// ============================================================

/// Model of the generator calls and the EDK that `on_encrypt` produces (:408-417). `pdk` is
/// `materials.plaintext_data_key()`; `dk_len` is `algorithm_suite().encryption_key_length()`. The
/// materials updates (`add_encrypted_data_key`, `add_data_key`, :411, :416) and the builder (:419)
/// are NOT modeled: they make no generator call (H_MATERIALS) and can only add Err paths.
///
///   * `Some(p)`: one generator call (the IV, inside `wrap_data_key`); the EDK wraps `p`.
///   * `None`: two generator calls, in this order: the data key (`generate_random_data_key`,
///     :535-545, `dk_len` bytes), then the IV (12 bytes). They are two separate log entries, and the
///     EDK wraps the first draw. This is call structure only: A_RNG leaves both values free, so the
///     proof does not say that the IV differs from the data key.
/// The model does not say that the data key draw is a good key (A_RNG only).
pub fn on_encrypt_edk<P: Prim>(
    kr: &RawAes,
    rng: &mut Rng,
    pdk: Option<&[u8]>,
    dk_len: usize,
    aad: &[u8],
) -> (r: Result<Edk, Error>)
    requires
        kr.inv(),
        kr.key_name@.len() + 20 <= usize::MAX,
    ensures
        log_extends(old(rng).log@, final(rng).log@),
        pdk is Some ==> final(rng).log@.len() <= old(rng).log@.len() + 1,
        pdk is None ==> final(rng).log@.len() <= old(rng).log@.len() + 2,
        // Some: one draw (the IV), and the EDK wraps the plaintext key that was given.
        (r is Ok && pdk is Some) ==> final(rng).log@.len() == old(rng).log@.len() + 1,
        (r is Ok && pdk is Some) ==> r->Ok_0.ct@ == wrap_sealed(
            kr.alg,
            first_draw(old(rng).log@, final(rng).log@),
            kr.key@,
            pdk->Some_0@,
            aad@,
        ),
        (r is Ok && pdk is Some) ==> r->Ok_0.info@ == info_of(
            kr.key_name@,
            first_draw(old(rng).log@, final(rng).log@),
        ),
        // None: two draws; data key first (dk_len bytes), IV second (12 bytes); the EDK wraps the
        // first and carries the second.
        (r is Ok && pdk is None) ==> final(rng).log@.len() == old(rng).log@.len() + 2,
        (r is Ok && pdk is None) ==> first_draw(old(rng).log@, final(rng).log@).len() == dk_len,
        (r is Ok && pdk is None) ==> second_draw(old(rng).log@, final(rng).log@).len() == IV_LENGTH,
        (r is Ok && pdk is None) ==> r->Ok_0.ct@ == wrap_sealed(
            kr.alg,
            second_draw(old(rng).log@, final(rng).log@),
            kr.key@,
            first_draw(old(rng).log@, final(rng).log@),
            aad@,
        ),
        (r is Ok && pdk is None) ==> r->Ok_0.info@ == info_of(
            kr.key_name@,
            second_draw(old(rng).log@, final(rng).log@),
        ),
        r is Err ==> r->Err_0.kind == ErrKind::Cryptographic,
{
    let ghost log0 = rng.log@;
    proof {
        lemma_extends_refl(log0);
    }
    match pdk {
        // :409-411
        Some(p) => wrap_data_key::<P>(kr, rng, p, aad),
        // :413-416
        None => {
            // :535-545 generate_random_data_key: bytes = vec![0u8; len]; generate_random_bytes(&mut bytes)?
            let mut bytes: Vec<u8> = vec![0u8; dk_len];
            match P::generate_random_bytes(rng, bytes.as_mut_slice()) {
                Ok(()) => {},
                Err(_) => {
                    return Err(Error { kind: ErrKind::Cryptographic });
                },
            }
            let ghost log1 = rng.log@;
            proof {
                assert(log1 == log0.push(bytes@));
                lemma_extends_push(log0, bytes@);
            }
            // :415  self.wrap_data_key(&plaintext_dk, &aad)?
            //       (PlaintextDataKey::new(bytes).as_bytes() is `bytes`, H_PDK_BYTES)
            match wrap_data_key::<P>(kr, rng, bytes.as_slice(), aad) {
                Ok(edk) => {
                    let ghost log2 = rng.log@;
                    proof {
                        lemma_extends_trans(log0, log1, log2);
                        assert(log2.len() == log0.len() + 2);
                        // the data key draw is entry log0.len(); it survives in log2
                        lemma_extends_index(log1, log2, log0.len() as int);
                        assert(first_draw(log0, log2) == bytes@);
                        assert(first_draw(log1, log2) == second_draw(log0, log2));
                    }
                    Ok(edk)
                },
                Err(e) => {
                    proof {
                        lemma_extends_trans(log0, log1, rng.log@);
                    }
                    Err(e)
                },
            }
        },
    }
}

// ============================================================
// SECTION 10: unwrap of one EDK (on_decrypt loop body, :448-495)
// ============================================================

/// The ways one EDK ends without a plaintext key in the loop of `on_decrypt`. Each is a
/// `collected_errors.push(..); continue;` (:450-456, :460-466, :481-486, :489-494). Only the kind of
/// the reason is kept.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UnwrapErr {
    /// `decryptable_edk_iv` returned None (:449-456).
    NotForKeyring,
    /// `ciphertext.len() < TAG_LENGTH` (:460-466).
    CiphertextTooShort,
    /// `aes_decrypt` returned Err (:472-487).
    AesFailed,
    /// The decrypted key has a length other than the suite's (:489-494).
    WrongKeyLength,
}

/// Model of the body of the EDK loop of `on_decrypt` (:449-495), up to the point where the
/// plaintext key would be added to the materials (:497, not modeled). `pid`, `info` and `ct` are
/// `edk.key_provider_id()` (as bytes), `edk.key_provider_info()` and `edk.ciphertext()`.
/// `expected_dk_len` is `algorithm_suite().encryption_key_length()` (:441). `aad` is the serialized
/// encryption context (:436-439, H_AAD). No generator is passed: `on_decrypt` makes no generator
/// call (H_NO_DRAW_DECRYPT).
///
/// `ensures`:
///   1. NotForKeyring exactly when the codec's `decode` rejects the EDK (T20's filter).
///   2. CiphertextTooShort only when `decode` accepted and `ct.len() < 16`.
///   3. On Ok: `decode` accepted, with IV = the 12 bytes of the info (so the IV given to AES-GCM
///      is the IV the provider info carries); `ct.len() >= 16`; the plaintext buffer is
///      `open(alg, key, IV, aad, ct[0..len-16], ct[len-16..])`: ciphertext and tag are the split at
///      `len - 16` (:467-469), the key is the keyring's, and the plaintext buffer length is
///      `ct.len() - 16` and equals `expected_dk_len`.
/// The three length preconditions of A_AESD hold on every path that reaches the call, and Verus
/// checks that at the call: key length (`inv`), IV length 12 (`decode`), tag length 16 (the split),
/// plaintext buffer length equal to the ciphertext length (`vec![0u8; encrypted_key.len()]`).
pub fn unwrap_edk<P: Prim>(
    kr: &RawAes,
    pid: &[u8],
    info: &[u8],
    ct: &[u8],
    aad: &[u8],
    expected_dk_len: usize,
) -> (r: Result<Vec<u8>, UnwrapErr>)
    requires
        kr.inv(),
        kr.key_name@.len() + 20 <= usize::MAX,
    ensures
        (r is Err && r->Err_0 == UnwrapErr::NotForKeyring) <==> decode(kr.ns@, kr.key_name@, pid@, info@) is None,
        (r is Err && r->Err_0 == UnwrapErr::CiphertextTooShort) ==> (decode(kr.ns@, kr.key_name@, pid@, info@) is Some
            && ct@.len() < TAG_LENGTH),
        r is Ok ==> decode(kr.ns@, kr.key_name@, pid@, info@) is Some,
        r is Ok ==> ct@.len() >= TAG_LENGTH,
        r is Ok ==> r->Ok_0@.len() == ct@.len() - TAG_LENGTH,
        r is Ok ==> r->Ok_0@.len() == expected_dk_len,
        r is Ok ==> r->Ok_0@ == open_spec(
            primitive_spec(kr.alg),
            kr.key@,
            decode(kr.ns@, kr.key_name@, pid@, info@)->Some_0,
            aad@,
            ct@.subrange(0, ct@.len() - TAG_LENGTH as int),
            ct@.subrange(ct@.len() - TAG_LENGTH as int, ct@.len() as int),
        ),
{
    // :449-457  let Some(iv) = self.decryptable_edk_iv(edk) else { push; continue };
    let iv = match decryptable_edk_iv_exec(kr.ns.as_slice(), kr.key_name.as_slice(), pid, info) {
        Some(iv) => iv,
        None => {
            return Err(UnwrapErr::NotForKeyring);
        },
    };
    // :460-466  if ciphertext.len() < TAG_LENGTH { push; continue }
    if ct.len() < TAG_LENGTH {
        return Err(UnwrapErr::CiphertextTooShort);
    }
    // :467-469  let (encrypted_key, auth_tag) = ciphertext.split_at(len - TAG_LENGTH);
    let split = ct.len() - TAG_LENGTH;
    let encrypted_key = &ct[0..split];
    let auth_tag = &ct[split..ct.len()];
    // :471  let mut plaintext_dk = vec![0u8; encrypted_key.len()];
    let mut plaintext_dk: Vec<u8> = vec![0u8; encrypted_key.len()];
    let alg_arg = primitive(kr.alg);
    let key_arg = kr.key.as_slice();
    proof {
        lemma_constants();
        // The four length preconditions of A_AESD, written out on the actual arguments (they are also
        // the `requires` of the call, so a weaker contract would not hide a wrong argument here).
        assert(key_arg@.len() == key_len_spec(alg_arg));
        assert(iv@.len() == 12);
        assert(auth_tag@.len() == 16);
        assert(plaintext_dk@.len() == encrypted_key@.len());
    }
    // :472-487  aes_decrypt(alg.primitive(), &wrapping_key, encrypted_key, auth_tag, iv, &aad, &mut plaintext_dk)
    //           Verus checks the four `requires` of A_AESD at this call.
    match P::aes_decrypt(
        alg_arg,
        key_arg,
        encrypted_key,
        auth_tag,
        iv,
        aad,
        plaintext_dk.as_mut_slice(),
    ) {
        Ok(()) => {},
        Err(_) => {
            return Err(UnwrapErr::AesFailed);
        },
    }
    // :489-495  if plaintext_dk.len() != expected_dk_len { push; continue }
    if plaintext_dk.len() != expected_dk_len {
        return Err(UnwrapErr::WrongKeyLength);
    }
    proof {
        assert(encrypted_key@ =~= ct@.subrange(0, ct@.len() - TAG_LENGTH as int));
        assert(auth_tag@ =~= ct@.subrange(ct@.len() - TAG_LENGTH as int, ct@.len() as int));
    }
    Ok(plaintext_dk)
}

// ============================================================
// SECTION 11: wrap, then unwrap the same EDK (layout and call arguments, at keyring level)
// ============================================================

/// Calls `wrap_data_key` and then `unwrap_edk` on the EDK it produced, with the same keyring and the
/// same AAD. Shows, for the model:
///   * the filter accepts the EDK (never NotForKeyring) and the ciphertext passes the length gate
///     (never CiphertextTooShort), whatever the draw is;
///   * `aes_decrypt` is reached with the IV the draw gave, the key `aes_encrypt` used, and the
///     ciphertext and tag that `aes_encrypt` produced, split at `n` (n = |pt|): ciphertext
///     `sealed[0..n]`, tag `sealed[n..n+16]`, where `sealed` is the seal output of the wrap;
///   * the plaintext buffer length equals |pt|.
/// This is the round trip of the LAYOUT and of the call arguments. It is NOT a plaintext round trip:
/// that needs `open(seal(m)) == m`, which this file does not assume (see `open_spec`).
/// The outer Err is a failure of `wrap_data_key`.
pub fn wrap_then_unwrap_layout<P: Prim>(
    kr: &RawAes,
    rng: &mut Rng,
    pt: &[u8],
    aad: &[u8],
    expected_dk_len: usize,
) -> (r: Result<Result<Vec<u8>, UnwrapErr>, Error>)
    requires
        kr.inv(),
        kr.key_name@.len() + 20 <= usize::MAX,
    ensures
        log_extends(old(rng).log@, final(rng).log@),
        r is Ok ==> final(rng).log@.len() == old(rng).log@.len() + 1,
        (r is Ok && r->Ok_0 is Err) ==> (r->Ok_0->Err_0 == UnwrapErr::AesFailed || r->Ok_0->Err_0
            == UnwrapErr::WrongKeyLength),
        (r is Ok && r->Ok_0 is Ok) ==> r->Ok_0->Ok_0@ == open_spec(
            primitive_spec(kr.alg),
            kr.key@,
            first_draw(old(rng).log@, final(rng).log@),
            aad@,
            wrap_sealed(kr.alg, first_draw(old(rng).log@, final(rng).log@), kr.key@, pt@, aad@).subrange(
                0,
                pt@.len() as int,
            ),
            wrap_sealed(kr.alg, first_draw(old(rng).log@, final(rng).log@), kr.key@, pt@, aad@).subrange(
                pt@.len() as int,
                pt@.len() + TAG_LENGTH as int,
            ),
        ),
        (r is Ok && r->Ok_0 is Ok) ==> r->Ok_0->Ok_0@.len() == pt@.len(),
        r is Err ==> r->Err_0.kind == ErrKind::Cryptographic,
{
    let ghost log0 = rng.log@;
    let edk = match wrap_data_key::<P>(kr, rng, pt, aad) {
        Ok(e) => e,
        Err(e) => {
            return Err(e);
        },
    };
    let u = unwrap_edk::<P>(kr, edk.id.as_slice(), edk.info.as_slice(), edk.ct.as_slice(), aad, expected_dk_len);
    proof {
        let draw = first_draw(log0, rng.log@);
        let sealed = wrap_sealed(kr.alg, draw, kr.key@, pt@, aad@);
        let n = pt@.len() as int;
        // the codec returns exactly the draw
        assert(decode(kr.ns@, kr.key_name@, edk.id@, edk.info@) == Some(draw));
        assert(edk.ct@ == sealed);
        assert(sealed.len() == n + TAG_LENGTH);
        // the split of unwrap_edk is at ct.len() - 16 = n
        assert(sealed.subrange(0, sealed.len() - TAG_LENGTH as int) =~= sealed.subrange(0, n));
        assert(sealed.subrange(sealed.len() - TAG_LENGTH as int, sealed.len() as int) =~= sealed.subrange(
            n,
            n + TAG_LENGTH as int,
        ));
    }
    Ok(u)
}

// ============================================================
// SECTION 12: Two wraps: each makes its own generator call
// ============================================================

/// Calls `wrap_data_key` twice on the same keyring and the same generator. Shows the per-call
/// structure:
///   * two new log positions, the first for call 1 and the second for call 2 (their VALUES may be
///     equal: the generator contract allows it);
///   * each EDK carries ITS OWN call's draw in the provider info and was sealed with that draw as IV;
///   * IF the two draws differ (the antecedent, A_RNG_DIFFERS), THEN the two provider infos differ.
///     The draws are the IVs (R2), so "the IVs differ" is the antecedent itself and is not a result.
///     The antecedent is not established anywhere in this file, and this lemma does not say that two
///     real wraps use different IVs.
pub fn wrap_twice<P: Prim>(
    kr: &RawAes,
    rng: &mut Rng,
    pt1: &[u8],
    pt2: &[u8],
    aad: &[u8],
) -> (r: Result<(Edk, Edk), Error>)
    requires
        kr.inv(),
        kr.key_name@.len() + 20 <= usize::MAX,
    ensures
        log_extends(old(rng).log@, final(rng).log@),
        r is Ok ==> final(rng).log@.len() == old(rng).log@.len() + 2,
        r is Ok ==> r->Ok_0.0.info@ == info_of(kr.key_name@, first_draw(old(rng).log@, final(rng).log@)),
        r is Ok ==> r->Ok_0.1.info@ == info_of(kr.key_name@, second_draw(old(rng).log@, final(rng).log@)),
        r is Ok ==> r->Ok_0.0.ct@ == wrap_sealed(
            kr.alg,
            first_draw(old(rng).log@, final(rng).log@),
            kr.key@,
            pt1@,
            aad@,
        ),
        r is Ok ==> r->Ok_0.1.ct@ == wrap_sealed(
            kr.alg,
            second_draw(old(rng).log@, final(rng).log@),
            kr.key@,
            pt2@,
            aad@,
        ),
        // A_RNG_DIFFERS as an antecedent only: different draws, different provider info.
        r is Ok ==> (first_draw(old(rng).log@, final(rng).log@) != second_draw(old(rng).log@, final(rng).log@))
            ==> r->Ok_0.0.info@ != r->Ok_0.1.info@,
        r is Err ==> r->Err_0.kind == ErrKind::Cryptographic,
{
    let ghost log0 = rng.log@;
    let e1 = match wrap_data_key::<P>(kr, rng, pt1, aad) {
        Ok(e) => e,
        Err(e) => {
            return Err(e);
        },
    };
    let ghost log1 = rng.log@;
    let e2 = match wrap_data_key::<P>(kr, rng, pt2, aad) {
        Ok(e) => e,
        Err(e) => {
            proof {
                lemma_extends_trans(log0, log1, rng.log@);
            }
            return Err(e);
        },
    };
    let ghost log2 = rng.log@;
    proof {
        lemma_extends_trans(log0, log1, log2);
        lemma_extends_index(log1, log2, log0.len() as int);
        // call 1 wrote entry log0.len(); call 2 wrote entry log1.len() = log0.len() + 1
        assert(first_draw(log0, log2) == first_draw(log0, log1));
        assert(first_draw(log1, log2) == second_draw(log0, log2));
        assert(e1.info@ == info_of(kr.key_name@, first_draw(log0, log2)));
        assert(e2.info@ == info_of(kr.key_name@, second_draw(log0, log2)));
        if first_draw(log0, log2) != second_draw(log0, log2) {
            // both draws have 12 bytes (wrap_data_key ensures), so the infos carry them verbatim
            let d1 = first_draw(log0, log2);
            let d2 = second_draw(log0, log2);
            assert(d1.len() == IV_LENGTH);
            assert(d2.len() == IV_LENGTH);
            lemma_layout(kr.key_name@, d1);
            lemma_layout(kr.key_name@, d2);
            if e1.info@ == e2.info@ {
                let i = e1.info@;
                let n = kr.key_name@.len() as int;
                assert(d1 =~= i.subrange(n + 8, i.len() as int));
                assert(d2 =~= i.subrange(n + 8, i.len() as int));
            }
        }
    }
    Ok((e1, e2))
}

// ============================================================
// SECTION 13: Spec-level round trip and witnesses
// ============================================================

/// The round trip at spec level, for any 12-byte IV, key, message and AAD, with `sealed` any
/// sequence of |msg| + 16 bytes (A_AES gives that length). The EDK `wrap_data_key` builds is
/// accepted by `decode` of the same keyring with the same IV; the length gate of the unwrap accepts
/// it; the split at |msg| gives ciphertext and tag of the right lengths and they recombine to `sealed`;
/// the plaintext buffer length is |msg|.
pub proof fn theorem_wrap_unwrap_layout(ns: Bytes, name: Bytes, iv: Bytes, msg: Bytes, sealed: Bytes)
    requires
        iv.len() == IV_LENGTH,
        sealed.len() == msg.len() + TAG_LENGTH,
    ensures
        decode(ns, name, ns, info_of(name, iv)) == Some(iv),
        sealed.len() >= TAG_LENGTH,
        sealed.subrange(0, sealed.len() - TAG_LENGTH as int).len() == msg.len(),
        sealed.subrange(sealed.len() - TAG_LENGTH as int, sealed.len() as int).len() == TAG_LENGTH,
        sealed.subrange(0, sealed.len() - TAG_LENGTH as int) + sealed.subrange(
            sealed.len() - TAG_LENGTH as int,
            sealed.len() as int,
        ) == sealed,
{
    theorem_codec_roundtrip(ns, name, iv);
    let s1 = sealed.subrange(0, sealed.len() - TAG_LENGTH as int);
    let s2 = sealed.subrange(sealed.len() - TAG_LENGTH as int, sealed.len() as int);
    assert(s1 + s2 =~= sealed);
}

/// The key-length table of the three wrapping algorithms: 16, 24 and 32 bytes. These are the key
/// lengths `build_model` accepts, one per algorithm (any other length of the same algorithm is
/// rejected, by the `ensures` of `build_model`). This lemma proves only that table. That the IV
/// length (12) and the tag length (16) are the same for all three algorithms is H_ALG_CONSTANTS
/// (code reading): the model has one `IV_LENGTH` and one `TAG_LENGTH`.
pub proof fn lemma_alg_table(a: AesWrappingAlg)
    ensures
        wrapping_key_length(a) == 16 || wrapping_key_length(a) == 24 || wrapping_key_length(a) == 32,
        (a == AesWrappingAlg::AlgAes128GcmIv12Tag16) ==> wrapping_key_length(a) == 16,
        (a == AesWrappingAlg::AlgAes192GcmIv12Tag16) ==> wrapping_key_length(a) == 24,
        (a == AesWrappingAlg::AlgAes256GcmIv12Tag16) ==> wrapping_key_length(a) == 32,
{
}

/// A concrete EDK shape: namespace `n`, key name `k`, a 12-byte IV of 0x07, a 32-byte data key.
/// The info has 21 bytes, the ciphertext 48, `decode` accepts and returns the IV, the split is
/// 32 + 16. The premises of the lemmas are satisfiable.
pub proof fn witness_edk_shape_32_byte_key()
    ensures
        ({
            let ns = seq![0x6eu8];
            let name = seq![0x6bu8];
            let iv = Seq::new(12, |i: int| 7u8);
            let sealed = Seq::new(48, |i: int| 4u8);
            &&& info_of(name, iv).len() == 21
            &&& decode(ns, name, ns, info_of(name, iv)) == Some(iv)
            &&& sealed.subrange(0, 32).len() == 32
            &&& sealed.subrange(32, 48).len() == 16
        }),
{
    let ns = seq![0x6eu8];
    let name = seq![0x6bu8];
    let iv = Seq::new(12, |i: int| 7u8);
    let sealed = Seq::new(48, |i: int| 4u8);
    lemma_layout(name, iv);
    theorem_codec_roundtrip(ns, name, iv);
}

/// Two concrete distinct draws give distinct provider infos (the premise of the conditional lemma in
/// `wrap_twice` is satisfiable). This says nothing about whether the real generator ever behaves so.
pub proof fn witness_distinct_draws_distinct_info()
    ensures
        ({
            let name = seq![0x6bu8];
            let d1 = Seq::new(12, |i: int| 0u8);
            let d2 = Seq::new(12, |i: int| if i == 0 { 1u8 } else { 0u8 });
            info_of(name, d1) != info_of(name, d2)
        }),
{
    let name = seq![0x6bu8];
    let d1 = Seq::new(12, |i: int| 0u8);
    let d2 = Seq::new(12, |i: int| if i == 0 { 1u8 } else { 0u8 });
    lemma_layout(name, d1);
    lemma_layout(name, d2);
    assert(d1[0] != d2[0]);
    assert(info_of(name, d1)[9] == d1[0]);
    assert(info_of(name, d2)[9] == d2[0]);
}

} // verus!

fn main() {}
