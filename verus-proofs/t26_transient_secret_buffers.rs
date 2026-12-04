// =============================================================================
// VR-2026-T26 (rank 15 of the ranked table, TM-MPL-015, score 3.20): transient and error-path secret buffers.
//   Property: every buffer that can hold secret bytes is wiped, or is moved into a type that wipes when dropped
//   (`Zeroizing`, or a type with `ZeroizeOnDrop`), on every exit path of the function that owns it.
//   Code: prim/src/lib.rs, prim/src/ecdsa.rs, mpl/src/keyring/raw_aes_keyring.rs,
//   mpl/src/aws_kms/{branch_key_wrap,hierarchical_keyring}.rs, mpl/src/key_store/{record,kms_ops,branch_key_store}.rs,
//   mpl/src/structures/{algorithm_suite,branch_key_materials,beacon_key_materials}.rs, mpl/src/cmm/default_cmm.rs,
//   mpl/src/cmc/{local,entry}.rs (header part 1 has every line).
//
// Run:  ~/verus/verus verus-proofs/t26_transient_secret_buffers.rs
// This file is NOT part of any cargo build (it lives outside mpl/, prim/, esdk/).
//
// =============================================================================
// 0. WHAT THIS FILE IS (read this first)
// =============================================================================
// THIS IS A MODEL-LEVEL PROOF, NOT A PROOF OF THE SHIPPED CODE, AND IT IS STRUCTURAL.
// The model has no memory contents. It does NOT show that any byte is zero in memory, and it does not show that
// a secret is gone from the process. For each secret-holding variable on each exit path of a function it keeps
// one thing: the TYPE that owns the buffer when the path ends (a wiping type, or a plain `Vec<u8>` or `[u8; N]`),
// and whether the buffer holds secret bytes at that point. A path is CLEAN when no plain-owned buffer that holds a
// secret is dropped or handed out. "Wiping type" means a type whose `Drop` calls `zeroize`; that it then clears
// the bytes is a premise about the zeroize crate (A_ZEROIZE_ON_DROP, A_ZEROIZE_CALL), not proved here.
// The link between the model and the code is the path lists in section 3 of the code, each entry with the source
// lines that decide the exit, and the inventory in header part 6, reviewed by a human. Verus does not see the
// shipped code and does not detect a later edit to it.
//
// STATUS: PARTLY PROVED relative to the model and to the hypotheses in header part 3:
//     `verification results:: 48 verified, 7 errors`
// The 7 errors are the 7 intentional obligations named `*_EXPECTED_FAIL`, one per code path or code path family
// (header part 5). Six of them (F1, F2a, F2b, F5, F6, F7) are paths where a secret ends in a plain buffer. The
// seventh, F4, is different: the materials of a cache entry sit in wiping owners, and the finding is that an
// expired entry stays resident until it is removed. They are findings, not mistakes in the proof. Each has a
// companion lemma `*_claim_is_false` that PROVES the claim false for the model, and a witness in section 5.1 of
// the code that names the buffer. Nothing else fails. No obligation was weakened, assumed or commented out.
//
// THE QUESTION AND THE ANSWER (model level, relative to header part 3)
//   Where does a secret end up in a plain buffer? On 6 paths the code shows (F1, F2a, F2b, F5, F6, F7, header
//   part 5). Five are exits (an Err return, or a `continue`) of a function that put a key into a plain Vec or
//   array first (F1, F2a, F2b, F5, F6); F7 is a setter that replaces a key already set. The seventh finding, F4,
//   is not a plain buffer: an expired cache entry keeps its materials (in wiping owners) until it is removed.
//   Where does a secret leave a function as a bare `Vec<u8>`? In 3 places (F3 hand-offs: `unwrap`,
//   `decrypt_branch_key`, `ecdsa_generate_keypair`). For each, every in-repo caller moves the Vec into a wiping
//   type before any exit (H_CALLER_MOVES, R6 to R8 in the code). The model shows this by running the callee's
//   path and the caller's continuation on the same buffer.
//   Which functions wipe on every exit? `derive_branch_key`, the explicit-zeroize `Drop` impls,
//   `RawAesKeyringBuilder::build`, `BeaconKeyMaterialsBuilder::build`, and the record function
//   `branch_key_materials_from_authenticated_encryption_context` (R1 to R4, R7).
//   Is the `aes_decrypt` Err path a gap? Not under A_AEAD_OPEN_CLEARS (an assumption read in aws-lc-sys 0.45.0,
//   not proved). The only decrypt gap is the wrong-length `continue` (F1, BUG-10).
//
// WHAT THE MODEL IS (section 1 of the code)
//   `Owner`      Plain | Zeroizing | ZodDerive | DropZeroize | ThirdParty. Everything but Plain wipes on drop.
//   `Buf`        owner, holds (a secret is in it now), disp (Held, Dropped, Returned).
//   `Op`         Alloc, Put (secret written), Seal (turned to ciphertext in place), OpenFail, Zero (explicit
//                zeroize call), MoveTo (owner changes, no copy), Ret (returned bare), Adopt (caller binds it).
//   `run_from`   runs the operations of ONE path in order (order matters: `Zero` before `Put` clears nothing).
//   `bad`        a Plain owner that holds a secret and was dropped or handed out and not adopted.
//   `path_clean` no buffer is bad at the end of the path (still-held buffers are dropped first).
//   `cat_clean`  the callee's path followed by the caller's continuation, on the same buffers
//                (`lemma_cat_is_concatenation` shows it equals running the concatenated list).
//   Section 2 of the code also models the Vec effect of `prim::aes_encrypt` on Err (the message stays appended).
//   Section 6 of the code models `LocalCmc::get_fresh` for F4.
//
// MODEL BOUNDARY (decided here)
//   In : the secret-holding buffers of mpl/src and prim/src listed in header part 6, the exit paths of the
//        functions that create or move them, the hand-offs between a callee and its in-repo callers, the Drop
//        impls that call `zeroize`, and the `LocalCmc` removal rules for F4.
//   Out: see "WHAT THIS DOES NOT SHOW" and the dropped branches below.
//
// F4 AND T23 (the boundary, stated once)
//   T26 covers only whether the secret materials of an EXPIRED `LocalCmc` entry stay in memory after cache
//   calls (header part 5, F4; section 6 of the code). T23 (the capacity and TTL invariants of the cache) is not
//   proved yet. This file proves no capacity bound, no TTL bound and no LRU invariant; the capacity of the cache
//   is not a parameter of the model.
//
// WHAT THIS DOES NOT SHOW (limits of the model, each a thing the model cannot see)
//   * That any byte is zero. `zeroize` is a call in the shipped code; what it does to memory is A_ZEROIZE_*.
//     The zeroize crate itself says `Vec::zeroize` is "best effort" and "cannot ensure that previous
//     reallocations did not leave values on the heap" (zeroize 1.9.1 lib.rs :516-519).
//   * Copies made by the compiler or the allocator: `Vec` growth (reallocation), moves of a `Vec` header, stack and
//     register copies, spills, swap, core dumps. A `[u8; 32]` is `Copy`: `<[u8; 32]>::try_from(..)` at record.rs
//     :164, the copy into `Zeroizing::new(branch_key)` at :173, the argument `*branch_key` at :176 and
//     `Option::take` of an array at branch_key_materials.rs :183 each leave the source bytes where they were.
//     The model counts one array per site; it does not count these copies (O_COPY).
//   * Panics and unwinding (`.expect` at default_cmm.rs :137-138, the slice `.expect` calls in `unwrap`
//     :247-256, `debug_assert!`), and what a `Drop` does while a panic unwinds.
//   * Cancellation of an async future between two awaits. In the paths modeled, no `.await` sits between a plain
//     secret Vec and the point where it moves into a wiping type (H_NO_GAP, code reading).
//   * Process memory dumps, swap, cache lines, and anything outside the process.
//   * Third-party internals: the aws-lc-rs `EcdsaKeyPair` (ecdsa.rs :374), the AWS SDK `Blob` and response types
//     (kms_ops.rs :181-207), the KMS ciphertexts, and what the SDK did with the plaintext before it handed it over.
//   * That the 7 triggers can fire. F2a, F2b, F5 and F6 depend on inputs that the in-repo callers do not produce
//     today; F1 needs an EDK made by a holder of the wrapping key; F7 needs a setter called twice. This is code
//     reading (each is stated at its finding). A trigger that cannot fire in the shipped code is still a path.
//
// DROPPED BRANCHES AND SIMPLIFICATIONS (each is a thing the shipped code has that the model does not represent)
//   D1  Buffers that hold no secret: salt, IV, version bytes, `info`, AAD bytes, key ids, encryption contexts,
//       cache identifiers, EDK ciphertext and provider info, KMS request and response ciphertexts. Their paths
//       are not modeled (they are listed as "not secret" in header part 6).
//   D2  `StormTrackingCmc` (cmc/storm_tracking.rs :53 holds cache ids and times, `HashMap<Vec<u8>, SystemTime>`;
//       its entries are stored in a `LocalCmc`).
//   D3  `hkdf`, `hkdf_no_salt`, `hkdf_expand`, `hmac`, `digest`, `ecdsa_sign*`, `ecdsa_sign_digest` in prim: no
//       function in mpl/src calls them (grep of the `aws_mpl_primitives` imports: default_cmm.rs :13,
//       raw_aes_keyring.rs :14, branch_key_wrap.rs :12, cache_entry_identifier.rs :16 (`digest` of public
//       strings), algorithm_suite.rs :542, :608, :692 (`constant_time_equal`)). Their output buffers are caller
//       owned. `kbkdf_ctr_hmac` is called only at branch_key_wrap.rs :136 with a `Zeroizing` output.
//   D4  The esdk crate and the C++ shim.
//   D5  Panics, unwinding, `debug_assert!`, `assert!` and `expect` (see the limits above).
//   D6  `build_auth_ec`, `resolve_branch_key_id` and the other helpers that return no secret.
//   D7  The Err exit of `generate_random_data_key` (raw_aes_keyring.rs :537-543, hierarchical_keyring.rs
//       :977-983). What a failed `generate_random_bytes` leaves in the zero-initialised Vec was not read
//       (A_RAND_FAIL_CONTENT). It is an observation (O_RAND), not an obligation.
//   D8  The `?` at branch_key_store.rs :885 in `get_beacon_key`. Its callee
//       `custom_encryption_context_from_authenticated_encryption_context` (record.rs :79-91) has no Err site, so
//       the exit does not exist today (H_CALLEE_INFALLIBLE). If the callee could fail, the plain Vec at :874
//       would be dropped there; the model would then need one more path.
//   D9  The capacity eviction of `LruCache::put` (local.rs :298), `delete_cache_entry` (:311-321) and `update_usage_metadata`
//       (:326-339), which only pop an entry and the cache's size limit. Capacity is T23. F4 models only `get_fresh`.
//   D10 One clock value. `get_fresh` reads the clock at :143 and `prune_tail` at :171; the model uses one `now`
//       (D_CLOCK). An entry that expires between the two reads is not modeled.
//   D11 Clones. `PlaintextDataKey`, `SigningKey`, `SymmetricSigningKey` derive `Clone`; `BranchKeyMaterials`
//       and its builder derive `Clone` (branch_key_materials.rs :14, :67); `get_fresh` returns
//       `cache.get(..).cloned()` (local.rs :148). Each clone is again a wiping owner; the model does not
//       count them.
//   D12 The `Err` of an `await` on the key store before any secret exists (fetch_record, `?` before the
//       `decrypt_branch_key` call) and the Err exits of the KMS call itself (kms_ops.rs :172-206): no plain secret
//       exists on them, so each is the empty path.
//   D13 The `None` case of the Drop impls (a builder whose key was never set): nothing is held.
//   D14 Test code (`#[cfg(test)]`, `mod tests`, doc examples, `mpl/test-server`, `prim/test-server`).
//
// COPIED DEFINITIONS
//   Nothing is copied verbatim from an earlier proof. Three shapes are reused, each re-typed here:
//   C1  the one-sided removal test `expiry <= now` of local.rs :176 (also used, for other purposes, by T14); in
//       `keep_fresh` and `get_fresh`;
//   C2  the "contract of aes_encrypt as a Vec effect" idea of T04/T07 (A_AES): this file defines the Err effect
//       (`aes_encrypt_vec`), which T04 and T07 do not state (they assume only the Ok effect);
//   C3  the EXPECTED_FAIL pattern of T13 and T14 (failing claim plus a lemma that proves the claim false).
//   The model of T04's H_WIPE (a `Zeroizing` derived key) is re-derived here as R1, not copied.
//
// NAMING. `lemma_r*` are results about paths that end in a wiping owner (and the shape lemmas of the findings).
// `lemma_f*_EXPECTED_FAIL` are the 7 intentional failing obligations. `lemma_f*_claim_is_false` prove the claim
// of the matching obligation false for the model. `lemma_witnesses_*` name the plain buffer. `lemma_model_sanity`
// states what the model's semantics do on small paths. `theorem_*` restates results.
//
// =============================================================================
// 1. SOURCE MODELED (repo esdk-native-mpl, branch MPL-Verus, HEAD e79119b; mpl/, prim/, esdk/ unchanged by this work)
// =============================================================================
//   prim/src/lib.rs :175-197   aes_encrypt (message appended :185; Err :187, :188-189, :192-194; Ok :195-196)
//   prim/src/lib.rs :206-231   aes_decrypt (Err :215-221, :223, :224-225, :228-229; Ok :230)
//   prim/src/ecdsa.rs :373-403 ecdsa_generate_keypair (Err :375, :380, :386, :391-397; Ok :399-402; copy :387)
//   prim/src/ecdsa.rs :324-333 SignatureKeyPair (pub `signing_key: Vec<u8>`, derives Clone only)
//   mpl/src/keyring/raw_aes_keyring.rs  :63-78 inner + Drop; :146-184 wrap_data_key; :226-239 builder + Drop;
//        :303, :311 setters; :350-390 build; :422-531 on_decrypt (EDK loop :448-498); :535-545 generate_random_data_key
//   mpl/src/aws_kms/branch_key_wrap.rs :124-144 derive_branch_key; :157-218 wrap; :230-291 unwrap
//   mpl/src/aws_kms/hierarchical_keyring.rs :764-768 caller of unwrap; :958 unwrap call; :975-985 generator
//   mpl/src/key_store/record.rs :79-91, :95-184; kms_ops.rs :162-209; branch_key_store.rs :801-816, :839-852, :874-900
//   mpl/src/structures/branch_key_materials.rs :14-20, :66-72, :173-188, :205-219; beacon_key_materials.rs :18-23,
//        :70-75, :129, :137, :153-154, :162, :177-188, :210-235; algorithm_suite.rs :505, :571, :655 (derives)
//   mpl/src/cmm/default_cmm.rs :137-148
//   mpl/src/cmc/local.rs :27, :58, :67-69, :131-182, :298; cmc/entry.rs :22-33
//   Third-party code read for assumptions: zeroize 1.9.1 src/lib.rs; aws-lc-rs 1.18.1 src/buffer.rs and
//   src/aead/unbound_key.rs; aws-lc-sys 0.45.0 aead.c.
//
// =============================================================================
// 2. THE 7 INTENTIONAL OBLIGATIONS AND THE PATHS (findings; code reading unless stated)
// =============================================================================
// (Header part 5 below states each in full. This list is the index.)
//   F1  raw_aes_keyring.rs :489-495 wrong-length `continue` (BUG-10)       lemma_f1_*_EXPECTED_FAIL
//   F2a raw_aes_keyring.rs :162-177 aes_encrypt Err in wrap_data_key        lemma_f2a_*_EXPECTED_FAIL (BUG-07(a))
//   F2b branch_key_wrap.rs :192-207 aes_encrypt Err in wrap (T04 O1)       lemma_f2b_*_EXPECTED_FAIL (BUG-07(a))
//   F4  cmc/local.rs :131-157, :166-182, :69 expired entry resident         lemma_f4_*_EXPECTED_FAIL
//   F5  prim/src/ecdsa.rs :387, :391-397 private-key Vec on Err             lemma_f5_*_EXPECTED_FAIL (BUG-05 area)
//   F6  branch_key_materials.rs :183 then :186 temporary dropped            lemma_f6_*_EXPECTED_FAIL (new)
//   F7  builder setters that replace a set key (header part 5)             lemma_f7_*_EXPECTED_FAIL (new)
//
// =============================================================================
// 3. INDEX OF HYPOTHESES AND ASSUMPTIONS
// =============================================================================
//   ASSUMED (premises, not proved here; the model's `wiping` and `open_fail_holds` encode them):
//     A_ZEROIZE_ON_DROP  dropping a value of `Zeroizing<_>`, of a `#[derive(Zeroize, ZeroizeOnDrop)]` type, or of
//                        a type whose `Drop` calls `zeroize()` clears the secret bytes of its `Vec<u8>` or
//                        `[u8; N]` fields. (zeroize 1.9.1 lib.rs :697-703 `Drop for Zeroizing`; `Vec` :512-533.)
//                        Mutations m24 and m30 test the model's use of it, not the crate.
//     A_ZEROIZE_CALL     an explicit `.zeroize()` on `Vec<u8>`, `[u8; N]` or `Option<Vec<u8>>` clears what it holds
//                        at that moment (same crate, same limits).
//     A_AEAD_OPEN_CLEARS after a failed AES-GCM open, the output buffer holds no plaintext. Code reading:
//                        aws-lc-sys 0.45.0 aws-lc/crypto/fipsmodule/cipher/aead.c :296-311 (`EVP_AEAD_CTX_open_
//                        gather` runs `OPENSSL_memset(out, 0, in_len)` at :310 on the error path), and aws-lc-rs
//                        1.18.1 src/aead/unbound_key.rs :139-141 (returns Err before the C call when the
//                        lengths differ, so nothing is written). Lock files read: `mpl/Cargo.lock` and
//                        `prim/Cargo.lock` (aws-lc-rs 1.18.1, aws-lc-sys 0.45.0, zeroize 1.9.1; `esdk/Cargo.lock`
//                        pins the same). The lock files of `mpl/test-server` and `prim/test-server` pin aws-lc-rs
//                        1.18.2, aws-lc-sys 0.46.0 and zeroize 1.9.0; they are test code (D14), and the
//                        assumption was not checked against those versions. Not proved; a different version could differ. Mutation m23 removes it.
//     A_AWS_LC_BUFFER    the aws-lc-rs `Buffer` (the type behind `EcPrivateKeyRfc5915Der`) zeroizes owned data on
//                        drop. Code reading: aws-lc-rs 1.18.1 src/buffer.rs :19-26. Mutations m41 and m42 make
//                        the DER buffer a plain owner, and the model rejects both.
//     A_RAND_FAIL_CONTENT NOT READ: what a Vec holds after `generate_random_bytes` returns Err. Used only to say
//                        why D7 is an observation.
//   CODE READING (claims about shipped code that Verus does not see; checked by a human at the lines named):
//     H_MODEL_MATCH      each path list in section 3 of the code follows the lines named next to it
//     H_AES_VEC_SHAPE    `aes_encrypt` appends the message at prim/src/lib.rs :185 before its three Err exits
//                        (:187, :188-189, :192-194) and appends the tag only on Ok (:195)
//     H_CALLER_MOVES     every in-repo caller of a function that returns a bare secret Vec moves it into a wiping
//                        owner before any exit: default_cmm.rs :139-148; hierarchical_keyring.rs :764-768 (value
//                        from `try_decrypt_edk`, :958); branch_key_store.rs :801-814 and :839-852 (into
//                        record.rs :100) and :897 (into the beacon builder). The two generators move their own
//                        Vec (raw_aes_keyring.rs :544, hierarchical_keyring.rs :984). Mutations m14 to m17 each
//                        break one move.
//     H_NO_GAP           between the return of such a Vec and the move there is no `.await`, no `?` that can
//                        fail and no early return (the exceptions are D8 and the Err of `add_data_key`, which is
//                        modeled)
//     H_NO_REALLOC       no reallocation copies a secret before it is sealed: `wrap`'s `output` is allocated with
//                        capacity 60 + n (branch_key_wrap.rs :192-193), `wrap_data_key`'s `ciphertext` starts as
//                        `Vec::new()` and gets its first allocation, large enough for the message, from
//                        `extend_from_slice(message)` at lib.rs :185, so no earlier copy exists. The tag push at :195 may
//                        reallocate a buffer that then holds ciphertext, not the secret
//     H_TAKE_OPTION      `Option::take` leaves `None` in the field, so a `Drop` that zeroizes the field wipes
//                        nothing for a value already taken (zeroize `Option<Z>` on `None`)
//     H_STRUCT_ORDER     the fields of a struct expression are evaluated in the order written (Rust reference).
//                        F6 depends on `branch_key` (:183) being evaluated before `encryption_context` (:186)
//     H_CALLEE_INFALLIBLE the callee at record.rs :79-91 has no Err site (D8)
//     H_ARC_LAST         `RawAesKeyringInner` (the wrapping key's owner) is dropped when the last `Arc` clone is
//                        dropped (raw_aes_keyring.rs :60, :382); the key stays resident while a clone lives
//     H_LRU_ORDER        `LruCache::iter()` yields the most recently used entry first, `peek` does not promote,
//                        `get` promotes, `pop` removes (as local.rs :144, :163-165, :148, :152 say)
//     H_NO_BACKGROUND    `LocalCmc` has no timer and no background task (code reading of local.rs; the spec
//                        cryptographic-materials-cache.md :179-186 says an implementation SHOULD provide one)
//     H_NOT_SECRET       the buffers listed "not secret" in header part 6 hold no secret (by name and use)
//
//
//
// =============================================================================
// 4. WHAT IS PROVED
// =============================================================================
//   R1  lemma_r1_*        derive_branch_key: both exits keep the derived key in a `Zeroizing` (T04's H_WIPE, as a
//                         model result)
//   R2  lemma_r2_*        the six `Drop` impls that call `zeroize`: the call comes after the secret is written
//   R3  lemma_r3_*        RawAesKeyringBuilder::build: all 7 exits end with the key in a wiping owner
//   R4  lemma_r4_*        BeaconKeyMaterialsBuilder::build: all 4 exits (the key is taken last)
//   R5  lemma_r5_*        unwrap: 4 Err exits clean (one relies on A_AEAD_OPEN_CLEARS), Ok exit leaves a bare Vec
//   R6  lemma_r6_*        the unwrap hand-off closes in hierarchical_keyring.rs :764-768 on both exits
//   R7  lemma_r7_*, r7a, r7b  decrypt_branch_key hand-offs close in the 3 key store callers (9 exits of the record
//                         function, 2 of the beacon builder path)
//   R8  lemma_r8_*        ecdsa_generate_keypair Ok hand-off closes in default_cmm.rs :139-148
//   R9  lemma_r9_*        generate_random_data_key Ok exit moves the Vec into `PlaintextDataKey`
//   R10 to R15            shape lemmas of the 6 path findings: which exit is bad and that the others are clean
//   P1  lemma_aes_encrypt_err_keeps_message, lemma_aes_encrypt_ok_holds_ciphertext
//                         on every Err exit of `aes_encrypt`, the Vec is the old content followed by the MESSAGE
//                         (BUG-07(a), prim half; the buffer length is the only thing the Vec model carries)
//   F4  lemma_f4_read_expired_entry_is_removed, lemma_f4_expired_tail_entry_is_removed,
//       lemma_f4_entry_expiring_exactly_now_is_removed, lemma_f4_read_expired_entry_outside_window_is_removed,
//       lemma_f4_middle_expired_entry_stays_resident, lemma_f4_full_window_removes_all_expired
//                         the read id and the window are cleaned, the middle entry is not, and a window that covers
//                         the cache would clean everything
//   S   lemma_model_sanity, lemma_witnesses_of_the_path_findings, theorem_transient_secret_buffers
//
// WHAT IS NOT PROVED
//   * Anything in "WHAT THIS DOES NOT SHOW".
//   * That the shipped code matches the path lists (H_MODEL_MATCH).
//   * That a wiping type clears the bytes (A_ZEROIZE_*), that A_AEAD_OPEN_CLEARS holds for other versions of
//     aws-lc, or that the F2/F5/F6/F7 triggers can or cannot fire.
//   * Any property of `esdk/`. The relationship to the ESDK proofs on origin/Mahnush_Verus (VR-011, VR-013,
//     VR-014, VR-016) is recorded in the docs, not here.
//
// =============================================================================
// 5. FINDINGS AND OBSERVATIONS
// =============================================================================
//   F1  (BUG-10, Low, code reading + model). raw_aes_keyring.rs :471, :472-487, :489-495. `plaintext_dk` is a
//       plain `Vec` (:471). `aes_decrypt` returned Ok, so it holds an authenticated data key. If its length is not
//       the suite's (:489), `continue` drops the Vec without wiping it. On Ok the same Vec moves into a
//       `PlaintextDataKey` (:497). Trigger: an EDK made under the wrapping key whose plaintext has a wrong length.
//   F2a (BUG-07(a) caller impact, Low). raw_aes_keyring.rs :162-177. `aes_encrypt` appends the data key to
//       `ciphertext` at prim lib.rs :185, then returns Err (:187, :188-189 or :192-194); `?` drops the plain
//       Vec. The model proves the prim half (P1). Trigger: the key and nonce checks cannot fail here (the key
//       length is checked at build :369-379, the IV has the fixed length :151), so only a seal failure
//       (:192-194) reaches it (code reading).
//   F2b (T04 O1, BUG-07(a)). branch_key_wrap.rs :192-207. Same shape: `output` holds salt, iv, version and then
//       the data key (offset 44); Err drops it. Trigger: seal failure only (32-byte derived key, 12-byte IV).
//   F3  (hand-offs, not a gap). `unwrap` returns a bare `Vec<u8>` (branch_key_wrap.rs :290); `decrypt_branch_key`
//       returns a bare Vec (kms_ops.rs :208); `ecdsa_generate_keypair` returns `signing_key` as a pub `Vec` field
//       (ecdsa.rs :399-402). Every in-repo caller moves it into a wiping owner (H_CALLER_MOVES). A caller outside
//       the repo is not covered. These are R6 to R8.
//   F4  (expired entries stay resident, code reading + model). cmc/local.rs. `get_fresh` prunes the
//       `entry_pruning_tail_size` least recently used entries (default 1, :69), then handles only the requested
//       id. Other expired entries stay in the `LruCache` until read, pruned into the window, or evicted at
//       capacity (H_NO_BACKGROUND). Each entry's materials wipe on drop (A_ZEROIZE_ON_DROP), so the question is
//       only WHEN. Boundary with T23 stated above. The spec says a background removal SHOULD exist.
//   F5  (Low, code reading + model). prim ecdsa.rs :387 copies the private-key DER into a plain `Vec`; the
//       length check at :391-397 returns Err and drops it. The DER buffer itself is an aws-lc-rs `Buffer`
//       (A_AWS_LC_BUFFER). Trigger: a verification key of the wrong length; for P-256 and P-384 this does not
//       happen with a correct aws-lc-rs (code reading). BUG-05 concerns the same function.
//   F6  (new, Low, code reading + model). branch_key_materials.rs :173-188. `branch_key: required(
//       self.branch_key.take(), ..)?` (:183) moves the key out of the builder into a plain `[u8; 32]` temporary,
//       and `encryption_context: required(..)?` (:186) can then return Err. The builder's `Drop` (:213-217) sees
//       `None` (H_TAKE_OPTION). `BeaconKeyMaterialsBuilder::build` takes its key last (:185) and has no such
//       exit (R4). Reachable only through the public builder with the encryption context unset; `record.rs`
//       :175-180 sets every field.
//   F7  (new, Low, code reading + model). Builder setters that assign over a key already set: raw_aes_keyring.rs
//       :303, :311; beacon_key_materials.rs :129, :137, :153-154, :162. The old `Option<Vec<u8>>` is dropped as
//       a bare value; the builder's `Drop` is not run. The `[u8; 32]` setters of `BranchKeyMaterialsBuilder` overwrite
//       in place and are not part of this finding. No in-repo production caller sets a key twice (code reading).
//   O_RAND  (observation). The Err exit of `generate_random_data_key` drops a plain Vec; what a failed
//       `generate_random_bytes` wrote into it was not read (D7).
//   O_COPY  (observation). Copies of `[u8; 32]` and moves of `Vec` headers are not modeled (limits above).
//   O_AEAD  (observation). Without A_AEAD_OPEN_CLEARS the two `aes_decrypt` Err exits (od_open_err, uw_open_err)
//       would hold unauthenticated decrypt output in a plain Vec; mutation m23 shows the model flags them.
//
// =============================================================================
// 6. BUFFER INVENTORY (each secret-holding buffer in mpl/src and prim/src)
// =============================================================================
// Owner: W = wiping owner (Zeroizing, derived Zeroize + ZeroizeOnDrop, a Drop that calls zeroize, or an aws-lc-rs
// `Buffer`), P = plain `Vec<u8>` or `[u8; N]`. Class: WIPED, MOVED (to a wiping owner), UNWIPED (a finding),
// IN TRANSIT (bare return, closed in the caller), NOT SECRET, OUT OF SCOPE, OBS (observation).
//
//  #    Buffer (created at)                                   Owner  Exits                                     Class
//  P1   `cipher_text` after `extend_from_slice(message)`      P      Err :187, :188-189, :192-194; Ok :196     UNWIPED on Err via its callers
//       (prim/src/lib.rs :185, caller-owned `&mut Vec`)                                                        (F2a, F2b); Ok holds ciphertext
//  P2   `plain_text` of aes_decrypt (caller-owned slice)      P      Err :215-221, :223, :224-225 (nothing     NOT SECRET on Err (A_AEAD_OPEN_CLEARS);
//       (lib.rs :213)                                                 written), :228-229 (cleared); Ok :230     Ok: hand-off to the caller's Vec
//  P3   `signing_key` (ecdsa.rs :387, `der.as_ref().to_vec()`) P     Err :391-397; Ok :399-402                UNWIPED on Err (F5); Ok IN TRANSIT,
//                                                                                                              closed at default_cmm.rs :139-148
//  P4   `der: EcPrivateKeyRfc5915Der` (ecdsa.rs :383-386)      W      all exits                                WIPED (A_AWS_LC_BUFFER)
//  P5   `key_pair: EcdsaKeyPair` (ecdsa.rs :374)               --     all exits                                OUT OF SCOPE (aws-lc-rs)
//  P6   `verification_key` (ecdsa.rs :381)                     P      all                                      NOT SECRET (public key)
//  P7   `ecdsa_sign*` / `hkdf*` / `hmac` / `digest` buffers    --     --                                       OUT OF SCOPE (D3, no mpl caller)
//  P8   `okm` of `kbkdf_ctr_hmac` (lib.rs :313)                --     caller-owned slice                        OUT OF SCOPE; sink is B1 (W)
//  P9   `out` of `generate_random_bytes` (lib.rs :128)         --     caller-owned slice                        OBS (O_RAND for the Err content)
//  M1   `wrapping_key` of RawAesKeyringInner (raw_aes_keyring  W      drop (Drop :72-76)                       WIPED (explicit zeroize, R2)
//       :68, Drop :72-76, `ZeroizeOnDrop` marker :78)
//  M2   builder `wrapping_key: Option<Vec<u8>>` (:229,         W      drop (:233-237); setters :303, :311      WIPED on drop; UNWIPED when a setter
//       Drop :233-237)                                                                                          replaces a set key (F7)
//  M3   `wrapping_key` local in `build` (:353 Zeroizing;       W      Err :351, :352, :354, :360-367,          WIPED / MOVED (R3)
//       moved into the keyring :386)                                  :370-379; Ok :381-389
//  M4   `iv` in wrap_data_key (:151)                           P      all                                      NOT SECRET
//  M5   `ciphertext` in wrap_data_key (:162)                   P      Err :152-158 (not yet allocated),        UNWIPED on Err :171-177 (F2a);
//                                                                     Err :171-177, Ok :179-183, Err :179-183   Ok holds ciphertext
//  M6   `plaintext_dk` in on_decrypt (:471)                    P      Err :472-487, wrong length :489-495,     Err open: not secret (A_AEAD_OPEN_CLEARS);
//                                                                     Err :497, Ok :498                        wrong length UNWIPED (F1); Ok MOVED
//  M7   `bytes` in generate_random_data_key (:536)             P      Err :537-543, Ok :544                    Err OBS (O_RAND); Ok MOVED (R9)
//  M8   PlaintextDataKey, SigningKey, SymmetricSigningKey      W      all exits                                WIPED (derives at algorithm_suite.rs
//                                                                                                              :505, :571, :655)
//  M9   VerificationKey (algorithm_suite.rs :618-620)          P      all                                      NOT SECRET (public key)
//  B1   `derived` in derive_branch_key (branch_key_wrap.rs     W      Err :136-142; Ok :143                    WIPED (R1)
//       :135, Zeroizing)
//  B2   `derived_branch_key` in wrap (:175) and unwrap (:265)  W      every exit after it                      WIPED
//  B3   salt, iv, version bytes, info, AAD (:127, :163, :169,  P      all                                      NOT SECRET
//       :178, :184)
//  B4   `output` in wrap (:192-193)                            P      Err :164-185 (not yet allocated),        UNWIPED on Err :207 (F2b);
//                                                                     Err :199-207; Ok :217                    Ok holds ciphertext
//  B5   `plaintext` in unwrap (:275)                           P      Err :236-243, :265, :269-273 (before),   Err open: not secret
//                                                                     Err :285, Ok :290                        (A_AEAD_OPEN_CLEARS); Ok IN TRANSIT (F3),
//                                                                                                              closed at hierarchical_keyring.rs :764-768
//  B6   `branch_key: [u8; 32]` of BranchKeyMaterials           W      drop (:205-209)                          WIPED (explicit zeroize, R2)
//       (branch_key_materials.rs :17)
//  B7   builder `branch_key: Option<[u8; 32]>` (:69) and       W/P    Err :174, :176, :178, :180, :183,        WIPED on every exit but :186 (F6);
//       its temporary at :183                                         :186; Ok :182-187                        setters overwrite in place
//  B8   BeaconKeyMaterials and its builder: `beacon_key`,      W      drop (:221-235); build Err :178, :180,   WIPED (R2, R4); setters replace without a
//       `hmac_keys` (beacon_key_materials.rs :21-22, :73-74)          :184                                     wipe (F7)
//  B9   `plaintext_branch_key` in the record function           W      Err :106, :109, :127, :148, :158, :162,  MOVED (first statement :100) and WIPED (R7)
//       (record.rs :95-100, Zeroizing at :100)                        :165-172, :180-183; Ok :180
//  B10  `branch_key` array in `Zeroizing` (:173) and copy      W      as B9                                    WIPED (stack copies: O_COPY)
//       `*branch_key` (:176)
//  B11  KMS plaintext (kms_ops.rs :199-207)                    --/P   Err :172-206 (no plaintext); Ok :208     SDK `Blob` OUT OF SCOPE; the returned Vec
//                                                                                                              IN TRANSIT, closed in B12, B13
//  B12  `plaintext` in get_active_branch_key (:801) and        P      Err before :811; Ok moves at :814, :852   MOVED (R7)
//       get_branch_key_version (:839)
//  B13  `plaintext` in get_beacon_key (:874)                   P      :885 `?` (D8, no Err site); :897 moved    MOVED (R7); :885 OBS (H_CALLEE_INFALLIBLE)
//  B14  `plaintext_dk` in hierarchical on_encrypt              W      all                                      WIPED (a `PlaintextDataKey`, the clone
//       (hierarchical_keyring.rs :660-663)                                                                      of the materials' key or a generated one)
//  B15  value from `try_decrypt_edk`/`unwrap` (:764-768, :958) P      Err arm :770; Ok arm :765-768            MOVED (R6); the Err arm gets no Vec (the callee's Err exits, B5)
//  B16  `bytes` in the hierarchical generate_random_data_key   P      Err :977-983; Ok :984                    as M7
//       (:976)
//  B17  `bkm.clone()` stored in cache puts (:700, :943)        W      drop                                     WIPED (clone of a Drop type)
//  B18  `bytes: [u8; 16]` in generate_partition_id             P      Err :628-634; Ok :635-638                NOT SECRET (a v4 UUID, the public cache
//       (hierarchical_keyring.rs :626-639)                                                                     partition id)
//  B19  `CiphertextBlob` in generate_wrapped_key               --/P   Err :243, :247-253; Ok :254              NOT SECRET (GenerateDataKeyWithoutPlaintext
//       (kms_ops.rs :222), reencrypt_wrapped_key (:260)               reencrypt: Err :290, :294-300; Ok :301   and ReEncrypt return only a ciphertext)
//  C1   `CacheEntry` materials (`Encryption`, `Decryption`,    W      removal from the LruCache (local.rs :27) WIPED when removed; resident until
//       `BranchKey`, `BeaconKey`; cmc/entry.rs :24-33)                                                          removed (F4)
//  C2   `inflight` map of StormTrackingCmc (storm_tracking.rs  --     --                                       NOT SECRET (ids and times, D2)
//       :53)
//
// =============================================================================
// 7. RELATIONSHIP TO EARLIER PROOFS (overlap, no duplicate)
// =============================================================================
//   T04  O1 (the `wrap` Err leaves the data key in `output`) and H_WIPE (the derived key is `Zeroizing`): this
//        file makes them R1 and F2b. T04 stays unedited.
//   T07  O1 (BUG-07(a) caller impact) and O2 (BUG-10): this file makes them F2a and F1. T07 stays unedited.
//   T22  no formatter reads a secret: a different property (output), complementary. Not repeated.
//   T14, C08  cache entry gates and usage counters: they do not cover whether an expired entry's secrets stay
//        resident (F4). T23 (capacity and TTL invariants) is not proved.
//   T05, T20, T24  derive_branch_key's fixed info, the provider-info codec and the namespace check: unrelated to
//        buffer ownership.
//   The comparison with the ESDK proofs on origin/Mahnush_Verus (VR-011 `esdk/src/secret.rs`, VR-013, VR-014,
//   VR-016, `verification/zeroize_proofs.rs`) is recorded in the docs, not in this file.
//
// =============================================================================
// 8. SECTIONS OF THE CODE BELOW
// =============================================================================
//   1 the model        2 prim Vec effect of aes_encrypt   3 paths by function     4 results (R1 to R15)
//   5 the 7 intentional failing obligations (5.1 witnesses, 5.2 model sanity)   6 F4 (LocalCmc)   7 top-level result
use vstd::prelude::*;

verus! {

broadcast use vstd::seq::group_seq_axioms;

// =============================================================================
// SECTION 1. THE MODEL: owners, buffers, operations, exit paths
// =============================================================================
// A buffer is one variable (or one field) of the shipped code that can hold secret bytes. The model keeps no
// bytes. For each buffer it keeps three facts: who owns it (`Owner`), whether it holds secret bytes right now
// (`holds`), and what became of it at the end of the path (`Disp`).

/// Who owns a buffer, by TYPE. Everything except `Plain` is a type that clears its secret when it is dropped.
/// `Plain` is a bare `Vec<u8>` or `[u8; N]`: dropping it clears nothing.
#[derive(PartialEq, Eq)]
pub enum Owner {
    /// A bare `Vec<u8>` or `[u8; N]`. Dropping it does not clear it.
    Plain,
    /// `zeroize::Zeroizing<..>` (Drop calls `zeroize`; zeroize 1.9.1 lib.rs :697-703). A_ZEROIZE_ON_DROP.
    Zeroizing,
    /// A type with `#[derive(Zeroize, ZeroizeOnDrop)]` (`PlaintextDataKey`, `SigningKey`, `SymmetricSigningKey`,
    /// algorithm_suite.rs :505, :571, :655). A_ZEROIZE_ON_DROP.
    ZodDerive,
    /// A type whose own `Drop` impl calls `zeroize()` on the field (`RawAesKeyringInner`, the two builders,
    /// `BranchKeyMaterials`, `BeaconKeyMaterials`). A_ZEROIZE_ON_DROP; the Drop bodies are modeled in section 4.
    DropZeroize,
    /// A third-party type that clears its owned data on drop: the aws-lc-rs `Buffer` (`EcPrivateKeyRfc5915Der`).
    /// A_AWS_LC_BUFFER (code reading).
    ThirdParty,
}

/// What became of the buffer at the end of the path. `Held` only occurs while the path is running.
#[derive(PartialEq, Eq)]
pub enum Disp {
    Held,
    /// Dropped by the owner's scope end or by an early return. A wiping owner clears it (A_ZEROIZE_ON_DROP).
    Dropped,
    /// Handed to the caller as a bare value. Not owned by this function any more; see `Adopt`.
    Returned,
}

pub struct Buf {
    pub owner: Owner,
    /// The buffer holds secret bytes.
    pub holds: bool,
    pub disp: Disp,
}

/// One step of a path. Buffers are numbered in the order of their `Alloc` on the path (0, 1, ..).
pub enum Op {
    /// A new buffer exists, holding nothing secret, with the given owner.
    Alloc(Owner),
    /// Secret bytes are written into buffer `i`: a generated key, a decrypted key, a copy of a key, or the
    /// message that `aes_encrypt` appends to the output Vec (prim/src/lib.rs :185).
    Put(nat),
    /// The secret in buffer `i` is turned into ciphertext in place (successful AES-GCM seal, lib.rs :192-196).
    Seal(nat),
    /// A failed `aes_decrypt` into buffer `i`. What the buffer holds afterwards is `open_fail_holds()`.
    OpenFail(nat),
    /// An explicit `zeroize()` call on buffer `i` (A_ZEROIZE_CALL). It clears what the buffer holds at that moment.
    Zero(nat),
    /// Buffer `i` is moved into another owner without a copy (a constructor that takes the `Vec`, `Option::take`,
    /// `mem::take`). The secret bytes stay where they are; only the owning type changes.
    MoveTo(nat, Owner),
    /// Buffer `i` is returned to the caller as a bare value.
    Ret(nat),
    /// The caller binds a returned buffer `i` to an owner (the caller's half of a hand-off).
    Adopt(nat, Owner),
}

/// A_ZEROIZE_ON_DROP and A_ZEROIZE_CALL (ASSUMED, section 3): every owner but `Plain` clears on drop.
pub open spec fn wiping(o: Owner) -> bool {
    o != Owner::Plain
}

/// A_AEAD_OPEN_CLEARS (ASSUMED, code reading, section 3): after a failed AES-GCM open the output buffer holds no
/// plaintext, because aws-lc-sys 0.45.0 zeroes `out` on failure (aead.c :306-311) and aws-lc-rs 1.18.1 returns
/// before the C call on a length mismatch (unbound_key.rs :137-140). Mutation m23 flips it to `true`.
pub open spec fn open_fail_holds() -> bool {
    false
}

pub open spec fn upd(s: Seq<Buf>, i: nat, b: Buf) -> Seq<Buf> {
    if i < s.len() {
        s.update(i as int, b)
    } else {
        s
    }
}

pub open spec fn live(s: Seq<Buf>, i: nat) -> bool {
    i < s.len() && s[i as int].disp == Disp::Held
}

pub open spec fn step(s: Seq<Buf>, op: Op) -> Seq<Buf> {
    match op {
        Op::Alloc(o) => s.push(Buf { owner: o, holds: false, disp: Disp::Held }),
        Op::Put(i) => if live(s, i) { upd(s, i, Buf { holds: true, ..s[i as int] }) } else { s },
        Op::Seal(i) => if live(s, i) { upd(s, i, Buf { holds: false, ..s[i as int] }) } else { s },
        Op::OpenFail(i) => if live(s, i) {
            upd(s, i, Buf { holds: open_fail_holds(), ..s[i as int] })
        } else {
            s
        },
        Op::Zero(i) => if live(s, i) { upd(s, i, Buf { holds: false, ..s[i as int] }) } else { s },
        Op::MoveTo(i, o) => if live(s, i) { upd(s, i, Buf { owner: o, ..s[i as int] }) } else { s },
        Op::Ret(i) => if live(s, i) {
            upd(s, i, Buf { disp: Disp::Returned, ..s[i as int] })
        } else {
            s
        },
        Op::Adopt(i, o) => if i < s.len() && s[i as int].disp == Disp::Returned {
            upd(s, i, Buf { owner: o, disp: Disp::Held, ..s[i as int] })
        } else {
            s
        },
    }
}

/// Run the operations of one path in order, from operation `j`. The order matters: `Zero` before `Put` clears
/// nothing.
pub open spec fn run_from(s: Seq<Buf>, ops: Seq<Op>, j: nat) -> Seq<Buf>
    decreases ops.len() - j,
{
    if j >= ops.len() {
        s
    } else {
        run_from(step(s, ops[j as int]), ops, j + 1)
    }
}

pub open spec fn run(s: Seq<Buf>, ops: Seq<Op>) -> Seq<Buf> {
    run_from(s, ops, 0)
}

/// End of the path: every buffer still held is dropped (scope end or early return). A wiping owner clears it.
pub open spec fn drop_one(b: Buf) -> Buf {
    if b.disp == Disp::Held {
        Buf { owner: b.owner, holds: b.holds && !wiping(b.owner), disp: Disp::Dropped }
    } else {
        b
    }
}

/// A buffer is BAD when it still holds secret bytes after it was dropped (a wiping owner has already cleared it:
/// `drop_one`, A_ZEROIZE_ON_DROP), or when a PLAIN owner handed it to the caller and nobody adopted it: the bytes
/// are left to the allocator (or to an unknown caller). A buffer returned inside a wiping owner is not bad.
pub open spec fn bad(b: Buf) -> bool {
    b.holds && (b.disp == Disp::Dropped || (b.disp == Disp::Returned && b.owner == Owner::Plain))
}

/// The end state of buffer `b` after the path: still-held buffers are dropped first.
pub open spec fn bad_at_end(b: Buf) -> bool {
    bad(drop_one(b))
}

/// No buffer from index `j` on is BAD at the end of the path (written as a recursion so that Verus can unfold it
/// for a concrete path).
pub open spec fn clean_from(s: Seq<Buf>, j: nat) -> bool
    decreases s.len() - j,
{
    if j >= s.len() {
        true
    } else {
        !bad_at_end(s[j as int]) && clean_from(s, j + 1)
    }
}

/// Every buffer of the path ends in a wiping owner, or holds no secret.
pub open spec fn path_clean(ops: Seq<Op>) -> bool {
    clean_from(run(Seq::empty(), ops), 0)
}

pub open spec fn paths_clean(ps: Seq<Seq<Op>>) -> bool {
    forall|k: int| 0 <= k < ps.len() ==> path_clean(#[trigger] ps[k])
}

/// Caller composition: the callee's path followed by the caller's continuation, on the same buffers. The
/// callee's `Ret(i)` leaves buffer `i` Returned; the caller's `Adopt(i, ..)` takes it over. `cat_clean` is the
/// end-state check of the two paths run one after the other; `lemma_cat_is_concatenation` shows that this is the
/// same as running the concatenated operation list.
pub open spec fn cat_clean(a: Seq<Op>, b: Seq<Op>) -> bool {
    clean_from(run(run(Seq::empty(), a), b), 0)
}

proof fn lemma_run_shift(s: Seq<Buf>, a: Seq<Op>, b: Seq<Op>, m: nat)
    requires
        m <= b.len(),
    ensures
        run_from(s, a + b, a.len() + m) == run_from(s, b, m),
    decreases b.len() - m,
{
    if m < b.len() {
        assert((a + b)[(a.len() + m) as int] == b[m as int]);
        lemma_run_shift(step(s, b[m as int]), a, b, m + 1);
    }
}

proof fn lemma_run_cat_from(s: Seq<Buf>, a: Seq<Op>, b: Seq<Op>, j: nat)
    requires
        j <= a.len(),
    ensures
        run_from(s, a + b, j) == run_from(run_from(s, a, j), b, 0),
    decreases a.len() - j,
{
    if j < a.len() {
        assert((a + b)[j as int] == a[j as int]);
        lemma_run_cat_from(step(s, a[j as int]), a, b, j + 1);
    } else {
        lemma_run_shift(s, a, b, 0);
    }
}

proof fn lemma_cat_is_concatenation(a: Seq<Op>, b: Seq<Op>)
    ensures
        path_clean(a + b) == cat_clean(a, b),
{
    lemma_run_cat_from(Seq::empty(), a, b, 0);
}

// =============================================================================
// SECTION 2. prim: the Vec effect of aes_encrypt (BUG-07(a), prim half)   [PROVED, model]
// =============================================================================
// prim/src/lib.rs :175-197. `aes_encrypt` appends the message to `cipher_text` at :185, before the key check
// (:187), the nonce check (:188-189) and the seal (:192-194). Every one of the three Err exits therefore returns
// with the message appended and not sealed. The Ok exit appends the tag at :195.

pub enum Outcome {
    ErrKey,
    ErrNonce,
    ErrSeal,
    Ok,
}

/// The Vec after `aes_encrypt(.., message, .., &mut old)`. `sealed` is the ciphertext the seal produces
/// (same length as the message, abstract). H_AES_VEC_SHAPE (code reading): the shape follows :184-196.
pub open spec fn aes_encrypt_vec(old: Seq<u8>, msg: Seq<u8>, o: Outcome, sealed: Seq<u8>, tag: Seq<u8>) -> Seq<u8> {
    match o {
        Outcome::Ok => old + sealed + tag,
        _ => old + msg,
    }
}

/// On every Err exit, the Vec is the old content followed by the MESSAGE (the secret), not a ciphertext.
proof fn lemma_aes_encrypt_err_keeps_message(old: Seq<u8>, msg: Seq<u8>, o: Outcome, sealed: Seq<u8>, tag: Seq<u8>)
    requires
        o != Outcome::Ok,
    ensures
        aes_encrypt_vec(old, msg, o, sealed, tag).len() == old.len() + msg.len(),
        aes_encrypt_vec(old, msg, o, sealed, tag).subrange(old.len() as int, (old.len() + msg.len()) as int) == msg,
        aes_encrypt_vec(old, msg, o, sealed, tag).subrange(0, old.len() as int) == old,
{
    assert(aes_encrypt_vec(old, msg, o, sealed, tag) == old + msg);
    assert((old + msg).subrange(old.len() as int, (old.len() + msg.len()) as int) =~= msg);
    assert((old + msg).subrange(0, old.len() as int) =~= old);
}

/// On Ok, the bytes after `old` are the ciphertext and the tag (the secret has been sealed in place).
proof fn lemma_aes_encrypt_ok_holds_ciphertext(old: Seq<u8>, msg: Seq<u8>, sealed: Seq<u8>, tag: Seq<u8>)
    requires
        sealed.len() == msg.len(),
        tag.len() == 16,
    ensures
        aes_encrypt_vec(old, msg, Outcome::Ok, sealed, tag).len() == old.len() + msg.len() + 16,
        aes_encrypt_vec(old, msg, Outcome::Ok, sealed, tag).subrange(old.len() as int, (old.len() + msg.len()) as int) == sealed,
{
    assert((old + sealed + tag).subrange(old.len() as int, (old.len() + msg.len()) as int) =~= sealed);
}

/// This is what `Op::Put` (before the exits) and `Op::Seal` (on Ok only) stand for in the paths below. The
/// buffer length is not tracked by the path model; this lemma is the link and the only place the Vec is modeled.

// =============================================================================
// SECTION 3. Paths of the functions that hold a secret in a buffer
// =============================================================================
// One spec fn per exit of the shipped function, with the source lines that decide the exit. A function's
// `*_paths()` lists all of them in source order; its lemma checks the count, so a path dropped from the model
// is caught (mutations m06 to m10). Buffer numbers are local to the path.

use Owner::*;

// ---- 3.1 RawAesKeyring::wrap_data_key (raw_aes_keyring.rs :146-184) -------------------------------------------
// Buffers: 0 = `ciphertext` (:162), a plain Vec that aes_encrypt fills. The data key itself is in a
// `&PlaintextDataKey` (a wiping type) and is not a buffer of this function.
pub open spec fn wd_iv_err() -> Seq<Op> {
    seq![]  // :152-158 entropy for the IV failed; `ciphertext` does not exist yet; the IV is not secret
}

pub open spec fn wd_aes_err() -> Seq<Op> {
    // :163-177 `aes_encrypt(..)?` returned Err. aes_encrypt appended the data key (lib.rs :185). F2a.
    seq![Op::Alloc(Plain), Op::Put(0)]
}

pub open spec fn wd_ok() -> Seq<Op> {
    // :179-183 Ok: sealed, moved into the EDK builder (ciphertext, not secret).
    seq![Op::Alloc(Plain), Op::Put(0), Op::Seal(0), Op::Ret(0)]
}

pub open spec fn wd_build_err() -> Seq<Op> {
    // :179-183 `.build()` returned Err after a successful seal: the Vec holds ciphertext.
    seq![Op::Alloc(Plain), Op::Put(0), Op::Seal(0)]
}

pub open spec fn wd_paths() -> Seq<Seq<Op>> {
    seq![wd_iv_err(), wd_aes_err(), wd_ok(), wd_build_err()]
}

// ---- 3.2 branch_key_wrap::derive_branch_key (branch_key_wrap.rs :124-144) -------------------------------------
// Buffers: 0 = `derived` (:135), a `Zeroizing<[u8; 32]>`. `info` is not secret.
pub open spec fn dk_err() -> Seq<Op> {
    seq![Op::Alloc(Zeroizing), Op::Put(0)]  // :136-142 KBKDF failed; the output array may be partly written
}

pub open spec fn dk_ok() -> Seq<Op> {
    seq![Op::Alloc(Zeroizing), Op::Put(0), Op::Ret(0)]  // :143 Ok(derived): returned still as Zeroizing
}

pub open spec fn dk_paths() -> Seq<Seq<Op>> {
    seq![dk_err(), dk_ok()]
}

// ---- 3.3 branch_key_wrap::wrap (branch_key_wrap.rs :157-218) ---------------------------------------------------
// Buffers: 0 = `derived_branch_key` (Zeroizing, :175), 1 = `output` (plain Vec, :192-193; capacity 60 + n).
pub open spec fn wr_salt_err() -> Seq<Op> {
    seq![]  // :164-166
}

pub open spec fn wr_iv_err() -> Seq<Op> {
    seq![]  // :170-172
}

pub open spec fn wr_derive_err() -> Seq<Op> {
    seq![Op::Alloc(Zeroizing), Op::Put(0)]  // :175 `derive_branch_key(..)?` (path dk_err)
}

pub open spec fn wr_aad_err() -> Seq<Op> {
    seq![Op::Alloc(Zeroizing), Op::Put(0)]  // :178-182 `compute_aad(..)?`
}

pub open spec fn wr_version_err() -> Seq<Op> {
    seq![Op::Alloc(Zeroizing), Op::Put(0)]  // :184-185 `uuid_str_to_16_bytes(..)?`
}

pub open spec fn wr_aes_err() -> Seq<Op> {
    // :199-207 `aes_encrypt(..).map_err(..)?`. `output` holds salt, iv, version, then the data key (lib.rs :185).
    // F2b.
    seq![Op::Alloc(Zeroizing), Op::Put(0), Op::Alloc(Plain), Op::Put(1)]
}

pub open spec fn wr_ok() -> Seq<Op> {
    // :217 Ok(output): the secret was sealed in place; the returned Vec holds ciphertext.
    seq![Op::Alloc(Zeroizing), Op::Put(0), Op::Alloc(Plain), Op::Put(1), Op::Seal(1), Op::Ret(1)]
}

pub open spec fn wr_paths() -> Seq<Seq<Op>> {
    seq![wr_salt_err(), wr_iv_err(), wr_derive_err(), wr_aad_err(), wr_version_err(), wr_aes_err(), wr_ok()]
}

// ---- 3.4 branch_key_wrap::unwrap (branch_key_wrap.rs :230-291) -------------------------------------------------
// Buffers: 0 = `derived_branch_key` (Zeroizing, :265), 1 = `plaintext` (plain Vec, :275).
pub open spec fn uw_short_err() -> Seq<Op> {
    seq![]  // :236-243
}

pub open spec fn uw_derive_err() -> Seq<Op> {
    seq![Op::Alloc(Zeroizing), Op::Put(0)]  // :265
}

pub open spec fn uw_aad_err() -> Seq<Op> {
    seq![Op::Alloc(Zeroizing), Op::Put(0)]  // :269-273
}

pub open spec fn uw_open_err() -> Seq<Op> {
    // :276-285 `aes_decrypt(..)?` failed. A_AEAD_OPEN_CLEARS: `plaintext` holds nothing.
    seq![Op::Alloc(Zeroizing), Op::Put(0), Op::Alloc(Plain), Op::OpenFail(1)]
}

pub open spec fn uw_ok() -> Seq<Op> {
    // :290 Ok(plaintext): the authenticated data key leaves as a bare Vec<u8> (F3, a hand-off).
    seq![Op::Alloc(Zeroizing), Op::Put(0), Op::Alloc(Plain), Op::Put(1), Op::Ret(1)]
}

pub open spec fn uw_paths() -> Seq<Seq<Op>> {
    seq![uw_short_err(), uw_derive_err(), uw_aad_err(), uw_open_err(), uw_ok()]
}

// The caller of `unwrap`, hierarchical_keyring.rs :764-768 (the only in-repo caller, through try_decrypt_edk
// :958): `PlaintextDataKey::new(bytes)` moves the Vec into a `ZeroizeOnDrop` type, then `add_data_key(..)?`.
pub open spec fn uw_caller_add_err() -> Seq<Op> {
    seq![Op::Adopt(1, ZodDerive)]  // :767 add_data_key returned Err: the PlaintextDataKey is dropped
}

pub open spec fn uw_caller_ok() -> Seq<Op> {
    seq![Op::Adopt(1, ZodDerive), Op::Ret(1)]  // :768 returned inside the materials
}

// ---- 3.5 RawAesKeyring::on_decrypt, one EDK iteration (raw_aes_keyring.rs :448-498) ---------------------------
// Buffer 0 = `plaintext_dk` (plain Vec, :471). One path per way the iteration ends.
pub open spec fn od_filter_skip() -> Seq<Op> {
    seq![]  // :449-457 `continue` (no iv): no buffer yet
}

pub open spec fn od_short_skip() -> Seq<Op> {
    seq![]  // :460-465 `continue` (ciphertext shorter than the tag): no buffer yet
}

pub open spec fn od_open_err() -> Seq<Op> {
    // :472-487 `aes_decrypt` returned Err, then `continue`. A_AEAD_OPEN_CLEARS.
    seq![Op::Alloc(Plain), Op::OpenFail(0)]
}

pub open spec fn od_wrong_len() -> Seq<Op> {
    // :489-495 aes_decrypt returned Ok (the key is authenticated, the buffer holds it), the length is wrong,
    // `continue` drops the plain Vec. F1, BUG-10.
    seq![Op::Alloc(Plain), Op::Put(0)]
}

pub open spec fn od_add_err() -> Seq<Op> {
    // :497 `PlaintextDataKey::new(plaintext_dk)` moves the Vec; `add_data_key(..)?` returned Err.
    seq![Op::Alloc(Plain), Op::Put(0), Op::MoveTo(0, ZodDerive)]
}

pub open spec fn od_ok() -> Seq<Op> {
    seq![Op::Alloc(Plain), Op::Put(0), Op::MoveTo(0, ZodDerive), Op::Ret(0)]  // :497-498
}

pub open spec fn od_paths() -> Seq<Seq<Op>> {
    seq![od_filter_skip(), od_short_skip(), od_open_err(), od_wrong_len(), od_add_err(), od_ok()]
}

// ---- 3.6 RawAesKeyringBuilder::build (raw_aes_keyring.rs :350-390) ------------------------------------------
// Buffer 0 = the wrapping key. In the builder it is an `Option<Vec<u8>>` field of a type with a Drop that calls
// `zeroize()` (:233-237, owner DropZeroize). At :353 it is taken into a `Zeroizing<Vec<u8>>`; at :386
// `mem::take` moves the Vec into `RawAesKeyringInner`, whose Drop zeroizes it (:72-76, owner DropZeroize).
pub open spec fn rb_ns_err() -> Seq<Op> {
    seq![Op::Alloc(DropZeroize), Op::Put(0)]  // :351 `required(key_namespace)?`: the key is still in the builder
}

pub open spec fn rb_name_err() -> Seq<Op> {
    seq![Op::Alloc(DropZeroize), Op::Put(0)]  // :352
}

pub open spec fn rb_key_unset() -> Seq<Op> {
    seq![]  // :353 `required(wrapping_key)?` with no key set: there is no secret
}

pub open spec fn rb_alg_err() -> Seq<Op> {
    // :354 `required(wrapping_alg)?`: the key was taken into the Zeroizing at :353.
    seq![Op::Alloc(DropZeroize), Op::Put(0), Op::MoveTo(0, Zeroizing)]
}

pub open spec fn rb_prefix_err() -> Seq<Op> {
    seq![Op::Alloc(DropZeroize), Op::Put(0), Op::MoveTo(0, Zeroizing)]  // :360-367
}

pub open spec fn rb_len_err() -> Seq<Op> {
    seq![Op::Alloc(DropZeroize), Op::Put(0), Op::MoveTo(0, Zeroizing)]  // :370-379
}

pub open spec fn rb_ok() -> Seq<Op> {
    // :381-389 `mem::take(&mut *wrapping_key)` moves the Vec into the keyring.
    seq![Op::Alloc(DropZeroize), Op::Put(0), Op::MoveTo(0, Zeroizing), Op::MoveTo(0, DropZeroize), Op::Ret(0)]
}

pub open spec fn rb_paths() -> Seq<Seq<Op>> {
    seq![rb_ns_err(), rb_name_err(), rb_key_unset(), rb_alg_err(), rb_prefix_err(), rb_len_err(), rb_ok()]
}

// ---- 3.7 Drop impls with an explicit zeroize call (the "explicit zeroize call on that path" case) -------------
// A plain field, an explicit `zeroize()` in `Drop::drop`, then the field is freed. `Zero` must come after `Put`.
pub open spec fn drop_raw_inner() -> Seq<Op> {
    seq![Op::Alloc(Plain), Op::Put(0), Op::Zero(0)]  // raw_aes_keyring.rs :72-76 `self.wrapping_key.zeroize()`
}

pub open spec fn drop_raw_builder() -> Seq<Op> {
    seq![Op::Alloc(Plain), Op::Put(0), Op::Zero(0)]  // :233-237 (`Option<Vec<u8>>`, `Some` case; `None` holds nothing)
}

pub open spec fn drop_bkm() -> Seq<Op> {
    seq![Op::Alloc(Plain), Op::Put(0), Op::Zero(0)]  // branch_key_materials.rs :205-209 (`[u8; 32]`)
}

pub open spec fn drop_bkm_builder() -> Seq<Op> {
    seq![Op::Alloc(Plain), Op::Put(0), Op::Zero(0)]  // :213-217 (`Option<[u8; 32]>`, `Some` case)
}

pub open spec fn drop_beacon() -> Seq<Op> {
    // beacon_key_materials.rs :221-225 and :211-219 `zeroize_keys`: `beacon_key.zeroize()`, then
    // `keys.values_mut().for_each(Zeroize::zeroize)`: every value. Two values stand for "every".
    seq![Op::Alloc(Plain), Op::Put(0), Op::Alloc(Plain), Op::Put(1), Op::Alloc(Plain), Op::Put(2),
         Op::Zero(0), Op::Zero(1), Op::Zero(2)]
}

pub open spec fn drop_beacon_builder() -> Seq<Op> {
    drop_beacon()  // :229-233, same helper
}

pub open spec fn drop_paths() -> Seq<Seq<Op>> {
    seq![drop_raw_inner(), drop_raw_builder(), drop_bkm(), drop_bkm_builder(), drop_beacon(), drop_beacon_builder()]
}

// ---- 3.8 BranchKeyMaterialsBuilder::build (branch_key_materials.rs :173-188) ---------------------------------
// Buffer 0 = the branch key, an `Option<[u8; 32]>` field of the builder (Drop calls zeroize, :213-217, owner
// DropZeroize). At :183 `self.branch_key.take()` moves it into a temporary `[u8; 32]` (plain) that waits while
// :186 `required(self.encryption_context.take(), ..)?` is evaluated (struct fields are evaluated in written
// order). If that `?` returns Err, the temporary is dropped. F6.
pub open spec fn bb_id_unset() -> Seq<Op> {
    seq![Op::Alloc(DropZeroize), Op::Put(0)]  // :174 (the key is still in the builder)
}

pub open spec fn bb_id_empty() -> Seq<Op> {
    seq![Op::Alloc(DropZeroize), Op::Put(0)]  // :175-177
}

pub open spec fn bb_version_unset() -> Seq<Op> {
    seq![Op::Alloc(DropZeroize), Op::Put(0)]  // :178
}

pub open spec fn bb_version_empty() -> Seq<Op> {
    seq![Op::Alloc(DropZeroize), Op::Put(0)]  // :179-181
}

pub open spec fn bb_key_unset() -> Seq<Op> {
    seq![]  // :183 `required(self.branch_key.take(), ..)?` with no key set
}

pub open spec fn bb_ctx_unset() -> Seq<Op> {
    // :186 Err after :183 took the key into a plain temporary. F6.
    seq![Op::Alloc(DropZeroize), Op::Put(0), Op::MoveTo(0, Plain)]
}

pub open spec fn bb_ok() -> Seq<Op> {
    // :182-187 the temporary is moved into `BranchKeyMaterials`, which has a Drop that calls zeroize (:205-209).
    seq![Op::Alloc(DropZeroize), Op::Put(0), Op::MoveTo(0, Plain), Op::MoveTo(0, DropZeroize), Op::Ret(0)]
}

pub open spec fn bb_paths() -> Seq<Seq<Op>> {
    seq![bb_id_unset(), bb_id_empty(), bb_version_unset(), bb_version_empty(), bb_key_unset(), bb_ctx_unset(), bb_ok()]
}

// ---- 3.9 BeaconKeyMaterialsBuilder::build (beacon_key_materials.rs :177-188) ---------------------------------
// Buffer 0 = the beacon key in the builder (`Option<Vec<u8>>`, owner DropZeroize). It is taken LAST (:185), after
// the fallible `required(..)?` at :184, so every Err exit leaves it in the builder, whose Drop wipes it.
pub open spec fn bc_id_unset() -> Seq<Op> {
    seq![Op::Alloc(DropZeroize), Op::Put(0)]  // :178
}

pub open spec fn bc_id_empty() -> Seq<Op> {
    seq![Op::Alloc(DropZeroize), Op::Put(0)]  // :179-181
}

pub open spec fn bc_ctx_unset() -> Seq<Op> {
    seq![Op::Alloc(DropZeroize), Op::Put(0)]  // :184 (Err before :185 takes the key)
}

pub open spec fn bc_ok() -> Seq<Op> {
    seq![Op::Alloc(DropZeroize), Op::Put(0), Op::MoveTo(0, DropZeroize), Op::Ret(0)]  // :182-187 moved
}

pub open spec fn bc_paths() -> Seq<Seq<Op>> {
    seq![bc_id_unset(), bc_id_empty(), bc_ctx_unset(), bc_ok()]
}

// ---- 3.10 prim::ecdsa_generate_keypair (prim/src/ecdsa.rs :373-403) ---------------------------------------------
// Buffer 0 = `der` (aws-lc-rs `EcPrivateKeyRfc5915Der`, third-party, A_AWS_LC_BUFFER; :383-386),
// buffer 1 = `signing_key` (plain Vec, :387, a copy of the DER bytes).
pub open spec fn kp_gen_err() -> Seq<Op> {
    seq![]  // :374-375 (the EcdsaKeyPair is a third-party type, out of scope)
}

pub open spec fn kp_pub_err() -> Seq<Op> {
    seq![]  // :377-380
}

pub open spec fn kp_der_err() -> Seq<Op> {
    seq![]  // :383-386 `as_der()` failed; no DER buffer exists
}

pub open spec fn kp_len_err() -> Seq<Op> {
    // :391-397 `return err(..)` after :387 copied the private key into a plain Vec. F5.
    seq![Op::Alloc(ThirdParty), Op::Put(0), Op::Alloc(Plain), Op::Put(1)]
}

pub open spec fn kp_ok() -> Seq<Op> {
    // :399-402 the plain `signing_key` is returned inside `SignatureKeyPair { signing_key, .. }` (pub field).
    seq![Op::Alloc(ThirdParty), Op::Put(0), Op::Alloc(Plain), Op::Put(1), Op::Ret(1)]
}

/// The four Err exits (the claim of F5 is about these) and the Ok exit (a hand-off, section 4 R8).
pub open spec fn kp_err_paths() -> Seq<Seq<Op>> {
    seq![kp_gen_err(), kp_pub_err(), kp_der_err(), kp_len_err()]
}

// The in-repo caller, default_cmm.rs :137-148: `let scalar_bytes = keys.signing_key;` ... `SigningKey::new(
// scalar_bytes)`. No `?` or return between :139 and :148 (the `.expect` at :137-138 panics instead of
// returning; panics are outside the model).
pub open spec fn kp_caller() -> Seq<Op> {
    seq![Op::Adopt(1, ZodDerive)]
}

// ---- 3.11 Key store: decrypt_branch_key and its three callers --------------------------------------------------
// kms_ops.rs :162-209 returns the KMS plaintext as a bare `Vec<u8>` (`Blob::into_inner`, :199-207). The SDK
// `Blob` is third-party (out of scope). Buffer 0 = that Vec.
pub open spec fn kms_decrypt_ok() -> Seq<Op> {
    seq![Op::Alloc(Plain), Op::Put(0), Op::Ret(0)]  // :208
}

// The record function branch_key_materials_from_authenticated_encryption_context (record.rs :95-184).
// Its first statement :100 moves the Vec into a Zeroizing. Buffer 0 = the Vec, 1 = the `[u8; 32]` in a
// Zeroizing (:173), 2 = the builder's key (DropZeroize, set at :176 from `*branch_key`).
pub open spec fn rc_early_err() -> Seq<Op> {
    seq![Op::Adopt(0, Zeroizing)]  // Err exits :106, :109, :127, :148, :158, :162 (six) and :165-172: the Vec is wiped on drop
}

pub open spec fn rc_build_err() -> Seq<Op> {
    // :180-183 `build()` returned Err: the builder is dropped (its Drop wipes the key).
    seq![Op::Adopt(0, Zeroizing), Op::Alloc(Zeroizing), Op::Put(1), Op::Alloc(DropZeroize), Op::Put(2)]
}

pub open spec fn rc_ok() -> Seq<Op> {
    seq![Op::Adopt(0, Zeroizing), Op::Alloc(Zeroizing), Op::Put(1), Op::Alloc(DropZeroize), Op::Put(2),
         Op::MoveTo(2, DropZeroize), Op::Ret(2)]  // :180 the key moves into BranchKeyMaterials
}

pub open spec fn rc_paths() -> Seq<Seq<Op>> {
    // 9 exits: the six `?`/`return` before :164, the wrong-length return :165, build Err, build Ok. The six and
    // the wrong-length exit end the same way, so they share `rc_early_err`.
    seq![rc_early_err(), rc_early_err(), rc_early_err(), rc_early_err(), rc_early_err(), rc_early_err(),
         rc_early_err(), rc_build_err(), rc_ok()]
}

// Callers that use the record function: get_active_branch_key :801-814, get_branch_key_version :839-852.
// Between the `decrypt_branch_key(..).await?` and the record call there is no await and no `?`
// (`build_auth_ec` returns a map, :811, :849). H_NO_GAP.

// get_beacon_key (branch_key_store.rs :874-898): the Vec is moved into the beacon builder by `.beacon_key(..)`
// (:897, `impl Into<Vec<u8>>` for a Vec is the identity), a builder with a Drop that calls zeroize.
pub open spec fn gb_build_err() -> Seq<Op> {
    seq![Op::Adopt(0, DropZeroize)]  // :898 `build()?` Err: the builder is dropped (Drop wipes)
}

pub open spec fn gb_build_ok() -> Seq<Op> {
    seq![Op::Adopt(0, DropZeroize), Op::Ret(0)]  // :898 Ok: the key is inside BeaconKeyMaterials
}

// ---- 3.12 generate_random_data_key (raw_aes_keyring.rs :535-545; hierarchical_keyring.rs :975-985) ------------
// Buffer 0 = `bytes` (plain Vec). The Err exit (the generator failed) is NOT modeled: what a failed
// `generate_random_bytes` leaves in the buffer was not read (A_RAND_FAIL_CONTENT, observation O_RAND).
pub open spec fn gr_ok() -> Seq<Op> {
    seq![Op::Alloc(Plain), Op::Put(0), Op::MoveTo(0, ZodDerive), Op::Ret(0)]  // :544 PlaintextDataKey::new(bytes)
}

// ---- 3.13 Builder setters that REPLACE a secret Vec that is already set (F7) ----------------------------------
// Sites: raw_aes_keyring.rs :303 (`wrapping_key`) and :311 (`set_wrapping_key`); beacon_key_materials.rs :129
// (`beacon_key`), :137 (`set_beacon_key`), :153-154 (`hmac_keys`: `BTreeMap::insert` returns the old value, which
// is dropped), :162 (`set_hmac_keys`). Each assigns a new value to an `Option<Vec<u8>>` field, so the old value is
// dropped as a bare `Option<Vec<u8>>` (the Drop of the builder is not run: the builder lives on). Buffer 0 = the
// old key, held by the builder's field (DropZeroize) until the assignment moves it out and drops it.
// The `BranchKeyMaterialsBuilder` setters (branch_key_materials.rs :79-80, :87-88) assign an `Option<[u8; 32]>`, a Copy array that is
// overwritten in place, so they are not a path of this kind.
pub open spec fn ow_no_old_value() -> Seq<Op> {
    seq![]  // the field was None: nothing is dropped
}

pub open spec fn ow_replace_set_vec() -> Seq<Op> {
    seq![Op::Alloc(DropZeroize), Op::Put(0), Op::MoveTo(0, Plain)]
}

pub open spec fn ow_paths() -> Seq<Seq<Op>> {
    seq![ow_no_old_value(), ow_replace_set_vec()]
}


pub open spec fn pc_from(ps: Seq<Seq<Op>>, j: nat) -> bool
    decreases ps.len() - j,
{
    if j >= ps.len() {
        true
    } else {
        path_clean(ps[j as int]) && pc_from(ps, j + 1)
    }
}

/// `paths_clean` restated as a recursion, for unfolding on a concrete list.
proof fn lemma_paths_clean_is_pc_from(ps: Seq<Seq<Op>>)
    ensures
        paths_clean(ps) == pc_from(ps, 0),
{
    lemma_pc_from_from(ps, 0);
}

proof fn lemma_pc_from_from(ps: Seq<Seq<Op>>, j: nat)
    requires
        j <= ps.len(),
    ensures
        pc_from(ps, j) == (forall|k: int| j <= k < ps.len() ==> path_clean(#[trigger] ps[k])),
    decreases ps.len() - j,
{
    if j < ps.len() {
        lemma_pc_from_from(ps, j + 1);
        assert(pc_from(ps, j) == (path_clean(ps[j as int]) && pc_from(ps, j + 1)));
        if pc_from(ps, j) {
            assert forall|k: int| j <= k < ps.len() implies path_clean(#[trigger] ps[k]) by {
                if k > j {
                    assert(pc_from(ps, j + 1));
                }
            }
        }
        if (forall|k: int| j <= k < ps.len() ==> path_clean(#[trigger] ps[k])) {
            assert(path_clean(ps[j as int]));
            assert(forall|k: int| j + 1 <= k < ps.len() ==> path_clean(#[trigger] ps[k]));
        }
    }
}

/// `cat_clean(a, t)` for every continuation `t` in the list `ts`, from index `j`.
pub open spec fn cat_all_from(a: Seq<Op>, ts: Seq<Seq<Op>>, j: nat) -> bool
    decreases ts.len() - j,
{
    if j >= ts.len() {
        true
    } else {
        cat_clean(a, ts[j as int]) && cat_all_from(a, ts, j + 1)
    }
}

// =============================================================================
// SECTION 4. RESULTS: paths that end in a wiping owner (PROVED, model level, under section 3 assumptions)
// =============================================================================

/// R1. `derive_branch_key` (B1): both exits (KBKDF Err through `?`, and Ok) keep the derived key in a
/// `Zeroizing`. This is the model result for T04's H_WIPE.
proof fn lemma_r1_derive_branch_key_paths()
    ensures
        dk_paths().len() == 2,
        paths_clean(dk_paths()),
{
    reveal_with_fuel(run_from, 14);
    reveal_with_fuel(clean_from, 6);
    reveal_with_fuel(pc_from, 12);
    lemma_paths_clean_is_pc_from(dk_paths());
}

/// R2. Explicit-zeroize Drop impls: the call comes after the secret is written, on every shape.
proof fn lemma_r2_drop_impls_wipe()
    ensures
        drop_paths().len() == 6,
        paths_clean(drop_paths()),
{
    reveal_with_fuel(run_from, 16);
    reveal_with_fuel(clean_from, 6);
    reveal_with_fuel(pc_from, 12);
    lemma_paths_clean_is_pc_from(drop_paths());
}

/// R3. `RawAesKeyringBuilder::build` (M3): all 7 exits end with the wrapping key in a wiping owner.
proof fn lemma_r3_raw_aes_build_paths()
    ensures
        rb_paths().len() == 7,
        paths_clean(rb_paths()),
{
    reveal_with_fuel(run_from, 14);
    reveal_with_fuel(clean_from, 6);
    reveal_with_fuel(pc_from, 12);
    lemma_paths_clean_is_pc_from(rb_paths());
}

/// R4. `BeaconKeyMaterialsBuilder::build` (B8): all 4 exits. The key is taken last, so no Err exit holds it
/// outside the builder. (Contrast with F6 in `BranchKeyMaterialsBuilder::build`.)
proof fn lemma_r4_beacon_build_paths()
    ensures
        bc_paths().len() == 4,
        paths_clean(bc_paths()),
{
    reveal_with_fuel(run_from, 14);
    reveal_with_fuel(clean_from, 6);
    reveal_with_fuel(pc_from, 12);
    lemma_paths_clean_is_pc_from(bc_paths());
}

/// R5. `unwrap` (B5): the four Err exits are clean (the two after the `plaintext` Vec exists rely on
/// A_AEAD_OPEN_CLEARS for the open failure); the Ok exit is NOT clean on its own: the data key leaves as a bare
/// `Vec<u8>` (F3, plain in transit).
proof fn lemma_r5_unwrap_paths()
    ensures
        uw_paths().len() == 5,
        path_clean(uw_paths()[0]),
        path_clean(uw_paths()[1]),
        path_clean(uw_paths()[2]),
        path_clean(uw_paths()[3]),
        !path_clean(uw_paths()[4]),
{
    reveal_with_fuel(run_from, 14);
    reveal_with_fuel(clean_from, 6);
}

/// R6. Hand-off of the `unwrap` result (F3): the only in-repo caller moves the Vec into a `ZeroizeOnDrop` type on
/// both of its exits (add_data_key Err, and Ok). H_CALLER_MOVES. Mutation m14 removes the move; m15 to m17 do the same for the other callers.
proof fn lemma_r6_unwrap_handoff_composes()
    ensures
        cat_clean(uw_ok(), uw_caller_add_err()),
        cat_clean(uw_ok(), uw_caller_ok()),
{
    reveal_with_fuel(run_from, 8);
    reveal_with_fuel(clean_from, 6);
}

/// R7. The three callers of `decrypt_branch_key` (B11, B12, B13). The returned Vec is plain in transit (not
/// clean alone); composed with each caller's next step, every exit ends in a wiping owner.
proof fn lemma_r7_decrypt_branch_key_handoffs()
    ensures
        !path_clean(kms_decrypt_ok()),
        rc_paths().len() == 9,
        cat_all_from(kms_decrypt_ok(), rc_paths(), 0),
        cat_clean(kms_decrypt_ok(), gb_build_err()),
        cat_clean(kms_decrypt_ok(), gb_build_ok()),
{
    lemma_r7a_record_function_exits();
    lemma_r7b_beacon_exits();
}

/// R7a. The record function's 9 exits, each run after `decrypt_branch_key`'s Ok path.
proof fn lemma_r7a_record_function_exits()
    ensures
        rc_paths().len() == 9,
        cat_all_from(kms_decrypt_ok(), rc_paths(), 0),
{
    reveal_with_fuel(run_from, 12);
    reveal_with_fuel(clean_from, 6);
    reveal_with_fuel(cat_all_from, 12);
}

/// R7b. The beacon path (get_beacon_key), and that the bare Vec alone is not clean.
proof fn lemma_r7b_beacon_exits()
    ensures
        !path_clean(kms_decrypt_ok()),
        cat_clean(kms_decrypt_ok(), gb_build_err()),
        cat_clean(kms_decrypt_ok(), gb_build_ok()),
{
    reveal_with_fuel(run_from, 8);
    reveal_with_fuel(clean_from, 6);
}

/// R8. `ecdsa_generate_keypair` Ok exit composed with the in-repo caller (default_cmm.rs :137-148): the private
/// key Vec is moved into `SigningKey`, a `ZeroizeOnDrop` type. (The Err exit :391-397 is F5, below.)
proof fn lemma_r8_keypair_ok_handoff()
    ensures
        !path_clean(kp_ok()),
        cat_clean(kp_ok(), kp_caller()),
{
    reveal_with_fuel(run_from, 10);
    reveal_with_fuel(clean_from, 6);
}

/// R9. `generate_random_data_key` Ok exit (raw AES :535-545, hierarchical :975-985): the Vec is moved into a
/// `PlaintextDataKey`. The Err exit is not modeled (O_RAND).
proof fn lemma_r9_random_data_key_ok()
    ensures
        path_clean(gr_ok()),
{
    reveal_with_fuel(run_from, 14);
    reveal_with_fuel(clean_from, 6);
}

/// R10. `RawAesKeyring::on_decrypt`, one iteration: five of the six exits are clean; the wrong-length `continue`
/// is not (F1). The aes_decrypt-Err exit is clean only under A_AEAD_OPEN_CLEARS.
proof fn lemma_r10_on_decrypt_shape()
    ensures
        od_paths().len() == 6,
        path_clean(od_paths()[0]),
        path_clean(od_paths()[1]),
        path_clean(od_paths()[2]),
        !path_clean(od_paths()[3]),
        path_clean(od_paths()[4]),
        path_clean(od_paths()[5]),
{
    reveal_with_fuel(run_from, 14);
    reveal_with_fuel(clean_from, 6);
}

/// R11. `wrap_data_key`: the aes_encrypt Err exit is not clean (F2a); the other three are.
proof fn lemma_r11_wrap_data_key_shape()
    ensures
        wd_paths().len() == 4,
        path_clean(wd_paths()[0]),
        !path_clean(wd_paths()[1]),
        path_clean(wd_paths()[2]),
        path_clean(wd_paths()[3]),
{
    reveal_with_fuel(run_from, 14);
    reveal_with_fuel(clean_from, 6);
}

/// R12. `branch_key_wrap::wrap`: the aes_encrypt Err exit is not clean (F2b); the other six are.
proof fn lemma_r12_wrap_shape()
    ensures
        wr_paths().len() == 7,
        path_clean(wr_paths()[0]),
        path_clean(wr_paths()[1]),
        path_clean(wr_paths()[2]),
        path_clean(wr_paths()[3]),
        path_clean(wr_paths()[4]),
        !path_clean(wr_paths()[5]),
        path_clean(wr_paths()[6]),
{
    reveal_with_fuel(run_from, 14);
    reveal_with_fuel(clean_from, 6);
}

/// R13. `ecdsa_generate_keypair`: of the four Err exits, the length-check exit is not clean (F5); the other three are.
proof fn lemma_r13_keypair_shape()
    ensures
        kp_err_paths().len() == 4,
        path_clean(kp_err_paths()[0]),
        path_clean(kp_err_paths()[1]),
        path_clean(kp_err_paths()[2]),
        !path_clean(kp_err_paths()[3]),
{
    reveal_with_fuel(run_from, 14);
    reveal_with_fuel(clean_from, 6);
}

/// R14. `BranchKeyMaterialsBuilder::build`: the encryption-context Err exit is not clean (F6); the other six are.
proof fn lemma_r14_branch_builder_shape()
    ensures
        bb_paths().len() == 7,
        path_clean(bb_paths()[0]),
        path_clean(bb_paths()[1]),
        path_clean(bb_paths()[2]),
        path_clean(bb_paths()[3]),
        path_clean(bb_paths()[4]),
        !path_clean(bb_paths()[5]),
        path_clean(bb_paths()[6]),
{
    reveal_with_fuel(run_from, 14);
    reveal_with_fuel(clean_from, 6);
}

// =============================================================================
// SECTION 5. INTENTIONAL FAILING OBLIGATIONS (EXPECTED_FAIL), one per code path that really leaves a secret
//            in a plain buffer. Each is followed by a lemma that proves the claim FALSE for the model.
// =============================================================================

/// R15. The setters that replace a set secret Vec: the no-old-value exit is clean, the replace exit is not (F7).
proof fn lemma_r15_setter_shape()
    ensures
        ow_paths().len() == 2,
        path_clean(ow_paths()[0]),
        !path_clean(ow_paths()[1]),
{
    reveal_with_fuel(run_from, 8);
    reveal_with_fuel(clean_from, 6);
}

/// F1 (BUG-10). EXPECTED TO FAIL. raw_aes_keyring.rs :489-495: aes_decrypt succeeded, the authenticated key is in
/// the plain `plaintext_dk` (:471), the length is wrong, `continue` drops the Vec.
proof fn lemma_f1_on_decrypt_all_exits_wiped_EXPECTED_FAIL()
    ensures
        paths_clean(od_paths()),
{
    lemma_r10_on_decrypt_shape();
    lemma_paths_clean_is_pc_from(od_paths());
    reveal_with_fuel(pc_from, 12);
}

proof fn lemma_f1_claim_is_false()
    ensures
        !paths_clean(od_paths()),
{
    lemma_r10_on_decrypt_shape();
    lemma_paths_clean_is_pc_from(od_paths());
    reveal_with_fuel(pc_from, 12);
}

/// F2a. EXPECTED TO FAIL. raw_aes_keyring.rs :162-177: `aes_encrypt` Err leaves the data key in `ciphertext`
/// (prim lib.rs :185); `?` drops the plain Vec. The trigger is a seal failure (lib.rs :192-194): the key length
/// (:369-379) and the IV length (:151) cannot fail here (code reading, not shown by the model).
proof fn lemma_f2a_wrap_data_key_all_exits_wiped_EXPECTED_FAIL()
    ensures
        paths_clean(wd_paths()),
{
    lemma_r11_wrap_data_key_shape();
    lemma_paths_clean_is_pc_from(wd_paths());
    reveal_with_fuel(pc_from, 12);
}

proof fn lemma_f2a_claim_is_false()
    ensures
        !paths_clean(wd_paths()),
{
    lemma_r11_wrap_data_key_shape();
    lemma_paths_clean_is_pc_from(wd_paths());
    reveal_with_fuel(pc_from, 12);
}

/// F2b. EXPECTED TO FAIL. branch_key_wrap.rs :192-207: same shape in `wrap`'s `output` (T04 O1). The trigger is a
/// seal failure only: the derived key is 32 bytes and the IV 12 bytes by type.
proof fn lemma_f2b_wrap_all_exits_wiped_EXPECTED_FAIL()
    ensures
        paths_clean(wr_paths()),
{
    lemma_r12_wrap_shape();
    lemma_paths_clean_is_pc_from(wr_paths());
    reveal_with_fuel(pc_from, 12);
}

proof fn lemma_f2b_claim_is_false()
    ensures
        !paths_clean(wr_paths()),
{
    lemma_r12_wrap_shape();
    lemma_paths_clean_is_pc_from(wr_paths());
    reveal_with_fuel(pc_from, 12);
}

/// F5. EXPECTED TO FAIL. prim/src/ecdsa.rs :387 and :391-397: the private-key DER is copied into a plain Vec,
/// and the verification-key length check returns Err. The check cannot fail for P-256 or P-384 with a correct
/// aws-lc-rs (code reading, not shown by the model).
proof fn lemma_f5_keypair_all_exits_wiped_EXPECTED_FAIL()
    ensures
        paths_clean(kp_err_paths()),
{
    lemma_r13_keypair_shape();
    lemma_paths_clean_is_pc_from(kp_err_paths());
    reveal_with_fuel(pc_from, 12);
}

proof fn lemma_f5_claim_is_false()
    ensures
        !paths_clean(kp_err_paths()),
{
    lemma_r13_keypair_shape();
    lemma_paths_clean_is_pc_from(kp_err_paths());
    reveal_with_fuel(pc_from, 12);
}

/// F6. EXPECTED TO FAIL. branch_key_materials.rs :183 and :186: the branch key is taken into a plain temporary
/// at :183, and the encryption-context `?` at :186 returns Err. Reachable through the public builder only; no
/// in-repo caller leaves the encryption context unset (record.rs :175-180 sets it).
proof fn lemma_f6_branch_builder_all_exits_wiped_EXPECTED_FAIL()
    ensures
        paths_clean(bb_paths()),
{
    lemma_r14_branch_builder_shape();
    lemma_paths_clean_is_pc_from(bb_paths());
    reveal_with_fuel(pc_from, 12);
}

proof fn lemma_f6_claim_is_false()
    ensures
        !paths_clean(bb_paths()),
{
    lemma_r14_branch_builder_shape();
    lemma_paths_clean_is_pc_from(bb_paths());
    reveal_with_fuel(pc_from, 12);
}

/// F7. EXPECTED TO FAIL. The builder setters listed in 3.13 replace a secret `Vec<u8>` that is already set; the
/// old Vec is dropped as a bare value. Reachable by calling a setter twice (or `set_..(None)` after a set).
/// No in-repo production caller does this (code reading, not shown by the model).
proof fn lemma_f7_setters_replace_set_secret_EXPECTED_FAIL()
    ensures
        paths_clean(ow_paths()),
{
    lemma_r15_setter_shape();
    lemma_paths_clean_is_pc_from(ow_paths());
    reveal_with_fuel(pc_from, 12);
}

proof fn lemma_f7_claim_is_false()
    ensures
        !paths_clean(ow_paths()),
{
    lemma_r15_setter_shape();
    lemma_paths_clean_is_pc_from(ow_paths());
    reveal_with_fuel(pc_from, 12);
}


// ---- 5.1 Witnesses: the exact buffer that is left plain, for each EXPECTED_FAIL above ----------------------------
// These are PROVED. They make the failing obligations non-vacuous: the path exists in the model, the named buffer
// is a plain owner that holds secret bytes, and it is dropped.
proof fn lemma_witnesses_of_the_path_findings()
    ensures
        // F1: buffer 0 (`plaintext_dk`, :471) on the wrong-length `continue`
        run(Seq::empty(), od_wrong_len()).len() == 1,
        bad_at_end(run(Seq::empty(), od_wrong_len())[0]),
        // F2a: buffer 0 (`ciphertext`, :162) on the aes_encrypt Err
        run(Seq::empty(), wd_aes_err()).len() == 1,
        bad_at_end(run(Seq::empty(), wd_aes_err())[0]),
        // F2b: buffer 1 (`output`, :192) on the aes_encrypt Err; buffer 0 (`derived`) is wiped
        run(Seq::empty(), wr_aes_err()).len() == 2,
        bad_at_end(run(Seq::empty(), wr_aes_err())[1]),
        !bad_at_end(run(Seq::empty(), wr_aes_err())[0]),
        // F5: buffer 1 (`signing_key`, ecdsa.rs :387) on the length-check Err; buffer 0 (`der`) is wiped
        run(Seq::empty(), kp_len_err()).len() == 2,
        bad_at_end(run(Seq::empty(), kp_len_err())[1]),
        !bad_at_end(run(Seq::empty(), kp_len_err())[0]),
        // F6: buffer 0 (the `[u8; 32]` temporary of :183) on the :186 Err
        run(Seq::empty(), bb_ctx_unset()).len() == 1,
        bad_at_end(run(Seq::empty(), bb_ctx_unset())[0]),
        // F7: buffer 0 (the old key of the builder field) when a setter replaces it
        run(Seq::empty(), ow_replace_set_vec()).len() == 1,
        bad_at_end(run(Seq::empty(), ow_replace_set_vec())[0]),
{
    reveal_with_fuel(run_from, 8);
}

// ---- 5.2 Model sanity: the semantics that the results depend on ---------------------------------------------------
proof fn lemma_model_sanity()
    ensures
        // a plain buffer that holds a secret and is dropped is BAD
        !path_clean(seq![Op::Alloc(Plain), Op::Put(0)]),
        // moving it into any wiping owner before the drop makes it clean
        path_clean(seq![Op::Alloc(Plain), Op::Put(0), Op::MoveTo(0, ZodDerive)]),
        path_clean(seq![Op::Alloc(Plain), Op::Put(0), Op::MoveTo(0, Zeroizing)]),
        // an explicit wipe helps only if it comes after the secret was written
        path_clean(seq![Op::Alloc(Plain), Op::Put(0), Op::Zero(0)]),
        !path_clean(seq![Op::Alloc(Plain), Op::Zero(0), Op::Put(0)]),
        // a plain buffer that holds nothing secret is fine; a plain secret returned and not adopted is BAD
        path_clean(seq![Op::Alloc(Plain), Op::Put(0), Op::Seal(0)]),
        !path_clean(seq![Op::Alloc(Plain), Op::Put(0), Op::Ret(0)]),
        // Adopt into a wiping owner closes the hand-off; Adopt into Plain does not
        path_clean(seq![Op::Alloc(Plain), Op::Put(0), Op::Ret(0), Op::Adopt(0, ZodDerive)]),
        !path_clean(seq![Op::Alloc(Plain), Op::Put(0), Op::Ret(0), Op::Adopt(0, Plain)]),
        // a wiping owner that is dropped without any explicit call is clean (A_ZEROIZE_ON_DROP)
        path_clean(seq![Op::Alloc(Zeroizing), Op::Put(0)]),
        // a failed open leaves nothing under A_AEAD_OPEN_CLEARS
        path_clean(seq![Op::Alloc(Plain), Op::OpenFail(0)]),
{
    reveal_with_fuel(run_from, 8);
    reveal_with_fuel(clean_from, 4);
}

// =============================================================================
// SECTION 6. F4: expired LocalCmc entries stay resident until read   [PROVED facts + one EXPECTED_FAIL]
// =============================================================================
// Scope boundary. T26 asks only whether the secret materials of an EXPIRED entry stay in memory after cache calls.
// T23 (not yet proved) will cover the capacity and TTL invariants of the cache. Nothing here proves a capacity
// or TTL invariant, and the model puts no bound on the number of entries.
//
// Shipped code (mpl/src/cmc/local.rs). `LocalCmc` keeps its entries in an `LruCache<Vec<u8>, CacheEntry>`; each
// `CacheEntry` holds materials in types that wipe on drop (cmc/entry.rs :24-33), so removing an entry from the
// cache wipes its secret (A_ZEROIZE_ON_DROP). The question is only WHEN an expired entry is removed. The code
// removes entries in three places:
//   `get_fresh` (:131-157): first `prune_tail` (:141), then it looks at the requested id: a fresh entry is promoted
//   (:148), an expired one is popped (:151-153).
//   `prune_tail` (:166-182): looks at the `entry_pruning_tail_size` least recently used entries (default 1,
//   :69) and pops those with `expiry <= now`.
//   `put` (:298): the LRU crate evicts the least recently used entry at capacity (not modeled, T23).
//   There is no timer and no background thread in `local.rs` (code reading; the spec's "Background Processing"
//   section, cryptographic-materials-cache.md :179-186, says an implementation SHOULD provide one).
// So an expired entry that is neither the requested id nor inside the pruning window stays in the cache.

pub struct Entry {
    pub id: nat,
    pub expiry: nat,
}

/// The entries that are still fresh (`expiry > now`), order kept. Copied in shape from the filter at local.rs :176
/// (`entry.expiry_time() <= now` is removed). COPIED (predicate shape only; T14 uses the same one-sided test).
pub open spec fn keep_fresh(c: Seq<Entry>, now: nat) -> Seq<Entry>
    decreases c.len(),
{
    if c.len() == 0 {
        c
    } else {
        let rest = keep_fresh(c.drop_first(), now);
        if c[0].expiry > now {
            seq![c[0]] + rest
        } else {
            rest
        }
    }
}

/// `c` is ordered most recently used first (`LruCache::iter`, local.rs :163-165). `prune_tail` (:166-182): the
/// last `min(n, len)` entries (the `n` least recently used) are filtered; the rest is untouched.
pub open spec fn prune_tail(c: Seq<Entry>, n: nat, now: nat) -> Seq<Entry> {
    let k: int = if n < c.len() { n as int } else { c.len() as int };
    c.subrange(0, c.len() - k) + keep_fresh(c.subrange(c.len() - k, c.len() as int), now)
}

/// Position of the first entry with this id, or -1 (`LruCache::peek`, :145).
pub open spec fn find(c: Seq<Entry>, id: nat) -> int
    decreases c.len(),
{
    if c.len() == 0 {
        -1
    } else if c[0].id == id {
        0
    } else {
        let r = find(c.drop_first(), id);
        if r < 0 {
            -1
        } else {
            r + 1
        }
    }
}

/// `get_fresh(id)` (:131-157): prune the tail, then read the id: fresh is promoted to the front (`get`, :148),
/// expired is removed (`pop`, :152), missing changes nothing. One `now` is used for both clock reads (:143,
/// :171); the model does not let the clock advance between them (dropped branch D_CLOCK).
pub open spec fn get_fresh(c: Seq<Entry>, id: nat, n: nat, now: nat) -> Seq<Entry> {
    let p = prune_tail(c, n, now);
    let i = find(p, id);
    if i < 0 {
        p
    } else if p[i].expiry > now {
        seq![p[i]] + p.remove(i)
    } else {
        p.remove(i)
    }
}

/// An expired entry is still in the cache, so its materials are still in memory.
pub open spec fn expired_resident(c: Seq<Entry>, now: nat) -> bool {
    exists|j: int| 0 <= j < c.len() && (#[trigger] c[j]).expiry <= now
}

/// F4's concrete state: most recently used first, three entries; entry 1 expired (expiry 5), now = 10; entries 2
/// and 3 fresh (expiry 100); pruning window n = 1 (the default, local.rs :69). The call reads entry 2.
pub open spec fn f4_cache() -> Seq<Entry> {
    seq![Entry { id: 1, expiry: 5 }, Entry { id: 2, expiry: 100 }, Entry { id: 3, expiry: 100 }]
}

/// PROVED, the code does what it says: the entry that is read and found expired is removed (the read id).
proof fn lemma_f4_read_expired_entry_is_removed()
    ensures
        !expired_resident(get_fresh(seq![Entry { id: 7, expiry: 5 }], 7, 1, 10), 10),
        get_fresh(seq![Entry { id: 7, expiry: 5 }], 7, 1, 10).len() == 0,
{
    reveal_with_fuel(keep_fresh, 4);
    reveal_with_fuel(find, 4);
    let c = seq![Entry { id: 7, expiry: 5 }];
    assert(prune_tail(c, 1, 10).len() == 0) by {
        assert(c.subrange(0, 0) =~= Seq::<Entry>::empty());
        assert(c.subrange(0, 1) =~= c);
    }
}

/// PROVED: an expired entry inside the pruning window (the least recently used one, with n = 1) is removed by any
/// call, even for another id.
proof fn lemma_f4_expired_tail_entry_is_removed()
    ensures
        !expired_resident(
            get_fresh(seq![Entry { id: 2, expiry: 100 }, Entry { id: 3, expiry: 5 }], 2, 1, 10),
            10,
        ),
{
    reveal_with_fuel(keep_fresh, 4);
    reveal_with_fuel(find, 4);
    let c = seq![Entry { id: 2, expiry: 100 }, Entry { id: 3, expiry: 5 }];
    assert(c.subrange(0, 1) =~= seq![Entry { id: 2, expiry: 100 }]);
    assert(c.subrange(1, 2) =~= seq![Entry { id: 3, expiry: 5 }]);
    assert(prune_tail(c, 1, 10) =~= seq![Entry { id: 2, expiry: 100 }]);
    let p = prune_tail(c, 1, 10);
    assert(find(p, 2) == 0);
    assert(p.remove(0) =~= Seq::<Entry>::empty());
    assert((seq![p[0]] + p.remove(0)) =~= p);
}

/// PROVED: the read id is expired and OUTSIDE the pruning window (the window of 1 holds only entry 3), so the
/// read step itself removes it (local.rs :151-153). Reading id 2 of the same cache leaves entry 1 resident (the
/// finding, below); reading id 1 removes it.
proof fn lemma_f4_read_expired_entry_outside_window_is_removed()
    ensures
        !expired_resident(get_fresh(f4_cache(), 1, 1, 10), 10),
        get_fresh(f4_cache(), 1, 1, 10).len() == 2,
{
    reveal_with_fuel(keep_fresh, 4);
    reveal_with_fuel(find, 4);
    let c = f4_cache();
    assert(c.subrange(0, 2) =~= seq![Entry { id: 1, expiry: 5 }, Entry { id: 2, expiry: 100 }]);
    assert(c.subrange(2, 3) =~= seq![Entry { id: 3, expiry: 100 }]);
    let p = prune_tail(c, 1, 10);
    assert(p =~= c);
    assert(find(p, 1) == 0);
    let r = get_fresh(c, 1, 1, 10);
    assert(r =~= p.remove(0));
    assert(r =~= seq![Entry { id: 2, expiry: 100 }, Entry { id: 3, expiry: 100 }]);
}

/// PROVED: an entry whose expiry equals `now` counts as expired (`expiry <= now` at local.rs :176; the read test
/// `expiry > now` at :145 makes it not fresh), so the read removes it.
proof fn lemma_f4_entry_expiring_exactly_now_is_removed()
    ensures
        get_fresh(seq![Entry { id: 7, expiry: 10 }], 7, 1, 10).len() == 0,
{
    reveal_with_fuel(keep_fresh, 4);
    reveal_with_fuel(find, 4);
    let c = seq![Entry { id: 7, expiry: 10 }];
    assert(c.subrange(0, 0) =~= Seq::<Entry>::empty());
    assert(c.subrange(0, 1) =~= c);
    assert(prune_tail(c, 1, 10).len() == 0);
}

/// PROVED (the finding, F4): in `f4_cache()` with n = 1, the call that reads entry 2 leaves the expired entry 1
/// in the cache. The expired entry is neither the read id nor in the 1-entry window, so it stays resident until
/// something reads it, evicts it at capacity, or pushes it into the window.
proof fn lemma_f4_middle_expired_entry_stays_resident()
    ensures
        expired_resident(get_fresh(f4_cache(), 2, 1, 10), 10),
{
    reveal_with_fuel(keep_fresh, 4);
    reveal_with_fuel(find, 4);
    let c = f4_cache();
    assert(c.subrange(0, 2) =~= seq![Entry { id: 1, expiry: 5 }, Entry { id: 2, expiry: 100 }]);
    assert(c.subrange(2, 3) =~= seq![Entry { id: 3, expiry: 100 }]);
    let p = prune_tail(c, 1, 10);
    assert(p =~= c);
    assert(find(p, 2) == 1);
    let r = get_fresh(c, 2, 1, 10);
    assert(r =~= seq![Entry { id: 2, expiry: 100 }] + p.remove(1));
    assert(p.remove(1) =~= seq![Entry { id: 1, expiry: 5 }, Entry { id: 3, expiry: 100 }]);
    assert(r[1].expiry <= 10);
}

/// PROVED, the boundary with T23: if the pruning window covers the whole cache (n >= len), no expired entry
/// stays resident after a call. The shipped default is 1, so this does not apply to the default.
proof fn lemma_f4_full_window_removes_all_expired(c: Seq<Entry>, id: nat, n: nat, now: nat)
    requires
        n >= c.len(),
    ensures
        !expired_resident(get_fresh(c, id, n, now), now),
{
    lemma_keep_fresh_all_fresh(c, now);
    assert(c.subrange(0, 0) =~= Seq::<Entry>::empty());
    assert(c.subrange(0, c.len() as int) =~= c);
    let p = prune_tail(c, n, now);
    assert(p =~= keep_fresh(c, now));
    lemma_find_in_range(p, id);
    let i = find(p, id);
    if i >= 0 {
        assert(p[i].expiry > now);
        let q = p.remove(i);
        assert forall|j: int| 0 <= j < q.len() implies (#[trigger] q[j]).expiry > now by {
            if j < i {
                assert(q[j] == p[j]);
            } else {
                assert(q[j] == p[j + 1]);
            }
        }
        let r = seq![p[i]] + q;
        assert forall|j: int| 0 <= j < r.len() implies (#[trigger] r[j]).expiry > now by {
            if j > 0 {
                assert(r[j] == q[j - 1]);
            }
        }
    }
}

proof fn lemma_keep_fresh_all_fresh(c: Seq<Entry>, now: nat)
    ensures
        forall|j: int| 0 <= j < keep_fresh(c, now).len() ==> (#[trigger] keep_fresh(c, now)[j]).expiry > now,
    decreases c.len(),
{
    if c.len() > 0 {
        lemma_keep_fresh_all_fresh(c.drop_first(), now);
        let rest = keep_fresh(c.drop_first(), now);
        if c[0].expiry > now {
            assert forall|j: int| 0 <= j < keep_fresh(c, now).len() implies (#[trigger] keep_fresh(c, now)[j]).expiry > now by {
                if j > 0 {
                    assert(keep_fresh(c, now)[j] == rest[j - 1]);
                }
            }
        }
    }
}

proof fn lemma_find_in_range(c: Seq<Entry>, id: nat)
    ensures
        find(c, id) < c.len(),
        find(c, id) >= 0 ==> 0 <= find(c, id) && c[find(c, id)].id == id,
    decreases c.len(),
{
    if c.len() > 0 && c[0].id != id {
        lemma_find_in_range(c.drop_first(), id);
        let r = find(c.drop_first(), id);
        if r >= 0 {
            assert(c.drop_first()[r].id == id);
            assert(c[r + 1] == c.drop_first()[r]);
        }
    }
}

/// F4. EXPECTED TO FAIL. The claim "after any call to `get_fresh`, no expired entry is resident", for every cache,
/// id, window size and time. It is false for the shipped window (n = 1): `lemma_f4_middle_expired_entry_stays_resident`
/// is a counterexample. The code does not promise this claim; the spec says an implementation SHOULD remove expired
/// entries in the background (cryptographic-materials-cache.md :179-186). No severity is assigned.
proof fn lemma_f4_no_expired_entry_resident_after_call_EXPECTED_FAIL(c: Seq<Entry>, id: nat, n: nat, now: nat)
    ensures
        !expired_resident(get_fresh(c, id, n, now), now),
{
}

proof fn lemma_f4_claim_is_false()
    ensures
        exists|c: Seq<Entry>, id: nat, now: nat| expired_resident(#[trigger] get_fresh(c, id, 1, now), now),
{
    lemma_f4_middle_expired_entry_stays_resident();
    let c = f4_cache();
    assert(expired_resident(get_fresh(c, 2, 1, 10), 10));
}

// =============================================================================
// SECTION 7. TOP-LEVEL RESULT (what the proved lemmas say together; nothing new is proved here)
// =============================================================================
proof fn theorem_transient_secret_buffers()
    ensures
        // paths that end in a wiping owner or hold no secret (R1 to R4, R9)
        paths_clean(dk_paths()),
        paths_clean(drop_paths()),
        paths_clean(rb_paths()),
        paths_clean(bc_paths()),
        path_clean(gr_ok()),
        // hand-offs of a bare Vec close in the in-repo caller (R6 to R8)
        cat_clean(uw_ok(), uw_caller_add_err()),
        cat_clean(uw_ok(), uw_caller_ok()),
        cat_all_from(kms_decrypt_ok(), rc_paths(), 0),
        cat_clean(kms_decrypt_ok(), gb_build_err()),
        cat_clean(kms_decrypt_ok(), gb_build_ok()),
        cat_clean(kp_ok(), kp_caller()),
        // the six path findings (F1, F2a, F2b, F5, F6, F7): not every exit is wiped
        !paths_clean(od_paths()),
        !paths_clean(wd_paths()),
        !paths_clean(wr_paths()),
        !paths_clean(kp_err_paths()),
        !paths_clean(bb_paths()),
        !paths_clean(ow_paths()),
        // F4: an expired entry can stay resident for the shipped window of 1
        expired_resident(get_fresh(f4_cache(), 2, 1, 10), 10),
{
    lemma_r1_derive_branch_key_paths();
    lemma_r2_drop_impls_wipe();
    lemma_r3_raw_aes_build_paths();
    lemma_r4_beacon_build_paths();
    lemma_r6_unwrap_handoff_composes();
    lemma_r7_decrypt_branch_key_handoffs();
    lemma_r8_keypair_ok_handoff();
    lemma_r9_random_data_key_ok();
    lemma_f1_claim_is_false();
    lemma_f2a_claim_is_false();
    lemma_f2b_claim_is_false();
    lemma_f5_claim_is_false();
    lemma_f6_claim_is_false();
    lemma_f7_claim_is_false();
    lemma_f4_middle_expired_entry_stays_resident();
}

} // verus!
fn main() {}
