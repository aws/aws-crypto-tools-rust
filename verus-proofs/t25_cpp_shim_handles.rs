// =============================================================================
// VR-2026-T25 (rank 30 of the ranked table, 24 of the threat-driven table, TM-MPL-024, score 1.44): the C++ shim
//   raw handles. `require_handle` (esdk/shims/aws-esdk-cpp/src/lib.rs :761-775), the optional client and cache
//   handles (:1640, :1641, :1732), `into_keyring_handle` (:2130-2137) and, on the C++ side, `Keyring::adopt`
//   (src/EncryptionSDK.cpp :556-562). Property: every dereference of a raw handle is dominated by a null check;
//   the Rust half of `Keyring::adopt` (a non-null, unique `Box`) holds; the C++ half is a caller obligation and is
//   listed as one below, not proved.
//
// REFRESHED after main's C++ shim changes. The shim was last re-read at main commit ffed590 (it contains 4a35eeb,
// "forward the Rust ESDK's Cargo features", and ffed590, "not safe across fork()"), merged into MPL-Verus as 3d8f5b8.
// The merge changed `src/lib.rs`, `src/EncryptionSDK.cpp` and `include/aws/esdk/EncryptionSDK.h` only by cfg(feature)
// gating, imports and a new Config.h include in the header. The text of every modeled site is the same; the line
// numbers moved and are re-checked against the new files. Handle sites exist or not by Cargo feature: see D7. One
// caller obligation was added (CO8, the README's fork() note). Result unchanged: 31 verified, 0 errors.
//
// Run:  ~/verus/verus verus-proofs/t25_cpp_shim_handles.rs
// This file is NOT part of any cargo build (it lives outside mpl/, prim/, esdk/).
//
// =============================================================================
// 0. WHAT THIS FILE IS (read this first)
// =============================================================================
// THIS IS A MODEL-LEVEL PROOF, NOT A PROOF OF THE SHIPPED CODE. NOTHING ON THE C++ SIDE IS PROVED.
// The shipped shim is native Rust (`cxx` bridge) plus C++, outside any `verus!` block. This file re-types the
// shim's handle reads as small exec functions over an address (`usize`, 0 = null) and checks them with Verus.
// It does not run or compile the shim and it does not see a later edit to esdk/. The link between the model and
// the code is the correspondence table in section 2, reviewed by a human (H_MODEL_MATCH).
//
// STATUS: PROVED relative to the model and to the hypotheses and assumptions below:
//     `verification results:: 31 verified, 0 errors`
// Nothing is left failing on purpose. The Rust code (lib.rs) shows no dereference of a raw pointer that is not
// dominated by a null check on some path, so no EXPECTED_FAIL obligation was written and none was invented
// (section 5, F0). The C++ dereferences of a `rust::Box` (site table, C1 and C2) have no null check; they rely on
// CO1 (four keyring sites) and CO7 (all 17), are not modeled, and are not an EXPECTED_FAIL for the reason given at F0.
// Section 5 lists observations O1 to O5: facts the code shows that the property does not state. None is a failing
// obligation.
//
// THE ANSWER IN FIVE LINES
//   1. Null domination (PROVED in the model). Each of the eight places where the shim reads a raw-pointer field (all eight exist only in the build with the
//      default features; D7)
//      goes through a null check first. A null required handle (keyring, key store) gives a Validation error and
//      no dereference; a null optional handle (KMS client, DynamoDB client, cache) gives "not supplied" and no
//      dereference. A non-null pointer is dereferenced once, at that address. (S4, S9, S10.) This is about the
//      reads in lib.rs. The C++ side dereferences a `rust::Box` at 17 places with no null check (C1, C2): those rely
//      on caller obligations (CO1 for the four keyring sites built by `adopt`, CO7 for the `std::shared_ptr` that
//      each of the 17 expressions dereferences first), are not modeled, and nothing about them is proved.
//   2. Validity of a NON-null pointer is NOT proved. The model carries it as a `requires` named A_VALID on every
//      entry point (the C++ caller keeps the pointee alive and of the right type). That is the assumption that
//      makes a non-null dereference safe, and it belongs to the C++ side (spec shim.md :174-178).
//   3. The Rust half of `Keyring::adopt`, given A_BOX_NEW. A_BOX_NEW (ASSUMED from std, not proved): `Box::new`
//      returns a non-null address that no live handle holds, and `into_keyring_handle` returns that address
//      unchanged. So "non-null" and "no other live handle holds it" are the assumption passed through, not derived.
//      What Verus derives (PROVED in the model): adding such an address as a raw-owned allocation keeps the heap
//      invariant, in which every live allocation is non-null and has exactly one owner. (S5, S11.)
//   4. The C++ half of `adopt` is a caller obligation (CO1 to CO6 below): it has no null, type or ownership
//      check (code reading, H_ADOPT_NO_CHECK). What the Rust half guarantees is S5 and S11. S6, S7, S8, W1 and W2
//      are theorems about this file's abstract model of the C++ steps (`adopt_step`, `release_step`), not
//      properties of the C++ code; S7 and S8 also depend on A_CXX (and S8 on H_CPP_FORWARDS). The model does not
//      show that the C++ code keeps the obligations.
//   5. No ESDK proof (VR-001 to VR-020, verification/*.rs) covers the shim or this boundary (section 3).
//
// -----------------------------------------------------------------------------
// SITE TABLE. Evidence levels: PROVED (model) / ASSUMED (caller obligation) / CODE READING.
// Line numbers are in the MPL repo at merge 3d8f5b8 (main at ffed590), checked against the files. "C++ side" lines are in
// esdk/shims/aws-esdk-cpp/src/EncryptionSDK.cpp. Handle types: the eight `type X;` of the bridge, lib.rs :452-518.
// -----------------------------------------------------------------------------
//  Raw-pointer fields (6 fields, 5 handle types) and their read sites (8). `site` is the `ReadSite` tag.
//  ID  site          handle type (field)                       read at  unsafe expr            null part                         non-null validity
//  R1  Encrypt       Keyring (EncryptInput.keyring :298)        :1345    U1 `&*ptr` :774 (via    NULL-DOMINATED (proved, model):   relies on C++ caller
//                                                                        require_handle)         null -> Validation, no deref      (A_VALID); C++ builds it
//                                                                                                                                  at :613
//  R2  Decrypt       Keyring (DecryptInput.keyring :324)        :1389    U1                      NULL-DOMINATED (proved, model)    relies on C++ caller; :645
//  R3  EncryptStream Keyring (EncryptInput.keyring :298)        :2013    U1                      NULL-DOMINATED (proved, model)    relies on C++ caller; :663
//  R4  DecryptStream Keyring (DecryptInput.keyring :324)        :2056    U1                      NULL-DOMINATED (proved, model)    relies on C++ caller; :680
//  R5  HierKeyStore  KeyStore (HierarchicalKeyringInput         :1723    U1                      NULL-DOMINATED (proved, model)    relies on C++ caller; :576
//                    .key_store :424)
//  R6  KmsClient     MplKmsClient (KeyStoreConfig.kms_client    :1640    U2 `as_ref()` :1640     NULL-DOMINATED (proved, model;    relies on C++ caller; :519
//                    :398)                                                                       std `as_ref` returns None for     (set only when a client
//                                                                                                null: H_STD_AS_REF)               was supplied)
//  R7  DdbClient     MplDdbClient (KeyStoreConfig.ddb_client    :1641    U3 `as_ref()` :1641     NULL-DOMINATED (same as R6)       relies on C++ caller; :520
//                    :397)
//  R8  HierCache     CryptographicMaterialsCache                :1732    U4 `as_ref()` :1732     NULL-DOMINATED (same as R6)       relies on C++ caller; :580
//                    (HierarchicalKeyringInput.cache :427)
//  Other classes of site (not raw-field reads):
//  Q1  Reference parameters: `&MplDdbClient`, `&MplKmsClient`, `&HttpClient`, `&mut EncryptStream`,
//      `&mut DecryptStream` of nine bridge functions (defs :1431 :1461 :1503 :1521 :1593 :2047 :2051 :2094 :2098).
//      No `unsafe` and no null check in the shim (a Rust reference is non-null by type). `cxx` builds the
//      reference from a C++ reference; the C++ call sites pass `*box` (:449 :457 :469 :479 :487 :698 :705 :719
//      :726). Status: RELIES ON THE C++ CALLER and on `cxx` (A_CXX). Not modeled. These are the three handle
//      types with no raw field: HttpClient, EncryptStream, DecryptStream (S3). The nine `*box` derefs are also C++
//      derefs of a `rust::Box` with no null check: see C2.
//  C1  C++ pointer fields built from a Box: `&*options.kms_client_->impl_->handle` (EncryptionSDK.cpp :519),
//      `&*options.ddb_client_->impl_->handle` (:520), `&*key_store.impl_->handle` (:576),
//      `&*options.cache_->impl_->handle` (:580), `&*keyring.impl_->handle` (:613 :645 :663 :680). Eight C++
//      dereferences of a `rust::Box` (`*` on the Box). No null check on the Box or on `impl_` (code reading).
//      The `if (options.kms_client_)` style tests at :519 :520 :580 test the `std::optional`, not `impl_`. Status:
//      RELIES ON THE C++ CALLER, NOT modeled, nothing proved. Each site has its own preconditions:
//        :613 :645 :663 :680 (keyring): CO7 for `keyring.impl_`. If the keyring was made by `adopt`, the Box is
//            non-null only if its argument kept CO1 (the Box holds `from_raw(raw_handle)`, :561). A keyring made
//            by `RawAesKeyring` or `HierarchicalKeyring` holds a Box from a `create_*` bridge call. A moved-from
//            `Keyring` keeps its `impl_`: the class declares a destructor (EncryptionSDK.h :672), so there is no
//            implicit move and a move copies (code reading, not compiled). A null `impl_` here needs a derived
//            class that passes a null `shared_ptr` to the protected constructor (:669).
//        :519 :520 (KmsClient, DdbClient in `KeyStoreOptions`), :576 (KeyStore), :580 (cache): CO7 for the
//            wrapper's `impl_`. The Box comes from a `create_*` bridge call (`Box<T>` return, code reading), so
//            `adopt` cannot produce it and CO1 does not apply.
//      The Rust null check of R1 to R8 runs after these derefs, so it does not dominate them.
//  C2  C++ reference arguments at :449 :457 :469 :479 :487 :698 :705 :719 :726 (nine sites, the call sites of Q1).
//      Same status as C1: no null check on the Box, RELIES ON THE C++ CALLER, NOT modeled. CO1 does not apply:
//      none of these nine boxes is built by `adopt`; each comes from a `create_*` bridge call. Per site:
//        :457 :469 (KmsClient `this`), :487 (DdbClient `this`), :698 :705 (EncryptStream `this`), :719 :726
//            (DecryptStream `this`): CO7 for `this->impl_`.
//        :449 :479 (`*http->handle` in the KmsClient and DdbClient constructors): `http` is `cfg.impl_->
//            http_client`, and the expression `http ? .. *http->handle : ..` tests it, so a moved-from `HttpClient`
//            (null `http`) takes the other branch and does not reach the deref. The unchecked first deref is
//            `cfg.impl_` (:448-449, :478-479): CO7 for the `AwsSdkClientConfig` argument.
//      By feature (main #198, code reading of the `#if AWS_ESDK_CPP_*` lines, no feature build was run): the 17 sites
//      exist with the default features. The four keyring sites (:613 :645 :663 :680) and the four stream sites
//      (:698 :705 :719 :726) have no `#if` and exist in every build. :449 :457 :469 (KmsClient) need `kms`; :479 :487
//      (DdbClient) need `ddb`; :449 :479 also use `HttpClient`, which needs `kms` or `ddb`. :519 :520 :576 :580 (KeyStore
//      and HierarchicalKeyring) need `kms` and `ddb`. `Keyring::adopt` (:556-562) has no `#if`. Fewer features
//      remove sites and add none.
//      Why C1 and C2 are not an EXPECTED_FAIL: the preconditions are caller obligations. CO1 is documented
//      (EncryptionSDK.h :677 and :679: an `adopt` argument that is not a value `into_keyring_handle` returned is
//      undefined behavior), so an empty keyring Box is reachable through a caller that breaks CO1, for example
//      `Keyring::adopt(nullptr)`; that concerns the four keyring sites only. CO7 is not documented in the header
//      text read. The declarations of AwsSdkClientConfig, KmsClient, DdbClient, KeyStore, EncryptStream,
//      DecryptStream and CryptographicMaterialsCache (EncryptionSDK.h :546 :572 :597 :634 :1082 :1114 :687)
//      declare no destructor, copy or move operation, so (code reading, not compiled) the compiler generates a
//      move that leaves `impl_` null: `auto s2 = std::move(s); s.write(..)` would dereference a null `impl_` at
//      EncryptionSDK.cpp :698. That is a caller error, not a path in the shim's own code. No path that breaks CO1
//      or CO7 without a caller error was found in the code read, and the property of this file is about the
//      Rust reads. It is observation O2.
//  Q2  `into_keyring_handle` (:2130-2137) and C++ `adopt` (:556-562). Rust half: given A_BOX_NEW (assumed: the
//      address is non-null and held by no other live handle), the model derives that the heap invariant holds after
//      the new allocation is added (S5, S11). C++ half: RELIES ON THE C++ CALLER (CO1 to CO6 below), ASSUMED, not
//      proved.
//  Q3  Use or free of a raw handle by Rust code after the shim has released it. UNREACHABLE in the shipped
//      shim: no code does it. `into_raw` is the only raw-pointer producer (:2133); no `Box::from_raw`, `drop` of a
//      raw handle or `mem::forget` exists in lib.rs (H_NO_FREE). The single `Box::from_raw` in the crate is in
//      test code (src/tests.rs :1668, outside the model). C++ owns the release (`rust::Box` destructor, :449-450).
//  Q4  Dereference of a null pointer at U1 to U4. UNREACHABLE: each is behind the check of R1 to R8 (PROVED in the
//      model, S4). Not "unreachable" for a non-null dangling pointer: that is A_VALID.
//  Not sites: `.as_ref()` at :1228 is `Result::as_ref` (DEFAULT_SDK_CONFIG) and :1936 is `Option::as_ref`
//      (`input_tx`); neither is a handle. The `unsafe` in test-server/src/seam.rs (21 lines, Rust calling a C++
//      test library), examples/custom-keyring/src/lib.rs :63 (`#[unsafe(no_mangle)]`) and src/tests.rs :1668 are
//      test and example code, not the shipped shim (not modeled).
//
// -----------------------------------------------------------------------------
// CALLER OBLIGATIONS (ASSUMED, NOT PROVED, on the C++ side or at the FFI boundary)
// -----------------------------------------------------------------------------
//  A_VALID  Every non-null raw handle the C++ side passes points to a live, aligned, initialized object of the
//           field's handle type that outlives the call (spec shim.md :174-178; lib.rs SAFETY
//           comments :773, :1639 and :1731). The model asks for it as `valid` in each
//           `requires`, and returns it unchanged. No theorem proves it.
//  CO1      `adopt` is given only a value that `into_keyring_handle` returned (EncryptionSDK.h :677, :679;
//           spec shim.md :203). Modeled as `co1_came_from_into_keyring_handle` and used as a `requires`.
//  CO2      Each handle is adopted at most once (EncryptionSDK.h :678; shim.md :203-204; lib.rs :2129). Modeled as
//           `co2_adopted_at_most_once`, used as a `requires`.
//  CO3      The pointer is a `Keyring` of the Rust type; no type confusion (EncryptionSDK.h :679, the
//           `static_cast` at EncryptionSDK.cpp :561). NOT modeled.
//  CO4      Everything the keyring depends on is owned by the Rust keyring; no raw pointers to C++ objects
//           (EncryptionSDK.h :680-681). NOT modeled.
//  CO5      After the call the caller does not use `raw_handle`: ownership moved (EncryptionSDK.h :679).
//           NOT modeled.
//  CO6      A custom keyring keeps its own dependencies alive and handles its own thread safety
//           (EncryptionSDK.h :660-663). NOT modeled.
//  CO7      At each of the 17 C++ dereferences of a `rust::Box` (C1, C2) the `std::shared_ptr` that the expression
//           dereferences first is non-null: `impl_` of the wrapper named at the site, or `cfg.impl_` at :449 and
//           :479, where `http` is tested by the expression itself. For the types with no declared destructor,
//           copy or move this means the object was not moved from (code reading of EncryptionSDK.h, not
//           compiled). A `Keyring` declares a destructor (:672), so a move of it copies. Not found in the header
//           text as a documented obligation. NOT modeled.
//  CO8      The shim is not used across `fork()`: no use of the shim in a process before it forks, and clients,
//           keyrings and caches are created in each child after `fork()` (esdk/shims/aws-esdk-cpp/README.md,
//           section "Using the shim with fork()", added by main #200). Documented in the README only, not in
//           EncryptionSDK.h. The README gives no reason. Code reading, as an inference and not confirmed: lib.rs holds
//           process-wide state (`TOKIO_RUNTIME` :183, `DEFAULT_SDK_CONFIG`) that a forked child copies. It is a
//           usage rule for the whole process, not a rule about one handle. NOT modeled and not part of the property of
//           this file: a handle that a child inherits is the A_VALID case (not shown), not a null case.
//  A_CXX    The `cxx` bridge passes pointer values and references unchanged, builds `&T` only from a valid C++
//           reference, and its drop glue frees the allocation `Box::into_raw` made. Not examined.
//  The C++ `adopt` checks none of CO1 to CO5 (EncryptionSDK.cpp :561; H_ADOPT_NO_CHECK). CO7 is about the
//  wrappers, not `adopt`. The shim spec says so
//  ("the shim does not detect violations", shim.md :203-204) and lib.rs records it as a spec exception
//  (:2121-2125, "Target obligation").
//
// MODEL BOUNDARY (decided here)
//   In : the eight handle types, the six raw-pointer fields, the eight read sites and the four `unsafe`
//        expressions as lists (section 1 of the code); the null check and the dereference primitives
//        (`ptr_is_null`, `unsafe_deref`, `ptr_as_ref`, `require_handle`); the six functions that read a handle
//        (`encrypt`, `decrypt`, `create_encrypt_stream`, `create_decrypt_stream`, `create_hierarchical_keyring`,
//        `create_keystore`); the Rust half of adopt (`into_keyring_handle`) over a heap of live allocations;
//        abstract steps `adopt_step` and `release_step` (this file's model of the C++ `adopt` and of the C++
//        `Box` destructor, with no checks), and the obligations CO1, CO2.
//   Out: memory contents and the type of the pointee, CO3 to CO8, the `cxx` glue (A_CXX), the C++ source (it is
//        read, not modeled: only the two abstract steps above stand for it; this includes the 17 C++ dereferences
//        of a `rust::Box`, C1 and C2), all error text, the later steps of each function (collapsed into booleans), threads,
//        timing, the handle-creating functions that return `Box<T>`, the test, example and test-server crates.
//   DROPPED BRANCHES AND SIMPLIFICATIONS (each is a thing the shipped code has that the model does not represent)
//     D1  Errors. The shim has fourteen numbered error kinds and `Unknown = 255` (`ShimErrorKind`, lib.rs :265-282);
//         the model has one (Validation, :266, the kind `require_handle` returns at :767-771). The text
//         `"{name} is null"` and the `operation` string are not modeled.
//     D2  Later steps. In each function the steps after the handle read (`encrypt_settings(input)?`,
//         `decrypt_client(input)?`, the signed-streaming conversion, `from_ffi_duration(..)?`, `make_kms_config(..)?`,
//         `builder.build()`, the core ESDK call, the output conversion) are the booleans `later_ok`, `ttl_ok`,
//         `build_ok` and `config_ok`: unconstrained inputs. Every one of them can fail in the shipped code
//         with an Err, and the model covers both outcomes (true and false).
//     D3  `create_keystore` inputs other than the two client handles (table name, store name, KMS configuration
//         type, id, grant tokens) and `create_hierarchical_keyring` inputs other than the key store and the
//         cache (branch key id, ttl value, partition id: the `if let Some(partition_id)` branch at :1758-1760)
//         are not modeled. They are not handles.
//     D4  The use of the borrowed reference after the read (`.inner.clone()` at :1365, :1402, :2018, :2059, :1742,
//         :1640, :1641, :1732). The model records the dereference, not the use. H_BORROW_SCOPE says the reference
//         does not outlive its function.
//     D5  Reference-typed handle parameters (Q1): nine functions, not modeled; there is no check to model.
//     D6  Handle-creating functions (`create_raw_aes_keyring` :1687, `create_default_cmc`, `create_local_cmc`,
//         `create_storm_tracking_cmc`, `create_http_client`, `create_*_client*`, `create_encrypt_stream`'s
//         `Box` result). They return `Box<T>` to cxx and deref no raw pointer.
//     D7  The feature gates (main #198). The model covers the build with all default features (`kms`, `ddb`,
//         `default-aws-sdk-clients`, `rt-tokio`), where all 8 read sites and 4 `unsafe` expressions exist. With fewer
//         features some sites do not exist (code reading of the `#[cfg]` lines in lib.rs; no feature build was run):
//         `create_keystore` (R6, R7, U2, U3) and `create_hierarchical_keyring` (R5, R8, U4) need `kms` and `ddb`
//         (types `KeyStoreConfig` and `HierarchicalKeyringInput` too). `require_handle` (U1), R1 to R4 and
//         `into_keyring_handle` have no gate, so they exist in every build, including `kms` and `ddb` both off. So the
//         eight-site list is the maximum, a smaller build has a subset of the same sites, and no feature adds a site.
//         The C++ half is gated the same way: `AWS_ESDK_CPP_KMS`, `_DDB` and `_RT_TOKIO` in the header (Config.h).
//         The text of every site is the same in every build.
//     D8  Test, example and test-server code that has `unsafe` (see "Not sites" above).
//     D9  Alignment, provenance, aliasing of the pointee (`&T` from a pointer that another C++ thread mutates).
//         The model has no memory contents.
//
// COPIED AND RE-TYPED DEFINITIONS. Nothing is copied from another proof file; each proof file is its own crate
// root. Everything is re-typed from the shim: `HandleType`, `RawField`, `ReadSite`, `UnsafeExpr` and the lists of
// them; `require_handle`, `ptr_as_ref` (re-typed from std, H_STD_AS_REF) and the six function models; `Heap`,
// `adopt_step`, `release_step`. The ghost-log pattern (`Mem.log`) is the same idea as `Rng.log` in t04 and t07,
// not copied code.
//
// INDEX OF HYPOTHESES AND ASSUMPTIONS
//   ASSUMED (premise, definition or caller obligation; not proved here):
//     A_VALID      validity of every non-null C++-supplied raw pointer (caller obligation; `valid` in `Mem`)
//     A_BOX_VALID  the pointee of a live C++ `rust::Box` is valid while a call runs (an instance of A_VALID, used
//                  only in S8)
//     A_BOX_NEW    `Box::new(Keyring { .. })` returns a non-null address of a fresh allocation that no live
//                  handle holds (the two `requires` of S11 on `a`)
//     CO1, CO2     caller obligations modeled as `requires` of S6 and W1 and W2 (above)
//     CO3 to CO8   caller obligations not modeled (above)
//     A_CXX        the `cxx` glue is faithful (above); not examined
//     A_PTR_ADDR   a raw pointer is its address, null is 0; no provenance, alignment or pointee contents
//   CODE READING (a claim about shipped code or std that Verus does not see; checked by a human at the lines named):
//     H_MODEL_MATCH     the models perform the checks and reads of section 2, in the same order
//     H_COUNTS          8 handle types (lib.rs :452-518), 6 raw-pointer fields (:298, :324, :397, :398, :424, :427),
//                       8 read sites (:1345, :1389, :1640, :1641, :1723, :1732, :2013, :2056), 4 `unsafe` expressions
//                       (:774, :1640, :1641, :1732). `grep -n -w unsafe src/lib.rs` finds exactly those four lines;
//                       `grep -n -E 'input\.(keyring|key_store|cache|kms_client|ddb_client)' src/lib.rs` finds exactly
//                       the eight read lines
//     H_STD_AS_REF      `<*const T>::as_ref` returns None for a null pointer and Some(&*ptr) otherwise (std docs)
//     H_NO_FREE         lib.rs has no `Box::from_raw`, no `drop` of a raw handle and no `mem::forget`; `Box::into_raw` is
//                       at :2133 only. (`drop(` at :1964 drops `input_tx`, a channel sender)
//     H_NONZST          `Keyring` is not zero-sized: it holds `SharedKeyring`, which wraps an `Arc<dyn ..>`
//                       (lib.rs :575-577; mpl/src/shared.rs :62-66), so `Box::new` allocates
//     H_CAST            `.cast::<c_void>()` (:2136) keeps the address (std docs)
//     H_ADOPT_NO_CHECK  EncryptionSDK.cpp :556-562 calls `rust::Box<::ffi::Keyring>::from_raw(static_cast<..>(raw_handle))`
//                       and has no null, type or ownership check
//     H_CPP_FORWARDS    the C++ wrappers pass `&*impl_->handle` unchanged as the pointer field (:613, :645, :663, :680,
//                       :576, :580, :519, :520). Used in S8 and W3
//     H_BORROW_SCOPE    in each of the eight uses, the reference obtained is used only to `.inner.clone()` before the
//                       function returns; it is not stored or returned
//     H_SITES_SAME      the text of each site in the user's clone is the same as here (section 3); after the merge the
//                       two shim source trees are the same files (`diff -r`, except test-server/Cargo.lock)
//
// NAMING. `theorem_*` is a main result of an item. `lemma_*` is a helper. `witness_*` shows that premises are
// satisfiable or states a concrete run. The exec functions `read_site`, `require_handle`, `ptr_as_ref`,
// `*_model` carry their result in their `ensures`. Nothing is named `*_EXPECTED_FAIL`.
//
// WHAT IS PROVED (relative to the model and to the hypotheses above). Evidence level: PROVED (model).
//   S1  theorem_inventory_lists_are_complete
//                       the lists of handle types (8), raw fields (6), read sites (8) and `unsafe` expressions (4)
//                       hold every variant once and have the lengths counted in the code (H_COUNTS).
//   S2  theorem_inventory_sites_cover_fields_and_exprs
//                       every raw field is read at some site, every `unsafe` expression is reached from some
//                       site, and the type of every raw field is in the list of handle types.
//   S3  theorem_handle_types_without_raw_field
//                       a handle type has a raw field exactly when it is not HttpClient, EncryptStream or DecryptStream.
//   S4  read_site (exec, all eight sites at once)
//                       null: the log is unchanged and the result is Rejected (required site) or Absent (optional
//                       site); non-null: one new log entry (that site, that address) and the result is Borrowed.
//       require_handle, ptr_as_ref, unsafe_deref (exec)
//                       `unsafe_deref` has `requires p != NULL` and `requires valid.contains(p)`. The first is
//                       discharged at every call by the null check (null domination); the second is passed on to
//                       the caller (A_VALID).
//   S5  lemma_co1_implies_nonnull
//                       with the heap invariant, "came from into_keyring_handle" implies "not null".
//   S6  lemma_adopt_under_obligations_keeps_inv
//                       with CO1 and CO2, `adopt_step` keeps the heap invariant and leaves exactly one C++ Box
//                       owner. CONDITIONAL on CO1 and CO2, which the C++ code does not check. A theorem about
//                       the file's model of the C++ `adopt`, not about the C++ code.
//   S7  lemma_release_keeps_inv
//                       releasing an allocation owned by exactly one Box keeps the invariant. A theorem about
//                       the file's model of the C++ `Box` destructor. It matches the shipped code only if the
//                       `cxx` drop glue frees the `Box::into_raw` allocation exactly once (A_CXX, not examined).
//   S8  composition_adopted_keyring_passes_the_null_check (exec)
//                       a keyring made by the Rust half and adopted under CO1 and CO2 passes `require_handle` at
//                       `encrypt`: it is dereferenced once and `encrypt` goes on to use it (when the later steps succeed).
//                       It passes the address `adopt_step` boxed straight to `encrypt_model`; in the shipped code
//                       that needs H_CPP_FORWARDS (`&*keyring.impl_->handle`, EncryptionSDK.cpp :613, returns the
//                       address given to `from_raw`, :561) and `cxx`'s Box deref keeping the address (A_CXX).
//   S9  theorem_session_every_deref_nonnull (exec)
//                       one call of each of the six handle-reading functions, in the order of the theorem, on
//                       arbitrary inputs that meet A_VALID: every logged dereference is at a non-null address
//                       (`wf`), and at an address in the valid set (`all_valid`, which is A_VALID passed through).
//                       Repeated calls and other orders are not covered by the theorem.
//   S10 encrypt_model, decrypt_model, create_encrypt_stream_model, create_decrypt_stream_model,
//       create_hierarchical_model, create_keystore_model (exec)
//                       per function: null keyring (or key store) gives Rejected with the log unchanged, whatever the
//                       later steps would do, and (for the hierarchical keyring) the cache field is not read. That the
//                       core ESDK call is then not reached is code reading (the `?` at lib.rs :1345 returns first),
//                       under H_MODEL_MATCH, not an `ensures`;
//                       `create_keystore` with a failing configuration reads neither client; otherwise the
//                       log has the entries of the non-null handles, in the code's order.
//   S11 into_keyring_handle_model (exec)
//                       given A_BOX_NEW: the result is the address `Box::new` returned, exactly that address is added
//                       to the live set and the raw-owned set, and the heap invariant holds (every live allocation
//                       non-null with exactly one owner). The result being non-null and differing from every live
//                       handle (two `ensures`) is A_BOX_NEW passed through: the model takes the address as an input
//                       with those two properties as `requires`, so they follow in one step and are not derived. The
//                       derived content is the invariant and the single owner.
//   W1  witness_double_adopt_breaks_inv    without CO2 the model of `adopt` gives an allocation two C++ Box owners.
//   W2  witness_forged_adopt_breaks_inv    without CO1 (null or a forged pointer) it makes a Box for an address
//                                          that is no live allocation. W1 and W2 are about the model of an
//                                          unchecked `from_raw`, not a run of the C++ code.
//   W3  witness_null_keyring_is_rejected   a null keyring field gives Rejected (given H_CPP_FORWARDS). It does not
//                                          discharge CO1: the C++ dereference of an empty Box is not modeled.
//   W4  witness_each_site_null_and_nonnull a null and a non-null pointer at each of the eight sites give different results.
//   W5  witness_hierarchical_null_and_present_cache, W6 witness_keystore_config_failure_reads_nothing
//                                          concrete runs of the optional-handle paths.
//
// WHAT IS NOT PROVED / WHAT THIS DOES NOT SHOW
//   * That the shipped shim has any of these properties (model level only). A later edit to esdk/ is not detected.
//   * Anything about the C++ side, including the 17 C++ dereferences of a `rust::Box` (C1, C2), which have no null
//     check. CO1 to CO8 are obligations on the caller, not facts. The C++ `adopt` has no check
//     (code reading); S6, S7, S8 and W1, W2 are about the file's model of the C++ steps.
//   * That a non-null pointer is valid (A_VALID): not dangling, not freed, not of another type, not mutated by
//     another thread. A non-null dangling pointer passes every check in the shim and is dereferenced.
//   * That `Box::new` returns a fresh allocation (A_BOX_NEW) or that `cxx` is faithful (A_CXX).
//   * That the reference-typed parameters (Q1) are non-null or valid.
//   * That TM-MPL-024 is mitigated. The threat is "the shim dereferences or adopts a dangling, forged or
//     double-owned handle"; this file covers the null part and the Rust half, not the rest.
//   * Lifetimes: the borrowed reference has an unbounded lifetime `'a` in `require_handle`'s signature (:761); the
//     scope of its use is H_BORROW_SCOPE (code reading), not proved.
//   * Memory residue, panics inside the core ESDK, concurrency.
//
// =============================================================================
// 1. SOURCE MODELED  (repo esdk-native-mpl, branch MPL-Verus, merge 3d8f5b8 with main at ffed590; mpl/, prim/, esdk/ unchanged by this work)
// =============================================================================
//   esdk/shims/aws-esdk-cpp/src/lib.rs
//     :191 `#[cxx::bridge]`; :298 :324 :397 :398 :424 :427 the six raw-pointer fields; :448-522 `extern "Rust"` and
//     the eight `type X;` (:452 :467 :471 :480 :486 :491 :513 :518); :575 `struct Keyring`;
//     :761-775 `require_handle` (annotation :763-765 -> spec shim.md#handles-and-lifetimes; `is_null` :766; Err :767-771;
//       SAFETY :773; `unsafe { &*ptr }` :774); callers :1345 :1389 :1723 :2013 :2056;
//     :1612-1645 `create_keystore` (`make_kms_config(..)?` :1622-1625; `as_ref` :1640 :1641; `build` :1643);
//     :1715-1766 `create_hierarchical_keyring` (key store :1723; cache `as_ref` :1732; ttl :1739; build :1761);
//     :2102-2125 the adoption annotations (exception, "Target obligation", :2121-2125); :2130-2137 `into_keyring_handle`
//       (doc :2127-2129; `Box::into_raw` :2133; `.cast()` :2136).
//   esdk/shims/aws-esdk-cpp/src/EncryptionSDK.cpp
//     :556-562 `Keyring::adopt` (`from_raw` :561); the C++ wrappers that build the pointer fields :519 :520 :576 :580
//     :613 :645 :663 :680; the reference arguments `*box` :449 :457 :469 :479 :487 :698 :705 :719 :726; the eight
//     `::rust::Box<..> handle` members :317 :356 :365 :374 :382 :390 :397 :404.
//   esdk/shims/aws-esdk-cpp/include/aws/esdk/EncryptionSDK.h :658-663 (custom keyring duties), :674-682 (`adopt`
//     contract and declaration).
//   esdk/shims/aws-esdk-cpp/spec/shim/shim.md :172-178 (Handles and lifetimes), :203-204 (adopt only values the shim
//     produced, at most once; "the shim does not detect violations"). The heading of the adoption section is
//     "Custom implementations of core-library interfaces"; the Duvet anchor in lib.rs :2108-2125 names
//     `#adopting-custom-implementations`, which is not a heading of shim.md (docs/mpl-verification-targets/
//     01-threat-driven.md section 5, C4).
//   Tests (not proofs): src/tests.rs :723 `require_handle_rejects_null_and_borrows_non_null`, :741
//     `encrypt_rejects_null_keyring`, :754 `decrypt_rejects_null_keyring`, :802
//     `create_hierarchical_keyring_rejects_null_key_store`, :1658 `into_keyring_handle_boxes_the_keyring` (calls
//     `Box::from_raw` at :1668); tests/adopt_keyring_test.cpp :33 (`into_raw()` of a bridge `Box`, not of
//     `into_keyring_handle`) and :40 (`Keyring::adopt`).
//
// =============================================================================
// 2. CORRESPONDENCE TABLE (model item  <->  shipped code)
// =============================================================================
//   model                               shipped
//   ----------------------------------  ----------------------------------------------------------------------
//   usize address, NULL = 0             `*const T`, `*mut c_void`; `is_null()` is `p == 0` (A_PTR_ADDR)
//   HandleType (8)                      `type X;` in `extern "Rust"` :452 :467 :471 :480 :486 :491 :513 :518
//   RawField (6)                        `*const` fields :298 :324 :397 :398 :424 :427
//   ReadSite (8), site_field            the reads :1345 :1389 :2013 :2056 :1723 :1640 :1641 :1732
//   UnsafeExpr (4), site_expr           `unsafe` expressions :774 :1640 :1641 :1732
//   site_required                       required: null is an error (:766-771). Optional: null means not supplied
//                                       (comment at :426 for the cache, :1638 for the clients)
//   ptr_is_null                         `ptr.is_null()` :766
//   unsafe_deref                        `unsafe { &*ptr }` :774 and the dereference inside `as_ref` (std)
//   ptr_as_ref                          `unsafe { ptr.as_ref() }` :1640 :1641 :1732 (H_STD_AS_REF)
//   require_handle                      :761-775: check, Err(Validation), then deref
//   encrypt_model / decrypt_model       `encrypt` :1341 (check :1345, `encrypt_settings(input)?` :1347);
//                                       `decrypt` :1385 (check :1389, `decrypt_client(input)?` :1391)
//   create_*_stream_model               :2012 (check :2013, :2014); :2055 (check :2056, :2057, :2064-2068)
//   create_hierarchical_model           :1715; key store :1723, cache :1732, ttl :1739, build :1761
//   create_keystore_model               :1612-1645; config `?` :1622-1625, clients :1640 :1641, build :1643
//   Heap.allocated / raw / boxes        live `Box<Keyring>` allocations; held only as a raw pointer; number of
//                                       C++ `rust::Box` owners
//   into_keyring_handle_model(a)        :2130-2137, `a` = the address of `Box::new(Keyring { .. })` (:2133)
//   adopt_step                          C++ `adopt` :556-562 with no check (H_ADOPT_NO_CHECK)
//   release_step                        C++ `rust::Box` destructor, cxx drop glue (:449-450)
//
// =============================================================================
// 3. RELATIONSHIP TO THE ESDK PROOFS (read-only; nothing in the user's clone was changed)
// =============================================================================
// Compared: the user's clone /Users/mahnush/Desktop/ESDK-Rust-Verus/aws-crypto-tools-rust, branch Mahnush_Verus, at
// 7118d038 (the named commit; the clone's HEAD is now 29c47cd8 and its branch is in sync with its origin), and
// origin/Mahnush_Verus in the MPL repo at 34cf0cc. Every `git` command was a read (`grep`, `show`, `rev-parse`,
// `diff`, `status`, `worktree list`). Full evidence and the run output: .agents/tasks/mpl-batch6-proofs/t25-run.md.
//   * NO ESDK PROOF COVERS THE SHIM OR ITS FFI BOUNDARY. `git grep -l 'verus!'` lists 58 files at 7118d038 and at
//     34cf0cc; the two lists are identical; none is under esdk/shims. `git grep -n -i -E 'shim|aws-esdk-cpp|\bnull\b|
//     from_raw|into_raw|extern +"|\*const |\*mut |as_ptr|NonNull|no_mangle'` over esdk/src, prim/src and verification
//     has no hit at either ref. `docs/verus-proofs-report.md` has no match for `cpp|c\+\+|shim`. The report's
//     "FFI" is the aws-lc-rs boundary, not the C++ shim. `esdk/Cargo.toml` has `[package.metadata.verus]` (:47) and
//     `esdk/Makefile` :38-43 (in the clone; the MPL repo's esdk/Makefile has no verus target) runs `cargo verus verify` in esdk/; the shim is a separate crate (its Cargo.toml has no
//     `verus` or `vstd`).
//   * ONLY esdk/src, prim/src AND verification/*.rs HOLD PROOFS. 13 files in esdk/src, 4 in prim/src, 11 under
//     verification/ and build files. None of the VR-001 to VR-020 rows (header, decrypt gate, frame, AAD, codec,
//     key derivation, AES-GCM bounds, ECDSA retry, EDK count, secret types, signature gate, buffer sizing, encrypt
//     limits) touches a raw handle.
//   * A SHIM PROOF DOES NOT EXIST IN THE CLONE, so none is "in the clone but not in origin". The tree
//     `esdk/shims/aws-esdk-cpp` is object 6fb9416d at 7118d038, at 34cf0cc and at 29c47cd8.
//   * THE ESDK DOCS CLASSIFY THE SAME SITES AS TRUSTED, NOT PROVED. docs/verification-recommendations.md :383-396
//     ("Unsafe Code Inventory") counts "4 expressions" in the shim's src/lib.rs and 0 in esdk/src, mpl/src, prim/src;
//     `.kiro/verification-profile/targets.md` :96 ("Not Verus-checked") and :247; verification-profile.yaml :329
//     ("not Verus-checked; pointer validity is trusted (TB-shim); threat-driven review item"). Those four are
//     this file's U1 to U4. Verdict for T25: COMPLEMENTARY (same sites, recorded as trusted; this file models the null
//     check that dominates them). `Keyring::adopt` and `into_keyring_handle` appear in no ESDK document.
//   * IN-CRATE `unsafe` INVENTORY. `git grep -n -w unsafe` over esdk/src, prim/src and mpl/src has no match at either
//     ref. The only `unsafe_op_in_unsafe_fn` text is a lint name in a `#![warn(..)]` list. So the shim's four
//     expressions are the whole shipped `unsafe` surface of the ESDK tree, and "no `unsafe`" is a fact about today's
//     code, not a lint (the crate does not forbid `unsafe`).
//   * VR-011 AND THE ZEROIZE PROOFS. VR-011 (esdk/src/secret.rs) holds borrowed `&[u8]` and owned buffers and no
//     raw pointer or handle. The one `unsafe` and `ptr` text in a proof file is in doc comments of
//     verification/zeroize_proofs.rs (:18, :26, :33, :38, :66, :69), describing a removed `write_volatile` loop that the file
//     models with safe indexing. Verdict: UNRELATED to T25 by code; no row in the ESDK relationship table is a
//     duplicate of this file.
//   * THE TWO SHIM COPIES NOW MATCH. Before the refresh the MPL repo had shim tree 1a6887d1 and the clone had 6fb9416d
//     (two commits more: feature-gating, a fork-safety note). Main's #198 and #200, merged here (3d8f5b8, main at
//     ffed590), are those two commits. `diff -r` of the two `esdk/shims/aws-esdk-cpp` directories, run again for this
//     refresh, shows no difference in source files (only test-server/Cargo.lock; `spec` is a symlink in both). The
//     numbers cited in this file are those of both copies (`require_handle` :761-775, `Keyring::adopt`
//     EncryptionSDK.cpp :556-562). The three `as_ref` sites compile only under `kms` and `ddb` (D7).
//
// =============================================================================
// 4. HYPOTHESES AND EVIDENCE LEVELS
// =============================================================================
//  PROVED       machine-checked by Verus in this file, relative to the model and to the hypotheses
//  ASSUMED      a premise, a definition or a caller obligation; not proved here (A_*, CO*)
//  CODE READING a claim about shipped code or std that Verus does not see (H_*); checked by a human at the lines named
//  No `assume`, `admit`, `external_body`, `external`, `assume_specification` or `#[verifier..]` attribute is written
//  in this file, and there is no uninterpreted spec function. The trusted base is Verus, Z3 and the vstd axioms for
//  `Seq`, `Set` and `Map`. Every caller obligation appears as a `requires` of the function that relies on it.
//
// =============================================================================
// 5. FINDINGS AND OBSERVATIONS
// =============================================================================
//  F0  No EXPECTED_FAIL. Every read of a raw-pointer field in lib.rs (R1 to R8) is behind a null check on every path
//      in the code read (S4, S10). Nothing was invented to fill the slot. The C++ dereferences of a `rust::Box`
//      (C1, C2: EncryptionSDK.cpp :519 :520 :576 :580 :613 :645 :663 :680 and :449 :457 :469 :479 :487 :698 :705
//      :719 :726) have no null check. They are not an EXPECTED_FAIL because the code shows no path that reaches
//      one of them with an empty Box or a null `impl_` without a caller error. For the four keyring sites (:613
//      :645 :663 :680), a keyring made by `adopt` has a non-null Box when `adopt` is called as documented
//      (EncryptionSDK.h :677 and :679), which is CO1. For all 17 the first-dereferenced `std::shared_ptr` must be
//      non-null (CO7: `impl_` of the wrapper, or `cfg.impl_` at :449 and :479). The other 13 sites dereference
//      boxes that C++ got from `create_*` bridge calls, so CO1 does not apply to them. CO1 and CO7 are caller
//      obligations that are assumed and not proved; the sites are not modeled, and the property proved here says
//      nothing about them.
//  Observations (facts the code shows that the property does not state; none is a failing obligation, none is
//  recorded as a bug):
//  O1  The C++ `Keyring::adopt` has no null, type or ownership check (EncryptionSDK.cpp :561). The shim spec says
//      the shim does not detect violations (shim.md :203-204) and lib.rs records the exception. The model shows what
//      the missing checks would be for (W1, W2). A hardening change is an owner decision, as docs/mpl-verification-
//      targets/01-threat-driven.md says.
//  O2  A null `raw_handle` passed to `adopt` is not caught at `adopt`. If the C++ wrapper later forwards the
//      empty Box's pointer unchanged, the Rust null check rejects it at R1 to R4 (W3). The C++ dereference of an empty
//      `rust::Box` before that call is C++ behavior and is not modeled.
//  O3  `into_keyring_handle` contains no `unsafe` keyword (`Box::into_raw` is safe), so it is not one of the four
//      `unsafe` expressions in the ESDK inventory. The risk it carries sits in the C++ `from_raw`.
//  O4  tests/adopt_keyring_test.cpp :33 gets its pointer from `into_raw()` of a bridge `Box<ffi::Keyring>`, not from
//      `into_keyring_handle`. It is the same allocation kind; the header text of CO1 names `into_keyring_handle`.
//  O5  `require_handle` returns `&'a T` with an unbounded `'a` (:761). Nothing in the type ties the reference to the
//      call; H_BORROW_SCOPE (code reading) is what keeps it within the function.
//
use vstd::prelude::*;

verus! {

// =============================================================================
// SECTION 1: INVENTORY OF HANDLE TYPES, RAW FIELDS, READ SITES AND `unsafe` EXPRESSIONS
// =============================================================================
// Every enum below is a re-typed copy of a list in the shipped crate (section 2 of the header has the lines).
// The `all_*` sequences and the `*_index` functions are the inventory. `theorem_inventory_*` checks that the
// inventory lists every variant exactly once and that its length is the number counted in the code (H_COUNTS).

/// Null is address 0 (A_PTR_ADDR). A raw pointer is modeled by its address only.
pub const NULL: usize = 0;

/// The eight `type X;` declarations of the `extern "Rust"` block (lib.rs :448-521).
#[derive(Clone, Copy)]
pub enum HandleType {
    Keyring,
    KeyStore,
    Cache,
    KmsClient,
    DdbClient,
    HttpClient,
    EncryptStream,
    DecryptStream,
}

/// The six raw-pointer fields in the FFI structs (lib.rs :298, :324, :397, :398, :424, :427).
#[derive(Clone, Copy)]
pub enum RawField {
    EncryptKeyring,
    DecryptKeyring,
    KeyStoreDdb,
    KeyStoreKms,
    HierKeyStore,
    HierCache,
}

/// The eight places where one of those fields is read (lib.rs :1345, :1389, :2013, :2056, :1723, :1640, :1641, :1732).
#[derive(Clone, Copy)]
pub enum ReadSite {
    Encrypt,
    Decrypt,
    EncryptStream,
    DecryptStream,
    HierKeyStore,
    KmsClient,
    DdbClient,
    HierCache,
}

/// The four `unsafe` expressions in lib.rs (:774, :1640, :1641, :1732).
#[derive(Clone, Copy)]
pub enum UnsafeExpr {
    RequireHandleDeref,
    KmsAsRef,
    DdbAsRef,
    CacheAsRef,
}

/// The raw field a read site reads.
pub open spec fn site_field(s: ReadSite) -> RawField {
    match s {
        ReadSite::Encrypt => RawField::EncryptKeyring,
        ReadSite::EncryptStream => RawField::EncryptKeyring,
        ReadSite::Decrypt => RawField::DecryptKeyring,
        ReadSite::DecryptStream => RawField::DecryptKeyring,
        ReadSite::HierKeyStore => RawField::HierKeyStore,
        ReadSite::KmsClient => RawField::KeyStoreKms,
        ReadSite::DdbClient => RawField::KeyStoreDdb,
        ReadSite::HierCache => RawField::HierCache,
    }
}

/// The handle type a raw field points to (the `*const T` of the field).
pub open spec fn field_type(f: RawField) -> HandleType {
    match f {
        RawField::EncryptKeyring => HandleType::Keyring,
        RawField::DecryptKeyring => HandleType::Keyring,
        RawField::KeyStoreDdb => HandleType::DdbClient,
        RawField::KeyStoreKms => HandleType::KmsClient,
        RawField::HierKeyStore => HandleType::KeyStore,
        RawField::HierCache => HandleType::Cache,
    }
}

/// The `unsafe` expression that a read site goes through: `require_handle` for the five required handles,
/// one `as_ref` for each of the three optional handles.
pub open spec fn site_expr(s: ReadSite) -> UnsafeExpr {
    match s {
        ReadSite::Encrypt => UnsafeExpr::RequireHandleDeref,
        ReadSite::Decrypt => UnsafeExpr::RequireHandleDeref,
        ReadSite::EncryptStream => UnsafeExpr::RequireHandleDeref,
        ReadSite::DecryptStream => UnsafeExpr::RequireHandleDeref,
        ReadSite::HierKeyStore => UnsafeExpr::RequireHandleDeref,
        ReadSite::KmsClient => UnsafeExpr::KmsAsRef,
        ReadSite::DdbClient => UnsafeExpr::DdbAsRef,
        ReadSite::HierCache => UnsafeExpr::CacheAsRef,
    }
}

/// A required handle: null is an error (Validation). An optional handle: null means "not supplied" and the
/// core library's default is used (lib.rs :426 for the cache; the comment at :1638 for the two clients).
pub open spec fn site_required(s: ReadSite) -> bool {
    match s {
        ReadSite::KmsClient => false,
        ReadSite::DdbClient => false,
        ReadSite::HierCache => false,
        _ => true,
    }
}

pub open spec fn all_handle_types() -> Seq<HandleType> {
    seq![
        HandleType::Keyring,
        HandleType::KeyStore,
        HandleType::Cache,
        HandleType::KmsClient,
        HandleType::DdbClient,
        HandleType::HttpClient,
        HandleType::EncryptStream,
        HandleType::DecryptStream,
    ]
}

pub open spec fn handle_type_index(t: HandleType) -> int {
    match t {
        HandleType::Keyring => 0,
        HandleType::KeyStore => 1,
        HandleType::Cache => 2,
        HandleType::KmsClient => 3,
        HandleType::DdbClient => 4,
        HandleType::HttpClient => 5,
        HandleType::EncryptStream => 6,
        HandleType::DecryptStream => 7,
    }
}

pub open spec fn all_raw_fields() -> Seq<RawField> {
    seq![
        RawField::EncryptKeyring,
        RawField::DecryptKeyring,
        RawField::KeyStoreDdb,
        RawField::KeyStoreKms,
        RawField::HierKeyStore,
        RawField::HierCache,
    ]
}

pub open spec fn raw_field_index(f: RawField) -> int {
    match f {
        RawField::EncryptKeyring => 0,
        RawField::DecryptKeyring => 1,
        RawField::KeyStoreDdb => 2,
        RawField::KeyStoreKms => 3,
        RawField::HierKeyStore => 4,
        RawField::HierCache => 5,
    }
}

pub open spec fn all_read_sites() -> Seq<ReadSite> {
    seq![
        ReadSite::Encrypt,
        ReadSite::Decrypt,
        ReadSite::EncryptStream,
        ReadSite::DecryptStream,
        ReadSite::HierKeyStore,
        ReadSite::KmsClient,
        ReadSite::DdbClient,
        ReadSite::HierCache,
    ]
}

pub open spec fn read_site_index(s: ReadSite) -> int {
    match s {
        ReadSite::Encrypt => 0,
        ReadSite::Decrypt => 1,
        ReadSite::EncryptStream => 2,
        ReadSite::DecryptStream => 3,
        ReadSite::HierKeyStore => 4,
        ReadSite::KmsClient => 5,
        ReadSite::DdbClient => 6,
        ReadSite::HierCache => 7,
    }
}

pub open spec fn all_unsafe_exprs() -> Seq<UnsafeExpr> {
    seq![
        UnsafeExpr::RequireHandleDeref,
        UnsafeExpr::KmsAsRef,
        UnsafeExpr::DdbAsRef,
        UnsafeExpr::CacheAsRef,
    ]
}

pub open spec fn unsafe_expr_index(e: UnsafeExpr) -> int {
    match e {
        UnsafeExpr::RequireHandleDeref => 0,
        UnsafeExpr::KmsAsRef => 1,
        UnsafeExpr::DdbAsRef => 2,
        UnsafeExpr::CacheAsRef => 3,
    }
}

/// The numbers counted in the code (H_COUNTS): grep for `type X;` in the `extern "Rust"` block, for
/// `*const` fields in the FFI structs, for `input.<field>` reads of those fields, and `grep -w unsafe`.
pub open spec fn code_handle_types() -> int { 8 }
pub open spec fn code_raw_fields() -> int { 6 }
pub open spec fn code_read_sites() -> int { 8 }
pub open spec fn code_unsafe_exprs() -> int { 4 }

/// S1 (inventory): each list holds every variant exactly once, and has the length counted in the code.
/// `*_index` is the position of a variant in its list, so a variant missing from a list, or listed twice,
/// fails here.
pub proof fn theorem_inventory_lists_are_complete()
    ensures
        all_handle_types().len() == code_handle_types(),
        all_raw_fields().len() == code_raw_fields(),
        all_read_sites().len() == code_read_sites(),
        all_unsafe_exprs().len() == code_unsafe_exprs(),
        forall|t: HandleType|
            0 <= #[trigger] handle_type_index(t) < all_handle_types().len()
                && all_handle_types()[handle_type_index(t)] == t,
        forall|f: RawField|
            0 <= #[trigger] raw_field_index(f) < all_raw_fields().len()
                && all_raw_fields()[raw_field_index(f)] == f,
        forall|s: ReadSite|
            0 <= #[trigger] read_site_index(s) < all_read_sites().len()
                && all_read_sites()[read_site_index(s)] == s,
        forall|e: UnsafeExpr|
            0 <= #[trigger] unsafe_expr_index(e) < all_unsafe_exprs().len()
                && all_unsafe_exprs()[unsafe_expr_index(e)] == e,
{
}

/// A raw field is read at some site.
pub open spec fn field_is_read(f: RawField) -> bool {
    exists|s: ReadSite| #[trigger] site_field(s) == f
}

/// An `unsafe` expression is reached from some site.
pub open spec fn expr_is_reached(e: UnsafeExpr) -> bool {
    exists|s: ReadSite| #[trigger] site_expr(s) == e
}

/// S2 (inventory): every raw field is read at some site, every `unsafe` expression is reached from some
/// site, and the type behind each raw field is in the list of handle types.
pub proof fn theorem_inventory_sites_cover_fields_and_exprs()
    ensures
        forall|f: RawField| #[trigger] field_is_read(f),
        forall|e: UnsafeExpr| #[trigger] expr_is_reached(e),
        forall|f: RawField| all_handle_types().contains(#[trigger] field_type(f)),
{
    theorem_inventory_lists_are_complete();
    assert forall|f: RawField| #[trigger] field_is_read(f) by {
        match f {
            RawField::EncryptKeyring => { assert(site_field(ReadSite::Encrypt) == f); }
            RawField::DecryptKeyring => { assert(site_field(ReadSite::Decrypt) == f); }
            RawField::KeyStoreDdb => { assert(site_field(ReadSite::DdbClient) == f); }
            RawField::KeyStoreKms => { assert(site_field(ReadSite::KmsClient) == f); }
            RawField::HierKeyStore => { assert(site_field(ReadSite::HierKeyStore) == f); }
            RawField::HierCache => { assert(site_field(ReadSite::HierCache) == f); }
        }
    }
    assert forall|e: UnsafeExpr| #[trigger] expr_is_reached(e) by {
        match e {
            UnsafeExpr::RequireHandleDeref => { assert(site_expr(ReadSite::Encrypt) == e); }
            UnsafeExpr::KmsAsRef => { assert(site_expr(ReadSite::KmsClient) == e); }
            UnsafeExpr::DdbAsRef => { assert(site_expr(ReadSite::DdbClient) == e); }
            UnsafeExpr::CacheAsRef => { assert(site_expr(ReadSite::HierCache) == e); }
        }
    }
    assert forall|f: RawField| all_handle_types().contains(#[trigger] field_type(f)) by {
        let t = field_type(f);
        assert(all_handle_types()[handle_type_index(t)] == t);
    }
}

/// A raw field points to this handle type.
pub open spec fn type_has_raw_field(t: HandleType) -> bool {
    exists|f: RawField| #[trigger] field_type(f) == t
}

/// The handle types that reach Rust only as `&T` or `&mut T` bridge parameters (lib.rs :458, :497, :515-516,
/// :520-521), never behind a raw field.
pub open spec fn is_reference_only(t: HandleType) -> bool {
    match t {
        HandleType::HttpClient => true,
        HandleType::EncryptStream => true,
        HandleType::DecryptStream => true,
        _ => false,
    }
}

/// S3 (inventory): a handle type has a raw field exactly when it is not one of the three reference-only types.
/// So HttpClient, EncryptStream and DecryptStream are never behind a raw pointer (they appear as the `&T` and
/// `&mut T` rows Q1 of the site table), and the other five all are.
pub proof fn theorem_handle_types_without_raw_field()
    ensures
        forall|t: HandleType| #[trigger] type_has_raw_field(t) <==> !is_reference_only(t),
{
    assert forall|t: HandleType| #[trigger] type_has_raw_field(t) <==> !is_reference_only(t) by {
        match t {
            HandleType::Keyring => { assert(field_type(RawField::EncryptKeyring) == t); }
            HandleType::KeyStore => { assert(field_type(RawField::HierKeyStore) == t); }
            HandleType::Cache => { assert(field_type(RawField::HierCache) == t); }
            HandleType::KmsClient => { assert(field_type(RawField::KeyStoreKms) == t); }
            HandleType::DdbClient => { assert(field_type(RawField::KeyStoreDdb) == t); }
            _ => {
                assert(!type_has_raw_field(t)) by {
                    assert forall|f: RawField| field_type(f) != t by {
                        match f {
                            RawField::EncryptKeyring => {}
                            RawField::DecryptKeyring => {}
                            RawField::KeyStoreDdb => {}
                            RawField::KeyStoreKms => {}
                            RawField::HierKeyStore => {}
                            RawField::HierCache => {}
                        }
                    }
                }
            }
        }
    }
}

// =============================================================================
// SECTION 2: THE POINTER AND DEREFERENCE PRIMITIVES (null check, `&*ptr`, `as_ref`)
// =============================================================================

/// One dereference: which read site did it, and at which address.
pub struct Deref {
    pub site: ReadSite,
    pub addr: usize,
}

/// The model's memory. `log` records every dereference, in order (ghost). `valid` is the set of addresses the
/// C++ caller keeps valid for the call (A_VALID, a caller obligation): the model never proves membership in
/// it, every entry point asks for it as a `requires`.
pub struct Mem {
    pub log: Ghost<Seq<Deref>>,
    pub valid: Ghost<Set<usize>>,
}

impl Mem {
    /// Every logged dereference is at a non-null address.
    pub open spec fn wf(self) -> bool {
        forall|i: int| 0 <= i < self.log@.len() ==> (#[trigger] self.log@[i]).addr != NULL
    }

    /// Every logged dereference is at an address in `valid`, the set the C++ caller promised (A_VALID).
    /// This is the promise passed through, not a fact the model establishes.
    pub open spec fn all_valid(self) -> bool {
        forall|i: int| 0 <= i < self.log@.len() ==> self.valid@.contains((#[trigger] self.log@[i]).addr)
    }
}

/// The result of a dereference: a borrowed handle. In this file only `unsafe_deref` builds one (by reading;
/// Verus does not enforce it).
pub struct Borrowed {
    pub addr: usize,
}

/// `ptr.is_null()` (lib.rs :766).
pub fn ptr_is_null(p: usize) -> (b: bool)
    ensures
        b == (p == NULL),
{
    p == NULL
}

/// `unsafe { &*ptr }` (lib.rs :774) and the dereference inside `unsafe { ptr.as_ref() }` (:1640, :1641, :1732).
/// Its `requires` is the safety contract of a raw-pointer dereference, split in two:
///   `p != NULL`                 PROVED at every call by Verus (null domination).
///   `old(mem).valid@.contains(p)`  a CALLER OBLIGATION (A_VALID): the C++ side keeps the pointee alive and
///                               of the right type. Verus does not prove it; each caller above passes it on as
///                               its own `requires`.
pub fn unsafe_deref(mem: &mut Mem, site: ReadSite, p: usize) -> (r: Borrowed)
    requires
        p != NULL,
        old(mem).valid@.contains(p),
    ensures
        r.addr == p,
        final(mem).log@ == old(mem).log@.push(Deref { site, addr: p }),
        final(mem).valid@ == old(mem).valid@,
{
    mem.log = Ghost(mem.log@.push(Deref { site, addr: p }));
    Borrowed { addr: p }
}

/// `unsafe { ptr.as_ref() }` on a `*const T`: None for null, Some(&*ptr) otherwise (std, H_STD_AS_REF).
/// The null check is inside std, so the model writes it here as a plain `if`.
pub fn ptr_as_ref(mem: &mut Mem, site: ReadSite, p: usize) -> (r: Option<Borrowed>)
    requires
        p != NULL ==> old(mem).valid@.contains(p),
    ensures
        final(mem).valid@ == old(mem).valid@,
        p == NULL ==> r is None && final(mem).log@ == old(mem).log@,
        p != NULL ==> r == Some(Borrowed { addr: p })
            && final(mem).log@ == old(mem).log@.push(Deref { site, addr: p }),
{
    if p == NULL {
        None
    } else {
        Some(unsafe_deref(mem, site, p))
    }
}

/// The error `require_handle` returns for a null handle (`ShimErrorKind::Validation`, lib.rs :767-771).
pub enum ShimErr {
    Validation,
}

/// `require_handle` (lib.rs :761-775): null check, then `unsafe { &*ptr }`.
pub fn require_handle(mem: &mut Mem, site: ReadSite, p: usize) -> (r: Result<Borrowed, ShimErr>)
    requires
        p != NULL ==> old(mem).valid@.contains(p),
    ensures
        final(mem).valid@ == old(mem).valid@,
        p == NULL ==> r is Err && final(mem).log@ == old(mem).log@,
        p != NULL ==> r == Ok::<Borrowed, ShimErr>(Borrowed { addr: p })
            && final(mem).log@ == old(mem).log@.push(Deref { site, addr: p }),
{
    if ptr_is_null(p) {
        return Err(ShimErr::Validation);
    }
    Ok(unsafe_deref(mem, site, p))
}

/// What reading one raw field produced.
pub enum Read {
    /// A required handle was null: Validation error, no dereference.
    Rejected,
    /// An optional handle was null: "not supplied", no dereference.
    Absent,
    /// A non-null handle was dereferenced and borrowed.
    Borrowed(usize),
}

/// S4 (the site table, for all eight read sites at once): reading the raw field of ANY read site goes through
/// the null check. A null pointer is rejected (required handle) or absent (optional handle) with no
/// dereference; a non-null pointer is dereferenced exactly once, at that address, with that site's tag.
pub fn read_site(mem: &mut Mem, site: ReadSite, p: usize) -> (r: Read)
    requires
        p != NULL ==> old(mem).valid@.contains(p),
    ensures
        final(mem).valid@ == old(mem).valid@,
        p == NULL ==> final(mem).log@ == old(mem).log@
            && r == (if site_required(site) { Read::Rejected } else { Read::Absent }),
        p != NULL ==> final(mem).log@ == old(mem).log@.push(Deref { site, addr: p })
            && r == Read::Borrowed(p),
{
    match site {
        ReadSite::Encrypt | ReadSite::Decrypt | ReadSite::EncryptStream | ReadSite::DecryptStream
        | ReadSite::HierKeyStore => {
            match require_handle(mem, site, p) {
                Ok(b) => Read::Borrowed(b.addr),
                Err(_) => Read::Rejected,
            }
        },
        ReadSite::KmsClient | ReadSite::DdbClient | ReadSite::HierCache => {
            match ptr_as_ref(mem, site, p) {
                Some(b) => Read::Borrowed(b.addr),
                None => Read::Absent,
            }
        },
    }
}

// =============================================================================
// SECTION 3: THE SIX HANDLE-READING FUNCTIONS (`create_hierarchical_keyring` has a required key store and an optional cache)
// =============================================================================

/// The result of `encrypt`, `decrypt`, `create_encrypt_stream` or `create_decrypt_stream` as far as the handle
/// goes. `later_ok` in each function stands for the calls the model does not run (the settings or client
/// built from the input, the core ESDK call, and `?` on their errors); it is an unconstrained input.
pub enum KeyringOp {
    /// Null keyring: Validation error, whatever `later_ok` says (the later steps are not part of the result).
    Rejected,
    /// The keyring was borrowed and a later step failed.
    LaterFailed,
    /// The keyring was borrowed and the function went on to use it.
    Proceeded(usize),
}

/// S10 (one of six function models; the others follow): a null keyring gives the Validation error and no
/// dereference, whatever `later_ok` says (that the core ESDK call is not reached is code reading, H_MODEL_MATCH:
/// the `?` at :1345 returns first); a non-null keyring is dereferenced once, at that address, before any later step. `encrypt` is lib.rs :1341; the check is :1345, then `encrypt_settings(input)?` at :1347.
pub fn encrypt_model(mem: &mut Mem, keyring: usize, later_ok: bool) -> (r: KeyringOp)
    requires
        keyring != NULL ==> old(mem).valid@.contains(keyring),
    ensures
        final(mem).valid@ == old(mem).valid@,
        keyring == NULL ==> r == KeyringOp::Rejected && final(mem).log@ == old(mem).log@,
        keyring != NULL ==> final(mem).log@
            == old(mem).log@.push(Deref { site: ReadSite::Encrypt, addr: keyring })
            && r == (if later_ok { KeyringOp::Proceeded(keyring) } else { KeyringOp::LaterFailed }),
{
    let b = match require_handle(mem, ReadSite::Encrypt, keyring) {
        Ok(b) => b,
        Err(_) => {
            return KeyringOp::Rejected;
        },
    };
    if later_ok {
        KeyringOp::Proceeded(b.addr)
    } else {
        KeyringOp::LaterFailed
    }
}

/// S10: `decrypt` (lib.rs :1385; check at :1389, then `decrypt_client(input)?` at :1391).
pub fn decrypt_model(mem: &mut Mem, keyring: usize, later_ok: bool) -> (r: KeyringOp)
    requires
        keyring != NULL ==> old(mem).valid@.contains(keyring),
    ensures
        final(mem).valid@ == old(mem).valid@,
        keyring == NULL ==> r == KeyringOp::Rejected && final(mem).log@ == old(mem).log@,
        keyring != NULL ==> final(mem).log@
            == old(mem).log@.push(Deref { site: ReadSite::Decrypt, addr: keyring })
            && r == (if later_ok { KeyringOp::Proceeded(keyring) } else { KeyringOp::LaterFailed }),
{
    let b = match require_handle(mem, ReadSite::Decrypt, keyring) {
        Ok(b) => b,
        Err(_) => {
            return KeyringOp::Rejected;
        },
    };
    if later_ok {
        KeyringOp::Proceeded(b.addr)
    } else {
        KeyringOp::LaterFailed
    }
}

/// S10: `create_encrypt_stream` (lib.rs :2012; check at :2013, then `encrypt_settings(input)?` at :2014).
pub fn create_encrypt_stream_model(mem: &mut Mem, keyring: usize, later_ok: bool) -> (r: KeyringOp)
    requires
        keyring != NULL ==> old(mem).valid@.contains(keyring),
    ensures
        final(mem).valid@ == old(mem).valid@,
        keyring == NULL ==> r == KeyringOp::Rejected && final(mem).log@ == old(mem).log@,
        keyring != NULL ==> final(mem).log@
            == old(mem).log@.push(Deref { site: ReadSite::EncryptStream, addr: keyring })
            && r == (if later_ok { KeyringOp::Proceeded(keyring) } else { KeyringOp::LaterFailed }),
{
    let b = match require_handle(mem, ReadSite::EncryptStream, keyring) {
        Ok(b) => b,
        Err(_) => {
            return KeyringOp::Rejected;
        },
    };
    if later_ok {
        KeyringOp::Proceeded(b.addr)
    } else {
        KeyringOp::LaterFailed
    }
}

/// S10: `create_decrypt_stream` (lib.rs :2055; check at :2056, then `decrypt_client(input)?` at :2057 and the
/// signed-streaming conversion with `?` at :2064-2068).
pub fn create_decrypt_stream_model(mem: &mut Mem, keyring: usize, later_ok: bool) -> (r: KeyringOp)
    requires
        keyring != NULL ==> old(mem).valid@.contains(keyring),
    ensures
        final(mem).valid@ == old(mem).valid@,
        keyring == NULL ==> r == KeyringOp::Rejected && final(mem).log@ == old(mem).log@,
        keyring != NULL ==> final(mem).log@
            == old(mem).log@.push(Deref { site: ReadSite::DecryptStream, addr: keyring })
            && r == (if later_ok { KeyringOp::Proceeded(keyring) } else { KeyringOp::LaterFailed }),
{
    let b = match require_handle(mem, ReadSite::DecryptStream, keyring) {
        Ok(b) => b,
        Err(_) => {
            return KeyringOp::Rejected;
        },
    };
    if later_ok {
        KeyringOp::Proceeded(b.addr)
    } else {
        KeyringOp::LaterFailed
    }
}

/// The log after a read that happens only when the pointer is non-null.
pub open spec fn push_if_nonnull(log: Seq<Deref>, site: ReadSite, p: usize) -> Seq<Deref> {
    if p == NULL {
        log
    } else {
        log.push(Deref { site, addr: p })
    }
}

/// An optional handle as the code sees it after `as_ref`: None for null, Some(address) otherwise.
pub open spec fn opt_handle(p: usize) -> Option<usize> {
    if p == NULL {
        None
    } else {
        Some(p)
    }
}

/// The result of `create_hierarchical_keyring`.
pub enum HierOp {
    /// Null key store: Validation error. The cache field is not read either.
    Rejected,
    /// The key store (and the cache, if supplied) was borrowed and a later step failed.
    LaterFailed,
    /// The key store was borrowed; `cache` is None when the cache handle was null (core default).
    Built { key_store: usize, cache: Option<usize> },
}

/// S10: `create_hierarchical_keyring` (lib.rs :1715): `require_handle` on `key_store` (:1723), then
/// `unsafe { input.cache.as_ref() }` (:1732), then `from_ffi_duration(..)?` (:1739), then `block_on(builder.build())` (:1761).
/// `ttl_ok` and `build_ok` stand for those two last steps.
pub fn create_hierarchical_model(
    mem: &mut Mem,
    key_store: usize,
    cache: usize,
    ttl_ok: bool,
    build_ok: bool,
) -> (r: HierOp)
    requires
        key_store != NULL ==> old(mem).valid@.contains(key_store),
        cache != NULL ==> old(mem).valid@.contains(cache),
    ensures
        final(mem).valid@ == old(mem).valid@,
        key_store == NULL ==> r == HierOp::Rejected && final(mem).log@ == old(mem).log@,
        key_store != NULL ==> final(mem).log@ == push_if_nonnull(
            old(mem).log@.push(Deref { site: ReadSite::HierKeyStore, addr: key_store }),
            ReadSite::HierCache,
            cache,
        ) && r == (if ttl_ok && build_ok {
            HierOp::Built { key_store, cache: opt_handle(cache) }
        } else {
            HierOp::LaterFailed
        }),
{
    let ks = match require_handle(mem, ReadSite::HierKeyStore, key_store) {
        Ok(b) => b,
        Err(_) => {
            return HierOp::Rejected;
        },
    };
    let c = ptr_as_ref(mem, ReadSite::HierCache, cache);
    if !ttl_ok {
        return HierOp::LaterFailed;
    }
    if !build_ok {
        return HierOp::LaterFailed;
    }
    let cache_addr = match c {
        Some(b) => Some(b.addr),
        None => None,
    };
    HierOp::Built { key_store: ks.addr, cache: cache_addr }
}

/// The result of `create_keystore`.
pub enum KsOp {
    /// `make_kms_config(..)?` failed (lib.rs :1622-1625) before either client handle was read.
    ConfigFailed,
    /// Both client handles were read and the core builder failed (lib.rs :1643).
    BuildFailed,
    /// Both client handles were read; each is None when its handle was null (core default client).
    Built { kms: Option<usize>, ddb: Option<usize> },
}

/// S10: `create_keystore` (lib.rs :1612-1645): `make_kms_config(..)?` in the builder chain (:1622), then the two
/// `unsafe { .. .as_ref() }` expressions in order (:1640 KMS, :1641 DynamoDB), then `block_on(builder.build())`.
/// `config_ok` and `build_ok` stand for the first and last of those.
pub fn create_keystore_model(
    mem: &mut Mem,
    kms: usize,
    ddb: usize,
    config_ok: bool,
    build_ok: bool,
) -> (r: KsOp)
    requires
        kms != NULL ==> old(mem).valid@.contains(kms),
        ddb != NULL ==> old(mem).valid@.contains(ddb),
    ensures
        final(mem).valid@ == old(mem).valid@,
        !config_ok ==> r == KsOp::ConfigFailed && final(mem).log@ == old(mem).log@,
        config_ok ==> final(mem).log@ == push_if_nonnull(
            push_if_nonnull(old(mem).log@, ReadSite::KmsClient, kms),
            ReadSite::DdbClient,
            ddb,
        ) && r == (if build_ok {
            KsOp::Built { kms: opt_handle(kms), ddb: opt_handle(ddb) }
        } else {
            KsOp::BuildFailed
        }),
{
    if !config_ok {
        return KsOp::ConfigFailed;
    }
    let k = ptr_as_ref(mem, ReadSite::KmsClient, kms);
    let d = ptr_as_ref(mem, ReadSite::DdbClient, ddb);
    if !build_ok {
        return KsOp::BuildFailed;
    }
    let ka = match k {
        Some(b) => Some(b.addr),
        None => None,
    };
    let da = match d {
        Some(b) => Some(b.addr),
        None => None,
    };
    KsOp::Built { kms: ka, ddb: da }
}

// =============================================================================
// SECTION 4: THE RUST HALF OF `Keyring::adopt` (`into_keyring_handle`) AND THE C++ HALF AS OBLIGATIONS
// =============================================================================

/// The model's view of the `Box<Keyring>` allocations that `into_keyring_handle` creates.
///   `allocated`  addresses of live allocations.
///   `raw`        those held only as a raw pointer in C++ hands, not yet adopted.
///   `boxes`      how many C++ `rust::Box` values own each address.
/// A live allocation has exactly one owner: the raw pointer or one C++ Box.
pub struct Heap {
    pub allocated: Set<usize>,
    pub raw: Set<usize>,
    pub boxes: Map<usize, nat>,
}

impl Heap {
    pub open spec fn box_count(self, a: usize) -> nat {
        if self.boxes.dom().contains(a) {
            self.boxes[a]
        } else {
            0
        }
    }

    pub open spec fn owners(self, a: usize) -> nat {
        (if self.raw.contains(a) { 1nat } else { 0nat }) + self.box_count(a)
    }

    /// The invariant of the handle discipline: no live allocation is at address 0; a live allocation has
    /// exactly one owner; an address with no live allocation has none.
    pub open spec fn inv(self) -> bool {
        &&& forall|a: usize| self.allocated.contains(a) ==> a != NULL
        &&& forall|a: usize| self.allocated.contains(a) ==> #[trigger] self.owners(a) == 1
        &&& forall|a: usize| !self.allocated.contains(a) ==> #[trigger] self.owners(a) == 0
    }
}

/// C++ `Keyring::adopt` (EncryptionSDK.cpp :556-562): `rust::Box::from_raw(static_cast<..>(raw_handle))`.
/// There is no null, type or ownership check (H_ADOPT_NO_CHECK, code reading). This step is what the line does
/// to the model when it is reached, whatever `raw` is.
pub open spec fn adopt_step(h: Heap, raw: usize) -> Heap {
    Heap { allocated: h.allocated, raw: h.raw.remove(raw), boxes: h.boxes.insert(raw, h.box_count(raw) + 1) }
}

/// The C++ `rust::Box` destructor (cxx drop glue, lib.rs :449-450): the allocation is freed.
pub open spec fn release_step(h: Heap, a: usize) -> Heap {
    Heap { allocated: h.allocated.remove(a), raw: h.raw, boxes: h.boxes.remove(a) }
}

/// CO1 (CALLER OBLIGATION, not proved): `raw_handle` is a value that `into_keyring_handle` returned
/// (header EncryptionSDK.h :677 and :679, "any other pointer is undefined behavior"; spec shim.md :203).
pub open spec fn co1_came_from_into_keyring_handle(h: Heap, raw: usize) -> bool {
    h.allocated.contains(raw)
}

/// CO2 (CALLER OBLIGATION, not proved): each handle is passed to at most one `adopt` call
/// (EncryptionSDK.h :678; spec shim.md :203-204).
pub open spec fn co2_adopted_at_most_once(h: Heap, raw: usize) -> bool {
    h.box_count(raw) == 0
}

/// CO3 to CO6 are NOT modeled (the model has one allocation type and no memory contents):
///   CO3  the pointer is a `Keyring` of the Rust type (no type confusion): EncryptionSDK.h :679 ("any other
///        pointer is undefined behavior"), the `static_cast` at EncryptionSDK.cpp :561.
///   CO4  everything the keyring depends on is owned by the Rust keyring; no raw pointers to C++ objects
///        (EncryptionSDK.h :680-681).
///   CO5  after the call the caller does not use `raw_handle` again: ownership moved (EncryptionSDK.h :679).
///   CO6  the custom keyring keeps its own dependencies alive and handles its own thread safety
///        (EncryptionSDK.h :660-663).
/// They are listed in the header, in the block "CALLER OBLIGATIONS".

/// S11 (the Rust half of adopt): `into_keyring_handle` (lib.rs :2130-2137): `Box::into_raw(Box::new(Keyring { .. }))`
/// then `.cast()`. `a` is the address `Box::new` returned (it is an input, not computed: A_BOX_NEW).
/// A_BOX_NEW (ASSUMED) is the two non-heap `requires` below: `Box::new` of a non-zero-sized value returns a
/// non-null address that no live allocation holds. `Box::into_raw` keeps the address (std) and `.cast()` keeps
/// it (std, H_CAST). The proved part is what follows from those: the returned handle is non-null and distinct
/// from every live handle, the only change to the heap is one new raw-owned allocation, and the invariant holds.
pub struct Alloc {
    pub heap: Ghost<Heap>,
}

pub fn into_keyring_handle_model(st: &mut Alloc, a: usize) -> (h: usize)
    requires
        old(st).heap@.inv(),
        a != NULL,
        !old(st).heap@.allocated.contains(a),
    ensures
        h == a,
        h != NULL,
        forall|k: usize| old(st).heap@.allocated.contains(k) ==> k != h,
        final(st).heap@.allocated == old(st).heap@.allocated.insert(a),
        final(st).heap@.raw == old(st).heap@.raw.insert(a),
        final(st).heap@.boxes == old(st).heap@.boxes,
        final(st).heap@.raw.contains(a),
        final(st).heap@.box_count(a) == 0,
        final(st).heap@.inv(),
{
    let ghost old_heap = st.heap@;
    let ghost new_heap = Heap {
        allocated: old_heap.allocated.insert(a),
        raw: old_heap.raw.insert(a),
        boxes: old_heap.boxes,
    };
    proof {
        assert(old_heap.owners(a) == 0);
        assert(!old_heap.raw.contains(a));
        assert(old_heap.box_count(a) == 0);
        assert forall|k: usize| new_heap.allocated.contains(k) implies k != NULL by {
            if k == a {
            } else {
                assert(old_heap.allocated.contains(k));
            }
        }
        assert forall|k: usize| new_heap.allocated.contains(k) implies #[trigger] new_heap.owners(k) == 1 by {
            if k == a {
                assert(new_heap.raw.contains(a));
                assert(new_heap.box_count(a) == 0);
            } else {
                assert(old_heap.allocated.contains(k));
                assert(new_heap.owners(k) == old_heap.owners(k));
            }
        }
        assert forall|k: usize| !new_heap.allocated.contains(k) implies #[trigger] new_heap.owners(k) == 0 by {
            assert(k != a);
            assert(!old_heap.allocated.contains(k));
            assert(new_heap.owners(k) == old_heap.owners(k));
        }
    }
    st.heap = Ghost(new_heap);
    a
}

/// S5: a caller that meets CO1 passes a non-null pointer. The Rust half keeps every live allocation at a
/// non-null address (`inv`), so "came from `into_keyring_handle`" implies "is not null".
pub proof fn lemma_co1_implies_nonnull(h: Heap, raw: usize)
    requires
        h.inv(),
        co1_came_from_into_keyring_handle(h, raw),
    ensures
        raw != NULL,
{
}

/// S6: if the caller meets CO1 and CO2, `adopt_step` leaves the Rust half's invariant true, the allocation has
/// exactly one C++ Box owner and is no longer raw-owned. This is conditional on CO1 and CO2, which are
/// assumed here, not proved: the C++ code does not check them. This is a statement about the file's model of
/// the C++ `adopt`, not about the C++ code.
pub proof fn lemma_adopt_under_obligations_keeps_inv(h: Heap, raw: usize)
    requires
        h.inv(),
        co1_came_from_into_keyring_handle(h, raw),
        co2_adopted_at_most_once(h, raw),
    ensures
        adopt_step(h, raw).inv(),
        adopt_step(h, raw).box_count(raw) == 1,
        !adopt_step(h, raw).raw.contains(raw),
        adopt_step(h, raw).allocated == h.allocated,
{
    let h2 = adopt_step(h, raw);
    assert(h.owners(raw) == 1);
    assert(h.raw.contains(raw));
    assert(h2.box_count(raw) == 1);
    assert forall|k: usize| h2.allocated.contains(k) implies k != NULL by {
        assert(h.allocated.contains(k));
    }
    assert forall|k: usize| h2.allocated.contains(k) implies #[trigger] h2.owners(k) == 1 by {
        assert(h.allocated.contains(k));
        if k == raw {
            assert(!h2.raw.contains(raw));
        } else {
            assert(h2.owners(k) == h.owners(k));
        }
    }
    assert forall|k: usize| !h2.allocated.contains(k) implies #[trigger] h2.owners(k) == 0 by {
        assert(!h.allocated.contains(k));
        assert(k != raw);
        assert(h2.owners(k) == h.owners(k));
    }
}

/// S7: the C++ Box destructor, for an allocation owned by exactly one Box, keeps the invariant. This is a
/// statement about the file's model of the destructor. It matches the shipped code only if the `cxx` drop glue
/// frees the `Box::into_raw` allocation exactly once (A_CXX, not examined).
pub proof fn lemma_release_keeps_inv(h: Heap, a: usize)
    requires
        h.inv(),
        h.allocated.contains(a),
        h.box_count(a) == 1,
    ensures
        release_step(h, a).inv(),
        !release_step(h, a).allocated.contains(a),
{
    let h2 = release_step(h, a);
    assert(!h2.allocated.contains(a));
    assert(!h2.raw.contains(a)) by {
        assert(h.owners(a) == 1);
    }
    assert forall|k: usize| h2.allocated.contains(k) implies k != NULL by {
        assert(h.allocated.contains(k));
    }
    assert forall|k: usize| h2.allocated.contains(k) implies #[trigger] h2.owners(k) == 1 by {
        assert(h.allocated.contains(k));
        assert(k != a);
        assert(h2.owners(k) == h.owners(k));
    }
    assert forall|k: usize| !h2.allocated.contains(k) implies #[trigger] h2.owners(k) == 0 by {
        if k == a {
            assert(!h2.raw.contains(a));
            assert(h2.box_count(a) == 0);
        } else {
            assert(!h.allocated.contains(k));
            assert(h2.owners(k) == h.owners(k));
        }
    }
}

/// W1 (what the obligations are for): without CO2, a second `adopt` of the same handle gives the allocation two
/// C++ Box owners. The invariant is false. This is the model of the double free the header warns about; it is
/// a statement about the model of an unchecked `from_raw`, not about what the C++ code does at run time.
pub proof fn witness_double_adopt_breaks_inv(h: Heap, raw: usize)
    requires
        h.inv(),
        co1_came_from_into_keyring_handle(h, raw),
        co2_adopted_at_most_once(h, raw),
    ensures
        adopt_step(adopt_step(h, raw), raw).owners(raw) == 2,
        !adopt_step(adopt_step(h, raw), raw).inv(),
{
    lemma_adopt_under_obligations_keeps_inv(h, raw);
    let h1 = adopt_step(h, raw);
    let h2 = adopt_step(h1, raw);
    assert(h1.box_count(raw) == 1);
    assert(h2.box_count(raw) == 2);
    assert(!h2.raw.contains(raw));
    assert(h2.allocated.contains(raw));
    assert(h2.owners(raw) == 2);
}

/// W2 (what the obligations are for): without CO1, adopting an address that no `into_keyring_handle` returned
/// (a forged pointer, or null) makes a Box for memory that is not a live allocation: the invariant is false.
pub proof fn witness_forged_adopt_breaks_inv(h: Heap, raw: usize)
    requires
        h.inv(),
        !co1_came_from_into_keyring_handle(h, raw),
    ensures
        adopt_step(h, raw).box_count(raw) == 1,
        !adopt_step(h, raw).inv(),
{
    let h2 = adopt_step(h, raw);
    assert(h.owners(raw) == 0);
    assert(h.box_count(raw) == 0);
    assert(h2.box_count(raw) == 1);
    assert(!h2.allocated.contains(raw));
    assert(h2.owners(raw) == 1);
}

/// S8 (composition): a keyring made by the Rust half, adopted under CO1 and CO2, and then passed to `encrypt` is
/// not rejected by the null check; it is dereferenced once and `encrypt` goes on to use it (when the later
/// steps succeed). `old(mem).valid@.contains(a)` is A_BOX_VALID: the pointee of a live C++ Box is valid while
/// the call runs (assumed, a caller obligation). The model passes the address that `adopt_step` boxed straight to
/// `encrypt_model` as the keyring field. In the shipped code that needs H_CPP_FORWARDS (`&*keyring.impl_->handle`,
/// EncryptionSDK.cpp :613, returns the address given to `from_raw`, :561) and `cxx`'s Box deref keeping the
/// address (A_CXX, not examined).
pub fn composition_adopted_keyring_passes_the_null_check(
    st: &mut Alloc,
    mem: &mut Mem,
    a: usize,
    later_ok: bool,
) -> (r: KeyringOp)
    requires
        old(st).heap@.inv(),
        a != NULL,
        !old(st).heap@.allocated.contains(a),
        old(mem).valid@.contains(a),
    ensures
        final(st).heap@.inv(),
        final(st).heap@.box_count(a) == 1,
        final(mem).log@ == old(mem).log@.push(Deref { site: ReadSite::Encrypt, addr: a }),
        r == (if later_ok { KeyringOp::Proceeded(a) } else { KeyringOp::LaterFailed }),
{
    let h = into_keyring_handle_model(st, a);
    proof {
        lemma_adopt_under_obligations_keeps_inv(st.heap@, h);
    }
    st.heap = Ghost(adopt_step(st.heap@, h));
    encrypt_model(mem, h, later_ok)
}

/// W3: a null `raw_handle` passed to the C++ `adopt` (a CO1 violation) leaves a Box holding null. If the C++
/// wrapper then forwards that value as the `keyring` pointer (code reading, H_CPP_FORWARDS; the C++ dereference
/// of an empty Box is itself undefined behavior and is not modeled), the Rust null check rejects it and the model
/// result is `Rejected` with no dereference. This is the Rust null check doing its job on that input. It does not discharge CO1.
pub fn witness_null_keyring_is_rejected(mem: &mut Mem) -> (r: KeyringOp)
    requires
        old(mem).log@.len() == 0,
    ensures
        r == KeyringOp::Rejected,
        final(mem).log@.len() == 0,
{
    encrypt_model(mem, NULL, true)
}

// =============================================================================
// SECTION 5: A WHOLE SESSION, AND CONCRETE RUNS (the theorems are not vacuous)
// =============================================================================

/// S9: one call of each of the six handle-reading functions, in the order of this theorem, on arbitrary inputs
/// that meet A_VALID, leaves every logged dereference at a non-null address, and `valid` unchanged. Repeated
/// calls and other orders are not covered by this theorem. The log is also ordered and tagged, so
/// the per-function `ensures` above are what it is built from.
pub fn theorem_session_every_deref_nonnull(
    mem: &mut Mem,
    k1: usize,
    k2: usize,
    k3: usize,
    k4: usize,
    ks: usize,
    cache: usize,
    kms: usize,
    ddb: usize,
    flags: [bool; 6],
)
    requires
        old(mem).wf(),
        old(mem).all_valid(),
        k1 != NULL ==> old(mem).valid@.contains(k1),
        k2 != NULL ==> old(mem).valid@.contains(k2),
        k3 != NULL ==> old(mem).valid@.contains(k3),
        k4 != NULL ==> old(mem).valid@.contains(k4),
        ks != NULL ==> old(mem).valid@.contains(ks),
        cache != NULL ==> old(mem).valid@.contains(cache),
        kms != NULL ==> old(mem).valid@.contains(kms),
        ddb != NULL ==> old(mem).valid@.contains(ddb),
    ensures
        final(mem).wf(),
        final(mem).all_valid(),
        final(mem).valid@ == old(mem).valid@,
{
    let _a = encrypt_model(mem, k1, flags[0]);
    let _b = decrypt_model(mem, k2, flags[1]);
    let _c = create_encrypt_stream_model(mem, k3, flags[2]);
    let _d = create_decrypt_stream_model(mem, k4, flags[3]);
    let _e = create_hierarchical_model(mem, ks, cache, flags[4], flags[5]);
    let _f = create_keystore_model(mem, kms, ddb, flags[4], flags[5]);
}

/// W4: concrete runs. A null and a non-null pointer at every one of the eight read sites give different
/// results, so the `ensures` of `read_site` is not vacuous. The valid set is {4096}.
pub fn witness_each_site_null_and_nonnull(site: ReadSite) -> (out: (Read, Read))
    ensures
        out.0 == (if site_required(site) { Read::Rejected } else { Read::Absent }),
        out.1 == Read::Borrowed(4096usize),
{
    let mut mem = Mem { log: Ghost(Seq::empty()), valid: Ghost(Set::empty().insert(4096usize)) };
    let r0 = read_site(&mut mem, site, 0usize);
    proof {
        assert(mem.log@.len() == 0);
    }
    let r1 = read_site(&mut mem, site, 4096usize);
    proof {
        assert(mem.log@.len() == 1);
        assert(mem.log@[0] == Deref { site, addr: 4096usize });
    }
    (r0, r1)
}

/// W5: a concrete hierarchical keyring with a null cache (core default) and one with a cache.
pub fn witness_hierarchical_null_and_present_cache()
{
    let mut mem = Mem {
        log: Ghost(Seq::empty()),
        valid: Ghost(Set::empty().insert(4096usize).insert(8192usize)),
    };
    let r0 = create_hierarchical_model(&mut mem, 4096usize, 0usize, true, true);
    proof {
        assert(r0 == HierOp::Built { key_store: 4096usize, cache: None::<usize> });
        assert(mem.log@.len() == 1);
    }
    let r1 = create_hierarchical_model(&mut mem, 4096usize, 8192usize, true, true);
    proof {
        assert(r1 == HierOp::Built { key_store: 4096usize, cache: Some(8192usize) });
        assert(mem.log@.len() == 3);
    }
    let r2 = create_hierarchical_model(&mut mem, 0usize, 8192usize, true, true);
    proof {
        assert(r2 == HierOp::Rejected);
        assert(mem.log@.len() == 3);
    }
}

/// W6: a concrete key store whose configuration fails reads neither client handle.
pub fn witness_keystore_config_failure_reads_nothing()
{
    let mut mem = Mem { log: Ghost(Seq::empty()), valid: Ghost(Set::empty().insert(4096usize)) };
    let r = create_keystore_model(&mut mem, 4096usize, 4096usize, false, true);
    proof {
        assert(r == KsOp::ConfigFailed);
        assert(mem.log@.len() == 0);
    }
}

} // verus!
fn main() {}
