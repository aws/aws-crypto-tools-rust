// =============================================================================
// VR-2026-T14 (TM-MPL-010; BUG-09, fixed): the three gates around the hierarchical keyring's
//   cache read: `cache_entry_within_limits`, `as_branch_key_materials`, `generate_partition_id`
//
// Run:  ~/verus/verus verus-proofs/t14_hierarchical_cache_gates.rs
// This file is NOT part of any cargo build (it lives outside mpl/, prim/, esdk/).
//
// =============================================================================
// 0. WHAT THIS FILE IS (read this first)
// =============================================================================
// THIS IS A MODEL-LEVEL PROOF, NOT A PROOF OF THE SHIPPED CODE.
// It proves facts about a hand-written, re-typed model. `SystemTime` and `Duration` are
// integers, the cache is a `Map` from identifier bytes to an entry, and each of the three
// functions is a spec function. The model functions take the clock reading as a parameter; the
// shipped gate reads `SystemTime::now()` itself (A_ONE_READING, section 4). The shipped code is
// native Rust, is not inside `verus!`, and is not compiled by Verus. Nothing here detects a later
// edit to mpl/. The link between model and code is the correspondence table in section 2,
// reviewed by a human.
//
// STATUS: PARTLY PROVED, relative to the model and to the hypotheses of section 4.
//   `verification results:: 48 verified, 1 errors`
// The one error is on purpose. Verus REJECTS the obligation
//     lemma_future_creation_rejected_EXPECTED_FAIL        (R4d, finding F1)
// F1 is told once, in section 5. The obligation is not weakened, not assumed and not commented out.
// Everything else verifies. No other obligation is left failing, and none was invented.
//
// MODEL BOUNDARY (decided here)
//   In : the TTL gate (:989-995); the kind gate (:1000-1008); the match around both at the two call
//        sites (:684-702 encrypt, :927-945 decrypt), as a three-outcome function `lookup`; the entry
//        the keyring puts (:698-702, :941-945); the default partition id (:626-639) with the `uuid`
//        bit rewrite it relies on; a shared cache as a map from identifier to the last entry put;
//        the T13 identifier preimage, only as far as its first byte (the resource id).
//   Out: the key store call, the key wrap and unwrap, and the storm-tracking cache.
//        LRU eviction and the cache-level expiry. A cache can only turn a hit into a miss, which
//        moves a lookup from UseKey or Fail to Refresh.
//        Usage counters, and the quality of the entropy source.
//        SHA-384 beyond A_DIGEST_CR, and which BranchKey entry a keyring gets (T13).
//        The builder checks on the TTL: a zero TTL is rejected (:547-551), and with a storm-tracking
//        cache a grace period that is not below the TTL is rejected (:583-592). The model takes the
//        TTL as an input and does not model what `build()` accepts.
//        Every early `Err` return at the two call sites: the cache read
//        `get_cache_entry(..).send().await.map_err(..)?` (:673-681, :916-924), the key store
//        `.send().await?`, `CacheEntry::builder()...build()?` and the put `.send().await?`.
//        `lookup` has three outcomes. The shipped function also has these error exits before and
//        after the match.
//        Concurrent access. The model's cache `run` is a sequence of writes, and a lookup sees the
//        state after the last one.
//
// INDEX OF HYPOTHESES AND ASSUMPTIONS (definitions in section 4)
//   ASSUMED (premise or definition, not proved here):
//     A_TIME_RANGE         the representable SystemTime range (copied from T06)
//     A_ELAPSED_FITS       the difference of two instants fits a Duration
//     A_NOW                a clock reading or a stored creation time is a representable instant
//     A_ONE_READING        the model passes the clock reading in; the shipped gate and the put each
//                          read the clock themselves
//     A_RNG_FILL           `generate_random_bytes` either errs or fills all 16 bytes
//     A_FOREIGN_RESOURCE_ID  another writer's identifiers come from preimages not starting 0x02
//     A_DIGEST_CR          SHA-384 is injective (idealized collision resistance, copied from T13)
//   CODE READING (a claim about shipped code, std or a crate, checked by a human at the lines named):
//     H_STD_UNIX           Timespec::checked_add_duration, Unix only (copied from T06)
//     H_STD_SUB            SystemTime::duration_since
//     H_UNWRAP_OR          `unwrap_or(Duration::ZERO)` (:993)
//     H_DUR_WF             every `Duration` has nanos < 1e9 (`dur_wf`, a premise of most theorems)
//     H_DUR_ORD            Duration orders lexicographically on (secs, nanos)
//     H_UUID_BUILDER       `uuid` 1.27.0 `from_random_bytes` rewrites bytes 6 and 8 only
//     H_CACHE_GET          what `put_cache_entry` and `get_cache_entry` do
//     H_SAME_FN            both call sites call the same two functions in the same order
//     H_WRITERS            the only writers of `CachedMaterials` in mpl/src and esdk/src write BranchKey
//     H_MODEL_MATCH        the model functions follow the lines named in section 2
//
// NAMING. `theorem_*` is the main result of an R item. `lemma_*` is a helper, a concrete example or
// a corollary. `lemma_*_EXPECTED_FAIL` is an obligation that fails on purpose.
//
// WHAT IS PROVED (relative to the model and to the hypotheses in section 4)
//   R1  theorem_gate_exact        for every representable now, creation and ttl: the TTL gate accepts
//                                 exactly when `now <= creation + ttl`, compared in nanoseconds.
//       theorem_gate_is_elapsed_le_ttl   for creation <= now: `now - creation <= ttl`.
//   R2  theorem_boundary          an entry whose age equals the TTL is accepted; one nanosecond older
//                                 is rejected.
//   R3  lemma_gate_monotone_in_reader_ttl   the gate is monotone in the TTL: a longer TTL accepts what
//                                 a shorter one accepts, at the same reading.
//       lemma_rejected_stays_rejected (R3b)   a rejected entry stays rejected at later readings.
//       (That the gate has no writer-TTL input is code reading of the signature at :989, not proved.)
//   R4  theorem_future_creation_is_fresh   creation later than now: accepted for every TTL; the
//                                 elapsed value is zero.
//       lemma_future_creation_example (R4b)   a concrete case: clock 1_700_000_000 s, creation one
//                                 hour later, TTL 1 s and TTL 1 ns, both accepted.
//       theorem_clock_set_back_extends_window (R4c)   after a clock set back by `delta`, an entry is
//                                 accepted for `ttl + delta` of real time.
//       lemma_future_creation_rejected_EXPECTED_FAIL (R4d)   FAILS ON PURPOSE. Finding F1.
//   R5  theorem_bug09_window      for a whole-second TTL `s` (the a1e23d7 check took `ttl_seconds: u64`),
//                                 the a1e23d7 check (`as_secs() <= ttl_seconds`) and the current check
//                                 differ exactly on ages in the open window (s, s + 1 s).
//       lemma_bug09_witness (R5b)   the BUG-09 reproducer (TTL 1 s, age 1.5 s) as a proved witness.
//       lemma_regression_test_points (R5c)   the two samples of the BUG-09 regression test (TTL 1.5 s),
//                                 for the current gate only. It is not an old-versus-new comparison:
//                                 the a1e23d7 check takes whole seconds and has no 1.5 s case.
//   R6  theorem_keyring_entry_shape   the entry the keyring puts is BranchKey, created at the clock
//                                 reading used for the expiry, expiring exactly `ttl` later.
//       lemma_keyring_entry_none_iff_overflow (R6a)   the model has no entry exactly when
//                                 `now + ttl` is above the range (the BUG-01 failure region, T06).
//       lemma_written_entry_is_fresh (R6b)   the gate at reading `x` accepts that entry exactly when
//                                 `x <= now + ttl`.
//   R7  theorem_kind_gate         `as_branch_key_materials` is Ok exactly for BranchKey and returns
//                                 that entry's own materials; the other three kinds are Err.
//   R8  theorem_lookup_characterization   which entries give UseKey, Fail and Refresh in the model.
//       theorem_wrong_kind_fails_closed (R8b), lemma_wrong_kind_blocks_while_fresh (R8c)
//                                 a wrong-kind entry is never used as a branch key; it fails the call
//                                 while the TTL gate accepts it, and is treated as a miss after.
//       lemma_refresh_then_use (R8d)   after the keyring's put at reading `now`, a lookup at `x <= now +
//                                 ttl` uses the new branch key. The shipped refresh branch itself
//                                 does not re-read the cache.
//   R9  lemma_preimage_starts_with_resource_id, lemma_other_resource_id_never_collides_under_cr
//                                 under A_DIGEST_CR, an identifier of a preimage whose first byte is
//                                 not 0x02 is never a keyring identifier.
//   R10 The kind check does not fire in the model, under A_DIGEST_CR, A_FOREIGN_RESOURCE_ID and the
//       writer model `Op` (H_WRITERS):
//       R10a lemma_apply_preserves, R10b lemma_run_preserves   one write, then any sequence of
//                                 writes, keeps "every keyring identifier holds a BranchKey entry".
//       R10c theorem_kind_check_silent_under_A_DIGEST_CR_and_A_FOREIGN_RESOURCE_ID
//                                 from an empty cache, a keyring lookup is never `Fail`.
//       R10d lemma_keyring_then_foreign_put_example   the premises are satisfiable, and the foreign
//                                 write is not a no-op in the model.
//       R10e lemma_foreign_hypothesis_is_needed   without A_FOREIGN_RESOURCE_ID the invariant fails.
//   R11 lemma_kind_gate_blind_to_bug06   the kind gate does not see BUG-06 (both writers are BranchKey).
//   R12 theorem_model_partition_id_has_v4_bits, lemma_partition_id_keeps_122_bits (R12b),
//       from_random_bytes_exec, generate_partition_id_exec
//                                 GIVEN H_UUID_BUILDER and A_RNG_FILL: the default partition id
//                                 has 16 bytes, version nibble 4, variant bits `10`, and it keeps every
//                                 other random bit; an entropy failure is an Err and no id is
//                                 produced. For every value of the entropy source.
//   R13 lemma_default_partition_id_can_contain_nul   the default id can contain 0x00 (link to T13).
//
// WHAT IS NOT PROVED
//   * That the shipped code has these properties (model level only).
//   * That the gate and the put use one clock reading (A_ONE_READING). Only the two-reading lemmas
//     (R3, R4c, R6b, R8d) relate two readings.
//   * Concurrent interleavings of a cache read and a put by another thread or keyring. The model
//     is sequential: a lookup sees the state after the last write of `run` (R10 covers "any
//     sequence of writes", not their interleaving with a read).
//   * The end-to-end window of R4c. R4c is about the keyring's gate alone. With the shipped
//     `LocalCmc` an entry is also subject to the cache's own expiry (`expiry_time > now` on the
//     cache's clock, local.rs :145) and to eviction, which can end the window earlier. The model
//     does not combine the two.
//   * Any `Err` return at the two call sites: the cache read (:673-681, :916-924), the key store,
//     `build()` and the put. The model's `lookup` is total. A cache read that fails (for example a
//     throttling error from a storm-tracking cache) returns before the match and is outside R8.
//   * The platform range of SystemTime (A_TIME_RANGE) and that a difference of two instants fits a
//     Duration on every platform (A_ELAPSED_FITS; it holds exactly for the 64-bit Unix range).
//   * That std's `duration_since`, `unwrap_or`, `Duration` order and the `uuid` builder are what
//     H_STD_SUB, H_DUR_ORD and H_UUID_BUILDER say (reading, not machine-checked).
//   * That no other writer in a deployment puts a wrong-kind entry at a keyring identifier
//     (A_FOREIGN_RESOURCE_ID is a premise). A user `Cmc` can return anything (TM-MPL-010 residual).
//   * Which BranchKey entry a keyring gets. Two configurations with the same preimage share
//     entries (BUG-06, open, T13). The kind gate does not stop that (R11).
//   * The quality of the random source. R12 holds for every 16-byte value; that two keyrings get
//     different ids is a probability statement about the CSPRNG and is not proved.
//   * That the clock is monotone. R4 and F1 state what the gate does when it is not.
//   * Panic freedom of `SystemTime::now() + ttl` (T06, BUG-01, open). Here an overflowing add is a
//     put that does not happen (R6a).
//   * That cached entries carry no suite or commitment state (target part (d)). That is code
//     reading of `CacheEntryInner` (cmc/entry.rs :141-146): materials, two times, a usage counter.
//   * That TM-MPL-010 is mitigated. The proof says what the model does; it does not say the threat
//     is closed or open.
//
// =============================================================================
// 1. SOURCE MODELED  (repo esdk-native-mpl, branch MPL-Verus, HEAD 6dbbf90)
// =============================================================================
//   mpl/src/aws_kms/hierarchical_keyring.rs
//     :547-551   build: a zero TTL is rejected
//     :583-592   build: with a storm-tracking cache, a grace period >= ttl is rejected
//     :595-598   partition id: caller string `.into_bytes()`, else `generate_partition_id()?`
//     :626-639   generate_partition_id: 16 bytes from `generate_random_bytes`, then
//                `uuid::Builder::from_random_bytes(bytes).into_uuid().as_bytes().to_vec()`
//     :673-681   on_encrypt cache read: `get_cache_entry()...send().await.map_err(..)?.into_entry()`
//     :684-702   on_encrypt: `Some(entry) if cache_entry_within_limits(&entry, ttl)` =>
//                `as_branch_key_materials(&entry)?`; `_` => key store, `SystemTime::now()` (:698),
//                `CachedMaterials::BranchKey` (:700), `creation_time(now)` (:701),
//                `expiry_time(now + ttl)` (:702), `.build()?`, put
//     :916-924   decrypt_edk_at_version cache read (same shape as :673-681)
//     :927-945   decrypt_edk_at_version: the same match and the same put (:941-945)
//     :989-995   cache_entry_within_limits: `let now = SystemTime::now()` (:990),
//                `now.duration_since(creation).unwrap_or(ZERO)` (:991-993), `elapsed <= ttl` (:994)
//     :1000-1008 as_branch_key_materials: `BranchKey(bkm) => Ok(bkm)`, `_ => Err(Validation ..)`
//   mpl/src/cmc/entry.rs :24-33 CachedMaterials (four variants), :141-146 CacheEntryInner
//   mpl/src/cmc/local.rs :131-157 get_fresh, :280-300 put (replaces the entry at the identifier),
//     :302-310 get
//   mpl/src/aws_kms/cache_entry_identifier.rs :18, :42-60 (the T13 preimage; resource id 0x02)
//   mpl/Cargo.lock: uuid 1.27.0. uuid-1.27.0/src/builder.rs :534-538 (from_random_bytes),
//     :792-803 (with_variant), :812-814 (with_version), :852-854 (into_uuid), lib.rs :799 (as_bytes)
//   prim/src/lib.rs :128-132 generate_random_bytes (fills the slice or returns Err)
//   Spec: spec/framework/aws-kms/aws-kms-hierarchical-keyring.md :93-101 (Partition ID, "16 byte
//     representation of a v4 UUID"), :150-170 and :250-265 (cacheEntryWithinLimits, quoted below),
//     :359-366 (resource identifier), :511-545 (shared cache considerations).
//   Tests: mpl/tests/test_aws_kms_hierarchical_keyring.rs :289 partition_id_default_is_16_byte_v4_uuid,
//     :1547 on_encrypt_ttl_compares_the_full_duration (BUG-09 regression). I found no test of the
//     TTL on the decrypt path and no test that injects a wrong-kind entry (grep for "ttl" in that file).
//   Writers of CachedMaterials in mpl/src and esdk/src: only hierarchical_keyring.rs :700 and :943,
//     both `BranchKey` (grep for `CachedMaterials::`; the other hits are cmc/entry.rs and tests).
//   BUG-09: docs/mpl-bug-reports/BUG-09-cache-ttl-check-whole-second-truncation.md and
//     RECHECK-main-620771c.md. The a1e23d7 text of the check was read with `git show`:
//     `elapsed.as_secs() <= ttl_seconds`, `ttl_seconds: u64`.
//   Target text: docs/mpl-verification-targets/01-threat-driven.md :681-684 (T14 property (b)),
//     docs/mpl-verification-targets.md :18 (rated "Optional (property wording)"),
//     docs/mpl-threat-model.md :364 (residual) and :494 (finding F4).
//
// Spec text modeled (:164-167 and :256-259):
//   "There MUST be a check (cacheEntryWithinLimits) to make sure that for the cache entry found,
//    who's TTL has NOT expired, `time.now() - cacheEntryCreationTime <= ttlSeconds` is true and
//    valid for TTL of the Hierarchical Keyring getting the cache entry. If this is NOT true, then
//    we MUST treat the cache entry as expired."
//
// =============================================================================
// 2. CORRESPONDENCE TABLE (model item  <->  shipped code)
// =============================================================================
//   model                         shipped
//   ----------------------------  -----------------------------------------------------------
//   Dur {secs: u64, nanos: u32}   std::time::Duration (nanos < 1e9: H_DUR_WF)
//   Time {secs, nanos: int}       std::time::SystemTime (copied from T06 section 1)
//   Range, unix64, A_TIME_RANGE   copied from T06
//   st_checked_add                SystemTime::checked_add, copied from T06 (H_STD_UNIX there)
//   duration_since                SystemTime::duration_since (H_STD_SUB); None is the Err
//   elapsed(now, c)               `now.duration_since(entry.creation_time()).unwrap_or(Duration::ZERO)`
//                                 (:991-993). `now` is a parameter (A_ONE_READING)
//   dur_le                        `elapsed <= ttl` on Duration (:994; H_DUR_ORD)
//   within_limits(now, c, ttl)    cache_entry_within_limits (:989-995). The entry's creation time is
//                                 `c`; `now` is the extra parameter (A_ONE_READING)
//   within_limits_a1e23d7         the same function at a1e23d7 (BUG-09)
//   Kind, Entry                   CachedMaterials (entry.rs :24-33) and CacheEntry (entry.rs :141-146)
//   keyring_entry                 `CacheEntry::builder().materials(BranchKey(..)).creation_time(now)
//                                 .expiry_time(now + ttl)` (:698-702, :941-945). `now` is the put's
//                                 own reading (:698, :941). `None` is the overflow of `now + ttl`
//   as_branch_key_materials       as_branch_key_materials (:1000-1008); `Gate::WrongKind` is the
//                                 `Err(Kind::Validation ..)`
//   Cache = Map<Bytes, Entry>     the cache seen through `put_cache_entry` and `get_cache_entry`
//                                 (H_CACHE_GET)
//   lookup(c, id, now, ttl)       the `match cached { Some(entry) if .. => .. ?, _ => .. }` at :683-702
//                                 and :926-945, without the `Err` exits listed in the boundary.
//                                 `UseKey`: the `Some` arm returns Ok. `Fail`: the `?` of
//                                 `as_branch_key_materials` returns Err. `Refresh`: the `_` arm
//   Fields, preimage, identifier, cr   copied from T13 section 1 (H_MODEL_MATCH there)
//   Op::KPut, Op::FPut            the two puts; any other writer
//   from_random_bytes             uuid::Builder::from_random_bytes (H_UUID_BUILDER)
//   generate_partition_id         generate_partition_id (:626-639); `rng` is the outcome of
//                                 `generate_random_bytes` (A_RNG_FILL)
//
// =============================================================================
// 3. WHAT IS SPEC-DERIVED AND WHAT IS CODE-DERIVED
// =============================================================================
// Spec-derived: the TTL formula (quoted in section 1), the partition id rule ("16 byte
// representation of a v4 UUID", :99) and the resource id values (:364-365). The formula says
// nothing about a creation time in the future, and gives no unit. Read over the integers, `now -
// creation` is negative then, and a negative number is `<= ttlSeconds`. So the shipped gate agrees
// with the formula read that way, and F1 is not a violation of a spec sentence. Code-derived: the
// kind gate (the spec does not mention a wrong-kind entry; the code comment says it "would indicate
// a cache identifier collision"), the exact set of writers, the Err-to-zero rule and the order of
// the two checks at the call sites.
//
// =============================================================================
// 4. HYPOTHESES AND EVIDENCE LEVELS
// =============================================================================
//  Evidence levels used in this file:
//    PROVED        machine-checked by Verus in this file, relative to the model and the hypotheses
//    ASSUMED       taken as a premise or a definition; not proved here (A_*)
//    CODE READING  a claim about shipped code, std or a crate that Verus does not see (H_*); checked
//                  by a human reading the source at the lines named
//  No `assume`, `admit`, `external_body`, `external`, `assume_specification` or `#[verifier..]`
//  attribute is written in this file, and there is no uninterpreted spec function (`h` is a
//  function parameter, constrained only by `cr`).
//
//  A_TIME_RANGE (ASSUMED). Same as T06: the representable instants are those whose whole-second
//    count lies in [lo, hi]. The default instance `unix64()` is [i64::MIN, i64::MAX]. Every theorem
//    that needs it takes `r: Range` as a parameter.
//  A_ELAPSED_FITS (ASSUMED). `range_fits(r)`: the difference of two instants in the range is at
//    most `Duration::MAX`. For `unix64()` the difference is at most 2^64 - 1 seconds plus 999999999
//    ns, which is exactly `Duration::MAX`, so it holds with no room to spare (`lemma_unix64_fits`).
//    Probe, not evidence in this file. On this machine (macOS arm64, rustc 1.95.0), the later instant
//    `UNIX_EPOCH + (i64::MAX s + 999999999 ns)` minus the earlier instant `UNIX_EPOCH - 2^63 s`
//    (`i64::MIN` seconds) returned Ok and equals `Duration::MAX`, so the true extreme does not panic
//    there (.agents/tasks/mpl-batch4-fixes/probe-t14-extreme.rs). An earlier probe with `i64::MAX`
//    for both sides gave 2^64 - 2 s, one second short of the extreme. Whether std's integer
//    subtraction is checked on every platform is not examined.
//  A_NOW (ASSUMED, as in T06). `SystemTime::now()` is a representable instant. A creation time read
//    back from a cache is also a representable instant (`time_wf`); it was written as a SystemTime.
//  A_ONE_READING (ASSUMED, a modeling choice). Each model function takes the clock reading as a
//    parameter. In the shipped code `cache_entry_within_limits` calls `SystemTime::now()` at :990,
//    and each put calls it at :698 and :941, so the gate and the put do not share a reading, and
//    the refresh branch (:689-702) does not re-read the cache. Every theorem here holds for every
//    reading, so it holds at the reading the shipped gate takes. A statement about two readings
//    exists only where a lemma takes both as parameters and states their order (R3, R4c, R6b, R8d).
//    What the clock does between two readings is not modeled (no monotonicity is assumed).
//  H_STD_UNIX (CODE READING, std, Unix only, copied from T06). `st_checked_add` is the step-by-step
//    algorithm of `Timespec::checked_add_duration`. T14 uses it only to build the keyring's entry
//    (R6, R6a); the panic of `+` on `None` is T06 (H_STD_ADD there).
//  H_STD_SUB (CODE READING, std documentation). `later.duration_since(earlier)` is
//    `Ok(later - earlier)` when `later >= earlier` and `Err` otherwise. `duration_since` copies that.
//    At equal instants `Ok(0)` and an `Err` mapped to zero give the same elapsed value, so a strict
//    `>` in `duration_since` would not change the gate. The mutation record lists that rewrite as an
//    equivalence probe (it survives, as expected).
//  H_UNWRAP_OR (CODE READING). `unwrap_or(Duration::ZERO)` maps `Err` to zero and leaves `Ok`. :993.
//  H_DUR_WF (CODE READING, std). Every `Duration` value has nanos < 1_000_000_000: `Duration::new`
//    normalizes the nanoseconds into the seconds, and the fields are private. The model's `dur_wf(d)`
//    states it and is a premise of most theorems (the TTL is a `Duration` the caller chose; the
//    elapsed value is built by `dur_of_ns`, which is well formed when the difference fits).
//  H_DUR_ORD (CODE READING, std). `Duration` derives `PartialOrd` over (secs, nanos) in that order,
//    so `<=` is the lexicographic order. `dur_le` copies it; `lemma_dur_le_iff` ties it to the
//    nanosecond total for well-formed Durations.
//  H_UUID_BUILDER (CODE READING, uuid 1.27.0, the locked version in mpl/Cargo.lock). `from_random_bytes`
//    is `Builder(Uuid::from_bytes(b)).with_variant(RFC4122).with_version(Random)`, where
//    `with_variant(RFC4122)` sets byte 8 to `(byte & 0x3f) | 0x80` and `with_version(Random)` sets
//    byte 6 to `(byte & 0x0f) | (4 << 4)` (`Version::Random` is 4). `into_uuid` and `as_bytes` return the
//    same 16 bytes. Other bytes are untouched. A different `uuid` version is not examined.
//  A_RNG_FILL (ASSUMED). `generate_random_bytes(&mut bytes)` either returns Err or has written all
//    16 bytes; the model takes the written value as arbitrary. `?` at :628-634 returns the Err, so no
//    id is produced after a failure. The randomness is not modeled (not proved).
//  H_CACHE_GET (CODE READING). `put_cache_entry` replaces the entry at the identifier
//    (local.rs :298), and `get_cache_entry` returns the entry last put there or `None` (:131-157, :302-310);
//    it may return `None` early (expiry, eviction), which `Refresh` already covers. It may also
//    return an `Err` (storm-tracking cache), which is outside the model. A user `Cmc` is arbitrary
//    code and is not constrained; that is the TM-MPL-010 residual.
//  H_SAME_FN (CODE READING). Both call sites call the same two functions with `self.inner.ttl`, in
//    the same order: the TTL gate in the match guard, then the kind gate with `?` (:684-685, :927-928).
//    `lookup` is one function for both. No other code in mpl/src or esdk/src reads a cache entry's
//    materials as a branch key. Evidence: grep over mpl/src and esdk/src for `.materials()` finds the
//    keyring transition checks (keyring/fluent_builders.rs :80-82, :161-163, which read keyring
//    materials, not cache entries) and `as_branch_key_materials` (:1001); grep for
//    `CachedMaterials::BranchKey` finds only :700, :943 (writes) and :1002 (the kind gate);
//    `as_branch_key_materials` is called only at :685 and :928.
//  H_WRITERS (CODE READING). In mpl/src and esdk/src the only code that builds a `CacheEntry` with
//    `CachedMaterials::` is the two puts :700 and :943, both `BranchKey`. Tests under mpl/tests put
//    other kinds, at identifiers of their own. A third-party `Cmc` or caller with a `SharedCmc` handle
//    can put anything at any identifier.
//  A_FOREIGN_RESOURCE_ID (ASSUMED). Another writer to the same cache computes its identifier as
//    `h(q)` for a preimage `q` whose first byte is not 0x02. The spec reserves 0x01 for the caching
//    CMM and 0x02 for the hierarchical keyring (:359-366). A writer that does not follow this, or a
//    writer that writes at a keyring's identifier on purpose, is outside R10. R8 covers what happens
//    then. The repository has no caching CMM (docs/mpl-verification-targets.md, CVE-2026-6550 note).
//  A_DIGEST_CR (ASSUMED, copied from T13). SHA-384 is an injective function `h` on byte sequences.
//    Real SHA-384 is not injective; the assumption stands for computational collision resistance.
//  H_MODEL_MATCH (CODE READING). The spec functions have the same operation order as the lines
//    named in section 2, with the clock reading as a parameter (A_ONE_READING). Checked by reading;
//    not machine-checked.
//
// =============================================================================
// 5. FINDINGS AND OBSERVATIONS
// =============================================================================
//  F1 (FINDING, EXPECTED_FAIL obligation `lemma_future_creation_rejected_EXPECTED_FAIL`).
//    A creation time later than the reading is accepted for every TTL.
//    Code (CODE READING): :991-993 maps the `Err` of `duration_since` to `Duration::ZERO`, and :994
//    tests `0 <= ttl`, true for every `ttl`. Model (PROVED): R4 for all inputs, and R4b for a
//    concrete case: clock 1_700_000_000 s, creation 1_700_003_600 s (one hour later), TTL 1 s,
//    accepted; the same with TTL 1 ns. The builder accepts 1 ns for a cache without a grace period
//    (test :225-239 builds keyrings with a `LocalCmc` and TTLs down to 1 ns). A zero TTL is
//    rejected (:547), and so is a grace period >= ttl (:583-592). The obligation claims `within_limits ==> tn(creation) <= tn(now)`. It fails on exactly
//    that example.
//    What F1 is not. It is not a violation of a spec sentence (section 3) and it is not shown to be
//    exploitable here.
//    What F1 is. It is the property that the T14 target (01-threat-driven.md :681-684) asks the
//    proof to state ("an entry whose creation_time is later than `now` ... counts as fresh"). The
//    same text says "whether it should be rejected is an owner decision". The EXPECTED_FAIL
//    obligation records the claim that would hold if the owner decides to reject it. It does not
//    decide that.
//    How a future creation time arises (context). The keyring writes `creation = now` and
//    `expiry = now + ttl` (R6), so against its own clock it never writes one. It arises after a
//    wall-clock step back (the threat model lists it as F4, docs/mpl-threat-model.md :494, and as a
//    residual at :364, "bounded by the clock step"), or from an entry put by other code into a
//    shared cache. The cache's own freshness test is also one-sided (`expiry_time > now`,
//    local.rs :145), but its `now` is the cache's injectable clock `(self.inner.now)()`, not the
//    keyring's `SystemTime::now()`, so it does not cover this case.
//    Consequence (PROVED, R4c): after a clock step back by `delta`, an entry written before the step
//    is accepted for `ttl + delta` of real time. A foreign entry with a creation time far ahead is
//    accepted until the clock reaches it.
//    What would make the claim true: the `Err` of `duration_since` returning false from the gate.
//    That is a change under mpl/, which this task does not make.
//  O2 (observation). A wrong-kind entry inside the reader's TTL window makes `on_encrypt` and the
//    decrypt attempt return `Err` (R8), and keeps doing so until the window ends (lemma_wrong_kind_
//    blocks_while_fresh). Outside the window the keyring refreshes and overwrites it (R8d). The kind
//    gate fails closed; it does not repair. Reaching this needs a foreign writer at a keyring
//    identifier (A_FOREIGN_RESOURCE_ID), so it needs trusted caller code or a digest collision.
//  O3 (observation). The kind gate checks the variant only. Two keyrings that share an identifier
//    because of BUG-06 both write BranchKey, so the gate passes (R11). The proof does not mitigate
//    BUG-06. The gate catches confusion with a different kind (R10 shows none arises under its
//    hypotheses), not confusion between two branch keys.
//  O4 (observation). The default partition id can contain 0x00 (R13), so T13's NUL-free
//    precondition does not hold for it in general. The partition id is fixed at 16 bytes, so the
//    BUG-06 collision partner of a default id needs a caller-chosen partition id (T13 H_BYTES).
//  O5 (observation, scope). The regression test for BUG-09 exercises the encrypt call site. I found
//    no TTL test on the decrypt path. By H_SAME_FN both sites use the same function, so R1 holds at
//    both at model level.
//
// =============================================================================
// 6. RELATION TO T13, T06 AND THE BUG-09 REGRESSION TEST
// =============================================================================
//  T13 (verus-proofs/t13_cache_identifier.rs). Copied, with the same names: `Bytes`, `z`, `head`
//    (resource id 0x02), `opt_tail`, `Fields`, `preimage`, `identifier`, `cr`. Nothing else of T13
//    is used. T14 does not restate T13's injectivity or the BUG-06 collision theorems. T14 uses only
//    the first byte of the preimage (R9) and one BUG-06 pair (R11). T13 says which tuples can share an
//    identifier. T14 says what the keyring does with whatever it reads.
//  T06 (verus-proofs/t06_systemtime_add_overflow.rs). Copied: `ns`, `Dur`, `Time`, `Range`, `unix64`,
//    `dur_wf`, `dn`, `tn`, `time_wf`, `dur_max`, `st_checked_add`, and the A_TIME_RANGE text. T14 adds
//    `duration_since`, `elapsed` (the same rule as T06's `elapsed_ns`, here as a Duration), `dur_le`
//    and `time_of_ns`. The additions at :702 and :945 can panic for a large TTL (BUG-01, open). T14
//    does not model that panic; an overflowing add is a put that does not happen (R6a). The gate
//    `cache_entry_within_limits` has no addition (T06 says so too) and cannot overflow.
//  BUG-09 regression test. It runs the real code at two points (age 1.0 s and 1.8 s, TTL 1.5 s) on the
//    encrypt path. This proof adds: the result for every instant, TTL and creation time (R1); the
//    inclusive boundary to one nanosecond (R2), which the test does not probe; for a whole-second
//    TTL, the exact over-acceptance window of the old check (R5; the test's 1.5 s TTL is not an
//    old-versus-new comparison, R5c); the monotonicity in the TTL (R3); the future case
//    (R4, F1); and the decrypt call site by H_SAME_FN. The test adds what the proof cannot: it runs
//    the shipped code and the real clock. The proof does not detect a later edit to the code; the
//    test does.
//
// =============================================================================
// 7. SECTIONS OF THE CODE BELOW
// =============================================================================
//   1 time model (T06 copy, plus std duration_since and the gate)   5 as_branch_key_materials, lookup
//   2 time lemmas                                                    6 shared cache and T13 copy
//   3 the TTL gate: R1 to R5                                         7 generate_partition_id
//   4 what the keyring writes: R6
// =============================================================================
use vstd::prelude::*;
verus! {
// ============================================================
// SECTION 1: Time model (copied from T06, section 1) and std `duration_since`
// ============================================================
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
/// R1b. For a creation time that is not in the future the gate is `elapsed <= ttl` in nanoseconds.
proof fn theorem_gate_is_elapsed_le_ttl(r: Range, now: Time, c: Time, ttl: Dur)
    requires
        range_fits(r),
        time_wf(r, now),
        time_wf(r, c),
        dur_wf(ttl),
        tn(now) >= tn(c),
    ensures
        within_limits(now, c, ttl) <==> tn(now) - tn(c) <= dn(ttl),
{
    theorem_gate_exact(r, now, c, ttl);
}
/// R2. The boundary is inclusive and exact to one nanosecond: an entry whose age equals the TTL
/// is accepted, and one nanosecond more is rejected.
proof fn theorem_boundary(r: Range, c: Time, ttl: Dur)
    requires
        range_fits(r),
        time_wf(r, c),
        dur_wf(ttl),
        tn(c) + dn(ttl) + 1 <= r.hi * ns() + (ns() - 1),
    ensures
        within_limits(time_of_ns(tn(c) + dn(ttl)), c, ttl),
        !within_limits(time_of_ns(tn(c) + dn(ttl) + 1), c, ttl),
{
    assert(r.lo * ns() <= tn(c) + dn(ttl));
    lemma_time_of_ns(r, tn(c) + dn(ttl));
    lemma_time_of_ns(r, tn(c) + dn(ttl) + 1);
    theorem_gate_exact(r, time_of_ns(tn(c) + dn(ttl)), c, ttl);
    theorem_gate_exact(r, time_of_ns(tn(c) + dn(ttl) + 1), c, ttl);
}
/// R3. The gate is monotone in the reader's TTL: if a keyring with TTL `ttl_a` accepts an entry,
/// a keyring with a TTL `ttl_b >= ttl_a` accepts the same entry at the same reading. That the
/// gate has no writer-TTL input is a fact about its signature (:989, `entry` and `ttl`), which
/// is code reading and not proved here.
proof fn lemma_gate_monotone_in_reader_ttl(r: Range, now: Time, c: Time, ttl_a: Dur, ttl_b: Dur)
    requires
        range_fits(r),
        time_wf(r, now),
        time_wf(r, c),
        dur_wf(ttl_a),
        dur_wf(ttl_b),
        dn(ttl_a) <= dn(ttl_b),
    ensures
        within_limits(now, c, ttl_a) ==> within_limits(now, c, ttl_b),
{
    theorem_gate_exact(r, now, c, ttl_a);
    theorem_gate_exact(r, now, c, ttl_b);
}
/// R3b. Once rejected, the entry stays rejected at every later reading (clock not set back).
proof fn lemma_rejected_stays_rejected(r: Range, now1: Time, now2: Time, c: Time, ttl: Dur)
    requires
        range_fits(r),
        time_wf(r, now1),
        time_wf(r, now2),
        time_wf(r, c),
        dur_wf(ttl),
        tn(now1) <= tn(now2),
        !within_limits(now1, c, ttl),
    ensures
        !within_limits(now2, c, ttl),
{
    theorem_gate_exact(r, now1, c, ttl);
    theorem_gate_exact(r, now2, c, ttl);
}
/// R4. A creation time later than `now` is accepted for every TTL, even a zero TTL.
/// `unwrap_or(Duration::ZERO)` maps the `Err` of `duration_since` to zero, and `0 <= ttl`.
/// This is finding F1 of the header. It is the exact behavior of lines :991-994. The obligation
/// that states the opposite is `lemma_future_creation_rejected_EXPECTED_FAIL` (R4d).
proof fn theorem_future_creation_is_fresh(r: Range, now: Time, c: Time, ttl: Dur)
    requires
        range_fits(r),
        time_wf(r, now),
        time_wf(r, c),
        dur_wf(ttl),
        tn(c) > tn(now),
    ensures
        within_limits(now, c, ttl),
        elapsed(now, c) == dur_zero(),
{
    theorem_gate_exact(r, now, c, ttl);
}
/// R4b. F1, concrete example. The clock reads 1_700_000_000 s. The entry was created one hour
/// later, 1_700_003_600 s. The gate accepts it with a TTL of 1 s and with a TTL of 1 ns. The builder
/// accepts 1 ns for a cache without a grace period (test :225-239; a zero TTL is rejected at
/// hierarchical_keyring.rs :547). These are inputs that meet every `requires` of the EXPECTED_FAIL
/// lemma below and violate its `ensures`.
proof fn lemma_future_creation_example()
    ensures
        ({
            let r = unix64();
            let now = Time { secs: 1_700_000_000, nanos: 0 };
            let c = Time { secs: 1_700_003_600, nanos: 0 };
            let ttl_1s = Dur { secs: 1, nanos: 0 };
            let ttl_1ns = Dur { secs: 0, nanos: 1 };
            &&& range_fits(r)
            &&& time_wf(r, now)
            &&& time_wf(r, c)
            &&& tn(c) > tn(now)
            &&& dur_wf(ttl_1s)
            &&& dur_wf(ttl_1ns)
            &&& within_limits(now, c, ttl_1s)
            &&& within_limits(now, c, ttl_1ns)
        }),
{
    lemma_unix64_fits();
    let r = unix64();
    let now = Time { secs: 1_700_000_000, nanos: 0 };
    let c = Time { secs: 1_700_003_600, nanos: 0 };
    theorem_future_creation_is_fresh(r, now, c, Dur { secs: 1, nanos: 0 });
    theorem_future_creation_is_fresh(r, now, c, Dur { secs: 0, nanos: 1 });
}
/// R4c. Consequence for a clock set back. An entry is written at reading `w`. Later the clock is
/// set back by `delta` ns (once), and `e` ns of real time have passed since the write, so the
/// reading is `w + e - delta`. The gate accepts exactly while `e <= ttl + delta`: the entry lives
/// `delta` ns longer than the TTL in real time. Arithmetic on R1; the clock is otherwise ideal.
proof fn theorem_clock_set_back_extends_window(
    r: Range,
    w: Time,
    ttl: Dur,
    e: int,
    delta: int,
    x: Time,
)
    requires
        range_fits(r),
        time_wf(r, w),
        time_wf(r, x),
        dur_wf(ttl),
        e >= 0,
        delta >= 0,
        tn(x) == tn(w) + e - delta,
    ensures
        within_limits(x, w, ttl) <==> e <= dn(ttl) + delta,
{
    theorem_gate_exact(r, x, w, ttl);
}
/// R4d. EXPECTED FAIL (finding F1, hierarchical_keyring.rs :991-994). The claim: the TTL gate
/// accepts an entry only if its creation time is not later than the reading, that is, the age used
/// by the gate is never a clamped negative number. Verus reports "postcondition not satisfied".
/// It is NOT weakened, NOT assumed and NOT commented out. `lemma_future_creation_example` gives
/// inputs that meet every `requires` and violate the `ensures` (so the claim is false in the model,
/// not only unproved). It would become provable if the `Err` of `duration_since` made the gate
/// return false. The spec sentence does not require that (it is silent on a creation time in the
/// future), so this is a finding about the property the T14 target asks to state, and not a
/// violation of a spec sentence.
proof fn lemma_future_creation_rejected_EXPECTED_FAIL(r: Range, now: Time, c: Time, ttl: Dur)
    requires
        range_fits(r),
        time_wf(r, now),
        time_wf(r, c),
        dur_wf(ttl),
        within_limits(now, c, ttl),
    ensures
        tn(c) <= tn(now),
{
}
/// R5. BUG-09 (fixed). For a whole-second TTL, the a1e23d7 check accepted exactly the entries
/// younger than `ttl + 1 s`. The current check accepts exactly those not older than `ttl`.
/// The two differ on the open window `(ttl, ttl + 1 s)`: the old check accepts, the new one rejects.
proof fn theorem_bug09_window(r: Range, now: Time, c: Time, s: u64)
    requires
        range_fits(r),
        time_wf(r, now),
        time_wf(r, c),
        tn(now) >= tn(c),
    ensures
        within_limits(now, c, Dur { secs: s, nanos: 0 }) ==> within_limits_a1e23d7(now, c, s),
        (within_limits_a1e23d7(now, c, s) && !within_limits(now, c, Dur { secs: s, nanos: 0 }))
            <==> (s as int * ns() < tn(now) - tn(c) < (s as int + 1) * ns()),
        within_limits_a1e23d7(now, c, s) <==> (tn(now) - tn(c) < (s as int + 1) * ns()),
{
    let ttl = Dur { secs: s, nanos: 0 };
    lemma_elapsed(r, now, c);
    theorem_gate_exact(r, now, c, ttl);
    let e = elapsed(now, c);
    assert(dn(e) == tn(now) - tn(c));
    assert(e.secs <= s <==> dn(e) < (s as int + 1) * ns());
}
/// R5b. The BUG-09 reproducer as a proved fact. TTL 1 s, entry created 1.5 s ago: the a1e23d7
/// check used it, the current check treats it as expired.
proof fn lemma_bug09_witness()
    ensures
        ({
            let now = Time { secs: 1_700_000_001, nanos: 500_000_000 };
            let c = Time { secs: 1_700_000_000, nanos: 0 };
            &&& within_limits_a1e23d7(now, c, 1)
            &&& !within_limits(now, c, Dur { secs: 1, nanos: 0 })
        }),
{
    lemma_unix64_fits();
    let r = unix64();
    let now = Time { secs: 1_700_000_001, nanos: 500_000_000 };
    let c = Time { secs: 1_700_000_000, nanos: 0 };
    theorem_bug09_window(r, now, c, 1);
}
/// R5c. The two points of the regression test `on_encrypt_ttl_compares_the_full_duration`
/// (mpl/tests/test_aws_kms_hierarchical_keyring.rs :1547): TTL 1.5 s; age 1.0 s is within the
/// limit, age 1.8 s is not. This lemma reproduces the test's two samples. R1 covers all the others.
proof fn lemma_regression_test_points()
    ensures
        ({
            let ttl = Dur { secs: 1, nanos: 500_000_000 };
            let now = Time { secs: 1_700_000_100, nanos: 0 };
            let c_1000ms = Time { secs: 1_700_000_099, nanos: 0 };
            let c_1800ms = Time { secs: 1_700_000_098, nanos: 200_000_000 };
            &&& within_limits(now, c_1000ms, ttl)
            &&& !within_limits(now, c_1800ms, ttl)
        }),
{
    lemma_unix64_fits();
    let r = unix64();
    let ttl = Dur { secs: 1, nanos: 500_000_000 };
    let now = Time { secs: 1_700_000_100, nanos: 0 };
    theorem_gate_exact(r, now, Time { secs: 1_700_000_099, nanos: 0 }, ttl);
    theorem_gate_exact(r, now, Time { secs: 1_700_000_098, nanos: 200_000_000 }, ttl);
}
// ============================================================
// SECTION 4: What the keyring writes (:698-702 and :941-945)
// ============================================================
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
/// R6. A written entry is a BranchKey entry, created at the clock reading used for the expiry,
/// and expires exactly `ttl` later. It never has a creation time later than its expiry.
proof fn theorem_keyring_entry_shape(r: Range, p: int, now: Time, ttl: Dur)
    requires
        time_wf(r, now),
        dur_wf(ttl),
    ensures
        keyring_entry(r, p, now, ttl) matches Some(e) ==> {
            &&& e.kind is BranchKey
            &&& e.payload == p
            &&& e.creation == now
            &&& tn(e.expiry) == tn(now) + dn(ttl)
            &&& tn(e.creation) <= tn(e.expiry)
            &&& time_wf(r, e.expiry)
        },
{
    if st_checked_add(r, now, ttl) is Some {
        let x = st_checked_add(r, now, ttl)->Some_0;
        let n = now.nanos + ttl.nanos as int;
        if n >= ns() {
            assert(tn(x) == tn(now) + dn(ttl));
        } else {
            assert(tn(x) == tn(now) + dn(ttl));
        }
    }
}
/// R6a. The model's put happens exactly when `now + ttl` is representable: `keyring_entry` is
/// `None` (an overflowing add, a put that does not happen here, a panic in the shipped code, T06,
/// BUG-01) exactly when `tn(now) + dn(ttl)` is above the largest instant of the range. This pins
/// the failure region of `st_checked_add` (T06 proves the same fact in its own model).
proof fn lemma_keyring_entry_none_iff_overflow(r: Range, p: int, now: Time, ttl: Dur)
    requires
        time_wf(r, now),
        dur_wf(ttl),
    ensures
        (keyring_entry(r, p, now, ttl) is Some) <==> (tn(now) + dn(ttl) <= r.hi * ns() + (ns() - 1)),
{
    let s0 = now.secs + ttl.secs as int;
    let n = now.nanos + ttl.nanos as int;
    assert(tn(now) + dn(ttl) == s0 * ns() + n);
    assert(0 <= n < 2 * ns());
    if s0 > r.hi {
        assert(s0 * ns() >= (r.hi + 1) * ns()) by (nonlinear_arith)
            requires
                s0 > r.hi,
        ;
    } else if n >= ns() {
        if s0 + 1 > r.hi {
            assert(s0 + 1 == r.hi + 1);
            assert(s0 * ns() + n >= (r.hi + 1) * ns());
        } else {
            assert((s0 + 1) * ns() <= r.hi * ns()) by (nonlinear_arith)
                requires
                    s0 + 1 <= r.hi,
            ;
            assert(s0 * ns() + n == (s0 + 1) * ns() + (n - ns()));
        }
    } else {
        assert(s0 * ns() <= r.hi * ns()) by (nonlinear_arith)
            requires
                s0 <= r.hi,
        ;
    }
}
/// R6b. An entry written at reading `now` is accepted by the gate at a reading `x` exactly when
/// `x <= now + ttl`. With `x = now` the entry is accepted. In the shipped code the gate and the put
/// read the clock separately (A_ONE_READING); this lemma relates the two readings explicitly.
proof fn lemma_written_entry_is_fresh(r: Range, p: int, now: Time, ttl: Dur, x: Time)
    requires
        range_fits(r),
        time_wf(r, now),
        time_wf(r, x),
        dur_wf(ttl),
        keyring_entry(r, p, now, ttl) is Some,
    ensures
        within_limits(now, keyring_entry(r, p, now, ttl)->Some_0.creation, ttl),
        within_limits(x, keyring_entry(r, p, now, ttl)->Some_0.creation, ttl) <==> tn(x) <= tn(now)
            + dn(ttl),
{
    theorem_gate_exact(r, now, now, ttl);
    theorem_gate_exact(r, x, now, ttl);
}
// ============================================================
// SECTION 5: as_branch_key_materials and the lookup
// ============================================================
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
/// R8b. A non-BranchKey entry at a keyring identifier is never used as a branch key. While it is
/// inside the reader's TTL window the call fails; outside the window it is treated as expired.
proof fn theorem_wrong_kind_fails_closed(
    c: Cache,
    id: Bytes,
    e: Entry,
    now: Time,
    ttl: Dur,
)
    requires
        !(e.kind is BranchKey),
    ensures
        ({
            let c2 = c.insert(id, e);
            &&& within_limits(now, e.creation, ttl) ==> lookup(c2, id, now, ttl) is Fail
            &&& !within_limits(now, e.creation, ttl) ==> lookup(c2, id, now, ttl) is Refresh
            &&& !(lookup(c2, id, now, ttl) is UseKey)
        }),
{
}
/// R8c. The Fail above lasts as long as the gate accepts the foreign entry: by R1 that is every
/// reading up to `creation + ttl`. A foreign entry with a creation time in the future (R4) therefore
/// blocks the identifier until the clock passes it. The writer must have direct cache access
/// (trusted caller code, header section 4, H_WRITERS).
proof fn lemma_wrong_kind_blocks_while_fresh(
    r: Range,
    c: Cache,
    id: Bytes,
    e: Entry,
    now: Time,
    ttl: Dur,
)
    requires
        range_fits(r),
        !(e.kind is BranchKey),
        time_wf(r, now),
        time_wf(r, e.creation),
        dur_wf(ttl),
    ensures
        lookup(c.insert(id, e), id, now, ttl) is Fail <==> tn(now) <= tn(e.creation) + dn(ttl),
{
    theorem_gate_exact(r, now, e.creation, ttl);
}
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
// ============================================================
// SECTION 6: Shared cache. Which entries a keyring can read (reuses T13)
// ============================================================
/// [NULL_BYTE] (copied from T13, section 1).
pub open spec fn z() -> Bytes { seq![0u8] }
/// The inputs of build_cache_identifier (copied from T13, section 1). `version: None` is the
/// encrypt shape.
pub struct Fields {
    pub scope: u8,
    pub partition: Bytes,
    pub name: Bytes,
    pub branch_key_id: Bytes,
    pub version: Option<Bytes>,
}
/// cache_entry_identifier.rs :42-47: `[RESOURCE_ID_HIERARCHICAL_KEYRING (0x02), NULL, scope, NULL]`.
pub open spec fn head(scope: u8) -> Bytes { seq![0x02u8, 0x00u8, scope, 0x00u8] }
/// `if let Some(version) = branch_key_version { push(NULL_BYTE); extend(version) }`  (:57-60).
pub open spec fn opt_tail(v: Option<Bytes>) -> Bytes {
    match v {
        Some(x) => z() + x,
        None => Seq::empty(),
    }
}
/// The preimage, in the order the code appends to `buf` (:42-60). Copied from T13.
pub open spec fn preimage(t: Fields) -> Bytes {
    head(t.scope) + t.partition + z() + t.name + z() + t.branch_key_id + opt_tail(t.version)
}
/// SHA-384 idealized as a function h (A_DIGEST_CR); the identifier is h(preimage).
pub open spec fn identifier(h: spec_fn(Bytes) -> Bytes, t: Fields) -> Bytes {
    h(preimage(t))
}
/// A_DIGEST_CR: h is injective (idealized collision resistance). Copied from T13.
pub open spec fn cr(h: spec_fn(Bytes) -> Bytes) -> bool {
    forall|x: Bytes, y: Bytes| #![trigger h(x), h(y)] h(x) == h(y) ==> x == y
}
/// An identifier a hierarchical keyring can compute.
pub open spec fn is_keyring_id(h: spec_fn(Bytes) -> Bytes, id: Bytes) -> bool {
    exists|t: Fields| #[trigger] identifier(h, t) == id
}
/// R9. Every keyring preimage starts with the resource id 0x02.
proof fn lemma_preimage_starts_with_resource_id(t: Fields)
    ensures
        preimage(t).len() >= 4,
        preimage(t)[0] == 0x02u8,
{
    assert(head(t.scope).len() == 4);
    assert(preimage(t)[0] == head(t.scope)[0]);
}
/// R9b. Under A_DIGEST_CR, an identifier computed from a preimage whose first byte is not 0x02
/// is never a keyring identifier. (The spec reserves 0x01 for the caching CMM, 0x02 for the
/// hierarchical keyring: aws-kms-hierarchical-keyring.md "Resource Identifier".)
proof fn lemma_other_resource_id_never_collides_under_cr(h: spec_fn(Bytes) -> Bytes, q: Bytes)
    requires
        cr(h),
        q.len() > 0,
        q[0] != 0x02u8,
    ensures
        !is_keyring_id(h, h(q)),
{
    if is_keyring_id(h, h(q)) {
        let t = choose|t: Fields| identifier(h, t) == h(q);
        assert(h(preimage(t)) == h(q));
        lemma_preimage_starts_with_resource_id(t);
        assert(preimage(t) == q);
        assert(false);
    }
}
/// A write to the cache. `KPut` is the keyring's put (:700-702, :943-945). `FPut` is any other
/// code that writes an entry of any kind under an identifier it computed as `h(q)`.
pub enum Op {
    KPut { t: Fields, p: int, now: Time, ttl: Dur },
    FPut { q: Bytes, e: Entry },
}
pub open spec fn apply(r: Range, h: spec_fn(Bytes) -> Bytes, c: Cache, op: Op) -> Cache {
    match op {
        Op::KPut { t, p, now, ttl } => match keyring_entry(r, p, now, ttl) {
            Some(e) => c.insert(identifier(h, t), e),
            None => c,
        },
        Op::FPut { q, e } => c.insert(h(q), e),
    }
}
pub open spec fn run(r: Range, h: spec_fn(Bytes) -> Bytes, c: Cache, ops: Seq<Op>) -> Cache
    decreases ops.len(),
{
    if ops.len() == 0 {
        c
    } else {
        run(r, h, apply(r, h, c, ops[0]), ops.drop_first())
    }
}
/// A_FOREIGN_RESOURCE_ID: a foreign write uses an identifier of a preimage with a first byte
/// other than 0x02. A keyring write has no condition.
pub open spec fn op_ok(op: Op) -> bool {
    match op {
        Op::KPut { .. } => true,
        Op::FPut { q, e } => q.len() > 0 && q[0] != 0x02u8,
    }
}
/// The invariant: at every keyring identifier the cache holds a BranchKey entry, if it holds any.
pub open spec fn branch_only(h: spec_fn(Bytes) -> Bytes, c: Cache) -> bool {
    forall|id: Bytes|
        #![trigger c.contains_key(id)]
        c.contains_key(id) && is_keyring_id(h, id) ==> c[id].kind is BranchKey
}
/// R10a. One write keeps the invariant (helper for R10b).
proof fn lemma_apply_preserves(
    r: Range,
    h: spec_fn(Bytes) -> Bytes,
    c: Cache,
    op: Op,
)
    requires
        cr(h),
        branch_only(h, c),
        op_ok(op),
    ensures
        branch_only(h, apply(r, h, c, op)),
{
    let c2 = apply(r, h, c, op);
    match op {
        Op::KPut { t, p, now, ttl } => {
            if keyring_entry(r, p, now, ttl) is Some {
                let id0 = identifier(h, t);
                assert forall|id: Bytes|
                    #![trigger c2.contains_key(id)]
                    c2.contains_key(id) && is_keyring_id(h, id) implies c2[id].kind is BranchKey by {
                    if id != id0 {
                        assert(c.contains_key(id));
                    }
                }
            }
        },
        Op::FPut { q, e } => {
            lemma_other_resource_id_never_collides_under_cr(h, q);
            assert forall|id: Bytes|
                    #![trigger c2.contains_key(id)]
                    c2.contains_key(id) && is_keyring_id(h, id) implies c2[id].kind is BranchKey by {
                assert(id != h(q));
                assert(c.contains_key(id));
            }
        },
    }
}
/// R10b. Any sequence of keyring puts and foreign puts (A_FOREIGN_RESOURCE_ID) keeps the
/// invariant, under A_DIGEST_CR, from any cache that satisfies it, in particular the empty cache.
proof fn lemma_run_preserves(
    r: Range,
    h: spec_fn(Bytes) -> Bytes,
    c: Cache,
    ops: Seq<Op>,
)
    requires
        cr(h),
        branch_only(h, c),
        forall|i: int| 0 <= i < ops.len() ==> op_ok(#[trigger] ops[i]),
    ensures
        branch_only(h, run(r, h, c, ops)),
    decreases ops.len(),
{
    if ops.len() > 0 {
        lemma_apply_preserves(r, h, c, ops[0]);
        let rest = ops.drop_first();
        assert forall|i: int| 0 <= i < rest.len() implies op_ok(#[trigger] rest[i]) by {
            assert(rest[i] == ops[i + 1]);
        }
        lemma_run_preserves(r, h, apply(r, h, c, ops[0]), rest);
    }
}
/// R10c. Start from an empty cache, apply any writes of the two kinds above (keyring puts, and
/// foreign puts under A_FOREIGN_RESOURCE_ID), and let a keyring look up an identifier it computed.
/// Then the model's lookup is not `Fail`: the kind check does not fire. Relative to A_DIGEST_CR
/// (an injective digest), A_FOREIGN_RESOURCE_ID, and the writer model `Op` (H_WRITERS). It says
/// nothing about writers outside `Op`.
proof fn theorem_kind_check_silent_under_A_DIGEST_CR_and_A_FOREIGN_RESOURCE_ID(
    r: Range,
    h: spec_fn(Bytes) -> Bytes,
    ops: Seq<Op>,
    t: Fields,
    now: Time,
    ttl: Dur,
)
    requires
        cr(h),
        forall|i: int| 0 <= i < ops.len() ==> op_ok(#[trigger] ops[i]),
    ensures
        !(lookup(run(r, h, Map::empty(), ops), identifier(h, t), now, ttl) is Fail),
{
    assert(branch_only(h, Map::<Bytes, Entry>::empty()));
    lemma_run_preserves(r, h, Map::empty(), ops);
    let c = run(r, h, Map::empty(), ops);
    let id = identifier(h, t);
    assert(is_keyring_id(h, id));
}
/// R10d. The hypotheses of R10c are satisfiable, so the theorem is not vacuous: the identity
/// function satisfies `cr`, and a concrete trace (a keyring put, then a foreign put with resource
/// id 0x01) ends with the keyring using its branch key. The foreign entry is in the resulting
/// cache with its own kind, so the foreign write is not a no-op in the model.
proof fn lemma_keyring_then_foreign_put_example()
    ensures
        ({
            let h = |x: Bytes| x;
            let t = Fields {
                scope: 0x01u8,
                partition: seq![0x70u8],
                name: seq![0x6eu8],
                branch_key_id: seq![0x6bu8],
                version: None,
            };
            let now = Time { secs: 1_700_000_000, nanos: 0 };
            let ttl = Dur { secs: 60, nanos: 0 };
            let ops = seq![
                Op::KPut { t: t, p: 7, now: now, ttl: ttl },
                Op::FPut {
                    q: seq![0x01u8, 0x00u8],
                    e: Entry {
                        kind: Kind::Encryption,
                        payload: 9,
                        creation: now,
                        expiry: now,
                    },
                },
            ];
            &&& cr(h)
            &&& forall|i: int| 0 <= i < ops.len() ==> op_ok(#[trigger] ops[i])
            &&& lookup(run(unix64(), h, Map::empty(), ops), identifier(h, t), now, ttl)
                == Lookup::UseKey(7)
            &&& run(unix64(), h, Map::empty(), ops).contains_key(seq![0x01u8, 0x00u8])
            &&& run(unix64(), h, Map::empty(), ops)[seq![0x01u8, 0x00u8]].kind is Encryption
        }),
{
    reveal_with_fuel(run, 3);
    lemma_unix64_fits();
    let h = |x: Bytes| x;
    let t = Fields {
        scope: 0x01u8,
        partition: seq![0x70u8],
        name: seq![0x6eu8],
        branch_key_id: seq![0x6bu8],
        version: None,
    };
    let now = Time { secs: 1_700_000_000, nanos: 0 };
    let ttl = Dur { secs: 60, nanos: 0 };
    let ops = seq![
        Op::KPut { t: t, p: 7, now: now, ttl: ttl },
        Op::FPut {
            q: seq![0x01u8, 0x00u8],
            e: Entry { kind: Kind::Encryption, payload: 9, creation: now, expiry: now },
        },
    ];
    assert(cr(h));
    assert(op_ok(ops[0]));
    assert(op_ok(ops[1]));
    assert(identifier(h, t) != seq![0x01u8, 0x00u8]) by {
        lemma_preimage_starts_with_resource_id(t);
    }
    theorem_gate_exact(unix64(), now, now, ttl);
}
/// R10e. Without A_FOREIGN_RESOURCE_ID the invariant is false: one foreign write of a wrong-kind
/// entry at a keyring identifier breaks it (R8b then shows the lookup fails closed). This is why
/// the hypothesis is named and not hidden.
proof fn lemma_foreign_hypothesis_is_needed(h: spec_fn(Bytes) -> Bytes, t: Fields, e: Entry)
    requires
        !(e.kind is BranchKey),
    ensures
        !branch_only(h, Map::<Bytes, Entry>::empty().insert(identifier(h, t), e)),
{
    let c = Map::<Bytes, Entry>::empty().insert(identifier(h, t), e);
    let id = identifier(h, t);
    assert(c.contains_key(id));
    assert(is_keyring_id(h, id));
    assert(!(c[id].kind is BranchKey));
}
/// R11. The kind check does not detect confusion between two keyrings, because both write
/// BranchKey. Two different configurations (T13, BUG-06) with the same preimage have the same
/// identifier; keyring B then finds keyring A's entry, and `as_branch_key_materials` returns `Ok`.
/// This proof does NOT mitigate BUG-06. The two tuples are the encrypt-scope pair of T13:
/// partition `a 00 b`, name `n` against partition `a`, name `b 00 n`, same branch key id.
proof fn lemma_kind_gate_blind_to_bug06(
    h: spec_fn(Bytes) -> Bytes,
    p: int,
    now: Time,
    ttl: Dur,
    r: Range,
)
    requires
        range_fits(r),
        time_wf(r, now),
        dur_wf(ttl),
        keyring_entry(r, p, now, ttl) is Some,
    ensures
        ({
            let a = Fields {
                scope: 0x01u8,
                partition: seq![0x61u8, 0x00u8, 0x62u8],
                name: seq![0x6eu8],
                branch_key_id: seq![0x6bu8],
                version: None,
            };
            let b = Fields {
                scope: 0x01u8,
                partition: seq![0x61u8],
                name: seq![0x62u8, 0x00u8, 0x6eu8],
                branch_key_id: seq![0x6bu8],
                version: None,
            };
            let e = keyring_entry(r, p, now, ttl)->Some_0;
            &&& a != b
            &&& identifier(h, a) == identifier(h, b)
            &&& lookup(Map::empty().insert(identifier(h, a), e), identifier(h, b), now, ttl)
                == Lookup::UseKey(p)
        }),
{
    let a = Fields {
        scope: 0x01u8,
        partition: seq![0x61u8, 0x00u8, 0x62u8],
        name: seq![0x6eu8],
        branch_key_id: seq![0x6bu8],
        version: None,
    };
    let b = Fields {
        scope: 0x01u8,
        partition: seq![0x61u8],
        name: seq![0x62u8, 0x00u8, 0x6eu8],
        branch_key_id: seq![0x6bu8],
        version: None,
    };
    assert(preimage(a) =~= preimage(b));
    assert(a.partition != b.partition);
    theorem_gate_exact(r, now, now, ttl);
}
// ============================================================
// SECTION 7: generate_partition_id (:626-639)
// ============================================================
/// uuid 1.27.0 `Builder::with_version(Random)`: `byte6 = (byte6 & 0x0f) | (4 << 4)` (builder.rs :813).
pub open spec fn fix_byte6(b: u8) -> u8 { ((b & 0x0fu8) | 0x40u8) as u8 }
/// uuid 1.27.0 `Builder::with_variant(RFC4122)`: `byte8 = (byte8 & 0x3f) | 0x80` (builder.rs :797).
pub open spec fn fix_byte8(b: u8) -> u8 { ((b & 0x3fu8) | 0x80u8) as u8 }
/// `uuid::Builder::from_random_bytes(bytes)` (builder.rs :534-538): the bytes with byte 6 and
/// byte 8 rewritten and the other fourteen bytes unchanged. (H_UUID_BUILDER)
pub open spec fn from_random_bytes(b: Seq<u8>) -> Seq<u8> {
    b.update(6, fix_byte6(b[6])).update(8, fix_byte8(b[8]))
}
pub enum GenErr {
    /// `Error::with_cause(Kind::Cryptographic, "failed to obtain entropy for partition-id v4 UUID", e)`.
    Entropy,
}
/// `generate_random_bytes(&mut [0u8; 16])`: either an error, or the buffer filled with 16 bytes.
/// `rng` is that outcome (A_RNG_FILL); its value is arbitrary.
pub open spec fn rng_wf(rng: Option<Seq<u8>>) -> bool {
    match rng {
        Some(b) => b.len() == 16,
        None => true,
    }
}
/// generate_partition_id :626-639.
pub open spec fn generate_partition_id(rng: Option<Seq<u8>>) -> Result<Seq<u8>, GenErr> {
    match rng {
        Some(b) => Ok(from_random_bytes(b)),
        None => Err(GenErr::Entropy),
    }
}
/// The bit facts behind R12, for one byte, by `bit_vector`.
proof fn lemma_version_and_variant_bits_after_rewrite(b: u8)
    ensures
        fix_byte6(b) >> 4u8 == 4u8,
        fix_byte6(b) & 0xf0u8 == 0x40u8,
        fix_byte6(b) & 0x0fu8 == b & 0x0fu8,
        fix_byte8(b) >> 6u8 == 2u8,
        fix_byte8(b) & 0xc0u8 == 0x80u8,
        fix_byte8(b) & 0x3fu8 == b & 0x3fu8,
{
    assert(((b & 0x0fu8) | 0x40u8) as u8 >> 4u8 == 4u8) by (bit_vector);
    assert(((b & 0x0fu8) | 0x40u8) as u8 & 0xf0u8 == 0x40u8) by (bit_vector);
    assert(((b & 0x0fu8) | 0x40u8) as u8 & 0x0fu8 == b & 0x0fu8) by (bit_vector);
    assert(((b & 0x3fu8) | 0x80u8) as u8 >> 6u8 == 2u8) by (bit_vector);
    assert(((b & 0x3fu8) | 0x80u8) as u8 & 0xc0u8 == 0x80u8) by (bit_vector);
    assert(((b & 0x3fu8) | 0x80u8) as u8 & 0x3fu8 == b & 0x3fu8) by (bit_vector);
}
/// R12. The default partition id, GIVEN H_UUID_BUILDER (the model of the `uuid` crate's rewrite of
/// bytes 6 and 8 is a reading of uuid 1.27.0, not proved here) and A_RNG_FILL. It is an error
/// exactly when the entropy source fails. On success it has 16 bytes, byte 6 has version nibble 4,
/// byte 8 has the RFC 4122 variant bits `10`, and every other bit is the random input. For every
/// value the entropy source can return.
proof fn theorem_model_partition_id_has_v4_bits(rng: Option<Seq<u8>>)
    requires
        rng_wf(rng),
    ensures
        (generate_partition_id(rng) is Ok) <==> (rng is Some),
        (generate_partition_id(rng) is Err) <==> (rng is None),
        generate_partition_id(rng) matches Ok(v) ==> {
            let b = rng->Some_0;
            &&& v.len() == 16
            &&& v[6] >> 4u8 == 4u8
            &&& v[8] >> 6u8 == 2u8
            &&& v[6] & 0xf0u8 == 0x40u8
            &&& v[8] & 0xc0u8 == 0x80u8
            &&& v[6] & 0x0fu8 == b[6] & 0x0fu8
            &&& v[8] & 0x3fu8 == b[8] & 0x3fu8
            &&& forall|i: int| 0 <= i < 16 && i != 6 && i != 8 ==> #[trigger] v[i] == b[i]
        },
{
    if rng is Some {
        let b = rng->Some_0;
        lemma_version_and_variant_bits_after_rewrite(b[6]);
        lemma_version_and_variant_bits_after_rewrite(b[8]);
    }
}
/// R12b. Two different random inputs that differ outside bytes 6 and 8, or in the low bits of
/// them, give different partition ids: the version and variant rewrite loses no random bit
/// except the 6 fixed ones (4 in byte 6, 2 in byte 8), so 122 of 128 bits survive.
proof fn lemma_partition_id_keeps_122_bits(b1: Seq<u8>, b2: Seq<u8>)
    requires
        b1.len() == 16,
        b2.len() == 16,
        from_random_bytes(b1) == from_random_bytes(b2),
    ensures
        forall|i: int| 0 <= i < 16 && i != 6 && i != 8 ==> #[trigger] b1[i] == b2[i],
        b1[6] & 0x0fu8 == b2[6] & 0x0fu8,
        b1[8] & 0x3fu8 == b2[8] & 0x3fu8,
{
    lemma_version_and_variant_bits_after_rewrite(b1[6]);
    lemma_version_and_variant_bits_after_rewrite(b2[6]);
    lemma_version_and_variant_bits_after_rewrite(b1[8]);
    lemma_version_and_variant_bits_after_rewrite(b2[8]);
    let v = from_random_bytes(b1);
    assert(v[6] == fix_byte6(b1[6]));
    assert(v[8] == fix_byte8(b1[8]));
    let w = from_random_bytes(b2);
    assert(w[6] == fix_byte6(b2[6]));
    assert(w[8] == fix_byte8(b2[8]));
    assert forall|i: int| 0 <= i < 16 && i != 6 && i != 8 implies #[trigger] b1[i] == b2[i] by {
        assert(v[i] == b1[i]);
        assert(w[i] == b2[i]);
    }
}
/// R13. The default partition id can contain a 0x00 byte (link to T13, BUG-06). T13's
/// NUL-free precondition is therefore not guaranteed for the default id.
proof fn lemma_default_partition_id_can_contain_nul()
    ensures
        ({
            let b = Seq::<u8>::new(16, |i: int| 0u8);
            let v = generate_partition_id(Some(b));
            &&& v is Ok
            &&& v->Ok_0.len() == 16
            &&& v->Ok_0[0] == 0u8
        }),
{
    let b = Seq::<u8>::new(16, |i: int| 0u8);
    assert(b.len() == 16);
    assert(rng_wf(Some(b)));
    theorem_model_partition_id_has_v4_bits(Some(b));
    assert(from_random_bytes(b)[0] == b[0]);
}
// ----- Executable model of the bit rewrite and of generate_partition_id -----
/// `uuid::Builder::from_random_bytes` on 16 bytes: byte 6 and byte 8 rewritten, in u8 arithmetic.
fn from_random_bytes_exec(b: [u8; 16]) -> (r: [u8; 16])
    ensures
        r@ == from_random_bytes(b@),
{
    let mut r = b;
    r[6] = (r[6] & 0x0f) | 0x40;
    r[8] = (r[8] & 0x3f) | 0x80;
    proof {
        assert(r@ =~= from_random_bytes(b@));
    }
    r
}
/// generate_partition_id with the entropy source as an argument. `None` is a failed
/// `generate_random_bytes`. The result is the model's, for every input.
fn generate_partition_id_exec(rng: Option<[u8; 16]>) -> (r: Result<Vec<u8>, GenErr>)
    ensures
        match rng {
            Some(b) => r is Ok && r->Ok_0@ == generate_partition_id(Some(b@))->Ok_0,
            None => r is Err,
        },
{
    match rng {
        Some(b) => {
            let a = from_random_bytes_exec(b);
            let mut v: Vec<u8> = Vec::new();
            let mut i: usize = 0;
            while i < 16
                invariant
                    i <= 16,
                    v@.len() == i,
                    forall|j: int| 0 <= j < i ==> v@[j] == a@[j],
                    a@.len() == 16,
                decreases 16 - i,
            {
                v.push(a[i]);
                i += 1;
            }
            proof {
                assert(v@ =~= a@);
            }
            Ok(v)
        },
        None => Err(GenErr::Entropy),
    }
}
// TAIL
} // verus!
fn main() {}
