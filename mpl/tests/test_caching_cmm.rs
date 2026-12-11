// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Covers only the `CachingCmm` behavior the shared test server can't reach:
//! the Rust builder setters and getters, the handle name, and custom caches and CMMs.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use aws_crypto_mpl::Error;
use aws_crypto_mpl::cmc::{
    Cmc, DeleteCacheEntryInput, DeleteCacheEntryOutput, GetCacheEntryInput, GetCacheEntryOutput,
    LocalCmc, PutCacheEntryInput, PutCacheEntryOutput, SharedCmc, UpdateUsageMetadataInput,
    UpdateUsageMetadataOutput,
};
use aws_crypto_mpl::cmm::{
    CachingCmm, Cmm, DecryptMaterialsInput, DecryptMaterialsOutput, DefaultCmm,
    GetEncryptionMaterialsInput, GetEncryptionMaterialsOutput, MAX_LIMIT_BYTES, MAX_LIMIT_MESSAGES,
    SharedCmm,
};
use aws_crypto_mpl::keyring::RawAesKeyring;
use aws_crypto_mpl::shared::IntoShared;
use aws_crypto_mpl::types::{
    AesWrappingAlg, AlgorithmSuiteId, CommitmentPolicy, EncryptedDataKey, EncryptionContext,
    EncryptionMaterials, EsdkAlgorithmSuiteId, EsdkCommitmentPolicy,
};

const POLICY: CommitmentPolicy =
    CommitmentPolicy::Esdk(EsdkCommitmentPolicy::RequireEncryptRequireDecrypt);
const FORBID_POLICY: CommitmentPolicy =
    CommitmentPolicy::Esdk(EsdkCommitmentPolicy::ForbidEncryptAllowDecrypt);
const SUITE: AlgorithmSuiteId =
    AlgorithmSuiteId::Esdk(EsdkAlgorithmSuiteId::AlgAes256GcmHkdfSha512CommitKey);
const NO_KDF_SUITE: AlgorithmSuiteId =
    AlgorithmSuiteId::Esdk(EsdkAlgorithmSuiteId::AlgAes256GcmIv12Tag16NoKdf);
const TTL: Duration = Duration::from_secs(60);

fn keyring() -> RawAesKeyring {
    RawAesKeyring::builder()
        .key_namespace("ns")
        .key_name("name")
        .wrapping_key(vec![9u8; 32])
        .wrapping_alg(AesWrappingAlg::AlgAes256GcmIv12Tag16)
        .build()
        .unwrap()
}

fn local_cache() -> LocalCmc {
    LocalCmc::builder().entry_capacity(10).build().unwrap()
}

/// Counts the calls that reach the default CMM it wraps.
/// Clones share the counters.
#[derive(Clone)]
struct CountingCmm {
    inner: SharedCmm,
    /// Asks the default CMM for this suite instead of the requested one.
    suite: Option<AlgorithmSuiteId>,
    encrypt_calls: Arc<AtomicUsize>,
    decrypt_calls: Arc<AtomicUsize>,
}

impl CountingCmm {
    fn new() -> Self {
        Self {
            inner: SharedCmm::new(DefaultCmm::new(keyring())),
            suite: None,
            encrypt_calls: Arc::default(),
            decrypt_calls: Arc::default(),
        }
    }
}

#[async_trait]
impl Cmm for CountingCmm {
    async fn get_encryption_materials(
        &self,
        input: GetEncryptionMaterialsInput,
    ) -> Result<GetEncryptionMaterialsOutput, Error> {
        self.encrypt_calls.fetch_add(1, Ordering::SeqCst);
        self.inner
            .get_encryption_materials()
            .set_encryption_context(Some(input.encryption_context().clone()))
            .commitment_policy(input.commitment_policy())
            .set_algorithm_suite_id(self.suite.or(input.algorithm_suite_id()))
            .set_required_encryption_context_keys(Some(
                input.required_encryption_context_keys().clone(),
            ))
            .set_max_plaintext_length(input.max_plaintext_length())
            .send()
            .await
    }

    async fn decrypt_materials(
        &self,
        input: DecryptMaterialsInput,
    ) -> Result<DecryptMaterialsOutput, Error> {
        self.decrypt_calls.fetch_add(1, Ordering::SeqCst);
        self.inner
            .decrypt_materials()
            .algorithm_suite_id(input.algorithm_suite_id())
            .commitment_policy(input.commitment_policy())
            .set_encrypted_data_keys(Some(input.encrypted_data_keys().to_vec()))
            .set_encryption_context(Some(input.encryption_context().clone()))
            .set_reproduced_encryption_context(input.reproduced_encryption_context().cloned())
            .send()
            .await
    }
}

fn caching(counter: &CountingCmm, cache: impl IntoShared<SharedCmc>) -> CachingCmm {
    CachingCmm::builder()
        .underlying_cmm(counter.clone())
        .cache(cache)
        .cache_limit_ttl(TTL)
        .build()
        .unwrap()
}

async fn encrypt(
    cmm: &CachingCmm,
    ec: EncryptionContext,
    suite: Option<AlgorithmSuiteId>,
    len: Option<u64>,
) -> EncryptionMaterials {
    // The no-KDF suite is non-committing.
    let policy = if suite == Some(NO_KDF_SUITE) {
        FORBID_POLICY
    } else {
        POLICY
    };
    cmm.get_encryption_materials()
        .set_encryption_context(Some(ec))
        .commitment_policy(policy)
        .set_algorithm_suite_id(suite)
        .set_max_plaintext_length(len)
        .send()
        .await
        .unwrap()
        .into_encryption_materials()
}

/// The test server sets each field with its `set_` setter and reads no getter.
#[test]
fn builder_setters_and_getters() {
    let cmm = CachingCmm::builder()
        .underlying_cmm(DefaultCmm::new(keyring()))
        .cache(local_cache())
        .cache_limit_ttl(TTL)
        .partition_id("partition")
        .limit_bytes(10)
        .limit_messages(2)
        .build()
        .unwrap();
    assert_eq!(cmm.partition_id(), "partition");
    assert_eq!(cmm.cache_limit_ttl(), TTL);
    assert_eq!(cmm.limit_bytes(), 10);
    assert_eq!(cmm.limit_messages(), 2);

    let defaults = CachingCmm::builder()
        .keyring(keyring())
        .cache(local_cache())
        .cache_limit_ttl(TTL)
        .build()
        .unwrap();
    assert_eq!(defaults.limit_bytes(), MAX_LIMIT_BYTES);
    assert_eq!(defaults.limit_messages(), MAX_LIMIT_MESSAGES);
}

/// The test server's byte limit is a signed 64-bit number, so it can't exceed this one.
#[test]
fn build_with_too_many_bytes_fails() {
    let err = CachingCmm::builder()
        .keyring(keyring())
        .cache(local_cache())
        .cache_limit_ttl(TTL)
        .limit_bytes(MAX_LIMIT_BYTES + 1)
        .build()
        .unwrap_err();
    assert!(err.is_validation(), "{err:?}");
}

/// The test server never reads a CMM's name.
#[test]
fn a_handle_keeps_the_caching_name() {
    let cmm = caching(&CountingCmm::new(), local_cache());
    assert_eq!(cmm.name(), "caching");
    assert_eq!(SharedCmm::new(cmm).name(), "caching");
}

/// Needs a cache that records reads.
#[tokio::test]
async fn requests_that_bypass_the_cache_do_not_read_it() {
    let gets = Arc::new(Mutex::new(Vec::new()));
    let recorder = RecordingCmc {
        inner: SharedCmc::new(local_cache()),
        gets: gets.clone(),
    };
    let counter = CountingCmm::new();
    let cmm = CachingCmm::builder()
        .underlying_cmm(counter.clone())
        .cache(recorder)
        .cache_limit_ttl(TTL)
        .limit_bytes(10)
        .build()
        .unwrap();
    // Unknown length.
    encrypt(&cmm, EncryptionContext::new(), Some(SUITE), None).await;
    // No key derivation.
    encrypt(&cmm, EncryptionContext::new(), Some(NO_KDF_SUITE), Some(1)).await;
    // Longer than limit_bytes.
    encrypt(&cmm, EncryptionContext::new(), Some(SUITE), Some(11)).await;
    assert!(gets.lock().unwrap().is_empty());
    assert_eq!(counter.encrypt_calls.load(Ordering::SeqCst), 3);
}

/// Needs an underlying CMM that picks a suite with no key derivation itself.
#[tokio::test]
async fn no_kdf_materials_from_the_underlying_cmm_are_not_cached() {
    let counter = CountingCmm {
        suite: Some(NO_KDF_SUITE),
        ..CountingCmm::new()
    };
    let cmm = caching(&counter, local_cache());
    for _ in 0..2 {
        let materials = cmm
            .get_encryption_materials()
            .set_encryption_context(Some(EncryptionContext::new()))
            .commitment_policy(FORBID_POLICY)
            .max_plaintext_length(1u64)
            .send()
            .await
            .unwrap()
            .into_encryption_materials();
        assert_eq!(materials.algorithm_suite_id(), NO_KDF_SUITE);
    }
    assert_eq!(counter.encrypt_calls.load(Ordering::SeqCst), 2);
}

/// Records each identifier the caching CMM reads, then delegates to a `LocalCmc`.
struct RecordingCmc {
    inner: SharedCmc,
    gets: Arc<Mutex<Vec<Vec<u8>>>>,
}

#[async_trait]
impl Cmc for RecordingCmc {
    async fn put_cache_entry(
        &self,
        input: PutCacheEntryInput,
    ) -> Result<PutCacheEntryOutput, Error> {
        let (id, entry) = input.into_parts();
        self.inner
            .put_cache_entry()
            .identifier(id)
            .entry(entry)
            .send()
            .await
    }

    async fn get_cache_entry(
        &self,
        input: GetCacheEntryInput,
    ) -> Result<GetCacheEntryOutput, Error> {
        self.gets.lock().unwrap().push(input.identifier().to_vec());
        self.inner
            .get_cache_entry()
            .identifier(input.into_identifier())
            .send()
            .await
    }

    async fn delete_cache_entry(
        &self,
        input: DeleteCacheEntryInput,
    ) -> Result<DeleteCacheEntryOutput, Error> {
        self.inner
            .delete_cache_entry()
            .identifier(input.into_identifier())
            .send()
            .await
    }

    async fn update_usage_metadata(
        &self,
        input: UpdateUsageMetadataInput,
    ) -> Result<UpdateUsageMetadataOutput, Error> {
        self.inner
            .update_usage_metadata()
            .identifier(input.identifier().to_vec())
            .bytes_used(input.bytes_used())
            .send()
            .await
    }
}

async fn decrypt(
    cmm: &CachingCmm,
    edks: Vec<EncryptedDataKey>,
    ec: EncryptionContext,
    reproduced: Option<EncryptionContext>,
) -> Result<DecryptMaterialsOutput, Error> {
    cmm.decrypt_materials()
        .algorithm_suite_id(SUITE)
        .commitment_policy(POLICY)
        .set_encrypted_data_keys(Some(edks))
        .set_encryption_context(Some(ec))
        .set_reproduced_encryption_context(reproduced)
        .send()
        .await
}

/// Returns the last entry put for every identifier, so an encrypt lookup
/// can find decryption materials and a decrypt lookup encryption materials.
#[derive(Default)]
struct LastEntryCmc {
    last: Mutex<Option<PutCacheEntryInput>>,
}

#[async_trait]
impl Cmc for LastEntryCmc {
    async fn put_cache_entry(
        &self,
        input: PutCacheEntryInput,
    ) -> Result<PutCacheEntryOutput, Error> {
        *self.last.lock().unwrap() = Some(input);
        Ok(PutCacheEntryOutput::default())
    }

    async fn get_cache_entry(
        &self,
        _input: GetCacheEntryInput,
    ) -> Result<GetCacheEntryOutput, Error> {
        let entry = self
            .last
            .lock()
            .unwrap()
            .clone()
            .map(|put| put.into_parts().1);
        GetCacheEntryOutput::builder().set_entry(entry).build()
    }

    async fn delete_cache_entry(
        &self,
        _input: DeleteCacheEntryInput,
    ) -> Result<DeleteCacheEntryOutput, Error> {
        Ok(DeleteCacheEntryOutput::default())
    }

    async fn update_usage_metadata(
        &self,
        _input: UpdateUsageMetadataInput,
    ) -> Result<UpdateUsageMetadataOutput, Error> {
        Ok(UpdateUsageMetadataOutput::default())
    }
}

#[tokio::test]
async fn cached_materials_of_the_other_kind_are_not_used() {
    let counter = CountingCmm::new();
    let cmm = caching(&counter, LastEntryCmc::default());
    let enc = encrypt(&cmm, EncryptionContext::new(), Some(SUITE), Some(1)).await;
    decrypt(
        &cmm,
        enc.encrypted_data_keys().to_vec(),
        EncryptionContext::new(),
        None,
    )
    .await
    .unwrap();
    encrypt(&cmm, EncryptionContext::new(), Some(SUITE), Some(1)).await;
    assert_eq!(counter.encrypt_calls.load(Ordering::SeqCst), 2);
    assert_eq!(counter.decrypt_calls.load(Ordering::SeqCst), 1);
}
