// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! One Required Encryption Context CMM shared by many OS threads.
//!
//! Each thread runs its own single-threaded tokio runtime and does encrypt
//! materials, then decrypt materials, through the same `SharedCmm`. The CMM sits
//! over a Default CMM and a raw AES keyring, so every encrypt makes a new random
//! data key and wraps it under a new random 12-byte AES-GCM IV.
//!
//! The suite checks three things under real threads:
//! - every decrypt gets back the data key its own encrypt made, so no thread
//!   sees another thread's materials;
//! - no two encrypts make the same data key or the same wrapping IV, because a
//!   repeated AES-GCM key and IV pair lets an attacker forge and read messages;
//! - a request that lacks a required key fails while other threads succeed,
//!   so the check holds no state between requests.
//!
//! This is local because the test server sends one request at a time, and it
//! cannot see data keys or IVs.

use std::collections::HashSet;
use std::sync::Arc;
use std::thread;

use aws_crypto_mpl::cmm::{RequiredEncryptionContextCmm, SharedCmm};
use aws_crypto_mpl::keyring::RawAesKeyring;
use aws_crypto_mpl::types::{
    AesWrappingAlg, AlgorithmSuiteId, CommitmentPolicy, EncryptionContext, EsdkAlgorithmSuiteId,
    EsdkCommitmentPolicy,
};

const THREADS: usize = 8;
const ITERS_PER_THREAD: usize = 32;
const REQUIRED_KEY: &str = "purpose";
const REQUIRED_VALUE: &str = "test";
const IV_LENGTH: usize = 12;

fn suite() -> AlgorithmSuiteId {
    AlgorithmSuiteId::Esdk(EsdkAlgorithmSuiteId::AlgAes256GcmHkdfSha512CommitKey)
}

fn policy() -> CommitmentPolicy {
    CommitmentPolicy::Esdk(EsdkCommitmentPolicy::RequireEncryptRequireDecrypt)
}

fn shared_cmm() -> SharedCmm {
    let keyring = RawAesKeyring::builder()
        .key_namespace("concurrency")
        .key_name("required-ec")
        .wrapping_key(vec![0x2A; 32])
        .wrapping_alg(AesWrappingAlg::AlgAes256GcmIv12Tag16)
        .build()
        .unwrap();
    SharedCmm::new(
        RequiredEncryptionContextCmm::builder()
            .keyring(keyring)
            .required_encryption_context_keys(REQUIRED_KEY)
            .build()
            .unwrap(),
    )
}

/// What one encrypt made: its data key and the wrapping IV of its encrypted data key.
struct Made {
    data_key: Vec<u8>,
    iv: Vec<u8>,
}

/// Encrypt materials, then decrypt materials with the encrypted data key and
/// the required pair only in the reproduced encryption context, as the message
/// header leaves it out. Panics if decrypt gets a different data key.
async fn round_trip(cmm: &SharedCmm, thread_id: usize, iter: usize) -> Made {
    let materials = cmm
        .get_encryption_materials()
        .encryption_context(REQUIRED_KEY, REQUIRED_VALUE)
        .encryption_context("thread", thread_id.to_string())
        .commitment_policy(policy())
        .algorithm_suite_id(suite())
        .send()
        .await
        .unwrap()
        .into_encryption_materials();
    let data_key = materials.plaintext_data_key().unwrap().as_bytes().to_vec();
    let [edk] = materials.encrypted_data_keys() else {
        panic!("expected one encrypted data key");
    };
    let info = edk.key_provider_info();
    let iv = info[info.len() - IV_LENGTH..].to_vec();

    let mut stored = EncryptionContext::new();
    stored.insert("thread", thread_id.to_string());
    let mut reproduced = EncryptionContext::new();
    reproduced.insert(REQUIRED_KEY, REQUIRED_VALUE);
    let output = cmm
        .decrypt_materials()
        .algorithm_suite_id(suite())
        .commitment_policy(policy())
        .encrypted_data_keys(edk.clone())
        .set_encryption_context(Some(stored))
        .set_reproduced_encryption_context(Some(reproduced))
        .send()
        .await
        .unwrap();
    let decrypted = output.decryption_materials().plaintext_data_key().unwrap();
    assert_eq!(
        decrypted.as_bytes(),
        data_key.as_slice(),
        "thread {thread_id} round trip {iter} decrypted another data key"
    );
    Made { data_key, iv }
}

/// Run `body` on `THREADS` OS threads, each with its own runtime, and collect what they return.
fn on_threads<T: Send + 'static>(
    body: impl Fn(SharedCmm, usize) -> T + Send + Sync + 'static,
) -> Vec<T> {
    let cmm = shared_cmm();
    let body = Arc::new(body);
    let handles: Vec<_> = (0..THREADS)
        .map(|thread_id| {
            let cmm = cmm.clone();
            let body = Arc::clone(&body);
            thread::spawn(move || body(cmm, thread_id))
        })
        .collect();
    handles.into_iter().map(|h| h.join().unwrap()).collect()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
}

#[test]
fn concurrent_round_trips_get_their_own_unique_data_keys_and_ivs() {
    let made: Vec<Made> = on_threads(|cmm, thread_id| {
        let rt = runtime();
        (0..ITERS_PER_THREAD)
            .map(|iter| rt.block_on(round_trip(&cmm, thread_id, iter)))
            .collect::<Vec<_>>()
    })
    .into_iter()
    .flatten()
    .collect();

    let total = THREADS * ITERS_PER_THREAD;
    assert_eq!(made.len(), total);
    let data_keys: HashSet<&[u8]> = made.iter().map(|m| m.data_key.as_slice()).collect();
    assert_eq!(
        data_keys.len(),
        total,
        "two encrypts made the same data key"
    );
    let ivs: HashSet<&[u8]> = made.iter().map(|m| m.iv.as_slice()).collect();
    assert_eq!(ivs.len(), total, "two encrypts used the same wrapping IV");
}

#[test]
fn concurrent_request_without_required_key_fails_while_others_succeed() {
    let results = on_threads(|cmm, thread_id| {
        let rt = runtime();
        (0..ITERS_PER_THREAD)
            .map(|iter| {
                rt.block_on(async {
                    // odd threads leave out the required key: fails
                    // even threads give it: succeeds
                    let request = cmm
                        .get_encryption_materials()
                        .encryption_context("thread", thread_id.to_string())
                        .commitment_policy(policy())
                        .algorithm_suite_id(suite());
                    let request = if thread_id % 2 == 0 {
                        request.encryption_context(REQUIRED_KEY, REQUIRED_VALUE)
                    } else {
                        request
                    };
                    let result = request.send().await;
                    (thread_id, iter, result)
                })
            })
            .collect::<Vec<_>>()
    });

    for (thread_id, iter, result) in results.into_iter().flatten() {
        if thread_id % 2 == 0 {
            let materials = result
                .unwrap_or_else(|e| panic!("thread {thread_id} round {iter}: {e:?}"))
                .into_encryption_materials();
            assert!(
                materials
                    .required_encryption_context_keys()
                    .contains(REQUIRED_KEY)
            );
        } else {
            let err = result.expect_err("request without the required key succeeded");
            assert!(err.is_encryption_context_mismatch(), "{err:?}");
        }
    }
}
