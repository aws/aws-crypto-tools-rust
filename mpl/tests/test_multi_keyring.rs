// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Multi-keyring tests for what the shared test server tests can't check.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use aws_crypto_mpl::keyring::{
    Keyring, MultiKeyring, OnDecryptInput, OnDecryptOutput, OnEncryptInput, OnEncryptOutput,
    RawAesKeyring, SharedKeyring,
};
use aws_crypto_mpl::shared::IntoShared;
use aws_crypto_mpl::types::AesWrappingAlg;
use aws_crypto_mpl::types::{
    AlgorithmSuiteId, DecryptionMaterials, EncryptionContext, EsdkAlgorithmSuiteId,
    PlaintextDataKey,
};
use aws_crypto_mpl::{Error, async_trait};

const SUITE: AlgorithmSuiteId =
    AlgorithmSuiteId::Esdk(EsdkAlgorithmSuiteId::AlgAes256GcmIv12Tag16NoKdf);

fn dec_materials(pdk: Option<Vec<u8>>) -> DecryptionMaterials {
    let mut ec = EncryptionContext::new();
    ec.insert("keyA", "valA");
    DecryptionMaterials::builder()
        .algorithm_suite_id(SUITE)
        .set_encryption_context(Some(ec))
        .set_plaintext_data_key(pdk.map(PlaintextDataKey::new))
        .build()
        .unwrap()
}

fn aes(name: &str, byte: u8) -> RawAesKeyring {
    RawAesKeyring::builder()
        .key_namespace("multi-namespace")
        .key_name(name)
        .wrapping_key(vec![byte; 32])
        .wrapping_alg(AesWrappingAlg::AlgAes256GcmIv12Tag16)
        .build()
        .unwrap()
}

/// A keyring that counts its `on_decrypt` calls and fails each one.
struct CountingKeyring(Arc<AtomicUsize>);

#[async_trait]
impl Keyring for CountingKeyring {
    async fn on_encrypt(&self, _input: OnEncryptInput) -> Result<OnEncryptOutput, Error> {
        Err(Error::cryptographic("the wrapping key is unusable"))
    }

    async fn on_decrypt(&self, _input: OnDecryptInput) -> Result<OnDecryptOutput, Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(Error::cryptographic("the wrapping key is unusable"))
    }
}

// The test server can't count a keyring's calls.
#[tokio::test]
async fn decrypt_with_a_data_key_already_present_fails_before_any_keyring() {
    let calls = Arc::new(AtomicUsize::new(0));
    let k = MultiKeyring::builder()
        .generator(SharedKeyring::new(CountingKeyring(calls.clone())))
        .build()
        .unwrap();
    let err = k
        .on_decrypt()
        .materials(dec_materials(Some(vec![0u8; 32])))
        .set_encrypted_data_keys(Some(Vec::new()))
        .send()
        .await
        .unwrap_err();
    assert!(err.is_invalid_materials(), "{err:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

// The test server builds the keyring from `Option`s and never reads it back.
#[test]
fn the_builder_setters_and_getters() {
    let k = MultiKeyring::builder()
        .generator(aes("gen", 1))
        .child_keyrings(aes("child1", 2))
        .child_keyrings(aes("child2", 3))
        .build()
        .unwrap();
    assert_eq!(k.name(), "multi");
    let shared: SharedKeyring = k.clone().into_shared();
    assert_eq!(shared.name(), "multi");
    assert_eq!(
        k.generator().map(SharedKeyring::name).as_deref(),
        Some("multi-namespace/gen")
    );
    let children: Vec<_> = k.child_keyrings().iter().map(SharedKeyring::name).collect();
    assert_eq!(
        children,
        ["multi-namespace/child1", "multi-namespace/child2"]
    );
    assert_eq!(
        format!("{k:?}"),
        r#"MultiKeyring { generator: Some("multi-namespace/gen"), child_keyrings: ["multi-namespace/child1", "multi-namespace/child2"] }"#
    );
    assert!(format!("{:?}", MultiKeyring::builder()).contains("MultiKeyringBuilder"));
}
