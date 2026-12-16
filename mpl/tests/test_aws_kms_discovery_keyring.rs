// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! AWS KMS discovery keyring tests that the shared test-server suite doesn't have:
//! the Rust getters, setters, `name`, `Debug` and error messages.

#![cfg(feature = "kms")]

use aws_crypto_mpl::Error;
use aws_crypto_mpl::aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_crypto_mpl::keyring::{AwsKmsDiscoveryKeyring, DiscoveryFilter, SharedKeyring};
use aws_crypto_mpl::types::{
    AlgorithmSuiteId, DecryptionMaterials, EncryptedDataKey, EncryptionContext,
    EsdkAlgorithmSuiteId,
};
use aws_sdk_kms::Client as KmsClient;

fn kms_client() -> KmsClient {
    KmsClient::new(
        &SdkConfig::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-west-2"))
            .build(),
    )
}

fn filter() -> DiscoveryFilter {
    DiscoveryFilter::builder()
        .account_ids("111122223333")
        .partition("aws")
        .build()
        .unwrap()
}

// The test server has no call that reads Rust getters, `name` or `Debug`.
#[tokio::test]
async fn builder_setters_and_getters() {
    let builder = AwsKmsDiscoveryKeyring::builder()
        .kms_client(kms_client())
        .discovery_filter(filter())
        .grant_tokens("first")
        .grant_tokens("second");
    assert!(builder.get_kms_client().is_some());
    assert_eq!(builder.get_discovery_filter().as_ref(), Some(&filter()));
    assert_eq!(
        builder.get_grant_tokens().as_deref(),
        Some(&["first".to_string(), "second".to_string()][..])
    );

    let keyring = builder.build().await.unwrap();
    assert_eq!(keyring.discovery_filter(), Some(&filter()));
    assert_eq!(keyring.grant_tokens(), ["first", "second"]);
    assert_eq!(keyring.name(), "aws-kms-discovery");
    assert_eq!(SharedKeyring::new(keyring.clone()).name(), keyring.name());

    let debug = format!("{keyring:?}");
    assert!(debug.contains("111122223333"), "{debug}");
    assert!(
        !debug.contains("first"),
        "Debug shows a grant token: {debug}"
    );

    let keyring = AwsKmsDiscoveryKeyring::builder()
        .kms_client(kms_client())
        .build()
        .await
        .unwrap();
    assert_eq!(keyring.discovery_filter(), None);
    assert!(keyring.grant_tokens().is_empty());
}

// The test server has no call that reads Rust getters.
#[test]
fn discovery_filter_builder_getters() {
    let builder = DiscoveryFilter::builder()
        .account_ids("111122223333")
        .account_ids("444455556666")
        .partition("aws");
    assert_eq!(
        builder.get_account_ids().as_deref(),
        Some(&["111122223333".to_string(), "444455556666".to_string()][..])
    );
    assert_eq!(builder.get_partition().as_deref(), Some("aws"));
}

fn edk(key_provider_id: &str, key_provider_info: &str) -> EncryptedDataKey {
    EncryptedDataKey::builder()
        .key_provider_id(key_provider_id)
        .key_provider_info(key_provider_info.as_bytes().to_vec())
        .ciphertext(vec![1])
        .build()
        .unwrap()
}

/// The error from OnDecrypt when `keyring` decrypts no encrypted data key in `edks`.
async fn on_decrypt_err(keyring: AwsKmsDiscoveryKeyring, edks: Vec<EncryptedDataKey>) -> Error {
    let materials = DecryptionMaterials::builder()
        .algorithm_suite_id(AlgorithmSuiteId::Esdk(
            EsdkAlgorithmSuiteId::AlgAes256GcmIv12Tag16NoKdf,
        ))
        .set_encryption_context(Some(EncryptionContext::new()))
        .build()
        .unwrap();
    SharedKeyring::new(keyring)
        .on_decrypt()
        .materials(materials)
        .set_encrypted_data_keys(Some(edks))
        .send()
        .await
        .unwrap_err()
}

// The test server checks the error kind, not the Rust error message.
#[tokio::test]
async fn no_matching_data_key_message_names_the_discovery_filter_only_when_there_is_one() {
    let with_filter = AwsKmsDiscoveryKeyring::builder()
        .kms_client(kms_client())
        .discovery_filter(filter())
        .build()
        .await
        .unwrap();
    let other_account = edk("aws-kms", "arn:aws:kms:us-west-2:999999999999:key/other");
    let err = on_decrypt_err(with_filter, vec![other_account]).await;
    assert!(err.message().contains("discovery filter"), "{err}");

    let without_filter = AwsKmsDiscoveryKeyring::builder()
        .kms_client(kms_client())
        .build()
        .await
        .unwrap();
    let err = on_decrypt_err(without_filter, vec![edk("raw-aes", "info")]).await;
    assert!(err.message().contains("key provider ID aws-kms"), "{err}");
}
