// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! AWS KMS discovery keyring tests that the shared test-server suite doesn't have:
//! the Rust getters, setters, `name` and `Debug`.

#![cfg(feature = "kms")]

use aws_crypto_mpl::aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_crypto_mpl::keyring::{AwsKmsDiscoveryKeyring, DiscoveryFilter, SharedKeyring};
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
