// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Decrypts a message with an AWS KMS discovery keyring.
//!
//! A discovery keyring has no KMS key of its own, so it can't encrypt.
//! On decrypt, it asks AWS KMS to decrypt each encrypted data key with the KMS key that wrapped it.
//! A discovery filter limits that to KMS keys in your accounts.
//!
//! Requires AWS credentials and access to the AWS KMS key below.

use aws_esdk::keyring::{AwsKmsDiscoveryKeyring, AwsKmsKeyring, DiscoveryFilter};
use aws_esdk::types::EncryptionContext;
use aws_esdk::{aws_config, aws_sdk_kms};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The AWS Crypto Tools CI test key and its account.
    // Replace them with your own KMS key ARN and account.
    let kms_key_arn = "arn:aws:kms:us-west-2:658956600833:key/b3537ef1-d8dc-4780-9f5a-55776cbb2f7f";
    let account_id = "658956600833";

    // The KMS client must be in the key's region.
    let sdk_config = aws_config::defaults(aws_config::BehaviorVersion::latest())
        .region(aws_config::Region::new("us-west-2"))
        .load()
        .await;
    let kms = aws_sdk_kms::Client::new(&sdk_config);

    // A discovery keyring can't encrypt, so an AWS KMS keyring encrypts the message.
    let encrypt_keyring = AwsKmsKeyring::builder()
        .kms_key_id(kms_key_arn)
        .kms_client(kms.clone())
        .build()
        .await?;

    let plaintext = b"Hello World";

    // The encryption context is authenticated, not encrypted, and is bound to the message.
    let encryption_context =
        EncryptionContext::from([("purpose", "example"), ("is not", "secret")]);

    let esdk = aws_esdk::Client::default();

    let encrypted = esdk
        .encrypt()
        .plaintext(plaintext)
        .set_encryption_context(Some(encryption_context.clone()))
        .keyring(encrypt_keyring)
        .send()
        .await?;

    // Decrypt only encrypted data keys that a KMS key in this account and partition wrapped.
    let discovery_filter = DiscoveryFilter::builder()
        .account_ids(account_id)
        .partition("aws")
        .build()?;

    // Decrypt calls Decrypt on the KMS key that wrapped each encrypted data key,
    // so the caller needs kms:Decrypt on it.
    let discovery_keyring = AwsKmsDiscoveryKeyring::builder()
        .kms_client(kms.clone())
        .discovery_filter(discovery_filter)
        .build()
        .await?;

    let decrypted = esdk
        .decrypt()
        .ciphertext(encrypted.ciphertext())
        .set_encryption_context(Some(encryption_context.clone()))
        .keyring(discovery_keyring)
        .send()
        .await?;
    assert_eq!(
        decrypted.plaintext(),
        plaintext,
        "Decryption failed: plaintext mismatch"
    );

    // A filter for another account matches none of the encrypted data keys, so decrypt fails.
    let other_account_filter = DiscoveryFilter::builder()
        .account_ids("888888888888")
        .partition("aws")
        .build()?;
    let other_account_keyring = AwsKmsDiscoveryKeyring::builder()
        .kms_client(kms)
        .discovery_filter(other_account_filter)
        .build()
        .await?;
    let result = esdk
        .decrypt()
        .ciphertext(encrypted.ciphertext())
        .set_encryption_context(Some(encryption_context))
        .keyring(other_account_keyring)
        .send()
        .await;
    assert!(
        result.is_err(),
        "a discovery filter for another account must not decrypt, got {result:?}"
    );

    println!("Success! Encryption and decryption completed successfully.");
    Ok(())
}
