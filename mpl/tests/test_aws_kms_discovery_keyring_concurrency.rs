// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! One AWS KMS discovery keyring shared by many threads at once.
//!
//! The fake AWS KMS answers each `Decrypt` with the request's own ciphertext as the plaintext,
//! and the request's own `KeyId`. Every encrypted data key has a different ciphertext and key ARN,
//! so a decrypt that gets another thread's data key fails its check.

#![cfg(feature = "kms")]

use aws_crypto_mpl::keyring::{AwsKmsDiscoveryKeyring, SharedKeyring};
use aws_crypto_mpl::types::{
    AlgorithmSuiteId, DecryptionMaterials, EncryptedDataKey, EncryptionContext,
    EsdkAlgorithmSuiteId,
};
use aws_sdk_kms::Client as KmsClient;
use aws_smithy_runtime_api::client::http::{
    HttpConnector, HttpConnectorFuture, SharedHttpConnector, http_client_fn,
};
use aws_smithy_runtime_api::client::orchestrator::HttpRequest;
use aws_smithy_runtime_api::http::{Response, StatusCode};
use aws_smithy_types::body::SdkBody;
use aws_smithy_types::retry::RetryConfig;

const SUITE: AlgorithmSuiteId =
    AlgorithmSuiteId::Esdk(EsdkAlgorithmSuiteId::AlgAes256GcmIv12Tag16NoKdf);
const THREADS: u8 = 8;
const DECRYPTS_PER_THREAD: u8 = 32;

/// The string value of `"field":"..."` in a JSON body.
fn json_string<'a>(body: &'a str, field: &str) -> &'a str {
    let start = body.find(&format!("\"{field}\":\"")).unwrap() + field.len() + 4;
    let len = body[start..].find('"').unwrap();
    &body[start..start + len]
}

/// Answers each `Decrypt` with its own `CiphertextBlob` as `Plaintext`, and its own `KeyId`.
#[derive(Clone, Debug)]
struct EchoKms;

impl HttpConnector for EchoKms {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let body = std::str::from_utf8(request.body().bytes().unwrap()).unwrap();
        let reply = format!(
            r#"{{"KeyId":"{}","Plaintext":"{}","EncryptionAlgorithm":"SYMMETRIC_DEFAULT"}}"#,
            json_string(body, "KeyId"),
            json_string(body, "CiphertextBlob"),
        );
        let mut response = Response::new(StatusCode::try_from(200).unwrap(), SdkBody::from(reply));
        response
            .headers_mut()
            .insert("content-type", "application/x-amz-json-1.1");
        HttpConnectorFuture::ready(Ok(response))
    }
}

fn kms_client() -> KmsClient {
    let config = aws_sdk_kms::Config::builder()
        .behavior_version(aws_sdk_kms::config::BehaviorVersion::latest())
        .region(aws_sdk_kms::config::Region::new("us-west-2"))
        .credentials_provider(aws_sdk_kms::config::Credentials::new(
            "AKIDFAKE",
            "fake-secret",
            None,
            None,
            "fake",
        ))
        .retry_config(RetryConfig::disabled())
        .http_client(http_client_fn(|_, _| SharedHttpConnector::new(EchoKms)))
        .build();
    KmsClient::from_conf(config)
}

/// A 32-byte data key, and an encrypted data key whose ciphertext is that data key,
/// under a key ARN named for `thread` and `n`.
fn data_key_and_edk(thread: u8, n: u8) -> (Vec<u8>, EncryptedDataKey) {
    let mut data_key = vec![0u8; 32];
    data_key[0] = thread;
    data_key[1] = n;
    let key_arn = format!("arn:aws:kms:us-west-2:111122223333:key/thread-{thread}-key-{n}");
    let edk = EncryptedDataKey::builder()
        .key_provider_id("aws-kms")
        .key_provider_info(key_arn.into_bytes())
        .ciphertext(data_key.clone())
        .build()
        .unwrap();
    (data_key, edk)
}

fn decryption_materials() -> DecryptionMaterials {
    DecryptionMaterials::builder()
        .algorithm_suite_id(SUITE)
        .set_encryption_context(Some(EncryptionContext::new()))
        .build()
        .unwrap()
}

#[test]
fn concurrent_decrypts_on_one_keyring_each_get_their_own_data_key() {
    let keyring = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(
            AwsKmsDiscoveryKeyring::builder()
                .kms_client(kms_client())
                .build(),
        )
        .unwrap();
    let keyring = SharedKeyring::new(keyring);

    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let keyring = keyring.clone();
            scope.spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .unwrap();
                for n in 0..DECRYPTS_PER_THREAD {
                    let (data_key, edk) = data_key_and_edk(thread, n);
                    let output = runtime
                        .block_on(
                            keyring
                                .on_decrypt()
                                .materials(decryption_materials())
                                .set_encrypted_data_keys(Some(vec![edk]))
                                .send(),
                        )
                        .unwrap();
                    assert_eq!(
                        output.materials().plaintext_data_key().unwrap().as_bytes(),
                        data_key,
                        "thread {thread} decrypt {n} got another data key"
                    );
                }
            });
        }
    });
}
