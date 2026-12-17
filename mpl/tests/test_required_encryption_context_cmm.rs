// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Local tests for the Required Encryption Context CMM.
//!
//! The cross-language test server tests in aws-crypto-tools-commons cover its spec rules.
//! These cover only what the test server cannot reach: the CMM's name, getters and `Debug`,
//! which no server calls, and an underlying CMM that drops required keys, which the test
//! server cannot build because it creates only built-in CMMs, and those keep the keys.

use aws_crypto_mpl::cmm::{
    Cmm, DecryptMaterialsInput, DecryptMaterialsOutput, DefaultCmm, GetEncryptionMaterialsInput,
    GetEncryptionMaterialsOutput, RequiredEncryptionContextCmm, SharedCmm,
};
use aws_crypto_mpl::keyring::{
    Keyring, OnDecryptInput, OnDecryptOutput, OnEncryptInput, OnEncryptOutput,
};
use aws_crypto_mpl::shared::IntoShared;
use aws_crypto_mpl::types::{
    AlgorithmSuiteId, CommitmentPolicy, EncryptedDataKey, EncryptionContext, EncryptionMaterials,
    EsdkAlgorithmSuiteId, EsdkCommitmentPolicy,
};
use aws_crypto_mpl::{Error, async_trait};

const REQUIRED_KEY: &str = "purpose";
const REQUIRED_VALUE: &str = "test";

fn suite() -> AlgorithmSuiteId {
    AlgorithmSuiteId::Esdk(EsdkAlgorithmSuiteId::AlgAes256GcmHkdfSha512CommitKey)
}

fn policy() -> CommitmentPolicy {
    CommitmentPolicy::Esdk(EsdkCommitmentPolicy::RequireEncryptRequireDecrypt)
}

fn edk() -> EncryptedDataKey {
    EncryptedDataKey::builder()
        .key_provider_id("fixed")
        .key_provider_info(b"fixed")
        .ciphertext(b"fixed")
        .build()
        .unwrap()
}

/// A keyring that adds the same data key whatever the encryption context is,
/// so decrypt succeeds even when the context has lost a required pair.
struct FixedKeyring;

#[async_trait]
impl Keyring for FixedKeyring {
    async fn on_encrypt(&self, input: OnEncryptInput) -> Result<OnEncryptOutput, Error> {
        let materials = input.into_materials();
        let key = vec![7; materials.algorithm_suite().encryption_key_length()];
        Ok(materials.add_data_key(key, edk())?.into())
    }

    async fn on_decrypt(&self, input: OnDecryptInput) -> Result<OnDecryptOutput, Error> {
        let materials = input.into_materials();
        let key = vec![7; materials.algorithm_suite().encryption_key_length()];
        Ok(materials.add_data_key(key)?.into())
    }
}

/// A custom CMM over a Default CMM that forwards each request,
/// and drops the required encryption context keys and the reproduced encryption context
/// from it unless `keeps_required_keys` is set.
struct ForwardingCmm {
    inner: DefaultCmm,
    keeps_required_keys: bool,
}

#[async_trait]
impl Cmm for ForwardingCmm {
    async fn get_encryption_materials(
        &self,
        input: GetEncryptionMaterialsInput,
    ) -> Result<GetEncryptionMaterialsOutput, Error> {
        let request = self
            .inner
            .get_encryption_materials()
            .set_encryption_context(Some(input.encryption_context().clone()))
            .commitment_policy(input.commitment_policy())
            .set_algorithm_suite_id(input.algorithm_suite_id());
        let request = if self.keeps_required_keys {
            request.set_required_encryption_context_keys(Some(
                input.required_encryption_context_keys().clone(),
            ))
        } else {
            request
        };
        request.send().await
    }

    async fn decrypt_materials(
        &self,
        input: DecryptMaterialsInput,
    ) -> Result<DecryptMaterialsOutput, Error> {
        let request = self
            .inner
            .decrypt_materials()
            .algorithm_suite_id(input.algorithm_suite_id())
            .commitment_policy(input.commitment_policy())
            .set_encrypted_data_keys(Some(input.encrypted_data_keys().to_vec()))
            .set_encryption_context(Some(input.encryption_context().clone()));
        let request = if self.keeps_required_keys {
            request
                .set_reproduced_encryption_context(input.reproduced_encryption_context().cloned())
        } else {
            request
        };
        request.send().await
    }
}

fn cmm_over(keeps_required_keys: bool) -> RequiredEncryptionContextCmm {
    RequiredEncryptionContextCmm::builder()
        .underlying_cmm(SharedCmm::new(ForwardingCmm {
            inner: DefaultCmm::new(FixedKeyring),
            keeps_required_keys,
        }))
        .required_encryption_context_keys(REQUIRED_KEY)
        .build()
        .unwrap()
}

async fn encrypt(cmm: &RequiredEncryptionContextCmm) -> Result<EncryptionMaterials, Error> {
    Ok(cmm
        .get_encryption_materials()
        .encryption_context(REQUIRED_KEY, REQUIRED_VALUE)
        .commitment_policy(policy())
        .algorithm_suite_id(suite())
        .send()
        .await?
        .into_encryption_materials())
}

/// Decrypt with the required pair only in the reproduced encryption context,
/// as a message header leaves it out.
async fn decrypt(cmm: &RequiredEncryptionContextCmm) -> Result<DecryptMaterialsOutput, Error> {
    let mut reproduced = EncryptionContext::new();
    reproduced.insert(REQUIRED_KEY, REQUIRED_VALUE);
    cmm.decrypt_materials()
        .algorithm_suite_id(suite())
        .commitment_policy(policy())
        .encrypted_data_keys(edk())
        .set_encryption_context(Some(EncryptionContext::new()))
        .set_reproduced_encryption_context(Some(reproduced))
        .send()
        .await
}

#[test]
fn name_getters_and_debug_show_the_configuration() {
    let cmm = RequiredEncryptionContextCmm::builder()
        .keyring(FixedKeyring)
        .required_encryption_context_keys(REQUIRED_KEY)
        .build()
        .unwrap();

    assert_eq!(cmm.name(), "required encryption context");
    let shared: SharedCmm = cmm.clone().into_shared();
    assert_eq!(shared.name(), "required encryption context");
    assert_eq!(cmm.underlying_cmm().name(), "default");
    assert_eq!(
        cmm.required_encryption_context_keys()
            .iter()
            .collect::<Vec<_>>(),
        [REQUIRED_KEY]
    );
    let debug = format!("{cmm:?}");
    assert!(debug.starts_with("RequiredEncryptionContextCmm"), "{debug}");
    assert!(debug.contains(REQUIRED_KEY), "{debug}");
}

#[tokio::test]
async fn encryption_materials_must_require_the_configured_keys() {
    // underlying CMM keeps required encryption context keys: succeeds
    let materials = encrypt(&cmm_over(true)).await.unwrap();
    assert!(
        materials
            .required_encryption_context_keys()
            .contains(REQUIRED_KEY)
    );

    // underlying CMM drops required encryption context keys: fails
    let err = encrypt(&cmm_over(false)).await.unwrap_err();
    assert!(err.is_invalid_materials(), "{err:?}");
    assert!(err.message().contains(REQUIRED_KEY), "{err:?}");
}

#[tokio::test]
async fn decryption_materials_must_hold_the_configured_keys() {
    // underlying CMM keeps reproduced encryption context: succeeds
    let output = decrypt(&cmm_over(true)).await.unwrap();
    assert_eq!(
        output
            .decryption_materials()
            .encryption_context()
            .get(REQUIRED_KEY),
        Some(REQUIRED_VALUE)
    );

    // underlying CMM drops reproduced encryption context: fails
    let err = decrypt(&cmm_over(false)).await.unwrap_err();
    assert!(err.is_invalid_materials(), "{err:?}");
    assert!(err.message().contains(REQUIRED_KEY), "{err:?}");
}
