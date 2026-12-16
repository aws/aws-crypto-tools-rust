// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The AWS KMS discovery keyring: unwraps data keys with whichever AWS KMS key wrapped them.

use std::borrow::Cow;
use std::sync::Arc;

use async_trait::async_trait;
use aws_sdk_kms::Client as KmsClient;

use crate::Error;
use crate::aws_kms::aws_kms_keyring::{
    MAX_AWS_KMS_IDENTIFIER_LENGTH, PROVIDER_ID, decrypt_edk, kms_encryption_context,
    parse_kms_arn_parts, valid_grant_tokens,
};
use crate::aws_kms::discovery_filter::DiscoveryFilter;
use crate::builder::required;
use crate::error::{DataKeyInfo, Kind};
use crate::keyring::{Keyring, OnDecryptInput, OnDecryptOutput, OnEncryptInput, OnEncryptOutput};
use crate::structures::EncryptedDataKey;

/// A keyring that decrypts with the AWS KMS key named in each encrypted data key.
///
/// It has no KMS key of its own, so it can't encrypt.
/// On decrypt, it calls AWS KMS `Decrypt` on each `aws-kms` encrypted data key,
/// with the key ARN in that encrypted data key.
/// A [`DiscoveryFilter`] limits that to KMS keys in a partition and set of accounts.
///
/// ```no_run
/// use aws_crypto_mpl::keyring::{AwsKmsDiscoveryKeyring, DiscoveryFilter};
///
/// # async fn example() -> Result<(), aws_crypto_mpl::Error> {
/// let sdk_config = aws_crypto_mpl::aws_config::load_defaults(aws_crypto_mpl::aws_config::BehaviorVersion::latest()).await;
/// let keyring = AwsKmsDiscoveryKeyring::builder()
///     .kms_client(aws_crypto_mpl::aws_sdk_kms::Client::new(&sdk_config))
///     .discovery_filter(
///         DiscoveryFilter::builder()
///             .account_ids("111122223333")
///             .partition("aws")
///             .build()?,
///     )
///     .build()
///     .await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct AwsKmsDiscoveryKeyring {
    inner: Arc<AwsKmsDiscoveryKeyringInner>,
}

struct AwsKmsDiscoveryKeyringInner {
    client: KmsClient,
    discovery_filter: Option<DiscoveryFilter>,
    grant_tokens: Vec<String>,
}

impl std::fmt::Debug for AwsKmsDiscoveryKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsKmsDiscoveryKeyring")
            .field("discovery_filter", &self.inner.discovery_filter)
            .finish_non_exhaustive()
    }
}

impl AwsKmsDiscoveryKeyring {
    /// The name that error messages show for this keyring.
    #[must_use]
    pub fn name(&self) -> Cow<'_, str> {
        Cow::Borrowed("aws-kms-discovery")
    }

    /// Start a builder.
    #[must_use]
    pub fn builder() -> AwsKmsDiscoveryKeyringBuilder {
        AwsKmsDiscoveryKeyringBuilder::default()
    }

    /// The discovery filter, if any.
    #[must_use]
    pub fn discovery_filter(&self) -> Option<&DiscoveryFilter> {
        self.inner.discovery_filter.as_ref()
    }

    /// The grant tokens that this keyring sends with every AWS KMS request.
    #[must_use]
    pub fn grant_tokens(&self) -> &[String] {
        &self.inner.grant_tokens
    }

    /// Try each `aws-kms` encrypted data key that passes the discovery filter,
    /// and return the first one that AWS KMS `Decrypt` unwraps.
    async fn unwrap_materials(&self, input: OnDecryptInput) -> Result<OnDecryptOutput, Error> {
        let (materials, encrypted_data_keys) = input.into_parts();
        //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#ondecrypt
        //# If the [decryption materials](../structures.md#decryption-materials) already contained a valid plaintext data key,
        //# they keyring MUST fail and MUST NOT modify the [decryption materials](../structures.md#decryption-materials).
        if materials.plaintext_data_key().is_some() {
            return Err(Error::new(
                Kind::InvalidMaterials,
                "decryption materials already contain a plaintext data key",
            ));
        }
        //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#ondecrypt
        //# The set of encrypted data keys MUST first be filtered to match this keyring’s configuration.
        let mut to_attempt = Vec::new();
        for edk in &encrypted_data_keys {
            if let Some(key_arn) = self.matching_key_arn(edk)? {
                to_attempt.push((edk, key_arn));
            }
        }
        if to_attempt.is_empty() {
            let message = if self.inner.discovery_filter.is_some() {
                "no aws-kms encrypted data key names a KMS key in the discovery filter's partition and accounts"
            } else {
                "no encrypted data key has key provider ID aws-kms"
            };
            return Err(Error::no_matching_data_key(message)
                .with_encrypted_data_keys(encrypted_data_keys.iter().map(DataKeyInfo::from)));
        }
        let encryption_context = kms_encryption_context(materials.encryption_context());
        let mut errors = Vec::new();
        //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#ondecrypt
        //# For each encrypted data key in the filtered set, one at a time, the OnDecrypt MUST attempt to decrypt the data key.
        for (edk, key_arn) in to_attempt {
            if !key_arn.is_ascii() || key_arn.len() > MAX_AWS_KMS_IDENTIFIER_LENGTH {
                errors.push(Error::new(
                    Kind::Cryptographic,
                    format!("aws-kms provider info is not a valid KMS key identifier: {key_arn}"),
                ));
                continue;
            }
            match decrypt_edk(
                &self.inner.client,
                key_arn,
                &self.inner.grant_tokens,
                &materials,
                &encryption_context,
                edk,
            )
            .await
            {
                //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#ondecrypt
                //# If the response does satisfy these requirements then OnDecrypt MUST do the following with the response:
                Ok(materials) => return OnDecryptOutput::builder().materials(materials).build(),
                //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#ondecrypt
                //# If the response does not satisfy these requirements
                //# then an error is collected and the next encrypted data key in the filtered set MUST be attempted.
                Err(e) => errors.push(e),
            }
        }
        //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#ondecrypt
        //# If OnDecrypt fails to successfully decrypt any [encrypted data key](../structures.md#encrypted-data-key),
        //# then it MUST yield an error that includes all collected errors.
        Err(Error::all_failed(
            "AWS KMS could not decrypt any aws-kms encrypted data key",
            errors,
        ))
    }

    /// The key ARN in `edk`, if `edk` is an `aws-kms` encrypted data key that the discovery filter allows.
    ///
    /// Fails if `edk` is an `aws-kms` encrypted data key whose provider info is not a key ARN.
    fn matching_key_arn<'a>(&self, edk: &'a EncryptedDataKey) -> Result<Option<&'a str>, Error> {
        //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#ondecrypt
        //# - Its provider ID MUST exactly match the value “aws-kms”.
        if edk.key_provider_id() != PROVIDER_ID {
            return Ok(None);
        }
        //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#ondecrypt
        //# - The provider info MUST be a [valid AWS KMS ARN](aws-kms-key-arn.md#a-valid-aws-kms-arn) with a resource type of `key` or OnDecrypt MUST fail.
        let key_arn = std::str::from_utf8(edk.key_provider_info())
            .map_err(|_| Error::new(Kind::Cryptographic, "aws-kms provider info is not UTF-8"))?;
        let arn = parse_kms_arn_parts(key_arn).map_err(|e| Error::new(Kind::Cryptographic, e))?;
        if arn.resource_type != "key" {
            return Err(Error::new(
                Kind::Cryptographic,
                format!("aws-kms provider info is not a KMS key ARN: {key_arn}"),
            ));
        }
        let allowed = self.inner.discovery_filter.as_ref().is_none_or(|filter| {
            //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#ondecrypt
            //# - If a discovery filter is configured, its partition and the provider info partition MUST match.
            let same_partition = filter.partition() == arn.partition;
            //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#ondecrypt
            //# - If a discovery filter is configured, its set of accounts MUST contain the provider info account.
            let allowed_account = filter.account_ids().iter().any(|id| id == arn.account);
            same_partition && allowed_account
        });
        Ok(allowed.then_some(key_arn))
    }
}

/// Builder for [`AwsKmsDiscoveryKeyring`].
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct AwsKmsDiscoveryKeyringBuilder {
    kms_client: Option<KmsClient>,
    discovery_filter: Option<DiscoveryFilter>,
    grant_tokens: Option<Vec<String>>,
}

impl AwsKmsDiscoveryKeyringBuilder {
    /// The AWS KMS client.
    /// Required.
    ///
    /// The keyring sends every `Decrypt` call through this client,
    /// so it decrypts only with KMS keys in the client's region.
    #[must_use]
    pub fn kms_client(mut self, kms_client: impl Into<KmsClient>) -> Self {
        self.kms_client = Some(kms_client.into());
        self
    }

    /// The AWS KMS client. See [`Self::kms_client`].
    #[must_use]
    pub fn set_kms_client(mut self, kms_client: Option<KmsClient>) -> Self {
        self.kms_client = kms_client;
        self
    }

    /// The AWS KMS client, if set.
    #[must_use]
    pub fn get_kms_client(&self) -> &Option<KmsClient> {
        &self.kms_client
    }

    /// Decrypt only with KMS keys in this filter's partition and accounts.
    /// Without a filter, the keyring decrypts with any KMS key.
    #[must_use]
    pub fn discovery_filter(mut self, discovery_filter: impl Into<DiscoveryFilter>) -> Self {
        self.discovery_filter = Some(discovery_filter.into());
        self
    }

    /// The discovery filter. See [`Self::discovery_filter`].
    #[must_use]
    pub fn set_discovery_filter(mut self, discovery_filter: Option<DiscoveryFilter>) -> Self {
        self.discovery_filter = discovery_filter;
        self
    }

    /// The discovery filter, if set.
    #[must_use]
    pub fn get_discovery_filter(&self) -> &Option<DiscoveryFilter> {
        &self.discovery_filter
    }

    /// Add a grant token, sent with every AWS KMS request.
    #[must_use]
    pub fn grant_tokens(mut self, grant_token: impl Into<String>) -> Self {
        self.grant_tokens
            .get_or_insert_with(Vec::new)
            .push(grant_token.into());
        self
    }

    /// Replace the grant tokens. See [`Self::grant_tokens`].
    #[must_use]
    pub fn set_grant_tokens(mut self, grant_tokens: Option<Vec<String>>) -> Self {
        self.grant_tokens = grant_tokens;
        self
    }

    /// The grant tokens, if set.
    #[must_use]
    pub fn get_grant_tokens(&self) -> &Option<Vec<String>> {
        &self.grant_tokens
    }

    /// Build the keyring.
    ///
    /// # Errors
    ///
    /// - [`Validation`](crate::Error::Validation): no client,
    ///   more than 10 grant tokens,
    ///   or a grant token of the wrong length.
    pub async fn build(self) -> Result<AwsKmsDiscoveryKeyring, Error> {
        //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#initialization
        //# The AWS KMS SDK client MUST NOT be null.
        let client = required(self.kms_client, "kms_client")?;
        let grant_tokens = valid_grant_tokens(self.grant_tokens)?;
        //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#initialization
        //# On initialization the caller MUST provide:
        Ok(AwsKmsDiscoveryKeyring {
            inner: Arc::new(AwsKmsDiscoveryKeyringInner {
                client,
                discovery_filter: self.discovery_filter,
                grant_tokens,
            }),
        })
    }
}

//= spec/framework/aws-kms/aws-kms-discovery-keyring.md#interface
//# MUST implement that [AWS Encryption SDK Keyring interface](../keyring-interface.md#interface)
#[async_trait]
impl Keyring for crate::shared::Builtin<AwsKmsDiscoveryKeyring> {
    fn name(&self) -> Cow<'_, str> {
        self.0.name()
    }

    async fn on_encrypt(&self, _input: OnEncryptInput) -> Result<OnEncryptOutput, Error> {
        //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#onencrypt
        //# This function MUST fail.
        Err(Error::new(
            Kind::Validation,
            "an AWS KMS discovery keyring can't encrypt; encrypt with an AWS KMS keyring",
        ))
    }

    //= spec/framework/aws-kms/aws-kms-discovery-keyring.md#ondecrypt
    //# OnDecrypt MUST take [decryption materials](../structures.md#decryption-materials) and
    //# a list of [encrypted data keys](../structures.md#encrypted-data-key) as input.
    async fn on_decrypt(&self, input: OnDecryptInput) -> Result<OnDecryptOutput, Error> {
        self.0.unwrap_materials(input).await
    }
}
