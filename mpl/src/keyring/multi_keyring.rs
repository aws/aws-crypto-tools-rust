// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The multi-keyring.

use std::borrow::Cow;
use std::sync::Arc;

use async_trait::async_trait;

use super::SharedKeyring;
use super::{Keyring, OnDecryptInput, OnDecryptOutput, OnEncryptInput, OnEncryptOutput};
use crate::Error;
use crate::error::Kind;
use crate::shared::IntoShared;

/// A keyring made of other keyrings.
///
/// On encrypt, the generator keyring makes the data key, then every child keyring wraps it.
/// The materials end up with one encrypted data key from each keyring.
/// Without a generator, the materials must already have a data key.
///
/// On decrypt, it tries the generator, then each child in order, and returns the first success.
///
/// ```
/// use aws_crypto_mpl::keyring::{MultiKeyring, RawAesKeyring};
/// use aws_crypto_mpl::types::AesWrappingAlg;
///
/// # fn example() -> Result<(), aws_crypto_mpl::Error> {
/// let raw_aes = |name: &str| {
///     RawAesKeyring::builder()
///         .key_namespace("my-namespace")
///         .key_name(name)
///         .wrapping_key(vec![7u8; 32])
///         .wrapping_alg(AesWrappingAlg::AlgAes256GcmIv12Tag16)
///         .build()
/// };
/// let keyring = MultiKeyring::builder()
///     .generator(raw_aes("primary")?)
///     .child_keyrings(raw_aes("backup")?)
///     .build()?;
/// # Ok(())
/// # }
/// ```
//= spec/framework/multi-keyring.md#security-considerations
//= type=exception
//= reason=This is advice for users choosing the keyrings, not something the keyring can do.
//# Users SHOULD examine the [keyrings](keyring-interface.md) they include in a multi-keyring to ensure
//# that they understand what set of keyrings will be capable of obtaining the plaintext data key from
//# the returned set of encrypted data keys.
#[derive(Clone)]
pub struct MultiKeyring {
    inner: Arc<MultiKeyringInner>,
}

struct MultiKeyringInner {
    generator: Option<SharedKeyring>,
    child_keyrings: Vec<SharedKeyring>,
}

impl std::fmt::Debug for MultiKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultiKeyring")
            .field(
                "generator",
                &self.inner.generator.as_ref().map(SharedKeyring::name),
            )
            .field(
                "child_keyrings",
                &self
                    .inner
                    .child_keyrings
                    .iter()
                    .map(SharedKeyring::name)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl MultiKeyring {
    /// `"multi"`.
    #[must_use]
    pub fn name(&self) -> Cow<'_, str> {
        Cow::Borrowed("multi")
    }

    /// Start a builder.
    #[must_use]
    pub fn builder() -> MultiKeyringBuilder {
        MultiKeyringBuilder::default()
    }

    /// The keyring that makes the data key, if any.
    #[must_use]
    pub fn generator(&self) -> Option<&SharedKeyring> {
        self.inner.generator.as_ref()
    }

    /// The child keyrings, which wrap the data key after the generator.
    #[must_use]
    pub fn child_keyrings(&self) -> &[SharedKeyring] {
        &self.inner.child_keyrings
    }
}

/// Builder for [`MultiKeyring`].
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct MultiKeyringBuilder {
    generator: Option<SharedKeyring>,
    child_keyrings: Option<Vec<SharedKeyring>>,
}

impl MultiKeyringBuilder {
    /// Set the keyring that makes the data key.
    /// Optional: without one, the input materials must already have a data key.
    #[must_use]
    pub fn generator(mut self, generator: impl IntoShared<SharedKeyring>) -> Self {
        self.generator = Some(generator.into_shared());
        self
    }

    /// Set or clear the generator from an `Option`.
    /// To set a value, use [`Self::generator`].
    #[must_use]
    pub fn set_generator(mut self, generator: Option<SharedKeyring>) -> Self {
        self.generator = generator;
        self
    }

    /// Add a keyring that wraps the data key.
    #[must_use]
    pub fn child_keyrings(mut self, child_keyring: impl IntoShared<SharedKeyring>) -> Self {
        self.child_keyrings
            .get_or_insert_with(Vec::new)
            .push(child_keyring.into_shared());
        self
    }

    /// Replace the child keyrings, or clear them with `None`.
    /// To add one keyring, use [`Self::child_keyrings`].
    #[must_use]
    pub fn set_child_keyrings(mut self, child_keyrings: Option<Vec<SharedKeyring>>) -> Self {
        self.child_keyrings = child_keyrings;
        self
    }

    /// Build the keyring.
    ///
    /// # Errors
    ///
    /// - [`Validation`](crate::Error::Validation): neither a generator nor a child keyring is set.
    pub fn build(self) -> Result<MultiKeyring, Error> {
        let generator = self.generator;
        let child_keyrings = self.child_keyrings.unwrap_or_default();
        //= spec/framework/multi-keyring.md#inputs
        //# On keyring initialization, a keyring MUST define at least one of the following:
        //
        //= spec/framework/multi-keyring.md#generator-keyring
        //# If the list of [child keyrings](#child-keyrings) is empty,
        //# a [generator keyring](#generator-keyring) MUST be defined for the keyring.
        //
        //= spec/framework/multi-keyring.md#child-keyrings
        //# If this keyring does not have a [generator keyring](#generator-keyring), this list MUST NOT be empty.
        if generator.is_none() && child_keyrings.is_empty() {
            return Err(Error::validation(
                "Must include a generator keyring and/or at least one child keyring",
            ));
        }
        Ok(MultiKeyring {
            inner: Arc::new(MultiKeyringInner {
                generator,
                child_keyrings,
            }),
        })
    }
}

#[async_trait]
impl Keyring for crate::shared::Builtin<MultiKeyring> {
    fn name(&self) -> Cow<'_, str> {
        self.0.name()
    }

    async fn on_encrypt(&self, input: OnEncryptInput) -> Result<OnEncryptOutput, Error> {
        let mut materials = input.into_materials();
        match &self.inner.generator {
            //= spec/framework/multi-keyring.md#onencrypt
            //# If this keyring does not have a [generator keyring](#generator-keyring),
            //# and the input [encryption materials](structures.md#encryption-materials)
            //# does not include a plaintext data key, OnEncrypt MUST fail.
            None if materials.plaintext_data_key().is_none() => {
                return Err(Error::new(
                    Kind::InvalidMaterials,
                    "Need either a generator keyring or input encryption materials which contain a plaintext data key",
                ));
            }
            None => {}
            //= spec/framework/multi-keyring.md#onencrypt
            //# - If the input encryption materials already include a plaintext data key,
            //# OnEncrypt MUST fail.
            Some(_) if materials.plaintext_data_key().is_some() => {
                return Err(Error::new(
                    Kind::InvalidMaterials,
                    "This multi keyring has a generator but provided Encryption Materials already contain plaintext data key",
                ));
            }
            //= spec/framework/multi-keyring.md#onencrypt
            //# If this keyring has a generator keyring,
            //# this keyring MUST first generate a plaintext data key using the generator keyring:
            Some(generator) => {
                //= spec/framework/multi-keyring.md#onencrypt
                //# - This keyring MUST first call the generator keyring's OnEncrypt
                //# using the input encryption materials as input.
                //
                //= spec/framework/multi-keyring.md#onencrypt
                //# - If the generator keyring fails OnEncrypt,
                //# this OnEncrypt MUST also fail.
                materials = generator
                    .on_encrypt()
                    .materials(materials)
                    // `send` fails if the keyring returns materials without a plaintext data key.
                    //
                    //= spec/framework/multi-keyring.md#onencrypt
                    //# - If the generator keyring returns encryption materials missing a plaintext data key,
                    //# OnEncrypt MUST fail.
                    //
                    //= spec/framework/multi-keyring.md#generator-keyring
                    //# This keyring MUST implement the [Generate Data Key](keyring-interface.md#generate-data-key) behavior
                    //# during [OnEncrypt](keyring-interface.md#onencrypt).
                    //
                    //= spec/framework/multi-keyring.md#generator-keyring
                    //# This means that this keyring MUST return [encryption materials](structures.md#encryption-materials) containing
                    //# a plaintext data key on [OnEncrypt](keyring-interface.md#onencrypt).
                    .send()
                    .await?
                    .into_materials();
            }
        }
        //= spec/framework/multi-keyring.md#onencrypt
        //# Next, for each [keyring](keyring-interface.md) in this keyring's list of [child keyrings](#child-keyrings),
        //# the keyring MUST call [OnEncrypt](keyring-interface.md#onencrypt).
        for child in &self.inner.child_keyrings {
            //= spec/framework/multi-keyring.md#onencrypt
            //# If the child keyring's [OnEncrypt](keyring-interface.md#onencrypt) fails, this OnEncrypt MUST also fail.
            materials = child
                .on_encrypt()
                .materials(materials)
                .send()
                .await?
                .into_materials();
        }
        //= spec/framework/multi-keyring.md#onencrypt
        //# If all previous [OnEncrypt](keyring-interface.md#onencrypt) calls succeeded, this keyring MUST return
        //# the [encryption materials](structures.md#encryption-materials) returned by the last OnEncrypt call.
        OnEncryptOutput::builder().materials(materials).build()
    }

    async fn on_decrypt(&self, input: OnDecryptInput) -> Result<OnDecryptOutput, Error> {
        let (materials, encrypted_data_keys) = input.into_parts();
        //= spec/framework/multi-keyring.md#ondecrypt
        //# If the decryption materials already contain a plaintext data key,
        //# the keyring MUST fail
        //# and MUST NOT modify the [decryption materials](structures.md#decryption-materials).
        if materials.plaintext_data_key().is_some() {
            return Err(Error::new(
                Kind::InvalidMaterials,
                "Keyring received decryption materials that already contain a plaintext data key.",
            ));
        }
        let mut errors = Vec::new();
        //= spec/framework/multi-keyring.md#ondecrypt
        //# Otherwise, OnDecrypt MUST first attempt to decrypt the [encrypted data keys](structures.md#encrypted-data-keys-1)
        //# in the input [decryption materials](structures.md#decryption-materials) using its
        //# [generator keyring](#generator-keyring).
        //
        //= spec/framework/multi-keyring.md#ondecrypt
        //# If the generator keyring is unable to decrypt
        //# the materials, the multi-keyring MUST attempt to decrypt using its child keyrings,
        //# until one either succeeds in decryption or all have failed.
        for keyring in self
            .inner
            .generator
            .iter()
            .chain(&self.inner.child_keyrings)
        {
            //= spec/framework/multi-keyring.md#ondecrypt
            //# For each [keyring](keyring-interface.md) to be used for decryption,
            //# the multi-keyring MUST call that keyring's [OnDecrypt](keyring-interface.md#ondecrypt) using
            //# the unmodified [decryption materials](structures.md#decryption-materials) and the input
            //# [encrypted data key](structures.md#encrypted-data-key) list.
            match keyring
                .on_decrypt()
                .materials(materials.clone())
                .set_encrypted_data_keys(Some(encrypted_data_keys.clone()))
                // `send` fails if the keyring returns materials without a plaintext data key.
                .send()
                .await
            {
                //= spec/framework/multi-keyring.md#ondecrypt
                //# If [OnDecrypt](keyring-interface.md#ondecrypt) returns [decryption materials](structures.md#decryption-materials)
                //# containing a plaintext data key, the multi-keyring MUST immediately return the modified decryption materials.
                Ok(output) => return Ok(output),
                //= spec/framework/multi-keyring.md#ondecrypt
                //# If the child keyring's OnDecrypt call fails, the multi-keyring MUST collect the error and continue
                //# to the next keyring, if any.
                Err(e) => errors.push(e),
            }
        }
        //= spec/framework/multi-keyring.md#ondecrypt
        //# If, after calling [OnDecrypt](keyring-interface.md#ondecrypt) on every [child keyring](#child-keyrings)
        //# (and possibly the [generator keyring](#generator-keyring)), the [decryption materials](structures.md#decryption-materials)
        //# still do not contain a plaintext data key, OnDecrypt MUST return a failure message containing the
        //# collected failure messages from the child keyrings.
        Err(Error::all_failed(
            "No Configured Keyring was able to decrypt the Data Key.",
            errors,
        ))
    }
}
