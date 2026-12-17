// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Required Encryption Context CMM: a CMM that keeps chosen encryption context
//! keys out of the message and makes decrypt supply them again.

use std::borrow::Cow;

use async_trait::async_trait;

use super::{
    Cmm, DecryptMaterialsInput, DecryptMaterialsOutput, DefaultCmm, GetEncryptionMaterialsInput,
    GetEncryptionMaterialsOutput, SharedCmm,
};
use crate::Error;
use crate::error::Kind;
use crate::keyring::SharedKeyring;
use crate::shared::IntoShared;
use crate::structures::{EncryptionContext, RequiredEncryptionContextKeys};

/// A CMM that requires the configured encryption context keys on every request.
///
/// On encrypt, the encryption context must hold every required key.
/// The CMM adds the keys to the request's required encryption context keys,
/// so the message authenticates their pairs but does not store them.
///
/// On decrypt, the reproduced encryption context must hold every required key.
/// The CMM passes the request to its underlying CMM unchanged.
///
/// Build it with [`RequiredEncryptionContextCmm::builder`].
#[derive(Clone)]
pub struct RequiredEncryptionContextCmm {
    underlying_cmm: SharedCmm,
    required_encryption_context_keys: RequiredEncryptionContextKeys,
}

impl std::fmt::Debug for RequiredEncryptionContextCmm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequiredEncryptionContextCmm")
            .field("underlying_cmm", &self.underlying_cmm)
            .field(
                "required_encryption_context_keys",
                &self.required_encryption_context_keys,
            )
            .finish()
    }
}

impl RequiredEncryptionContextCmm {
    /// Start building a `RequiredEncryptionContextCmm`.
    #[must_use]
    pub fn builder() -> RequiredEncryptionContextCmmBuilder {
        RequiredEncryptionContextCmmBuilder::default()
    }

    /// `"required encryption context"`.
    #[must_use]
    pub fn name(&self) -> Cow<'_, str> {
        Cow::Borrowed("required encryption context")
    }

    /// The CMM this CMM gets materials from.
    #[must_use]
    pub fn underlying_cmm(&self) -> &SharedCmm {
        &self.underlying_cmm
    }

    /// The encryption context keys every request must hold.
    #[must_use]
    pub fn required_encryption_context_keys(&self) -> &RequiredEncryptionContextKeys {
        &self.required_encryption_context_keys
    }

    /// The first required key that `ec` has no value for.
    fn missing_key<'a>(&'a self, ec: &EncryptionContext) -> Option<&'a str> {
        //= spec/framework/required-encryption-context-cmm.md#overview
        //# This set of keys MUST
        self.required_encryption_context_keys
            .iter()
            .find(|key| !ec.contains_key(key))
    }
}

// The steps live in inherent methods because LLVM coverage counts almost no
// line inside an #[async_trait] method body.
impl RequiredEncryptionContextCmm {
    async fn obtain_encryption_materials(
        &self,
        mut input: GetEncryptionMaterialsInput,
    ) -> Result<GetEncryptionMaterialsOutput, Error> {
        if let Some(key) = self.missing_key(input.encryption_context()) {
            //= spec/framework/required-encryption-context-cmm.md#get-encryption-materials
            //# The encryption context on the [encryption materials request](./cmm-interface.md#encryption-materials-request)
            //# MUST contain a value for every key in the configured [required encryption context keys](#required-encryption-context-keys)
            //# or this request MUST fail.
            return Err(Error::new(
                Kind::EncryptionContextMismatch,
                format!("encryption context has no value for required key '{key}'"),
            ));
        }

        let mut request_keys = input.required_encryption_context_keys().clone();
        //= spec/framework/required-encryption-context-cmm.md#get-encryption-materials
        //# All configured [required encryption context keys](#required-encryption-context-keys)
        //# MUST exist in the required encryption context keys
        //# of the [encryption materials request](./cmm-interface.md#encryption-materials-request)
        //# to the [underlying CMM's](#underlying-cryptographic-materials-manager).
        request_keys.extend(self.required_encryption_context_keys.iter());
        input.required_encryption_context_keys = Some(request_keys.clone());

        //= spec/framework/required-encryption-context-cmm.md#get-encryption-materials
        //# The Required Encryption Context CMM MUST attempt to obtain [encryption materials](./structures.md#encryption-materials)
        //# by making a call to the [underlying CMM's](#underlying-cryptographic-materials-manager)
        //# [Get Encryption Materials](cmm-interface.md#get-encryption-materials).
        let output = Cmm::get_encryption_materials(&*self.underlying_cmm.0, input).await?;

        // A custom underlying CMM could drop keys from the request; the
        // materials must still require every key this CMM put in it.
        let materials_keys = output
            .encryption_materials()
            .required_encryption_context_keys();
        if let Some(key) = request_keys
            .iter()
            .find(|key| !materials_keys.contains(key))
        {
            //= spec/framework/required-encryption-context-cmm.md#get-encryption-materials
            //# The obtained [encryption materials](./structures.md#encryption-materials) MUST
            //# have all configured [required encryption context keys](#required-encryption-context-keys)
            //# in it's [required encryption context keys](./structures.md#required-encryption-context-keys).
            return Err(Error::new(
                Kind::InvalidMaterials,
                format!("underlying CMM returned materials that do not require key '{key}'"),
            ));
        }
        Ok(output)
    }

    async fn obtain_decryption_materials(
        &self,
        input: DecryptMaterialsInput,
    ) -> Result<DecryptMaterialsOutput, Error> {
        let Some(reproduced) = input.reproduced_encryption_context() else {
            return Err(Error::new(
                Kind::EncryptionContextMismatch,
                "decrypt has no reproduced encryption context, but this CMM requires one",
            ));
        };
        if let Some(key) = self.missing_key(reproduced) {
            //= spec/framework/required-encryption-context-cmm.md#decrypt-materials
            //# The reproduced encryption context on the [decrypt materials request](./cmm-interface.md#decrypt-materials-request)
            //# MUST contain a value for every key in the configured [required encryption context keys](#required-encryption-context-keys)
            //# or this request MUST fail.
            return Err(Error::new(
                Kind::EncryptionContextMismatch,
                format!("reproduced encryption context has no value for required key '{key}'"),
            ));
        }

        //= spec/framework/required-encryption-context-cmm.md#decrypt-materials
        //# The Required Encryption Context
        //# CMM MUST attempt to obtain [decryption materials](./structures.md#decryption-materials)
        //# by making a call to the [underlying CMM's](#underlying-cryptographic-materials-manager)
        //# [decrypt materials](cmm-interface.md#decrypt-materials) interface
        //# with the unchanged [decrypt materials request](./cmm-interface.md#decrypt-materials-request).
        let output = Cmm::decrypt_materials(&*self.underlying_cmm.0, input).await?;

        // A custom underlying CMM could drop the required pairs, so the keyring
        // would never authenticate them.
        if let Some(key) = self.missing_key(output.decryption_materials().encryption_context()) {
            //= spec/framework/required-encryption-context-cmm.md#decrypt-materials
            //# The obtained [decryption materials](./structures.md#decryption-materials) MUST
            //# have all configured [required encryption context keys](#required-encryption-context-keys)
            //# in it's [encryption context](./structures.md#encryption-context-2).
            return Err(Error::new(
                Kind::InvalidMaterials,
                format!(
                    "underlying CMM returned materials whose encryption context has no value for required key '{key}'"
                ),
            ));
        }
        Ok(output)
    }
}

#[async_trait]
impl Cmm for crate::shared::Builtin<RequiredEncryptionContextCmm> {
    fn name(&self) -> Cow<'_, str> {
        self.0.name()
    }

    async fn get_encryption_materials(
        &self,
        input: GetEncryptionMaterialsInput,
    ) -> Result<GetEncryptionMaterialsOutput, Error> {
        self.0.obtain_encryption_materials(input).await
    }

    async fn decrypt_materials(
        &self,
        input: DecryptMaterialsInput,
    ) -> Result<DecryptMaterialsOutput, Error> {
        self.0.obtain_decryption_materials(input).await
    }
}

/// Builder for [`RequiredEncryptionContextCmm`].
///
/// Set the required encryption context keys, and exactly one of
/// [`underlying_cmm`](Self::underlying_cmm) and [`keyring`](Self::keyring).
#[derive(Clone, Debug, Default)]
pub struct RequiredEncryptionContextCmmBuilder {
    underlying_cmm: Option<SharedCmm>,
    keyring: Option<SharedKeyring>,
    required_encryption_context_keys: Option<RequiredEncryptionContextKeys>,
}

impl RequiredEncryptionContextCmmBuilder {
    /// Set the CMM to get materials from.
    /// Set this or [`keyring`](Self::keyring), not both.
    #[must_use]
    pub fn underlying_cmm(mut self, underlying_cmm: impl IntoShared<SharedCmm>) -> Self {
        self.underlying_cmm = Some(underlying_cmm.into_shared());
        self
    }

    /// Set or clear the underlying CMM from an `Option`.
    /// To set a value, use [`Self::underlying_cmm`].
    #[must_use]
    pub fn set_underlying_cmm(mut self, underlying_cmm: Option<SharedCmm>) -> Self {
        self.underlying_cmm = underlying_cmm;
        self
    }

    /// The underlying CMM, if set.
    #[must_use]
    pub fn get_underlying_cmm(&self) -> &Option<SharedCmm> {
        &self.underlying_cmm
    }

    /// Set a keyring; the CMM gets materials from a [`DefaultCmm`] over it.
    /// Set this or [`underlying_cmm`](Self::underlying_cmm), not both.
    #[must_use]
    pub fn keyring(mut self, keyring: impl IntoShared<SharedKeyring>) -> Self {
        self.keyring = Some(keyring.into_shared());
        self
    }

    /// Set or clear the keyring from an `Option`.
    /// To set a value, use [`Self::keyring`].
    #[must_use]
    pub fn set_keyring(mut self, keyring: Option<SharedKeyring>) -> Self {
        self.keyring = keyring;
        self
    }

    /// The keyring, if set.
    #[must_use]
    pub fn get_keyring(&self) -> &Option<SharedKeyring> {
        &self.keyring
    }

    /// Adds a key to the encryption context keys every request must hold.
    ///
    /// To override the contents of this collection use
    /// [`set_required_encryption_context_keys`](Self::set_required_encryption_context_keys).
    /// Required, and must not be empty.
    #[must_use]
    pub fn required_encryption_context_keys(mut self, key: impl Into<String>) -> Self {
        self.required_encryption_context_keys
            .get_or_insert_with(RequiredEncryptionContextKeys::new)
            .insert(key);
        self
    }

    /// Set or clear the required encryption context keys from an `Option`.
    /// To add one key, use [`Self::required_encryption_context_keys`].
    #[must_use]
    pub fn set_required_encryption_context_keys(
        mut self,
        keys: Option<RequiredEncryptionContextKeys>,
    ) -> Self {
        self.required_encryption_context_keys = keys;
        self
    }

    /// The required encryption context keys, if set.
    #[must_use]
    pub fn get_required_encryption_context_keys(&self) -> &Option<RequiredEncryptionContextKeys> {
        &self.required_encryption_context_keys
    }

    /// Build the CMM.
    ///
    /// # Errors
    ///
    /// [`Validation`](crate::Error::Validation): the required encryption context keys are unset
    /// or empty, or not exactly one of `underlying_cmm` and `keyring` is set.
    pub fn build(self) -> Result<RequiredEncryptionContextCmm, Error> {
        //= spec/framework/required-encryption-context-cmm.md#initialization
        //# On Required Encryption Context CMM initialization,
        //# the caller MUST provide the following values:
        let required_encryption_context_keys = crate::builder::required(
            self.required_encryption_context_keys,
            "required_encryption_context_keys",
        )?;
        // A CMM that requires no keys does nothing, so it is rejected.
        if required_encryption_context_keys.is_empty() {
            return Err(Error::validation(
                "required_encryption_context_keys must not be empty",
            ));
        }
        //= spec/framework/required-encryption-context-cmm.md#initialization
        //# Additionally, the caller MUST provide one of the following values:
        let underlying_cmm = match (self.underlying_cmm, self.keyring) {
            (Some(cmm), None) => cmm,
            //= spec/framework/required-encryption-context-cmm.md#initialization
            //# If the caller provides a keyring,
            //# then the Required Encryption Context CMM MUST set its underlying CMM
            //# to a [default CMM](default-cmm.md) initialized with the keyring.
            (None, Some(keyring)) => SharedCmm::new(DefaultCmm::new(keyring)),
            (None, None) => {
                return Err(Error::validation(
                    "one of underlying_cmm and keyring is required",
                ));
            }
            (Some(_), Some(_)) => {
                return Err(Error::validation(
                    "set only one of underlying_cmm and keyring",
                ));
            }
        };
        Ok(RequiredEncryptionContextCmm {
            underlying_cmm,
            required_encryption_context_keys,
        })
    }
}
