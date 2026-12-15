// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The discovery filter: the AWS partition and accounts a KMS key must be in.

use crate::Error;
use crate::builder::required;

/// The AWS partition and accounts that a KMS key must be in.
///
/// ```
/// use aws_crypto_mpl::keyring::DiscoveryFilter;
///
/// # fn example() -> Result<(), aws_crypto_mpl::Error> {
/// let filter = DiscoveryFilter::builder()
///     .account_ids("111122223333")
///     .partition("aws")
///     .build()?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryFilter {
    account_ids: Vec<String>,
    partition: String,
}

impl DiscoveryFilter {
    /// Start a builder.
    #[must_use]
    pub fn builder() -> DiscoveryFilterBuilder {
        DiscoveryFilterBuilder::default()
    }

    /// The AWS account IDs that a KMS key may be in.
    #[must_use]
    pub fn account_ids(&self) -> &[String] {
        &self.account_ids
    }

    /// The AWS partition that a KMS key must be in, such as `aws`.
    #[must_use]
    pub fn partition(&self) -> &str {
        &self.partition
    }

    /// Whether a KMS key in `partition` and `account` passes this filter.
    pub(crate) fn allows(&self, partition: &str, account: &str) -> bool {
        self.partition == partition && self.account_ids.iter().any(|a| a == account)
    }
}

/// Builder for [`DiscoveryFilter`].
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct DiscoveryFilterBuilder {
    account_ids: Option<Vec<String>>,
    partition: Option<String>,
}

impl DiscoveryFilterBuilder {
    /// Add an AWS account ID that a KMS key may be in.
    /// At least one is required.
    #[must_use]
    pub fn account_ids(mut self, account_id: impl Into<String>) -> Self {
        self.account_ids
            .get_or_insert_with(Vec::new)
            .push(account_id.into());
        self
    }

    /// Replace the account IDs. See [`Self::account_ids`].
    #[must_use]
    pub fn set_account_ids(mut self, account_ids: Option<Vec<String>>) -> Self {
        self.account_ids = account_ids;
        self
    }

    /// The account IDs, if set.
    #[must_use]
    pub fn get_account_ids(&self) -> &Option<Vec<String>> {
        &self.account_ids
    }

    /// The AWS partition that a KMS key must be in, such as `aws`.
    /// Required.
    #[must_use]
    pub fn partition(mut self, partition: impl Into<String>) -> Self {
        self.partition = Some(partition.into());
        self
    }

    /// The AWS partition. See [`Self::partition`].
    #[must_use]
    pub fn set_partition(mut self, partition: Option<String>) -> Self {
        self.partition = partition;
        self
    }

    /// The AWS partition, if set.
    #[must_use]
    pub fn get_partition(&self) -> &Option<String> {
        &self.partition
    }

    /// Build the filter.
    ///
    /// # Errors
    ///
    /// - [`Validation`](crate::Error::Validation): no account IDs, an empty account ID,
    ///   or no partition or an empty one.
    pub fn build(self) -> Result<DiscoveryFilter, Error> {
        let account_ids = required(self.account_ids, "account_ids")?;
        if account_ids.is_empty() {
            return Err(Error::validation(
                "Discovery filter must have at least one account ID",
            ));
        }
        if account_ids.iter().any(String::is_empty) {
            return Err(Error::validation(
                "Discovery filter account IDs cannot be blank",
            ));
        }
        let partition = required(self.partition, "partition")?;
        if partition.is_empty() {
            return Err(Error::validation(
                "Discovery filter partition cannot be blank",
            ));
        }
        Ok(DiscoveryFilter {
            account_ids,
            partition,
        })
    }
}
