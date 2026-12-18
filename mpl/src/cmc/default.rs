// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The default Cryptographic Materials Cache.

use std::time::Duration;

use async_trait::async_trait;

use super::{
    Cmc, DeleteCacheEntryInput, DeleteCacheEntryOutput, GetCacheEntryInput, GetCacheEntryOutput,
    PutCacheEntryInput, PutCacheEntryOutput, StormTrackingCmc, UpdateUsageMetadataInput,
    UpdateUsageMetadataOutput,
};
use crate::Error;
use crate::builder::required;
use crate::clock::SharedClock;
use crate::shared::IntoShared;

/// The default Cryptographic Materials Cache.
///
/// A [`StormTrackingCmc`] with the defaults documented on [`StormTrackingCmcBuilder`](super::StormTrackingCmcBuilder),
/// except for the entry capacity, which you set.
/// Construct with [`DefaultCmc::builder`].
///
/// A clone refers to the same cache, not a copy of it.
#[derive(Clone, Debug)]
pub struct DefaultCmc {
    inner: crate::shared::Builtin<StormTrackingCmc>,
}

impl DefaultCmc {
    /// Start a builder for `DefaultCmc`.
    #[must_use]
    pub fn builder() -> DefaultCmcBuilder {
        DefaultCmcBuilder::default()
    }

    /// Maximum number of entries the cache holds.
    #[must_use]
    pub fn entry_capacity(&self) -> usize {
        self.inner.entry_capacity()
    }
}

/// Builder for [`DefaultCmc`], returned by [`DefaultCmc::builder`].
#[derive(Clone, Debug, Default)]
pub struct DefaultCmcBuilder {
    entry_capacity: Option<usize>,
    clock: Option<SharedClock>,
}

impl DefaultCmcBuilder {
    /// Set the maximum number of entries. Required.
    #[must_use]
    pub fn entry_capacity(mut self, n: usize) -> Self {
        self.entry_capacity = Some(n);
        self
    }

    /// Set or clear the maximum number of entries, for forwarding an existing `Option`.
    #[must_use]
    pub fn set_entry_capacity(mut self, n: Option<usize>) -> Self {
        self.entry_capacity = n;
        self
    }

    /// The entry capacity, if set.
    #[must_use]
    pub fn get_entry_capacity(&self) -> &Option<usize> {
        &self.entry_capacity
    }

    /// Set the clock that decides when an entry expires and when to refresh it.
    /// Defaults to [`SystemClock`](crate::clock::SystemClock).
    #[must_use]
    pub fn clock(mut self, clock: impl IntoShared<SharedClock>) -> Self {
        self.clock = Some(clock.into_shared());
        self
    }

    /// Set or clear the clock, for forwarding an existing `Option`.
    /// `None` applies the default documented on [`clock`](Self::clock).
    #[must_use]
    pub fn set_clock(mut self, clock: Option<SharedClock>) -> Self {
        self.clock = clock;
        self
    }

    /// The clock, if set.
    #[must_use]
    pub fn get_clock(&self) -> &Option<SharedClock> {
        &self.clock
    }

    /// Construct the cache.
    ///
    /// # Errors
    ///
    /// Returns a validation error ([`Error::is_validation`])
    /// if `entry_capacity` is unset.
    pub fn build(self) -> Result<DefaultCmc, Error> {
        let entry_capacity = required(self.entry_capacity, "entry_capacity")?;
        Ok(DefaultCmc {
            inner: crate::shared::Builtin(
                StormTrackingCmc::builder()
                    .entry_capacity(entry_capacity)
                    .set_clock(self.clock)
                    .build()?,
            ),
        })
    }
}

impl DefaultCmc {
    /// How long before an entry expires the cache starts refreshing it.
    #[must_use]
    pub fn grace_period(&self) -> Option<Duration> {
        self.inner.0.grace_period()
    }
}

#[async_trait]
impl Cmc for crate::shared::Builtin<DefaultCmc> {
    async fn put_cache_entry(
        &self,
        input: PutCacheEntryInput,
    ) -> Result<PutCacheEntryOutput, Error> {
        Cmc::put_cache_entry(&self.inner, input).await
    }

    async fn get_cache_entry(
        &self,
        input: GetCacheEntryInput,
    ) -> Result<GetCacheEntryOutput, Error> {
        Cmc::get_cache_entry(&self.inner, input).await
    }

    async fn delete_cache_entry(
        &self,
        input: DeleteCacheEntryInput,
    ) -> Result<DeleteCacheEntryOutput, Error> {
        Cmc::delete_cache_entry(&self.inner, input).await
    }

    async fn update_usage_metadata(
        &self,
        input: UpdateUsageMetadataInput,
    ) -> Result<UpdateUsageMetadataOutput, Error> {
        Cmc::update_usage_metadata(&self.inner, input).await
    }

    fn grace_period(&self) -> Option<Duration> {
        self.0.grace_period()
    }
}
