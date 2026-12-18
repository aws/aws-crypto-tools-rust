// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The clock that caches and the hierarchical keyring read the current time from.

use async_trait::async_trait;
#[cfg(feature = "rt-tokio")]
use std::time::Duration;
use std::time::SystemTime;

/// Tells a cache or keyring the current time.
///
/// A cache reads it to decide when an entry has expired and when to refresh one.
/// The hierarchical keyring reads it to set the creation and expiry times of the entries it caches.
/// Give a keyring and its cache the same clock, so that both read the same time.
///
/// A storm tracking cache also waits on it: a caller that waits for another caller's refresh
/// sleeps through [`sleep`](Clock::sleep) between checks of the cache.
///
/// Each builder that takes a clock defaults to [`SystemClock`].
/// A closure that returns a [`SystemTime`] is also a clock, and sleeps on the Tokio timer:
///
/// ```
/// use aws_crypto_mpl::cmc::LocalCmc;
/// use std::time::{Duration, SystemTime};
///
/// let start = SystemTime::now();
/// let cache = LocalCmc::builder()
///     .entry_capacity(10)
///     .clock(move || start + Duration::from_secs(60))
///     .build()?;
/// # Ok::<(), aws_crypto_mpl::Error>(())
/// ```
#[async_trait]
pub trait Clock: Send + Sync {
    /// The current time.
    fn now(&self) -> SystemTime;

    /// Wait until `duration` has passed.
    ///
    /// Defaults to the Tokio timer, which waits real time.
    /// A clock whose time does not follow real time overrides it,
    /// so that a waiting caller wakes when this clock's time has moved by `duration`.
    #[cfg(feature = "rt-tokio")]
    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

impl<F> Clock for F
where
    F: Fn() -> SystemTime + Send + Sync,
{
    fn now(&self) -> SystemTime {
        self()
    }
}

/// The system's clock: [`SystemTime::now`].
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

crate::shared::shared_handle!(
    /// A clock whose concrete type is chosen at runtime.
    ///
    /// A clone of a `SharedClock` refers to the same clock.
    SharedClock,
    Clock
);

impl SharedClock {
    /// The clock's current time.
    #[must_use]
    pub fn now(&self) -> SystemTime {
        self.0.now()
    }

    /// Wait until the clock's time has moved by `duration`.
    #[cfg(feature = "rt-tokio")]
    pub async fn sleep(&self, duration: Duration) {
        self.0.sleep(duration).await;
    }
}

impl Default for SharedClock {
    /// The [`SystemClock`].
    fn default() -> Self {
        Self::new(SystemClock)
    }
}
