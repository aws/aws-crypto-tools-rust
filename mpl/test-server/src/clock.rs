// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The time each test tells the server, which the server's caches and keyrings read.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_crypto_mpl::clock::Clock;

/// The request header that carries the test's time, in epoch milliseconds.
pub const HEADER: &str = "test-server-now";

/// How far the latest request's time is ahead of the system clock, in milliseconds.
///
/// The server keeps this difference, not the time itself, so its clock keeps moving between requests.
/// A cache that waits for another caller then sees time pass, as it would with the system clock.
static OFFSET_MILLIS: AtomicI64 = AtomicI64::new(0);

/// Keep the time a request's [`HEADER`] carries. A missing or unreadable header changes nothing.
pub fn store(header: Option<&str>) {
    if let Some(millis) = header.and_then(|value| value.trim().parse::<i64>().ok()) {
        OFFSET_MILLIS.store(millis - system_millis(), Ordering::SeqCst);
    }
}

fn system_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_millis()).ok())
        .unwrap_or(0)
}

/// The clock that the server gives every cache and keyring it creates:
/// the system time plus how far the latest request's time was ahead of it.
#[derive(Debug, Clone, Copy, Default)]
pub struct TestServerClock;

impl Clock for TestServerClock {
    fn now(&self) -> SystemTime {
        let millis = system_millis().saturating_add(OFFSET_MILLIS.load(Ordering::SeqCst));
        UNIX_EPOCH + Duration::from_millis(u64::try_from(millis).unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn millis(time: SystemTime) -> i64 {
        i64::try_from(time.duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap()
    }

    #[test]
    fn follows_the_latest_header_and_keeps_moving() {
        let ahead = system_millis() + 3_600_000;
        store(Some(&ahead.to_string()));
        let now = millis(TestServerClock.now());
        assert!(
            (ahead..ahead + 1_000).contains(&now),
            "{now} is not just after {ahead}"
        );

        store(Some("not a number"));
        store(None);
        assert!(millis(TestServerClock.now()) >= now);

        store(Some(&system_millis().to_string()));
        assert!(millis(TestServerClock.now()) < ahead);
    }
}
