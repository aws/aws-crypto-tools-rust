// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The time each test tells the server, which the server's caches and keyrings read.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_crypto_mpl::clock::Clock;

/// The request header that carries the test's time, in epoch milliseconds.
pub const HEADER: &str = "test-server-now";

/// The time of the newest request with the header, in epoch milliseconds.
/// 0 until the first one.
static NOW_MILLIS: AtomicU64 = AtomicU64::new(0);

/// Keep the time a request's [`HEADER`] carries. A missing or unreadable header changes nothing.
pub fn store(header: Option<&str>) {
    if let Some(millis) = header.and_then(|value| value.trim().parse::<u64>().ok()) {
        NOW_MILLIS.store(millis, Ordering::SeqCst);
    }
}

/// The clock that the server gives every cache and keyring it creates.
///
/// It returns the newest request's time and never moves on its own,
/// so a call that waits for time to pass, such as a storm tracking get, waits until a test request moves it.
/// Before any request has the header, it returns the system time.
#[derive(Debug, Clone, Copy, Default)]
pub struct TestServerClock;

impl Clock for TestServerClock {
    fn now(&self) -> SystemTime {
        match NOW_MILLIS.load(Ordering::SeqCst) {
            0 => SystemTime::now(),
            millis => UNIX_EPOCH + Duration::from_millis(millis),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_the_newest_header_and_does_not_move() {
        store(Some("1700000000123"));
        let first = TestServerClock.now();
        assert_eq!(UNIX_EPOCH + Duration::from_millis(1_700_000_000_123), first);
        std::thread::sleep(Duration::from_millis(5));
        store(Some("not a number"));
        store(None);
        assert_eq!(first, TestServerClock.now());
    }
}
