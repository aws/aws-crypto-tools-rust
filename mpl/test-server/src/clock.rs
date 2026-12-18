// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The time each test tells the server, which the server's caches and keyrings read.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_crypto_mpl::async_trait;
use aws_crypto_mpl::clock::Clock;
use tokio::sync::Notify;

/// The request header that carries the test's time, in epoch milliseconds.
pub const HEADER: &str = "test-server-now";

/// The time of the newest request with the header, in epoch milliseconds.
/// 0 until the first one.
static NOW_MILLIS: AtomicU64 = AtomicU64::new(0);

/// Wakes each [`TestServerClock::sleep`] when a request stores a time, so it can check whether its time has come.
static NOW_STORED: Notify = Notify::const_new();

/// Keep the time a request's [`HEADER`] carries. A missing or unreadable header changes nothing.
pub fn store(header: Option<&str>) {
    if let Some(millis) = header.and_then(|value| value.trim().parse::<u64>().ok()) {
        NOW_MILLIS.store(millis, Ordering::SeqCst);
        NOW_STORED.notify_waiters();
    }
}

/// The clock that the server gives every cache and keyring it creates.
///
/// It returns the newest request's time and never moves on its own,
/// so a call that waits for time to pass, such as a storm tracking get, waits until a test request moves it.
/// Before any request has the header, it returns the system time and sleeps real time.
#[derive(Debug, Clone, Copy, Default)]
pub struct TestServerClock;

#[async_trait]
impl Clock for TestServerClock {
    fn now(&self) -> SystemTime {
        match NOW_MILLIS.load(Ordering::SeqCst) {
            0 => SystemTime::now(),
            millis => UNIX_EPOCH + Duration::from_millis(millis),
        }
    }

    /// Return once a request has moved the time to `duration` past the time this call started.
    async fn sleep(&self, duration: Duration) {
        if NOW_MILLIS.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(duration).await;
            return;
        }
        let until = self.now() + duration;
        loop {
            // Register for the wake-up before reading the time,
            // so a request that stores a time between the two still wakes this call.
            let stored = NOW_STORED.notified();
            let mut stored = std::pin::pin!(stored);
            stored.as_mut().enable();
            if self.now() >= until {
                return;
            }
            stored.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Both tests set the one stored time, so they take turns.
    static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn returns_the_newest_header_and_does_not_move() {
        let _turn = ONE_AT_A_TIME.blocking_lock();
        store(Some("1700000000123"));
        let first = TestServerClock.now();
        assert_eq!(UNIX_EPOCH + Duration::from_millis(1_700_000_000_123), first);
        std::thread::sleep(Duration::from_millis(5));
        store(Some("not a number"));
        store(None);
        assert_eq!(first, TestServerClock.now());
    }

    #[tokio::test]
    async fn sleep_returns_only_once_a_request_moves_the_time_far_enough() {
        let _turn = ONE_AT_A_TIME.lock().await;
        store(Some("1700000000000"));
        let sleep = tokio::spawn(TestServerClock.sleep(Duration::from_millis(20)));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!sleep.is_finished());

        store(Some("1700000000019"));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!sleep.is_finished());

        store(Some("1700000000020"));
        tokio::time::timeout(Duration::from_secs(5), sleep)
            .await
            .expect("sleep returns once the time has moved 20 ms")
            .unwrap();
    }
}
