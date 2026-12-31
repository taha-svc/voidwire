use std::sync::{Arc, Mutex};

use tokio::sync::Notify;
use tokio::time::{Duration, Instant, sleep};

/// A byte token bucket for one direction of one tunnel; clones share the budget.
#[derive(Clone)]
pub struct TokenBucket {
    shared: Arc<Shared>,
}

struct Shared {
    // why: tokio's Mutex queues waiters in order, so consumers take turns instead of
    // the first one awake winning every refill.
    turn: tokio::sync::Mutex<()>,
    state: Mutex<State>,
    rate_changed: Notify,
}

struct State {
    /// Bytes per second; also the burst, one second of tokens.
    rate: f64,
    /// Negative while a take larger than the balance is being paid off.
    tokens: f64,
    refilled_at: Instant,
}

impl State {
    fn refill(&mut self, now: Instant) {
        let elapsed = now.duration_since(self.refilled_at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.rate);
        self.refilled_at = now;
    }
}

impl TokenBucket {
    /// A full bucket of `bytes_per_second`.
    pub fn new(bytes_per_second: Option<u64>) -> Self {
        let rate = bytes_per_second.unwrap_or(0) as f64;
        let state = State {
            rate,
            tokens: rate,
            refilled_at: Instant::now(),
        };
        Self {
            shared: Arc::new(Shared {
                turn: tokio::sync::Mutex::new(()),
                state: Mutex::new(state),
                rate_changed: Notify::new(),
            }),
        }
    }

    /// Waits until `bytes` may pass.
    pub async fn take(&self, bytes: usize) {
        let _turn = self.shared.turn.lock().await;
        loop {
            let (wait, rate_changed) = {
                let mut state = self.shared.state.lock().unwrap();
                state.refill(Instant::now());
                if state.rate == 0.0 {
                    return;
                }
                // why: any non-negative balance admits a take of any size and goes into
                // debt, so chunks larger than the burst still pass at the exact rate.
                if state.tokens >= 0.0 {
                    state.tokens -= bytes as f64;
                    return;
                }
                // why: created under the lock so a set_rate after it can't be missed.
                let rate_changed = self.shared.rate_changed.notified();
                (
                    Duration::from_secs_f64(-state.tokens / state.rate),
                    rate_changed,
                )
            };
            tokio::select! {
                () = sleep(wait) => {}
                () = rate_changed => {}
            }
        }
    }

    /// Sets the rate from the next refill on, waking consumers that wait.
    pub fn set_rate(&self, bytes_per_second: Option<u64>) {
        let mut state = self.shared.state.lock().unwrap();
        // why: the time since the last refill still accrues at the old rate.
        state.refill(Instant::now());
        state.rate = bytes_per_second.unwrap_or(0) as f64;
        self.shared.rate_changed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KIB: usize = 1024;
    const MIB: usize = 1024 * KIB;

    /// Takes 16 KiB chunks from `bucket` for `time`, returning the bytes passed.
    async fn pass_for(bucket: TokenBucket, time: Duration) -> usize {
        let end = Instant::now() + time;
        let mut passed = 0;
        while Instant::now() < end {
            bucket.take(16 * KIB).await;
            passed += 16 * KIB;
        }
        passed
    }

    fn assert_within_5_percent(actual: usize, expected: usize) {
        let ratio = actual as f64 / expected as f64;
        assert!(
            (0.95..=1.05).contains(&ratio),
            "{actual} bytes, expected {expected} within 5%"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn two_mib_bucket_passes_two_mib_per_second() {
        let bucket = TokenBucket::new(Some(2 * MIB as u64));
        let start = Instant::now();
        bucket.take(2 * MIB).await;
        assert_eq!(Instant::now(), start, "one second of burst passes at once");

        let passed = pass_for(bucket, Duration::from_secs(10)).await;
        assert_within_5_percent(passed, 20 * MIB);
    }

    #[tokio::test(start_paused = true)]
    async fn two_consumers_share_one_budget() {
        let bucket = TokenBucket::new(Some(2 * MIB as u64));
        bucket.take(2 * MIB).await;

        let a = tokio::spawn(pass_for(bucket.clone(), Duration::from_secs(10)));
        let b = tokio::spawn(pass_for(bucket.clone(), Duration::from_secs(10)));
        let (a, b) = (a.await.unwrap(), b.await.unwrap());
        assert_within_5_percent(a + b, 20 * MIB);
        assert_within_5_percent(a, 10 * MIB);
        assert_within_5_percent(b, 10 * MIB);
    }

    #[tokio::test(start_paused = true)]
    async fn rate_change_applies_to_the_next_refill() {
        let bucket = TokenBucket::new(Some(KIB as u64));
        let start = Instant::now();
        bucket.take(65 * KIB).await; // 1 KiB of burst, 64 KiB of debt: 64 s at 1 KiB/s
        let waiter = tokio::spawn({
            let bucket = bucket.clone();
            async move {
                bucket.take(1).await;
                Instant::now()
            }
        });

        sleep(Duration::from_secs(1)).await;
        bucket.set_rate(Some(64 * KIB as u64));
        // The first second refilled 1 KiB at the old rate; the other 63 KiB take
        // 63/64 s at the new one.
        let waited = waiter.await.unwrap() - start;
        assert!(
            (Duration::from_millis(1980)..Duration::from_secs(2)).contains(&waited),
            "waited {waited:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn rate_zero_or_none_means_no_cap() {
        let start = Instant::now();
        for rate in [None, Some(0)] {
            let bucket = TokenBucket::new(rate);
            for _ in 0..100 {
                bucket.take(64 * MIB).await;
            }
        }
        assert_eq!(Instant::now(), start);

        let bucket = TokenBucket::new(Some(KIB as u64));
        bucket.take(65 * KIB).await; // 64 s of debt at 1 KiB/s
        let waiter = tokio::spawn({
            let bucket = bucket.clone();
            async move {
                bucket.take(1).await;
                Instant::now()
            }
        });
        sleep(Duration::from_secs(1)).await;
        let uncapped_at = Instant::now();
        bucket.set_rate(Some(0));
        assert_eq!(waiter.await.unwrap(), uncapped_at);
    }
}
