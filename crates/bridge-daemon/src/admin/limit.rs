//! The rate limit of one control connection (design section 3, A15, A27): a token bucket of 20
//! requests per second with a burst of 40. `emergencyLock`, `deviceRevoke`, `shutdown`,
//! `shutdownForce` and repeats of stored requests are exempt; the server doesn't ask for them.

use std::time::{Duration, Instant};

const PER_SECOND: f64 = 20.0;
const BURST: f64 = 40.0;

pub(super) struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    pub(super) fn new() -> Self {
        Bucket {
            tokens: BURST,
            at: Instant::now(),
        }
    }

    /// Takes one token if there is one.
    pub(super) fn take(&mut self) -> bool {
        let now = Instant::now();
        let passed = now.saturating_duration_since(self.at);
        self.at = now;
        self.tokens = (self.tokens
            + passed.min(Duration::from_secs(10)).as_secs_f64() * PER_SECOND)
            .min(BURST);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}
