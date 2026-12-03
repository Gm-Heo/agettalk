//! Injected time source. Limits are enforced with the monotonic clock; wall time is used for
//! the displayed and signed `expiresAt` string and for one extra check only: the
//! [`SuspendDetector`]. A monotonic clock may stop while the PC sleeps, so a 30 s challenge or a
//! 10-minute idle limit could survive a long suspend. When wall time moves much further than
//! monotonic time between two checks, challenges are expired and sessions are closed.
//! (A forward step of the wall clock, e.g. an NTP correction, is treated the same way: it only
//! ever ends things early, never extends them.)

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub trait Clock: Send + Sync {
    /// Monotonic time. All deadlines are compared against this.
    fn now(&self) -> Instant;
    /// Wall time in Unix milliseconds. Display and signature binding only.
    fn unix_ms(&self) -> u64;
}

/// The real clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn unix_ms(&self) -> u64 {
        // A wall clock before 1970 only changes the displayed string; deadlines are monotonic.
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
}

/// A clock that only moves when told to. For tests (here and in the daemon).
#[derive(Debug)]
pub struct ManualClock {
    base: Instant,
    wall_base_ms: u64,
    offset: Mutex<Duration>,
    wall_only: Mutex<Duration>,
}

impl ManualClock {
    pub fn new(wall_base_ms: u64) -> Self {
        Self {
            base: Instant::now(),
            wall_base_ms,
            offset: Mutex::new(Duration::ZERO),
            wall_only: Mutex::new(Duration::ZERO),
        }
    }

    /// Move both clocks.
    pub fn advance(&self, by: Duration) {
        let mut o = self.offset.lock().unwrap_or_else(|e| e.into_inner());
        *o += by;
    }

    /// Move only the wall clock, as when the PC sleeps and the monotonic clock stops.
    pub fn advance_wall_only(&self, by: Duration) {
        let mut o = self.wall_only.lock().unwrap_or_else(|e| e.into_inner());
        *o += by;
    }

    fn offset(&self) -> Duration {
        *self.offset.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wall_offset(&self) -> Duration {
        self.offset() + *self.wall_only.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        self.base + self.offset()
    }

    fn unix_ms(&self) -> u64 {
        let ms = u64::try_from(self.wall_offset().as_millis()).unwrap_or(u64::MAX);
        self.wall_base_ms.saturating_add(ms)
    }
}

/// Wall time may run ahead of monotonic time by at most this much between two checks before
/// it is treated as a suspend.
pub const SUSPEND_SLACK: Duration = Duration::from_secs(15);

/// Detects a suspend (or a forward wall-clock step) between two calls of [`Self::check`].
#[derive(Debug, Clone, Copy)]
pub struct SuspendDetector {
    mono: Instant,
    wall_ms: u64,
}

impl SuspendDetector {
    pub fn new(clock: &dyn Clock) -> Self {
        Self {
            mono: clock.now(),
            wall_ms: clock.unix_ms(),
        }
    }

    /// True when wall time advanced more than monotonic time plus [`SUSPEND_SLACK`] since the
    /// previous call. A wall clock that went backwards is ignored (it cannot extend anything,
    /// because deadlines are monotonic).
    pub fn check(&mut self, clock: &dyn Clock) -> bool {
        let mono = clock.now();
        let wall_ms = clock.unix_ms();
        let mono_ms = u64::try_from(mono.saturating_duration_since(self.mono).as_millis())
            .unwrap_or(u64::MAX);
        let wall_delta = wall_ms.saturating_sub(self.wall_ms);
        let slack_ms = u64::try_from(SUSPEND_SLACK.as_millis()).unwrap_or(u64::MAX);
        self.mono = mono;
        self.wall_ms = wall_ms;
        wall_delta > mono_ms.saturating_add(slack_ms)
    }
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` (UTC, always millisecond precision). This exact string is what
/// the phone signs as `expiresAt`, so the format is fixed.
pub fn format_rfc3339_ms(unix_ms: u64) -> String {
    let ms = unix_ms % 1000;
    let secs = unix_ms / 1000;
    let days = secs / 86_400;
    let sod = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60
    )
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian (H. Hinnant's algorithm).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_vectors() {
        assert_eq!(format_rfc3339_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_rfc3339_ms(951_782_400_000),
            "2000-02-29T00:00:00.000Z"
        );
        assert_eq!(
            format_rfc3339_ms(1_796_169_630_123),
            "2026-12-02T00:00:30.123Z"
        );
    }

    #[test]
    fn manual_clock_moves_only_when_advanced() {
        let c = ManualClock::new(1000);
        let t0 = c.now();
        c.advance(Duration::from_secs(5));
        assert_eq!(c.now() - t0, Duration::from_secs(5));
        assert_eq!(c.unix_ms(), 6000);
    }

    #[test]
    fn suspend_detector_flags_wall_jump_only() {
        let c = ManualClock::new(1000);
        let mut d = SuspendDetector::new(&c);
        c.advance(Duration::from_secs(600));
        assert!(!d.check(&c), "both clocks moved together");
        c.advance_wall_only(SUSPEND_SLACK);
        assert!(!d.check(&c), "within slack");
        c.advance_wall_only(Duration::from_secs(3600));
        assert!(d.check(&c), "suspend");
        assert!(!d.check(&c), "reported once");
    }
}
