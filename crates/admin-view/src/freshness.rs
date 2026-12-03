//! How old the last state is (design section 4, "신선도").

use std::time::{Duration, Instant};

/// After this long without a successful state read: "확인 지연".
pub const DELAYED_AFTER: Duration = Duration::from_secs(2);
/// After this long: "확인되지 않음". The last state is then shown greyed out as "마지막으로
/// 확인한 상태", every change button except the lock is off, and the risky dialogs close.
pub const UNCONFIRMED_AFTER: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// No state has ever been read in this app run. Nothing is known.
    NeverRead,
    /// Read less than [`DELAYED_AFTER`] ago.
    Fresh,
    /// Between [`DELAYED_AFTER`] and [`UNCONFIRMED_AFTER`].
    Delayed,
    /// [`UNCONFIRMED_AFTER`] or longer.
    Unconfirmed,
}

impl Freshness {
    pub const ALL: [Freshness; 4] = [
        Freshness::NeverRead,
        Freshness::Fresh,
        Freshness::Delayed,
        Freshness::Unconfirmed,
    ];

    /// Whether the state may still be used to enable a change (other than the lock).
    pub fn allows_changes(self) -> bool {
        match self {
            Freshness::Fresh | Freshness::Delayed => true,
            Freshness::NeverRead | Freshness::Unconfirmed => false,
        }
    }
}

/// `last_ok` is when the last successful state read arrived. A time before it counts as 0.
pub fn freshness(last_ok: Option<Instant>, now: Instant) -> Freshness {
    let Some(at) = last_ok else {
        return Freshness::NeverRead;
    };
    let age = now.saturating_duration_since(at);
    if age >= UNCONFIRMED_AFTER {
        Freshness::Unconfirmed
    } else if age >= DELAYED_AFTER {
        Freshness::Delayed
    } else {
        Freshness::Fresh
    }
}
