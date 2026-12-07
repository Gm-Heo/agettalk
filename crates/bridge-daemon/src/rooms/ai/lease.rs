//! The control lease of one AI room (design §4.3, AI-D8, SEC-AUTHZ-04). Pure: time is given.
//!
//! One `{holder, expiresAt}` per room, [`LEASE_TTL`] long, renewed by every write command
//! (`message.send`, `message.key`, `interaction.input`, `room.resize`) and never by output or a
//! ping. A write finds the lease free or lapsed and takes it; held by another device it is
//! refused. A holder whose connections are all gone loses it [`LEASE_OFFLINE_GRACE`] later.

use std::time::{Duration, Instant};

/// How long a lease lasts after the holder's last write command.
pub const LEASE_TTL: Duration = Duration::from_secs(120);

/// How long a holder with no connection keeps the lease.
pub const LEASE_OFFLINE_GRACE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    device: String,
    expires_at: Instant,
    /// Since when the holder has had no connection (the caller reports it).
    offline_since: Option<Instant>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Lease {
    held: Option<Held>,
}

impl Lease {
    /// Drop a lease that lapsed or whose holder has been gone too long. The device that lost it,
    /// if one was dropped.
    pub fn expire(&mut self, now: Instant) -> Option<String> {
        let lapsed = self.held.as_ref().is_some_and(|h| {
            now >= h.expires_at
                || h.offline_since
                    .is_some_and(|t| now.saturating_duration_since(t) >= LEASE_OFFLINE_GRACE)
        });
        if lapsed {
            return self.held.take().map(|h| h.device);
        }
        None
    }

    /// When the lease lapses by itself (TTL or offline grace), if it is held.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.held.as_ref().map(|h| match h.offline_since {
            Some(t) => h.expires_at.min(t + LEASE_OFFLINE_GRACE),
            None => h.expires_at,
        })
    }

    /// The current holder and its expiry, after dropping a lapsed lease.
    pub fn holder(&mut self, now: Instant) -> Option<(&str, Instant)> {
        self.expire(now);
        self.held
            .as_ref()
            .map(|h| (h.device.as_str(), h.expires_at))
    }

    /// May `device` write now? Changes nothing but a lapsed lease. `Err(holder)` otherwise.
    pub fn check_write(&mut self, device: &str, now: Instant) -> Result<(), String> {
        match self.holder(now) {
            Some((holder, _)) if holder != device => Err(holder.to_owned()),
            _ => Ok(()),
        }
    }

    /// After an accepted write command: take the lease if free, or renew it. Only after
    /// [`Lease::check_write`] passed under the same lock.
    pub fn touch(&mut self, device: &str, now: Instant) {
        self.held = Some(Held {
            device: device.to_owned(),
            expires_at: now + LEASE_TTL,
            offline_since: None,
        });
    }

    /// `lease.acquire`. Free, lapsed or already ours: taken or renewed, `Ok(None)`. Another
    /// device's: refused (`Err(holder)`) unless `takeover` (the caller checked ACL `exec`), then
    /// `Ok(Some(previous holder))`.
    pub fn acquire(
        &mut self,
        device: &str,
        takeover: bool,
        now: Instant,
    ) -> Result<Option<String>, String> {
        let previous = match self.holder(now) {
            Some((holder, _)) if holder != device => {
                if !takeover {
                    return Err(holder.to_owned());
                }
                Some(holder.to_owned())
            }
            _ => None,
        };
        self.touch(device, now);
        Ok(previous)
    }

    /// Release if held by `device`. True if it was.
    pub fn release_by(&mut self, device: &str) -> bool {
        if self.held.as_ref().is_some_and(|h| h.device == device) {
            self.held = None;
            return true;
        }
        false
    }

    /// Release whoever holds it (emergency lock, process end, room deletion). True if held.
    pub fn release(&mut self) -> bool {
        self.held.take().is_some()
    }

    /// The last connection of `device` closed.
    pub fn device_offline(&mut self, device: &str, now: Instant) {
        if let Some(h) = self.held.as_mut()
            && h.device == device
            && h.offline_since.is_none()
        {
            h.offline_since = Some(now);
        }
    }

    /// `device` has a connection again.
    pub fn device_online(&mut self, device: &str) {
        if let Some(h) = self.held.as_mut()
            && h.device == device
        {
            h.offline_since = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_write_takes_a_free_lease_and_others_are_refused() {
        let t = Instant::now();
        let mut l = Lease::default();
        assert_eq!(l.check_write("a", t), Ok(()));
        l.touch("a", t);
        assert_eq!(l.check_write("b", t), Err("a".into()));
        assert_eq!(l.check_write("a", t), Ok(()));
        // Renewed by a's write: still held just before the new expiry.
        l.touch("a", t + Duration::from_secs(100));
        assert_eq!(
            l.check_write("b", t + Duration::from_secs(219)),
            Err("a".into())
        );
        // Lapsed: b may take it.
        assert_eq!(l.check_write("b", t + Duration::from_secs(220)), Ok(()));
    }

    #[test]
    fn takeover_reports_the_previous_holder() {
        let t = Instant::now();
        let mut l = Lease::default();
        assert_eq!(l.acquire("a", false, t), Ok(None));
        assert_eq!(l.acquire("b", false, t), Err("a".into()));
        assert_eq!(l.acquire("b", true, t), Ok(Some("a".into())));
        assert_eq!(l.holder(t).map(|h| h.0.to_owned()), Some("b".into()));
        assert_eq!(l.acquire("b", true, t), Ok(None));
    }

    #[test]
    fn an_offline_holder_loses_it_after_the_grace_only() {
        let t = Instant::now();
        let mut l = Lease::default();
        l.touch("a", t);
        l.device_offline("b", t);
        l.device_offline("a", t);
        assert_eq!(
            l.next_deadline(),
            Some(t + LEASE_OFFLINE_GRACE),
            "the grace ends before the TTL"
        );
        assert_eq!(
            l.expire(t + LEASE_OFFLINE_GRACE - Duration::from_millis(1)),
            None
        );
        // Back online in time: kept.
        l.device_online("a");
        assert_eq!(l.next_deadline(), Some(t + LEASE_TTL));
        assert_eq!(l.expire(t + LEASE_OFFLINE_GRACE * 2), None);
        l.device_offline("a", t + Duration::from_secs(60));
        assert_eq!(
            l.expire(t + Duration::from_secs(60) + LEASE_OFFLINE_GRACE),
            Some("a".into())
        );
        assert_eq!(l.next_deadline(), None);
        assert_eq!(l.holder(t + Duration::from_secs(91)), None);
    }

    #[test]
    fn release_only_by_the_holder() {
        let t = Instant::now();
        let mut l = Lease::default();
        l.touch("a", t);
        assert!(!l.release_by("b"));
        assert!(l.release_by("a"));
        assert!(!l.release());
    }
}
