//! The control lease of one AI room (design §4.3, AI-D8, SEC-AUTHZ-04). Pure: time is given.
//!
//! One `{holder, expiresAt}` per room. The holder is a [`Principal`]:
//!
//! * **Device** (a phone): [`LEASE_TTL`] long, renewed by every write command (`message.send`,
//!   `message.key`, `interaction.input`, `room.resize`) and never by output or a ping. A write
//!   finds the lease free or lapsed and takes it; held by another principal it is refused. A
//!   holder whose connections are all gone loses it [`LEASE_OFFLINE_GRACE`] later. Since
//!   2026-12-14 the room renews (instead of dropping) a device's lease that lapsed only by time
//!   while items it queued still wait ([`Lease::lapsed_device`]), so what the owner sent before
//!   closing the app is still written; release, takeover, revocation and the emergency lock
//!   still fail them.
//! * **System** (the orchestrator, for one task run; `ai-talk-orchestration.md` §12): its own
//!   kind. Taken only by [`Lease::acquire_system`], only when the lease is free, lapsed or
//!   already this system principal's (it never takes a device's lease), until the run's deadline
//!   (its `maxRuntime`) plus [`SYSTEM_LEASE_SLACK`], so it never lapses before the orchestrator
//!   has timed the run out and its lane is gone (it releases the lease itself then). No TTL
//!   renewal by writes, no offline grace; a run that waited for its owner moves its deadline and
//!   the lease with it ([`Lease::extend_system`]). A device with room ACL
//!   `exec` may still take it over (`lease.acquire{takeover}`), exactly as from another device;
//!   the caller audits it. **Not on a lane of the AI talk group** ([`Lease::acquire_keep_system`]):
//!   there a run is ended through the group, never by a lane-addressed takeover. The owner's
//!   signed answer to a prompt the run waits on is still taken while the system holds the lease
//!   (`actor.rs` `AiRoomHandle::answer`; the lease stays the run's).
//!
//! The strings this API returns and takes are [`Principal::key`]s: the device id, or the system
//! key (which no device id can equal).

use std::time::{Duration, Instant};

use crate::orch::principal::{Principal, SystemReason};

/// How long a device's lease lasts after the holder's last write command.
pub const LEASE_TTL: Duration = Duration::from_secs(120);

/// How long a device holder with no connection keeps the lease.
pub const LEASE_OFFLINE_GRACE: Duration = Duration::from_secs(30);

/// How long a system lease outlives its run's deadline. The orchestrator ends a run at its
/// `maxRuntime` on its next tick (`orch::TICK`, 250 ms), stops the lane and keeps the lease until
/// the process is gone (`orch::STOP_WAIT_MS`, 10 s), then releases it itself. The lease must not
/// lapse before that, or a device could take the lane while the CLI is still on the task. With
/// this slack it lapses by itself only if the orchestrator never released it.
pub const SYSTEM_LEASE_SLACK: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    who: Principal,
    expires_at: Instant,
    /// Since when the (device) holder has had no connection (the caller reports it). Always
    /// `None` for a system holder.
    offline_since: Option<Instant>,
}

impl Held {
    fn is_device(&self, device: &str) -> bool {
        matches!(&self.who, Principal::Device(d) if d == device)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Lease {
    held: Option<Held>,
}

impl Lease {
    /// Drop a lease that lapsed or whose holder has been gone too long. The key of the principal
    /// that lost it, if one was dropped.
    pub fn expire(&mut self, now: Instant) -> Option<String> {
        if self.lapsed(now) {
            return self.held.take().map(|h| h.who.key().to_owned());
        }
        None
    }

    /// Whether the lease is held and has lapsed by time (TTL, offline grace, a system run's
    /// deadline) at `now`; nothing changes.
    fn lapsed(&self, now: Instant) -> bool {
        self.held.as_ref().is_some_and(|h| {
            now >= h.expires_at
                || h.offline_since
                    .is_some_and(|t| now.saturating_duration_since(t) >= LEASE_OFFLINE_GRACE)
        })
    }

    /// The device whose lease lapsed by time at `now` and has not been dropped yet (never a
    /// system holder); nothing changes. The room keeps it for a device with items still waiting
    /// (`actor.rs` `Shared::expire_lease`: renewed by [`Self::touch`] instead).
    pub fn lapsed_device(&self, now: Instant) -> Option<String> {
        match &self.held {
            Some(Held {
                who: Principal::Device(d),
                ..
            }) if self.lapsed(now) => Some(d.clone()),
            _ => None,
        }
    }

    /// When the lease lapses by itself (TTL, offline grace or a system run's deadline), if held.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.held.as_ref().map(|h| match h.offline_since {
            Some(t) => h.expires_at.min(t + LEASE_OFFLINE_GRACE),
            None => h.expires_at,
        })
    }

    /// The current holder's key and its expiry, after dropping a lapsed lease.
    pub fn holder(&mut self, now: Instant) -> Option<(&str, Instant)> {
        self.expire(now);
        self.held.as_ref().map(|h| (h.who.key(), h.expires_at))
    }

    /// The current holder, after dropping a lapsed lease.
    pub fn holder_principal(&mut self, now: Instant) -> Option<&Principal> {
        self.expire(now);
        self.held.as_ref().map(|h| &h.who)
    }

    /// May `device` write now? Changes nothing but a lapsed lease. `Err(holder key)` otherwise
    /// (also while a system principal holds it).
    pub fn check_write(&mut self, device: &str, now: Instant) -> Result<(), String> {
        match self.holder(now) {
            Some((holder, _)) if holder != device => Err(holder.to_owned()),
            _ => Ok(()),
        }
    }

    /// After an accepted write command of `device`: take the lease if free, or renew it. Only
    /// after [`Lease::check_write`] passed under the same lock.
    pub fn touch(&mut self, device: &str, now: Instant) {
        self.held = Some(Held {
            who: Principal::device(device),
            expires_at: now + LEASE_TTL,
            offline_since: None,
        });
    }

    /// `lease.acquire` of a device. Free, lapsed or already its own: taken or renewed,
    /// `Ok(None)`. Another principal's (device or system): refused (`Err(holder key)`) unless
    /// `takeover` (the caller checked ACL `exec`), then `Ok(Some(previous holder key))`.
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

    /// [`Lease::acquire`] for a lane of the AI talk group: a **system** holder (an orchestrator
    /// run) is never taken, not even with `takeover` (`Err(system key)`): a lane is driven
    /// through the group, and the run is ended there (task cancel), never by a lane-addressed
    /// `lease.acquire`. Another device's lease is taken over as with [`Lease::acquire`].
    pub fn acquire_keep_system(
        &mut self,
        device: &str,
        takeover: bool,
        now: Instant,
    ) -> Result<Option<String>, String> {
        if let Some(h) = self.holder_principal(now)
            && h.is_system()
        {
            return Err(h.key().to_owned());
        }
        self.acquire(device, takeover, now)
    }

    /// A system principal takes the lease for one run whose deadline is `until`. Free, lapsed or
    /// already this system principal's: taken, held until `until` **plus**
    /// [`SYSTEM_LEASE_SLACK`] (the orchestrator releases it when the run ends and its lane is
    /// gone; the slack keeps it from lapsing while the dispatcher is still timing the run out).
    /// Held by anyone else (a device, another system reason): refused with `Err(holder key)`.
    /// There is no takeover from a device: the orchestrator never takes a lane from a phone.
    pub fn acquire_system(
        &mut self,
        reason: SystemReason,
        until: Instant,
        now: Instant,
    ) -> Result<(), String> {
        let me = Principal::System(reason);
        if let Some(h) = self.holder_principal(now)
            && *h != me
        {
            return Err(h.key().to_owned());
        }
        if until <= now {
            return Err(me.key().to_owned());
        }
        self.held = Some(Held {
            who: me,
            expires_at: until + SYSTEM_LEASE_SLACK,
            offline_since: None,
        });
        Ok(())
    }

    /// The run of this system principal waited for its owner: its deadline moved to `until`, and
    /// the lease with it (`until` plus [`SYSTEM_LEASE_SLACK`]). Only while it is this
    /// principal's and not lapsed; never taken here, never shortened below `now`. True if
    /// changed.
    pub fn extend_system(&mut self, reason: SystemReason, until: Instant, now: Instant) -> bool {
        self.expire(now);
        match self.held.as_mut() {
            Some(h) if h.who == Principal::System(reason) && until > now => {
                h.expires_at = until + SYSTEM_LEASE_SLACK;
                true
            }
            _ => false,
        }
    }

    /// Release if held by this system principal. True if it was.
    pub fn release_system(&mut self, reason: SystemReason) -> bool {
        if self
            .held
            .as_ref()
            .is_some_and(|h| h.who == Principal::System(reason))
        {
            self.held = None;
            return true;
        }
        false
    }

    /// Release if held by `device`. True if it was.
    pub fn release_by(&mut self, device: &str) -> bool {
        if self.held.as_ref().is_some_and(|h| h.is_device(device)) {
            self.held = None;
            return true;
        }
        false
    }

    /// Release whoever holds it (emergency lock, process end, room deletion). True if held.
    pub fn release(&mut self) -> bool {
        self.held.take().is_some()
    }

    /// The last connection of `device` closed. Never affects a system holder.
    pub fn device_offline(&mut self, device: &str, now: Instant) {
        if let Some(h) = self.held.as_mut()
            && h.is_device(device)
            && h.offline_since.is_none()
        {
            h.offline_since = Some(now);
        }
    }

    /// `device` has a connection again.
    pub fn device_online(&mut self, device: &str) {
        if let Some(h) = self.held.as_mut()
            && h.is_device(device)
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

    /// A system principal never takes a device's lease, and a device cannot write while a
    /// system run holds it (only an explicit takeover, which reports the system key).
    #[test]
    fn system_lease_is_its_own_kind() {
        let t = Instant::now();
        let until = t + Duration::from_secs(1800);
        let sys = SystemReason::Delegation;
        let mut l = Lease::default();
        l.touch("a", t);
        assert_eq!(l.acquire_system(sys, until, t), Err("a".into()));
        assert_eq!(l.holder(t).map(|h| h.0.to_owned()), Some("a".into()));

        let mut l = Lease::default();
        assert_eq!(l.acquire_system(sys, until, t), Ok(()));
        assert_eq!(l.check_write("a", t), Err(sys.key().into()));
        assert_eq!(l.acquire("a", false, t), Err(sys.key().into()));
        // Another system reason is refused too.
        assert_eq!(
            l.acquire_system(SystemReason::Schedule, until, t),
            Err(sys.key().into())
        );
        // The same one renews (one run per lane at a time is the orchestrator's rule).
        assert_eq!(l.acquire_system(sys, until, t), Ok(()));
        // Not renewed by time passing, no 120 s TTL: held until its own deadline.
        assert_eq!(
            l.check_write("a", t + LEASE_TTL + Duration::from_secs(1)),
            Err(sys.key().into())
        );
        // Device connection events never touch it.
        l.device_offline(sys.key(), t);
        assert_eq!(l.next_deadline(), Some(until + SYSTEM_LEASE_SLACK));
        assert!(!l.release_by(sys.key()), "a device release never frees it");
        assert!(!l.release_system(SystemReason::Review));
        // The owner's takeover (ACL exec, checked by the caller) reports the system key.
        assert_eq!(l.acquire("a", true, t), Ok(Some(sys.key().into())));
        assert!(!l.release_system(sys));
        // A group lane: no takeover of a system holder, even with `takeover`.
        let mut l = Lease::default();
        l.acquire_system(sys, until, t).unwrap();
        assert_eq!(l.acquire_keep_system("a", true, t), Err(sys.key().into()));
        assert_eq!(l.acquire_keep_system("a", false, t), Err(sys.key().into()));
        assert_eq!(l.holder(t).map(|h| h.0.to_owned()), Some(sys.key().into()));
        // Lapsed by itself only after its deadline and the slack: free for a device again.
        let lapsed = until + SYSTEM_LEASE_SLACK;
        assert_eq!(l.acquire_keep_system("a", false, lapsed), Ok(None));
        // A device's lease is still taken over as before.
        assert_eq!(
            l.acquire_keep_system("b", true, lapsed),
            Ok(Some("a".into()))
        );
        // A deadline in the past is never taken.
        let mut l = Lease::default();
        assert_eq!(l.acquire_system(sys, t, t), Err(sys.key().into()));
        // Lapses after its deadline and the slack.
        let mut l = Lease::default();
        l.acquire_system(sys, until, t).unwrap();
        assert_eq!(l.expire(lapsed), Some(sys.key().into()));
        assert!(l.holder_principal(lapsed).is_none());
    }

    /// Item 7: the run's deadline passes before the dispatcher has timed it out (next tick) and
    /// its lane is gone (stop wait): the system lease is still held then, so no device takes the
    /// lane while the CLI may still be on the task; the orchestrator's release frees it at once.
    #[test]
    fn system_lease_outlives_the_run_deadline_until_released() {
        let t = Instant::now();
        let until = t + Duration::from_secs(60);
        let sys = SystemReason::OwnerTask;
        let mut l = Lease::default();
        l.acquire_system(sys, until, t).unwrap();
        // The dispatcher's tick, then the lane's stop wait (10 s): still the run's.
        for late in [
            Duration::ZERO,
            Duration::from_millis(250),
            Duration::from_secs(11),
        ] {
            let at = until + late;
            assert_eq!(l.check_write("a", at), Err(sys.key().into()), "{late:?}");
            assert_eq!(l.acquire_keep_system("a", true, at), Err(sys.key().into()));
            assert_eq!(l.acquire("a", false, at), Err(sys.key().into()));
            assert_eq!(l.expire(at), None);
        }
        // Released by the orchestrator once the lane is gone: a device may take it.
        assert!(l.release_system(sys));
        assert_eq!(l.acquire_keep_system("a", false, until), Ok(None));
    }
}
