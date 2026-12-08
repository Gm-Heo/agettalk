//! Connections to the service port that were refused before they were a paired device's (J2):
//! a TLS handshake that failed or took too long (no client certificate, one the Device CA did not
//! issue), and a certificate whose device is revoked, expired or not registered. The PC sees the
//! newest of them and a count per reason.
//!
//! **Audit rows only for a certificate the Device CA issued** ([`RefusedReason::audited`]:
//! revoked, expired, unknown device). A TLS failure or timeout needs nothing but a TCP connection,
//! so with internet access on any scanner could write them: they stay in memory only, or they
//! would push the owner's real history out of the bounded audit log (`AUDIT_MAX_ROWS`). The
//! audited ones go out at most once per reason and source every [`AUDIT_EVERY`], and at most
//! [`AUDIT_PER_HOUR`] in all per hour; the rest is counted in the next entry of its reason and
//! source (`more=`). A source is [`crate::netpolicy::source_key`]: a public IPv6 address counts
//! as its /64, so one host can't fill the list or the slots with addresses of its own.
//!
//! **Nothing secret is kept**: a reason code, the source address and times. No certificate, name,
//! token or anything the peer sent. Everything is bounded: [`RING_MAX`] entries, [`KEYS_MAX`]
//! rate-limit slots, [`PENDING_MAX`] audit entries waiting to be written.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use time::OffsetDateTime;

/// Newest refusals kept for the PC's list.
pub(crate) const RING_MAX: usize = 64;
/// Repeats of the newest entry (same reason and source) within this time are merged into it.
pub(crate) const MERGE_WITHIN: Duration = Duration::from_secs(60);
/// At most one audit entry per reason and source this often.
pub(crate) const AUDIT_EVERY: Duration = Duration::from_secs(10 * 60);
/// Reason-and-source slots of the audit rate limit; the oldest goes when it is full.
pub(crate) const KEYS_MAX: usize = 256;
/// Audit entries waiting to be written (the ticker writes them every 30 s, so a flood costs at
/// most this many commits then); more are counted in the next one of their slot.
pub(crate) const PENDING_MAX: usize = 16;
/// Audit entries of refused connections per hour, over every reason and source.
pub(crate) const AUDIT_PER_HOUR: u32 = 12;
const HOUR: Duration = Duration::from_secs(60 * 60);

/// Why a connection was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RefusedReason {
    /// The TLS handshake failed: no client certificate, one the Device CA did not issue, or
    /// anything else that broke it.
    Tls,
    /// The TLS handshake did not finish in time.
    TlsTimeout,
    /// The certificate's device is revoked.
    Revoked,
    /// The certificate has expired.
    Expired,
    /// The certificate names no registered device, or not the serial that is registered now.
    UnknownDevice,
}

impl RefusedReason {
    #[cfg(test)]
    pub(crate) const ALL: [RefusedReason; 5] = [
        RefusedReason::Tls,
        RefusedReason::TlsTimeout,
        RefusedReason::Revoked,
        RefusedReason::Expired,
        RefusedReason::UnknownDevice,
    ];

    /// The code in the audit `detail` and on the admin wire.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            RefusedReason::Tls => "tls",
            RefusedReason::TlsTimeout => "tlsTimeout",
            RefusedReason::Revoked => "revoked",
            RefusedReason::Expired => "expired",
            RefusedReason::UnknownDevice => "unknownDevice",
        }
    }

    /// Whether refusals of this reason go to the audit log: only when the peer showed a
    /// certificate that the Device CA issued. TLS failures and timeouts are memory only.
    pub(crate) fn audited(self) -> bool {
        match self {
            RefusedReason::Tls | RefusedReason::TlsTimeout => false,
            RefusedReason::Revoked | RefusedReason::Expired | RefusedReason::UnknownDevice => true,
        }
    }

    fn index(self) -> usize {
        match self {
            RefusedReason::Tls => 0,
            RefusedReason::TlsTimeout => 1,
            RefusedReason::Revoked => 2,
            RefusedReason::Expired => 3,
            RefusedReason::UnknownDevice => 4,
        }
    }

    /// The reason of a refused access check (`BridgeState::authorize`). `None` for the emergency
    /// lock, which refuses every device and is no failure of this one.
    pub(crate) fn of_access(e: crate::state::AccessError) -> Option<Self> {
        use bridge_security::registry::DeviceAuthError;
        match e {
            crate::state::AccessError::EmergencyLocked => None,
            crate::state::AccessError::Device(d) => Some(match d {
                DeviceAuthError::Revoked => RefusedReason::Revoked,
                DeviceAuthError::Expired => RefusedReason::Expired,
                DeviceAuthError::Unknown | DeviceAuthError::SerialMismatch => {
                    RefusedReason::UnknownDevice
                }
            }),
        }
    }
}

/// One line of the PC's list: the newest refusal of a reason and source, and how many in a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RefusedEntry {
    /// Unix seconds of the newest one.
    pub(crate) at: i64,
    pub(crate) reason: RefusedReason,
    pub(crate) source: IpAddr,
    /// Merged repeats, at least 1.
    pub(crate) count: u64,
    /// When the newest one came (monotonic), for merging.
    seen: Instant,
}

/// An audit entry to write: `reason=<code> source=<address> more=<N>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RefusedAudit {
    pub(crate) at: OffsetDateTime,
    pub(crate) reason: RefusedReason,
    pub(crate) source: IpAddr,
    /// Left out since the last entry of this reason and source.
    pub(crate) more: u64,
}

impl RefusedAudit {
    /// The audit `detail` (the `key=value` grammar of the store; an IPv6 address has only
    /// hex digits, `:` and `.`).
    pub(crate) fn detail(&self) -> String {
        format!(
            "reason={} source={} more={}",
            self.reason.as_str(),
            self.source,
            self.more
        )
    }
}

#[derive(Debug)]
struct Slot {
    /// When its last audit entry was made; `None`: none yet.
    last: Option<Instant>,
    /// When it was last refused: the slot least recently seen goes first when they are full.
    seen: Instant,
    /// Left out since its last entry.
    more: u64,
}

#[derive(Debug, Default)]
struct Inner {
    ring: VecDeque<RefusedEntry>,
    totals: [u64; 5],
    slots: HashMap<(RefusedReason, IpAddr), Slot>,
    pending: Vec<RefusedAudit>,
    /// The start of the current hour of [`AUDIT_PER_HOUR`] and the entries made in it.
    hour: Option<(Instant, u32)>,
}

/// See the module docs. A leaf mutex, held only for a few steps.
#[derive(Debug, Default)]
pub(crate) struct Refusals {
    inner: Mutex<Inner>,
}

impl Refusals {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A connection from `source` was refused for `reason`. Cheap and never blocks for long.
    pub(crate) fn note(&self, reason: RefusedReason, source: IpAddr) {
        self.note_at(reason, source, Instant::now(), OffsetDateTime::now_utc());
    }

    fn note_at(&self, reason: RefusedReason, source: IpAddr, now: Instant, wall: OffsetDateTime) {
        // An IPv4 address mapped into IPv6 is the IPv4 one; a public IPv6 address its /64.
        let source = crate::netpolicy::source_key(source);
        let mut g = self.lock();
        let i = reason.index();
        g.totals[i] = g.totals[i].saturating_add(1);
        let at = wall.unix_timestamp();
        match g.ring.back_mut() {
            Some(last)
                if last.reason == reason
                    && last.source == source
                    && now.saturating_duration_since(last.seen) < MERGE_WITHIN =>
            {
                last.count = last.count.saturating_add(1);
                last.at = at;
                last.seen = now;
            }
            _ => {
                if g.ring.len() >= RING_MAX {
                    g.ring.pop_front();
                }
                g.ring.push_back(RefusedEntry {
                    at,
                    reason,
                    source,
                    count: 1,
                    seen: now,
                });
            }
        }
        if !reason.audited() {
            return;
        }
        let key = (reason, source);
        if !g.slots.contains_key(&key) {
            if g.slots.len() >= KEYS_MAX
                && let Some(oldest) = g.slots.iter().min_by_key(|(_, s)| s.seen).map(|(k, _)| *k)
            {
                g.slots.remove(&oldest);
            }
            g.slots.insert(
                key,
                Slot {
                    last: None,
                    seen: now,
                    more: 0,
                },
            );
        }
        let hour_left = match g.hour {
            Some((start, n)) if now.saturating_duration_since(start) < HOUR => n < AUDIT_PER_HOUR,
            _ => true,
        };
        let room = g.pending.len() < PENDING_MAX;
        let Some(slot) = g.slots.get_mut(&key) else {
            return;
        };
        slot.seen = now;
        let due = slot
            .last
            .is_none_or(|last| now.saturating_duration_since(last) >= AUDIT_EVERY);
        if !due || !hour_left || !room {
            // Not now (too soon for its slot, the hour's entries used, or no room to write):
            // counted in the next one of its slot.
            slot.more = slot.more.saturating_add(1);
            return;
        }
        let more = std::mem::take(&mut slot.more);
        slot.last = Some(now);
        g.hour = match g.hour {
            Some((start, n)) if now.saturating_duration_since(start) < HOUR => Some((start, n + 1)),
            _ => Some((now, 1)),
        };
        g.pending.push(RefusedAudit {
            at: wall,
            reason,
            source,
            more,
        });
    }

    /// The newest refusals, newest first, and the count per reason since the start (in the
    /// order of [`RefusedReason::ALL`]).
    pub(crate) fn recent(&self) -> (Vec<RefusedEntry>, [u64; 5]) {
        let g = self.lock();
        (g.ring.iter().rev().cloned().collect(), g.totals)
    }

    /// The audit entries to write now (and forget).
    pub(crate) fn take_audits(&self) -> Vec<RefusedAudit> {
        std::mem::take(&mut self.lock().pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, n))
    }

    fn public(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn repeats_are_merged_and_audits_rate_limited() {
        let r = Refusals::default();
        let t0 = Instant::now();
        let wall = OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000);
        for k in 0..5 {
            r.note_at(
                RefusedReason::Revoked,
                ip(1),
                t0 + Duration::from_secs(k),
                wall,
            );
        }
        r.note_at(RefusedReason::Expired, ip(1), t0, wall);
        let (list, totals) = r.recent();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].reason, RefusedReason::Expired);
        assert_eq!(list[1].count, 5);
        assert_eq!(totals, [0, 0, 5, 1, 0]);
        let audits = r.take_audits();
        assert_eq!(audits.len(), 2);
        assert_eq!(
            audits[0].detail(),
            "reason=revoked source=192.168.0.1 more=0"
        );
        assert!(r.take_audits().is_empty());
        // Ten minutes later: one entry with the four left out.
        r.note_at(
            RefusedReason::Revoked,
            ip(1),
            t0 + AUDIT_EVERY + Duration::from_secs(5),
            wall,
        );
        let audits = r.take_audits();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].more, 4);
    }

    /// A2: a TLS failure or timeout needs no certificate, so anyone on the internet can cause
    /// one: they are kept in memory (list and totals) and never become audit rows.
    #[test]
    fn tls_failures_are_memory_only() {
        let r = Refusals::default();
        let t0 = Instant::now();
        let wall = OffsetDateTime::UNIX_EPOCH;
        for n in 0..=255u8 {
            let source = public(&format!("203.0.113.{n}"));
            r.note_at(RefusedReason::Tls, source, t0, wall);
            r.note_at(
                RefusedReason::TlsTimeout,
                source,
                t0 + AUDIT_EVERY * 2,
                wall,
            );
        }
        let (list, totals) = r.recent();
        assert_eq!(list.len(), RING_MAX);
        assert_eq!(totals, [256, 256, 0, 0, 0]);
        assert!(r.take_audits().is_empty());
        assert!(r.lock().slots.is_empty());
        assert!(!RefusedReason::Tls.audited() && !RefusedReason::TlsTimeout.audited());
        for reason in [
            RefusedReason::Revoked,
            RefusedReason::Expired,
            RefusedReason::UnknownDevice,
        ] {
            assert!(reason.audited());
        }
    }

    /// A2: at most [`AUDIT_PER_HOUR`] audit rows per hour over every reason and source; the rest
    /// is counted in the next row of its reason and source.
    #[test]
    fn audit_rows_are_capped_per_hour() {
        let r = Refusals::default();
        let t0 = Instant::now();
        let wall = OffsetDateTime::UNIX_EPOCH;
        let n = u8::try_from(AUDIT_PER_HOUR).unwrap() + 5;
        for k in 0..n {
            r.note_at(RefusedReason::UnknownDevice, ip(k), t0, wall);
        }
        let first = r.take_audits();
        assert_eq!(first.len(), AUDIT_PER_HOUR as usize);
        // Later in the same hour (each slot due again): still nothing.
        let later = t0 + AUDIT_EVERY + Duration::from_secs(1);
        for k in 0..n {
            r.note_at(RefusedReason::UnknownDevice, ip(k), later, wall);
        }
        assert!(r.take_audits().is_empty());
        // The next hour: a source left out twice says so.
        let next = t0 + HOUR + Duration::from_secs(1);
        r.note_at(RefusedReason::UnknownDevice, ip(n - 1), next, wall);
        let audits = r.take_audits();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].source, ip(n - 1));
        assert_eq!(audits[0].more, 2);
    }

    /// A2: a public IPv6 host counts as its /64, like every per-source limit
    /// (`netpolicy::source_key`): one list line, one slot and one audit row.
    #[test]
    fn a_public_ipv6_64_is_one_source() {
        let r = Refusals::default();
        let t0 = Instant::now();
        let wall = OffsetDateTime::UNIX_EPOCH;
        for k in 1..=50u16 {
            let source = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, k));
            r.note_at(RefusedReason::Revoked, source, t0, wall);
        }
        let (list, _) = r.recent();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].count, 50);
        assert_eq!(list[0].source, public("2001:db8:1:2::"));
        let audits = r.take_audits();
        assert_eq!(audits.len(), 1);
        assert_eq!(
            audits[0].detail(),
            "reason=revoked source=2001:db8:1:2:: more=0"
        );
        assert_eq!(r.lock().slots.len(), 1);
    }

    #[test]
    fn everything_is_bounded() {
        let r = Refusals::default();
        let t0 = Instant::now();
        let wall = OffsetDateTime::UNIX_EPOCH;
        for n in 0..=255u8 {
            for reason in RefusedReason::ALL {
                r.note_at(reason, ip(n), t0, wall);
            }
        }
        let (list, _) = r.recent();
        assert_eq!(list.len(), RING_MAX);
        assert!(r.lock().slots.len() <= KEYS_MAX);
        assert_eq!(
            r.take_audits().len(),
            PENDING_MAX.min(AUDIT_PER_HOUR as usize)
        );
    }

    #[test]
    fn a_mapped_ipv4_address_is_the_ipv4_one() {
        let r = Refusals::default();
        let mapped: IpAddr = "::ffff:192.168.0.7".parse().unwrap();
        r.note(RefusedReason::Tls, mapped);
        assert_eq!(r.recent().0[0].source, ip(7));
    }
}
