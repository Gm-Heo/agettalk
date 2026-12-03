//! Who may connect, and how much (owner decision 2026-12-03: same home network only, before G4).
//!
//! - [`is_local_source`]: the only source addresses either listener accepts. Loopback, IPv4
//!   private (RFC 1918) and link-local, IPv6 unique-local and link-local; an IPv4-mapped IPv6
//!   address is judged as the IPv4 address it carries. Everything else is dropped right after
//!   `accept()`, before TLS.
//! - [`is_lan_bindable`]: the addresses the Bridge may listen on when same-network access is on.
//!   Never the unspecified address, never a public one.
//! - [`SourceGate`]: per source address, at most so many connections at once, so many in the TLS
//!   handshake (before authentication) at once, and so many new ones in a window; and a cap on
//!   handshakes for the whole listener, so one source never holds every pre-auth place.
//!   Refusals are logged at most once per [`LOG_EVERY`] and reason, with the number left out.
//!
//! Known limit: a router that forwards a port from the internet and also rewrites the source
//! address (source NAT, "NAT loopback" or some "DMZ" modes) makes internet traffic look like it
//! comes from the router's private address. The filter can't tell that apart. That is one reason
//! why port forwarding stays unsupported until the G4 gate has passed (docs/NETWORK.md).
//!
//! Every function here takes its addresses and times as arguments, so the tests never need to
//! bind anything but loopback.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How often one refusal reason is logged at most, per listener.
pub const LOG_EVERY: Duration = Duration::from_secs(10);
/// Most source addresses tracked at once per listener. A new source beyond this is refused (it
/// can only happen while that many sources are connected or recently connected).
const MAX_TRACKED: usize = 4096;

fn v4_local(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private() || ip.is_link_local()
}

fn v6_unique_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn v6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// An IPv4-mapped IPv6 address as the IPv4 address it carries; anything else as it is.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Whether a connection from `ip` may be accepted at all. See the module docs for the known
/// limit with routers that rewrite source addresses.
pub fn is_local_source(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => v4_local(v4),
        IpAddr::V6(v6) => v6.is_loopback() || v6_unique_local(v6) || v6_link_local(v6),
    }
}

/// Whether the Bridge may listen on `ip` when same-network access is on: an IPv4 private or
/// link-local address, or an IPv6 unique-local one. IPv6 link-local needs a zone, which neither
/// the QR code nor the phones accept, so it is left out.
pub fn is_lan_bindable(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => !v4.is_loopback() && (v4.is_private() || v4.is_link_local()),
        IpAddr::V6(v6) => v6_unique_local(v6),
    }
}

/// The limits of one listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceLimits {
    /// Connections from one source at once (WebSockets included).
    pub per_source: usize,
    /// Connections from one source still in the TLS handshake.
    pub per_source_handshakes: usize,
    /// Connections from all sources still in the TLS handshake.
    pub handshakes: usize,
    /// New connections from one source within `window`.
    pub per_source_rate: usize,
    pub window: Duration,
    /// Loopback sources are not counted: they are this PC, which can reach the Bridge anyway.
    /// Tests turn this off to check the limits on a loopback socket.
    pub exempt_loopback: bool,
}

impl SourceLimits {
    /// The service listener: 64 places in all, at most 16 for one source and 16 in the
    /// handshake.
    pub const SERVICE: Self = Self {
        per_source: 16,
        per_source_handshakes: 4,
        handshakes: 16,
        per_source_rate: 30,
        window: Duration::from_secs(10),
        exempt_loopback: true,
    };
    /// The pairing listener: 4 places in all, at most 2 for one source.
    pub const PAIRING: Self = Self {
        per_source: 2,
        per_source_handshakes: 2,
        handshakes: 4,
        per_source_rate: 20,
        window: Duration::from_secs(10),
        exempt_loopback: true,
    };

    /// Whether these limits are no looser than `max` anywhere: so many places or fewer, a window
    /// at least as long, and loopback exempt only if `max` exempts it too.
    pub fn within(&self, max: &Self) -> bool {
        self.per_source <= max.per_source
            && self.per_source_handshakes <= max.per_source_handshakes
            && self.handshakes <= max.handshakes
            && self.per_source_rate <= max.per_source_rate
            && self.window >= max.window
            && (!self.exempt_loopback || max.exempt_loopback)
    }
}

/// Why a connection was dropped right after `accept()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// Not a loopback, private or link-local address.
    NotLocal,
    /// The source has its share of connections or handshakes.
    SourceBusy,
    /// The source opened too many connections in the window.
    TooFast,
    /// Every pre-auth place of the listener is taken.
    HandshakesFull,
    /// Only for the log: the listener has no free place at all.
    ListenerFull,
    /// Only for the log: the service listener refuses everything during the emergency lock.
    EmergencyLocked,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotLocal => "source address is not on this PC's network",
            Self::SourceBusy => "too many connections from one source",
            Self::TooFast => "too many new connections from one source",
            Self::HandshakesFull => "every pre-authentication place is taken",
            Self::ListenerFull => "limit reached",
            Self::EmergencyLocked => "emergency lock",
        }
    }
}

#[derive(Default)]
struct Source {
    open: usize,
    handshakes: usize,
    recent: VecDeque<Instant>,
}

#[derive(Default)]
struct Inner {
    sources: HashMap<IpAddr, Source>,
    handshakes: usize,
    /// Per reason: when it was last logged, and how many were left out since.
    logged: HashMap<Refusal, (Instant, u64)>,
}

/// See the module docs. One per listener.
pub struct SourceGate {
    limits: SourceLimits,
    inner: Mutex<Inner>,
}

/// One admitted connection. Dropping it gives its places back.
pub struct SourceTicket {
    gate: Arc<SourceGate>,
    /// `None` for an exempt loopback source.
    ip: Option<IpAddr>,
    in_handshake: bool,
}

impl SourceGate {
    pub fn new(limits: SourceLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            inner: Mutex::new(Inner::default()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Admit a connection from `peer` at `now`, in its handshake.
    pub fn admit(self: &Arc<Self>, peer: IpAddr, now: Instant) -> Result<SourceTicket, Refusal> {
        let ip = canonical(peer);
        if !is_local_source(ip) {
            return Err(Refusal::NotLocal);
        }
        if self.limits.exempt_loopback && ip.is_loopback() {
            return Ok(SourceTicket {
                gate: self.clone(),
                ip: None,
                in_handshake: false,
            });
        }
        let l = self.limits;
        let mut g = self.lock();
        if g.handshakes >= l.handshakes {
            return Err(Refusal::HandshakesFull);
        }
        if !g.sources.contains_key(&ip) && g.sources.len() >= MAX_TRACKED {
            prune(&mut g, now, l.window);
            if g.sources.len() >= MAX_TRACKED {
                return Err(Refusal::SourceBusy);
            }
        }
        let s = g.sources.entry(ip).or_default();
        while s
            .recent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= l.window)
        {
            s.recent.pop_front();
        }
        let refused = if s.open >= l.per_source || s.handshakes >= l.per_source_handshakes {
            Some(Refusal::SourceBusy)
        } else if s.recent.len() >= l.per_source_rate {
            Some(Refusal::TooFast)
        } else {
            None
        };
        if let Some(r) = refused {
            if s.open == 0 && s.recent.is_empty() {
                g.sources.remove(&ip);
            }
            return Err(r);
        }
        s.open += 1;
        s.handshakes += 1;
        s.recent.push_back(now);
        g.handshakes += 1;
        Ok(SourceTicket {
            gate: self.clone(),
            ip: Some(ip),
            in_handshake: true,
        })
    }

    /// Whether a refusal should be logged now. If so, also how many of that reason were left
    /// out since it was last logged.
    pub fn should_log(&self, why: Refusal, now: Instant) -> Option<u64> {
        let mut g = self.lock();
        match g.logged.get_mut(&why) {
            Some((at, skipped)) if now.saturating_duration_since(*at) < LOG_EVERY => {
                *skipped += 1;
                None
            }
            Some((at, skipped)) => {
                let n = *skipped;
                *at = now;
                *skipped = 0;
                Some(n)
            }
            None => {
                g.logged.insert(why, (now, 0));
                Some(0)
            }
        }
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.lock().sources.len()
    }
}

/// Drop sources with nothing open and nothing in the window.
fn prune(g: &mut Inner, now: Instant, window: Duration) {
    g.sources.retain(|_, s| {
        s.open > 0
            || s.recent
                .back()
                .is_some_and(|t| now.saturating_duration_since(*t) < window)
    });
}

impl SourceTicket {
    /// The handshake is over (authenticated or not): its pre-auth place is free again.
    pub fn handshake_done(&mut self) {
        if !std::mem::take(&mut self.in_handshake) {
            return;
        }
        let Some(ip) = self.ip else { return };
        let mut g = self.gate.lock();
        g.handshakes = g.handshakes.saturating_sub(1);
        if let Some(s) = g.sources.get_mut(&ip) {
            s.handshakes = s.handshakes.saturating_sub(1);
        }
    }
}

impl Drop for SourceTicket {
    fn drop(&mut self) {
        self.handshake_done();
        let Some(ip) = self.ip else { return };
        let mut g = self.gate.lock();
        if let Some(s) = g.sources.get_mut(&ip) {
            s.open = s.open.saturating_sub(1);
            if s.open == 0 && s.recent.is_empty() {
                g.sources.remove(&ip);
            }
        }
    }
}

/// Per source, how many wrong pairing tokens the pairing session may count. The session itself
/// ends after `PAIRING_MAX_FAILURES` (5) failures in all; without this, any host on the network
/// could end the owner's pairing with five wrong tokens. A source that has used its share gets
/// `429` without the pairing manager ever seeing the request, so it counts no further failure.
/// It takes three different sources to end a session that way. One per pairing listener.
///
/// A request takes its place *before* it reaches the pairing manager ([`PairingFailures::reserve`]),
/// so requests of one source that run at the same time can't get past the limit together: the
/// failures plus the requests in flight of a source stay below it.
pub const PAIRING_FAILURES_PER_SOURCE: u32 = 2;

#[derive(Default)]
struct Tally {
    failed: u32,
    in_flight: u32,
}

pub struct PairingFailures {
    by_source: Mutex<HashMap<IpAddr, Tally>>,
    /// Loopback is this PC and not counted. Tests turn this off, like
    /// [`SourceLimits::exempt_loopback`].
    exempt_loopback: bool,
}

/// One request's place in its source's share ([`PairingFailures::reserve`]). Dropping it (the
/// request ended without a wrong token, or was cancelled) gives the place back; [`Self::failed`]
/// turns it into a counted failure.
pub struct PairingAttempt {
    failures: Arc<PairingFailures>,
    /// `None` for an exempt loopback source.
    ip: Option<IpAddr>,
}

impl PairingFailures {
    pub fn new(exempt_loopback: bool) -> Arc<Self> {
        Arc::new(Self {
            by_source: Mutex::new(HashMap::new()),
            exempt_loopback,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Tally>> {
        self.by_source
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for one request of `peer`, or `None` if its failures and its requests in flight
    /// already fill its share. Atomic: requests that run at the same time each see the others.
    pub fn reserve(self: &Arc<Self>, peer: IpAddr) -> Option<PairingAttempt> {
        let ip = canonical(peer);
        if self.exempt_loopback && ip.is_loopback() {
            return Some(PairingAttempt {
                failures: self.clone(),
                ip: None,
            });
        }
        let mut g = self.lock();
        // Bounded by the per-source connection limits and the session's own five failures. A new
        // source beyond the bound is refused: the session is protected first.
        if !g.contains_key(&ip) && g.len() >= MAX_TRACKED {
            return None;
        }
        let t = g.entry(ip).or_default();
        if t.failed.saturating_add(t.in_flight) >= PAIRING_FAILURES_PER_SOURCE {
            if t.failed == 0 && t.in_flight == 0 {
                g.remove(&ip);
            }
            return None;
        }
        t.in_flight += 1;
        Some(PairingAttempt {
            failures: self.clone(),
            ip: Some(ip),
        })
    }
}

impl PairingAttempt {
    /// The request was answered with a wrong token: its place stays taken, as a failure.
    pub fn failed(mut self) {
        let Some(ip) = self.ip.take() else { return };
        let mut g = self.failures.lock();
        if let Some(t) = g.get_mut(&ip) {
            t.in_flight = t.in_flight.saturating_sub(1);
            t.failed = t.failed.saturating_add(1);
        }
    }
}

impl Drop for PairingAttempt {
    fn drop(&mut self) {
        let Some(ip) = self.ip.take() else { return };
        let mut g = self.failures.lock();
        if let Some(t) = g.get_mut(&ip) {
            t.in_flight = t.in_flight.saturating_sub(1);
            if t.failed == 0 && t.in_flight == 0 {
                g.remove(&ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn only_local_sources_are_accepted() {
        for ok in [
            "127.0.0.1",
            "127.9.9.9",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.20",
            "169.254.3.4",
            "::1",
            "fd12:3456::1",
            "fc00::1",
            "fe80::1",
            "::ffff:192.168.1.20",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_local_source(ip(ok)), "{ok}");
        }
        for bad in [
            "8.8.8.8",
            "172.32.0.1",
            "100.64.0.1",
            "203.0.113.5",
            "0.0.0.0",
            "255.255.255.255",
            "2001:db8::1",
            "2600::1",
            "::",
            "::ffff:8.8.8.8",
            "::ffff:203.0.113.5",
            // IPv4-compatible (deprecated) is not mapped: judged as IPv6, which it isn't local.
            "::8.8.8.8",
            "ff02::1",
        ] {
            assert!(!is_local_source(ip(bad)), "{bad}");
        }
    }

    #[test]
    fn only_private_addresses_are_bindable() {
        for ok in [
            "192.168.0.10",
            "10.1.2.3",
            "172.20.0.5",
            "169.254.1.1",
            "fd00::5",
        ] {
            assert!(is_lan_bindable(ip(ok)), "{ok}");
        }
        for bad in [
            "0.0.0.0",
            "::",
            "127.0.0.1",
            "::1",
            "8.8.8.8",
            "203.0.113.5",
            "2001:db8::1",
            "fe80::1",
            "100.64.0.1",
            "224.0.0.1",
        ] {
            assert!(!is_lan_bindable(ip(bad)), "{bad}");
        }
    }

    const TEST: SourceLimits = SourceLimits {
        per_source: 3,
        per_source_handshakes: 2,
        handshakes: 4,
        per_source_rate: 5,
        window: Duration::from_secs(10),
        exempt_loopback: true,
    };

    #[test]
    fn foreign_sources_are_refused_before_anything_is_counted() {
        let gate = SourceGate::new(TEST);
        let t = Instant::now();
        assert_eq!(gate.admit(ip("8.8.8.8"), t).err(), Some(Refusal::NotLocal));
        assert_eq!(
            gate.admit(ip("::ffff:8.8.8.8"), t).err(),
            Some(Refusal::NotLocal)
        );
        assert_eq!(gate.tracked(), 0);
    }

    #[test]
    fn one_source_gets_its_share_and_no_more() {
        let gate = SourceGate::new(TEST);
        let t = Instant::now();
        let a = ip("192.168.0.20");
        // The mapped form is the same source.
        let a6 = ip("::ffff:192.168.0.20");
        let mut first = gate.admit(a, t).unwrap();
        let mut second = gate.admit(a6, t).unwrap();
        // Two in the handshake: the third waits for a handshake to end.
        assert_eq!(gate.admit(a, t).err(), Some(Refusal::SourceBusy));
        first.handshake_done();
        let mut third = gate.admit(a, t).unwrap();
        first.handshake_done(); // twice is harmless
        second.handshake_done();
        third.handshake_done();
        // Three open: the share is used up even though handshakes are free.
        assert_eq!(gate.admit(a, t).err(), Some(Refusal::SourceBusy));
        // Another source still gets in.
        let _other = gate.admit(ip("192.168.0.21"), t).unwrap();
        drop(first);
        assert!(gate.admit(a, t).is_ok());
    }

    #[test]
    fn one_source_never_holds_every_pre_auth_place() {
        let gate = SourceGate::new(TEST);
        let t = Instant::now();
        let mut held = vec![];
        for s in ["10.0.0.1", "10.0.0.1", "10.0.0.2", "10.0.0.2"] {
            held.push(gate.admit(ip(s), t).unwrap());
        }
        // The listener's pre-auth places are full; nobody new gets one.
        assert_eq!(
            gate.admit(ip("10.0.0.3"), t).err(),
            Some(Refusal::HandshakesFull)
        );
        // A finished handshake frees one; the connection itself stays.
        held[0].handshake_done();
        assert!(gate.admit(ip("10.0.0.3"), t).is_ok());
        // Loopback is this PC: never counted, never refused for limits.
        for _ in 0..20 {
            held.push(gate.admit(ip("127.0.0.1"), t).unwrap());
        }
    }

    #[test]
    fn new_connections_are_rate_limited_per_source() {
        let gate = SourceGate::new(TEST);
        let t = Instant::now();
        let a = ip("192.168.0.30");
        for _ in 0..TEST.per_source_rate {
            drop(gate.admit(a, t).unwrap());
        }
        assert_eq!(gate.admit(a, t).err(), Some(Refusal::TooFast));
        assert!(gate.admit(ip("192.168.0.31"), t).is_ok());
        let later = t + TEST.window;
        drop(gate.admit(a, later).unwrap());
        // Nothing open and the window over: the source is forgotten.
        let much_later = later + TEST.window;
        drop(gate.admit(ip("192.168.0.32"), much_later).unwrap());
        assert!(gate.tracked() <= 3);
    }

    #[test]
    fn loopback_is_limited_when_not_exempt() {
        let gate = SourceGate::new(SourceLimits {
            exempt_loopback: false,
            ..TEST
        });
        let t = Instant::now();
        let a = gate.admit(ip("127.0.0.1"), t).unwrap();
        let _b = gate.admit(ip("127.0.0.1"), t).unwrap();
        assert_eq!(
            gate.admit(ip("127.0.0.1"), t).err(),
            Some(Refusal::SourceBusy)
        );
        drop(a);
        assert!(gate.admit(ip("127.0.0.1"), t).is_ok());
    }

    #[test]
    fn refusals_are_logged_at_most_once_per_period() {
        let gate = SourceGate::new(TEST);
        let t = Instant::now();
        assert_eq!(gate.should_log(Refusal::NotLocal, t), Some(0));
        for _ in 0..1000 {
            assert_eq!(gate.should_log(Refusal::NotLocal, t), None);
        }
        // Another reason has its own period.
        assert_eq!(gate.should_log(Refusal::TooFast, t), Some(0));
        assert_eq!(
            gate.should_log(Refusal::NotLocal, t + LOG_EVERY),
            Some(1000)
        );
    }

    #[test]
    fn wrong_pairing_tokens_are_counted_per_source() {
        let f = PairingFailures::new(true);
        let other = ip("192.168.0.66");
        for _ in 0..PAIRING_FAILURES_PER_SOURCE {
            f.reserve(other).expect("a place").failed();
        }
        assert!(f.reserve(other).is_none());
        assert!(f.reserve(ip("::ffff:192.168.0.66")).is_none());
        assert!(f.reserve(ip("192.168.0.20")).is_some());
        for _ in 0..10 {
            f.reserve(ip("127.0.0.1")).unwrap().failed();
        }
        assert!(f.reserve(ip("127.0.0.1")).is_some());
        // Not exempt: loopback is one source like any other.
        let strict = PairingFailures::new(false);
        for _ in 0..PAIRING_FAILURES_PER_SOURCE {
            strict.reserve(ip("127.0.0.1")).unwrap().failed();
        }
        assert!(strict.reserve(ip("127.0.0.1")).is_none());
    }

    /// Requests of one source in flight at once hold places: together they never get more
    /// wrong tokens to the pairing manager than the share. One that ends without a wrong token
    /// (or is cancelled, which drops it) gives its place back.
    #[test]
    fn requests_in_flight_hold_their_places() {
        let f = PairingFailures::new(true);
        let a = ip("192.168.0.66");
        let first = f.reserve(a).unwrap();
        let second = f.reserve(a).unwrap();
        assert!(f.reserve(a).is_none(), "a third in flight");
        drop(second);
        let third = f.reserve(a).unwrap();
        first.failed();
        third.failed();
        assert!(f.reserve(a).is_none());
        // A source whose requests all ended well is forgotten.
        let b = ip("192.168.0.67");
        drop(f.reserve(b).unwrap());
        assert_eq!(f.lock().len(), 1);
    }

    #[test]
    fn limits_within_never_loosen() {
        let svc = SourceLimits::SERVICE;
        assert!(svc.within(&svc));
        let strict = SourceLimits {
            exempt_loopback: false,
            per_source: 1,
            ..svc
        };
        assert!(strict.within(&svc));
        assert!(
            !SourceLimits {
                per_source: 17,
                ..svc
            }
            .within(&svc)
        );
        assert!(
            !SourceLimits {
                window: Duration::from_secs(1),
                ..svc
            }
            .within(&svc)
        );
        assert!(!svc.within(&strict));
    }
}
