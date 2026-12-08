//! Who may connect, and how much (owner decisions 2026-12-03: same home network; 2026-12-07:
//! private VPN addresses; 2026-12-08: internet access as an owner switch, off by default).
//!
//! - [`is_local_source`]: the source addresses both listeners always accept. Loopback, IPv4
//!   private (RFC 1918), link-local and shared/private-VPN (100.64.0.0/10, as Tailscale uses),
//!   IPv6 unique-local and link-local; an IPv4-mapped IPv6 address is judged as the IPv4
//!   address it carries.
//! - [`is_public_source`]: the other unicast addresses. Accepted only while the owner has
//!   switched internet access on ([`Sources::Internet`]); otherwise dropped right after
//!   `accept()`, before TLS, like every address that is neither.
//! - [`is_lan_bindable`]: the addresses the Bridge may listen on when same-network access is on.
//!   Never the unspecified address, never a public one.
//!
//! Internet access changes only which source addresses get past the first check. The per-source
//! limits below, the pairing-failure limit, mTLS and the owner's approval of every pairing apply
//! to every source the same way.
//! - [`SourceGate`]: per source address, at most so many connections at once, so many in the TLS
//!   handshake (before authentication) at once, and so many new ones in a window; and a cap on
//!   handshakes for the whole listener, so one source never holds every pre-auth place.
//!   Refusals are logged at most once per [`LOG_EVERY`] and reason, with the number left out.
//! - [`source_key`]: what counts as one source. A public IPv6 address counts as its whole /64,
//!   which one host can fill with addresses of its own; every other address counts by itself
//!   (devices on one home network share their /64).
//! - [`Windowed`]: a sliding-window count per key. Used for the requests of one source on one
//!   listener ([`SourceLimits::per_source_requests`]), and per device for HTTP requests and
//!   WebSocket commands ([`DeviceLimits`]).
//!
//! Every number lives here: [`SourceLimits::SERVICE`], [`SourceLimits::PAIRING`],
//! [`DEVICE_COMMANDS`], [`DEVICE_HTTP_REQUESTS`], [`SERVICE_REQUEST_TIMEOUT`] and the pairing
//! constants at the end. (`conns::MAX_WS_PER_DEVICE` and `conns::MAX_CONNS_PER_DEVICE` sit with
//! the registration they limit.)
//!
//! Known limit: a router that forwards a port from the internet and also rewrites the source
//! address (source NAT, "NAT loopback" or some "DMZ" modes) makes internet traffic look like it
//! comes from the router's private address. The filter can't tell that apart, so with port
//! forwarding the private-source check is no protection at all: mTLS and the owner's pairing
//! approval are (docs/NETWORK.md). The same holds for 100.64.0.0/10 on a PC that an internet
//! provider puts directly behind carrier-grade NAT.
//!
//! Every function here takes its addresses and times as arguments, so the tests never need to
//! bind anything but loopback.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How often one refusal reason is logged at most, per listener.
pub const LOG_EVERY: Duration = Duration::from_secs(10);
/// Most source addresses tracked at once per listener. A new source beyond this is refused (it
/// can only happen while that many sources are connected or recently connected).
const MAX_TRACKED: usize = 4096;

/// So many events in a sliding window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub max: usize,
    pub window: Duration,
}

/// Per device, over all its WebSockets: commands that are not room commands (`service.rs`:
/// `sync.request`, `history.*`, `exec.profile.list`, `approval.response`, `cert.renew`,
/// `control.*`, and frames that do not parse). Room commands have their own limits in the room
/// services. One command at a time per WebSocket is already the rule: the loop reads the next
/// frame only once the last command has its answer (a replay or a renewal included).
pub const DEVICE_COMMANDS: Rate = Rate {
    max: 60,
    window: Duration::from_secs(10),
};
/// Per device, over all its connections: HTTP requests on the service listener (`/v1/whoami`,
/// the WebSocket upgrade, unknown paths).
pub const DEVICE_HTTP_REQUESTS: Rate = Rate {
    max: 30,
    window: Duration::from_secs(10),
};
/// How long the service listener may take for one HTTP request, from its head to the response.
/// (The pairing listener has its own, `BridgeConfig::pairing_request_timeout`.) A WebSocket ends
/// its request with the upgrade; the socket itself has its own limits.
pub const SERVICE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// What counts as one source for every per-source limit: the canonical address, but a public
/// IPv6 address as its /64. One host usually gets a whole /64 and can use any address in it, so
/// counting addresses would give it thousands of shares. Local IPv6 addresses (unique-local,
/// link-local) count one by one: every device on the home network shares the same /64.
pub fn source_key(ip: IpAddr) -> IpAddr {
    let ip = canonical(ip);
    match ip {
        IpAddr::V6(v6) if is_public_source(ip) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        other => other,
    }
}

/// The group of a source for [`SourceLimits::per_group_handshakes`]: a public IPv4 address as
/// its /24. `None` for everything else (local addresses, and IPv6, whose /64 is already one
/// source by [`source_key`]).
pub fn group_key(ip: IpAddr) -> Option<[u8; 3]> {
    match canonical(ip) {
        IpAddr::V4(v4) if is_public_source(IpAddr::V4(v4)) => {
            let [a, b, c, _] = v4.octets();
            Some([a, b, c])
        }
        _ => None,
    }
}

/// A sliding-window count per key. A refusal changes nothing; a key whose window is empty is
/// forgotten once [`MAX_TRACKED`] keys are known, and a new key beyond that is refused.
pub struct Windowed<K> {
    rate: Rate,
    inner: Mutex<HashMap<K, VecDeque<Instant>>>,
}

impl<K: Eq + Hash + Clone> Windowed<K> {
    pub fn new(rate: Rate) -> Self {
        Self {
            rate,
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Count one event of `key` at `now`, if its window has room. `false`: refused, nothing
    /// counted.
    pub fn take(&self, key: K, now: Instant) -> bool {
        let Rate { max, window } = self.rate;
        let live = |t: &Instant| now.saturating_duration_since(*t) < window;
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !g.contains_key(&key) && g.len() >= MAX_TRACKED {
            g.retain(|_, q| q.back().is_some_and(live));
            if g.len() >= MAX_TRACKED {
                return false;
            }
        }
        let q = g.entry(key).or_default();
        while q.front().is_some_and(|t| !live(t)) {
            q.pop_front();
        }
        if q.len() >= max {
            return false;
        }
        q.push_back(now);
        true
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// The per-device limits ([`DEVICE_COMMANDS`], [`DEVICE_HTTP_REQUESTS`]). One for the whole
/// Bridge, kept by the connection tracker, so a reconnect starts with the same counts.
pub struct DeviceLimits {
    commands: Windowed<String>,
    http: Windowed<String>,
}

impl Default for DeviceLimits {
    fn default() -> Self {
        Self {
            commands: Windowed::new(DEVICE_COMMANDS),
            http: Windowed::new(DEVICE_HTTP_REQUESTS),
        }
    }
}

impl DeviceLimits {
    /// One WebSocket command that is not a room command. `false`: answer `rate.limited`.
    pub fn command(&self, device_id: &str, now: Instant) -> bool {
        self.commands.take(device_id.to_owned(), now)
    }

    /// One HTTP request on the service listener. `false`: answer `429 rate.limited`.
    pub fn http_request(&self, device_id: &str, now: Instant) -> bool {
        self.http.take(device_id.to_owned(), now)
    }
}

/// 100.64.0.0/10 (RFC 6598): the private-VPN range that Tailscale and similar tools use.
fn v4_private_vpn(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && (b & 0xc0) == 64
}

fn v4_local(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private() || ip.is_link_local() || v4_private_vpn(ip)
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

/// Whether a connection from `ip` may be accepted while internet access is on, beyond the local
/// ones: any other unicast address. Never the unspecified, broadcast or multicast address, and
/// never `0.0.0.0/8`.
pub fn is_public_source(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => {
            !v4_local(v4) && v4.octets()[0] != 0 && !v4.is_broadcast() && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !v6_unique_local(v6)
                && !v6_link_local(v6)
        }
    }
}

/// Which sources a listener accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sources {
    /// [`is_local_source`] only. The default, and always when internet access is off.
    Local,
    /// Also [`is_public_source`]: internet access is on (only `config::apply_saved` turns it on,
    /// from the owner's saved switch).
    Internet,
}

impl Sources {
    pub fn accepts(self, ip: IpAddr) -> bool {
        is_local_source(ip) || (self == Self::Internet && is_public_source(ip))
    }
}

/// Whether the Bridge may listen on `ip` when same-network access is on: an IPv4 private,
/// link-local or private-VPN (100.64.0.0/10) address, or an IPv6 unique-local one. IPv6
/// link-local needs a zone, which neither the QR code nor the phones accept, so it is left out.
pub fn is_lan_bindable(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => {
            !v4.is_loopback() && (v4.is_private() || v4.is_link_local() || v4_private_vpn(v4))
        }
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
    /// Connections from one public IPv4 /24 ([`group_key`]) still in the TLS handshake, so a
    /// few neighbouring addresses can't hold every pre-auth place. Local sources are not grouped.
    pub per_group_handshakes: usize,
    /// New connections from one source within `window`.
    pub per_source_rate: usize,
    /// HTTP requests from one source within `window`, over all its connections (keep-alive
    /// included). More get `429 rate.limited`.
    pub per_source_requests: usize,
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
        per_group_handshakes: 16,
        per_source_rate: 30,
        per_source_requests: 60,
        window: Duration::from_secs(10),
        exempt_loopback: true,
    };
    /// The pairing listener: 4 places in all, at most 2 for one source. A phone polls its status
    /// about once a second.
    pub const PAIRING: Self = Self {
        per_source: 2,
        per_source_handshakes: 2,
        handshakes: 4,
        per_group_handshakes: 4,
        per_source_rate: 20,
        per_source_requests: 30,
        window: Duration::from_secs(10),
        exempt_loopback: true,
    };
    /// The service listener while internet access is on (A3, 2026-12-08). Anyone on the internet
    /// can open TLS handshakes, and a handshake can't be told apart from the owner's phone before
    /// it is authenticated. So more places in the handshake (32), at most 8 of them for one
    /// public IPv4 /24, and a shorter handshake (`config::INTERNET_HANDSHAKE_TIMEOUT`). Per
    /// source as [`Self::SERVICE`].
    pub const SERVICE_INTERNET: Self = Self {
        handshakes: 32,
        per_group_handshakes: 8,
        ..Self::SERVICE
    };
    /// The pairing listener while internet access is on: 8 places in the handshake (with
    /// `config::INTERNET_PAIRING_CONNECTIONS` connections), at most 3 for one public IPv4 /24.
    /// Per source as [`Self::PAIRING`].
    pub const PAIRING_INTERNET: Self = Self {
        handshakes: 8,
        per_group_handshakes: 3,
        ..Self::PAIRING
    };

    /// The built-in limits that these may not exceed, for `sources`. Internet access only ever
    /// uses the `*_INTERNET` ones; with it off, nothing is looser than before.
    pub fn max_for(pairing: bool, sources: Sources) -> Self {
        match (pairing, sources) {
            (false, Sources::Local) => Self::SERVICE,
            (true, Sources::Local) => Self::PAIRING,
            (false, Sources::Internet) => Self::SERVICE_INTERNET,
            (true, Sources::Internet) => Self::PAIRING_INTERNET,
        }
    }

    /// Whether these limits are no looser than `max` anywhere: so many places or fewer, a window
    /// at least as long, and loopback exempt only if `max` exempts it too.
    pub fn within(&self, max: &Self) -> bool {
        self.per_source <= max.per_source
            && self.per_source_handshakes <= max.per_source_handshakes
            && self.handshakes <= max.handshakes
            && self.per_group_handshakes <= max.per_group_handshakes
            && self.per_source_rate <= max.per_source_rate
            && self.per_source_requests <= max.per_source_requests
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
    /// The source's public IPv4 /24 has its share of pre-auth places.
    GroupBusy,
    /// Only for the log: the listener has no free place at all.
    ListenerFull,
    /// Only for the log: the service listener refuses everything during the emergency lock.
    EmergencyLocked,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotLocal => "source address is not accepted (not on this PC's network)",
            Self::SourceBusy => "too many connections from one source",
            Self::TooFast => "too many new connections from one source",
            Self::HandshakesFull => "every pre-authentication place is taken",
            Self::GroupBusy => "too many connections in the handshake from one network (/24)",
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
    /// Pre-auth places per [`group_key`]; a group with none is removed.
    groups: HashMap<[u8; 3], usize>,
    /// Per reason: when it was last logged, and how many were left out since.
    logged: HashMap<Refusal, (Instant, u64)>,
}

/// See the module docs. One per listener.
pub struct SourceGate {
    limits: SourceLimits,
    sources: Sources,
    inner: Mutex<Inner>,
}

/// One admitted connection. Dropping it gives its places back.
pub struct SourceTicket {
    gate: Arc<SourceGate>,
    /// `None` for an exempt loopback source.
    ip: Option<IpAddr>,
    /// The source's [`group_key`], if it has one.
    group: Option<[u8; 3]>,
    in_handshake: bool,
}

impl SourceGate {
    pub fn new(limits: SourceLimits, sources: Sources) -> Arc<Self> {
        Arc::new(Self {
            limits,
            sources,
            inner: Mutex::new(Inner::default()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Admit a connection from `peer` at `now`, in its handshake.
    pub fn admit(self: &Arc<Self>, peer: IpAddr, now: Instant) -> Result<SourceTicket, Refusal> {
        let ip = canonical(peer);
        if !self.sources.accepts(ip) {
            return Err(Refusal::NotLocal);
        }
        if self.limits.exempt_loopback && ip.is_loopback() {
            return Ok(SourceTicket {
                gate: self.clone(),
                ip: None,
                group: None,
                in_handshake: false,
            });
        }
        let group = group_key(ip);
        let ip = source_key(ip);
        let l = self.limits;
        let mut g = self.lock();
        if g.handshakes >= l.handshakes {
            return Err(Refusal::HandshakesFull);
        }
        if let Some(group) = group
            && g.groups
                .get(&group)
                .is_some_and(|n| *n >= l.per_group_handshakes)
        {
            return Err(Refusal::GroupBusy);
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
        if let Some(group) = group {
            *g.groups.entry(group).or_default() += 1;
        }
        Ok(SourceTicket {
            gate: self.clone(),
            ip: Some(ip),
            group,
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
        if let Some(group) = self.group
            && let Some(n) = g.groups.get_mut(&group)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                g.groups.remove(&group);
            }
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

/// Per source ([`source_key`]), how many wrong pairing tokens may reach the pairing manager. A
/// source that has used its share gets `429` without the manager ever seeing its requests. One
/// per pairing listener, so per pairing session.
///
/// Wrong tokens never end the session (SEC-DOS-04): the 256-bit token can't be guessed, and
/// anyone who can reach the listener can send wrong ones. Only misuse of the right token
/// (replays) counts towards the session's lockout (`bridge_security::pairing`). This share only
/// keeps a guessing host from flooding the manager and the log.
///
/// A request takes its place *before* it reaches the pairing manager ([`PairingFailures::reserve`]),
/// so requests of one source that run at the same time can't get past the limit together: the
/// failures plus the requests in flight of a source stay below it.
pub const PAIRING_FAILURES_PER_SOURCE: u32 = 2;
/// Wrong tokens of one session, over all sources, at which the Bridge warns in its log that
/// someone is guessing. The session stays open: closing it would hand outsiders the very thing
/// SEC-DOS-04 takes away. The warning repeats each time the count doubles.
pub const PAIRING_FAILURES_WARN: u32 = 8;

#[derive(Default)]
struct Tally {
    failed: u32,
    in_flight: u32,
}

pub struct PairingFailures {
    by_source: Mutex<HashMap<IpAddr, Tally>>,
    /// Wrong tokens of this session, from every source, uncapped and counted.
    total: AtomicU32,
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
            total: AtomicU32::new(0),
            exempt_loopback,
        })
    }

    /// Wrong tokens counted so far in this session, from every source.
    pub fn total(&self) -> u32 {
        self.total.load(Ordering::Relaxed)
    }

    /// Count one wrong token for the whole session; warn at [`PAIRING_FAILURES_WARN`] and at
    /// each doubling after it.
    fn count_total(&self) {
        let n = self.total.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        if n >= PAIRING_FAILURES_WARN && n.is_power_of_two() {
            tracing::warn!(
                wrong_tokens = n,
                "many wrong pairing tokens in this session; someone may be guessing. The session \
                 stays open; cancel it on the PC if the phone is not yours"
            );
        }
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
        let untracked = || {
            Some(PairingAttempt {
                failures: self.clone(),
                ip: None,
            })
        };
        if self.exempt_loopback && ip.is_loopback() {
            return untracked();
        }
        let ip = source_key(ip);
        let mut g = self.lock();
        // A new source beyond the bound goes on without a share. Refusing it would let someone
        // with that many addresses keep the owner's phone out; wrong tokens can't end the
        // session, so letting it through costs one token check.
        if !g.contains_key(&ip) && g.len() >= MAX_TRACKED {
            return untracked();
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
        self.failures.count_total();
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
            // Private VPN (Tailscale and the like), owner decision 2026-12-07.
            "100.64.0.1",
            "100.127.255.254",
            "::ffff:100.100.1.2",
            "fd7a:115c:a1e0::1",
        ] {
            assert!(is_local_source(ip(ok)), "{ok}");
            assert!(!is_public_source(ip(ok)), "{ok}");
        }
        for bad in [
            "8.8.8.8",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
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

    /// Internet access widens the first check to public unicast sources, and nothing else.
    #[test]
    fn public_sources_only_with_internet_access() {
        for public in [
            "8.8.8.8",
            "203.0.113.5",
            "100.128.0.1",
            "::ffff:8.8.8.8",
            "2001:db8::1",
            "2600::1",
        ] {
            assert!(is_public_source(ip(public)), "{public}");
            assert!(!Sources::Local.accepts(ip(public)), "{public}");
            assert!(Sources::Internet.accepts(ip(public)), "{public}");
        }
        for never in [
            "0.0.0.0",
            "0.1.2.3",
            "255.255.255.255",
            "224.0.0.1",
            "::",
            "ff02::1",
        ] {
            assert!(!Sources::Internet.accepts(ip(never)), "{never}");
        }
        for local in ["127.0.0.1", "192.168.0.20", "100.64.0.1", "fd00::1"] {
            assert!(Sources::Local.accepts(ip(local)), "{local}");
            assert!(Sources::Internet.accepts(ip(local)), "{local}");
        }
    }

    /// A public source gets in only with internet access, and then under the same per-source
    /// limits as any other.
    #[test]
    fn public_sources_keep_the_per_source_limits() {
        let t = Instant::now();
        let local = SourceGate::new(TEST, Sources::Local);
        assert_eq!(
            local.admit(ip("203.0.113.5"), t).err(),
            Some(Refusal::NotLocal)
        );
        let gate = SourceGate::new(TEST, Sources::Internet);
        let a = ip("203.0.113.5");
        let mut first = gate.admit(a, t).unwrap();
        let _second = gate.admit(a, t).unwrap();
        assert_eq!(gate.admit(a, t).err(), Some(Refusal::SourceBusy));
        first.handshake_done();
        let _third = gate.admit(a, t).unwrap();
        assert_eq!(gate.admit(a, t).err(), Some(Refusal::SourceBusy));
        drop(first);
        // The rate limit too.
        let b = ip("198.51.100.7");
        for _ in 0..TEST.per_source_rate {
            drop(gate.admit(b, t).unwrap());
        }
        assert_eq!(gate.admit(b, t).err(), Some(Refusal::TooFast));
        assert_eq!(
            gate.admit(ip("255.255.255.255"), t).err(),
            Some(Refusal::NotLocal)
        );
        // Pairing failures are counted per public source like any other.
        let f = PairingFailures::new(true);
        for _ in 0..PAIRING_FAILURES_PER_SOURCE {
            f.reserve(a).unwrap().failed();
        }
        assert!(f.reserve(a).is_none());
    }

    #[test]
    fn only_private_addresses_are_bindable() {
        for ok in [
            "192.168.0.10",
            "10.1.2.3",
            "172.20.0.5",
            "169.254.1.1",
            "fd00::5",
            "100.64.0.1",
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
            "100.128.0.1",
            "224.0.0.1",
        ] {
            assert!(!is_lan_bindable(ip(bad)), "{bad}");
        }
    }

    const TEST: SourceLimits = SourceLimits {
        per_source: 3,
        per_source_handshakes: 2,
        handshakes: 4,
        per_group_handshakes: 4,
        per_source_rate: 5,
        per_source_requests: 5,
        window: Duration::from_secs(10),
        exempt_loopback: true,
    };

    /// A public IPv6 host counts as its /64; everything else address by address.
    #[test]
    fn a_public_ipv6_host_is_one_source_per_64() {
        let key = |s| source_key(ip(s));
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff::9"));
        assert_eq!(key("2001:db8:1:2::1"), ip("2001:db8:1:2::"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        // Local IPv6: devices of one home network share the /64, so each counts alone.
        assert_ne!(key("fd00::1"), key("fd00::2"));
        assert_ne!(key("fe80::1"), key("fe80::2"));
        assert_eq!(key("::ffff:203.0.113.5"), ip("203.0.113.5"));
        assert_ne!(key("203.0.113.5"), key("203.0.113.6"));
    }

    /// "One source with several addresses filling the listener's places": with internet access,
    /// a host that rotates through the addresses of its /64 still gets one share.
    #[test]
    fn many_addresses_of_one_64_share_one_place() {
        let gate = SourceGate::new(TEST, Sources::Internet);
        let t = Instant::now();
        let _a = gate.admit(ip("2001:db8:5::1"), t).unwrap();
        let _b = gate.admit(ip("2001:db8:5::2"), t).unwrap();
        assert_eq!(
            gate.admit(ip("2001:db8:5::3"), t).err(),
            Some(Refusal::SourceBusy)
        );
        // Another /64 has its own share.
        assert!(gate.admit(ip("2001:db8:6::1"), t).is_ok());
        // Pairing failures too.
        let f = PairingFailures::new(true);
        for n in 0..PAIRING_FAILURES_PER_SOURCE {
            f.reserve(ip(&format!("2001:db8:5::{}", n + 10)))
                .unwrap()
                .failed();
        }
        assert!(f.reserve(ip("2001:db8:5::99")).is_none());
        assert!(f.reserve(ip("2001:db8:7::1")).is_some());
    }

    #[test]
    fn windowed_counts_refuse_without_counting_and_slide() {
        let w = Windowed::new(Rate {
            max: 3,
            window: Duration::from_secs(10),
        });
        let t = Instant::now();
        let (a, b) = (usize::MAX, usize::MAX - 1);
        for _ in 0..3 {
            assert!(w.take(a, t));
        }
        // Refusals change nothing: the window still ends 10 s after the first three.
        for _ in 0..100 {
            assert!(!w.take(a, t + Duration::from_secs(9)));
        }
        assert!(w.take(b, t));
        assert!(w.take(a, t + Duration::from_secs(10)));
        // A full table refuses a new key while every window is live...
        for n in 0..MAX_TRACKED - 2 {
            assert!(w.take(n, t));
        }
        assert!(!w.take(usize::MAX - 2, t));
        // ...and forgets the keys whose window is empty once it is needed.
        let later = t + Duration::from_secs(60);
        assert!(w.take(usize::MAX - 2, later));
        assert_eq!(w.tracked(), 1);
    }

    #[test]
    fn device_limits_are_per_device_and_kind() {
        let l = DeviceLimits::default();
        let t = Instant::now();
        for _ in 0..DEVICE_COMMANDS.max {
            assert!(l.command("d1", t));
        }
        assert!(!l.command("d1", t));
        assert!(l.command("d2", t));
        // HTTP requests have their own count.
        for _ in 0..DEVICE_HTTP_REQUESTS.max {
            assert!(l.http_request("d1", t));
        }
        assert!(!l.http_request("d1", t));
        assert!(l.command("d1", t + DEVICE_COMMANDS.window));
    }

    /// SEC-DOS-04: wrong tokens are counted for the whole session (for the warning), and a full
    /// table lets new sources through rather than keep the owner's phone out.
    #[test]
    fn pairing_failures_never_lock_out_new_sources() {
        let f = PairingFailures::new(true);
        {
            let mut g = f.lock();
            for n in 0..MAX_TRACKED {
                let a = Ipv4Addr::from(0x0a00_0000 + n as u32);
                g.insert(IpAddr::V4(a), Tally::default());
            }
        }
        let attempt = f.reserve(ip("192.168.9.9")).expect("let through");
        attempt.failed();
        assert_eq!(f.total(), 1);
        // Untracked: it never holds a share.
        assert!(f.reserve(ip("192.168.9.9")).is_some());
        assert_eq!(f.lock().len(), MAX_TRACKED);
    }

    #[test]
    fn foreign_sources_are_refused_before_anything_is_counted() {
        let gate = SourceGate::new(TEST, Sources::Local);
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
        let gate = SourceGate::new(TEST, Sources::Local);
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
        let gate = SourceGate::new(TEST, Sources::Local);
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
        let gate = SourceGate::new(TEST, Sources::Local);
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
        let gate = SourceGate::new(
            SourceLimits {
                exempt_loopback: false,
                ..TEST
            },
            Sources::Local,
        );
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
        let gate = SourceGate::new(TEST, Sources::Local);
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
        assert!(
            !SourceLimits {
                per_group_handshakes: 17,
                ..svc
            }
            .within(&svc)
        );
    }

    /// A3: internet access raises only the listener totals (service 32, pairing 8) and adds the
    /// /24 group share; per source nothing changes. With it off nothing is looser than before.
    #[test]
    fn internet_limits_raise_totals_and_group_sources() {
        use SourceLimits as L;
        assert_eq!(L::max_for(false, Sources::Local), L::SERVICE);
        assert_eq!(L::max_for(true, Sources::Local), L::PAIRING);
        let (svc, pair) = (L::SERVICE_INTERNET, L::PAIRING_INTERNET);
        assert_eq!((svc.handshakes, svc.per_group_handshakes), (32, 8));
        assert_eq!((pair.handshakes, pair.per_group_handshakes), (8, 3));
        for (internet, local) in [(svc, L::SERVICE), (pair, L::PAIRING)] {
            assert_eq!(
                L {
                    handshakes: local.handshakes,
                    per_group_handshakes: local.per_group_handshakes,
                    ..internet
                },
                local
            );
            // Local sources are not grouped (their group share is the total), so the local limits
            // are within the internet ones once they get the internet group share.
            assert!(
                L {
                    per_group_handshakes: internet.per_group_handshakes,
                    ..local
                }
                .within(&internet)
            );
            // The local limits never pass for internet access: no group share there.
            assert!(!local.within(&internet));
            assert!(!internet.within(&local));
            // The group share is a real limit, below the total.
            assert!(internet.per_group_handshakes < internet.handshakes);
            assert!(local.per_group_handshakes >= local.handshakes);
        }
        assert_eq!(L::max_for(false, Sources::Internet), svc);
        assert_eq!(L::max_for(true, Sources::Internet), pair);
    }

    /// A3: one public IPv4 /24 holds at most its share of pre-auth places, whatever its number of
    /// addresses; other networks and local sources still get theirs.
    #[test]
    fn one_ipv4_24_never_holds_every_pre_auth_place() {
        let limits = SourceLimits {
            per_source_handshakes: 1,
            handshakes: 6,
            per_group_handshakes: 3,
            ..TEST
        };
        let gate = SourceGate::new(limits, Sources::Internet);
        let t = Instant::now();
        let mut held = vec![];
        for n in 1..=3 {
            held.push(gate.admit(ip(&format!("203.0.113.{n}")), t).unwrap());
        }
        assert_eq!(
            gate.admit(ip("203.0.113.200"), t).err(),
            Some(Refusal::GroupBusy)
        );
        // Mapped IPv4 is the same group.
        assert_eq!(
            gate.admit(ip("::ffff:203.0.113.9"), t).err(),
            Some(Refusal::GroupBusy)
        );
        // Another /24, and a local source, are not held up.
        held.push(gate.admit(ip("203.0.114.1"), t).unwrap());
        held.push(gate.admit(ip("192.168.0.5"), t).unwrap());
        // A finished handshake gives the group's place back; the connection stays.
        held[0].handshake_done();
        held.push(gate.admit(ip("203.0.113.200"), t).unwrap());
        assert_eq!(
            gate.admit(ip("203.0.113.201"), t).err(),
            Some(Refusal::GroupBusy)
        );
        // So does a dropped connection still in its handshake.
        drop(held.remove(1));
        assert!(gate.admit(ip("203.0.113.202"), t).is_ok());
        assert_eq!(group_key(ip("192.168.0.5")), None);
        assert_eq!(group_key(ip("2001:db8::1")), None);
        assert_eq!(group_key(ip("203.0.113.7")), Some([203, 0, 113]));
    }
}
