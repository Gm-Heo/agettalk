//! Tracks live connections per device so revocation / emergency lock can cut them immediately.
//! A cut tells the connection's task to stop. The task drops the socket without waiting for the
//! client, but data already handed to the OS may still arrive (see `service.rs`).
//!
//! The emergency flag lives under the same mutex as the connection table, so "lock + cut all"
//! and "check + register" are each atomic: a connection can never register after the lock and
//! survive it, and nothing registered before the lock escapes the cut.
//!
//! [`ConnectionTracker`] can be shared: it only registers connections and reads state. Locking,
//! unlocking and cutting need the one [`ConnectionControl`]. `Saves` keeps it inside its mutex,
//! so none of that can happen without save tracking.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bridge_security::rng::RngError;
use tokio_util::sync::CancellationToken;

/// The largest number the admin protocol can carry. Epochs and revisions never get above it and
/// never wrap.
pub(crate) const MAX_WIRE: u64 = (1 << 53) - 1;
/// Epochs and revisions start at a random value below this. So at least 2^52 steps are left
/// before [`MAX_WIRE`].
pub(crate) const START_LIMIT: u64 = 1 << 52;

/// Identifies one emergency lock, and so what an unlock may lift. It starts at a random value in
/// each process. Not for display: show the [`LockNumber`].
///
/// There is no conversion from a [`LockNumber`], so it cannot be used to unlock by mistake:
/// ```
/// use bridge_daemon::{BridgeHandle, LockView};
/// fn unlock(h: &BridgeHandle, v: LockView) { drop(h.emergency_unlock(v.epoch)); }
/// ```
/// ```compile_fail,E0308
/// use bridge_daemon::{BridgeHandle, LockView};
/// fn unlock(h: &BridgeHandle, v: LockView) { drop(h.emergency_unlock(v.number)); }
/// ```
/// ```compile_fail,E0308
/// use bridge_daemon::{BridgeHandle, LockView};
/// fn unlock(h: &BridgeHandle, v: LockView) { drop(h.emergency_unlock(0u64)); }
/// ```
/// ```compile_fail,E0277
/// use bridge_daemon::{BridgeHandle, LockView};
/// fn unlock(h: &BridgeHandle, v: LockView) { drop(h.emergency_unlock(v.number.into())); }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LockEpoch(u64);

impl LockEpoch {
    /// Only for a value that a client sends as `lockEpoch`. `None` if it is out of range.
    pub fn from_wire(value: u64) -> Option<Self> {
        (value <= MAX_WIRE).then_some(Self(value))
    }

    /// The value to send as `lockEpoch`. At most 2^53-1.
    pub fn to_wire(self) -> u64 {
        self.0
    }

    /// The largest epoch can stand for several locks, because it cannot go up any more. So it
    /// never unlocks anything until the next start.
    pub(crate) fn names_one_lock(self) -> bool {
        self.0 < MAX_WIRE
    }
}

/// The short number to show for a lock: how many locks this process had set by then. 0 is a lock
/// from before the restart. Every process counts from 0, so this does not identify a lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockNumber(u64);

impl LockNumber {
    /// The value to send as `lockNumber`. Only for display.
    pub fn for_display(self) -> u64 {
        self.0
    }
}

impl std::fmt::Display for LockNumber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// Where this process starts counting, so that values from another process match its own only by
/// chance (see [`crate::ShutdownView::unsaved_revision`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct StartValues {
    pub epoch: LockEpoch,
    pub revision: u64,
}

impl StartValues {
    /// Two independent values below [`START_LIMIT`]. `random` must use the OS RNG outside tests.
    pub fn new(mut random: impl FnMut() -> Result<[u8; 8], RngError>) -> Result<Self, RngError> {
        // 2^52 divides 2^64, so this is still uniform.
        let mut next = || Ok(u64::from_le_bytes(random()?) % START_LIMIT);
        Ok(Self {
            epoch: LockEpoch(next()?),
            revision: next()?,
        })
    }
}

#[cfg(test)]
impl StartValues {
    pub fn fixed(epoch: u64, revision: u64) -> Self {
        Self {
            epoch: LockEpoch(epoch),
            revision,
        }
    }
}

/// Maximum concurrent WebSocket connections per device. A phone needs one; a few allow for
/// reconnect overlap. Keeps a single (possibly compromised) device from exhausting the
/// listener's connection budget with long-lived sockets.
pub const MAX_WS_PER_DEVICE: usize = 4;
/// Maximum concurrent plain (HTTP, not yet or never upgraded) connections per device, after the
/// TLS handshake. Before it the device is not known; the per-source limits
/// (`netpolicy::SourceLimits`) cover that part. Keeps one device that connects from many
/// addresses from holding every place of the service listener with idle keep-alive connections.
pub const MAX_CONNS_PER_DEVICE: usize = 8;

/// Why a connection was cut. Read by the WebSocket loop to pick the close code, if it can still
/// send one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutReason {
    Revoked,
    Emergency,
    Shutdown,
    /// The server key or the Device CA changed (SEC-KEY-05, SEC-KEY-07): reconnect, and check
    /// the new pin.
    KeyChanged,
}

/// Why a registration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterError {
    EmergencyLocked,
    ShuttingDown,
    TooManyWebSockets,
    /// The device already has [`MAX_CONNS_PER_DEVICE`] plain connections.
    TooManyConnections,
}

#[derive(Clone)]
struct Slot {
    token: CancellationToken,
    reason: Arc<Mutex<Option<CutReason>>>,
    ws: bool,
}

struct Inner {
    next_id: u64,
    emergency: bool,
    /// Set by a shutdown, never cleared.
    stopped: bool,
    /// Goes up by one with each emergency lock, up to [`MAX_WIRE`]. An unlock names the lock it
    /// is meant for, so it can never lift a newer one.
    lock_epoch: LockEpoch,
    by_device: HashMap<String, HashMap<u64, Slot>>,
}

#[derive(Clone)]
pub struct ConnectionTracker {
    inner: Arc<Mutex<Inner>>,
    /// Random for each process (52 bits), so an epoch from an earlier process matches a lock in
    /// this one only by chance. Never changes, so it needs no mutex.
    first_epoch: LockEpoch,
    /// Per-device request and command counts (`netpolicy::DeviceLimits`). A mutex of its own:
    /// counting never waits for a lock or a cut.
    limits: Arc<crate::netpolicy::DeviceLimits>,
}

/// The only way to lock, unlock or cut connections. There is exactly one for each tracker: it
/// cannot be cloned, and only [`ConnectionTracker::new`] creates one.
pub(crate) struct ConnectionControl(ConnectionTracker);

/// Connections that a lock, revocation or shutdown found, still to be cut.
#[must_use = "the connections stay up until they are cut"]
pub(crate) struct PendingCut(Vec<Slot>, CutReason);

impl PendingCut {
    /// Call without any mutex held. Returns the number of connections cut.
    pub fn cut(self) -> usize {
        let Self(slots, why) = self;
        for s in &slots {
            *s.reason.lock().unwrap_or_else(|p| p.into_inner()) = Some(why);
            s.token.cancel();
        }
        slots.len()
    }
}

/// Registration handle; deregisters on drop.
pub struct ConnGuard {
    tracker: ConnectionTracker,
    device_id: String,
    id: u64,
    pub token: CancellationToken,
    reason: Arc<Mutex<Option<CutReason>>>,
}

impl ConnGuard {
    pub fn reason(&self) -> Option<CutReason> {
        *self.reason.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut g = self.tracker.lock();
        if let Some(m) = g.by_device.get_mut(&self.device_id) {
            m.remove(&self.id);
            if m.is_empty() {
                g.by_device.remove(&self.device_id);
            }
        }
    }
}

impl ConnectionTracker {
    /// Start in the persisted emergency state, before any listener exists.
    pub(crate) fn new(emergency: bool, first_epoch: LockEpoch) -> (Self, ConnectionControl) {
        let tracker = Self {
            inner: Arc::new(Mutex::new(Inner {
                next_id: 0,
                emergency,
                stopped: false,
                lock_epoch: first_epoch,
                by_device: HashMap::new(),
            })),
            first_epoch,
            limits: Arc::default(),
        };
        (tracker.clone(), ConnectionControl(tracker))
    }

    /// The short number to show for the lock with this epoch.
    pub fn lock_number(&self, epoch: LockEpoch) -> LockNumber {
        LockNumber(epoch.0.saturating_sub(self.first_epoch.0))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The per-device limits of WebSocket commands and HTTP requests.
    pub fn device_limits(&self) -> &crate::netpolicy::DeviceLimits {
        &self.limits
    }

    /// Register a plain (HTTP) connection. Refused while the emergency lock is active or when the
    /// device already has [`MAX_CONNS_PER_DEVICE`] of them.
    pub(crate) fn register(&self, device_id: &str) -> Result<ConnGuard, RegisterError> {
        self.register_inner(device_id, false)
    }

    /// Register a WebSocket connection. Refused while the emergency lock is active or when the
    /// device already has [`MAX_WS_PER_DEVICE`] live WebSockets.
    pub(crate) fn register_ws(&self, device_id: &str) -> Result<ConnGuard, RegisterError> {
        self.register_inner(device_id, true)
    }

    fn register_inner(&self, device_id: &str, ws: bool) -> Result<ConnGuard, RegisterError> {
        let mut g = self.lock();
        if g.emergency {
            return Err(RegisterError::EmergencyLocked);
        }
        if g.stopped {
            return Err(RegisterError::ShuttingDown);
        }
        let (cap, refusal) = if ws {
            (MAX_WS_PER_DEVICE, RegisterError::TooManyWebSockets)
        } else {
            (MAX_CONNS_PER_DEVICE, RegisterError::TooManyConnections)
        };
        if g.by_device
            .get(device_id)
            .is_some_and(|m| m.values().filter(|s| s.ws == ws).count() >= cap)
        {
            return Err(refusal);
        }
        g.next_id += 1;
        let id = g.next_id;
        let token = CancellationToken::new();
        let reason = Arc::new(Mutex::new(None));
        g.by_device
            .entry(device_id.to_string())
            .or_default()
            .insert(
                id,
                Slot {
                    token: token.clone(),
                    reason: reason.clone(),
                    ws,
                },
            );
        Ok(ConnGuard {
            tracker: self.clone(),
            device_id: device_id.to_string(),
            id,
            token,
            reason,
        })
    }

    /// Whether the lock is on, and the epoch of the newest lock, as one consistent pair.
    pub fn lock_state(&self) -> (bool, LockEpoch) {
        let g = self.lock();
        (g.emergency, g.lock_epoch)
    }

    pub fn is_emergency_locked(&self) -> bool {
        self.lock().emergency
    }

    pub fn count(&self) -> usize {
        self.lock().by_device.values().map(HashMap::len).sum()
    }

    /// How many **different devices** have at least one live connection. Not the number of
    /// connections, and not a "last seen" time.
    pub fn connected_devices(&self) -> usize {
        self.lock()
            .by_device
            .values()
            .filter(|m| !m.is_empty())
            .count()
    }

    /// Live connections of each device that has any, for the admin server's device list.
    pub fn connections_by_device(&self) -> HashMap<String, usize> {
        let g = self.lock();
        g.by_device
            .iter()
            .map(|(id, m)| (id.clone(), m.len()))
            .collect()
    }
}

impl ConnectionControl {
    fn all(g: &Inner) -> Vec<Slot> {
        g.by_device
            .values()
            .flat_map(|m| m.values().cloned())
            .collect()
    }

    /// Snapshot the connections of one device. Revoke it first: whatever registers after that is
    /// refused by its own check of the registry.
    pub fn begin_disconnect(&mut self, device_id: &str) -> PendingCut {
        let slots = match self.0.lock().by_device.get(device_id) {
            Some(m) => m.values().cloned().collect(),
            None => Vec::new(),
        };
        PendingCut(slots, CutReason::Revoked)
    }

    /// Refuse every new connection for good, and snapshot the existing ones. One atomic step,
    /// like the emergency lock, so a connection that is still in its handshake cannot slip
    /// through.
    pub fn begin_stop(&mut self) -> PendingCut {
        let mut g = self.0.lock();
        g.stopped = true;
        PendingCut(Self::all(&g), CutReason::Shutdown)
    }

    /// Snapshot every live connection, to cut them after a server key or Device CA change. New
    /// connections stay allowed: they already use the new key.
    pub fn begin_cut_all(&mut self) -> PendingCut {
        let g = self.0.lock();
        PendingCut(Self::all(&g), CutReason::KeyChanged)
    }

    /// Set the emergency flag, raise the epoch and snapshot every live connection in one step.
    /// Any registration after this point is refused, so no connection can slip through once the
    /// snapshot is cut. Returns the new lock's epoch.
    pub fn begin_emergency_lock(&mut self) -> (LockEpoch, PendingCut) {
        let mut g = self.0.lock();
        g.emergency = true;
        g.lock_epoch.0 = (g.lock_epoch.0 + 1).min(MAX_WIRE);
        (
            g.lock_epoch,
            PendingCut(Self::all(&g), CutReason::Emergency),
        )
    }

    /// Lift the lock if `epoch` still names the newest one. Returns whether it was lifted; the
    /// comparison and the change are one atomic step. `epoch` must come from the request, never
    /// from a fresh read.
    pub fn emergency_unlock_if(&mut self, epoch: LockEpoch) -> bool {
        let mut g = self.0.lock();
        if g.lock_epoch != epoch || !epoch.names_one_lock() {
            return false;
        }
        g.emergency = false;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_security::rng::random_bytes;

    fn tracker(emergency: bool) -> (ConnectionTracker, ConnectionControl) {
        let start = StartValues::new(random_bytes).unwrap();
        ConnectionTracker::new(emergency, start.epoch)
    }

    fn lock(c: &mut ConnectionControl) -> usize {
        c.begin_emergency_lock().1.cut()
    }

    /// M1: registration and the emergency lock are mutually atomic. After the lock, nothing can
    /// register; everything registered before it is cut.
    #[test]
    fn register_refused_after_emergency_lock() {
        let (t, mut c) = tracker(false);
        let before = t.register("d1").unwrap();
        assert_eq!(lock(&mut c), 1);
        assert!(before.token.is_cancelled());
        assert_eq!(before.reason(), Some(CutReason::Emergency));
        assert_eq!(t.register("d1").err(), Some(RegisterError::EmergencyLocked));
        assert_eq!(
            t.register_ws("d2").err(),
            Some(RegisterError::EmergencyLocked)
        );
        assert!(c.emergency_unlock_if(t.lock_state().1));
        assert!(t.register("d1").is_ok());
    }

    /// An unlock that started before a newer lock must not lift that lock, and a tracker
    /// restored as locked refuses from the start.
    #[test]
    fn stale_unlock_does_not_lift_newer_lock() {
        let (t, mut c) = tracker(true);
        assert_eq!(t.register("d1").err(), Some(RegisterError::EmergencyLocked));
        let stale = t.lock_state().1;
        lock(&mut c);
        assert!(!c.emergency_unlock_if(stale));
        assert!(t.is_emergency_locked());
        assert!(c.emergency_unlock_if(t.lock_state().1));
        assert!(!t.is_emergency_locked());
    }

    /// F3: epochs differ between processes and fit in the admin protocol's numbers, while the
    /// displayed numbers stay small. Each number belongs to exactly one epoch.
    #[test]
    fn epochs_are_random_per_process_but_numbers_start_at_zero() {
        let first = tracker(true);
        let mut second = tracker(true);
        assert_ne!(first.0.lock_state().1, second.0.lock_state().1);
        assert!(!second.1.emergency_unlock_if(first.0.lock_state().1));
        assert!(second.0.is_emergency_locked());
        for (t, mut c) in [first, second] {
            assert!(t.lock_state().1.to_wire() < START_LIMIT);
            for n in 0..3 {
                assert_eq!(t.lock_number(t.lock_state().1).for_display(), n);
                lock(&mut c);
            }
        }
    }

    /// The range at both ends: the largest start leaves room for 2^52 steps, nothing gets above
    /// 2^53-1 or wraps, and an epoch that can stand for more than one lock never unlocks.
    #[test]
    fn the_largest_epoch_never_wraps_and_never_unlocks() {
        let largest = StartValues::new(|| Ok([0xff; 8])).unwrap();
        let start = (largest.epoch.to_wire(), largest.revision);
        assert_eq!(start, (START_LIMIT - 1, START_LIMIT - 1));
        assert_eq!(start.0 + START_LIMIT, MAX_WIRE);
        let smallest = StartValues::new(|| Ok([0; 8])).unwrap();
        assert_eq!((smallest.epoch.to_wire(), smallest.revision), (0, 0));
        assert_eq!(LockEpoch::from_wire(MAX_WIRE).unwrap().to_wire(), MAX_WIRE);
        assert_eq!(LockEpoch::from_wire(MAX_WIRE + 1), None);

        let (t, mut c) = ConnectionTracker::new(false, LockEpoch(MAX_WIRE - 2));
        lock(&mut c);
        assert!(c.emergency_unlock_if(LockEpoch(MAX_WIRE - 1)));
        for _ in 0..2 {
            lock(&mut c);
            assert_eq!(t.lock_state(), (true, LockEpoch(MAX_WIRE)));
            assert!(!c.emergency_unlock_if(LockEpoch(MAX_WIRE)));
            assert!(t.is_emergency_locked());
        }
    }

    /// Either value can be the one that fails, and the two are drawn separately.
    #[test]
    fn start_values_need_two_random_draws() {
        for fails_at in 0..2 {
            let mut calls = 0;
            let result = StartValues::new(|| {
                calls += 1;
                if calls > fails_at {
                    return Err(RngError);
                }
                Ok([1; 8])
            });
            assert!(result.is_err());
            assert_eq!(calls, fails_at + 1);
        }
        let mut draws = [[1; 8], [2; 8]].into_iter();
        let start = StartValues::new(|| Ok(draws.next().unwrap())).unwrap();
        assert_ne!(start.epoch.to_wire(), start.revision);
    }

    /// M1 (concurrent): every registration that succeeds while a lock races with it ends up cut.
    /// (One device per registration, so [`MAX_CONNS_PER_DEVICE`] refuses none of them.)
    #[test]
    fn concurrent_register_never_escapes_emergency_lock() {
        for _ in 0..200 {
            let (t, mut c) = tracker(false);
            let barrier = Arc::new(std::sync::Barrier::new(5));
            let regs: Vec<_> = (0..4)
                .map(|i| {
                    let t = t.clone();
                    let b = barrier.clone();
                    std::thread::spawn(move || {
                        b.wait();
                        (0..50)
                            .filter_map(|n| t.register(&format!("d{i}-{n}")).ok())
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            barrier.wait();
            lock(&mut c);
            for h in regs {
                for g in h.join().unwrap() {
                    assert!(
                        g.token.is_cancelled(),
                        "connection escaped the emergency lock"
                    );
                }
            }
        }
    }

    /// A shutdown cuts what is there and refuses what comes later.
    #[test]
    fn stop_cuts_and_refuses_connections() {
        let (t, mut c) = tracker(false);
        let before = t.register_ws("d1").unwrap();
        assert_eq!(c.begin_stop().cut(), 1);
        assert!(before.token.is_cancelled());
        assert_eq!(before.reason(), Some(CutReason::Shutdown));
        let refused = Some(RegisterError::ShuttingDown);
        assert_eq!(t.register("d1").err(), refused);
        assert_eq!(t.register_ws("d2").err(), refused);
    }

    /// M3: per-device WebSocket cap; plain connections and other devices are not affected.
    #[test]
    fn ws_cap_per_device() {
        let (t, _control) = tracker(false);
        let mut held: Vec<_> = (0..MAX_WS_PER_DEVICE)
            .map(|_| t.register_ws("d1").unwrap())
            .collect();
        assert_eq!(
            t.register_ws("d1").err(),
            Some(RegisterError::TooManyWebSockets)
        );
        assert!(t.register("d1").is_ok());
        assert!(t.register_ws("d2").is_ok());
        held.pop();
        assert!(t.register_ws("d1").is_ok());
    }

    /// C5: per-device cap on plain connections; WebSockets and other devices are not affected.
    #[test]
    fn plain_connection_cap_per_device() {
        let (t, _control) = tracker(false);
        let mut held: Vec<_> = (0..MAX_CONNS_PER_DEVICE)
            .map(|_| t.register("d1").unwrap())
            .collect();
        assert_eq!(
            t.register("d1").err(),
            Some(RegisterError::TooManyConnections)
        );
        assert!(t.register_ws("d1").is_ok());
        assert!(t.register("d2").is_ok());
        held.pop();
        assert!(t.register("d1").is_ok());
    }
}
