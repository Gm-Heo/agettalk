//! Shared daemon state. Everything here is the live, in-memory view. It cannot revoke or
//! register a device, or lock, unlock or cut connections: only `Saves` can (see `saves.rs`).

use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, RwLock};

use bridge_security::approval::{ApprovalEngine, CurrentSession};
use bridge_security::dedupe::RequestDeduper;
use bridge_security::identity::BridgeIdentity;
use bridge_security::registry::{
    DeviceAuthError, DeviceRecord, DeviceRegistry, InMemoryDeviceRegistry,
};
use time::OffsetDateTime;
use tokio::time::{Instant, Interval, MissedTickBehavior};

use crate::config::BridgeConfig;
use crate::conns::ConnectionTracker;
use crate::hooks::Hooks;

/// Why [`BridgeState::authorize`] refused a principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessError {
    EmergencyLocked,
    Device(DeviceAuthError),
}

impl std::fmt::Display for AccessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmergencyLocked => f.write_str("emergency lock active"),
            Self::Device(e) => write!(f, "{e}"),
        }
    }
}

/// The live state can be read, but not changed:
/// ```
/// use bridge_security::registry::DeviceRegistry;
/// use bridge_daemon::state::BridgeState;
/// fn f(s: &BridgeState, now: time::OffsetDateTime) { s.registry.get("d"); }
/// ```
/// ```compile_fail,E0599
/// use bridge_security::registry::DeviceRegistry;
/// use bridge_daemon::state::BridgeState;
/// fn f(s: &BridgeState, now: time::OffsetDateTime) { s.registry.revoke("d", now); }
/// ```
/// ```compile_fail,E0599
/// use bridge_security::registry::DeviceRegistry;
/// use bridge_daemon::state::BridgeState;
/// fn f(s: &BridgeState, now: time::OffsetDateTime) { s.registry.register(todo!()); }
/// ```
/// ```compile_fail,E0599
/// use bridge_security::registry::DeviceRegistry;
/// use bridge_daemon::state::BridgeState;
/// fn f(s: &BridgeState, now: time::OffsetDateTime) { s.conns.begin_emergency_lock(); }
/// ```
/// ```compile_fail,E0599
/// use bridge_security::registry::DeviceRegistry;
/// use bridge_daemon::state::BridgeState;
/// fn f(s: &BridgeState, now: time::OffsetDateTime) { s.conns.emergency_unlock_if(todo!()); }
/// ```
/// ```compile_fail,E0599
/// use bridge_security::registry::DeviceRegistry;
/// use bridge_daemon::state::BridgeState;
/// fn f(s: &BridgeState, now: time::OffsetDateTime) { s.conns.begin_stop(); }
/// ```
/// ```compile_fail,E0624
/// use bridge_security::registry::DeviceRegistry;
/// use bridge_daemon::state::BridgeState;
/// fn f(s: &BridgeState, now: time::OffsetDateTime) { let _ = s.conns.register("d"); }
/// ```
pub struct BridgeState {
    pub config: BridgeConfig,
    pub identity: Arc<BridgeIdentity>,
    pub registry: Arc<InMemoryDeviceRegistry>,
    /// Live connections + the emergency flag (kept under one mutex so lock/register are atomic).
    pub conns: ConnectionTracker,
    pub approvals: ApprovalEngine,
    pub dedupe: RequestDeduper,
    /// Bridge-wide monotonically increasing server sequence (no persisted events yet).
    pub sequence: AtomicU64,
    /// Room -> current session/generation. Populated by the session manager (not implemented;
    /// empty in production, so every approval response resolves to `stale`).
    rooms: RwLock<HashMap<String, CurrentSession>>,
    pub(crate) hooks: Hooks,
    /// The phone-facing SSH/DB rooms (S5-2). Set once when the network starts.
    pub(crate) live: std::sync::OnceLock<Arc<crate::rooms::live::Live>>,
    /// Device certificate renewal (PROTOCOL.md §1.3). Set once when the network starts; until
    /// then `cert.renew` is refused and `hello` never says that a renewal is due.
    pub(crate) renew: std::sync::OnceLock<Arc<dyn crate::renew::CertRenewal>>,
    /// The announced next server key (SEC-KEY-04), for `hello`. `None`: none announced.
    pub(crate) server_key_next: RwLock<Option<Arc<crate::keys::ServerKeyNotice>>>,
    /// `server.keyAck` (SEC-KEY-04). Set once when the network starts.
    pub(crate) key_acks: std::sync::OnceLock<Arc<dyn crate::keys::ServerKeyAcks>>,
    /// Connections to the service port refused before they were a device's (J2), for the PC.
    pub(crate) refusals: crate::refusals::Refusals,
}

impl BridgeState {
    /// `registry` and `conns` must be the ones from `Saves::new`.
    pub(crate) fn new(
        config: BridgeConfig,
        identity: Arc<BridgeIdentity>,
        registry: Arc<InMemoryDeviceRegistry>,
        conns: ConnectionTracker,
    ) -> Self {
        Self {
            config,
            identity,
            registry,
            conns,
            approvals: ApprovalEngine::new(),
            dedupe: RequestDeduper::new(bridge_security::policy::DEDUPE_RETENTION, 10_000),
            sequence: AtomicU64::new(0),
            rooms: RwLock::new(HashMap::new()),
            hooks: Hooks::default(),
            live: std::sync::OnceLock::new(),
            renew: std::sync::OnceLock::new(),
            server_key_next: RwLock::new(None),
            key_acks: std::sync::OnceLock::new(),
            refusals: Default::default(),
        }
    }

    /// Re-validate an authenticated principal: emergency lock, cert expiry, current registry.
    /// Every gate (connection admit, HTTP request, WS open, WS command, WS periodic tick) goes
    /// through this, so the emergency lock is enforced wherever a device is re-checked.
    pub fn authorize(
        &self,
        principal: &bridge_security::device_cert::DevicePrincipal,
        now: OffsetDateTime,
    ) -> Result<DeviceRecord, AccessError> {
        if self.is_emergency_locked() {
            return Err(AccessError::EmergencyLocked);
        }
        if now >= principal.not_after {
            return Err(AccessError::Device(DeviceAuthError::Expired));
        }
        self.registry
            .check(&principal.device_id, &principal.serial_hex, now)
            .map_err(AccessError::Device)
    }

    /// The pairing manager's delivery check. Runs under its session mutex, so it must stay short
    /// and must never call back into pairing (mutex order: `saves.rs`).
    pub(crate) fn may_receive_certificate(&self, device_id: &str) -> bool {
        let active = |d: DeviceRecord| d.revoked_at.is_none();
        self.registry.get(device_id).is_some_and(active) && !self.is_emergency_locked()
    }

    /// Waits until [`Self::authorize`] refuses, for a connection that nothing else wakes up.
    /// Checks on every tick of [`Self::recheck_ticks`], however busy or stuck the connection
    /// itself is. Never returns while access is fine.
    pub(crate) async fn access_lost(
        &self,
        principal: &bridge_security::device_cert::DevicePrincipal,
        start: Instant,
    ) -> AccessError {
        let mut ticks = self.recheck_ticks(start);
        loop {
            ticks.tick().await;
            if let Err(e) = self.authorize(principal, OffsetDateTime::now_utc()) {
                return e;
            }
        }
    }

    /// Ticks every `recheck_interval` after `start`, on a schedule that never shifts, so two of
    /// them with the same `start` stay together.
    pub(crate) fn recheck_ticks(&self, start: Instant) -> Interval {
        let period = self.config.recheck_interval;
        let mut ticks = tokio::time::interval_at(start + period, period);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        ticks
    }

    /// Set only through the local `BridgeHandle::lock_now` and lifted only through the local
    /// `BridgeHandle::emergency_unlock`; no network route reaches either.
    pub fn is_emergency_locked(&self) -> bool {
        self.conns.is_emergency_locked()
    }

    pub fn current_session(&self, room_id: &str) -> Option<CurrentSession> {
        self.rooms
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(room_id)
            .cloned()
    }

    /// Session-manager hook (session manager itself is not implemented yet).
    pub fn set_current_session(&self, s: CurrentSession) {
        self.rooms
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(s.room_id.clone(), s);
    }
}
