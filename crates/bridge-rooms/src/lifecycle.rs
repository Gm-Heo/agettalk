//! Remote (SSH/DB) session lifecycle and server-side timers (design §3.2, request §5).
//!
//! Only the Bridge's monotonic clock decides. The phone cannot extend anything: no method here
//! takes a duration from the wire, a keepalive only resets the idle timer, and the absolute
//! deadline is fixed when the connection succeeds. Output, log growth, heartbeats, polling and
//! sync are observed but never count as activity (threat T42).

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::challenge::ApprovedChallenge;
use crate::clock::{Clock, SuspendDetector};
use crate::error::RoomError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLimits {
    /// No user activity for this long ends the session.
    pub idle: Duration,
    /// Hard cap from connection success. Never renewed.
    pub absolute: Duration,
    /// After every owner WebSocket is gone, the owner has this long to `room.attach`.
    pub reattach: Duration,
    /// `session.expiring` is emitted this long before the idle or absolute deadline.
    pub warn_before: Duration,
    /// Each pre-connection step (host key, approval, secret, authentication) must finish in this.
    pub setup_step: Duration,
}

impl SessionLimits {
    pub const DEFAULT: SessionLimits = SessionLimits {
        idle: Duration::from_secs(10 * 60),
        absolute: Duration::from_secs(60 * 60),
        reattach: Duration::from_secs(2 * 60),
        warn_before: Duration::from_secs(60),
        setup_step: Duration::from_secs(2 * 60),
    };

    /// Apply a PC policy. Values can only be lowered, never raised above the defaults. A zero
    /// value is refused: it would end every session at once or (for `warn_before`) silently
    /// drop the warning, which is a misconfiguration rather than a policy.
    pub fn tightened(policy: SessionLimits) -> Result<SessionLimits, RoomError> {
        let SessionLimits {
            idle,
            absolute,
            reattach,
            warn_before,
            setup_step,
        } = policy;
        if [idle, absolute, reattach, warn_before, setup_step]
            .iter()
            .any(Duration::is_zero)
        {
            return Err(RoomError::Invalid);
        }
        let d = SessionLimits::DEFAULT;
        Ok(SessionLimits {
            idle: d.idle.min(idle),
            absolute: d.absolute.min(absolute),
            reattach: d.reattach.min(reattach),
            warn_before: d.warn_before.min(warn_before),
            setup_step: d.setup_step.min(setup_step),
        })
    }
}

impl Default for SessionLimits {
    fn default() -> Self {
        SessionLimits::DEFAULT
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Idle,
    HostkeyCheck,
    AwaitingApproval,
    AwaitingSecret,
    Authenticating,
    Connected,
    Detached,
    Closed,
}

impl SessionState {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionState::Idle => "idle",
            SessionState::HostkeyCheck => "hostkey_check",
            SessionState::AwaitingApproval => "awaiting_approval",
            SessionState::AwaitingSecret => "awaiting_secret",
            SessionState::Authenticating => "authenticating",
            SessionState::Connected => "connected",
            SessionState::Detached => "detached",
            SessionState::Closed => "closed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    IdleTimeout,
    AbsoluteTimeout,
    ReattachTimeout,
    SetupTimeout,
    Cancelled,
    Failed,
    Disconnected,
    Revoked,
    Shutdown,
    /// The PC slept (wall time ran far ahead of monotonic time): deadlines can't be trusted.
    Suspended,
}

impl EndReason {
    pub fn as_str(self) -> &'static str {
        match self {
            EndReason::IdleTimeout => "idle_timeout",
            EndReason::AbsoluteTimeout => "absolute_timeout",
            EndReason::ReattachTimeout => "reattach_timeout",
            EndReason::SetupTimeout => "setup_timeout",
            EndReason::Cancelled => "cancelled",
            EndReason::Failed => "failed",
            EndReason::Disconnected => "disconnected",
            EndReason::Revoked => "revoked",
            EndReason::Shutdown => "shutdown",
            EndReason::Suspended => "suspended",
        }
    }
}

/// Things that happen to a session. Only the first two are user activity, and only when the
/// owner device sent them ([`RemoteSession::observe`]). A successful `approval.sign` counts
/// through [`RemoteSession::observe_approval`], which needs the verified approval itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    /// A decoded, ACL-checked `input.submit`.
    InputSubmit,
    /// The user pressed "keep watching". Resets idle only, never the absolute limit.
    Keepalive,
    Output,
    LogGrowth,
    Heartbeat,
    Poll,
    Sync,
}

impl SessionEvent {
    pub fn is_user_activity(self) -> bool {
        match self {
            SessionEvent::InputSubmit | SessionEvent::Keepalive => true,
            SessionEvent::Output
            | SessionEvent::LogGrowth
            | SessionEvent::Heartbeat
            | SessionEvent::Poll
            | SessionEvent::Sync => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    BeginConnect,
    HostkeyTrusted,
    ConnectApproved,
    SecretReceived,
    AuthSucceeded,
    /// Remote rejected the secret. Back to idle; the secret is not reused.
    AuthFailed,
    /// Every WebSocket of the owner device is gone.
    Detach,
    Reattach,
    Close,
}

/// The only legal transitions. Everything else is refused.
pub fn next_state(from: SessionState, t: Transition) -> Option<SessionState> {
    use SessionState as S;
    use Transition as T;
    match from {
        S::Idle => match t {
            T::BeginConnect => Some(S::HostkeyCheck),
            T::Close => Some(S::Closed),
            T::HostkeyTrusted
            | T::ConnectApproved
            | T::SecretReceived
            | T::AuthSucceeded
            | T::AuthFailed
            | T::Detach
            | T::Reattach => None,
        },
        S::HostkeyCheck => match t {
            T::HostkeyTrusted => Some(S::AwaitingApproval),
            T::Close => Some(S::Closed),
            T::BeginConnect
            | T::ConnectApproved
            | T::SecretReceived
            | T::AuthSucceeded
            | T::AuthFailed
            | T::Detach
            | T::Reattach => None,
        },
        S::AwaitingApproval => match t {
            T::ConnectApproved => Some(S::AwaitingSecret),
            T::Close => Some(S::Closed),
            T::BeginConnect
            | T::HostkeyTrusted
            | T::SecretReceived
            | T::AuthSucceeded
            | T::AuthFailed
            | T::Detach
            | T::Reattach => None,
        },
        S::AwaitingSecret => match t {
            T::SecretReceived => Some(S::Authenticating),
            T::Close => Some(S::Closed),
            T::BeginConnect
            | T::HostkeyTrusted
            | T::ConnectApproved
            | T::AuthSucceeded
            | T::AuthFailed
            | T::Detach
            | T::Reattach => None,
        },
        S::Authenticating => match t {
            T::AuthSucceeded => Some(S::Connected),
            T::AuthFailed => Some(S::Idle),
            T::Close => Some(S::Closed),
            T::BeginConnect
            | T::HostkeyTrusted
            | T::ConnectApproved
            | T::SecretReceived
            | T::Detach
            | T::Reattach => None,
        },
        S::Connected => match t {
            T::Detach => Some(S::Detached),
            T::Close => Some(S::Closed),
            T::BeginConnect
            | T::HostkeyTrusted
            | T::ConnectApproved
            | T::SecretReceived
            | T::AuthSucceeded
            | T::AuthFailed
            | T::Reattach => None,
        },
        S::Detached => match t {
            T::Reattach => Some(S::Connected),
            T::Close => Some(S::Closed),
            T::BeginConnect
            | T::HostkeyTrusted
            | T::ConnectApproved
            | T::SecretReceived
            | T::AuthSucceeded
            | T::AuthFailed
            | T::Detach => None,
        },
        S::Closed => match t {
            T::BeginConnect
            | T::HostkeyTrusted
            | T::ConnectApproved
            | T::SecretReceived
            | T::AuthSucceeded
            | T::AuthFailed
            | T::Detach
            | T::Reattach
            | T::Close => None,
        },
    }
}

/// Result of [`RemoteSession::tick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tick {
    Running,
    /// Send `session.expiring{remainingMs}` (once per deadline).
    Expiring {
        remaining: Duration,
    },
    /// The session just ended (or had already ended): close the remote connection.
    Ended(EndReason),
}

/// One remote session of one room, owned by the device that connected it.
pub struct RemoteSession {
    clock: Arc<dyn Clock>,
    room_id: String,
    session_id: String,
    owner_device_id: String,
    generation: u64,
    limits: SessionLimits,
    state: SessionState,
    phase_started: Instant,
    connected_at: Option<Instant>,
    last_activity: Instant,
    detached_at: Option<Instant>,
    warned_deadline: Option<Instant>,
    end_reason: Option<EndReason>,
    suspend: SuspendDetector,
}

impl std::fmt::Debug for RemoteSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteSession")
            .field("room_id", &self.room_id)
            .field("session_id", &self.session_id)
            .field("generation", &self.generation)
            .field("state", &self.state)
            .field("end_reason", &self.end_reason)
            .finish_non_exhaustive()
    }
}

impl RemoteSession {
    pub fn new(
        clock: Arc<dyn Clock>,
        room_id: &str,
        session_id: &str,
        owner_device_id: &str,
        generation: u64,
        limits: SessionLimits,
    ) -> Result<Self, RoomError> {
        let limits = SessionLimits::tightened(limits)?;
        let now = clock.now();
        let suspend = SuspendDetector::new(clock.as_ref());
        Ok(Self {
            clock,
            room_id: room_id.to_owned(),
            session_id: session_id.to_owned(),
            owner_device_id: owner_device_id.to_owned(),
            generation,
            limits,
            state: SessionState::Idle,
            phase_started: now,
            connected_at: None,
            last_activity: now,
            detached_at: None,
            warned_deadline: None,
            end_reason: None,
            suspend,
        })
    }

    pub fn room_id(&self) -> &str {
        &self.room_id
    }
    pub fn session_id(&self) -> &str {
        &self.session_id
    }
    pub fn owner_device_id(&self) -> &str {
        &self.owner_device_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn state(&self) -> SessionState {
        self.state
    }
    pub fn end_reason(&self) -> Option<EndReason> {
        self.end_reason
    }

    /// The idle and absolute deadlines that apply now (None before connection).
    fn activity_deadline(&self) -> Option<Instant> {
        let connected_at = self.connected_at?;
        let idle = self.last_activity + self.limits.idle;
        let abs = connected_at + self.limits.absolute;
        Some(idle.min(abs))
    }

    /// Earliest passed deadline, if any, and why.
    fn overdue(&self, now: Instant) -> Option<EndReason> {
        let mut candidates: Vec<(Instant, EndReason)> = Vec::with_capacity(3);
        match self.state {
            SessionState::Idle | SessionState::Closed => {}
            SessionState::HostkeyCheck
            | SessionState::AwaitingApproval
            | SessionState::AwaitingSecret
            | SessionState::Authenticating => {
                candidates.push((
                    self.phase_started + self.limits.setup_step,
                    EndReason::SetupTimeout,
                ));
            }
            SessionState::Connected | SessionState::Detached => {
                if let Some(c) = self.connected_at {
                    candidates.push((c + self.limits.absolute, EndReason::AbsoluteTimeout));
                    candidates.push((
                        self.last_activity + self.limits.idle,
                        EndReason::IdleTimeout,
                    ));
                }
                if self.state == SessionState::Detached
                    && let Some(d) = self.detached_at
                {
                    candidates.push((d + self.limits.reattach, EndReason::ReattachTimeout));
                }
            }
        }
        candidates
            .into_iter()
            .filter(|(deadline, _)| now >= *deadline)
            .min_by_key(|(deadline, _)| *deadline)
            .map(|(_, r)| r)
    }

    fn end(&mut self, reason: EndReason) {
        self.state = SessionState::Closed;
        self.end_reason = Some(reason);
    }

    /// Enforce deadlines. Call periodically (e.g. every second) and before every action.
    pub fn tick(&mut self) -> Tick {
        let now = self.clock.now();
        let suspended = self.suspend.check(self.clock.as_ref());
        if self.state == SessionState::Closed {
            return Tick::Ended(self.end_reason.unwrap_or(EndReason::Failed));
        }
        if suspended {
            self.end(EndReason::Suspended);
            return Tick::Ended(EndReason::Suspended);
        }
        if let Some(reason) = self.overdue(now) {
            self.end(reason);
            return Tick::Ended(reason);
        }
        match self.state {
            SessionState::Connected | SessionState::Detached => {
                if let Some(deadline) = self.activity_deadline() {
                    let remaining = deadline.saturating_duration_since(now);
                    if remaining <= self.limits.warn_before
                        && self.warned_deadline != Some(deadline)
                    {
                        self.warned_deadline = Some(deadline);
                        return Tick::Expiring { remaining };
                    }
                }
                Tick::Running
            }
            SessionState::Idle
            | SessionState::HostkeyCheck
            | SessionState::AwaitingApproval
            | SessionState::AwaitingSecret
            | SessionState::Authenticating
            | SessionState::Closed => Tick::Running,
        }
    }

    /// Remaining time before the idle/absolute deadline (None before connection or once closed).
    pub fn remaining(&self) -> Option<Duration> {
        if self.state == SessionState::Closed {
            return None;
        }
        self.activity_deadline()
            .map(|d| d.saturating_duration_since(self.clock.now()))
    }

    fn ensure_live(&mut self) -> Result<(), RoomError> {
        match self.tick() {
            Tick::Running | Tick::Expiring { .. } => Ok(()),
            Tick::Ended(EndReason::IdleTimeout | EndReason::AbsoluteTimeout) => {
                Err(RoomError::Expired)
            }
            Tick::Ended(
                EndReason::ReattachTimeout
                | EndReason::SetupTimeout
                | EndReason::Cancelled
                | EndReason::Failed
                | EndReason::Disconnected
                | EndReason::Revoked
                | EndReason::Shutdown
                | EndReason::Suspended,
            ) => Err(RoomError::Closed),
        }
    }

    /// Apply a lifecycle transition after enforcing deadlines.
    pub fn apply(&mut self, t: Transition) -> Result<SessionState, RoomError> {
        self.ensure_live()?;
        let next = next_state(self.state, t).ok_or(RoomError::IllegalTransition)?;
        let now = self.clock.now();
        match next {
            SessionState::Connected => {
                if self.connected_at.is_none() {
                    self.connected_at = Some(now);
                    self.last_activity = now;
                }
                self.detached_at = None;
            }
            SessionState::Detached => self.detached_at = Some(now),
            SessionState::Idle
            | SessionState::HostkeyCheck
            | SessionState::AwaitingApproval
            | SessionState::AwaitingSecret
            | SessionState::Authenticating => {}
            SessionState::Closed => {
                self.end(EndReason::Disconnected);
                return Ok(next);
            }
        }
        self.state = next;
        self.phase_started = now;
        Ok(next)
    }

    /// `room.attach` from `device_id`. Only the owner may reattach, only within the grace time.
    /// The caller must already have re-checked revocation, device permissions and the ACL.
    pub fn reattach(&mut self, device_id: &str) -> Result<(), RoomError> {
        if device_id != self.owner_device_id {
            return Err(RoomError::PermDenied);
        }
        self.apply(Transition::Reattach).map(|_| ())
    }

    /// Close for an external reason (revocation, emergency lock, room deletion, shutdown...).
    pub fn close(&mut self, reason: EndReason) {
        if self.state != SessionState::Closed {
            self.end(reason);
        }
    }

    /// Record something that happened. `device_id` is the TLS principal that caused it (for
    /// server-side events such as output, pass the owner or anything; they never count).
    ///
    /// Only user activity **from the owner device** in a connected session resets the idle
    /// timer; nothing ever moves the absolute deadline. An event from another device (even one
    /// the PC granted room permissions) is recorded as a no-op. Fails if the session has ended
    /// or an owner action arrives while it is not connected. The daemon calls this only after
    /// the message decoded and passed the ACL; a rejected or undecodable frame is not activity.
    pub fn observe(&mut self, device_id: &str, event: SessionEvent) -> Result<(), RoomError> {
        self.ensure_live()?;
        if !event.is_user_activity() || device_id != self.owner_device_id {
            return Ok(());
        }
        self.touch()
    }

    /// A successful `approval.sign`: resets idle only when the verified approval belongs to
    /// this session (same session id and generation) and to the owner device.
    pub fn observe_approval(&mut self, approval: &ApprovedChallenge) -> Result<(), RoomError> {
        self.ensure_live()?;
        if approval.device_id() != self.owner_device_id
            || approval.session_id() != self.session_id
            || approval.room_id() != self.room_id
            || approval.generation() != self.generation
        {
            return Ok(());
        }
        self.touch()
    }

    fn touch(&mut self) -> Result<(), RoomError> {
        match self.state {
            SessionState::Connected => {
                self.last_activity = self.clock.now();
                Ok(())
            }
            SessionState::Idle
            | SessionState::HostkeyCheck
            | SessionState::AwaitingApproval
            | SessionState::AwaitingSecret
            | SessionState::Authenticating
            | SessionState::Detached => Err(RoomError::IllegalTransition),
            SessionState::Closed => Err(RoomError::Closed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    const MIN: Duration = Duration::from_secs(60);

    fn connected() -> (Arc<ManualClock>, RemoteSession) {
        let clock = Arc::new(ManualClock::new(0));
        let mut s = RemoteSession::new(
            clock.clone(),
            "room-1",
            "sess-1",
            "dev-a",
            1,
            SessionLimits::DEFAULT,
        )
        .unwrap();
        for t in [
            Transition::BeginConnect,
            Transition::HostkeyTrusted,
            Transition::ConnectApproved,
            Transition::SecretReceived,
            Transition::AuthSucceeded,
        ] {
            s.apply(t).unwrap();
        }
        assert_eq!(s.state(), SessionState::Connected);
        (clock, s)
    }

    #[test]
    fn idle_timeout_after_ten_minutes() {
        let (clock, mut s) = connected();
        clock.advance(9 * MIN);
        assert!(matches!(s.tick(), Tick::Expiring { remaining } if remaining == MIN));
        assert_eq!(s.tick(), Tick::Running, "warned once per deadline");
        clock.advance(MIN - Duration::from_millis(1));
        assert_eq!(s.tick(), Tick::Running);
        clock.advance(Duration::from_millis(1));
        assert_eq!(s.tick(), Tick::Ended(EndReason::IdleTimeout));
        assert_eq!(s.state(), SessionState::Closed);
        assert_eq!(
            s.observe("dev-a", SessionEvent::Keepalive),
            Err(RoomError::Expired)
        );
    }

    #[test]
    fn user_activity_resets_idle_but_not_absolute() {
        let (clock, mut s) = connected();
        for _ in 0..12 {
            clock.advance(5 * MIN);
            if s.state() == SessionState::Closed {
                break;
            }
            let _ = s.tick();
            let _ = s.observe("dev-a", SessionEvent::Keepalive);
        }
        // Keepalives every 5 minutes keep idle alive; the 60-minute cap still ends it.
        assert_eq!(s.state(), SessionState::Closed);
        assert_eq!(s.end_reason(), Some(EndReason::AbsoluteTimeout));
    }

    #[test]
    fn absolute_timeout_exactly_sixty_minutes() {
        let (clock, mut s) = connected();
        for _ in 0..59 {
            clock.advance(MIN);
            s.observe("dev-a", SessionEvent::InputSubmit).unwrap();
        }
        assert_eq!(s.remaining(), Some(MIN));
        clock.advance(MIN);
        assert_eq!(
            s.observe("dev-a", SessionEvent::InputSubmit),
            Err(RoomError::Expired)
        );
        assert_eq!(s.end_reason(), Some(EndReason::AbsoluteTimeout));
    }

    #[test]
    fn output_does_not_extend_idle() {
        let (clock, mut s) = connected();
        for _ in 0..600 {
            clock.advance(Duration::from_secs(1));
            let _ = s.observe("dev-a", SessionEvent::Output);
            let _ = s.observe("dev-a", SessionEvent::LogGrowth);
        }
        assert_eq!(s.state(), SessionState::Closed);
        assert_eq!(s.end_reason(), Some(EndReason::IdleTimeout));
    }

    #[test]
    fn heartbeat_poll_sync_do_not_extend_idle() {
        let (clock, mut s) = connected();
        for _ in 0..600 {
            clock.advance(Duration::from_secs(1));
            let _ = s.observe("dev-a", SessionEvent::Heartbeat);
            let _ = s.observe("dev-a", SessionEvent::Poll);
            let _ = s.observe("dev-a", SessionEvent::Sync);
        }
        assert_eq!(s.state(), SessionState::Closed);
        assert_eq!(s.end_reason(), Some(EndReason::IdleTimeout));
    }

    #[test]
    fn reattach_within_two_minutes_only() {
        let (clock, mut s) = connected();
        s.apply(Transition::Detach).unwrap();
        clock.advance(MIN);
        assert_eq!(s.reattach("dev-b"), Err(RoomError::PermDenied));
        s.reattach("dev-a").unwrap();
        assert_eq!(s.state(), SessionState::Connected);

        s.apply(Transition::Detach).unwrap();
        clock.advance(2 * MIN);
        assert_eq!(s.reattach("dev-a"), Err(RoomError::Closed));
        assert_eq!(s.end_reason(), Some(EndReason::ReattachTimeout));
    }

    #[test]
    fn reattach_does_not_reset_idle() {
        let (clock, mut s) = connected();
        clock.advance(9 * MIN);
        s.apply(Transition::Detach).unwrap();
        clock.advance(MIN / 2);
        s.reattach("dev-a").unwrap();
        clock.advance(MIN / 2);
        assert_eq!(s.tick(), Tick::Ended(EndReason::IdleTimeout));
    }

    #[test]
    fn setup_step_times_out() {
        let clock = Arc::new(ManualClock::new(0));
        let mut s =
            RemoteSession::new(clock.clone(), "r", "s", "d", 1, SessionLimits::DEFAULT).unwrap();
        s.apply(Transition::BeginConnect).unwrap();
        clock.advance(2 * MIN);
        assert_eq!(s.tick(), Tick::Ended(EndReason::SetupTimeout));
    }

    #[test]
    fn policy_can_only_lower_limits() {
        let raised = SessionLimits {
            idle: 100 * MIN,
            absolute: 1000 * MIN,
            reattach: 100 * MIN,
            warn_before: 10 * MIN,
            setup_step: 100 * MIN,
        };
        assert_eq!(
            SessionLimits::tightened(raised).unwrap(),
            SessionLimits::DEFAULT
        );
        let lowered = SessionLimits {
            idle: MIN,
            ..SessionLimits::DEFAULT
        };
        assert_eq!(SessionLimits::tightened(lowered).unwrap().idle, MIN);
    }

    #[test]
    fn policy_zero_values_refused() {
        let d = SessionLimits::DEFAULT;
        for zeroed in [
            SessionLimits {
                idle: Duration::ZERO,
                ..d
            },
            SessionLimits {
                absolute: Duration::ZERO,
                ..d
            },
            SessionLimits {
                reattach: Duration::ZERO,
                ..d
            },
            SessionLimits {
                warn_before: Duration::ZERO,
                ..d
            },
            SessionLimits {
                setup_step: Duration::ZERO,
                ..d
            },
        ] {
            assert_eq!(SessionLimits::tightened(zeroed), Err(RoomError::Invalid));
            let clock = Arc::new(ManualClock::new(0));
            assert!(RemoteSession::new(clock, "r", "s", "d", 1, zeroed).is_err());
        }
    }

    #[test]
    fn foreign_device_and_non_activity_do_not_reset_idle() {
        let (clock, mut s) = connected();
        for _ in 0..600 {
            clock.advance(Duration::from_secs(1));
            // Another device (even with room permissions), garbage ids, and server-side
            // events never count.
            let _ = s.observe("dev-b", SessionEvent::InputSubmit);
            let _ = s.observe("dev-b", SessionEvent::Keepalive);
            let _ = s.observe("", SessionEvent::InputSubmit);
            let _ = s.observe("dev-a\u{0}", SessionEvent::Keepalive);
            let _ = s.observe("dev-a", SessionEvent::Output);
        }
        assert_eq!(s.state(), SessionState::Closed);
        assert_eq!(s.end_reason(), Some(EndReason::IdleTimeout));
    }

    #[test]
    fn only_owner_approval_for_this_session_resets_idle() {
        let (clock, mut s) = connected();
        let mine = ApprovedChallenge::for_test("dev-a", "room-1", "sess-1", 1);
        clock.advance(9 * MIN);
        for other in [
            ApprovedChallenge::for_test("dev-b", "room-1", "sess-1", 1),
            ApprovedChallenge::for_test("dev-a", "room-1", "sess-2", 1),
            ApprovedChallenge::for_test("dev-a", "room-2", "sess-1", 1),
            ApprovedChallenge::for_test("dev-a", "room-1", "sess-1", 2),
        ] {
            s.observe_approval(&other).unwrap();
        }
        assert_eq!(s.remaining(), Some(MIN), "foreign approvals did not count");
        s.observe_approval(&mine).unwrap();
        assert_eq!(s.remaining(), Some(10 * MIN));
    }

    #[test]
    fn suspend_closes_session() {
        let (clock, mut s) = connected();
        clock.advance(MIN);
        assert_eq!(s.tick(), Tick::Running);
        // The PC slept for 30 minutes: monotonic time stood still, wall time moved.
        clock.advance_wall_only(30 * MIN);
        assert_eq!(s.tick(), Tick::Ended(EndReason::Suspended));
        assert_eq!(
            s.observe("dev-a", SessionEvent::InputSubmit),
            Err(RoomError::Closed)
        );
    }

    #[test]
    fn session_illegal_transitions_refused() {
        use SessionState as S;
        use Transition as T;
        let states = [
            S::Idle,
            S::HostkeyCheck,
            S::AwaitingApproval,
            S::AwaitingSecret,
            S::Authenticating,
            S::Connected,
            S::Detached,
            S::Closed,
        ];
        let ts = [
            T::BeginConnect,
            T::HostkeyTrusted,
            T::ConnectApproved,
            T::SecretReceived,
            T::AuthSucceeded,
            T::AuthFailed,
            T::Detach,
            T::Reattach,
            T::Close,
        ];
        let legal = [
            (S::Idle, T::BeginConnect, S::HostkeyCheck),
            (S::HostkeyCheck, T::HostkeyTrusted, S::AwaitingApproval),
            (S::AwaitingApproval, T::ConnectApproved, S::AwaitingSecret),
            (S::AwaitingSecret, T::SecretReceived, S::Authenticating),
            (S::Authenticating, T::AuthSucceeded, S::Connected),
            (S::Authenticating, T::AuthFailed, S::Idle),
            (S::Connected, T::Detach, S::Detached),
            (S::Detached, T::Reattach, S::Connected),
        ];
        for from in states {
            for t in ts {
                let expected = legal
                    .iter()
                    .find(|(f, tt, _)| *f == from && *tt == t)
                    .map(|(_, _, to)| *to)
                    .or(if t == T::Close && from != S::Closed {
                        Some(S::Closed)
                    } else {
                        None
                    });
                assert_eq!(next_state(from, t), expected, "{from:?} --{t:?}");
            }
        }
    }

    #[test]
    fn user_action_outside_connected_refused() {
        let clock = Arc::new(ManualClock::new(0));
        let mut s = RemoteSession::new(clock, "r", "s", "d", 1, SessionLimits::DEFAULT).unwrap();
        assert_eq!(
            s.observe("d", SessionEvent::InputSubmit),
            Err(RoomError::IllegalTransition)
        );
        assert_eq!(s.observe("d", SessionEvent::Output), Ok(()));
    }
}
