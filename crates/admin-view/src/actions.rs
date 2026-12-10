//! Connection states and what each allows (design section 3.10), and the lock button
//! (section 3.1).

use std::time::Instant;

use bridge_admin::proto::{HelloMismatch, InstanceId, Lifecycle, ShutdownMeaning};
use bridge_admin::transport::UntrustedReason;

use crate::freshness::Freshness;
use crate::status::{LastState, ModeLine};

/// What the control worker last reported about its connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    /// No session: not connected yet, closed, or the daemon can't be reached.
    NotConnected,
    /// The GUI launched the daemon and waits for it (up to 15 s, design section 5). Not used
    /// before slice G6.
    Starting { since: Instant },
    /// A session after Hello.
    Connected {
        instance_id: InstanceId,
        conn_no: u64,
    },
    /// Different protocol versions: only the lock and a graceful stop are possible.
    VersionMismatch(HelloMismatch),
    /// Something has the pipe's name, but it isn't a server that we trust.
    Untrusted(UntrustedReason),
}

/// The seven connection states of section 3.10, and the two phases of the owner's own stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    /// Connected, with a current state of a running daemon in normal mode.
    Connected,
    /// "Bridge 시작 중…".
    Starting,
    /// Not connected, or the state is older than 5 s ("마지막으로 확인한 상태", greyed out).
    DisconnectedOrStale,
    /// A shutdown has begun or ended (any [`ShutdownMeaning`] other than `Running`).
    ShuttingDown,
    VersionMismatch,
    UntrustedServer,
    /// The mode is unknown (a newer daemon, or a minimal snapshot), or the lifecycle can't be
    /// read: hide the normal controls.
    ModeUnknown,
    /// Not connected after the owner's own "Bridge 종료(정상)", and nothing shows yet that the
    /// process has ended: a closed session alone isn't that (a shutdown can hang after it). Only
    /// the lock and the abandon of a stuck shutdown remain; no start while it may still run.
    Stopping,
    /// Not connected after the owner's own "Bridge 종료(정상)", and the GUI saw the process end
    /// (`AppVm::on_bridge_exited`, `AppVm::on_connect_failed`). Not a problem and not "stale":
    /// the Bridge is off. Only the lock and a start remain.
    Stopped,
}

impl ConnState {
    pub const ALL: [ConnState; 9] = [
        ConnState::Connected,
        ConnState::Starting,
        ConnState::DisconnectedOrStale,
        ConnState::ShuttingDown,
        ConnState::VersionMismatch,
        ConnState::UntrustedServer,
        ConnState::ModeUnknown,
        ConnState::Stopping,
        ConnState::Stopped,
    ];
}

/// Dialogs and screens that sit over the main content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogKind {
    Unlock,
    Revoke,
    ForceShutdown,
    /// "확인 후 종료" (`shutdownAbandon`, A30-가).
    AbandonShutdown,
    /// The dialog of an SSH/DB configuration change.
    Config,
    /// The pairing approval screen with a SAS on it.
    PairingApproval,
}

impl DialogKind {
    pub const ALL: [DialogKind; 6] = [
        DialogKind::Unlock,
        DialogKind::Revoke,
        DialogKind::ForceShutdown,
        DialogKind::AbandonShutdown,
        DialogKind::Config,
        DialogKind::PairingApproval,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonState {
    Enabled,
    Disabled,
}

/// Everything that the owner can start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAction {
    EmergencyLock,
    Unlock,
    PairingStart,
    PairingApprove,
    PairingReject,
    PairingCancel,
    Revoke,
    DevicesView,
    AuditLoad,
    /// `shutdown`, or `stop_gracefully` with a version mismatch.
    ShutdownGraceful,
    /// `shutdown` again, to retry saves. Only once a shutdown has begun.
    ShutdownRetry,
    /// Also needs a `ForceWarning`.
    ForceShutdown,
    /// "확인 후 종료" (A30-가). Also needs an `AbandonWarning` from the newest reply, which can be
    /// the `internal` of a daemon whose state can't be read: see `AppVm::abandon_allowed`.
    AbandonShutdown,
    /// An SSH/DB configuration change (profiles, SSH keys, host keys, approval keys, rooms).
    /// The lists are reads and need no permission.
    ConfigChange,
    /// Launching the daemon (slice G6; until then "아직 제공되지 않음").
    StartBridge,
}

impl UserAction {
    pub const ALL: [UserAction; 15] = [
        UserAction::EmergencyLock,
        UserAction::Unlock,
        UserAction::PairingStart,
        UserAction::PairingApprove,
        UserAction::PairingReject,
        UserAction::PairingCancel,
        UserAction::Revoke,
        UserAction::DevicesView,
        UserAction::AuditLoad,
        UserAction::ShutdownGraceful,
        UserAction::ShutdownRetry,
        UserAction::ForceShutdown,
        UserAction::AbandonShutdown,
        UserAction::ConfigChange,
        UserAction::StartBridge,
    ];
}

/// **The lock button has no disabled state** (design A25, A30.7): not in any connection state,
/// and not with any dialog open.
pub fn lock_button(conn: ConnState, dialog: Option<DialogKind>) -> ButtonState {
    // No dialog ever changes it.
    let _ = dialog;
    match conn {
        ConnState::Connected => ButtonState::Enabled,
        ConnState::Starting => ButtonState::Enabled,
        ConnState::DisconnectedOrStale => ButtonState::Enabled,
        ConnState::ShuttingDown => ButtonState::Enabled,
        ConnState::VersionMismatch => ButtonState::Enabled,
        ConnState::UntrustedServer => ButtonState::Enabled,
        ConnState::ModeUnknown => ButtonState::Enabled,
        ConnState::Stopping => ButtonState::Enabled,
        ConnState::Stopped => ButtonState::Enabled,
    }
}

/// Section 3.10. This is only about the connection: an unlock also needs a lock, an approval
/// also needs the gate, and so on.
pub fn is_allowed(conn: ConnState, action: UserAction) -> bool {
    use UserAction as A;
    if action == A::EmergencyLock {
        return lock_button(conn, None) == ButtonState::Enabled;
    }
    match conn {
        // "모두". Forcing and retrying need a shutdown that has begun, and the daemon runs.
        ConnState::Connected => match action {
            A::EmergencyLock
            | A::Unlock
            | A::PairingStart
            | A::PairingApprove
            | A::PairingReject
            | A::PairingCancel
            | A::Revoke
            | A::DevicesView
            | A::AuditLoad
            | A::ShutdownGraceful
            | A::ConfigChange => true,
            A::ShutdownRetry | A::ForceShutdown | A::AbandonShutdown | A::StartBridge => false,
        },
        // "차단, 폐기, 종료 화면".
        ConnState::ShuttingDown => match action {
            A::EmergencyLock
            | A::Revoke
            | A::DevicesView
            | A::ShutdownRetry
            | A::ForceShutdown
            | A::AbandonShutdown => true,
            A::Unlock
            | A::PairingStart
            | A::PairingApprove
            | A::PairingReject
            | A::PairingCancel
            | A::AuditLoad
            | A::ShutdownGraceful
            | A::ConfigChange
            | A::StartBridge => false,
        },
        // "차단, 정상 종료만".
        ConnState::VersionMismatch => matches!(action, A::EmergencyLock | A::ShutdownGraceful),
        // "차단, (§5 조건을 만족하면) 시작". A daemon whose state can't be read answers `snapshot`
        // with `internal`, so its state is never current: the abandon of a stuck shutdown is
        // only possible here, and only with the warning of the newest reply (A31).
        ConnState::DisconnectedOrStale => {
            matches!(
                action,
                A::EmergencyLock | A::StartBridge | A::AbandonShutdown
            )
        }
        // A minimal snapshot has no mode, but its shutdown can be stuck all the same.
        ConnState::ModeUnknown => matches!(action, A::EmergencyLock | A::AbandonShutdown),
        ConnState::Starting | ConnState::UntrustedServer => matches!(action, A::EmergencyLock),
        // The owner's stop closed the session, but the process may still run (a stuck
        // shutdown): the lock, and the abandon of a stuck shutdown (which also needs a current
        // offer). Never a second Bridge start while this one may hold the folder.
        ConnState::Stopping => matches!(action, A::EmergencyLock | A::AbandonShutdown),
        // Off as the owner asked, and seen to end: only the lock and a new start.
        ConnState::Stopped => matches!(action, A::EmergencyLock | A::StartBridge),
    }
}

/// The connection state from the link, the newest state and its freshness. Never
/// [`ConnState::Stopping`] or [`ConnState::Stopped`]: only [`crate::app::AppVm::conn_state`]
/// knows of the owner's stop.
pub fn conn_state(link: &Link, last: Option<&LastState>, fresh: Freshness) -> ConnState {
    let instance_id = match link {
        Link::Untrusted(_) => return ConnState::UntrustedServer,
        Link::VersionMismatch(_) => return ConnState::VersionMismatch,
        Link::Starting { .. } => return ConnState::Starting,
        Link::NotConnected => return ConnState::DisconnectedOrStale,
        Link::Connected { instance_id, .. } => *instance_id,
    };
    let Some(last) = last else {
        return ConnState::DisconnectedOrStale;
    };
    // A state of another daemon run says nothing about this one.
    if last.instance_id != instance_id || !fresh.allows_changes() {
        return ConnState::DisconnectedOrStale;
    }
    match last.state.mode() {
        ModeLine::Normal => {}
        ModeLine::Unrecognized | ModeLine::Unknown => return ConnState::ModeUnknown,
    }
    match last.state.shutdown_meaning() {
        ShutdownMeaning::Running => ConnState::Connected,
        ShutdownMeaning::InProgress
        | ShutdownMeaning::ShutdownFailed
        | ShutdownMeaning::ClosedClean
        | ShutdownMeaning::ClosedProtectionBehind
        | ShutdownMeaning::ClosedSavingFailed(_)
        | ShutdownMeaning::ClosedUnsaved
        | ShutdownMeaning::Forced
        | ShutdownMeaning::Abandoned => ConnState::ShuttingDown,
        // A known lifecycle other than running is a shutdown, whatever else is unclear. An
        // unknown one, or a running one with contradictory flags, hides the normal controls.
        ShutdownMeaning::Unclear => match last.state.lifecycle() {
            Some(Lifecycle::Running) | None => ConnState::ModeUnknown,
            Some(_) => ConnState::ShuttingDown,
        },
    }
}
