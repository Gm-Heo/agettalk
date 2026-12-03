//! What the view-model asks the workers to do. **The view-model sends nothing itself.**
//!
//! Only methods that stand for an owner's click return [`Intent::EmergencyLock`] or
//! [`Intent::Change`]. Timers, warnings, reconnects and new daemon runs only return
//! [`Intent::Read`] (design A21). The worker makes a new `bridge_admin::proto::Action` for each
//! change intent, and never sends one again by itself.

use crate::config::ConfigChange;
use bridge_admin::proto::{
    AbandonConfirmation, DeviceId, ForceConfirmation, InstanceId, LockEpoch, PairingId, SessionId,
    Shown,
};

#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // one value per click or tick
pub enum Intent {
    /// For the safety worker: `transport::lock_now`. Only from the owner's click or shortcut.
    EmergencyLock,
    /// Harmless to send, and to send again.
    Read(ReadIntent),
    /// Changes something. One owner action, sent once.
    Change(ChangeIntent),
}

impl Intent {
    /// Whether it can change anything in the daemon. The lock does too.
    pub fn is_change(&self) -> bool {
        match self {
            Intent::EmergencyLock | Intent::Change(_) => true,
            Intent::Read(_) => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadIntent {
    /// Read the state (`snapshot`).
    Snapshot,
    /// Open a new session (Hello). Sends no command.
    Reconnect,
}

/// Each one carries the daemon run that the owner saw it in. The worker must refuse to send it
/// to another run.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // one value per click
pub enum ChangeIntent {
    /// With the epoch of the state that the unlock dialog was opened with.
    Unlock {
        instance_id: InstanceId,
        expected_epoch: LockEpoch,
    },
    PairingStart {
        instance_id: InstanceId,
    },
    /// Exactly the values that were on the screen in the frame of the click.
    PairingApprove {
        instance_id: InstanceId,
        shown: Shown,
    },
    PairingReject {
        instance_id: InstanceId,
        session_id: SessionId,
        pairing_id: PairingId,
    },
    PairingCancel {
        instance_id: InstanceId,
        session_id: SessionId,
    },
    Revoke {
        instance_id: InstanceId,
        device_id: DeviceId,
    },
    /// A graceful shutdown, or trying to save again (`shutdown`), each a new owner action. With
    /// a version mismatch, the worker uses `transport::stop_gracefully` instead.
    Shutdown {
        instance_id: InstanceId,
    },
    /// `auditList` can write while it repairs the store (A24), so it is a change.
    AuditLoad {
        instance_id: InstanceId,
    },
    /// Sent at most once, with the shared `StateLog`.
    ForceShutdown(ForceConfirmation),
    /// "확인 후 종료" (`shutdownAbandon`): sent at most once, with the shared `StateLog`.
    AbandonShutdown(AbandonConfirmation),
    /// An SSH/DB configuration change (profile, SSH key, host key, approval key, room), from
    /// its confirmed dialog (`config::ConfigDialog::confirm`). Every one is answered with
    /// `configSaved` once it is on disk, or refused.
    Config {
        instance_id: InstanceId,
        change: ConfigChange,
    },
}
