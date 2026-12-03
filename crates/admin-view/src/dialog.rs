//! The unlock and revoke dialogs, and when every risky dialog closes (design sections 3.2, 3.3
//! and 4).
//!
//! - Every dialog closes when the state is older than 5 s, or another daemon run answers.
//! - The unlock dialog binds the epoch of the state that it was opened with, and closes as soon
//!   as a state shows another lock (flag, epoch or number).
//! - The revoke dialog is bound to one device ID, not to a row.
//! - The checkbox starts off. Enter does nothing: only [`UnlockDialog::confirm`], the owner's
//!   click on the button, returns an intent.

use bridge_admin::proto::{DeviceId, InstanceId, LockEpoch, LockView};

use crate::abandon::AbandonDialog;
use crate::actions::DialogKind;
use crate::config::ConfigDialog;
use crate::force::{ForceClosed, ForceDialog};
use crate::intent::ChangeIntent;
use crate::status::LastState;

/// Why a dialog closed without a confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogClosed {
    /// The state that the dialog was opened with has changed.
    StateChanged,
    /// Older than 5 s.
    Stale,
    /// Another daemon run.
    Restarted,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockDialog {
    instance_id: InstanceId,
    epoch: LockEpoch,
    /// Shown in the dialog. `None`: the daemon couldn't send it.
    pub number: Option<u64>,
    checked: bool,
}

impl UnlockDialog {
    /// Only for a state that says "locked". `None` otherwise.
    pub fn open(last: &LastState) -> Option<Self> {
        let lock = last.state.lock();
        lock.locked.then(|| UnlockDialog {
            instance_id: last.instance_id,
            epoch: lock.epoch,
            number: lock.number.for_display(),
            checked: false,
        })
    }

    pub fn checked(&self) -> bool {
        self.checked
    }

    /// "기기 목록을 확인했습니다".
    pub fn set_checked(&mut self, checked: bool) {
        self.checked = checked;
    }

    /// Whether this state still shows the lock that the dialog was opened for.
    pub fn still_valid(&self, last: &LastState) -> Result<(), DialogClosed> {
        if last.instance_id != self.instance_id {
            return Err(DialogClosed::Restarted);
        }
        let LockView {
            locked,
            epoch,
            number,
            persistence: _,
        } = last.state.lock();
        if !locked || epoch != self.epoch || number.for_display() != self.number {
            return Err(DialogClosed::StateChanged);
        }
        Ok(())
    }

    /// **The owner's click** on "차단 해제". Needs the checkbox.
    pub fn confirm(&self) -> Option<ChangeIntent> {
        self.checked.then_some(ChangeIntent::Unlock {
            instance_id: self.instance_id,
            expected_epoch: self.epoch,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeDialog {
    instance_id: InstanceId,
    /// The full ID is shown, with the fingerprint.
    pub device_id: DeviceId,
    pub fingerprint: Option<String>,
}

impl RevokeDialog {
    pub fn open(last: &LastState, device_id: DeviceId, fingerprint: Option<String>) -> Self {
        RevokeDialog {
            instance_id: last.instance_id,
            device_id,
            fingerprint,
        }
    }

    pub fn still_valid(&self, last: &LastState) -> Result<(), DialogClosed> {
        if last.instance_id != self.instance_id {
            return Err(DialogClosed::Restarted);
        }
        Ok(())
    }

    /// **The owner's click** on "폐기".
    pub fn confirm(&self) -> ChangeIntent {
        ChangeIntent::Revoke {
            instance_id: self.instance_id,
            device_id: self.device_id,
        }
    }
}

/// At most one dialog is open.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // at most one dialog at a time
pub enum Dialog {
    Unlock(UnlockDialog),
    Revoke(RevokeDialog),
    Force(ForceDialog),
    Abandon(AbandonDialog),
    /// An SSH/DB configuration change.
    Config(ConfigDialog),
}

impl Dialog {
    pub fn kind(&self) -> DialogKind {
        match self {
            Dialog::Unlock(_) => DialogKind::Unlock,
            Dialog::Revoke(_) => DialogKind::Revoke,
            Dialog::Force(_) => DialogKind::ForceShutdown,
            Dialog::Abandon(_) => DialogKind::AbandonShutdown,
            Dialog::Config(_) => DialogKind::Config,
        }
    }

    /// For a newly accepted state. The forced shutdown and abandon dialogs are checked against
    /// the log separately ([`ForceDialog::check`], [`AbandonDialog::check`]); here they only
    /// close for another run.
    pub fn still_valid(&self, last: &LastState) -> Result<(), DialogClosed> {
        let (instance, closed) = match self {
            Dialog::Unlock(d) => return d.still_valid(last),
            Dialog::Revoke(d) => return d.still_valid(last),
            Dialog::Config(d) => return d.still_valid(last),
            Dialog::Force(d) => (d.instance_id(), d.closed()),
            Dialog::Abandon(d) => (d.instance_id(), d.closed()),
        };
        match instance {
            Some(id) if id != last.instance_id => Err(DialogClosed::Restarted),
            Some(_) => Ok(()),
            None => Err(match closed {
                Some(ForceClosed::Stale) => DialogClosed::Stale,
                Some(ForceClosed::Restarted) => DialogClosed::Restarted,
                Some(ForceClosed::Cancelled | ForceClosed::Confirmed) => DialogClosed::Cancelled,
                Some(ForceClosed::StateChanged) | None => DialogClosed::StateChanged,
            }),
        }
    }
}
