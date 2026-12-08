//! The "AI 예약" screen (P4e; design `admin-gui.md` §3.16, PROTOCOL §13.6 appendix "admin
//! side"): the schedules of the AI talk group as the PC lists them, and pause, resume and delete.
//!
//! Wired (code written, not compiled): `ConfigList::Schedules` reads `scheduleList`, and
//! `ConfigTarget::schedule` opens a dialog whose contents are [`dialog`] and whose confirmation
//! is [`request`] (`schedulePause`, `scheduleResume`, `scheduleDelete`).
//!
//! **The PC never approves a schedule**: the approval is signed on the phone (approve-v1
//! `schedule.approve`). A schedule that needs a new approval can only be resumed from there.

use bridge_admin::proto::{SCHEDULE_DELETE_WORD, ScheduleAdminView, ScheduleRef, ScheduleState};

use crate::text;

/// The daemon answers `scheduleList` and the three changes (P4e). Kept as a switch so the
/// screen can say so if a build ever turns them off again.
pub const ADMIN_COMMANDS_WIRED: bool = true;

/// What the owner can do to one schedule on the PC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleAction {
    Pause,
    Resume,
    Delete,
}

impl ScheduleAction {
    pub const ALL: [ScheduleAction; 3] = [
        ScheduleAction::Pause,
        ScheduleAction::Resume,
        ScheduleAction::Delete,
    ];

    /// Resuming makes runs happen again: refused during the emergency lock (and with the
    /// `scheduler` feature off). Pausing and deleting only narrow.
    pub fn loosens(self) -> bool {
        self == ScheduleAction::Resume
    }
}

/// Whether `action` fits the schedule's state; the reason otherwise.
pub fn allowed(view: &ScheduleAdminView, action: ScheduleAction) -> Result<(), &'static str> {
    match (action, view.state) {
        (ScheduleAction::Pause, ScheduleState::Active) => Ok(()),
        (ScheduleAction::Pause, _) => Err(text::SCHEDULE_PAUSE_ONLY_ACTIVE),
        (ScheduleAction::Resume, ScheduleState::Paused) => Ok(()),
        // Only the phone can approve again (a signed approval).
        (ScheduleAction::Resume, ScheduleState::NeedsReapproval) => {
            Err(text::SCHEDULE_REAPPROVE_ON_PHONE)
        }
        (ScheduleAction::Resume, _) => Err(text::SCHEDULE_RESUME_ONLY_PAUSED),
        (ScheduleAction::Delete, ScheduleState::Ended | ScheduleState::Draft) => {
            Err(text::SCHEDULE_DELETE_NOT_LISTED)
        }
        (ScheduleAction::Delete, _) => Ok(()),
    }
}

/// The dialog of one action: what the CLI would print, and the word to type (delete only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleDialog {
    pub title: &'static str,
    pub lines: Vec<String>,
    pub warnings: Vec<String>,
    /// `Some`: typed exactly (no trimming); `None`: the button is the confirmation (after the
    /// usual arming delay).
    pub word: Option<&'static str>,
    pub confirm_label: &'static str,
}

/// The dialog of `action` for `view`, if the action fits its state.
pub fn dialog(
    view: &ScheduleAdminView,
    action: ScheduleAction,
) -> Result<ScheduleDialog, &'static str> {
    allowed(view, action)?;
    Ok(ScheduleDialog {
        title: text::schedule_action_title(action),
        lines: text::schedule_dialog_lines(view, action),
        warnings: text::schedule_dialog_warnings(action),
        word: (action == ScheduleAction::Delete).then_some(SCHEDULE_DELETE_WORD),
        confirm_label: text::schedule_action_confirm(action),
    })
}

/// **The owner's click** on the dialog's button: the command's payload, `None` unless the word
/// is typed exactly (delete) and the action still fits.
pub fn request(
    view: &ScheduleAdminView,
    action: ScheduleAction,
    typed: &str,
) -> Option<ScheduleRef> {
    let d = dialog(view, action).ok()?;
    if let Some(word) = d.word
        && typed != word
    {
        return None;
    }
    Some(ScheduleRef {
        schedule_id: view.schedule_id.clone(),
    })
}
