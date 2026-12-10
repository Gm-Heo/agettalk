//! Warnings (design section 3.7) and the admin channel's report (A21, A26, A30.4, A32).
//!
//! **No warning is ever a reason to do anything.** Nothing here returns an intent. No warning
//! never means "healthy": the global bar says "알려진 이상 없음" at most.
//!
//! The admin channel report comes from the daemon itself: every state reply carries
//! `adminChannel` ([`AdminChannel`]), and the daemon applies the two-check and 5-minute rules
//! before it sends it (A30.4, A32). The view only reads it, with
//! [`AdminChannel::shown_problem`], and keeps no rules of its own.

use bridge_admin::proto::{
    AdminChannel, AdminChannelProblem, LockPersistence, SaveState, SavingStopped, ShutdownMeaning,
};

use crate::freshness::Freshness;
use crate::status::{LastState, ModeLine, StateKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelProblem {
    /// No known problem. **Not "healthy"**.
    None,
    /// The daemon saw it in two checks in a row, or couldn't check. It can last, or go away.
    Uncertain,
    /// Instances lost for good. Only a graceful restart brings them back.
    Proven { lost_instances: u64 },
}

/// What the design calls `adminChannel` (section 3.7): the problem, and the 5-minute rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminChannelReport {
    /// `None`: not known (no state was read, or the newest is too old to say). Never "healthy".
    pub problem: Option<ChannelProblem>,
    /// The 5-minute rule: recommend a **graceful** restart, network first.
    pub restart_advised: bool,
}

impl AdminChannelReport {
    /// The daemon's report, as it is to be shown. Lost instances are always proven
    /// ([`AdminChannel::shown_problem`]); a label that this version doesn't know was already
    /// decoded as uncertain.
    pub fn from_wire(c: &AdminChannel) -> Self {
        let problem = match c.shown_problem() {
            AdminChannelProblem::None => ChannelProblem::None,
            AdminChannelProblem::Uncertain => ChannelProblem::Uncertain,
            AdminChannelProblem::Proven => ChannelProblem::Proven {
                lost_instances: c.lost_instances.get(),
            },
        };
        AdminChannelReport {
            problem: Some(problem),
            restart_advised: c.restart_advised,
        }
    }

    /// From the newest state. A state that is too old to say anything about now keeps its
    /// problems and its advice shown (they stay until a newer state no longer shows them), but
    /// "no known problem" becomes unknown.
    pub fn from_state(last: Option<&LastState>, fresh: Freshness) -> Option<Self> {
        let report = Self::from_wire(&last?.state.admin_channel());
        if fresh.allows_changes() {
            return Some(report);
        }
        Some(AdminChannelReport {
            problem: match report.problem {
                Some(p @ (ChannelProblem::Uncertain | ChannelProblem::Proven { .. })) => Some(p),
                Some(ChannelProblem::None) | None => None,
            },
            restart_advised: report.restart_advised,
        })
    }
}

/// One warning. They stay as long as the newest state shows them (section 3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Warning {
    /// The GUI couldn't read the state (never read, or older than 5 s).
    StateUnreadable,
    /// A minimal snapshot: some of the state is unknown.
    PartialState,
    /// A mode from a newer daemon: normal controls are hidden.
    ModeUnknown,
    ChannelUncertain,
    ChannelLost {
        lost_instances: u64,
    },
    /// The 5-minute rule.
    RestartAdvised,
    SavingStopped,
    ProtectionBehind,
    ShutdownFailed,
    /// Not from a state: the owner's stop closed the session at least
    /// [`STOP_EXIT_GRACE`](crate::app::STOP_EXIT_GRACE) ago, and nothing shows that the
    /// process has ended ([`ConnState::Stopping`](crate::actions::ConnState::Stopping)). Only
    /// [`AppVm::warnings`](crate::app::AppVm::warnings) adds it.
    StopNotFinished,
}

/// Every warning for the newest state, its freshness and the admin channel. A stale state still
/// gives its warnings: they stay until a newer state no longer shows them.
pub fn warnings(
    last: Option<&LastState>,
    fresh: Freshness,
    channel: Option<&AdminChannelReport>,
) -> Vec<Warning> {
    let mut out = Vec::new();
    if !fresh.allows_changes() {
        out.push(Warning::StateUnreadable);
    }
    if let Some(report) = channel {
        match report.problem {
            Some(ChannelProblem::Uncertain) => out.push(Warning::ChannelUncertain),
            Some(ChannelProblem::Proven { lost_instances }) => {
                out.push(Warning::ChannelLost { lost_instances })
            }
            Some(ChannelProblem::None) | None => {}
        }
        if report.restart_advised {
            out.push(Warning::RestartAdvised);
        }
    }
    let Some(last) = last else {
        return out;
    };
    match &last.state {
        StateKind::Full(_) => {}
        StateKind::Minimal(_) => out.push(Warning::PartialState),
    }
    match last.state.mode() {
        ModeLine::Unrecognized => out.push(Warning::ModeUnknown),
        ModeLine::Normal | ModeLine::Unknown => {}
    }
    let unsaved = last.state.unsaved();
    match unsaved.saving_stopped() {
        SavingStopped::Stopped => out.push(Warning::SavingStopped),
        SavingStopped::NotReported | SavingStopped::Unknown => {}
    }
    let lock_behind = last.state.lock().persistence
        == LockPersistence::Known(SaveState::SavedRollbackProtectionBehind);
    if unsaved.protection_behind() || lock_behind {
        out.push(Warning::ProtectionBehind);
    }
    if unsaved.shutdown_failed() || last.state.shutdown_meaning() == ShutdownMeaning::ShutdownFailed
    {
        out.push(Warning::ShutdownFailed);
    }
    out
}
