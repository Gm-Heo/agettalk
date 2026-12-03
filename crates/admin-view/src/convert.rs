//! The one thin conversion from bridge-admin's results into this crate's enums.
//!
//! `ChangeResult`, `ForceResult`, `AbandonResult` (and in practice `LockNowResult`) can only be made inside
//! bridge-admin, so tests can't make them. These functions only move each variant into its
//! counterpart, with no decision of their own except two, which only ever make a result more
//! cautious:
//! - an answer without its success (which bridge-admin says can't happen) is "unconfirmed";
//! - a lock confirmed by another daemon run than the one whose state is shown is
//!   [`LockOutcome::ConfirmedOtherRun`].
//!
//! **Review this file by hand** (design section 9): its tests can only check the other side.

use bridge_admin::proto::{
    AttemptProblem, ForceWarning, FrozenPersistence, InstanceId, LockEpoch, OkResult, Refusal,
    ShutdownAbandoned, ShutdownForced,
};
use bridge_admin::transport::{
    AbandonResult, ChangeResult, ForceResult, LastAttempt, LockNowResult, NotSentReason,
    NothingThisTime, Unconfirmed,
};

/// What one owner action came to, for every transmission of it (see `ChangeResult`).
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // one value per owner action, like bridge-admin's results
pub enum ChangeOutcome {
    /// Never sent, and nothing earlier ran.
    NotSent(NotSentReason),
    /// Refused, and nothing ran.
    NotRun(Refusal),
    Answered {
        ok: OkResult,
        /// An earlier transmission's result isn't known: both may have run.
        earlier_unknown: bool,
        instance_id: InstanceId,
        seq: u64,
        /// Only for a `shutdown` answer whose state can be forced.
        force_warning: Option<ForceWarning>,
    },
    /// An earlier transmission was answered. This one did nothing.
    AnsweredEarlier(LastAttempt),
    /// It may have run. Never "failed" or "not run".
    Unconfirmed(LastAttempt),
}

pub fn change_outcome(result: ChangeResult) -> ChangeOutcome {
    match result {
        ChangeResult::NotSent(not_sent) => ChangeOutcome::NotSent(not_sent.reason()),
        ChangeResult::NotRun(not_run) => ChangeOutcome::NotRun(not_run.refusal()),
        ChangeResult::Answered(answer) => {
            let earlier_unknown = answer.earlier_unknown();
            let instance_id = answer.instance_id();
            let seq = answer.seq().get();
            let force_warning = answer.force_warning().ok();
            match answer.into_answer() {
                Some(ok) => ChangeOutcome::Answered {
                    ok,
                    earlier_unknown,
                    instance_id,
                    seq,
                    force_warning,
                },
                None => {
                    ChangeOutcome::Unconfirmed(LastAttempt::Unclear(AttemptProblem::WrongAnswer))
                }
            }
        }
        ChangeResult::AnsweredEarlier(last) => ChangeOutcome::AnsweredEarlier(last),
        ChangeResult::Unconfirmed(last) => ChangeOutcome::Unconfirmed(last),
    }
}

/// Why a lock isn't confirmed. **None of these means "not locked".**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockNotConfirmed {
    NothingThisTime(NothingThisTime),
    Unconfirmed(Unconfirmed),
    /// No result within 2 s (design section 3.1). Set by the view-model, not by a result.
    NoReplyInTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockOutcome {
    /// "확인하지 못함": press again, then disconnect the network.
    NotConfirmed(LockNotConfirmed),
    /// Locked in memory, in the daemon run whose state is shown (or no state is known yet).
    Confirmed {
        instance_id: InstanceId,
        epoch: LockEpoch,
        persistence: FrozenPersistence,
    },
    /// "이전 Bridge에서 확인됨": another daemon run. Read the state again.
    ConfirmedOtherRun {
        instance_id: InstanceId,
        persistence: FrozenPersistence,
    },
}

/// `current`: the daemon run of the newest state, if any.
pub fn lock_outcome(result: LockNowResult, current: Option<InstanceId>) -> LockOutcome {
    match result {
        LockNowResult::NothingThisTime(n) => {
            LockOutcome::NotConfirmed(LockNotConfirmed::NothingThisTime(n))
        }
        LockNowResult::Unconfirmed(u) => {
            LockOutcome::NotConfirmed(LockNotConfirmed::Unconfirmed(u))
        }
        LockNowResult::Confirmed(frame) => match current {
            Some(current) if current != frame.instance_id => LockOutcome::ConfirmedOtherRun {
                instance_id: frame.instance_id,
                persistence: frame.persistence,
            },
            Some(_) | None => LockOutcome::Confirmed {
                instance_id: frame.instance_id,
                epoch: frame.lock_epoch,
                persistence: frame.persistence,
            },
        },
    }
}

/// What a forced shutdown came to.
#[derive(Debug)]
pub enum ForceOutcome {
    NotSent(NotSentReason),
    Refused(Refusal),
    Unconfirmed(LastAttempt),
    /// "강제 종료가 확정되었습니다", with exit code 3. `earlier`: by an earlier transmission.
    Committed {
        forced: ShutdownForced,
        earlier: bool,
    },
}

pub fn force_outcome(result: ForceResult) -> ForceOutcome {
    match result {
        ForceResult::NotSent(not_sent) => ForceOutcome::NotSent(not_sent.reason()),
        ForceResult::Refused(not_run) => ForceOutcome::Refused(not_run.refusal()),
        ForceResult::Unconfirmed(last) => ForceOutcome::Unconfirmed(last),
        ForceResult::Committed(forced) => ForceOutcome::Committed {
            forced,
            earlier: false,
        },
        ForceResult::CommittedEarlier { forced, last: _ } => ForceOutcome::Committed {
            forced,
            earlier: true,
        },
    }
}

/// What a "확인 후 종료" (`shutdownAbandon`) came to.
#[derive(Debug)]
pub enum AbandonOutcome {
    NotSent(NotSentReason),
    Refused(Refusal),
    Unconfirmed(LastAttempt),
    /// "확인 후 종료가 확정되었습니다", with exit code 5. `earlier`: by an earlier transmission.
    Committed {
        abandoned: ShutdownAbandoned,
        earlier: bool,
    },
}

pub fn abandon_outcome(result: AbandonResult) -> AbandonOutcome {
    match result {
        AbandonResult::NotSent(not_sent) => AbandonOutcome::NotSent(not_sent.reason()),
        AbandonResult::Refused(not_run) => AbandonOutcome::Refused(not_run.refusal()),
        AbandonResult::Unconfirmed(last) => AbandonOutcome::Unconfirmed(last),
        AbandonResult::Committed(abandoned) => AbandonOutcome::Committed {
            abandoned,
            earlier: false,
        },
        AbandonResult::CommittedEarlier { abandoned, last: _ } => AbandonOutcome::Committed {
            abandoned,
            earlier: true,
        },
    }
}
