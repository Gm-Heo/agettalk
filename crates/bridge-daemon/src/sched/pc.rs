//! The PC owner's schedule commands (P4e, PROTOCOL §13.6 "admin side"): `scheduleList`,
//! `schedulePause`, `scheduleResume`, `scheduleDelete` over the admin pipe. The wire mapping is
//! `admin/schedule.rs`; this is what they do.
//!
//! * **No approval here.** The PC never activates a draft: approving is the phone's signed
//!   `schedule.approve` only (SEC-SCHED-13). A `needs_reapproval` schedule can't be resumed here
//!   either (`schedule.needs_reapproval`).
//! * **Narrow vs widen.** Pause and delete only narrow: allowed with the `scheduler` feature off
//!   and during the emergency lock. Resume widens: refused during the lock
//!   (`emergency.locked`) and while there is no scheduler or its feature is off
//!   (`feature.disabled`).
//! * **With a scheduler** every change goes through its lifecycle (serialized with its ticks,
//!   `schedule.state` to the group). **Without one** (the feature was off at the start: this
//!   build) pause and delete write the store directly; nothing can fire then anyway.
//! * **Audited** in the same commit as the change: `schedule_changed` with
//!   `schedule=<id> change=paused|resumed|deleted by=pc` (never the instruction).

use bridge_storage::orchestration::{ScheduleOp, ScheduleRecord, ScheduleState};
use bridge_storage::{AuditEvent, AuditNote};
use time::OffsetDateTime;

use super::ports::{PortError, SchedStore};
use super::{SchedError, Scheduler};

/// A change the PC asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcChange {
    Pause,
    Resume,
    Delete,
}

impl PcChange {
    fn word(self) -> &'static str {
        match self {
            PcChange::Pause => "paused",
            PcChange::Resume => "resumed",
            PcChange::Delete => "deleted",
        }
    }
}

/// `by` of the group's `schedule.state` for a PC change (never a device id).
pub const PC_BY: &str = "pc";

fn store_err(e: PortError) -> SchedError {
    match e {
        PortError::Refused(r) => SchedError::of_refusal(r),
        PortError::NotSaved | PortError::Unknown => SchedError::StoreUnavailable,
    }
}

/// The audit entry of a PC change (`key=value` only; the id is `sch-` and `[0-9a-z-]`).
pub fn audit_note(change: PcChange, schedule_id: &str, now_ms: i64) -> AuditNote {
    let at = OffsetDateTime::from_unix_timestamp_nanos(i128::from(now_ms) * 1_000_000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    AuditNote {
        at,
        event: AuditEvent::ScheduleChanged,
        device_id: None,
        detail: Some(format!(
            "schedule={schedule_id} change={} by={PC_BY}",
            change.word()
        )),
    }
}

/// Every stored schedule (drafts included) and whether the `scheduler` feature is in effect.
pub async fn pc_list(
    store: &dyn SchedStore,
    scheduler: Option<&Scheduler>,
) -> Result<(Vec<ScheduleRecord>, bool), SchedError> {
    let all = store.schedules().await.map_err(store_err)?;
    let on = scheduler.is_some_and(Scheduler::enabled);
    Ok((all.into_values().collect(), on))
}

/// Why a PC change did not answer with a new state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcError {
    /// Refused; nothing was written.
    Refused(SchedError),
    /// The store failed during the write: it may have been written (the PC says "unknown",
    /// never "not changed"; the list shows the truth).
    MaybeSaved,
}

/// One PC change. `Ok`: the state the schedule is in now (`ended` after a delete). See the
/// module docs for the rules. The record is read first: a failure of that read (or an unknown
/// id) is a refusal, since nothing was written yet; a store failure after it is
/// [`PcError::MaybeSaved`] (the scheduler's lifecycle does not tell "not saved" from "unknown").
pub async fn pc_change(
    store: &dyn SchedStore,
    scheduler: Option<&Scheduler>,
    change: PcChange,
    schedule_id: &str,
    now_ms: i64,
    locked: bool,
) -> Result<ScheduleState, PcError> {
    if change == PcChange::Resume {
        if locked {
            return Err(PcError::Refused(SchedError::EmergencyLocked));
        }
        if !scheduler.is_some_and(Scheduler::enabled) {
            return Err(PcError::Refused(SchedError::FeatureDisabled));
        }
    }
    find(store, schedule_id).await.map_err(PcError::Refused)?;
    write(store, scheduler, change, schedule_id, now_ms)
        .await
        .map_err(|e| match e {
            SchedError::StoreUnavailable => PcError::MaybeSaved,
            e => PcError::Refused(e),
        })
}

async fn write(
    store: &dyn SchedStore,
    scheduler: Option<&Scheduler>,
    change: PcChange,
    schedule_id: &str,
    now_ms: i64,
) -> Result<ScheduleState, SchedError> {
    let note = Some(audit_note(change, schedule_id, now_ms));
    match (change, scheduler) {
        (PcChange::Resume, None) => Err(SchedError::FeatureDisabled),
        (PcChange::Resume, Some(s)) => s
            .resume_noted(schedule_id, PC_BY, note)
            .await
            .map(|r| r.state),
        (PcChange::Pause, Some(s)) => s
            .pause_noted(schedule_id, PC_BY, note)
            .await
            .map(|r| r.state),
        (PcChange::Delete, Some(s)) => s
            .delete_noted(schedule_id, PC_BY, note)
            .await
            .map(|()| ScheduleState::Ended),
        (PcChange::Pause, None) => {
            let rec = find(store, schedule_id).await?;
            if rec.state != ScheduleState::Active {
                return Err(SchedError::Conflict);
            }
            store
                .apply_schedule_noted(
                    schedule_id,
                    ScheduleState::Active,
                    ScheduleOp::Pause,
                    now_ms,
                    note,
                )
                .await
                .map(|r| r.state)
                .map_err(store_err)
        }
        (PcChange::Delete, None) => {
            let rec = find(store, schedule_id).await?;
            let mut note = note;
            if !matches!(rec.state, ScheduleState::Draft | ScheduleState::Ended) {
                store
                    .apply_schedule_noted(
                        schedule_id,
                        rec.state,
                        ScheduleOp::End,
                        now_ms,
                        note.take(),
                    )
                    .await
                    .map_err(store_err)?;
            }
            store
                .remove_schedule_noted(schedule_id, note)
                .await
                .map_err(store_err)?;
            Ok(ScheduleState::Ended)
        }
    }
}

async fn find(store: &dyn SchedStore, id: &str) -> Result<ScheduleRecord, SchedError> {
    store
        .schedules()
        .await
        .map_err(store_err)?
        .get(id)
        .cloned()
        .ok_or(SchedError::Unknown)
}
