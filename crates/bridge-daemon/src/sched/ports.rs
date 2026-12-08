//! What the scheduler needs from the rest of the daemon. Each is a narrow trait so the scheduler
//! can be tested with a manual clock and in-memory fakes (`sched/tests`).
//!
//! * [`SchedStore`]: the store's schedule records (rollback-protected: the fire cursor lives
//!   here) and `history.db`'s `occurrence` claim. Production: [`StorageSched`].
//! * [`FirePort`]: the orchestrator. A fire is [`crate::orch::Orchestrator::submit`] and nothing
//!   else (design §11.1: one path, no second executor). Production: `impl FirePort for
//!   Orchestrator` below.
//! * [`SchedSink`]: the AI talk group's sequencer (persist, then send) for `schedule.*` events.
//!   Wired by the group (P3e2/`orch_wire.rs`); [`NoSink`] drops them.
//! * [`DraftOrigin`]: the owner's message a run last received (for the card's `originalText`).
//!   [`NoOrigin`] knows none.

use std::future::Future;
use std::pin::Pin;

use bridge_rooms::tasks::TaskState;
use bridge_storage::history::{History, HistoryError, OccurrenceClaim, OccurrenceOutcome};
use bridge_storage::orchestration::{
    CursorAdvance, ScheduleOp, ScheduleRecord, ScheduleRetryRecord, ScheduleState, Schedules,
};
use bridge_storage::{AuditNote, StoreError, StoreHandle};
use serde_json::Value;

use crate::mcp::Binding;
use crate::orch::{OrchError, Orchestrator, TaskHandle, TaskSpec};

pub type PortFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A storage refusal or failure, reduced to what the scheduler decides on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortError {
    /// The request was refused; nothing was written. The text names the store's rule.
    Refused(&'static str),
    /// Nothing was written (closed, not saved).
    NotSaved,
    /// It may have been written. **Never fire on this**; read again later.
    Unknown,
}

impl PortError {
    fn of_store(e: StoreError) -> Self {
        match e {
            StoreError::Refused(r) => PortError::Refused(r),
            StoreError::NotSaved(_) | StoreError::Closed => PortError::NotSaved,
            // Saved but the rollback anchor is behind, or unknown: both are "maybe written"
            // for the fence (fail closed).
            StoreError::AnchorBehind(_) | StoreError::Unknown(_) => PortError::Unknown,
        }
    }

    fn of_history(e: HistoryError) -> Self {
        match e {
            HistoryError::Refused(r) => PortError::Refused(r),
            e if e.nothing_written() => PortError::NotSaved,
            _ => PortError::Unknown,
        }
    }
}

/// The schedule records (store) and the occurrence claim (history).
pub trait SchedStore: Send + Sync {
    fn schedules(&self) -> PortFuture<'_, Result<Schedules, PortError>>;
    /// A new draft; returns the drafts that expired and were removed in the same commit.
    fn create_schedule(
        &self,
        rec: ScheduleRecord,
        now_ms: i64,
    ) -> PortFuture<'_, Result<Vec<String>, PortError>>;
    fn apply_schedule<'a>(
        &'a self,
        id: &'a str,
        expected: ScheduleState,
        op: ScheduleOp,
        now_ms: i64,
    ) -> PortFuture<'a, Result<ScheduleRecord, PortError>>;
    fn remove_schedule<'a>(&'a self, id: &'a str) -> PortFuture<'a, Result<(), PortError>>;
    /// [`Self::apply_schedule`] with an audit entry in the same commit (the PC's changes, P4e).
    fn apply_schedule_noted<'a>(
        &'a self,
        id: &'a str,
        expected: ScheduleState,
        op: ScheduleOp,
        now_ms: i64,
        note: Option<AuditNote>,
    ) -> PortFuture<'a, Result<ScheduleRecord, PortError>>;
    /// [`Self::remove_schedule`] with an audit entry in the same commit.
    fn remove_schedule_noted<'a>(
        &'a self,
        id: &'a str,
        note: Option<AuditNote>,
    ) -> PortFuture<'a, Result<(), PortError>>;
    fn purge_drafts(&self, now_ms: i64) -> PortFuture<'_, Result<Vec<String>, PortError>>;
    /// Fence step 1 (compare and set on the cursor).
    fn advance_cursor<'a>(
        &'a self,
        id: &'a str,
        expected_last_key: Option<&'a str>,
        new_key: &'a str,
        fired_at_ms: i64,
        next_due_utc_ms: Option<i64>,
    ) -> PortFuture<'a, Result<CursorAdvance, PortError>>;
    /// Fence step 2 (`UNIQUE(scheduleId, occurrenceKey)`). Always without a task: the
    /// orchestrator's submit owns the task row (see `sched/mod.rs`, deviation 1).
    fn claim_occurrence(
        &self,
        claim: OccurrenceClaim,
    ) -> PortFuture<'_, Result<OccurrenceOutcome, PortError>>;
    /// Put (`Some`) or drop (`None`) the followed fire `occurrence_key` of schedule `id` in the
    /// store (its retry state survives a restart, design §11.4).
    fn set_retry<'a>(
        &'a self,
        id: &'a str,
        occurrence_key: &'a str,
        record: Option<ScheduleRetryRecord>,
    ) -> PortFuture<'a, Result<(), PortError>>;
}

/// The production [`SchedStore`]: the store worker and the history worker.
#[derive(Clone)]
pub struct StorageSched {
    pub store: StoreHandle,
    pub history: History,
}

impl SchedStore for StorageSched {
    fn schedules(&self) -> PortFuture<'_, Result<Schedules, PortError>> {
        Box::pin(async move { self.store.schedules().await.map_err(PortError::of_store) })
    }

    fn create_schedule(
        &self,
        rec: ScheduleRecord,
        now_ms: i64,
    ) -> PortFuture<'_, Result<Vec<String>, PortError>> {
        Box::pin(async move {
            self.store
                .create_schedule(rec, now_ms, None)
                .await
                .map_err(PortError::of_store)
        })
    }

    fn apply_schedule<'a>(
        &'a self,
        id: &'a str,
        expected: ScheduleState,
        op: ScheduleOp,
        now_ms: i64,
    ) -> PortFuture<'a, Result<ScheduleRecord, PortError>> {
        Box::pin(async move {
            self.store
                .apply_schedule(id, expected, op, now_ms, None)
                .await
                .map_err(PortError::of_store)
        })
    }

    fn remove_schedule<'a>(&'a self, id: &'a str) -> PortFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            self.store
                .remove_schedule(id, None)
                .await
                .map_err(PortError::of_store)
        })
    }

    fn apply_schedule_noted<'a>(
        &'a self,
        id: &'a str,
        expected: ScheduleState,
        op: ScheduleOp,
        now_ms: i64,
        note: Option<AuditNote>,
    ) -> PortFuture<'a, Result<ScheduleRecord, PortError>> {
        Box::pin(async move {
            self.store
                .apply_schedule(id, expected, op, now_ms, note)
                .await
                .map_err(PortError::of_store)
        })
    }

    fn remove_schedule_noted<'a>(
        &'a self,
        id: &'a str,
        note: Option<AuditNote>,
    ) -> PortFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            self.store
                .remove_schedule(id, note)
                .await
                .map_err(PortError::of_store)
        })
    }

    fn purge_drafts(&self, now_ms: i64) -> PortFuture<'_, Result<Vec<String>, PortError>> {
        Box::pin(async move {
            self.store
                .purge_schedule_drafts(now_ms)
                .await
                .map_err(PortError::of_store)
        })
    }

    fn advance_cursor<'a>(
        &'a self,
        id: &'a str,
        expected_last_key: Option<&'a str>,
        new_key: &'a str,
        fired_at_ms: i64,
        next_due_utc_ms: Option<i64>,
    ) -> PortFuture<'a, Result<CursorAdvance, PortError>> {
        Box::pin(async move {
            self.store
                .advance_schedule_cursor(
                    id,
                    expected_last_key,
                    new_key,
                    fired_at_ms,
                    next_due_utc_ms,
                )
                .await
                .map_err(PortError::of_store)
        })
    }

    fn claim_occurrence(
        &self,
        claim: OccurrenceClaim,
    ) -> PortFuture<'_, Result<OccurrenceOutcome, PortError>> {
        Box::pin(async move {
            self.history
                .claim_occurrence(claim, None)
                .await
                .map_err(PortError::of_history)
        })
    }

    fn set_retry<'a>(
        &'a self,
        id: &'a str,
        occurrence_key: &'a str,
        record: Option<ScheduleRetryRecord>,
    ) -> PortFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            self.store
                .set_schedule_retry(id, occurrence_key, record)
                .await
                .map_err(PortError::of_store)
        })
    }
}

/// Runs of one schedule that are not finished.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Occupancy {
    /// A run is in flight, or its outcome is unknown (`needs_confirmation` counts: a new run is
    /// not started while the owner has not decided about the last one).
    pub running: bool,
    /// Runs waiting to start (`pending_approval`, `queued`, `held`).
    pub queued: usize,
}

/// A fired task as the scheduler watches it (no instruction, no result text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskView {
    pub task_id: String,
    pub state: TaskState,
    pub reason: Option<String>,
}

/// The orchestrator, as the scheduler uses it.
pub trait FirePort: Send + Sync {
    /// [`Orchestrator::submit`] with `Origin::Schedule` and `Caller::Scheduler`.
    fn fire(&self, spec: TaskSpec) -> PortFuture<'_, Result<TaskHandle, OrchError>>;
    fn occupancy(&self, schedule_id: &str) -> Occupancy;
    /// The task submitted for `(schedule:<id>, key)`. `Err`: the history can't be read.
    fn task_by_key<'a>(
        &'a self,
        schedule_id: &'a str,
        key: &'a str,
    ) -> PortFuture<'a, Result<Option<TaskView>, ()>>;
    /// Whether the run of the ended task `task_id` reported its monitor condition met (its own
    /// token's `send_message{conditionMet:true}` with the dispatch's completion code,
    /// [`Orchestrator::note_condition_met`]). Forgets it: asked once per ended task.
    fn condition_met(&self, _task_id: &str) -> bool {
        false
    }
}

impl FirePort for Orchestrator {
    fn fire(&self, spec: TaskSpec) -> PortFuture<'_, Result<TaskHandle, OrchError>> {
        Box::pin(Orchestrator::submit(self, spec))
    }

    fn occupancy(&self, schedule_id: &str) -> Occupancy {
        let st = self.st();
        let mut o = Occupancy::default();
        for t in st
            .open
            .values()
            .filter(|t| t.schedule_id.as_deref() == Some(schedule_id))
        {
            match t.state {
                TaskState::PendingApproval | TaskState::Queued | TaskState::Held => o.queued += 1,
                s if !s.is_terminal() => o.running = true,
                _ => {}
            }
        }
        o
    }

    fn task_by_key<'a>(
        &'a self,
        schedule_id: &'a str,
        key: &'a str,
    ) -> PortFuture<'a, Result<Option<TaskView>, ()>> {
        Box::pin(async move {
            let origin = format!("schedule:{schedule_id}");
            self.store
                .find_by_key(&origin, key)
                .await
                .map(|r| {
                    r.map(|t| TaskView {
                        task_id: t.task_id,
                        state: t.state,
                        reason: t.reason,
                    })
                })
                .map_err(|_| ())
        })
    }

    fn condition_met(&self, task_id: &str) -> bool {
        self.take_condition_met(task_id)
    }
}

/// Where `schedule.*` group events go: the group's sequencer persists each as a group event, then
/// sends it. Best effort for the scheduler: the store is the truth, `schedule.list` re-reads it.
pub trait SchedSink: Send + Sync {
    fn publish<'a>(
        &'a self,
        room_id: &'a str,
        kind: &'static str,
        payload: Value,
    ) -> PortFuture<'a, Result<(), ()>>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoSink;

impl SchedSink for NoSink {
    fn publish<'a>(
        &'a self,
        _: &'a str,
        _: &'static str,
        _: Value,
    ) -> PortFuture<'a, Result<(), ()>> {
        Box::pin(std::future::ready(Ok(())))
    }
}

/// The owner's group message a run is answering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginMessage {
    /// The group message id (stored as `originGroupMessageId` when it is a valid id).
    pub group_message_id: String,
    /// Its text, exactly as the owner wrote it. Must be `None`-ed by the port for a `secret`
    /// message (its text is never kept).
    pub text: Option<String>,
}

/// The group message last delivered to the run's lane (`turn.groupMessageId`), by the run's
/// binding only.
pub trait DraftOrigin: Send + Sync {
    fn origin(&self, caller: &Binding) -> Option<OriginMessage>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoOrigin;

impl DraftOrigin for NoOrigin {
    fn origin(&self, _: &Binding) -> Option<OriginMessage> {
        None
    }
}
