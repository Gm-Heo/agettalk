//! The orchestrator's [`TaskStore`] over `bridge-storage` (P3b adapter, design
//! `ai-talk-orchestration.md` §2): tasks, their `task_dep` rows, runs and the outbox in
//! `history.db` ([`History`]); standing approvals and approved schedules in the store
//! ([`OrchRecordSource`], [`StoreHandle`] in production).
//!
//! * **One transaction:** [`TaskStore::submit_task`] is `History::submit_task_with_outbox` (the
//!   task, the parent's `child` dependency and the `task.state` row commit together, or nothing
//!   does); [`TaskStore::transition_task_with_outbox`] is `History::transition_task_with_outbox`.
//!   A taken `(originRef, idemKey)` (`UNIQUE` in the table) writes nothing and answers
//!   [`Submitted::Existing`].
//! * **Compare and set:** the history's `Conflict{actualState}` is [`Cas::Conflict`]; an unknown
//!   task (the history refuses it) is `Conflict{current: None}` after one more read.
//! * **Outbox:** rows carry their group room (`""`: no group; acknowledged unsent) and are listed
//!   in commit order (their ids grow with every commit).
//! * **Records:** every field of [`TaskRecord`] is a field of the history's record; the history
//!   adds `requestedBy` (the device of `owner:<device>`, the delegating agent, or `scheduler`),
//!   `occurrenceKey` (a fire's idempotency key, which is its occurrence key), `result` (not used
//!   here) and `revision`. A terminal task's instruction is dropped by the history and reads back
//!   empty (its hash stays). `depth` is kept as `u8` there: anything above 255 (or the history's
//!   limit of 2) is refused, never wrapped.
//! * **Runs:** the run id is a random 64-bit number (`run-<16 hex>` in the history); a
//!   [`DeliveryMark::Unknown`] is recorded as written **and** unknown (never written again).
//! * **Standing approvals:** the store takes whichever approval covers the use (the one expiring
//!   first) in one commit (`delegate.write`: every task may write; a legacy `delegate.read`
//!   grant never covers a use, so it authorizes nothing). `target_agent` is matched as
//!   the approval's target profile id: in this Bridge an AI agent's id **is** its execution
//!   profile id (`GroupOrchEnv`). Approved schedules likewise name the agent by its profile id.
//!
//! Every failure is [`StoreError::Unavailable`] (nothing is half-stored: the history's write
//! rules, `HistoryError::nothing_written`, hold), and the orchestrator fails closed. Secrets never
//! reach either store (no token, fence or lock; `project` is a name).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bridge_rooms::clock::Clock;
use bridge_rooms::tasks::{Mode, TaskState};
use bridge_storage::StoreHandle;
use bridge_storage::history::{
    self as hist, History, HistoryError, MAX_OUTBOX_LIST, RunRecord, SubmitOutcome, TaskTransition,
    TransitionOutcome,
};
use bridge_storage::orchestration::{ScheduleRecord, StandingAction, StandingUse};

use super::store::{
    ApprovedSchedule, Cas, DeliveryMark, NewOutbox, NewRun, Origin, OutboxRow, StandingScope,
    StoreError, StoreFuture, Submitted, TaskRecord, TaskStore,
};

/// The store's orchestration records the adapter reads and uses. Production: [`StoreHandle`].
pub trait OrchRecordSource: Send + Sync {
    /// `StoreHandle::consume_matching_standing_approval`.
    fn consume_standing(&self, use_: StandingUse, now_ms: i64) -> StoreFuture<'_, Option<String>>;
    /// `StoreHandle::restore_standing_approval`: one use of `id` given back.
    fn restore_standing<'a>(&'a self, id: &'a str) -> StoreFuture<'a, ()>;
    /// The schedule `id` as last committed.
    fn schedule<'a>(&'a self, id: &'a str) -> StoreFuture<'a, Option<ScheduleRecord>>;
}

impl OrchRecordSource for StoreHandle {
    fn consume_standing(&self, use_: StandingUse, now_ms: i64) -> StoreFuture<'_, Option<String>> {
        Box::pin(async move {
            self.consume_matching_standing_approval(use_, now_ms)
                .await
                .map_err(|e| {
                    tracing::warn!(error = %e, "a standing approval could not be used");
                    StoreError::Unavailable
                })
        })
    }

    fn restore_standing<'a>(&'a self, id: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            self.restore_standing_approval(id)
                .await
                .map(|_| ())
                .map_err(|e| {
                    tracing::warn!(error = %e, "a standing approval's use could not be given back");
                    StoreError::Unavailable
                })
        })
    }

    fn schedule<'a>(&'a self, id: &'a str) -> StoreFuture<'a, Option<ScheduleRecord>> {
        Box::pin(async move {
            self.schedules()
                .await
                .map(|mut all| all.remove(id))
                .map_err(|e| {
                    tracing::warn!(error = %e, "the schedules could not be read");
                    StoreError::Unavailable
                })
        })
    }
}

/// See the module docs.
#[derive(Clone)]
pub struct StorageTaskStore {
    history: History,
    records: Arc<dyn OrchRecordSource>,
    clock: Arc<dyn Clock>,
    /// The closed history was logged once already (see `unavailable`).
    closed_noted: Arc<AtomicBool>,
}

impl std::fmt::Debug for StorageTaskStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageTaskStore").finish_non_exhaustive()
    }
}

// ------------------------------------------------------------------------------- conversions

impl StorageTaskStore {
    /// A failed history request as [`StoreError::Unavailable`], logged. A closed history (the
    /// Bridge is shutting down) is expected: noted once at debug, never a warning per request.
    fn unavailable(&self, what: &'static str) -> impl FnOnce(HistoryError) -> StoreError + '_ {
        move |e| {
            if matches!(e, HistoryError::Closed) {
                if !self.closed_noted.swap(true, Ordering::Relaxed) {
                    tracing::debug!(what, "the task history is closed");
                }
            } else {
                tracing::warn!(error = %e, what, "task history request failed");
            }
            StoreError::Unavailable
        }
    }
}

fn to_ms(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| StoreError::Unavailable)
}

fn from_ms(v: i64) -> Result<u64, StoreError> {
    u64::try_from(v).map_err(|_| StoreError::Unavailable)
}

fn origin_of(s: &str) -> Option<Origin> {
    Some(match s {
        "owner" => Origin::OwnerMsg,
        "delegation" => Origin::Delegation,
        "schedule" => Origin::Schedule,
        "review" => Origin::Review,
        _ => return None,
    })
}

/// Every task may write (no read-only mode since 2026-12-10). A legacy `ro` row still reads,
/// as `rw`: its action digest (bound to `ro`) no longer matches, so a pending approval of it is
/// stale and nothing it approved runs without a fresh signature.
fn mode_of(s: &str) -> Option<Mode> {
    Some(match s {
        "ro" | "rw" => Mode::ReadWrite,
        _ => return None,
    })
}

fn state_of(s: &str) -> Result<TaskState, StoreError> {
    TaskState::ALL
        .into_iter()
        .find(|t| t.as_str() == s)
        .ok_or(StoreError::Unavailable)
}

/// Who asked: the device of `owner:<device>`, the delegating agent, or the scheduler.
fn requested_by(t: &TaskRecord) -> String {
    match t.origin {
        Origin::OwnerMsg => t
            .origin_ref
            .strip_prefix("owner:")
            .unwrap_or(&t.origin_ref)
            .to_owned(),
        Origin::Delegation | Origin::Review => {
            t.from_agent.clone().unwrap_or_else(|| t.from_label.clone())
        }
        Origin::Schedule => "scheduler".to_owned(),
    }
}

/// The history's record of a task being submitted (revision 1).
pub(crate) fn to_stored(t: &TaskRecord) -> Result<hist::TaskRecord, StoreError> {
    Ok(hist::TaskRecord {
        task_id: t.task_id.clone(),
        root_task_id: t.root_task_id.clone(),
        parent_task_id: t.parent_task_id.clone(),
        // Refused, never wrapped (the history itself refuses more than 2).
        depth: u8::try_from(t.depth).map_err(|_| StoreError::Unavailable)?,
        origin: t.origin.as_str().to_owned(),
        origin_ref: t.origin_ref.clone(),
        idem_key: t.idempotency_key.clone(),
        from_agent: t.from_agent.clone(),
        from_project: t.from_project.clone(),
        from_label: t.from_label.clone(),
        to_agent: t.to_agent.clone(),
        to_handle: t.to_handle.clone(),
        to_name: t.to_name.clone(),
        agent_profile_id: t.to_profile_id.clone(),
        to_profile_digest: t.to_profile_digest,
        project: t.project.clone(),
        project_id: t.project_id.clone(),
        project_file_id: t.project_file_id.clone(),
        root_revision: t.root_revision,
        mode: t.mode.as_str().to_owned(),
        state: t.state.as_str().to_owned(),
        schedule_id: t.schedule_id.clone(),
        // A fire's idempotency key is its occurrence key (P4b).
        occurrence_key: t.schedule_id.as_ref().map(|_| t.idempotency_key.clone()),
        instruction: Some(t.instruction.clone()),
        instruction_sha256: t.instruction_sha256,
        max_runtime_ms: t.max_runtime_ms,
        max_result_bytes: t.max_result_bytes,
        handoff: t.handoff,
        action_digest: t.action_digest,
        tree_started_ms: to_ms(t.tree_started_ms)?,
        result: None,
        reason: t.reason.clone(),
        requested_by: requested_by(t),
        created_at_ms: to_ms(t.created_ms)?,
        updated_at_ms: to_ms(t.state_since_ms)?,
        revision: 1,
    })
}

/// The orchestrator's view of a stored task. A value it does not know is damage.
pub(crate) fn from_stored(s: hist::TaskRecord) -> Result<TaskRecord, StoreError> {
    let origin = origin_of(&s.origin).ok_or(StoreError::Unavailable)?;
    let mode = mode_of(&s.mode).ok_or(StoreError::Unavailable)?;
    let state = state_of(&s.state)?;
    let created_ms = from_ms(s.created_at_ms)?;
    let state_since_ms = from_ms(s.updated_at_ms)?;
    let tree_started_ms = from_ms(s.tree_started_ms)?;
    Ok(TaskRecord {
        task_id: s.task_id,
        root_task_id: s.root_task_id,
        parent_task_id: s.parent_task_id,
        origin,
        origin_ref: s.origin_ref,
        idempotency_key: s.idem_key,
        from_agent: s.from_agent,
        from_project: s.from_project,
        from_label: s.from_label,
        to_agent: s.to_agent,
        to_handle: s.to_handle,
        to_name: s.to_name,
        to_profile_id: s.agent_profile_id,
        to_profile_digest: s.to_profile_digest,
        project: s.project,
        project_id: s.project_id,
        project_file_id: s.project_file_id,
        root_revision: s.root_revision,
        mode,
        // Dropped by the history once the task is terminal.
        instruction: s.instruction.unwrap_or_default(),
        instruction_sha256: s.instruction_sha256,
        depth: u32::from(s.depth),
        max_runtime_ms: s.max_runtime_ms,
        max_result_bytes: s.max_result_bytes,
        handoff: s.handoff,
        action_digest: s.action_digest,
        state,
        reason: s.reason,
        created_ms,
        state_since_ms,
        tree_started_ms,
        schedule_id: s.schedule_id,
    })
}

fn from_all(v: Vec<hist::TaskRecord>) -> Result<Vec<TaskRecord>, StoreError> {
    v.into_iter().map(from_stored).collect()
}

fn to_outbox(o: NewOutbox, at_ms: i64) -> Result<hist::NewOutbox, StoreError> {
    Ok(hist::NewOutbox {
        room_id: o.room_id,
        kind: o.kind,
        payload_json: serde_json::to_string(&o.payload).map_err(|_| StoreError::Unavailable)?,
        created_at_ms: at_ms,
    })
}

fn from_outbox(e: hist::OutboxEntry) -> Result<OutboxRow, StoreError> {
    Ok(OutboxRow {
        id: e.id,
        room_id: e.room_id,
        kind: e.kind,
        payload: serde_json::from_str(&e.payload_json).map_err(|_| StoreError::Unavailable)?,
    })
}

/// The history's id of run `id`.
pub(crate) fn run_key(id: u64) -> String {
    format!("run-{id:016x}")
}

/// What the orchestrator sees of an approved schedule: the scheduler's one definition
/// (`sched::model::approved_view`), so the fire check and the scheduler never disagree.
pub(crate) use crate::sched::model::approved_view;

// ------------------------------------------------------------------------------- the calls

impl StorageTaskStore {
    /// `clock` gives the time of an outbox acknowledgement (the only write without one).
    pub fn new(
        history: History,
        records: Arc<dyn OrchRecordSource>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            history,
            records,
            clock,
            closed_noted: Arc::default(),
        }
    }

    async fn submit(&self, task: TaskRecord, outbox: NewOutbox) -> Result<Submitted, StoreError> {
        let rec = to_stored(&task)?;
        let row = to_outbox(outbox, rec.created_at_ms)?;
        let (outcome, _) = self
            .history
            .submit_task_with_outbox(rec, vec![row])
            .await
            .map_err(self.unavailable("a task was not submitted"))?;
        match outcome {
            SubmitOutcome::Created(_) => Ok(Submitted::Created),
            SubmitOutcome::Existing(other) => Ok(Submitted::Existing(from_stored(other)?)),
        }
    }

    async fn find(&self, origin_ref: &str, key: &str) -> Result<Option<TaskRecord>, StoreError> {
        self.history
            .find_task(origin_ref, key)
            .await
            .map_err(self.unavailable("a task could not be looked up"))?
            .map(from_stored)
            .transpose()
    }

    async fn get(&self, task_id: &str) -> Result<Option<TaskRecord>, StoreError> {
        self.history
            .get_task(task_id)
            .await
            .map_err(self.unavailable("a task could not be read"))?
            .map(from_stored)
            .transpose()
    }

    async fn tree(&self, root_task_id: &str) -> Result<Vec<TaskRecord>, StoreError> {
        from_all(
            self.history
                .tasks_of_tree(root_task_id)
                .await
                .map_err(self.unavailable("a task tree could not be read"))?,
        )
    }

    async fn open(&self) -> Result<Vec<TaskRecord>, StoreError> {
        from_all(
            self.history
                .open_tasks()
                .await
                .map_err(self.unavailable("the open tasks could not be read"))?,
        )
    }

    async fn transition(
        &self,
        task_id: &str,
        expected: TaskState,
        new: TaskState,
        reason: &str,
        now_ms: u64,
        outbox: NewOutbox,
    ) -> Result<Cas, StoreError> {
        let at = to_ms(now_ms)?;
        let change = TaskTransition {
            to_state: new.as_str().to_owned(),
            result: None,
            reason: (!reason.is_empty()).then(|| reason.to_owned()),
            at_ms: at,
        };
        let row = to_outbox(outbox, at)?;
        match self
            .history
            .transition_task_with_outbox(task_id, expected.as_str(), change, vec![row])
            .await
        {
            Ok((TransitionOutcome::Done(_), _)) => Ok(Cas::Applied),
            Ok((TransitionOutcome::Conflict { actual_state, .. }, _)) => Ok(Cas::Conflict {
                current: Some(state_of(&actual_state)?),
            }),
            // Refused: nothing was written. An unknown task is a conflict with nothing; a task
            // that moved meanwhile is a conflict; anything else (an edge the history does not
            // take, a malformed row) is a failure.
            Err(HistoryError::Refused(why)) => match self.history.get_task(task_id).await {
                Ok(None) => Ok(Cas::Conflict { current: None }),
                Ok(Some(t)) if t.state != expected.as_str() => Ok(Cas::Conflict {
                    current: Some(state_of(&t.state)?),
                }),
                _ => {
                    tracing::warn!(why, "task history: a transition was refused");
                    Err(StoreError::Unavailable)
                }
            },
            Err(e) => Err(self.unavailable("a transition was not saved")(e)),
        }
    }

    async fn run_started(&self, run: NewRun) -> Result<u64, StoreError> {
        // Random: unique without reading anything (a collision is refused, never merged).
        let id = uuid::Uuid::new_v4().as_u64_pair().0;
        let rec = RunRecord {
            run_id: run_key(id),
            task_id: run.task_id,
            lane_room_id: (!run.lane_room_id.is_empty()).then_some(run.lane_room_id),
            generation: u64::from(run.generation),
            input_written: false,
            delivery_unknown: false,
            started_at_ms: to_ms(run.started_ms)?,
            ended_at_ms: None,
            outcome: None,
        };
        self.history
            .start_run(rec)
            .await
            .map_err(self.unavailable("a run was not recorded"))?;
        Ok(id)
    }

    async fn delivery(&self, run_id: u64, delivery: DeliveryMark) -> Result<(), StoreError> {
        let key = run_key(run_id);
        let r = match delivery {
            DeliveryMark::NotWritten => return Ok(()),
            DeliveryMark::Written => self.history.mark_run_input_written(&key).await,
            DeliveryMark::Unknown => self.history.mark_run_delivery_unknown(&key).await,
        };
        r.map(|_| ())
            .map_err(self.unavailable("a run's delivery was not recorded"))
    }

    async fn run_ended(&self, run_id: u64, outcome: &str, now_ms: u64) -> Result<(), StoreError> {
        self.history
            .end_run(&run_key(run_id), to_ms(now_ms)?, outcome)
            .await
            .map(|_| ())
            .map_err(self.unavailable("a run's end was not recorded"))
    }

    async fn ack(&self, id: u64) -> Result<(), StoreError> {
        let at = to_ms(self.clock.unix_ms())?;
        self.history
            .ack_outbox(id, at)
            .await
            .map(|_| ())
            .map_err(self.unavailable("an outbox entry was not acknowledged"))
    }

    async fn unacked(&self, limit: usize) -> Result<Vec<OutboxRow>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        self.history
            .list_unacked_outbox(limit.min(MAX_OUTBOX_LIST))
            .await
            .map_err(self.unavailable("the outbox could not be read"))?
            .into_iter()
            .map(from_outbox)
            .collect()
    }

    async fn standing(
        &self,
        scope: &StandingScope,
        now_ms: u64,
    ) -> Result<Option<String>, StoreError> {
        // Every delegated task may write (no read-only mode since 2026-12-10): a use is always
        // `delegate.write`. A stored `delegate.read` grant (given when it meant read-only work)
        // never covers it, so it can never authorize a write: it is unusable until it expires.
        let use_ = StandingUse {
            action: StandingAction::DelegateWrite,
            from_agent: scope.from_agent.clone(),
            to_agent_profile_id: scope.target_agent.clone(),
            to_profile_digest: scope.profile_digest,
            project_name: scope.project.clone(),
        };
        self.records.consume_standing(use_, to_ms(now_ms)?).await
    }

    async fn schedule(&self, schedule_id: &str) -> Result<Option<ApprovedSchedule>, StoreError> {
        Ok(self
            .records
            .schedule(schedule_id)
            .await?
            .as_ref()
            .map(approved_view))
    }
}

// ------------------------------------------------------------------------------- the trait

impl TaskStore for StorageTaskStore {
    fn submit_task(&self, task: TaskRecord, outbox: NewOutbox) -> StoreFuture<'_, Submitted> {
        Box::pin(self.submit(task, outbox))
    }

    fn find_by_key<'a>(
        &'a self,
        origin_ref: &'a str,
        key: &'a str,
    ) -> StoreFuture<'a, Option<TaskRecord>> {
        Box::pin(self.find(origin_ref, key))
    }

    fn get_task<'a>(&'a self, task_id: &'a str) -> StoreFuture<'a, Option<TaskRecord>> {
        Box::pin(self.get(task_id))
    }

    fn tasks_of_tree<'a>(&'a self, root_task_id: &'a str) -> StoreFuture<'a, Vec<TaskRecord>> {
        Box::pin(self.tree(root_task_id))
    }

    fn open_tasks(&self) -> StoreFuture<'_, Vec<TaskRecord>> {
        Box::pin(self.open())
    }

    fn transition_task_with_outbox<'a>(
        &'a self,
        task_id: &'a str,
        expected: TaskState,
        new: TaskState,
        reason: &'a str,
        now_ms: u64,
        outbox: NewOutbox,
    ) -> StoreFuture<'a, Cas> {
        Box::pin(self.transition(task_id, expected, new, reason, now_ms, outbox))
    }

    fn start_run(&self, run: NewRun) -> StoreFuture<'_, u64> {
        Box::pin(self.run_started(run))
    }

    fn mark_run_delivery(
        &self,
        run_id: u64,
        delivery: DeliveryMark,
        _now_ms: u64,
    ) -> StoreFuture<'_, ()> {
        Box::pin(self.delivery(run_id, delivery))
    }

    fn end_run<'a>(&'a self, run_id: u64, outcome: &'a str, now_ms: u64) -> StoreFuture<'a, ()> {
        Box::pin(self.run_ended(run_id, outcome, now_ms))
    }

    fn ack_outbox(&self, id: u64) -> StoreFuture<'_, ()> {
        Box::pin(self.ack(id))
    }

    fn list_unacked_outbox(&self, limit: usize) -> StoreFuture<'_, Vec<OutboxRow>> {
        Box::pin(self.unacked(limit))
    }

    fn consume_standing_approval<'a>(
        &'a self,
        scope: &'a StandingScope,
        now_ms: u64,
    ) -> StoreFuture<'a, Option<String>> {
        Box::pin(self.standing(scope, now_ms))
    }

    fn restore_standing_approval<'a>(&'a self, id: &'a str) -> StoreFuture<'a, ()> {
        self.records.restore_standing(id)
    }

    fn approved_schedule<'a>(
        &'a self,
        schedule_id: &'a str,
    ) -> StoreFuture<'a, Option<ApprovedSchedule>> {
        Box::pin(self.schedule(schedule_id))
    }
}

#[cfg(test)]
mod tests;
