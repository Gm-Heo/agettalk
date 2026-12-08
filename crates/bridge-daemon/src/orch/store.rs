//! What the orchestrator needs from storage (`ai-talk-orchestration.md` §2): the `task`, `run`
//! and `outbox` tables of `history.db`, and two read paths of the store (standing approvals,
//! approved schedules).
//!
//! This is the contract the P3b adapter implements against `bridge-storage`. Every method that
//! changes a task's state takes the state it expects (compare-and-set): of two racing changes
//! the first to commit wins, the second gets [`Cas::Conflict`]. Every state change commits its
//! outbox row **in the same history transaction** (SEC-DLG-08); the row is sent only after the
//! commit ([`super::outbox`]).
//!
//! Secrets never reach storage: no run token, no fence, no lock (memory only, design §2.2), no
//! path (`project` is a name).

use std::future::Future;
use std::pin::Pin;

use bridge_rooms::tasks::{Mode, TaskOrigin, TaskState};

use super::principal::SystemReason;

pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The history could not be read or written (fail closed: nothing changed).
    #[error("history unavailable")]
    Unavailable,
}

/// Where a task came from (`TaskSpec.origin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Origin {
    /// The owner started it (a device command or the PC).
    OwnerMsg,
    /// A run delegated it through MCP (`delegate_task`, `ask_agent`).
    Delegation,
    /// The scheduler fired an approved schedule (P4b).
    Schedule,
    /// A run asked another agent for a read-only review (`request_review`).
    Review,
}

impl Origin {
    pub fn as_str(self) -> &'static str {
        match self {
            Origin::OwnerMsg => "owner",
            Origin::Delegation => "delegation",
            Origin::Schedule => "schedule",
            Origin::Review => "review",
        }
    }

    /// For [`bridge_rooms::tasks::recover`]: a review is a delegation (an agent asked for it).
    pub fn task_origin(self) -> TaskOrigin {
        match self {
            Origin::OwnerMsg => TaskOrigin::Owner,
            Origin::Delegation | Origin::Review => TaskOrigin::Delegation,
            Origin::Schedule => TaskOrigin::Schedule,
        }
    }

    /// The system principal its run acts as on the lane.
    pub fn system_reason(self) -> SystemReason {
        match self {
            Origin::OwnerMsg => SystemReason::OwnerTask,
            Origin::Delegation => SystemReason::Delegation,
            Origin::Review => SystemReason::Review,
            Origin::Schedule => SystemReason::Schedule,
        }
    }

    /// Delegated work: counts against the Bridge-wide delegated-run limit and its per-agent
    /// waiting limit.
    pub fn is_delegated(self) -> bool {
        matches!(self, Origin::Delegation | Origin::Review)
    }
}

/// One task row. `Debug` leaves the instruction out (it may be long and is never logged).
#[derive(Clone, PartialEq, Eq)]
pub struct TaskRecord {
    pub task_id: String,
    pub root_task_id: String,
    pub parent_task_id: Option<String>,
    pub origin: Origin,
    /// The idempotency scope: `run:<lane>:<session>:<generation>` (MCP), `owner:<device>`,
    /// `schedule:<scheduleId>`. `UNIQUE(origin_ref, idempotency_key)`.
    pub origin_ref: String,
    pub idempotency_key: String,
    /// The delegating agent (MCP origins); `None` for owner and schedule tasks.
    pub from_agent: Option<String>,
    /// The project the delegating run worked in (a root delegated from a lane without a task:
    /// that lane, for the cycle check).
    pub from_project: Option<String>,
    /// `from` of the action digest and of `task.state`: the delegating agent's handle, `owner`,
    /// or `schedule`.
    pub from_label: String,
    pub to_agent: String,
    pub to_handle: String,
    pub to_name: String,
    pub to_profile_id: String,
    pub to_profile_digest: [u8; 32],
    /// The project's name (never a path).
    pub project: String,
    pub project_id: String,
    pub project_file_id: String,
    pub root_revision: u64,
    pub mode: Mode,
    /// The full instruction (≤ 16 KiB). The store drops it once the task is terminal (design
    /// §2.2 retention): a terminal task reads back with an empty instruction (its hash stays).
    pub instruction: String,
    pub instruction_sha256: [u8; 32],
    /// An owner or schedule root = 0; a delegation is its caller's depth + 1 (a root delegated
    /// from a lane without a task is 1). The store keeps at most 2 and refuses more.
    pub depth: u32,
    pub max_runtime_ms: u64,
    pub max_result_bytes: u64,
    pub handoff: bool,
    /// `tasks::action_digest` as computed when the task was submitted.
    pub action_digest: [u8; 32],
    pub state: TaskState,
    /// Wire reason of the last change (`bridge_restart`, `approval_expired`, ...).
    pub reason: Option<String>,
    pub created_ms: u64,
    /// When the task entered its current state.
    pub state_since_ms: u64,
    /// When the tree's root was created (tree wall budget).
    pub tree_started_ms: u64,
    /// The schedule this task fires (schedule origin only).
    pub schedule_id: Option<String>,
}

impl std::fmt::Debug for TaskRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskRecord")
            .field("task_id", &self.task_id)
            .field("root_task_id", &self.root_task_id)
            .field("parent_task_id", &self.parent_task_id)
            .field("origin", &self.origin)
            .field("to_agent", &self.to_agent)
            .field("project", &self.project)
            .field("mode", &self.mode)
            .field("depth", &self.depth)
            .field("state", &self.state)
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

/// [`TaskStore::submit_task`]'s answer.
// `Existing` is the rare path; boxing the record would touch every caller and test.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Submitted {
    Created,
    /// `(origin_ref, idempotency_key)` was taken already: nothing was written; this is the task.
    Existing(TaskRecord),
}

/// A compare-and-set's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cas {
    Applied,
    /// The task was not in the expected state (`Some(now)`), or is unknown (`None`). Nothing
    /// was written, the outbox row neither.
    Conflict {
        current: Option<TaskState>,
    },
}

/// An event to send after the commit (the group's `task.state`).
#[derive(Debug, Clone, PartialEq)]
pub struct NewOutbox {
    pub room_id: String,
    pub kind: String,
    pub payload: serde_json::Value,
}

/// A committed, not yet acknowledged outbox row.
#[derive(Debug, Clone, PartialEq)]
pub struct OutboxRow {
    pub id: u64,
    pub room_id: String,
    pub kind: String,
    pub payload: serde_json::Value,
}

/// `run.deliveryState`: whether the Bridge wrote the run's input to the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryMark {
    NotWritten,
    Written,
    /// The write timed out or the Bridge cannot tell. Never written again.
    Unknown,
}

impl DeliveryMark {
    pub fn as_str(self) -> &'static str {
        match self {
            DeliveryMark::NotWritten => "not_written",
            DeliveryMark::Written => "written",
            DeliveryMark::Unknown => "unknown",
        }
    }
}

/// One execution attempt of a task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRun {
    pub task_id: String,
    pub lane_room_id: String,
    pub generation: u32,
    pub started_ms: u64,
}

/// What a standing approval must cover (design §10: target, project, `ro` only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingScope {
    pub target_agent: String,
    pub project: String,
    pub profile_digest: [u8; 32],
    /// The delegating agent. A standing approval that names one covers only its calls; one
    /// that names none covers any caller.
    pub from_agent: Option<String>,
}

/// An approved schedule as the store has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedSchedule {
    pub schedule_id: String,
    pub agent_id: String,
    pub project: String,
    pub mode: Mode,
    /// `false` for `paused`, `needs_reapproval`, `ended`.
    pub active: bool,
    /// The approved `onPrompt` is `fail` (design §11.4): a prompt the lane detects during a run
    /// of this schedule ends the task `failed{on_prompt_fail}`; it is never answered.
    pub fail_on_prompt: bool,
}

/// The storage the orchestrator uses. See the module docs.
pub trait TaskStore: Send + Sync {
    /// Insert the task (its state already decided: `pending_approval` or `queued`), its
    /// `task_dep` row when it has a parent, and `outbox`, in one transaction. A taken
    /// `(origin_ref, idempotency_key)` writes nothing and answers [`Submitted::Existing`].
    fn submit_task(&self, task: TaskRecord, outbox: NewOutbox) -> StoreFuture<'_, Submitted>;

    /// The task of `(origin_ref, idempotency_key)`, if any.
    fn find_by_key<'a>(
        &'a self,
        origin_ref: &'a str,
        key: &'a str,
    ) -> StoreFuture<'a, Option<TaskRecord>>;

    fn get_task<'a>(&'a self, task_id: &'a str) -> StoreFuture<'a, Option<TaskRecord>>;

    /// Every task of one tree, root included.
    fn tasks_of_tree<'a>(&'a self, root_task_id: &'a str) -> StoreFuture<'a, Vec<TaskRecord>>;

    /// Every task not in a terminal state (startup recovery, the dispatcher's index).
    fn open_tasks(&self) -> StoreFuture<'_, Vec<TaskRecord>>;

    /// CAS `expected → new` with `reason` and the outbox row, in one transaction.
    fn transition_task_with_outbox<'a>(
        &'a self,
        task_id: &'a str,
        expected: TaskState,
        new: TaskState,
        reason: &'a str,
        now_ms: u64,
        outbox: NewOutbox,
    ) -> StoreFuture<'a, Cas>;

    /// A new `run` row (`deliveryState = not_written`); its id.
    fn start_run(&self, run: NewRun) -> StoreFuture<'_, u64>;

    fn mark_run_delivery(
        &self,
        run_id: u64,
        delivery: DeliveryMark,
        now_ms: u64,
    ) -> StoreFuture<'_, ()>;

    fn end_run<'a>(&'a self, run_id: u64, outcome: &'a str, now_ms: u64) -> StoreFuture<'a, ()>;

    fn ack_outbox(&self, id: u64) -> StoreFuture<'_, ()>;

    /// Unacknowledged rows in commit order, at most `limit`.
    fn list_unacked_outbox(&self, limit: usize) -> StoreFuture<'_, Vec<OutboxRow>>;

    /// Use one standing approval that covers `scope` now (in range, not expired, uses left):
    /// its id, after its use count went up in one store commit (the queued task is the record
    /// of the use; the store writes no separate audit entry). `None`: none covers it (or the
    /// Bridge is locked) — ask the owner.
    fn consume_standing_approval<'a>(
        &'a self,
        scope: &'a StandingScope,
        now_ms: u64,
    ) -> StoreFuture<'a, Option<String>>;

    /// Give back the use of standing approval `id` that [`Self::consume_standing_approval`]
    /// took for a task that was then **not** stored (its submit failed): nothing was approved
    /// by it. Nothing changes if the approval is gone or unused.
    fn restore_standing_approval<'a>(&'a self, id: &'a str) -> StoreFuture<'a, ()>;

    fn approved_schedule<'a>(
        &'a self,
        schedule_id: &'a str,
    ) -> StoreFuture<'a, Option<ApprovedSchedule>>;
}
