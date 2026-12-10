//! The orchestration's tasks in `history.db` (`ai-talk-orchestration.md` §2.2, §3, §6, §11.3).
//!
//! Five tables, edited into version 1 in place: `task`, `task_dep`, `run`, `occurrence` and
//! `outbox`. Every row's `body` is a sealed JSON record ([`Sealer`], bound to the store, the
//! table and the row id) exactly like an event's; the plain columns exist for the indexes and
//! `UNIQUE` only, and every read checks them against the opened body ([`HistoryError::Corrupt`]
//! when they differ). As for events, deleting rows is not detected: the history is never used
//! for a permission decision, and the schedule fire fence keeps its first step in the store
//! (the schedule cursor), so putting back an older `history.db` can't repeat a fire (T81).
//!
//! Every write is one immediate transaction of the history worker, with the failure rules of
//! the event writes: a failure before `commit` is [`HistoryError::NotSaved`]; a failure of
//! `commit` itself (or a fault after it) stops the history ([`HistoryError::Unknown`], then
//! [`HistoryError::Stopped`]). An answer that changes nothing (a CAS conflict, a duplicate)
//! writes nothing.
//!
//! The rules kept here are the storage's (shape, sizes, the edges of the task state machine,
//! finished tasks never change, trees and dependency cycles); who may make a transition and why
//! is `bridge_rooms::tasks::transition`'s, which the caller applies first.

use std::collections::BTreeSet;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use bridge_security::rng::sha256;

use super::{Db, History, HistoryError, HistoryFault, SEAL_SCHEMA, WriteFailure, commit};
use crate::db::DbError;
use crate::exec_profiles::hex_bytes;
use crate::orchestration::{id_ok, occurrence_key_ok, project_name_ok};
use crate::rooms::{present, text_loadable, text_ok};
use crate::seal::Sealer;

/// `bridge_rooms::tasks::TaskState::as_str`, in its order.
pub const TASK_STATES: [&str; 16] = [
    "draft",
    "pending_approval",
    "queued",
    "waiting_lock",
    "dispatching",
    "running",
    "awaiting_approval",
    "waiting_child",
    "held",
    "needs_confirmation",
    "succeeded",
    "output_ready",
    "failed",
    "timed_out",
    "cancelled",
    "rejected",
];
/// The terminal states (`TaskState::is_terminal`): such a task never changes again.
pub const FINISHED_STATES: [&str; 6] = [
    "succeeded",
    "output_ready",
    "failed",
    "timed_out",
    "cancelled",
    "rejected",
];
/// The states a task can be submitted in.
const SUBMIT_STATES: [&str; 3] = ["draft", "pending_approval", "queued"];
/// Where a task came from (`bridge_daemon::orch::store::Origin::as_str`): the owner, a run's
/// delegation, a schedule's fire, a run's review request.
pub const TASK_ORIGINS: [&str; 4] = ["owner", "delegation", "schedule", "review"];
/// `child`: the task waits for a child it delegated to; `waits_for`: any other dependency.
pub const DEP_KINDS: [&str; 2] = ["child", "waits_for"];
/// As `bridge_rooms::tasks::Limits`: tasks of one tree, and the deepest child.
pub const MAX_TREE_TASKS: usize = 10;
pub const MAX_TASK_DEPTH: u8 = 2;
pub const MAX_TASK_INSTRUCTION_BYTES: usize = 16 * 1024;
pub const MAX_TASK_RESULT_BYTES: usize = 32 * 1024;
/// Longest `originRef` and `idemKey`.
pub const MAX_REF_BYTES: usize = 256;
/// Longest reason, outcome and outbox kind code.
pub const MAX_CODE_BYTES: usize = 64;
pub const MAX_OUTBOX_PAYLOAD_BYTES: usize = 64 * 1024;
/// The most entries of one [`History::list_unacked_outbox`].
pub const MAX_OUTBOX_LIST: usize = 256;
/// The most tasks of one listing ([`History::tasks_of_tree`], [`History::unfinished_tasks`],
/// [`History::runs_of_task`]).
pub const MAX_TASK_LIST: usize = 256;
/// The most unfinished tasks [`History::open_tasks`] returns. More is refused, never cut: a
/// restart recovery that missed a task could leave it running unseen.
pub const MAX_OPEN_TASKS: usize = 1024;
/// Longest label of a task (`fromLabel`, `toHandle`, `toName`, `projectId`, `projectFileId`,
/// `fromProject`).
pub const MAX_TASK_LABEL_BYTES: usize = 256;
/// Finished tasks are kept this long (design §2.2: 90 days) ...
pub const TASK_KEEP_MS: i64 = 90 * 86_400_000;
/// ... and at most this many of them (the oldest go first).
pub const MAX_FINISHED_TASKS: usize = 10_000;
/// The dependency walk of [`History::insert_dep`] looks at this many tasks at most; a bigger
/// graph is refused (fail closed).
pub const MAX_DEP_WALK: usize = 10;

const TASK_TABLE: &str = "history.task";
const DEP_TABLE: &str = "history.task_dep";
const RUN_TABLE: &str = "history.run";
const OCCURRENCE_TABLE: &str = "history.occurrence";
const OUTBOX_TABLE: &str = "history.outbox";

pub fn is_finished(state: &str) -> bool {
    FINISHED_STATES.contains(&state)
}

/// The edges of the task state machine (`bridge_rooms::tasks::rules`, without the actors).
fn edge_ok(from: &str, to: &str) -> bool {
    if is_finished(from) || from == to || !TASK_STATES.contains(&to) {
        return false;
    }
    if to == "cancelled" {
        return true;
    }
    matches!(
        (from, to),
        ("draft", "pending_approval" | "queued")
            | ("pending_approval", "queued" | "rejected" | "held")
            | ("queued", "waiting_lock" | "held")
            | ("waiting_lock", "dispatching" | "failed" | "held")
            | ("dispatching", "running" | "failed" | "needs_confirmation")
            | (
                "running",
                "succeeded"
                    | "output_ready"
                    | "timed_out"
                    | "failed"
                    | "awaiting_approval"
                    | "waiting_child"
                    | "needs_confirmation"
            )
            | (
                "awaiting_approval" | "waiting_child",
                "running" | "needs_confirmation"
            )
            | ("held", "queued")
            | ("needs_confirmation", "queued" | "succeeded" | "failed")
    )
}

/// A reference or idempotency key: 1 to 256 bytes of text without a control character. They
/// are free text of their sources (`owner:<deviceId>`, `run:<lane>:<session>:<generation>`,
/// `schedule:<id>`, an MCP `idempotencyKey`, an occurrence key with `@`, `:` and `/`; any of
/// them may hold `=`), only ever compared, and kept in SQL as parameters.
fn ref_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_REF_BYTES && !s.chars().any(char::is_control)
}

/// A display or reference label: text, at most [`MAX_TASK_LABEL_BYTES`].
fn label_ok(s: &str) -> bool {
    text_loadable(s) && s.len() <= MAX_TASK_LABEL_BYTES
}

/// The group room an outbox entry goes to: empty (no group then; acknowledged unsent) or a
/// bounded name.
fn room_ok(s: &str) -> bool {
    s.is_empty() || name_ok(s)
}

/// A code: 1 to 64 of `a-z 0-9 _ .`.
fn code_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_CODE_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.'))
}

fn name_ok(s: &str) -> bool {
    text_ok(s) && s.len() <= 128
}

fn pair_row(a: &str, b: &str) -> String {
    format!("{a}\u{1f}{b}")
}

// ------------------------------------------------------------------ records

/// One task (design §2.2, §3; the orchestrator's `orch::store::TaskRecord` plus the storage's
/// own `result`, `requestedBy`, `occurrenceKey` and `revision`). Stored under `taskId`. Every
/// field present, nothing unknown. Only `state`, `reason`, `result`, `updatedAtMs`,
/// `revision` and (when it finishes) `instruction` ever change; the rest is fixed at submit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TaskRecord {
    pub task_id: String,
    /// The task itself for a root task.
    pub root_task_id: String,
    /// `null` exactly for a root task.
    #[serde(deserialize_with = "present")]
    pub parent_task_id: Option<String>,
    /// 0 to [`MAX_TASK_DEPTH`]: a child is its parent's depth + 1; a root is 0, or 1 when a run
    /// delegated it from a lane without a task (origin `delegation` or `review`).
    pub depth: u8,
    /// One of [`TASK_ORIGINS`]. `schedule` exactly when `scheduleId` is set; `delegation` and
    /// `review` exactly when `fromAgent` is set.
    pub origin: String,
    /// The idempotency scope (`owner:<deviceId>`, `run:<lane>:<session>:<generation>`,
    /// `schedule:<scheduleId>`). With `idemKey` unique: the same request twice is one task
    /// ([`SubmitOutcome::Existing`]).
    pub origin_ref: String,
    pub idem_key: String,
    /// The delegating agent and the project its run worked in (delegations and reviews only).
    #[serde(deserialize_with = "present")]
    pub from_agent: Option<String>,
    #[serde(deserialize_with = "present")]
    pub from_project: Option<String>,
    /// `from` of the action digest and of `task.state`: the delegating agent's handle, `owner`
    /// or `schedule`.
    pub from_label: String,
    /// The target agent: its id, handle, display name, execution profile and that profile's
    /// digest when the task was submitted.
    pub to_agent: String,
    pub to_handle: String,
    pub to_name: String,
    pub agent_profile_id: String,
    #[serde(with = "hex_bytes")]
    pub to_profile_digest: [u8; 32],
    /// The project's name ([`project_name_ok`]: never a path), its id, its folder identity and
    /// the root settings' revision when the task was submitted.
    pub project: String,
    pub project_id: String,
    pub project_file_id: String,
    pub root_revision: u64,
    /// `rw` (`bridge_rooms::tasks::Mode::as_str`); a legacy `ro` (before 2026-12-10) still reads
    /// and means the same.
    pub mode: String,
    /// One of [`TASK_STATES`]. Changed only by [`History::transition_task`].
    pub state: String,
    /// The schedule and occurrence that fired it; both or none.
    #[serde(deserialize_with = "present")]
    pub schedule_id: Option<String>,
    #[serde(deserialize_with = "present")]
    pub occurrence_key: Option<String>,
    /// What the agent is asked, at most [`MAX_TASK_INSTRUCTION_BYTES`]. Dropped (`null`) when
    /// the task finishes: full instructions are not kept long (design §2.2).
    #[serde(deserialize_with = "present")]
    pub instruction: Option<String>,
    /// SHA-256 of the instruction; kept after the instruction is dropped.
    #[serde(with = "hex_bytes")]
    pub instruction_sha256: [u8; 32],
    /// The run's limit (at least 1) and the result size limit, as submitted.
    pub max_runtime_ms: u64,
    pub max_result_bytes: u64,
    /// An rw delegation that takes over its parent's project lock.
    pub handoff: bool,
    /// `bridge_rooms::tasks::action_digest` as computed when the task was submitted.
    #[serde(with = "hex_bytes")]
    pub action_digest: [u8; 32],
    /// When the tree's root was created (the tree's wall budget), unix ms.
    pub tree_started_ms: i64,
    /// The result text, at most [`MAX_TASK_RESULT_BYTES`].
    #[serde(deserialize_with = "present")]
    pub result: Option<String>,
    /// The code of the last transition's reason (`bridge_rooms::tasks::Reason`).
    #[serde(deserialize_with = "present")]
    pub reason: Option<String>,
    /// Device id, `pc`, the delegating agent or `scheduler`.
    pub requested_by: String,
    pub created_at_ms: i64,
    /// When the task entered its current state (never earlier than the last change).
    pub updated_at_ms: i64,
    /// 1 when submitted, +1 for every transition.
    pub revision: u64,
}

impl TaskRecord {
    pub fn is_finished(&self) -> bool {
        is_finished(&self.state)
    }

    pub(crate) fn well_formed(&self) -> bool {
        let root = self.parent_task_id.is_none();
        let delegated = matches!(self.origin.as_str(), "delegation" | "review");
        // A root is depth 0, or 1 when a run delegated it from a lane without a task.
        let depth_ok = if root {
            self.depth == 0 || (self.depth == 1 && delegated)
        } else {
            self.depth >= 1
        };
        id_ok(&self.task_id)
            && id_ok(&self.root_task_id)
            && self.parent_task_id.as_deref().is_none_or(id_ok)
            && depth_ok
            && root == (self.root_task_id == self.task_id)
            && self.parent_task_id.as_deref() != Some(self.task_id.as_str())
            && self.depth <= MAX_TASK_DEPTH
            && TASK_ORIGINS.contains(&self.origin.as_str())
            && (self.origin == "schedule") == self.schedule_id.is_some()
            && delegated == self.from_agent.is_some()
            && self.from_agent.is_some() == self.from_project.is_some()
            && ref_ok(&self.origin_ref)
            && ref_ok(&self.idem_key)
            && self.from_agent.as_deref().is_none_or(name_ok)
            // The lane's project as its run's token names it (bounded text, may be empty).
            && self.from_project.as_deref().is_none_or(|p| {
                p.len() <= MAX_TASK_LABEL_BYTES && !p.chars().any(char::is_control)
            })
            && label_ok(&self.from_label)
            && name_ok(&self.to_agent)
            && label_ok(&self.to_handle)
            && label_ok(&self.to_name)
            && name_ok(&self.agent_profile_id)
            && project_name_ok(&self.project)
            && label_ok(&self.project_id)
            && label_ok(&self.project_file_id)
            && matches!(self.mode.as_str(), "ro" | "rw")
            && TASK_STATES.contains(&self.state.as_str())
            && self.schedule_id.is_some() == self.occurrence_key.is_some()
            && self.schedule_id.as_deref().is_none_or(id_ok)
            && self.occurrence_key.as_deref().is_none_or(occurrence_key_ok)
            && self.instruction.as_deref().is_none_or(|i| {
                !i.is_empty()
                    && i.len() <= MAX_TASK_INSTRUCTION_BYTES
                    && !i.contains('\0')
                    && sha256(i.as_bytes()) == self.instruction_sha256
            })
            && (self.instruction.is_none() || !self.is_finished())
            && self.max_runtime_ms >= 1
            && self.tree_started_ms >= 0
            && self
                .result
                .as_deref()
                .is_none_or(|r| r.len() <= MAX_TASK_RESULT_BYTES && !r.contains('\0'))
            && self.reason.as_deref().is_none_or(code_ok)
            && name_ok(&self.requested_by)
            && self.created_at_ms >= 0
            && self.updated_at_ms >= self.created_at_ms
            && self.revision >= 1
    }
}

/// One attempt to run a task (design §2.2, §6): several per task are possible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RunRecord {
    pub run_id: String,
    pub task_id: String,
    /// The lane room it ran in, and the lane process generation.
    #[serde(deserialize_with = "present")]
    pub lane_room_id: Option<String>,
    pub generation: u64,
    /// The instruction was written to the CLI (restart recovery: such a run is never repeated
    /// on its own, design §6).
    pub input_written: bool,
    /// The write timed out or the Bridge cannot tell whether it happened
    /// (`deliveryState = unknown`). Counted as written: set only together with `inputWritten`.
    pub delivery_unknown: bool,
    pub started_at_ms: i64,
    /// Both or none: set by [`History::end_run`].
    #[serde(deserialize_with = "present")]
    pub ended_at_ms: Option<i64>,
    #[serde(deserialize_with = "present")]
    pub outcome: Option<String>,
}

impl RunRecord {
    pub fn is_ended(&self) -> bool {
        self.ended_at_ms.is_some()
    }

    fn well_formed(&self) -> bool {
        id_ok(&self.run_id)
            && id_ok(&self.task_id)
            && self.lane_room_id.as_deref().is_none_or(id_ok)
            && (!self.delivery_unknown || self.input_written)
            && self.started_at_ms >= 0
            && self.ended_at_ms.is_some() == self.outcome.is_some()
            && self.ended_at_ms.is_none_or(|e| e >= self.started_at_ms)
            && self.outcome.as_deref().is_none_or(code_ok)
    }
}

/// A schedule occurrence claimed in `history.db` (the fire fence, step 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OccurrenceClaim {
    pub schedule_id: String,
    pub occurrence_key: String,
    pub claimed_at_ms: i64,
    /// The task submitted with the claim, if any.
    #[serde(deserialize_with = "present")]
    pub task_id: Option<String>,
}

impl OccurrenceClaim {
    fn well_formed(&self) -> bool {
        id_ok(&self.schedule_id)
            && occurrence_key_ok(&self.occurrence_key)
            && self.claimed_at_ms >= 0
            && self.task_id.as_deref().is_none_or(id_ok)
    }
}

/// What [`History::claim_occurrence`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OccurrenceOutcome {
    /// Claimed now (with its task, if one was given): go on and enqueue.
    Fresh,
    /// Claimed before: **do not fire**. Nothing was written.
    Duplicate(OccurrenceClaim),
}

/// What [`History::submit_task`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitOutcome {
    Created(TaskRecord),
    /// A task with the same `originRef` and `idemKey` exists: it is returned, nothing written.
    Existing(TaskRecord),
}

/// A state change of a task ([`History::transition_task`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTransition {
    pub to_state: String,
    /// Replaces the stored result when `Some`.
    pub result: Option<String>,
    /// The reason code of this change.
    pub reason: Option<String>,
    /// When (unix ms); the stored time never goes back (the later of the two is kept).
    pub at_ms: i64,
}

/// What [`History::transition_task`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum TransitionOutcome {
    /// Changed: the new record.
    Done(TaskRecord),
    /// The task is not in the state the caller expected (someone else changed it first).
    /// Nothing was written. `actual_state` is where it is now.
    Conflict { actual_state: String, revision: u64 },
}

/// An event to send after the commit that made it (design §2.2: committed with the state
/// change, sent after it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOutbox {
    /// The group room it goes to; empty: none (it is acknowledged without being sent).
    pub room_id: String,
    /// A code (`task.state`, `group.event`, ...).
    pub kind: String,
    /// A JSON value, at most [`MAX_OUTBOX_PAYLOAD_BYTES`].
    pub payload_json: String,
    pub created_at_ms: i64,
}

impl NewOutbox {
    fn well_formed(&self) -> bool {
        room_ok(&self.room_id)
            && code_ok(&self.kind)
            && self.payload_json.len() <= MAX_OUTBOX_PAYLOAD_BYTES
            && serde_json::from_str::<serde_json::Value>(&self.payload_json).is_ok()
            && self.created_at_ms >= 0
    }
}

/// One stored outbox entry. `id` grows and is never reused while the file lives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OutboxEntry {
    pub id: u64,
    pub room_id: String,
    pub kind: String,
    pub payload_json: String,
    pub created_at_ms: i64,
    #[serde(deserialize_with = "present")]
    pub acked_at_ms: Option<i64>,
}

/// What [`History::purge_tasks`] deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgedTasks {
    pub tasks: usize,
    pub deps: usize,
    pub runs: usize,
    pub occurrences: usize,
    pub outbox: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DepRecord {
    task_id: String,
    depends_on: String,
    kind: String,
    created_at_ms: i64,
}

// ------------------------------------------------------------------ rows

enum TxError {
    Refused(&'static str),
    Corrupt(String),
    Db(DbError),
}

impl From<rusqlite::Error> for TxError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(DbError::from(e))
    }
}

fn damaged(what: &str) -> TxError {
    TxError::Corrupt(format!("{what} does not match its sealed record"))
}

/// Whether a write commits or leaves the file as it is (a conflict, a duplicate).
enum Step<T> {
    Commit(T),
    Keep(T),
}

fn seal_record<T: Serialize>(
    sealer: &Sealer,
    table: &str,
    row: &str,
    v: &T,
) -> Result<Vec<u8>, TxError> {
    let plain = Zeroizing::new(
        serde_json::to_vec(v).map_err(|_| TxError::Db(DbError::Encode("a record encodes")))?,
    );
    sealer
        .seal(SEAL_SCHEMA, table, row, &plain)
        .map_err(|_| TxError::Db(DbError::Encode("sealing failed")))
}

fn open_record<T: DeserializeOwned>(
    sealer: &Sealer,
    table: &str,
    row: &str,
    sealed: &[u8],
) -> Result<T, TxError> {
    let plain = sealer
        .open(SEAL_SCHEMA, table, row, sealed)
        .map_err(|_| TxError::Corrupt(format!("a {table} row fails its seal")))?;
    serde_json::from_slice(&plain)
        .map_err(|_| TxError::Corrupt(format!("a {table} row is malformed")))
}

fn to_ms(v: u64) -> Result<i64, TxError> {
    i64::try_from(v).map_err(|_| TxError::Refused("a number is out of range"))
}

const TASK_COLS: &str =
    "task_id, root_task_id, origin_ref, idem_key, state, finished, updated_at, body";

struct TaskRow {
    id: String,
    root: String,
    origin: String,
    idem: String,
    state: String,
    finished: i64,
    updated: i64,
    body: Vec<u8>,
}

fn task_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TaskRow> {
    Ok(TaskRow {
        id: r.get(0)?,
        root: r.get(1)?,
        origin: r.get(2)?,
        idem: r.get(3)?,
        state: r.get(4)?,
        finished: r.get(5)?,
        updated: r.get(6)?,
        body: r.get(7)?,
    })
}

fn check_task(sealer: &Sealer, row: TaskRow) -> Result<TaskRecord, TxError> {
    let t: TaskRecord = open_record(sealer, TASK_TABLE, &row.id, &row.body)?;
    let same = t.task_id == row.id
        && t.root_task_id == row.root
        && t.origin_ref == row.origin
        && t.idem_key == row.idem
        && t.state == row.state
        && row.finished == i64::from(t.is_finished())
        && row.updated == t.updated_at_ms;
    if !same || !t.well_formed() {
        return Err(damaged("a task row"));
    }
    Ok(t)
}

fn read_task(conn: &Connection, sealer: &Sealer, id: &str) -> Result<Option<TaskRecord>, TxError> {
    conn.query_row(
        &format!("SELECT {TASK_COLS} FROM task WHERE task_id = ?1"),
        params![id],
        task_row,
    )
    .optional()?
    .map(|row| check_task(sealer, row))
    .transpose()
}

fn read_tasks(
    conn: &Connection,
    sealer: &Sealer,
    filter: &str,
    arg: &dyn rusqlite::ToSql,
    limit: usize,
) -> Result<Vec<TaskRecord>, TxError> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut q = conn.prepare(&format!(
        "SELECT {TASK_COLS} FROM task WHERE {filter} LIMIT ?2"
    ))?;
    let rows = q
        .query_map(params![arg, limit], task_row)?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter().map(|r| check_task(sealer, r)).collect()
}

fn write_task(
    conn: &Connection,
    sealer: &Sealer,
    t: &TaskRecord,
    insert: bool,
) -> Result<(), TxError> {
    let body = seal_record(sealer, TASK_TABLE, &t.task_id, t)?;
    let finished = i64::from(t.is_finished());
    if insert {
        conn.execute(
            "INSERT INTO task (task_id, root_task_id, origin_ref, idem_key, state, finished, \
             updated_at, body) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                t.task_id,
                t.root_task_id,
                t.origin_ref,
                t.idem_key,
                t.state,
                finished,
                t.updated_at_ms,
                body
            ],
        )?;
    } else {
        let n = conn.execute(
            "UPDATE task SET state = ?2, finished = ?3, updated_at = ?4, body = ?5 \
             WHERE task_id = ?1",
            params![t.task_id, t.state, finished, t.updated_at_ms, body],
        )?;
        if n != 1 {
            return Err(TxError::Db(DbError::Encode("a task row was not updated")));
        }
    }
    Ok(())
}

fn read_run(conn: &Connection, sealer: &Sealer, id: &str) -> Result<Option<RunRecord>, TxError> {
    let row: Option<(String, i64, Vec<u8>)> = conn
        .query_row(
            "SELECT task_id, ended, body FROM run WHERE run_id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((task, ended, body)) = row else {
        return Ok(None);
    };
    let r: RunRecord = open_record(sealer, RUN_TABLE, id, &body)?;
    if r.run_id != id || r.task_id != task || ended != i64::from(r.is_ended()) || !r.well_formed() {
        return Err(damaged("a run row"));
    }
    Ok(Some(r))
}

fn write_run(
    conn: &Connection,
    sealer: &Sealer,
    r: &RunRecord,
    insert: bool,
) -> Result<(), TxError> {
    let body = seal_record(sealer, RUN_TABLE, &r.run_id, r)?;
    let ended = i64::from(r.is_ended());
    if insert {
        conn.execute(
            "INSERT INTO run (run_id, task_id, ended, body) VALUES (?1, ?2, ?3, ?4)",
            params![r.run_id, r.task_id, ended, body],
        )?;
    } else {
        conn.execute(
            "UPDATE run SET ended = ?2, body = ?3 WHERE run_id = ?1",
            params![r.run_id, ended, body],
        )?;
    }
    Ok(())
}

/// The tasks `id` depends on (its outgoing edges), checked against their seals.
fn deps_of(conn: &Connection, sealer: &Sealer, id: &str) -> Result<Vec<String>, TxError> {
    let mut q = conn.prepare("SELECT depends_on, body FROM task_dep WHERE task_id = ?1")?;
    let rows: Vec<(String, Vec<u8>)> = q
        .query_map(params![id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut out = Vec::with_capacity(rows.len());
    for (on, body) in rows {
        let d: DepRecord = open_record(sealer, DEP_TABLE, &pair_row(id, &on), &body)?;
        if d.task_id != id || d.depends_on != on {
            return Err(damaged("a dependency row"));
        }
        out.push(on);
    }
    Ok(out)
}

fn write_dep(conn: &Connection, sealer: &Sealer, d: &DepRecord) -> Result<(), TxError> {
    let body = seal_record(sealer, DEP_TABLE, &pair_row(&d.task_id, &d.depends_on), d)?;
    conn.execute(
        "INSERT INTO task_dep (task_id, depends_on, body) VALUES (?1, ?2, ?3)",
        params![d.task_id, d.depends_on, body],
    )?;
    Ok(())
}

fn read_occurrence(
    conn: &Connection,
    sealer: &Sealer,
    schedule: &str,
    key: &str,
) -> Result<Option<OccurrenceClaim>, TxError> {
    let row: Option<(i64, Vec<u8>)> = conn
        .query_row(
            "SELECT claimed_at, body FROM occurrence WHERE schedule_id = ?1 \
             AND occurrence_key = ?2",
            params![schedule, key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((at, body)) = row else {
        return Ok(None);
    };
    let c: OccurrenceClaim =
        open_record(sealer, OCCURRENCE_TABLE, &pair_row(schedule, key), &body)?;
    if c.schedule_id != schedule || c.occurrence_key != key || c.claimed_at_ms != at {
        return Err(damaged("an occurrence row"));
    }
    Ok(Some(c))
}

fn check_outbox(sealer: &Sealer, id: i64, acked: i64, body: &[u8]) -> Result<OutboxEntry, TxError> {
    let e: OutboxEntry = open_record(sealer, OUTBOX_TABLE, &id.to_string(), body)?;
    if i64::try_from(e.id).ok() != Some(id)
        || acked != i64::from(e.acked_at_ms.is_some())
        || !room_ok(&e.room_id)
    {
        return Err(damaged("an outbox row"));
    }
    Ok(e)
}

fn write_outbox(
    conn: &Connection,
    sealer: &Sealer,
    e: &OutboxEntry,
    insert: bool,
) -> Result<(), TxError> {
    let id = to_ms(e.id)?;
    let body = seal_record(sealer, OUTBOX_TABLE, &id.to_string(), e)?;
    let acked = i64::from(e.acked_at_ms.is_some());
    if insert {
        conn.execute(
            "INSERT INTO outbox (id, acked, body) VALUES (?1, ?2, ?3)",
            params![id, acked, body],
        )?;
    } else {
        conn.execute(
            "UPDATE outbox SET acked = ?2, body = ?3 WHERE id = ?1",
            params![id, acked, body],
        )?;
    }
    Ok(())
}

/// Append `items` to the outbox; returns their ids. The ids follow the largest one in the file
/// (purges always keep the largest row, so an id is never given twice).
fn append_outbox(
    conn: &Connection,
    sealer: &Sealer,
    items: &[NewOutbox],
) -> Result<Vec<u64>, TxError> {
    let max: i64 = conn.query_row("SELECT COALESCE(MAX(id), 0) FROM outbox", [], |r| r.get(0))?;
    let mut next = u64::try_from(max).map_err(|_| damaged("an outbox row"))?;
    let mut ids = Vec::with_capacity(items.len());
    for item in items {
        next = next
            .checked_add(1)
            .ok_or(TxError::Refused("the outbox ids are exhausted"))?;
        let e = OutboxEntry {
            id: next,
            room_id: item.room_id.clone(),
            kind: item.kind.clone(),
            payload_json: item.payload_json.clone(),
            created_at_ms: item.created_at_ms,
            acked_at_ms: None,
        };
        write_outbox(conn, sealer, &e, true)?;
        ids.push(next);
    }
    Ok(ids)
}

// ------------------------------------------------------------------ the operations

/// Submit `t` (in the transaction of the caller). `Some(existing)` when a task with its
/// `originRef` and `idemKey` exists; nothing is written then.
fn submit_in(
    conn: &Connection,
    sealer: &Sealer,
    t: &TaskRecord,
) -> Result<Option<TaskRecord>, TxError> {
    if !t.well_formed() {
        return Err(TxError::Refused("a task record is malformed"));
    }
    if !SUBMIT_STATES.contains(&t.state.as_str())
        || t.revision != 1
        || t.updated_at_ms != t.created_at_ms
    {
        return Err(TxError::Refused(
            "a new task is a draft, pending approval or queued, at revision 1",
        ));
    }
    let same: Option<String> = conn
        .query_row(
            "SELECT task_id FROM task WHERE origin_ref = ?1 AND idem_key = ?2",
            params![t.origin_ref, t.idem_key],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(id) = same {
        let existing = read_task(conn, sealer, &id)?.ok_or_else(|| damaged("a task row"))?;
        return Ok(Some(existing));
    }
    if read_task(conn, sealer, &t.task_id)?.is_some() {
        return Err(TxError::Refused("the task id is already in use"));
    }
    if let Some(parent_id) = &t.parent_task_id {
        let parent =
            read_task(conn, sealer, parent_id)?.ok_or(TxError::Refused("no such parent task"))?;
        if parent.is_finished() {
            return Err(TxError::Refused("the parent task is finished"));
        }
        if parent.root_task_id != t.root_task_id {
            return Err(TxError::Refused("the task is not in its parent's tree"));
        }
        if parent.depth.checked_add(1) != Some(t.depth) {
            return Err(TxError::Refused(
                "the task depth does not follow its parent",
            ));
        }
        let in_tree: i64 = conn.query_row(
            "SELECT COUNT(*) FROM task WHERE root_task_id = ?1",
            params![t.root_task_id],
            |r| r.get(0),
        )?;
        if usize::try_from(in_tree).unwrap_or(usize::MAX) >= MAX_TREE_TASKS {
            return Err(TxError::Refused("the task tree is full"));
        }
    }
    write_task(conn, sealer, t, true)?;
    // The parent waits for its child.
    if let Some(parent_id) = &t.parent_task_id {
        write_dep(
            conn,
            sealer,
            &DepRecord {
                task_id: parent_id.clone(),
                depends_on: t.task_id.clone(),
                kind: "child".into(),
                created_at_ms: t.created_at_ms,
            },
        )?;
    }
    Ok(None)
}

/// Apply `change` to task `id` if it is in `expected` (in the transaction of the caller).
fn transition_in(
    conn: &Connection,
    sealer: &Sealer,
    id: &str,
    expected: &str,
    change: &TaskTransition,
) -> Result<TransitionOutcome, TxError> {
    let current = read_task(conn, sealer, id)?.ok_or(TxError::Refused("no such task"))?;
    if current.state != expected {
        return Ok(TransitionOutcome::Conflict {
            actual_state: current.state,
            revision: current.revision,
        });
    }
    if current.is_finished() {
        return Err(TxError::Refused("a finished task never changes"));
    }
    if !TASK_STATES.contains(&change.to_state.as_str()) {
        return Err(TxError::Refused("unknown task state"));
    }
    if !edge_ok(&current.state, &change.to_state) {
        return Err(TxError::Refused("the task cannot change that way"));
    }
    let mut next = current.clone();
    next.state = change.to_state.clone();
    if let Some(r) = &change.result {
        next.result = Some(r.clone());
    }
    next.reason = change.reason.clone();
    next.updated_at_ms = current.updated_at_ms.max(change.at_ms);
    next.revision = current
        .revision
        .checked_add(1)
        .ok_or(TxError::Refused("the task revision is exhausted"))?;
    if next.is_finished() {
        next.instruction = None;
    }
    if !next.well_formed() {
        return Err(TxError::Refused("a task record is malformed"));
    }
    write_task(conn, sealer, &next, false)?;
    Ok(TransitionOutcome::Done(next))
}

impl Db {
    /// One write transaction of the task tables. See the module docs for the failure rules.
    fn task_write<T>(
        &mut self,
        f: impl FnOnce(&Transaction<'_>, &Sealer) -> Result<Step<T>, TxError>,
    ) -> Result<T, HistoryError> {
        if let Some(why) = &self.stopped {
            return Err(HistoryError::Stopped(why.clone()));
        }
        let fault = self.fault.clone();
        let sealer = &self.sealer;
        let conn = &mut self.conn;
        let outcome = (move || -> Result<Result<T, HistoryError>, WriteFailure> {
            let before = |e: DbError| WriteFailure::Before(e.to_string());
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| before(e.into()))?;
            match f(&tx, sealer) {
                Ok(Step::Commit(v)) => {
                    commit(tx, &fault)?;
                    fault
                        .at(HistoryFault::AfterCommit)
                        .map_err(|e| WriteFailure::After(e.to_string()))?;
                    Ok(Ok(v))
                }
                // Dropping the transaction rolls it back: nothing was written.
                Ok(Step::Keep(v)) => Ok(Ok(v)),
                Err(TxError::Refused(r)) => Ok(Err(HistoryError::Refused(r))),
                Err(TxError::Corrupt(c)) => Ok(Err(HistoryError::Corrupt(c))),
                Err(TxError::Db(e)) => Err(before(e)),
            }
        })();
        match outcome {
            Ok(result) => result,
            Err(WriteFailure::Before(why)) => Err(self.settle(why)),
            Err(WriteFailure::Commit(why) | WriteFailure::After(why)) => Err(self.stop(why)),
        }
    }

    fn task_read<T>(
        &self,
        f: impl FnOnce(&Connection, &Sealer) -> Result<T, TxError>,
    ) -> Result<T, HistoryError> {
        f(&self.conn, &self.sealer).map_err(|e| match e {
            TxError::Refused(r) => HistoryError::Refused(r),
            TxError::Corrupt(c) => HistoryError::Corrupt(c),
            TxError::Db(e) => HistoryError::Read(e.to_string()),
        })
    }

    fn submit_task(
        &mut self,
        t: TaskRecord,
        outbox: &[NewOutbox],
    ) -> Result<(SubmitOutcome, Vec<u64>), HistoryError> {
        if outbox.iter().any(|o| !o.well_formed()) {
            return Err(HistoryError::Refused("an outbox entry is malformed"));
        }
        self.task_write(|tx, sealer| {
            Ok(match submit_in(tx, sealer, &t)? {
                Some(existing) => Step::Keep((SubmitOutcome::Existing(existing), Vec::new())),
                None => {
                    let ids = append_outbox(tx, sealer, outbox)?;
                    Step::Commit((SubmitOutcome::Created(t), ids))
                }
            })
        })
    }

    fn transition_task(
        &mut self,
        id: &str,
        expected: &str,
        change: &TaskTransition,
        outbox: &[NewOutbox],
    ) -> Result<(TransitionOutcome, Vec<u64>), HistoryError> {
        if outbox.iter().any(|o| !o.well_formed()) {
            return Err(HistoryError::Refused("an outbox entry is malformed"));
        }
        self.task_write(|tx, sealer| {
            Ok(match transition_in(tx, sealer, id, expected, change)? {
                c @ TransitionOutcome::Conflict { .. } => Step::Keep((c, Vec::new())),
                done => {
                    let ids = append_outbox(tx, sealer, outbox)?;
                    Step::Commit((done, ids))
                }
            })
        })
    }

    fn insert_dep(
        &mut self,
        task_id: &str,
        depends_on: &str,
        kind: &str,
        at_ms: i64,
    ) -> Result<bool, HistoryError> {
        if !DEP_KINDS.contains(&kind) || at_ms < 0 {
            return Err(HistoryError::Refused("a dependency is malformed"));
        }
        if task_id == depends_on {
            return Err(HistoryError::Refused("a task can't depend on itself"));
        }
        self.task_write(|tx, sealer| {
            for id in [task_id, depends_on] {
                read_task(tx, sealer, id)?.ok_or(TxError::Refused("no such task"))?;
            }
            if deps_of(tx, sealer, task_id)?
                .iter()
                .any(|d| d == depends_on)
            {
                return Ok(Step::Keep(false));
            }
            // Depth-first from `depends_on` along the edges: reaching `task_id` would close a
            // cycle. More than `MAX_DEP_WALK` tasks: refused, never guessed.
            let mut seen = BTreeSet::from([depends_on.to_string()]);
            let mut stack = vec![depends_on.to_string()];
            while let Some(at) = stack.pop() {
                for next in deps_of(tx, sealer, &at)? {
                    if next == task_id {
                        return Err(TxError::Refused("the dependency would make a cycle"));
                    }
                    if seen.insert(next.clone()) {
                        if seen.len() > MAX_DEP_WALK {
                            return Err(TxError::Refused("the dependency graph is too large"));
                        }
                        stack.push(next);
                    }
                }
            }
            write_dep(
                tx,
                sealer,
                &DepRecord {
                    task_id: task_id.to_string(),
                    depends_on: depends_on.to_string(),
                    kind: kind.to_string(),
                    created_at_ms: at_ms,
                },
            )?;
            Ok(Step::Commit(true))
        })
    }

    fn start_run(&mut self, r: RunRecord) -> Result<(), HistoryError> {
        if !r.well_formed() || r.is_ended() {
            return Err(HistoryError::Refused("a run record is malformed"));
        }
        self.task_write(|tx, sealer| {
            let task =
                read_task(tx, sealer, &r.task_id)?.ok_or(TxError::Refused("no such task"))?;
            if task.is_finished() {
                return Err(TxError::Refused("a finished task never changes"));
            }
            if read_run(tx, sealer, &r.run_id)?.is_some() {
                return Err(TxError::Refused("the run id is already in use"));
            }
            write_run(tx, sealer, &r, true)?;
            Ok(Step::Commit(()))
        })
    }

    fn mark_run_input_written(&mut self, run_id: &str) -> Result<bool, HistoryError> {
        self.task_write(|tx, sealer| {
            let mut r = read_run(tx, sealer, run_id)?.ok_or(TxError::Refused("no such run"))?;
            if r.is_ended() {
                return Err(TxError::Refused("the run has ended"));
            }
            if r.input_written {
                return Ok(Step::Keep(false));
            }
            r.input_written = true;
            write_run(tx, sealer, &r, false)?;
            Ok(Step::Commit(true))
        })
    }

    fn mark_run_delivery_unknown(&mut self, run_id: &str) -> Result<bool, HistoryError> {
        self.task_write(|tx, sealer| {
            let mut r = read_run(tx, sealer, run_id)?.ok_or(TxError::Refused("no such run"))?;
            if r.is_ended() {
                return Err(TxError::Refused("the run has ended"));
            }
            // Known written, or already unknown: nothing to add.
            if r.input_written {
                return Ok(Step::Keep(false));
            }
            r.input_written = true;
            r.delivery_unknown = true;
            write_run(tx, sealer, &r, false)?;
            Ok(Step::Commit(true))
        })
    }

    fn end_run(&mut self, run_id: &str, at_ms: i64, outcome: &str) -> Result<bool, HistoryError> {
        if !code_ok(outcome) {
            return Err(HistoryError::Refused("a run outcome is malformed"));
        }
        self.task_write(|tx, sealer| {
            let mut r = read_run(tx, sealer, run_id)?.ok_or(TxError::Refused("no such run"))?;
            if r.is_ended() {
                return Ok(Step::Keep(false));
            }
            r.ended_at_ms = Some(at_ms.max(r.started_at_ms));
            r.outcome = Some(outcome.to_string());
            write_run(tx, sealer, &r, false)?;
            Ok(Step::Commit(true))
        })
    }

    fn claim_occurrence(
        &mut self,
        claim: OccurrenceClaim,
        task: Option<TaskRecord>,
    ) -> Result<OccurrenceOutcome, HistoryError> {
        if !claim.well_formed()
            || claim.task_id.as_ref() != task.as_ref().map(|t| &t.task_id)
            || task.as_ref().is_some_and(|t| {
                t.schedule_id.as_deref() != Some(claim.schedule_id.as_str())
                    || t.occurrence_key.as_deref() != Some(claim.occurrence_key.as_str())
            })
        {
            return Err(HistoryError::Refused("an occurrence claim is malformed"));
        }
        self.task_write(|tx, sealer| {
            if let Some(found) =
                read_occurrence(tx, sealer, &claim.schedule_id, &claim.occurrence_key)?
            {
                return Ok(Step::Keep(OccurrenceOutcome::Duplicate(found)));
            }
            if let Some(t) = &task {
                // An existing task of the same origin is the same task: fine.
                submit_in(tx, sealer, t)?;
            }
            let row = pair_row(&claim.schedule_id, &claim.occurrence_key);
            let body = seal_record(sealer, OCCURRENCE_TABLE, &row, &claim)?;
            tx.execute(
                "INSERT INTO occurrence (schedule_id, occurrence_key, claimed_at, body) \
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    claim.schedule_id,
                    claim.occurrence_key,
                    claim.claimed_at_ms,
                    body
                ],
            )?;
            Ok(Step::Commit(OccurrenceOutcome::Fresh))
        })
    }

    fn ack_outbox(&mut self, id: u64, at_ms: i64) -> Result<bool, HistoryError> {
        self.task_write(|tx, sealer| {
            let key = to_ms(id)?;
            let row: Option<(i64, Vec<u8>)> = tx
                .query_row(
                    "SELECT acked, body FROM outbox WHERE id = ?1",
                    params![key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let (acked, body) = row.ok_or(TxError::Refused("no such outbox entry"))?;
            let mut e = check_outbox(sealer, key, acked, &body)?;
            if e.acked_at_ms.is_some() {
                return Ok(Step::Keep(false));
            }
            e.acked_at_ms = Some(at_ms.max(e.created_at_ms));
            write_outbox(tx, sealer, &e, false)?;
            Ok(Step::Commit(true))
        })
    }

    fn purge_tasks(&mut self, now_ms: i64) -> Result<PurgedTasks, HistoryError> {
        let cutoff = now_ms.saturating_sub(TASK_KEEP_MS);
        self.task_write(|tx, sealer| {
            // Only finished tasks of trees with nothing unfinished: a tree that still runs keeps
            // all of it. Oldest first.
            let mut q = tx.prepare(
                "SELECT task_id, updated_at FROM task t WHERE finished = 1 AND NOT EXISTS \
                 (SELECT 1 FROM task u WHERE u.root_task_id = t.root_task_id AND u.finished = 0) \
                 ORDER BY updated_at, task_id",
            )?;
            let candidates: Vec<(String, i64)> = q
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?;
            drop(q);
            let finished: i64 =
                tx.query_row("SELECT COUNT(*) FROM task WHERE finished = 1", [], |r| {
                    r.get(0)
                })?;
            let over = usize::try_from(finished)
                .unwrap_or(0)
                .saturating_sub(MAX_FINISHED_TASKS);
            let mut out = PurgedTasks::default();
            for (i, (id, updated)) in candidates.iter().enumerate() {
                if *updated >= cutoff && i >= over {
                    continue;
                }
                // Checked against its seal before it goes: a row that only says "finished" is
                // never deleted.
                let t = read_task(tx, sealer, id)?.ok_or_else(|| damaged("a task row"))?;
                if !t.is_finished() {
                    return Err(damaged("a task row"));
                }
                out.deps += tx.execute(
                    "DELETE FROM task_dep WHERE task_id = ?1 OR depends_on = ?1",
                    params![id],
                )?;
                out.runs += tx.execute("DELETE FROM run WHERE task_id = ?1", params![id])?;
                out.tasks += tx.execute("DELETE FROM task WHERE task_id = ?1", params![id])?;
            }
            out.occurrences += tx.execute(
                "DELETE FROM occurrence WHERE claimed_at < ?1",
                params![cutoff],
            )?;
            // Acked entries go, but the largest row stays: the next id follows it.
            out.outbox += tx.execute(
                "DELETE FROM outbox WHERE acked = 1 AND id < (SELECT MAX(id) FROM outbox)",
                [],
            )?;
            Ok(if out == PurgedTasks::default() {
                Step::Keep(out)
            } else {
                Step::Commit(out)
            })
        })
    }
}

impl History {
    /// Submit a new task (`draft`, `pending_approval` or `queued`, revision 1). A child
    /// (`parentTaskId`) must name an unfinished task of the same tree one level up, the tree
    /// holds at most [`MAX_TREE_TASKS`]; the parent's `child` dependency on it is written in the
    /// same commit. The same `originRef` and `idemKey` again returns the stored task
    /// ([`SubmitOutcome::Existing`]) and writes nothing.
    pub async fn submit_task(&self, task: TaskRecord) -> Result<SubmitOutcome, HistoryError> {
        Ok(self.submit_task_with_outbox(task, Vec::new()).await?.0)
    }

    /// [`Self::submit_task`] and the `outbox` entries (its `task.state`) in **one** commit: both
    /// or neither. Returns the entries' ids; none for [`SubmitOutcome::Existing`] (nothing is
    /// written then). Send them only after this returned, then [`Self::ack_outbox`] each.
    pub async fn submit_task_with_outbox(
        &self,
        task: TaskRecord,
        outbox: Vec<NewOutbox>,
    ) -> Result<(SubmitOutcome, Vec<u64>), HistoryError> {
        self.run(move |db| db.submit_task(task, &outbox)).await
    }

    /// The task of `(origin_ref, idem_key)`, if any (the `UNIQUE` pair), checked against its
    /// seal.
    pub async fn find_task(
        &self,
        origin_ref: &str,
        idem_key: &str,
    ) -> Result<Option<TaskRecord>, HistoryError> {
        let (origin, key) = (origin_ref.to_string(), idem_key.to_string());
        self.run(move |db| {
            db.task_read(|c, s| {
                let id: Option<String> = c
                    .query_row(
                        "SELECT task_id FROM task WHERE origin_ref = ?1 AND idem_key = ?2",
                        params![origin, key],
                        |r| r.get(0),
                    )
                    .optional()?;
                match id {
                    Some(id) => Ok(Some(
                        read_task(c, s, &id)?.ok_or_else(|| damaged("a task row"))?,
                    )),
                    None => Ok(None),
                }
            })
        })
        .await
    }

    /// **Every** unfinished task, least recently changed first (the orchestrator's restart
    /// recovery and its index). More than [`MAX_OPEN_TASKS`] is `Refused`, never a part: a
    /// recovery must not miss one.
    pub async fn open_tasks(&self) -> Result<Vec<TaskRecord>, HistoryError> {
        self.run(move |db| {
            db.task_read(|c, s| {
                let all = read_tasks(
                    c,
                    s,
                    "finished = ?1 ORDER BY updated_at, task_id",
                    &0_i64,
                    MAX_OPEN_TASKS + 1,
                )?;
                if all.len() > MAX_OPEN_TASKS {
                    return Err(TxError::Refused("too many unfinished tasks"));
                }
                Ok(all)
            })
        })
        .await
    }

    /// Change task `id` from `expected_state` (compare and set). [`TransitionOutcome::Conflict`]
    /// (nothing written) names the actual state. A finished task never changes (`Refused`), and
    /// only the edges of the state machine are taken. Entering a finished state drops the
    /// instruction.
    pub async fn transition_task(
        &self,
        id: &str,
        expected_state: &str,
        change: TaskTransition,
    ) -> Result<TransitionOutcome, HistoryError> {
        Ok(self
            .transition_task_with_outbox(id, expected_state, change, Vec::new())
            .await?
            .0)
    }

    /// [`Self::transition_task`] and the `outbox` entries in **one** commit: both or neither.
    /// Returns the entries' ids (none on a conflict). Send them only after this returned, then
    /// [`Self::ack_outbox`] each.
    pub async fn transition_task_with_outbox(
        &self,
        id: &str,
        expected_state: &str,
        change: TaskTransition,
        outbox: Vec<NewOutbox>,
    ) -> Result<(TransitionOutcome, Vec<u64>), HistoryError> {
        let (id, expected) = (id.to_string(), expected_state.to_string());
        self.run(move |db| db.transition_task(&id, &expected, &change, &outbox))
            .await
    }

    /// The task `id`, checked against its seal.
    pub async fn get_task(&self, id: &str) -> Result<Option<TaskRecord>, HistoryError> {
        let id = id.to_string();
        self.run(move |db| db.task_read(|c, s| read_task(c, s, &id)))
            .await
    }

    /// Every task of the tree of `root_task_id`, by id.
    pub async fn tasks_of_tree(&self, root_task_id: &str) -> Result<Vec<TaskRecord>, HistoryError> {
        let root = root_task_id.to_string();
        self.run(move |db| {
            db.task_read(|c, s| {
                read_tasks(
                    c,
                    s,
                    "root_task_id = ?1 ORDER BY task_id",
                    &root,
                    MAX_TASK_LIST,
                )
            })
        })
        .await
    }

    /// Up to `limit` (1 to [`MAX_TASK_LIST`]) unfinished tasks, least recently changed first:
    /// what restart recovery looks at (design §6).
    pub async fn unfinished_tasks(&self, limit: usize) -> Result<Vec<TaskRecord>, HistoryError> {
        if !(1..=MAX_TASK_LIST).contains(&limit) {
            return Err(HistoryError::Refused("task list limit out of range"));
        }
        self.run(move |db| {
            db.task_read(|c, s| {
                read_tasks(
                    c,
                    s,
                    "finished = ?1 ORDER BY updated_at, task_id",
                    &0_i64,
                    limit,
                )
            })
        })
        .await
    }

    /// Add the dependency `task_id` -> `depends_on` (`kind` one of [`DEP_KINDS`]). `Ok(false)`
    /// if it exists. Refused for a missing task, a self-edge, an edge that would close a cycle,
    /// or a graph beyond [`MAX_DEP_WALK`] tasks from `depends_on`.
    pub async fn insert_dep(
        &self,
        task_id: &str,
        depends_on: &str,
        kind: &str,
        at_ms: i64,
    ) -> Result<bool, HistoryError> {
        let (a, b, k) = (
            task_id.to_string(),
            depends_on.to_string(),
            kind.to_string(),
        );
        self.run(move |db| db.insert_dep(&a, &b, &k, at_ms)).await
    }

    /// Record a new run of an unfinished task (not ended, input not yet written unless said).
    pub async fn start_run(&self, run: RunRecord) -> Result<(), HistoryError> {
        self.run(move |db| db.start_run(run)).await
    }

    /// The run wrote its input to the CLI. `Ok(false)` if that was recorded already.
    pub async fn mark_run_input_written(&self, run_id: &str) -> Result<bool, HistoryError> {
        let id = run_id.to_string();
        self.run(move |db| db.mark_run_input_written(&id)).await
    }

    /// The Bridge cannot tell whether the run's input reached the CLI (`deliveryState =
    /// unknown`): recorded as written **and** unknown, so it is never written again. `Ok(false)`
    /// if the input was recorded as written (or unknown) already.
    pub async fn mark_run_delivery_unknown(&self, run_id: &str) -> Result<bool, HistoryError> {
        let id = run_id.to_string();
        self.run(move |db| db.mark_run_delivery_unknown(&id)).await
    }

    /// End a run with an outcome code. `Ok(false)`, nothing written, if it ended already.
    pub async fn end_run(
        &self,
        run_id: &str,
        at_ms: i64,
        outcome: &str,
    ) -> Result<bool, HistoryError> {
        let (id, outcome) = (run_id.to_string(), outcome.to_string());
        self.run(move |db| db.end_run(&id, at_ms, &outcome)).await
    }

    /// The runs of `task_id`, oldest first.
    pub async fn runs_of_task(&self, task_id: &str) -> Result<Vec<RunRecord>, HistoryError> {
        let task = task_id.to_string();
        self.run(move |db| {
            db.task_read(|c, s| {
                let mut q = c.prepare(
                    "SELECT run_id FROM run WHERE task_id = ?1 ORDER BY run_id LIMIT ?2",
                )?;
                let limit = i64::try_from(MAX_TASK_LIST).unwrap_or(i64::MAX);
                let ids: Vec<String> = q
                    .query_map(params![task, limit], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                let mut runs = Vec::with_capacity(ids.len());
                for id in ids {
                    runs.push(read_run(c, s, &id)?.ok_or_else(|| damaged("a run row"))?);
                }
                runs.sort_by_key(|r| (r.started_at_ms, r.run_id.clone()));
                Ok(runs)
            })
        })
        .await
    }

    /// **The fire fence, step 2** (design §11.3): claim `(scheduleId, occurrenceKey)` once,
    /// after the store's cursor moved (`StoreHandle::advance_schedule_cursor`, step 1). With
    /// `task`, the fired task is submitted in the same commit. [`OccurrenceOutcome::Duplicate`]
    /// (nothing written) means do not fire. A history put back to an older copy may answer
    /// `Fresh` for an occurrence fired before: the store's cursor, checked first, is what stops
    /// that fire.
    pub async fn claim_occurrence(
        &self,
        claim: OccurrenceClaim,
        task: Option<TaskRecord>,
    ) -> Result<OccurrenceOutcome, HistoryError> {
        self.run(move |db| db.claim_occurrence(claim, task)).await
    }

    /// Mark outbox entry `id` sent. `Ok(false)` if it was already. Refused for an unknown id.
    pub async fn ack_outbox(&self, id: u64, at_ms: i64) -> Result<bool, HistoryError> {
        self.run(move |db| db.ack_outbox(id, at_ms)).await
    }

    /// Up to `limit` (1 to [`MAX_OUTBOX_LIST`]) entries not yet acked, oldest first: what to
    /// send again after a restart.
    pub async fn list_unacked_outbox(
        &self,
        limit: usize,
    ) -> Result<Vec<OutboxEntry>, HistoryError> {
        if !(1..=MAX_OUTBOX_LIST).contains(&limit) {
            return Err(HistoryError::Refused("outbox list limit out of range"));
        }
        self.run(move |db| {
            db.task_read(|c, s| {
                let mut q = c.prepare(
                    "SELECT id, acked, body FROM outbox WHERE acked = 0 ORDER BY id LIMIT ?1",
                )?;
                let limit = i64::try_from(limit).unwrap_or(i64::MAX);
                let rows: Vec<(i64, i64, Vec<u8>)> = q
                    .query_map(params![limit], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<Result<_, _>>()?;
                rows.iter()
                    .map(|(id, acked, body)| check_outbox(s, *id, *acked, body))
                    .collect()
            })
        })
        .await
    }

    /// Retention (design §2.2): delete finished tasks older than [`TASK_KEEP_MS`] at `now_ms`,
    /// and the oldest finished ones beyond [`MAX_FINISHED_TASKS`], with their dependencies and
    /// runs; occurrences older than [`TASK_KEEP_MS`]; acked outbox entries (but the newest row).
    /// **Never an unfinished task**, nor any task of a tree that still has one. Nothing written
    /// when nothing goes.
    pub async fn purge_tasks(&self, now_ms: i64) -> Result<PurgedTasks, HistoryError> {
        self.run(move |db| db.purge_tasks(now_ms)).await
    }
}
