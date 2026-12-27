//! The task orchestrator of the AI talk group (P3d; design `docs/design/ai-talk-orchestration.md`,
//! PROTOCOL §13, SEC-DLG-01..09, T74-T86). **Off while the owner's switches are off** (their
//! default; the build gates are on since 2026-12-10): every entry checks
//! `bridge_rooms::features::effective(...)` first, so while they are off every
//! [`Orchestrator::submit`] answers `feature.disabled` and nothing is ever dispatched.
//!
//! # Parts
//! * [`Orchestrator::submit`] (`queue.rs`): the **only** entry for delegated, reviewed, scheduled
//!   and owner-started task work. Checks in this order (design §8): feature switches, the
//!   emergency lock, the caller principal, idempotency, the caller agent, the target agent, the
//!   project on both sides, the instruction, limits and cycles ([`bridge_rooms::tasks::
//!   check_delegation`]), then the approval policy; persists the task with its `task.state`
//!   outbox row in one transaction and returns at once.
//! * The dispatcher (`dispatch.rs`, [`Orchestrator::spawn_dispatcher`] / [`Orchestrator::tick`]):
//!   pending approvals ended by the emergency lock, lock waits (no time limit; a wait that would deadlock is refused at once), run watching (write
//!   watchdog, idle, `maxRuntime`, a prompt waiting for its owner), picking queued tasks within
//!   the limits, the project lock (fence), the re-check right before the write, the input write
//!   through a lane with a **system** principal, and the outbox flush.
//! * Delegation rules (`delegation.rs`): the delegation context from the task tree, handoff,
//!   cancel propagation.
//! * Approvals (`approvals.rs`): the approval policy, `delegation.approve` challenges through the
//!   existing approval engine (refused while its build gate is off: `feature.disabled`), the
//!   signed approval bound to the action digest.
//!
//! # Waiting for the owner (2026-12-14)
//! The owner may give a task, close the app and answer hours later. So nothing that waits for
//! the owner ends by time: a `pending_approval` task waits for its signature (only the emergency
//! lock or the owner's rejection ends it, and the digest is still checked when it is signed), an
//! `awaiting_approval` task waits for the answer to its prompt (or for the prompt to leave the
//! screen: back to `running`), and the time it waited does not count against its `maxRuntime`
//! (the deadline moves on by the wait, and the lane's system lease with it). Nothing of this
//! survives a Bridge restart (`recover.rs`).
//! * Restart recovery (`recover.rs`): nothing ever runs again by itself (SEC-PROC-07).
//! * [`principal`]: the `Principal` of lanes' leases and queue items; the [`Caller`] of submit.
//!
//! **Agent text is never an input here** (T66, SEC-DLG-07): no method takes text to route; a
//! lane's output is [`LaneSignal::Output`] without its text.
//!
//! # Concurrency
//! Task state lives in the store; every change is a compare-and-set there (the first commit
//! wins). The orchestrator's memory (`OrchState`: an index of open tasks, the runs, the rate
//! windows) sits behind one `std` mutex that is never held across an `.await`, never while a
//! lane, the store or the group is called, and never together with the [`locks::LockTable`].
//!
//! # Hooks
//! * P3e2 (MCP backend): `delegate_task` / `ask_agent` / `request_review` →
//!   [`Orchestrator::submit`] with [`Caller::Run`]`(`[`RunIdentity::from_binding`]`)`;
//!   `send_message{final:true, completionCode}` → [`Orchestrator::complete_by_run`] (the code is
//!   the dispatch's own, delivered only in the task's input text; T76); `get_task_status` /
//!   `get_task_result` → [`Orchestrator::task_for_run`]. Errors map with [`OrchError::code`].
//! * P4b (scheduler): one fire → [`Orchestrator::submit`] with [`Origin::Schedule`] and
//!   [`Caller::Scheduler`] (`idempotency_key` = the occurrence key), after its own store cursor
//!   CAS and `occurrence` claim. Schedule occurrences are not recovered here.
//! * Group wiring: [`LaneDriver`] ([`lanes::RoomsLaneDriver`] + a [`lanes::LaneStarter`] over
//!   `participant.start`), [`GroupSink`] over the sequencer, and lane events →
//!   [`Orchestrator::on_lane_signal`]; device commands `task.cancel` → [`Orchestrator::cancel`],
//!   `task.resume_held` → [`Orchestrator::resume_held`], `approval.sign` of a `delegation.approve`
//!   → [`Orchestrator::approve`].

pub mod approvals;
mod delegation;
mod dispatch;
pub mod lanes;
pub mod locks;
pub mod outbox;
pub mod principal;
pub mod queue;
mod recover;
pub mod store;
pub mod store_impl;

#[cfg(test)]
pub(crate) mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bridge_rooms::challenge::ChallengeKind;
use bridge_rooms::clock::Clock;
use bridge_rooms::features::{self, Feature, OwnerToggles};
use bridge_rooms::tasks::{
    self, Actor, DelegationError, Limits, LockError, Reason, TaskId, TaskState, TaskSubject,
    TransitionError,
};

pub use approvals::{ApprovalProof, HeldDecision, issue_error};
pub use delegation::Canceller;
pub use lanes::{Delivery, LaneDriver, LaneError, LaneRef, LaneSignal, TaskInput};
pub use outbox::{GroupSink, SinkError};
pub use principal::{Caller, Principal, RunIdentity, SystemReason};
pub use queue::{TaskHandle, TaskSpec};
pub use recover::RecoveryReport;
pub use store::{Origin, StoreError, TaskRecord, TaskStore};

use locks::{LockTable, RunGuard};
use store::{Cas, DeliveryMark};

/// A run whose input was handed to its lane and neither `sent` nor `failed` after this long is
/// `delivery_unknown` (the lane's own write limit is 5 s, `rooms::ai::WRITE_TIMEOUT`; the extra
/// 2 s cover the queue hand-over). Never written again.
pub const DELIVERY_WATCH_MS: u64 = 7_000;
/// A run whose lane's session log showed its turn end ([`LaneSignal::TurnEnd`], after output
/// that followed the input) is `output_ready` after this much quiet (trailing redraws).
pub const TURN_END_QUIET_MS: u64 = 10_000;
/// Output this long after a turn end is the CLI going on (a new turn, or more after a
/// `max_tokens` stop): the turn end no longer counts, and the generous quiet
/// ([`TASK_IDLE_MS`]) applies again until the log shows the next one. Output sooner is the
/// screen's own redraw after the turn (2026-12-14).
pub const TURN_END_REDRAW_MS: u64 = 2_000;
/// A task in `awaiting_approval` whose lane no longer shows any prompt this long after it was
/// detected runs again (`running{prompt_cleared}`, detail `prompt_gone`): a lost answer or stale
/// signal never leaves it waiting for ever (2026-12-14 review). While a prompt is shown it
/// waits, with or without a card, keeping its lock and lease; the owner answers it on its card
/// or by typed text / keys (accepted under the run's lease while a prompt is shown).
pub const PROMPT_GONE_GRACE_MS: u64 = 30_000;
/// No output at all (no log reply, no screen change) for this long after the run's input was
/// written, and no turn end from a session log: `output_ready` (quiet is not "done"; only the
/// run's own `final` or the owner marks `succeeded`). Generous since 2026-12-14 (was 120 s):
/// only lanes without a turn end signal (screen only, or a log whose turn end was missed)
/// depend on it, and a CLI still working redraws its screen (spinner, elapsed time) far more
/// often, so a long quiet build is not taken for the end of the turn.
pub const TASK_IDLE_MS: u64 = 10 * 60_000;
/// While a task waits for its owner's answer to a prompt, its lane's system lease is renewed
/// this often, each time until what is left of its `maxRuntime` from now **plus** this step
/// (so it never lapses between two renewals, and the room does not announce a new lease expiry
/// every tick).
pub const WAIT_LEASE_STEP_MS: u64 = 60_000;
/// The dispatcher looks at its work at least this often.
pub const TICK: Duration = Duration::from_millis(250);
/// Bytes the completion note adds to a task's input at most (`dispatch::task_text`). The
/// instruction plus this must fit one lane input (`bridge_pty::input::MAX_TEXT_BYTES`).
pub const COMPLETION_NOTE_MAX_BYTES: usize = 512;
/// A lane the dispatcher stopped (`maxRuntime`, cancel, `wait_timeout`, `write_unknown`,
/// `parent_ended`, `on_prompt_fail`) keeps its run's project lock, its lane slot and its system
/// lease until its process is seen gone (`session.ended`, or the room's phase left `active`), at
/// most this long. Past it the lane counts as **stuck**: the lock and the slot stay held (fail
/// closed; a CLI that may still write never runs without its lock) until the process does end or
/// the Bridge restarts. Covers the room's kill wait (`rooms::ai` `KILL_WAIT`, 5 s) with room to
/// spare.
pub const STOP_WAIT_MS: u64 = 10_000;

/// An agent as the orchestrator sees it (participants + their approved execution profiles).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentInfo {
    pub agent_id: String,
    pub handle: String,
    pub name: String,
    pub profile_id: String,
    /// The profile's current extended digest.
    pub profile_digest: [u8; 32],
    /// The digests the profile had before vendor auto-approvals since the owner last wrote it
    /// (SEC-PROF-11, `ExecProfileRecord::vendor_from`). Only a schedule follows across them
    /// (`sched`); a waiting task's approval still goes stale (SEC-DLG-06).
    pub vendor_from: Vec<[u8; 32]>,
    /// Invited, enabled, profile approved.
    pub active: bool,
    /// May ask other agents for work (delegation permission of the caller side).
    pub may_delegate: bool,
    /// May be given delegated work. (Every task may write its project: there is no read-only
    /// mode since 2026-12-10.)
    pub accepts_delegation: bool,
}

/// A project as resolved **now** (`bridge_os::chat_root::resolve_project` below the saved root).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectInfo {
    pub name: String,
    pub project_id: String,
    /// The folder's file id, as text.
    pub file_id: String,
    /// The root settings' revision (a root change makes every approval stale).
    pub root_revision: u64,
}

/// The live world around the orchestrator. Called without any orchestrator lock held.
pub trait OrchEnv: Send + Sync {
    /// The owner's runtime toggles (store `ai_features`).
    fn owner_toggles(&self) -> OwnerToggles;
    fn emergency_locked(&self) -> bool;
    /// The emergency lock read as **on** (`false` when it cannot be read). Only for what
    /// destroys waiting work (the purges of queued tasks, pending approvals and drafts); every
    /// refusal uses [`Self::emergency_locked`], which fails closed.
    fn emergency_lock_seen_on(&self) -> bool {
        self.emergency_locked()
    }
    /// The AI chat room whose folder is `project` (a lane's MCP scope is its room's folder
    /// name; `task.state` of a task in it goes there); `None`: no such room (deleted, or an
    /// unknown name).
    fn room_of_project(&self, project: &str) -> Option<String>;
    /// Positively no chat room for `project`: every stored room loaded and none has it as its
    /// folder. `false` when that is not known (a room that did not load may be it). Only for
    /// removing what belongs to that room.
    fn project_room_known_gone(&self, _project: &str) -> bool {
        false
    }
    fn agent(&self, agent_id: &str) -> Option<AgentInfo>;
    fn agent_by_handle(&self, handle: &str) -> Option<AgentInfo>;
    /// `None`: unknown, refused, or the root changed.
    fn project(&self, name: &str) -> Option<ProjectInfo>;
    /// Whether `agent_id` may work in `project` (the owner's project permissions).
    fn project_allowed(&self, agent_id: &str, project: &str) -> bool;
}

/// Feature gates and challenge issuability. Production: [`BuildGates`]
/// (`features::effective` = build gate AND owner toggle AND dependencies). Tests may supply
/// their own through `Orchestrator::with_gates` (test builds only).
pub trait Gates: Send + Sync {
    fn on(&self, feature: Feature, toggles: &OwnerToggles) -> bool;
    fn issuable(&self, kind: ChallengeKind) -> bool;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct BuildGates;

impl Gates for BuildGates {
    fn on(&self, feature: Feature, toggles: &OwnerToggles) -> bool {
        features::effective(feature, toggles)
    }
    fn issuable(&self, kind: ChallengeKind) -> bool {
        kind.issuable()
    }
}

/// Why an orchestrator call refused. Nothing was changed (or, for a conflict, another change
/// won first).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OrchError {
    #[error("feature disabled")]
    FeatureDisabled,
    #[error("emergency locked")]
    EmergencyLocked,
    /// The history is unavailable, or the orchestrator has not finished its restart recovery.
    #[error("unavailable")]
    Unavailable,
    /// Caller, target, project or policy refused; the detail is for the audit only.
    #[error("delegation denied: {0}")]
    Denied(&'static str),
    #[error("invalid")]
    Invalid,
    #[error("delegation refused")]
    Delegation(DelegationError),
    #[error("lock refused")]
    Lock(LockError),
    #[error("approval stale")]
    ApprovalStale,
    #[error("approval expired")]
    ApprovalExpired,
    #[error("unknown task")]
    UnknownTask,
    #[error("task already terminal")]
    AlreadyTerminal,
    /// Another change of the task committed first and it is not terminal.
    #[error("task changed")]
    Conflict,
    #[error("transition refused")]
    Transition(TransitionError),
    /// `send_message{final:true}` without the completion code of the task's current dispatch
    /// (T76): the lane token alone never completes a task.
    #[error("wrong completion code")]
    CompletionCode,
}

impl OrchError {
    /// Wire code (PROTOCOL §13.1; the MCP tools' `structuredContent.error`).
    pub fn code(self) -> &'static str {
        match self {
            OrchError::FeatureDisabled => "feature.disabled",
            OrchError::EmergencyLocked => "emergency.locked",
            OrchError::Unavailable => "history.unavailable",
            OrchError::Denied(_) => "delegation.denied",
            OrchError::Invalid => "proto.invalid",
            OrchError::Delegation(e) => match e {
                DelegationError::Cycle | DelegationError::SelfTarget => "delegation.cycle",
                DelegationError::Depth
                | DelegationError::Children
                | DelegationError::Tree
                | DelegationError::Budget
                | DelegationError::Rate
                | DelegationError::QueueFull => "delegation.limit",
                DelegationError::InstructionTooLarge => "proto.too_large",
                DelegationError::AncestorHolds => "lock.ancestor_holds",
            },
            OrchError::Lock(e) => e.code(),
            OrchError::ApprovalStale => "approval.stale",
            OrchError::ApprovalExpired => "approval.expired",
            OrchError::UnknownTask => "task.unknown",
            OrchError::AlreadyTerminal => "task.already_terminal",
            OrchError::Conflict => "task.conflict",
            OrchError::Transition(e) => e.code(),
            OrchError::CompletionCode => "task.completion_code",
        }
    }

    /// The finer reason for the audit (`delegation.depth`, `project`, ...); never secret.
    pub fn detail(self) -> &'static str {
        match self {
            OrchError::Denied(d) => d,
            OrchError::Delegation(e) => e.code(),
            other => other.code(),
        }
    }

    fn from_transition(e: TransitionError) -> Self {
        match e {
            TransitionError::AlreadyTerminal => OrchError::AlreadyTerminal,
            other => OrchError::Transition(other),
        }
    }
}

/// One task run, in memory only (its fence and guard are never stored).
pub(crate) struct RunState {
    pub(crate) run_id: u64,
    pub(crate) lane: LaneRef,
    pub(crate) reason: SystemReason,
    pub(crate) message_id: String,
    pub(crate) guard: Arc<RunGuard>,
    pub(crate) delivery: DeliveryMark,
    pub(crate) handed_at_ms: u64,
    pub(crate) last_activity_ms: u64,
    /// The run's `maxRuntime` deadline; moved on by every wait for the owner (a prompt).
    pub(crate) deadline_ms: u64,
    /// Since when the task waits for the owner's answer to a prompt (`awaiting_approval`):
    /// that time does not count against `maxRuntime` (`dispatch.rs`).
    pub(crate) waiting_since_ms: Option<u64>,
    /// When the lane's system lease was last renewed during that wait (0: not yet in this
    /// wait); see [`WAIT_LEASE_STEP_MS`].
    pub(crate) wait_lease_ms: u64,
    /// Output came after the run's input was written (a turn end before it is not this run's).
    pub(crate) output_since_write: bool,
    /// The lane's session log showed its turn end after that output ([`TURN_END_QUIET_MS`]).
    pub(crate) turn_ended: bool,
    /// When it did (for [`TURN_END_REDRAW_MS`]).
    pub(crate) turn_ended_ms: u64,
    /// The completion code of this dispatch (T76): fresh per dispatch, given to the agent only
    /// inside its task input's text (never in the environment, never in an event), required by
    /// `send_message{final:true}`. It dies with the run (`Orchestrator::finish`).
    pub(crate) completion: String,
    /// A schedule fire whose approved `onPrompt` is `fail`: a detected prompt ends the task
    /// `failed{on_prompt_fail}` (lane stopped, never answered) instead of `awaiting_approval`.
    pub(crate) fail_on_prompt: bool,
}

/// A lane stopped for a task that has left its run, until its process is gone
/// ([`STOP_WAIT_MS`]). The task's project lock and the lane's slot (`OrchState::lane_runs`) stay
/// held meanwhile; nothing else is dispatched to the lane's `(agent, project)`.
pub(crate) struct Stopping {
    pub(crate) task_id: String,
    pub(crate) lane: LaneRef,
    pub(crate) reason: SystemReason,
    pub(crate) agent_id: String,
    pub(crate) project: String,
    pub(crate) since_ms: u64,
    /// Past [`STOP_WAIT_MS`] and still running: reported once, the lock still held.
    pub(crate) stuck: bool,
}

/// Most monitor conditions remembered at once (tasks whose scheduler has not looked yet).
pub(crate) const MAX_CONDITIONS_MET: usize = 256;

#[derive(Default)]
pub(crate) struct OrchState {
    /// Every non-terminal task, as last committed.
    pub(crate) open: BTreeMap<String, TaskRecord>,
    /// Task id → its run.
    pub(crate) runs: HashMap<String, RunState>,
    /// Lane room id → the task running there.
    pub(crate) lane_runs: HashMap<String, String>,
    /// Run origin ref → times of its delegation calls (last minute matters).
    pub(crate) calls: HashMap<String, Vec<u64>>,
    /// Task id → the project whose lock it holds (handed-off ones included).
    pub(crate) held: HashMap<String, String>,
    /// Tasks a tick is moving right now (no second tick takes them meanwhile).
    pub(crate) busy: BTreeSet<String>,
    /// Task id → its place in submit order on this boot (1, 2, ...). Tasks submitted within the
    /// same millisecond are dispatched in this order, not by their (random) ids. Tasks of an
    /// earlier boot have none (0: before every new one).
    pub(crate) order: HashMap<String, u64>,
    pub(crate) last_order: u64,
    /// Schedule tasks whose own run reported `send_message{conditionMet:true}` with its
    /// dispatch's completion code (design §11.4 monitor). Taken once by the scheduler when the
    /// task has ended ([`Orchestrator::take_condition_met`]); memory only, at most
    /// [`MAX_CONDITIONS_MET`] (oldest dropped).
    pub(crate) conditions_met: VecDeque<String>,
    /// Lane room id → a lane stopped for a task that left its run, until its process is gone
    /// (`dispatch.rs` `reap_stopped`).
    pub(crate) stopping: HashMap<String, Stopping>,
    /// Ended `waiting_child` parents whose open descendants could not all be cancelled
    /// (`parent_ended`); tried again every tick until none is left open.
    pub(crate) orphans: BTreeSet<String>,
}

/// See the module docs.
pub struct Orchestrator {
    pub(crate) env: Arc<dyn OrchEnv>,
    pub(crate) store: Arc<dyn TaskStore>,
    pub(crate) lanes: Arc<dyn LaneDriver>,
    pub(crate) sink: Arc<dyn GroupSink>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) gates: Box<dyn Gates>,
    pub(crate) limits: Limits,
    pub(crate) locks: Arc<LockTable>,
    pub(crate) st: Mutex<OrchState>,
    pub(crate) notify: tokio::sync::Notify,
    pub(crate) recovered: AtomicBool,
    pub(crate) flushing: tokio::sync::Mutex<()>,
    /// Serializes the check-then-act of task creation: a submit holds it from its idempotency
    /// lookup to the new task's place in `OrchState::open`, an owner cancel while it walks a
    /// tree. So concurrent `delegate_task` calls can never pass the children, tree, rate or
    /// waiting limits together, and no child is added to a tree while its cancel runs. Global
    /// (submits are rare and short); held across store calls only, never with `st`.
    pub(crate) submitting: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for Orchestrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Orchestrator").finish_non_exhaustive()
    }
}

fn boot_nonce() -> u64 {
    uuid::Uuid::new_v4().as_u64_pair().0
}

impl Orchestrator {
    /// A new orchestrator of this boot. Nothing is accepted or dispatched before
    /// [`Self::recover`] ran once.
    pub fn new(
        env: Arc<dyn OrchEnv>,
        store: Arc<dyn TaskStore>,
        lanes: Arc<dyn LaneDriver>,
        sink: Arc<dyn GroupSink>,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        Self::build(env, store, lanes, sink, clock, Box::new(BuildGates))
    }

    /// Test builds only: gates other than the build's (which are all off).
    #[cfg(test)]
    pub(crate) fn with_gates(
        env: Arc<dyn OrchEnv>,
        store: Arc<dyn TaskStore>,
        lanes: Arc<dyn LaneDriver>,
        sink: Arc<dyn GroupSink>,
        clock: Arc<dyn Clock>,
        gates: Box<dyn Gates>,
    ) -> Arc<Self> {
        Self::build(env, store, lanes, sink, clock, gates)
    }

    fn build(
        env: Arc<dyn OrchEnv>,
        store: Arc<dyn TaskStore>,
        lanes: Arc<dyn LaneDriver>,
        sink: Arc<dyn GroupSink>,
        clock: Arc<dyn Clock>,
        gates: Box<dyn Gates>,
    ) -> Arc<Self> {
        Arc::new(Self {
            env,
            store,
            lanes,
            sink,
            clock,
            gates,
            limits: Limits::default(),
            locks: LockTable::new(boot_nonce()),
            st: Mutex::new(OrchState::default()),
            notify: tokio::sync::Notify::new(),
            recovered: AtomicBool::new(false),
            flushing: tokio::sync::Mutex::new(()),
            submitting: tokio::sync::Mutex::new(()),
        })
    }

    /// Whether `text` holds the completion code of a run in flight. A run may never post it
    /// (`send_message`) or pass it on in an instruction: anyone who reads the group could then
    /// complete that task.
    pub fn holds_live_completion_code(&self, text: &str) -> bool {
        self.st()
            .runs
            .values()
            .any(|r| !r.completion.is_empty() && text.contains(r.completion.as_str()))
    }

    /// `text` with every live completion code replaced (`None`: there was none).
    pub fn redact_completion_codes(&self, text: &str) -> Option<String> {
        let codes: Vec<String> = self
            .st()
            .runs
            .values()
            .filter(|r| !r.completion.is_empty() && text.contains(r.completion.as_str()))
            .map(|r| r.completion.clone())
            .collect();
        if codes.is_empty() {
            return None;
        }
        let mut out = text.to_owned();
        for c in codes {
            out = out.replace(c.as_str(), "[redacted]");
        }
        Some(out)
    }

    pub(crate) fn st(&self) -> MutexGuard<'_, OrchState> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The open tasks that wait for the owner (`pending_approval`, `awaiting_approval`,
    /// `needs_confirmation`, `held`), each with its group and the `task.state` payload of its
    /// last change (as committed), oldest change first. Sent again without a sequence after a
    /// device's `sync.complete` (2026-12-14), so a phone reopened after a full app kill sees
    /// them even when their row fell out of what it replayed. Nothing secret (as every
    /// `task.state`); a task whose group is gone is left out.
    pub fn owner_waits(&self) -> Vec<(String, serde_json::Value)> {
        let mut recs: Vec<TaskRecord> = self
            .st()
            .open
            .values()
            .filter(|t| {
                matches!(
                    t.state,
                    TaskState::PendingApproval
                        | TaskState::AwaitingApproval
                        | TaskState::NeedsConfirmation
                        | TaskState::Held
                )
            })
            .cloned()
            .collect();
        recs.sort_by(|a, b| (a.state_since_ms, &a.task_id).cmp(&(b.state_since_ms, &b.task_id)));
        recs.into_iter()
            .filter_map(|rec| {
                let group = self.env.room_of_project(&rec.project)?;
                let p = outbox::task_state_payload(
                    &group,
                    &rec,
                    rec.state,
                    rec.reason.as_deref(),
                    rec.state_since_ms,
                );
                Some((group, p))
            })
            .collect()
    }

    pub(crate) fn now_ms(&self) -> u64 {
        self.clock.unix_ms()
    }

    pub(crate) fn feature_on(&self, f: Feature) -> bool {
        let toggles = self.env.owner_toggles();
        self.gates.on(f, &toggles)
    }

    pub(crate) fn is_recovered(&self) -> bool {
        self.recovered.load(Ordering::SeqCst)
    }

    /// The task, from the store (the index may lag behind a commit of another path).
    pub async fn task(&self, task_id: &str) -> Result<Option<TaskRecord>, OrchError> {
        self.store
            .get_task(task_id)
            .await
            .map_err(|_| OrchError::Unavailable)
    }

    /// `get_task_status` / `get_task_result` of a run: its own task or one of the same tree
    /// (T76). Anything else is `task.unknown` (no existence leak).
    pub async fn task_for_run(
        &self,
        run: &RunIdentity,
        task_id: &str,
    ) -> Result<TaskRecord, OrchError> {
        if !self.feature_on(Feature::Delegation) {
            return Err(OrchError::FeatureDisabled);
        }
        let rec = self.task(task_id).await?.ok_or(OrchError::UnknownTask)?;
        let own = run.task_id.as_deref() == Some(task_id);
        let same_tree = run
            .root_task_id
            .as_deref()
            .is_some_and(|r| r == rec.root_task_id);
        let delegated_by_run = rec.origin_ref == run.origin_ref();
        if own || same_tree || delegated_by_run {
            Ok(rec)
        } else {
            Err(OrchError::UnknownTask)
        }
    }

    pub(crate) fn subject(rec: &TaskRecord) -> TaskSubject {
        TaskSubject {
            id: TaskId::new(&rec.task_id),
            parent: rec.parent_task_id.as_deref().map(TaskId::new),
        }
    }

    fn cache_put(&self, rec: &TaskRecord) {
        let mut st = self.st();
        if rec.state.is_terminal() {
            st.open.remove(&rec.task_id);
            st.order.remove(&rec.task_id);
        } else {
            st.open.insert(rec.task_id.clone(), rec.clone());
        }
    }

    /// Read the task again after a conflict.
    pub(crate) async fn refresh(&self, task_id: &str) -> Option<TaskRecord> {
        match self.store.get_task(task_id).await {
            Ok(Some(rec)) => {
                self.cache_put(&rec);
                Some(rec)
            }
            Ok(None) => {
                let mut st = self.st();
                st.open.remove(task_id);
                st.order.remove(task_id);
                None
            }
            Err(_) => None,
        }
    }

    /// Check `rec.state → to` for `actor` (`tasks::transition`), then commit it with its
    /// `task.state` row in one store transaction (CAS on `rec.state`). The first commit wins.
    pub(crate) async fn commit(
        &self,
        rec: &TaskRecord,
        to: TaskState,
        actor: &Actor,
        reason: Reason,
        code: &str,
    ) -> Result<TaskRecord, OrchError> {
        tasks::transition(&Self::subject(rec), rec.state, to, actor, reason)
            .map_err(OrchError::from_transition)?;
        let now = self.now_ms();
        let reason_code = (!code.is_empty()).then_some(code);
        // No group (deleted meanwhile): the row has no room and is acknowledged unsent.
        let group = self.env.room_of_project(&rec.project).unwrap_or_default();
        let row = outbox::task_state_event(&group, rec, to, reason_code, now);
        match self
            .store
            .transition_task_with_outbox(&rec.task_id, rec.state, to, code, now, row)
            .await
        {
            Ok(Cas::Applied) => {
                let mut next = rec.clone();
                next.state = to;
                next.reason = reason_code.map(str::to_owned);
                next.state_since_ms = now;
                self.cache_put(&next);
                self.notify.notify_one();
                Ok(next)
            }
            Ok(Cas::Conflict { current }) => {
                self.refresh(&rec.task_id).await;
                Err(match current {
                    None => OrchError::UnknownTask,
                    Some(s) if s.is_terminal() => OrchError::AlreadyTerminal,
                    Some(_) => OrchError::Conflict,
                })
            }
            Err(_) => Err(OrchError::Unavailable),
        }
    }

    /// Run the dispatcher on the current Tokio runtime until the orchestrator is dropped.
    pub fn spawn_dispatcher(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let Some(o) = weak.upgrade() else {
                    return;
                };
                o.tick().await;
                tokio::select! {
                    () = o.notify.notified() => {}
                    () = tokio::time::sleep(TICK) => {}
                }
            }
        })
    }

    /// Hand committed `task.state` rows to the group, in commit order, and acknowledge each
    /// one the group took. Stops at the first refusal (tried again next tick).
    pub async fn flush_outbox(&self) {
        let _one = self.flushing.lock().await;
        loop {
            let rows = match self.store.list_unacked_outbox(64).await {
                Ok(r) => r,
                Err(_) => return,
            };
            if rows.is_empty() {
                return;
            }
            let n = rows.len();
            for row in &rows {
                if !row.room_id.is_empty() && self.sink.publish(row).await.is_err() {
                    return;
                }
                if self.store.ack_outbox(row.id).await.is_err() {
                    return;
                }
            }
            if n < 64 {
                return;
            }
        }
    }
}
