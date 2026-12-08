//! Task orchestration core for the AI talk group (P3/P4, design `docs/design/ai-talk-group.md`
//! §9-§10). Pure, deterministic logic: no I/O, no clock (every time is a value the caller passes
//! in, in milliseconds), no panics. Nothing here is reachable while the build gates in
//! [`crate::features`] are off; the daemon wires it in only after the gate tests exist.
//!
//! Parts:
//! - [`TaskState`], [`Actor`], [`transition`]: who may move a task from which state to which.
//!   **Agent text is not an actor.** Only authenticated control paths are: the orchestrator,
//!   the owner's device or PC, a run's own token (MCP), a parent run's token for its own
//!   children, and the system (restart, approval expiry, schedule deletion, orphan cancel).
//! - [`recover`]: what a Bridge restart does to each state (never an automatic run, SEC-PROC-07).
//! - [`Limits`], [`check_delegation`], [`would_cycle`]: delegation limits and cycle rules.
//! - [`ProjectLocks`]: per-project writer locks with fences and parent-to-child handoff.
//! - [`action_digest`]: the canonical digest of one delegated action, re-checked at approval.
//! - [`delegation_approval`], [`schedule_approval`], [`confirm_approval`]: the approve-v1
//!   challenge fields of the three gated kinds (signing input unchanged).
//!
//! Concurrency: like the rest of this crate, nothing is internally synchronised. The daemon keeps
//! each task (and the [`ProjectLocks`]) behind one mutex, so a check and its transition commit
//! together: of two racing transitions the first to commit wins and the second sees the new
//! state (for a terminal state: [`TransitionError::AlreadyTerminal`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::challenge::{
    ChallengeBinding, ChallengeKind, MAX_COMMAND_TEXT_BYTES, sha256, text_digest_hex,
};
use crate::error::RoomError;
use crate::talk::{AgentHandle, ProjectName};

// ---------------------------------------------------------------------------------------------
// Ids and modes
// ---------------------------------------------------------------------------------------------

/// A task id as stored by the orchestrator. Opaque here.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TaskId(String);

impl TaskId {
    pub fn new(s: &str) -> Self {
        Self(s.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How a task may touch its project folder (what the profile allows is checked elsewhere).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// Read-only profile: may share the project with other readers.
    Read,
    /// May write: exclusive per project.
    ReadWrite,
}

impl Mode {
    /// `ro` / `rw`, as shown in approval texts and bound in [`action_digest`].
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Read => "ro",
            Mode::ReadWrite => "rw",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// States and transitions
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskState {
    Draft,
    PendingApproval,
    Queued,
    WaitingLock,
    Dispatching,
    Running,
    AwaitingApproval,
    WaitingChild,
    Held,
    NeedsConfirmation,
    Succeeded,
    /// The lane went idle with output; the run did not report completion itself. Terminal.
    OutputReady,
    Failed,
    TimedOut,
    Cancelled,
    Rejected,
}

impl TaskState {
    pub const ALL: [TaskState; 16] = [
        TaskState::Draft,
        TaskState::PendingApproval,
        TaskState::Queued,
        TaskState::WaitingLock,
        TaskState::Dispatching,
        TaskState::Running,
        TaskState::AwaitingApproval,
        TaskState::WaitingChild,
        TaskState::Held,
        TaskState::NeedsConfirmation,
        TaskState::Succeeded,
        TaskState::OutputReady,
        TaskState::Failed,
        TaskState::TimedOut,
        TaskState::Cancelled,
        TaskState::Rejected,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            TaskState::Draft => "draft",
            TaskState::PendingApproval => "pending_approval",
            TaskState::Queued => "queued",
            TaskState::WaitingLock => "waiting_lock",
            TaskState::Dispatching => "dispatching",
            TaskState::Running => "running",
            TaskState::AwaitingApproval => "awaiting_approval",
            TaskState::WaitingChild => "waiting_child",
            TaskState::Held => "held",
            TaskState::NeedsConfirmation => "needs_confirmation",
            TaskState::Succeeded => "succeeded",
            TaskState::OutputReady => "output_ready",
            TaskState::Failed => "failed",
            TaskState::TimedOut => "timed_out",
            TaskState::Cancelled => "cancelled",
            TaskState::Rejected => "rejected",
        }
    }

    /// A terminal state never changes again.
    pub fn is_terminal(self) -> bool {
        match self {
            TaskState::Succeeded
            | TaskState::OutputReady
            | TaskState::Failed
            | TaskState::TimedOut
            | TaskState::Cancelled
            | TaskState::Rejected => true,
            TaskState::Draft
            | TaskState::PendingApproval
            | TaskState::Queued
            | TaskState::WaitingLock
            | TaskState::Dispatching
            | TaskState::Running
            | TaskState::AwaitingApproval
            | TaskState::WaitingChild
            | TaskState::Held
            | TaskState::NeedsConfirmation => false,
        }
    }
}

/// Who asks for a transition. Every variant is an **authenticated control path**; none is ever
/// derived from text an agent printed (SEC-TALK-02). There is deliberately no `FromStr`,
/// `From<&str>` or `Deserialize` (a test asserts it), so message text cannot become an actor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actor {
    /// The Bridge's orchestrator, after its own policy checks.
    Orchestrator,
    /// A paired phone with the needed room permission (and a signature where one is required).
    OwnerDevice,
    /// The PC's admin channel.
    Pc,
    /// The MCP token of the run of this task id, acting on one of its **children**.
    ParentRun(TaskId),
    /// The MCP token of the run of this task id, acting on **its own** task.
    RunToken(TaskId),
    /// Bridge restart, approval expiry, schedule deletion, the cancel of a task whose parent
    /// ended while waiting for it.
    System,
}

/// Why a transition is asked for. Some rules accept only specific reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// A plain request (approve, enqueue, cancel, resume ...).
    Request,
    ApprovalExpired,
    BridgeRestart,
    /// The Bridge cannot tell whether a write to the CLI happened.
    WriteUnknown,
    /// The CLI accepted the input write.
    WriteAck,
    /// The input write failed and is known not to have happened.
    WriteFailed,
    ScheduleDeleted,
    LaneIdle,
    MaxRuntime,
    ProcessExit,
    PromptDetected,
    PromptAnswered,
    Handoff,
    ChildFinished,
    LockTimeout,
    /// The run reported its final result through its own token.
    Final,
    /// The owner marks the outcome by hand.
    OwnerMark,
    /// A bounded wait ran out: a prompt nobody answered (`awaiting_approval`), a parent whose
    /// child never came back (`waiting_child`).
    WaitTimeout,
    /// The task's parent (or an ancestor) ended while waiting for it (`waiting_child` →
    /// `timed_out` / `failed`): the orphaned task is cancelled by the system, its lane stopped and
    /// the lock it was lent given back. The daemon checks the ancestry; this table only allows the
    /// edge for [`Actor::System`].
    ParentEnded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TransitionError {
    #[error("task already terminal")]
    AlreadyTerminal,
    #[error("illegal task transition")]
    Illegal,
    #[error("actor not allowed for this transition")]
    ActorDenied,
    #[error("reason not allowed for this transition")]
    ReasonMismatch,
}

impl TransitionError {
    pub fn code(self) -> &'static str {
        match self {
            TransitionError::AlreadyTerminal => "task.already_terminal",
            TransitionError::Illegal => "task.illegal_transition",
            TransitionError::ActorDenied => "perm.denied",
            TransitionError::ReasonMismatch => "task.illegal_transition",
        }
    }
}

/// The task a transition is about: needed for "own task" and "own children" rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskSubject {
    pub id: TaskId,
    pub parent: Option<TaskId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Who {
    Orchestrator,
    /// `OwnerDevice` or `Pc`.
    Owner,
    System,
    /// `RunToken(id)` with `id` = the subject.
    OwnRun,
    /// `ParentRun(id)` with `id` = the subject's parent.
    Parent,
}

#[derive(Debug, Clone, Copy)]
struct Rule {
    who: Who,
    /// Empty: any reason.
    reasons: &'static [Reason],
}

const ANY: &[Reason] = &[];

const fn rule(who: Who, reasons: &'static [Reason]) -> Rule {
    Rule { who, reasons }
}

// The rule lists are `const` items so the `const fn` calls are evaluated at compile time.
const NO_RULES: &[Rule] = &[];
const ORCH_ANY: &[Rule] = &[rule(Who::Orchestrator, ANY)];
const OWNER_ANY: &[Rule] = &[rule(Who::Owner, ANY)];
const CANCEL: &[Rule] = &[
    rule(Who::Owner, ANY),
    rule(Who::Parent, ANY),
    rule(Who::System, &[Reason::ScheduleDeleted, Reason::ParentEnded]),
];
const REJECT: &[Rule] = &[
    rule(Who::Owner, ANY),
    rule(Who::System, &[Reason::ApprovalExpired]),
];
const LOCK_TIMEOUT: &[Rule] = &[rule(Who::Orchestrator, &[Reason::LockTimeout])];
const WRITE_ACK: &[Rule] = &[rule(Who::Orchestrator, &[Reason::WriteAck])];
const WRITE_FAILED: &[Rule] = &[rule(Who::Orchestrator, &[Reason::WriteFailed])];
const UNSURE: &[Rule] = &[rule(
    Who::System,
    &[Reason::BridgeRestart, Reason::WriteUnknown],
)];
const HOLD: &[Rule] = &[
    rule(Who::System, &[Reason::BridgeRestart]),
    rule(Who::Owner, ANY),
];
const SUCCEED: &[Rule] = &[
    rule(Who::OwnRun, &[Reason::Final]),
    rule(Who::Owner, &[Reason::OwnerMark]),
];
const LANE_IDLE: &[Rule] = &[rule(Who::Orchestrator, &[Reason::LaneIdle])];
const MAX_RUNTIME: &[Rule] = &[rule(Who::Orchestrator, &[Reason::MaxRuntime])];
const PROCESS_EXIT: &[Rule] = &[rule(Who::Orchestrator, &[Reason::ProcessExit])];
/// A running task fails when its process ends, or when the lane detects a prompt and the task's
/// approved schedule says `onPrompt: fail` (the prompt is never answered; design §11.4).
const RUN_FAILED: &[Rule] = &[rule(
    Who::Orchestrator,
    &[Reason::ProcessExit, Reason::PromptDetected],
)];
/// The end of a bounded wait. The Bridge (system) only, never a token or the text of a lane.
const WAIT_TIMEOUT: &[Rule] = &[rule(Who::System, &[Reason::WaitTimeout])];
const PROMPT: &[Rule] = &[rule(Who::Orchestrator, &[Reason::PromptDetected])];
const ANSWER: &[Rule] = &[rule(Who::Owner, &[Reason::PromptAnswered])];
const HANDOFF: &[Rule] = &[rule(Who::Orchestrator, &[Reason::Handoff])];
const CHILD_FINISHED: &[Rule] = &[rule(Who::Orchestrator, &[Reason::ChildFinished])];
const OWNER_MARK: &[Rule] = &[rule(Who::Owner, &[Reason::OwnerMark])];

/// The allowed-actor table. Empty slice: no such edge.
fn rules(from: TaskState, to: TaskState) -> &'static [Rule] {
    use TaskState as S;
    match (from, to) {
        (_, S::Cancelled) => CANCEL,
        (S::Draft, S::PendingApproval | S::Queued) => ORCH_ANY,
        (S::PendingApproval, S::Queued) => OWNER_ANY,
        (S::PendingApproval, S::Rejected) => REJECT,
        (S::Queued, S::WaitingLock) | (S::WaitingLock, S::Dispatching) => ORCH_ANY,
        (S::WaitingLock, S::Failed) => LOCK_TIMEOUT,
        (S::Dispatching, S::Running) => WRITE_ACK,
        (S::Dispatching, S::Failed) => WRITE_FAILED,
        (
            S::Dispatching | S::Running | S::AwaitingApproval | S::WaitingChild,
            S::NeedsConfirmation,
        ) => UNSURE,
        (S::Queued | S::WaitingLock | S::PendingApproval, S::Held) => HOLD,
        (S::Held, S::Queued) | (S::NeedsConfirmation, S::Queued) => OWNER_ANY,
        (S::Running, S::Succeeded) => SUCCEED,
        (S::Running, S::OutputReady) => LANE_IDLE,
        (S::Running, S::TimedOut) => MAX_RUNTIME,
        // A prompt or a child is waited for a bounded time only; the process may end meanwhile.
        (S::AwaitingApproval | S::WaitingChild, S::TimedOut) => WAIT_TIMEOUT,
        (S::Running, S::Failed) => RUN_FAILED,
        (S::AwaitingApproval | S::WaitingChild, S::Failed) => PROCESS_EXIT,
        (S::Running, S::AwaitingApproval) => PROMPT,
        (S::AwaitingApproval, S::Running) => ANSWER,
        (S::Running, S::WaitingChild) => HANDOFF,
        (S::WaitingChild, S::Running) => CHILD_FINISHED,
        (S::NeedsConfirmation, S::Succeeded | S::Failed) => OWNER_MARK,
        _ => NO_RULES,
    }
}

fn who_matches(who: Who, actor: &Actor, subject: &TaskSubject) -> bool {
    match (who, actor) {
        (Who::Orchestrator, Actor::Orchestrator) => true,
        (Who::Owner, Actor::OwnerDevice | Actor::Pc) => true,
        (Who::System, Actor::System) => true,
        (Who::OwnRun, Actor::RunToken(t)) => *t == subject.id,
        (Who::Parent, Actor::ParentRun(p)) => subject.parent.as_ref() == Some(p),
        _ => false,
    }
}

/// Check one transition of `subject` from `from` to `to`.
///
/// - A terminal `from` always gives [`TransitionError::AlreadyTerminal`] (also for a duplicate
///   of the transition that made it terminal), before anything else is looked at.
/// - No edge: [`TransitionError::Illegal`]. Edge, but not for this actor:
///   [`TransitionError::ActorDenied`]. Right actor, wrong reason:
///   [`TransitionError::ReasonMismatch`].
pub fn transition(
    subject: &TaskSubject,
    from: TaskState,
    to: TaskState,
    actor: &Actor,
    reason: Reason,
) -> Result<(), TransitionError> {
    if from.is_terminal() {
        return Err(TransitionError::AlreadyTerminal);
    }
    if from == to {
        return Err(TransitionError::Illegal);
    }
    let rules = rules(from, to);
    if rules.is_empty() {
        return Err(TransitionError::Illegal);
    }
    let mut actor_ok = false;
    for r in rules {
        if who_matches(r.who, actor, subject) {
            actor_ok = true;
            if r.reasons.is_empty() || r.reasons.contains(&reason) {
                return Ok(());
            }
        }
    }
    Err(if actor_ok {
        TransitionError::ReasonMismatch
    } else {
        TransitionError::ActorDenied
    })
}

/// One task's state with its identity. Keep it behind the orchestrator's mutex: then
/// [`Task::apply`] is check-and-commit, and of two racing requests (cancel vs. complete) the
/// first one applied wins; the second gets [`TransitionError::AlreadyTerminal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    subject: TaskSubject,
    state: TaskState,
}

impl Task {
    pub fn new(subject: TaskSubject, state: TaskState) -> Self {
        Self { subject, state }
    }

    pub fn subject(&self) -> &TaskSubject {
        &self.subject
    }

    pub fn state(&self) -> TaskState {
        self.state
    }

    /// Check and commit. Returns the previous state.
    pub fn apply(
        &mut self,
        to: TaskState,
        actor: &Actor,
        reason: Reason,
    ) -> Result<TaskState, TransitionError> {
        transition(&self.subject, self.state, to, actor, reason)?;
        let prev = self.state;
        self.state = to;
        Ok(prev)
    }
}

/// Where a task came from (only matters for restart recovery).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskOrigin {
    /// The owner started it from a phone or the PC.
    Owner,
    /// Another run delegated it through MCP.
    Delegation,
    /// The scheduler created it.
    Schedule,
}

/// State after a Bridge restart. Nothing runs again by itself (SEC-PROC-07):
/// - `dispatching`, `running`, `awaiting_approval`, `waiting_child` -> `needs_confirmation`
///   (the Bridge cannot know what the CLI did);
/// - `queued`, `waiting_lock`, and `pending_approval` of a delegated task -> `held`;
/// - everything else (terminal states, `draft`, `held`, `needs_confirmation`, and
///   `pending_approval` of an owner or schedule task, whose approval is simply asked again)
///   stays as it is.
///
/// Every change is a legal [`transition`] by [`Actor::System`] with [`Reason::BridgeRestart`].
pub fn recover(state: TaskState, origin: TaskOrigin) -> TaskState {
    match state {
        TaskState::Dispatching
        | TaskState::Running
        | TaskState::AwaitingApproval
        | TaskState::WaitingChild => TaskState::NeedsConfirmation,
        TaskState::Queued | TaskState::WaitingLock => TaskState::Held,
        TaskState::PendingApproval if origin == TaskOrigin::Delegation => TaskState::Held,
        other => other,
    }
}

// ---------------------------------------------------------------------------------------------
// Limits and delegation checks
// ---------------------------------------------------------------------------------------------

const MINUTE_MS: u64 = 60 * 1000;

/// Delegation limits. [`Limits::default`] is the design's value set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Deepest task below the root (root = depth 0).
    pub max_depth: u32,
    /// Direct children per task.
    pub max_children: u32,
    /// Tasks in one tree, root included.
    pub max_tree: u32,
    /// Wall time from the root's start after which no new child is accepted.
    pub tree_budget_ms: u64,
    pub default_runtime_ms: u64,
    pub max_runtime_ms: u64,
    /// Delegated runs running at once, Bridge-wide (more wait in `queued`).
    pub max_delegated_running: u32,
    /// Delegated tasks waiting for one agent.
    pub max_waiting_per_agent: u32,
    /// Delegation calls per run per minute.
    pub delegation_calls_per_minute: u32,
    pub max_instruction_bytes: usize,
    pub max_result_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 2,
            max_children: 4,
            max_tree: 10,
            tree_budget_ms: 60 * MINUTE_MS,
            default_runtime_ms: 30 * MINUTE_MS,
            max_runtime_ms: 4 * 60 * MINUTE_MS,
            max_delegated_running: 2,
            max_waiting_per_agent: 4,
            delegation_calls_per_minute: 6,
            max_instruction_bytes: 16 * 1024,
            max_result_bytes: 32 * 1024,
        }
    }
}

impl Limits {
    /// A task's runtime limit: the requested value (default if none), never above
    /// `max_runtime_ms`, never above what is left of the tree's wall budget.
    pub fn runtime_ms(&self, requested: Option<u64>, tree_remaining_ms: u64) -> u64 {
        requested
            .unwrap_or(self.default_runtime_ms)
            .min(self.max_runtime_ms)
            .min(tree_remaining_ms)
    }

    /// Whether another delegated run may start now (otherwise it stays `queued`).
    pub fn may_dispatch_delegated(&self, delegated_running: u32) -> bool {
        delegated_running < self.max_delegated_running
    }

    pub fn result_fits(&self, result_bytes: usize) -> bool {
        result_bytes <= self.max_result_bytes
    }
}

/// A lane: one agent in one project.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Lane {
    pub agent: String,
    pub project: String,
}

/// A project lock held by the calling task or one of its ancestors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldLock {
    pub project: String,
    pub holder: TaskId,
    pub mode: Mode,
}

/// What the orchestrator knows about the calling run when it asks to delegate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationContext {
    pub caller_task: TaskId,
    pub caller_agent: String,
    /// Agents of the caller's strict ancestors (the caller's own agent is added by the check).
    pub ancestor_agents: Vec<String>,
    /// Lanes currently running the caller or one of its ancestors.
    pub ancestor_lanes: Vec<Lane>,
    /// The caller's depth (root = 0).
    pub caller_depth: u32,
    /// The caller's existing direct children.
    pub caller_children: u32,
    /// Tasks in the caller's tree, root included.
    pub tree_tasks: u32,
    pub tree_started_ms: u64,
    pub now_ms: u64,
    /// Times of this run's earlier delegation calls (only the last minute matters).
    pub recent_calls_ms: Vec<u64>,
    /// Delegated tasks already waiting for the target agent.
    pub target_waiting: u32,
    /// Project locks held by the caller or its ancestors (including handed-off ones).
    pub ancestor_locks: Vec<HeldLock>,
}

/// The delegation being asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationRequest {
    pub target_agent: String,
    pub target_project: String,
    pub mode: Mode,
    pub instruction_bytes: usize,
    /// The caller hands its own lock on `target_project` to the child.
    pub handoff: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DelegationError {
    #[error("delegation would form a cycle")]
    Cycle,
    #[error("delegation too deep")]
    Depth,
    #[error("too many children")]
    Children,
    #[error("task tree too large")]
    Tree,
    #[error("task tree budget used up")]
    Budget,
    #[error("too many delegation calls")]
    Rate,
    #[error("target agent queue full")]
    QueueFull,
    #[error("delegation to self")]
    SelfTarget,
    #[error("instruction too large")]
    InstructionTooLarge,
    #[error("an ancestor holds the project lock")]
    AncestorHolds,
}

impl DelegationError {
    /// Stable wire code.
    pub fn code(self) -> &'static str {
        match self {
            DelegationError::Cycle => "delegation.cycle",
            DelegationError::Depth => "delegation.depth",
            DelegationError::Children => "delegation.children",
            DelegationError::Tree => "delegation.tree",
            DelegationError::Budget => "delegation.budget",
            DelegationError::Rate => "delegation.rate",
            DelegationError::QueueFull => "delegation.queue_full",
            DelegationError::SelfTarget => "delegation.self",
            DelegationError::InstructionTooLarge => "delegation.instruction_too_large",
            DelegationError::AncestorHolds => "lock.ancestor_holds",
        }
    }
}

/// Every delegation rule, in this fixed order (the first failure is returned): self, cycle by
/// agent, cycle by lane, instruction size, depth, children, tree size, tree budget, call rate,
/// target queue, ancestor lock. `Ok` only means "may be queued for approval"; feature gates,
/// ACL and profile checks are the caller's.
pub fn check_delegation(
    ctx: &DelegationContext,
    req: &DelegationRequest,
    limits: &Limits,
) -> Result<(), DelegationError> {
    if req.target_agent == ctx.caller_agent {
        return Err(DelegationError::SelfTarget);
    }
    if ctx.ancestor_agents.contains(&req.target_agent) {
        return Err(DelegationError::Cycle);
    }
    if ctx
        .ancestor_lanes
        .iter()
        .any(|l| l.agent == req.target_agent && l.project == req.target_project)
    {
        return Err(DelegationError::Cycle);
    }
    if req.instruction_bytes > limits.max_instruction_bytes {
        return Err(DelegationError::InstructionTooLarge);
    }
    if ctx.caller_depth.saturating_add(1) > limits.max_depth {
        return Err(DelegationError::Depth);
    }
    if ctx.caller_children >= limits.max_children {
        return Err(DelegationError::Children);
    }
    if ctx.tree_tasks >= limits.max_tree {
        return Err(DelegationError::Tree);
    }
    if ctx.now_ms.saturating_sub(ctx.tree_started_ms) >= limits.tree_budget_ms {
        return Err(DelegationError::Budget);
    }
    let recent = ctx
        .recent_calls_ms
        .iter()
        .filter(|t| ctx.now_ms.saturating_sub(**t) < MINUTE_MS)
        .count();
    if recent >= limits.delegation_calls_per_minute as usize {
        return Err(DelegationError::Rate);
    }
    if ctx.target_waiting >= limits.max_waiting_per_agent {
        return Err(DelegationError::QueueFull);
    }
    for held in &ctx.ancestor_locks {
        if held.project != req.target_project {
            continue;
        }
        let both_read = held.mode == Mode::Read && req.mode == Mode::Read;
        let own_handoff = req.handoff && held.holder == ctx.caller_task;
        if !both_read && !own_handoff {
            return Err(DelegationError::AncestorHolds);
        }
    }
    Ok(())
}

/// Whether adding `new_edge` (`a` depends on `b`) to the task-dependency `edges` makes a cycle,
/// i.e. `a == b` or `a` is reachable from `b`. Bounded by the number of edges.
pub fn would_cycle(edges: &[(TaskId, TaskId)], new_edge: (&TaskId, &TaskId)) -> bool {
    let (from, to) = new_edge;
    if from == to {
        return true;
    }
    let mut stack: Vec<&TaskId> = vec![to];
    let mut seen: BTreeSet<&TaskId> = BTreeSet::new();
    while let Some(n) = stack.pop() {
        if n == from {
            return true;
        }
        if !seen.insert(n) {
            continue;
        }
        for (a, b) in edges {
            if a == n {
                stack.push(b);
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------------------------
// Project locks
// ---------------------------------------------------------------------------------------------

/// How long a task waits for a project lock held by a non-ancestor.
pub const LOCK_WAIT_MS: u64 = 10 * MINUTE_MS;

/// Proof of holding a project lock. Re-check it with [`ProjectLocks::check_fence`] right
/// before every Bridge write; a fence from another boot or an earlier hold is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fence {
    pub boot_nonce: u64,
    pub n: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acquired {
    Granted(Fence),
    Queued { deadline_ms: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LockError {
    /// An ancestor holds the project and this is not its handoff: waiting would deadlock.
    #[error("an ancestor holds the project lock")]
    AncestorHolds,
    #[error("project lock wait timed out")]
    Timeout,
    /// The task already holds or waits for another project's lock.
    #[error("one lock per task")]
    OnePerTask,
    #[error("not the lock holder")]
    NotHolder,
    #[error("not waiting for a lock")]
    NotWaiting,
    #[error("fence counter exhausted")]
    Exhausted,
}

impl LockError {
    pub fn code(self) -> &'static str {
        match self {
            LockError::AncestorHolds => "lock.ancestor_holds",
            LockError::Timeout => "lock.timeout",
            LockError::OnePerTask => "lock.one_per_task",
            LockError::NotHolder => "lock.not_holder",
            LockError::NotWaiting => "lock.not_waiting",
            LockError::Exhausted => "internal",
        }
    }
}

/// Grants and timeouts caused by one [`ProjectLocks`] call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockTick {
    /// Tasks that now hold a lock (including a parent getting its lock back after a handoff).
    pub granted: Vec<(TaskId, Fence)>,
    /// Waiters whose deadline passed; they no longer wait.
    pub timed_out: Vec<TaskId>,
}

#[derive(Debug, Clone)]
struct Holder {
    task: TaskId,
    mode: Mode,
    fence: Fence,
}

/// A parent that handed its lock to `child` and gets it back when the child releases it.
#[derive(Debug, Clone)]
struct Suspended {
    task: TaskId,
    mode: Mode,
    child: TaskId,
}

#[derive(Debug, Clone)]
struct Waiter {
    task: TaskId,
    mode: Mode,
    deadline_ms: u64,
}

#[derive(Debug, Clone, Default)]
struct ProjectLock {
    holders: Vec<Holder>,
    suspended: Vec<Suspended>,
    waiters: VecDeque<Waiter>,
}

impl ProjectLock {
    fn is_empty(&self) -> bool {
        self.holders.is_empty() && self.suspended.is_empty() && self.waiters.is_empty()
    }

    /// Could `mode` be granted now, ignoring the queue?
    fn compatible(&self, mode: Mode) -> bool {
        self.suspended.is_empty()
            && match mode {
                Mode::ReadWrite => self.holders.is_empty(),
                Mode::Read => self.holders.iter().all(|h| h.mode == Mode::Read),
            }
    }
}

fn next_fence(last_n: &mut u64, boot_nonce: u64) -> Result<Fence, LockError> {
    let n = last_n.checked_add(1).ok_or(LockError::Exhausted)?;
    *last_n = n;
    Ok(Fence { boot_nonce, n })
}

/// Drop expired waiters, then grant from the head of the queue (FIFO, so a writer is not
/// starved by a stream of readers).
fn pump(
    lock: &mut ProjectLock,
    now_ms: u64,
    last_n: &mut u64,
    boot_nonce: u64,
    tick: &mut LockTick,
) -> Result<(), LockError> {
    let mut kept = VecDeque::with_capacity(lock.waiters.len());
    while let Some(w) = lock.waiters.pop_front() {
        if now_ms >= w.deadline_ms {
            tick.timed_out.push(w.task);
        } else {
            kept.push_back(w);
        }
    }
    lock.waiters = kept;
    while let Some(mode) = lock.waiters.front().map(|w| w.mode) {
        if !lock.compatible(mode) {
            break;
        }
        let fence = next_fence(last_n, boot_nonce)?;
        if let Some(w) = lock.waiters.pop_front() {
            tick.granted.push((w.task.clone(), fence));
            lock.holders.push(Holder {
                task: w.task,
                mode: w.mode,
                fence,
            });
        }
    }
    Ok(())
}

/// In-memory project locks of one Bridge boot. Readers share a project; a writer is alone.
/// One lock per task at a time. Waiting is FIFO with a [`LOCK_WAIT_MS`] deadline. A task never
/// waits for a lock its ancestor holds: that is [`LockError::AncestorHolds`] at once (the
/// ancestor is waiting for it), unless the ancestor hands the lock over ([`Self::handoff`]).
#[derive(Debug, Clone)]
pub struct ProjectLocks {
    boot_nonce: u64,
    last_n: u64,
    projects: BTreeMap<String, ProjectLock>,
    task_project: BTreeMap<TaskId, String>,
    timed_out: BTreeSet<TaskId>,
}

impl ProjectLocks {
    /// `boot_nonce`: a random value of this Bridge boot, so no fence survives a restart.
    pub fn new(boot_nonce: u64) -> Self {
        Self {
            boot_nonce,
            last_n: 0,
            projects: BTreeMap::new(),
            task_project: BTreeMap::new(),
            timed_out: BTreeSet::new(),
        }
    }

    /// Ask for `project` in `mode`. `ancestors`: every ancestor task of `task`.
    ///
    /// Asking again for the same project reports the current state (granted fence or queue
    /// deadline); asking for another project while holding or waiting is
    /// [`LockError::OnePerTask`].
    pub fn acquire(
        &mut self,
        task: &TaskId,
        project: &str,
        mode: Mode,
        ancestors: &[TaskId],
        now_ms: u64,
    ) -> Result<Acquired, LockError> {
        if let Some(p) = self.task_project.get(task) {
            if p != project {
                return Err(LockError::OnePerTask);
            }
            let lock = self.projects.get(project).ok_or(LockError::NotWaiting)?;
            if let Some(h) = lock.holders.iter().find(|h| h.task == *task) {
                return Ok(Acquired::Granted(h.fence));
            }
            if let Some(w) = lock.waiters.iter().find(|w| w.task == *task) {
                return Ok(Acquired::Queued {
                    deadline_ms: w.deadline_ms,
                });
            }
            // Suspended (handed off): it gets its lock back when the child releases it.
            return Err(LockError::OnePerTask);
        }
        self.timed_out.remove(task);
        let lock = self.projects.entry(project.to_owned()).or_default();
        let ancestor_modes: Vec<Mode> = lock
            .holders
            .iter()
            .filter(|h| ancestors.contains(&h.task))
            .map(|h| h.mode)
            .chain(
                lock.suspended
                    .iter()
                    .filter(|s| ancestors.contains(&s.task))
                    .map(|s| s.mode),
            )
            .collect();
        let grant = if ancestor_modes.is_empty() {
            lock.waiters.is_empty() && lock.compatible(mode)
        } else {
            // Read under a reading ancestor: granted at once, ahead of the queue, or the
            // ancestor (waiting for this child) and a queued writer would wait for each other.
            let all_read = mode == Mode::Read
                && ancestor_modes.iter().all(|m| *m == Mode::Read)
                && lock.holders.iter().all(|h| h.mode == Mode::Read)
                && lock.suspended.iter().all(|s| s.mode == Mode::Read);
            if !all_read {
                return Err(LockError::AncestorHolds);
            }
            true
        };
        if grant {
            let fence = next_fence(&mut self.last_n, self.boot_nonce)?;
            lock.holders.push(Holder {
                task: task.clone(),
                mode,
                fence,
            });
            self.task_project.insert(task.clone(), project.to_owned());
            return Ok(Acquired::Granted(fence));
        }
        let deadline_ms = now_ms.saturating_add(LOCK_WAIT_MS);
        lock.waiters.push_back(Waiter {
            task: task.clone(),
            mode,
            deadline_ms,
        });
        self.task_project.insert(task.clone(), project.to_owned());
        Ok(Acquired::Queued { deadline_ms })
    }

    /// A waiter's state, read-only: `Some(fence)` holding, `None` still waiting (or a parent
    /// waiting for its child), [`LockError::Timeout`] once its deadline has passed (even before
    /// [`Self::expire`] ran), [`LockError::NotWaiting`] if it neither holds nor waits.
    pub fn poll(&self, task: &TaskId, now_ms: u64) -> Result<Option<Fence>, LockError> {
        if self.timed_out.contains(task) {
            return Err(LockError::Timeout);
        }
        let project = self.task_project.get(task).ok_or(LockError::NotWaiting)?;
        let lock = self.projects.get(project).ok_or(LockError::NotWaiting)?;
        if let Some(h) = lock.holders.iter().find(|h| h.task == *task) {
            return Ok(Some(h.fence));
        }
        if let Some(w) = lock.waiters.iter().find(|w| w.task == *task) {
            return if now_ms >= w.deadline_ms {
                Err(LockError::Timeout)
            } else {
                Ok(None)
            };
        }
        if lock.suspended.iter().any(|s| s.task == *task) {
            return Ok(None);
        }
        Err(LockError::NotWaiting)
    }

    /// True only for the task's **current** fence of this boot on this project.
    pub fn check_fence(&self, task: &TaskId, project: &str, fence: Fence) -> bool {
        fence.boot_nonce == self.boot_nonce
            && self.projects.get(project).is_some_and(|l| {
                l.holders
                    .iter()
                    .any(|h| h.task == *task && h.fence == fence)
            })
    }

    /// The parent (a holder of `project`) hands its lock to `child`, which must hold or wait for
    /// nothing. The parent's fence stops being valid (it goes to `waiting_child`); the child
    /// gets a new fence in the parent's mode. When the child releases, the parent gets the lock
    /// back with another new fence (see [`Self::release`]).
    pub fn handoff(
        &mut self,
        parent: &TaskId,
        child: &TaskId,
        project: &str,
    ) -> Result<Fence, LockError> {
        if parent == child || self.task_project.contains_key(child) {
            return Err(LockError::OnePerTask);
        }
        let lock = self.projects.get_mut(project).ok_or(LockError::NotHolder)?;
        let i = lock
            .holders
            .iter()
            .position(|h| h.task == *parent)
            .ok_or(LockError::NotHolder)?;
        let fence = next_fence(&mut self.last_n, self.boot_nonce)?;
        let h = lock.holders.remove(i);
        lock.suspended.push(Suspended {
            task: h.task,
            mode: h.mode,
            child: child.clone(),
        });
        lock.holders.push(Holder {
            task: child.clone(),
            mode: h.mode,
            fence,
        });
        self.task_project.insert(child.clone(), project.to_owned());
        Ok(fence)
    }

    /// Give up whatever `task` holds, waits for or has handed off. Idempotent: a task with
    /// nothing gets an empty tick. A child's release returns the lock to its suspended parent;
    /// a suspended parent's release (cancel) passes its claim on to its own parent, if any.
    pub fn release(&mut self, task: &TaskId, now_ms: u64) -> Result<LockTick, LockError> {
        self.timed_out.remove(task);
        let mut tick = LockTick::default();
        let Some(project) = self.task_project.remove(task) else {
            return Ok(tick);
        };
        if let Some(lock) = self.projects.get_mut(&project) {
            let was_holder = lock.holders.iter().any(|h| h.task == *task);
            if was_holder {
                // Fence before touching the holders. (`Exhausted` needs 2^64 fences in one boot.)
                let restore = lock.suspended.iter().position(|s| s.child == *task);
                let fence = match restore {
                    Some(_) => Some(next_fence(&mut self.last_n, self.boot_nonce)?),
                    None => None,
                };
                lock.holders.retain(|h| h.task != *task);
                if let (Some(i), Some(fence)) = (restore, fence) {
                    let s = lock.suspended.remove(i);
                    tick.granted.push((s.task.clone(), fence));
                    lock.holders.push(Holder {
                        task: s.task,
                        mode: s.mode,
                        fence,
                    });
                }
            }
            lock.waiters.retain(|w| w.task != *task);
            if let Some(i) = lock.suspended.iter().position(|s| s.task == *task) {
                let gone = lock.suspended.remove(i);
                for s in lock.suspended.iter_mut().filter(|s| s.child == *task) {
                    s.child = gone.child.clone();
                }
            }
            pump(lock, now_ms, &mut self.last_n, self.boot_nonce, &mut tick)?;
        }
        self.after_tick(&tick);
        Ok(tick)
    }

    /// Time-driven step: drop expired waiters (they get [`LockError::Timeout`] from
    /// [`Self::poll`]) and grant what that unblocks. Call it periodically.
    pub fn expire(&mut self, now_ms: u64) -> Result<LockTick, LockError> {
        let mut tick = LockTick::default();
        for lock in self.projects.values_mut() {
            pump(lock, now_ms, &mut self.last_n, self.boot_nonce, &mut tick)?;
        }
        self.after_tick(&tick);
        Ok(tick)
    }

    fn after_tick(&mut self, tick: &LockTick) {
        for t in &tick.timed_out {
            self.task_project.remove(t);
            self.timed_out.insert(t.clone());
        }
        self.projects.retain(|_, l| !l.is_empty());
    }

    /// No two holders conflict and every listed task is mapped to its project exactly once.
    #[cfg(test)]
    fn invariant_ok(&self) -> bool {
        let mut listed = 0usize;
        for (p, l) in &self.projects {
            let writers = l
                .holders
                .iter()
                .filter(|h| h.mode == Mode::ReadWrite)
                .count();
            if writers > 1 || (writers == 1 && l.holders.len() != 1) {
                return false;
            }
            let tasks = l
                .holders
                .iter()
                .map(|h| &h.task)
                .chain(l.suspended.iter().map(|s| &s.task))
                .chain(l.waiters.iter().map(|w| &w.task));
            for t in tasks {
                listed += 1;
                if self.task_project.get(t) != Some(p) {
                    return false;
                }
            }
        }
        listed == self.task_project.len()
    }
}

// ---------------------------------------------------------------------------------------------
// Action digest
// ---------------------------------------------------------------------------------------------

/// Limits bound into an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionLimits {
    pub max_runtime_ms: u64,
    pub max_result_bytes: u64,
}

/// Every field of one delegated action that an approval covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionFields {
    pub task_id: String,
    pub root_task_id: String,
    /// `None` for a root task (JSON `null`).
    pub parent_task_id: Option<String>,
    /// Handle of the delegating agent (or the caller's chosen label for an owner task).
    pub from: String,
    /// Handle of the target agent.
    pub to: String,
    pub to_profile_digest: [u8; 32],
    pub project_id: String,
    pub project_file_id: String,
    pub root_revision: u64,
    pub mode: Mode,
    pub instruction_sha256: [u8; 32],
    pub limits: ActionLimits,
}

enum Json {
    Str(String),
    U64(u64),
    Null,
    Obj(Vec<(&'static str, Json)>),
}

/// Canonical form: keys sorted by bytes, no whitespace, integers in decimal, strings with only
/// `"`, `\` and U+0000..U+001F escaped (`\"`, `\\`, `\u00xx` lowercase), everything else raw
/// UTF-8.
fn write_json(v: &Json, out: &mut String) {
    match v {
        Json::Str(s) => write_json_str(s, out),
        Json::U64(n) => out.push_str(&n.to_string()),
        Json::Null => out.push_str("null"),
        Json::Obj(fields) => {
            let mut sorted: Vec<&(&'static str, Json)> = fields.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_str(k, out);
                out.push(':');
                write_json(v, out);
            }
            out.push('}');
        }
    }
}

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn canonical(v: &Json) -> String {
    let mut out = String::new();
    write_json(v, &mut out);
    out
}

/// The canonical JSON of an action (see [`action_digest`]). Digests are `sha256:` + lowercase
/// hex; `mode` is `ro`/`rw`; `limits` is `{maxResultBytes, maxRuntimeMs}`.
pub fn canonical_action_json(a: &ActionFields) -> String {
    canonical(&Json::Obj(vec![
        ("taskId", Json::Str(a.task_id.clone())),
        ("rootTaskId", Json::Str(a.root_task_id.clone())),
        (
            "parentTaskId",
            a.parent_task_id.clone().map_or(Json::Null, Json::Str),
        ),
        ("from", Json::Str(a.from.clone())),
        ("to", Json::Str(a.to.clone())),
        (
            "toProfileDigest",
            Json::Str(text_digest_hex(&a.to_profile_digest)),
        ),
        ("projectId", Json::Str(a.project_id.clone())),
        ("projectFileId", Json::Str(a.project_file_id.clone())),
        ("rootRevision", Json::U64(a.root_revision)),
        ("mode", Json::Str(a.mode.as_str().to_owned())),
        (
            "instructionSha256",
            Json::Str(text_digest_hex(&a.instruction_sha256)),
        ),
        (
            "limits",
            Json::Obj(vec![
                ("maxRuntimeMs", Json::U64(a.limits.max_runtime_ms)),
                ("maxResultBytes", Json::U64(a.limits.max_result_bytes)),
            ]),
        ),
    ]))
}

/// SHA-256 of [`canonical_action_json`]. Stored when the approval is asked for and recomputed
/// from live data right before the task is queued ([`verify_action_digest`]).
pub fn action_digest(a: &ActionFields) -> [u8; 32] {
    sha256(canonical_action_json(a).as_bytes())
}

/// Something bound by the approval changed since it was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("approval stale")]
pub struct ApprovalStale;

impl ApprovalStale {
    pub fn code(self) -> &'static str {
        "approval.stale"
    }
}

pub fn verify_action_digest(stored: &[u8; 32], recomputed: &[u8; 32]) -> Result<(), ApprovalStale> {
    if stored == recomputed {
        Ok(())
    } else {
        Err(ApprovalStale)
    }
}

// ---------------------------------------------------------------------------------------------
// Approval challenges of the gated kinds (approve-v1 signing input unchanged)
// ---------------------------------------------------------------------------------------------

/// Instruction bytes shown in a `delegation.approve` text; the rest is bound by hash.
pub const DELEGATION_TEXT_INSTRUCTION_BYTES: usize = 2048;
/// Instructions up to this size are inlined in a `schedule.approve` text.
pub const SCHEDULE_INLINE_INSTRUCTION_BYTES: usize = 1024;
/// Prefix shown for a longer schedule instruction.
pub const SCHEDULE_INSTRUCTION_PREFIX_BYTES: usize = 512;
pub const MAX_SCHEDULE_RULE_BYTES: usize = 256;
pub const CONFIRM_QUESTION_BYTES: usize = 4096;
pub const MAX_CONFIRM_ANSWERS: usize = 4;
pub const MAX_CONFIRM_ANSWER_BYTES: usize = 32;

/// The longest prefix of `s` that is at most `max` bytes and ends on a char boundary.
fn utf8_prefix(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

/// Where the challenge goes and which room/lane it belongs to.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalScope<'a> {
    pub bridge_id: &'a str,
    pub device_id: &'a str,
    pub room_id: &'a str,
    pub session_id: &'a str,
    pub generation: u64,
}

/// The agent the approval is about (target of a delegation or schedule, asker of a confirm).
#[derive(Debug, Clone, Copy)]
pub struct ApprovalAgent<'a> {
    /// The agent's display name (challenge `target`).
    pub name: &'a str,
    pub profile_id: &'a str,
    pub profile_digest: [u8; 32],
    pub project: &'a ProjectName,
}

/// A binding plus the exact text it was built from (needed by `ChallengeBook::issue`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub binding: ChallengeBinding,
    pub text: String,
}

/// `cwd` of the gated kinds: `project:<name>`, never a path.
pub fn project_cwd(project: &ProjectName) -> String {
    format!("project:{}", project.as_str())
}

fn approval_request(
    scope: &ApprovalScope<'_>,
    kind: ChallengeKind,
    request_id: &str,
    agent: &ApprovalAgent<'_>,
    text: String,
) -> Result<ApprovalRequest, RoomError> {
    if text.len() > MAX_COMMAND_TEXT_BYTES || agent.name.is_empty() {
        return Err(RoomError::Invalid);
    }
    let binding = ChallengeBinding {
        bridge_id: scope.bridge_id.to_owned(),
        device_id: scope.device_id.to_owned(),
        request_id: request_id.to_owned(),
        kind,
        room_id: scope.room_id.to_owned(),
        session_id: scope.session_id.to_owned(),
        generation: scope.generation,
        target: agent.name.to_owned(),
        profile_id: agent.profile_id.to_owned(),
        profile_digest: agent.profile_digest,
        cwd: project_cwd(agent.project),
        key_id: None,
        key_fingerprint: None,
        host_key: None,
        text_digest: sha256(text.as_bytes()),
    };
    Ok(ApprovalRequest { binding, text })
}

/// What a `delegation.approve` shows and binds.
#[derive(Debug, Clone, Copy)]
pub struct DelegationApproval<'a> {
    /// `requestId` of the challenge.
    pub task_id: &'a TaskId,
    pub from: &'a AgentHandle,
    /// The new task's depth (root = 0).
    pub depth: u32,
    pub mode: Mode,
    pub instruction: &'a str,
    /// [`action_digest`] of the action; its hex is part of the signed text.
    pub action_digest: [u8; 32],
}

/// A line break in the instruction as [`delegation_text`] renders it: `\r\n` (one break), `\n`,
/// `\r`, U+000B, U+000C, U+0085, U+2028, U+2029.
fn is_line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | '\u{0b}' | '\u{0c}' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

/// The lines of `s`, split at every [`is_line_break`] (`\r\n` counts once).
fn instruction_lines(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if is_line_break(c) {
            out.push(s.get(start..i).unwrap_or(""));
            let mut end = i + c.len_utf8();
            if c == '\r'
                && let Some(&(j, '\n')) = chars.peek()
            {
                chars.next();
                end = j + 1;
            }
            start = end;
        }
    }
    out.push(s.get(start..).unwrap_or(""));
    out
}

/// Whether a **delegated** instruction may be shown in a signed `delegation.approve` text
/// without changing what the owner reads: no control character but `\n` and `\t` (so no `\r`,
/// which a terminal would also take as Enter), no Unicode line or paragraph separator, and no
/// bidirectional formatting character (which could reorder a line on screen). The orchestrator
/// refuses any other delegated instruction (`proto.invalid`).
pub fn delegation_instruction_ok(s: &str) -> bool {
    !s.chars().any(|c| {
        (c.is_control() && c != '\n' && c != '\t')
            || matches!(
                c,
                '\u{2028}'
                    | '\u{2029}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{061c}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            )
    })
}

/// Text (delegation text v2):
///
/// ```text
/// [from @a · depth n · mode rw]
/// [instruction <total bytes> bytes]
/// > <instruction line 1>
/// > <instruction line 2>
/// [… <total bytes> bytes · sha256:<hex>]     (only when the instruction was cut)
/// [action sha256:<hex>]
/// ```
///
/// The instruction shown is its first [`DELEGATION_TEXT_INSTRUCTION_BYTES`] (cut on a char
/// boundary), split at every line break ([`is_line_break`]; `\r\n` once) and each line prefixed
/// with `> `, so no line of the instruction can ever look like the Bridge's own `[from …]`,
/// `[…]` or `[action …]` lines. Lines are joined with `\n`; there is no trailing newline after
/// the `[action …]` line. Deterministic for every input.
pub fn delegation_text(d: &DelegationApproval<'_>) -> String {
    let mut text = format!(
        "[from @{} \u{b7} depth {} \u{b7} mode {}]\n[instruction {} bytes]\n",
        d.from.as_str(),
        d.depth,
        d.mode.as_str(),
        d.instruction.len()
    );
    let prefix = utf8_prefix(d.instruction, DELEGATION_TEXT_INSTRUCTION_BYTES);
    for line in instruction_lines(prefix) {
        text.push_str("> ");
        text.push_str(line);
        text.push('\n');
    }
    if prefix.len() < d.instruction.len() {
        text.push_str(&format!(
            "[\u{2026} {} bytes \u{b7} {}]\n",
            d.instruction.len(),
            text_digest_hex(&sha256(d.instruction.as_bytes()))
        ));
    }
    text.push_str(&format!("[action {}]", text_digest_hex(&d.action_digest)));
    text
}

/// `delegation.approve`: `target` = the target agent, `profileId`/`profileDigest` = its
/// execution profile, `cwd` = `project:<name>`, `requestId` = the task id.
pub fn delegation_approval(
    scope: &ApprovalScope<'_>,
    target: &ApprovalAgent<'_>,
    d: &DelegationApproval<'_>,
) -> Result<ApprovalRequest, RoomError> {
    approval_request(
        scope,
        ChallengeKind::DelegationApprove,
        d.task_id.as_str(),
        target,
        delegation_text(d),
    )
}

/// A schedule as the owner approves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleSpec {
    pub schedule_id: String,
    pub agent: String,
    pub project: String,
    pub mode: Mode,
    /// The normalized recurrence rule, as the Bridge stores it (single line, at most
    /// [`MAX_SCHEDULE_RULE_BYTES`]).
    pub rule: String,
    pub max_runtime_ms: u64,
    pub instruction: String,
}

/// Normalized schedule JSON (same canonical form as [`canonical_action_json`]). Keys:
/// `agent, maxRuntimeMs, mode, project, rule, scheduleId` and either `instruction` (up to
/// [`SCHEDULE_INLINE_INSTRUCTION_BYTES`]) or `instructionBytes, instructionPrefix,
/// instructionSha256`. `None` for a rule that is empty, too long or has control characters.
pub fn schedule_text(s: &ScheduleSpec) -> Option<String> {
    if s.rule.is_empty()
        || s.rule.len() > MAX_SCHEDULE_RULE_BYTES
        || s.rule.chars().any(char::is_control)
    {
        return None;
    }
    let mut fields = vec![
        ("scheduleId", Json::Str(s.schedule_id.clone())),
        ("agent", Json::Str(s.agent.clone())),
        ("project", Json::Str(s.project.clone())),
        ("mode", Json::Str(s.mode.as_str().to_owned())),
        ("rule", Json::Str(s.rule.clone())),
        ("maxRuntimeMs", Json::U64(s.max_runtime_ms)),
    ];
    if s.instruction.len() <= SCHEDULE_INLINE_INSTRUCTION_BYTES {
        fields.push(("instruction", Json::Str(s.instruction.clone())));
    } else {
        let prefix = utf8_prefix(&s.instruction, SCHEDULE_INSTRUCTION_PREFIX_BYTES);
        fields.push(("instructionPrefix", Json::Str(prefix.to_owned())));
        fields.push((
            "instructionSha256",
            Json::Str(text_digest_hex(&sha256(s.instruction.as_bytes()))),
        ));
        fields.push(("instructionBytes", Json::U64(s.instruction.len() as u64)));
    }
    Some(canonical(&Json::Obj(fields)))
}

/// `schedule.approve`: `target` = the agent, `cwd` = `project:<name>`, text = [`schedule_text`].
pub fn schedule_approval(
    scope: &ApprovalScope<'_>,
    request_id: &str,
    agent: &ApprovalAgent<'_>,
    spec: &ScheduleSpec,
) -> Result<ApprovalRequest, RoomError> {
    let text = schedule_text(spec).ok_or(RoomError::Invalid)?;
    approval_request(
        scope,
        ChallengeKind::ScheduleApprove,
        request_id,
        agent,
        text,
    )
}

/// Allowed answers of an `agent.confirm`: 1..=[`MAX_CONFIRM_ANSWERS`], distinct, each 1..=
/// [`MAX_CONFIRM_ANSWER_BYTES`] bytes without control characters, `|`, `[` or `]`.
pub fn valid_confirm_answers(allowed: &[&str]) -> bool {
    let ok_one = |a: &str| {
        !a.is_empty()
            && a.len() <= MAX_CONFIRM_ANSWER_BYTES
            && !a
                .chars()
                .any(|c| c.is_control() || matches!(c, '|' | '[' | ']'))
    };
    !allowed.is_empty()
        && allowed.len() <= MAX_CONFIRM_ANSWERS
        && allowed.iter().copied().all(ok_one)
        && allowed
            .iter()
            .enumerate()
            .all(|(i, a)| !allowed[..i].contains(a))
}

/// Text: `[@asker asks]`, the question (first [`CONFIRM_QUESTION_BYTES`]), `[answers: a | b]`,
/// `[answer: a]`. The challenge is issued for the answer the owner picked, so the signature
/// binds that answer. `None` if the answers are invalid or `chosen` is not one of them.
pub fn confirm_text(
    asker: &AgentHandle,
    question: &str,
    allowed: &[&str],
    chosen: &str,
) -> Option<String> {
    if !valid_confirm_answers(allowed) || !allowed.contains(&chosen) {
        return None;
    }
    Some(format!(
        "[@{} asks]\n{}\n[answers: {}]\n[answer: {}]",
        asker.as_str(),
        utf8_prefix(question, CONFIRM_QUESTION_BYTES),
        allowed.join(" | "),
        chosen
    ))
}

/// `agent.confirm`: `target` = the asking agent, `cwd` = `project:<name>`, text =
/// [`confirm_text`].
pub fn confirm_approval(
    scope: &ApprovalScope<'_>,
    request_id: &str,
    agent: &ApprovalAgent<'_>,
    asker: &AgentHandle,
    question: &str,
    allowed: &[&str],
    chosen: &str,
) -> Result<ApprovalRequest, RoomError> {
    let text = confirm_text(asker, question, allowed, chosen).ok_or(RoomError::Invalid)?;
    approval_request(scope, ChallengeKind::AgentConfirm, request_id, agent, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tid(s: &str) -> TaskId {
        TaskId::new(s)
    }

    fn subject(id: &str, parent: Option<&str>) -> TaskSubject {
        TaskSubject {
            id: tid(id),
            parent: parent.map(tid),
        }
    }

    const ALL_REASONS: [Reason; 19] = [
        Reason::Request,
        Reason::ApprovalExpired,
        Reason::BridgeRestart,
        Reason::WriteUnknown,
        Reason::WriteAck,
        Reason::WriteFailed,
        Reason::ScheduleDeleted,
        Reason::LaneIdle,
        Reason::MaxRuntime,
        Reason::ProcessExit,
        Reason::PromptDetected,
        Reason::PromptAnswered,
        Reason::Handoff,
        Reason::ChildFinished,
        Reason::LockTimeout,
        Reason::Final,
        Reason::OwnerMark,
        Reason::WaitTimeout,
        Reason::ParentEnded,
    ];

    /// Every actor variant, for subject `t2` with parent `t1`: own run token, parent token, and
    /// tokens of unrelated tasks.
    fn all_actors() -> Vec<Actor> {
        let v = vec![
            Actor::Orchestrator,
            Actor::OwnerDevice,
            Actor::Pc,
            Actor::ParentRun(tid("t1")),
            Actor::ParentRun(tid("t9")),
            Actor::RunToken(tid("t2")),
            Actor::RunToken(tid("t9")),
            Actor::System,
        ];
        // Stops compiling when an actor is added: each new one needs its provenance reviewed
        // (it must be an authenticated control path, never message text).
        for a in &v {
            match a {
                Actor::Orchestrator
                | Actor::OwnerDevice
                | Actor::Pc
                | Actor::ParentRun(_)
                | Actor::RunToken(_)
                | Actor::System => {}
            }
        }
        v
    }

    fn t2() -> TaskSubject {
        subject("t2", Some("t1"))
    }

    fn ok(from: TaskState, to: TaskState, actor: Actor, reason: Reason) {
        assert_eq!(
            transition(&t2(), from, to, &actor, reason),
            Ok(()),
            "{} -> {} by {actor:?} ({reason:?})",
            from.as_str(),
            to.as_str()
        );
    }

    fn err(from: TaskState, to: TaskState, actor: Actor, reason: Reason, e: TransitionError) {
        assert_eq!(
            transition(&t2(), from, to, &actor, reason),
            Err(e),
            "{} -> {} by {actor:?} ({reason:?})",
            from.as_str(),
            to.as_str()
        );
    }

    use Reason as R;
    use TaskState as S;
    use TransitionError as E;

    #[test]
    fn terminal_states() {
        let terminal: Vec<TaskState> = S::ALL.into_iter().filter(|s| s.is_terminal()).collect();
        assert_eq!(
            terminal,
            vec![
                S::Succeeded,
                S::OutputReady,
                S::Failed,
                S::TimedOut,
                S::Cancelled,
                S::Rejected
            ]
        );
    }

    #[test]
    fn terminal_never_changes() {
        for from in S::ALL.into_iter().filter(|s| s.is_terminal()) {
            for to in S::ALL {
                for a in all_actors() {
                    for r in ALL_REASONS {
                        err(from, to, a.clone(), r, E::AlreadyTerminal);
                    }
                }
            }
        }
    }

    #[test]
    fn draft_and_approval() {
        ok(
            S::Draft,
            S::PendingApproval,
            Actor::Orchestrator,
            R::Request,
        );
        ok(S::Draft, S::Queued, Actor::Orchestrator, R::Request);
        err(
            S::Draft,
            S::Queued,
            Actor::OwnerDevice,
            R::Request,
            E::ActorDenied,
        );
        err(
            S::Draft,
            S::Queued,
            Actor::RunToken(tid("t2")),
            R::Request,
            E::ActorDenied,
        );
        err(
            S::Draft,
            S::Running,
            Actor::Orchestrator,
            R::Request,
            E::Illegal,
        );
        for a in [Actor::OwnerDevice, Actor::Pc] {
            ok(S::PendingApproval, S::Queued, a.clone(), R::Request);
            ok(S::PendingApproval, S::Rejected, a, R::Request);
        }
        err(
            S::PendingApproval,
            S::Queued,
            Actor::Orchestrator,
            R::Request,
            E::ActorDenied,
        );
        err(
            S::PendingApproval,
            S::Queued,
            Actor::System,
            R::Request,
            E::ActorDenied,
        );
        err(
            S::PendingApproval,
            S::Queued,
            Actor::ParentRun(tid("t1")),
            R::Request,
            E::ActorDenied,
        );
        ok(
            S::PendingApproval,
            S::Rejected,
            Actor::System,
            R::ApprovalExpired,
        );
        err(
            S::PendingApproval,
            S::Rejected,
            Actor::System,
            R::Request,
            E::ReasonMismatch,
        );
    }

    #[test]
    fn dispatch_path() {
        ok(S::Queued, S::WaitingLock, Actor::Orchestrator, R::Request);
        ok(
            S::WaitingLock,
            S::Dispatching,
            Actor::Orchestrator,
            R::Request,
        );
        err(
            S::Queued,
            S::Dispatching,
            Actor::Orchestrator,
            R::Request,
            E::Illegal,
        );
        err(
            S::WaitingLock,
            S::Dispatching,
            Actor::Pc,
            R::Request,
            E::ActorDenied,
        );
        ok(S::Dispatching, S::Running, Actor::Orchestrator, R::WriteAck);
        err(
            S::Dispatching,
            S::Running,
            Actor::Orchestrator,
            R::Request,
            E::ReasonMismatch,
        );
        err(
            S::Dispatching,
            S::Running,
            Actor::RunToken(tid("t2")),
            R::WriteAck,
            E::ActorDenied,
        );
        ok(
            S::WaitingLock,
            S::Failed,
            Actor::Orchestrator,
            R::LockTimeout,
        );
        ok(
            S::Dispatching,
            S::Failed,
            Actor::Orchestrator,
            R::WriteFailed,
        );
        err(
            S::Dispatching,
            S::Failed,
            Actor::Orchestrator,
            R::WriteUnknown,
            E::ReasonMismatch,
        );
    }

    #[test]
    fn restart_and_hold() {
        for from in [
            S::Dispatching,
            S::Running,
            S::AwaitingApproval,
            S::WaitingChild,
        ] {
            ok(from, S::NeedsConfirmation, Actor::System, R::BridgeRestart);
            ok(from, S::NeedsConfirmation, Actor::System, R::WriteUnknown);
            err(
                from,
                S::NeedsConfirmation,
                Actor::System,
                R::Request,
                E::ReasonMismatch,
            );
            err(
                from,
                S::NeedsConfirmation,
                Actor::Orchestrator,
                R::WriteUnknown,
                E::ActorDenied,
            );
        }
        for from in [S::Queued, S::WaitingLock, S::PendingApproval] {
            ok(from, S::Held, Actor::System, R::BridgeRestart);
            ok(from, S::Held, Actor::OwnerDevice, R::Request);
            ok(from, S::Held, Actor::Pc, R::Request);
            err(from, S::Held, Actor::System, R::Request, E::ReasonMismatch);
            err(
                from,
                S::Held,
                Actor::Orchestrator,
                R::Request,
                E::ActorDenied,
            );
        }
        ok(S::Held, S::Queued, Actor::OwnerDevice, R::Request);
        ok(S::Held, S::Queued, Actor::Pc, R::Request);
        for a in [
            Actor::Orchestrator,
            Actor::System,
            Actor::ParentRun(tid("t1")),
        ] {
            err(S::Held, S::Queued, a, R::Request, E::ActorDenied);
        }
        ok(S::NeedsConfirmation, S::Queued, Actor::Pc, R::Request);
        ok(
            S::NeedsConfirmation,
            S::Succeeded,
            Actor::OwnerDevice,
            R::OwnerMark,
        );
        ok(S::NeedsConfirmation, S::Failed, Actor::Pc, R::OwnerMark);
        err(
            S::NeedsConfirmation,
            S::Running,
            Actor::Pc,
            R::Request,
            E::Illegal,
        );
        err(
            S::NeedsConfirmation,
            S::Queued,
            Actor::Orchestrator,
            R::Request,
            E::ActorDenied,
        );
    }

    #[test]
    fn running_outcomes() {
        ok(
            S::Running,
            S::Succeeded,
            Actor::RunToken(tid("t2")),
            R::Final,
        );
        err(
            S::Running,
            S::Succeeded,
            Actor::RunToken(tid("t9")),
            R::Final,
            E::ActorDenied,
        );
        err(
            S::Running,
            S::Succeeded,
            Actor::RunToken(tid("t2")),
            R::Request,
            E::ReasonMismatch,
        );
        err(
            S::Running,
            S::Succeeded,
            Actor::ParentRun(tid("t1")),
            R::Final,
            E::ActorDenied,
        );
        ok(S::Running, S::Succeeded, Actor::OwnerDevice, R::OwnerMark);
        ok(S::Running, S::Succeeded, Actor::Pc, R::OwnerMark);
        err(
            S::Running,
            S::Succeeded,
            Actor::Orchestrator,
            R::LaneIdle,
            E::ActorDenied,
        );
        ok(S::Running, S::OutputReady, Actor::Orchestrator, R::LaneIdle);
        err(
            S::Running,
            S::OutputReady,
            Actor::RunToken(tid("t2")),
            R::LaneIdle,
            E::ActorDenied,
        );
        ok(S::Running, S::TimedOut, Actor::Orchestrator, R::MaxRuntime);
        err(
            S::Running,
            S::TimedOut,
            Actor::Orchestrator,
            R::LaneIdle,
            E::ReasonMismatch,
        );
        ok(S::Running, S::Failed, Actor::Orchestrator, R::ProcessExit);
        // `onPrompt: fail` of a schedule: the prompt ends the task (orchestrator only).
        ok(
            S::Running,
            S::Failed,
            Actor::Orchestrator,
            R::PromptDetected,
        );
        for a in [Actor::System, Actor::Pc, Actor::RunToken(tid("t2"))] {
            err(S::Running, S::Failed, a, R::PromptDetected, E::ActorDenied);
        }
        err(
            S::AwaitingApproval,
            S::Failed,
            Actor::Orchestrator,
            R::PromptDetected,
            E::ReasonMismatch,
        );
        ok(
            S::Running,
            S::AwaitingApproval,
            Actor::Orchestrator,
            R::PromptDetected,
        );
        ok(
            S::AwaitingApproval,
            S::Running,
            Actor::OwnerDevice,
            R::PromptAnswered,
        );
        let own = Actor::RunToken(tid("t2"));
        err(
            S::AwaitingApproval,
            S::Running,
            own,
            R::PromptAnswered,
            E::ActorDenied,
        );
        ok(S::Running, S::WaitingChild, Actor::Orchestrator, R::Handoff);
        ok(
            S::WaitingChild,
            S::Running,
            Actor::Orchestrator,
            R::ChildFinished,
        );
        let parent = Actor::ParentRun(tid("t1"));
        err(
            S::WaitingChild,
            S::Running,
            parent,
            R::ChildFinished,
            E::ActorDenied,
        );
    }

    /// A prompt nobody answers and a child that never comes back are waited for a bounded time
    /// only: the system ends them `timed_out{wait_timeout}`; the process may end meanwhile
    /// (`failed{process_exit}`). Nobody else, no other reason.
    #[test]
    fn bounded_waits_end() {
        for from in [S::AwaitingApproval, S::WaitingChild] {
            ok(from, S::TimedOut, Actor::System, R::WaitTimeout);
            err(
                from,
                S::TimedOut,
                Actor::System,
                R::MaxRuntime,
                E::ReasonMismatch,
            );
            for a in [
                Actor::Orchestrator,
                Actor::OwnerDevice,
                Actor::Pc,
                Actor::RunToken(tid("t2")),
                Actor::ParentRun(tid("t1")),
            ] {
                err(from, S::TimedOut, a, R::WaitTimeout, E::ActorDenied);
            }
            ok(from, S::Failed, Actor::Orchestrator, R::ProcessExit);
            err(
                from,
                S::Failed,
                Actor::Orchestrator,
                R::WaitTimeout,
                E::ReasonMismatch,
            );
            err(
                from,
                S::Failed,
                Actor::RunToken(tid("t2")),
                R::ProcessExit,
                E::ActorDenied,
            );
        }
        // Not from anywhere else.
        err(
            S::Queued,
            S::TimedOut,
            Actor::System,
            R::WaitTimeout,
            E::Illegal,
        );
        err(
            S::Running,
            S::TimedOut,
            Actor::System,
            R::WaitTimeout,
            E::ActorDenied,
        );
    }

    #[test]
    fn cancel_rules() {
        for from in S::ALL.into_iter().filter(|s| !s.is_terminal()) {
            ok(from, S::Cancelled, Actor::OwnerDevice, R::Request);
            ok(from, S::Cancelled, Actor::Pc, R::Request);
            // Its parent's run may cancel it; a grandparent's or stranger's may not.
            ok(from, S::Cancelled, Actor::ParentRun(tid("t1")), R::Request);
            err(
                from,
                S::Cancelled,
                Actor::ParentRun(tid("t9")),
                R::Request,
                E::ActorDenied,
            );
            err(
                from,
                S::Cancelled,
                Actor::ParentRun(tid("t2")),
                R::Request,
                E::ActorDenied,
            );
            ok(from, S::Cancelled, Actor::System, R::ScheduleDeleted);
            // An orphan of a parent that ended while waiting for it (system only).
            ok(from, S::Cancelled, Actor::System, R::ParentEnded);
            for a in [
                Actor::Orchestrator,
                Actor::RunToken(tid("t2")),
                Actor::ParentRun(tid("t9")),
            ] {
                err(from, S::Cancelled, a, R::ParentEnded, E::ActorDenied);
            }
            err(
                from,
                S::Cancelled,
                Actor::System,
                R::BridgeRestart,
                E::ReasonMismatch,
            );
            err(
                from,
                S::Cancelled,
                Actor::Orchestrator,
                R::Request,
                E::ActorDenied,
            );
            err(
                from,
                S::Cancelled,
                Actor::RunToken(tid("t2")),
                R::Request,
                E::ActorDenied,
            );
        }
        // A root task has no parent: no run token can cancel it.
        let root = subject("t1", None);
        assert_eq!(
            transition(
                &root,
                S::Running,
                S::Cancelled,
                &Actor::ParentRun(tid("t1")),
                R::Request
            ),
            Err(E::ActorDenied)
        );
    }

    #[test]
    fn same_state_is_illegal() {
        for s in S::ALL.into_iter().filter(|s| !s.is_terminal()) {
            for a in all_actors() {
                err(s, s, a, R::Request, E::Illegal);
            }
        }
    }

    /// Cancel and complete race: whichever commits first wins, the other gets
    /// `AlreadyTerminal`, in both orders. A duplicate of the same terminal transition too.
    #[test]
    fn concurrent_cancel_vs_complete_first_commit_wins() {
        let mut a = Task::new(t2(), S::Running);
        assert_eq!(
            a.apply(S::Cancelled, &Actor::OwnerDevice, R::Request),
            Ok(S::Running)
        );
        assert_eq!(
            a.apply(S::Succeeded, &Actor::RunToken(tid("t2")), R::Final),
            Err(E::AlreadyTerminal)
        );
        assert_eq!(a.state(), S::Cancelled);

        let mut b = Task::new(t2(), S::Running);
        assert_eq!(
            b.apply(S::Succeeded, &Actor::RunToken(tid("t2")), R::Final),
            Ok(S::Running)
        );
        assert_eq!(
            b.apply(S::Cancelled, &Actor::OwnerDevice, R::Request),
            Err(E::AlreadyTerminal)
        );
        assert_eq!(
            b.apply(S::Succeeded, &Actor::RunToken(tid("t2")), R::Final),
            Err(E::AlreadyTerminal),
            "duplicate terminal transition"
        );
        assert_eq!(b.state(), S::Succeeded);

        // A refused transition changes nothing.
        let mut c = Task::new(t2(), S::Running);
        assert_eq!(
            c.apply(S::Succeeded, &Actor::RunToken(tid("t9")), R::Final),
            Err(E::ActorDenied)
        );
        assert_eq!(c.state(), S::Running);
    }

    /// Agent text is not an actor: `Actor` cannot be parsed or deserialized from text (checked
    /// at compile time: if `Actor` implemented any of these traits the call below would be
    /// ambiguous and the crate would not compile), and the variant list is exhaustive (see
    /// `all_actors`). The only run-side actors are token-bound and scoped: `RunToken` to its
    /// own task, `ParentRun` to its own children.
    #[test]
    fn agent_text_is_never_an_actor() {
        trait AmbiguousIfImpl<A> {
            fn some_item() {}
        }
        impl<T> AmbiguousIfImpl<()> for T {}
        {
            #[allow(dead_code)]
            struct FromStrImpl;
            impl<T: std::str::FromStr> AmbiguousIfImpl<FromStrImpl> for T {}
        }
        {
            #[allow(dead_code)]
            struct FromStrRef;
            impl<T: for<'a> From<&'a str>> AmbiguousIfImpl<FromStrRef> for T {}
        }
        {
            #[allow(dead_code)]
            struct FromString;
            impl<T: From<String>> AmbiguousIfImpl<FromString> for T {}
        }
        {
            #[allow(dead_code)]
            struct Deser;
            impl<T: for<'de> serde::Deserialize<'de>> AmbiguousIfImpl<Deser> for T {}
        }
        let _ = <Actor as AmbiguousIfImpl<_>>::some_item;

        // No transition at all is open to a token of an unrelated task.
        let stranger = [Actor::RunToken(tid("t9")), Actor::ParentRun(tid("t9"))];
        for from in S::ALL {
            for to in S::ALL {
                for a in &stranger {
                    for r in ALL_REASONS {
                        assert!(transition(&t2(), from, to, a, r).is_err());
                    }
                }
            }
        }
    }

    #[test]
    fn recover_table() {
        use TaskOrigin as O;
        let table = [
            (S::Draft, O::Owner, S::Draft),
            (S::PendingApproval, O::Delegation, S::Held),
            (S::PendingApproval, O::Owner, S::PendingApproval),
            (S::PendingApproval, O::Schedule, S::PendingApproval),
            (S::Queued, O::Owner, S::Held),
            (S::Queued, O::Delegation, S::Held),
            (S::Queued, O::Schedule, S::Held),
            (S::WaitingLock, O::Delegation, S::Held),
            (S::Dispatching, O::Owner, S::NeedsConfirmation),
            (S::Running, O::Delegation, S::NeedsConfirmation),
            (S::AwaitingApproval, O::Owner, S::NeedsConfirmation),
            (S::WaitingChild, O::Owner, S::NeedsConfirmation),
            (S::Held, O::Delegation, S::Held),
            (S::NeedsConfirmation, O::Owner, S::NeedsConfirmation),
            (S::Succeeded, O::Owner, S::Succeeded),
            (S::OutputReady, O::Delegation, S::OutputReady),
            (S::Failed, O::Owner, S::Failed),
            (S::TimedOut, O::Schedule, S::TimedOut),
            (S::Cancelled, O::Delegation, S::Cancelled),
            (S::Rejected, O::Owner, S::Rejected),
        ];
        for (from, origin, want) in table {
            assert_eq!(recover(from, origin), want, "{} {origin:?}", from.as_str());
        }
        // Every change is a legal System/BridgeRestart transition; nothing ends up running.
        for from in S::ALL {
            for origin in [O::Owner, O::Delegation, O::Schedule] {
                let to = recover(from, origin);
                assert!(!matches!(
                    to,
                    S::Running | S::Dispatching | S::Queued | S::WaitingLock
                ));
                if to != from {
                    ok(from, to, Actor::System, R::BridgeRestart);
                }
            }
        }
    }

    // ---- limits and delegation ----

    #[test]
    fn limit_defaults() {
        let l = Limits::default();
        assert_eq!(l.max_depth, 2);
        assert_eq!(l.max_children, 4);
        assert_eq!(l.max_tree, 10);
        assert_eq!(l.tree_budget_ms, 3_600_000);
        assert_eq!(l.default_runtime_ms, 1_800_000);
        assert_eq!(l.max_runtime_ms, 14_400_000);
        assert_eq!(l.max_delegated_running, 2);
        assert_eq!(l.max_waiting_per_agent, 4);
        assert_eq!(l.delegation_calls_per_minute, 6);
        assert_eq!(l.max_instruction_bytes, 16_384);
        assert_eq!(l.max_result_bytes, 32_768);
        assert_eq!(l.runtime_ms(None, u64::MAX), 1_800_000);
        assert_eq!(l.runtime_ms(Some(10 * 3_600_000), u64::MAX), 14_400_000);
        assert_eq!(l.runtime_ms(Some(1_000), u64::MAX), 1_000);
        assert_eq!(l.runtime_ms(None, 60_000), 60_000);
        assert!(l.may_dispatch_delegated(1));
        assert!(!l.may_dispatch_delegated(2));
        assert!(l.result_fits(32_768));
        assert!(!l.result_fits(32_769));
    }

    fn ctx() -> DelegationContext {
        DelegationContext {
            caller_task: tid("t1"),
            caller_agent: "claude".into(),
            ancestor_agents: Vec::new(),
            ancestor_lanes: vec![Lane {
                agent: "claude".into(),
                project: "web".into(),
            }],
            caller_depth: 0,
            caller_children: 0,
            tree_tasks: 1,
            tree_started_ms: 1_000_000,
            now_ms: 1_000_000,
            recent_calls_ms: Vec::new(),
            target_waiting: 0,
            ancestor_locks: Vec::new(),
        }
    }

    fn req() -> DelegationRequest {
        DelegationRequest {
            target_agent: "codex".into(),
            target_project: "web".into(),
            mode: Mode::Read,
            instruction_bytes: 100,
            handoff: false,
        }
    }

    fn check(c: &DelegationContext, r: &DelegationRequest) -> Result<(), &'static str> {
        check_delegation(c, r, &Limits::default()).map_err(DelegationError::code)
    }

    #[test]
    fn delegation_ok_and_each_code() {
        assert_eq!(check(&ctx(), &req()), Ok(()));

        let mut r = req();
        r.target_agent = "claude".into();
        assert_eq!(check(&ctx(), &r), Err("delegation.self"));

        let mut c = ctx();
        c.ancestor_agents = vec!["codex".into()];
        assert_eq!(check(&c, &req()), Err("delegation.cycle"));

        // The (agent, project) lane runs an ancestor task, even if the agent list missed it.
        let mut c = ctx();
        c.ancestor_lanes.push(Lane {
            agent: "codex".into(),
            project: "web".into(),
        });
        assert_eq!(check(&c, &req()), Err("delegation.cycle"));
        let mut r = req();
        r.target_project = "api".into();
        assert_eq!(
            check(&c, &r),
            Ok(()),
            "another project of that agent is fine"
        );

        let mut r = req();
        r.instruction_bytes = 16 * 1024;
        assert_eq!(check(&ctx(), &r), Ok(()));
        r.instruction_bytes += 1;
        assert_eq!(check(&ctx(), &r), Err("delegation.instruction_too_large"));

        let mut c = ctx();
        c.caller_depth = 1;
        assert_eq!(check(&c, &req()), Ok(()));
        c.caller_depth = 2;
        assert_eq!(check(&c, &req()), Err("delegation.depth"));

        let mut c = ctx();
        c.caller_children = 3;
        assert_eq!(check(&c, &req()), Ok(()));
        c.caller_children = 4;
        assert_eq!(check(&c, &req()), Err("delegation.children"));

        let mut c = ctx();
        c.tree_tasks = 9;
        assert_eq!(check(&c, &req()), Ok(()));
        c.tree_tasks = 10;
        assert_eq!(check(&c, &req()), Err("delegation.tree"));

        let mut c = ctx();
        c.now_ms = c.tree_started_ms + 3_600_000 - 1;
        assert_eq!(check(&c, &req()), Ok(()));
        c.now_ms += 1;
        assert_eq!(check(&c, &req()), Err("delegation.budget"));

        let mut c = ctx();
        let now = c.now_ms;
        c.recent_calls_ms = vec![now - 60_000, now - 59_999, now - 50_000, now - 1, now, now];
        assert_eq!(check(&c, &req()), Ok(()), "the oldest left the window");
        c.recent_calls_ms[0] = now - 10;
        assert_eq!(check(&c, &req()), Err("delegation.rate"));

        let mut c = ctx();
        c.target_waiting = 3;
        assert_eq!(check(&c, &req()), Ok(()));
        c.target_waiting = 4;
        assert_eq!(check(&c, &req()), Err("delegation.queue_full"));
    }

    #[test]
    fn delegation_check_order_is_fixed() {
        let mut c = ctx();
        c.ancestor_agents = vec!["codex".into()];
        c.caller_depth = 2;
        c.target_waiting = 99;
        assert_eq!(check(&c, &req()), Err("delegation.cycle"));
        c.ancestor_agents.clear();
        assert_eq!(check(&c, &req()), Err("delegation.depth"));
        c.caller_depth = 0;
        assert_eq!(check(&c, &req()), Err("delegation.queue_full"));
    }

    #[test]
    fn delegation_ancestor_lock() {
        let held = |holder: &str, mode| HeldLock {
            project: "web".into(),
            holder: tid(holder),
            mode,
        };
        let mut w = req();
        w.mode = Mode::ReadWrite;

        // The caller writes "web": a write (or read) child there without handoff fails at once.
        let mut c = ctx();
        c.ancestor_locks = vec![held("t1", Mode::ReadWrite)];
        assert_eq!(check(&c, &w), Err("lock.ancestor_holds"));
        assert_eq!(check(&c, &req()), Err("lock.ancestor_holds"));
        let mut hw = w.clone();
        hw.handoff = true;
        assert_eq!(check(&c, &hw), Ok(()));
        let mut other = w.clone();
        other.target_project = "api".into();
        assert_eq!(check(&c, &other), Ok(()));

        // A grandparent's lock cannot be handed off by the caller.
        let mut c = ctx();
        c.ancestor_locks = vec![held("t0", Mode::ReadWrite)];
        assert_eq!(check(&c, &hw), Err("lock.ancestor_holds"));

        // Reader under reader shares.
        let mut c = ctx();
        c.ancestor_locks = vec![held("t0", Mode::Read)];
        assert_eq!(check(&c, &req()), Ok(()));
        assert_eq!(check(&c, &w), Err("lock.ancestor_holds"));
    }

    #[test]
    fn dag_cycle_check() {
        let e = |a: &str, b: &str| (tid(a), tid(b));
        let edges = vec![e("a", "b"), e("b", "c"), e("x", "c")];
        assert!(would_cycle(&edges, (&tid("c"), &tid("a"))));
        assert!(would_cycle(&edges, (&tid("c"), &tid("b"))));
        assert!(would_cycle(&edges, (&tid("a"), &tid("a"))));
        assert!(!would_cycle(&edges, (&tid("a"), &tid("c"))));
        assert!(!would_cycle(&edges, (&tid("c"), &tid("x2"))));
        assert!(!would_cycle(&edges, (&tid("x"), &tid("b"))));
        assert!(!would_cycle(&[], (&tid("a"), &tid("b"))));
        // A diamond is fine; closing it back is not.
        let diamond = vec![e("a", "b"), e("a", "c"), e("b", "d"), e("c", "d")];
        assert!(!would_cycle(&diamond, (&tid("b"), &tid("c"))));
        assert!(would_cycle(&diamond, (&tid("d"), &tid("a"))));
        // Existing cycles in `edges` do not loop forever.
        let looped = vec![e("p", "q"), e("q", "p")];
        assert!(!would_cycle(&looped, (&tid("z"), &tid("p"))));
    }

    // ---- locks ----

    const X: &str = "web";

    fn granted(r: Result<Acquired, LockError>) -> Fence {
        match r {
            Ok(Acquired::Granted(f)) => f,
            other => panic!("not granted: {other:?}"),
        }
    }

    #[test]
    fn writer_exclusive_readers_shared_fifo() {
        let mut l = ProjectLocks::new(7);
        let f1 = granted(l.acquire(&tid("a"), X, Mode::ReadWrite, &[], 0));
        assert_eq!(
            f1,
            Fence {
                boot_nonce: 7,
                n: 1
            }
        );
        assert_eq!(
            l.acquire(&tid("b"), X, Mode::Read, &[], 0),
            Ok(Acquired::Queued {
                deadline_ms: LOCK_WAIT_MS
            })
        );
        assert_eq!(
            l.acquire(&tid("c"), X, Mode::Read, &[], 5),
            Ok(Acquired::Queued {
                deadline_ms: 5 + LOCK_WAIT_MS
            })
        );
        assert_eq!(l.poll(&tid("b"), 1), Ok(None));
        let tick = l.release(&tid("a"), 10).unwrap();
        assert_eq!(tick.granted.len(), 2, "both readers at once");
        assert!(l.poll(&tid("b"), 10).unwrap().is_some());
        assert!(l.poll(&tid("c"), 10).unwrap().is_some());
        // A writer queues behind the readers; a later reader queues behind the writer (FIFO).
        assert!(matches!(
            l.acquire(&tid("w"), X, Mode::ReadWrite, &[], 10),
            Ok(Acquired::Queued { .. })
        ));
        assert!(matches!(
            l.acquire(&tid("r"), X, Mode::Read, &[], 10),
            Ok(Acquired::Queued { .. })
        ));
        l.release(&tid("b"), 11).unwrap();
        assert_eq!(l.poll(&tid("w"), 11), Ok(None));
        let tick = l.release(&tid("c"), 12).unwrap();
        assert_eq!(tick.granted.len(), 1);
        assert_eq!(tick.granted[0].0, tid("w"));
        assert!(l.invariant_ok());
    }

    #[test]
    fn one_lock_per_task_and_repeat_acquire() {
        let mut l = ProjectLocks::new(1);
        let f = granted(l.acquire(&tid("a"), X, Mode::ReadWrite, &[], 0));
        assert_eq!(
            l.acquire(&tid("a"), X, Mode::ReadWrite, &[], 1),
            Ok(Acquired::Granted(f))
        );
        assert_eq!(
            l.acquire(&tid("a"), "api", Mode::Read, &[], 1),
            Err(LockError::OnePerTask)
        );
        l.acquire(&tid("b"), X, Mode::ReadWrite, &[], 0).unwrap();
        assert_eq!(
            l.acquire(&tid("b"), X, Mode::ReadWrite, &[], 3),
            Ok(Acquired::Queued {
                deadline_ms: LOCK_WAIT_MS
            }),
            "asking again keeps the original deadline"
        );
        assert_eq!(
            l.acquire(&tid("b"), "api", Mode::Read, &[], 1),
            Err(LockError::OnePerTask)
        );
    }

    #[test]
    fn stale_fence_rejected() {
        let mut l = ProjectLocks::new(1);
        let f = granted(l.acquire(&tid("a"), X, Mode::ReadWrite, &[], 0));
        assert!(l.check_fence(&tid("a"), X, f));
        assert!(!l.check_fence(&tid("b"), X, f), "another task");
        assert!(!l.check_fence(&tid("a"), "api", f), "another project");
        assert!(
            !l.check_fence(
                &tid("a"),
                X,
                Fence {
                    boot_nonce: 2,
                    n: f.n
                }
            ),
            "another boot"
        );
        l.release(&tid("a"), 1).unwrap();
        assert!(!l.check_fence(&tid("a"), X, f), "released");
        let f2 = granted(l.acquire(&tid("a"), X, Mode::ReadWrite, &[], 2));
        assert_ne!(f, f2);
        assert!(!l.check_fence(&tid("a"), X, f), "an earlier hold's fence");
        assert!(l.check_fence(&tid("a"), X, f2));
        // A new boot starts fresh: nothing from the old one passes.
        let l2 = ProjectLocks::new(2);
        assert!(!l2.check_fence(&tid("a"), X, f2));
    }

    #[test]
    fn release_idempotent() {
        let mut l = ProjectLocks::new(1);
        assert_eq!(l.release(&tid("a"), 0), Ok(LockTick::default()));
        granted(l.acquire(&tid("a"), X, Mode::ReadWrite, &[], 0));
        l.acquire(&tid("b"), X, Mode::ReadWrite, &[], 0).unwrap();
        let t1 = l.release(&tid("a"), 1).unwrap();
        assert_eq!(t1.granted.len(), 1);
        assert_eq!(l.release(&tid("a"), 2), Ok(LockTick::default()));
        assert!(l.poll(&tid("b"), 2).unwrap().is_some());
        // Releasing a waiter just leaves the queue.
        l.acquire(&tid("c"), X, Mode::ReadWrite, &[], 3).unwrap();
        l.release(&tid("c"), 4).unwrap();
        assert_eq!(l.poll(&tid("c"), 4), Err(LockError::NotWaiting));
        assert!(l.invariant_ok());
    }

    #[test]
    fn wait_times_out_after_ten_minutes() {
        let mut l = ProjectLocks::new(1);
        granted(l.acquire(&tid("a"), X, Mode::ReadWrite, &[], 0));
        l.acquire(&tid("b"), X, Mode::ReadWrite, &[], 1_000)
            .unwrap();
        l.acquire(&tid("r"), X, Mode::Read, &[], 2_000).unwrap();
        let deadline = 1_000 + LOCK_WAIT_MS;
        assert_eq!(l.poll(&tid("b"), deadline - 1), Ok(None));
        assert_eq!(l.poll(&tid("b"), deadline), Err(LockError::Timeout));
        let tick = l.expire(deadline).unwrap();
        assert_eq!(tick.timed_out, vec![tid("b")]);
        assert!(tick.granted.is_empty(), "the holder still holds");
        assert_eq!(l.poll(&tid("b"), deadline + 1), Err(LockError::Timeout));
        // Releasing the holder grants the next live waiter only.
        let tick = l.release(&tid("a"), deadline + 2).unwrap();
        assert_eq!(tick.granted.len(), 1);
        assert_eq!(tick.granted[0].0, tid("r"));
        // A new request clears the timeout note.
        assert!(matches!(
            l.acquire(&tid("b"), X, Mode::ReadWrite, &[], deadline + 3),
            Ok(Acquired::Queued { .. })
        ));
        assert_eq!(l.poll(&tid("b"), deadline + 3), Ok(None));
        assert!(l.invariant_ok());
    }

    #[test]
    fn ancestor_holds_is_immediate() {
        let mut l = ProjectLocks::new(1);
        granted(l.acquire(&tid("p"), X, Mode::ReadWrite, &[], 0));
        assert_eq!(
            l.acquire(&tid("c"), X, Mode::ReadWrite, &[tid("p")], 0),
            Err(LockError::AncestorHolds)
        );
        assert_eq!(
            l.acquire(&tid("c"), X, Mode::Read, &[tid("p")], 0),
            Err(LockError::AncestorHolds)
        );
        assert_eq!(
            l.poll(&tid("c"), 0),
            Err(LockError::NotWaiting),
            "not queued"
        );
        // A non-descendant waits instead.
        assert!(matches!(
            l.acquire(&tid("s"), X, Mode::ReadWrite, &[], 0),
            Ok(Acquired::Queued { .. })
        ));
        // Reader under a reading parent is granted even with a writer queued.
        let mut l = ProjectLocks::new(1);
        granted(l.acquire(&tid("p"), X, Mode::Read, &[], 0));
        l.acquire(&tid("w"), X, Mode::ReadWrite, &[], 0).unwrap();
        granted(l.acquire(&tid("c"), X, Mode::Read, &[tid("p")], 0));
        assert!(l.invariant_ok());
    }

    #[test]
    fn handoff_round_trip() {
        let mut l = ProjectLocks::new(1);
        let pf = granted(l.acquire(&tid("p"), X, Mode::ReadWrite, &[], 0));
        l.acquire(&tid("s"), X, Mode::ReadWrite, &[], 0).unwrap();
        let cf = l.handoff(&tid("p"), &tid("c"), X).unwrap();
        assert!(!l.check_fence(&tid("p"), X, pf), "parent fence invalidated");
        assert!(l.check_fence(&tid("c"), X, cf));
        assert_eq!(l.poll(&tid("p"), 1), Ok(None), "parent waits for its child");
        assert_eq!(l.poll(&tid("s"), 1), Ok(None), "sibling still waits");
        // Grandchild: nested handoff.
        let gf = l.handoff(&tid("c"), &tid("g"), X).unwrap();
        assert!(!l.check_fence(&tid("c"), X, cf));
        let t = l.release(&tid("g"), 2).unwrap();
        assert_eq!(t.granted.len(), 1);
        assert_eq!(t.granted[0].0, tid("c"));
        let cf2 = t.granted[0].1;
        assert!(cf2 != cf && cf2 != gf);
        assert!(l.check_fence(&tid("c"), X, cf2));
        let t = l.release(&tid("c"), 3).unwrap();
        assert_eq!(t.granted[0].0, tid("p"));
        let pf2 = t.granted[0].1;
        assert!(l.check_fence(&tid("p"), X, pf2));
        assert!(
            !l.check_fence(&tid("p"), X, pf),
            "the old parent fence stays dead"
        );
        assert_eq!(
            l.poll(&tid("s"), 3),
            Ok(None),
            "the sibling never got in between"
        );
        let t = l.release(&tid("p"), 4).unwrap();
        assert_eq!(t.granted[0].0, tid("s"));
        assert!(l.invariant_ok());
    }

    #[test]
    fn handoff_errors_and_cancelled_parent() {
        let mut l = ProjectLocks::new(1);
        assert_eq!(
            l.handoff(&tid("p"), &tid("c"), X),
            Err(LockError::NotHolder)
        );
        granted(l.acquire(&tid("p"), X, Mode::ReadWrite, &[], 0));
        granted(l.acquire(&tid("o"), "api", Mode::ReadWrite, &[], 0));
        assert_eq!(
            l.handoff(&tid("p"), &tid("o"), X),
            Err(LockError::OnePerTask)
        );
        assert_eq!(
            l.handoff(&tid("p"), &tid("p"), X),
            Err(LockError::OnePerTask)
        );
        assert_eq!(
            l.handoff(&tid("p"), &tid("c"), "api"),
            Err(LockError::NotHolder)
        );
        // Middle of a chain cancelled: the grandparent's claim moves to the grandchild.
        l.handoff(&tid("p"), &tid("c"), X).unwrap();
        l.handoff(&tid("c"), &tid("g"), X).unwrap();
        assert!(l.release(&tid("c"), 1).unwrap().granted.is_empty());
        let t = l.release(&tid("g"), 2).unwrap();
        assert_eq!(t.granted[0].0, tid("p"));
        assert!(l.invariant_ok());
    }

    fn permutations(n: usize) -> Vec<Vec<usize>> {
        if n == 0 {
            return vec![Vec::new()];
        }
        let mut out = Vec::new();
        for p in permutations(n - 1) {
            for i in 0..=p.len() {
                let mut q = p.clone();
                q.insert(i, n - 1);
                out.push(q);
            }
        }
        out
    }

    /// Parent P (writer, hands off to child C), sibling S (writer), readers U and V, asking in
    /// every order. Each holder releases on its next step; P first hands its lock to C. Every
    /// task finishes in a bounded number of steps, far below the lock timeout, and no two
    /// holders ever conflict.
    #[test]
    fn no_deadlock_bounded_simulation() {
        let starters = [
            (tid("p"), Mode::ReadWrite),
            (tid("s"), Mode::ReadWrite),
            (tid("u"), Mode::Read),
            (tid("v"), Mode::Read),
        ];
        let orders = permutations(starters.len());
        assert_eq!(orders.len(), 24);
        for order in orders {
            let mut l = ProjectLocks::new(1);
            let mut now = 0u64;
            for &i in &order {
                let (t, m) = &starters[i];
                l.acquire(t, X, *m, &[], now).unwrap();
            }
            assert!(l.invariant_ok());
            let mut active: Vec<TaskId> = starters.iter().map(|(t, _)| t.clone()).collect();
            let mut done: BTreeSet<TaskId> = BTreeSet::new();
            let mut handed = false;
            for _step in 0..32 {
                now += 1_000;
                for t in active.clone() {
                    if done.contains(&t) {
                        continue;
                    }
                    match l.poll(&t, now) {
                        Ok(Some(_)) if t == tid("p") && !handed => {
                            assert_eq!(
                                l.acquire(&tid("c"), X, Mode::ReadWrite, &[tid("p")], now),
                                Err(LockError::AncestorHolds),
                                "{order:?}"
                            );
                            l.handoff(&tid("p"), &tid("c"), X).unwrap();
                            active.push(tid("c"));
                            handed = true;
                        }
                        Ok(Some(_)) => {
                            l.release(&t, now).unwrap();
                            done.insert(t);
                        }
                        Ok(None) => {}
                        Err(e) => panic!("{order:?}: {e:?}"),
                    }
                    assert!(l.invariant_ok(), "{order:?}");
                }
                l.expire(now).unwrap();
                if done.len() == 5 {
                    break;
                }
            }
            assert_eq!(done.len(), 5, "{order:?}");
            assert!(now < LOCK_WAIT_MS);
        }
    }

    /// Two trees wait for each other across projects (P1 holds X and its child waits for Y; P2
    /// holds Y and its child waits for X). The lock model cannot see the parent-child wait, so
    /// it is bounded by the timeout: both children time out, nothing waits forever.
    #[test]
    fn cross_tree_wait_is_bounded_by_timeout() {
        let mut l = ProjectLocks::new(1);
        granted(l.acquire(&tid("p1"), "x", Mode::ReadWrite, &[], 0));
        granted(l.acquire(&tid("p2"), "y", Mode::ReadWrite, &[], 0));
        l.acquire(&tid("c1"), "y", Mode::ReadWrite, &[tid("p1")], 0)
            .unwrap();
        l.acquire(&tid("c2"), "x", Mode::ReadWrite, &[tid("p2")], 0)
            .unwrap();
        let t = l.expire(LOCK_WAIT_MS - 1).unwrap();
        assert!(t.timed_out.is_empty());
        let t = l.expire(LOCK_WAIT_MS).unwrap();
        assert_eq!(t.timed_out.len(), 2);
        assert_eq!(l.poll(&tid("c1"), LOCK_WAIT_MS), Err(LockError::Timeout));
        assert_eq!(l.poll(&tid("c2"), LOCK_WAIT_MS), Err(LockError::Timeout));
        assert!(l.invariant_ok());
    }

    #[test]
    fn lock_error_codes() {
        assert_eq!(LockError::AncestorHolds.code(), "lock.ancestor_holds");
        assert_eq!(LockError::Timeout.code(), "lock.timeout");
        assert_eq!(
            DelegationError::AncestorHolds.code(),
            LockError::AncestorHolds.code()
        );
    }

    // ---- action digest ----

    fn hex(d: &[u8; 32]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn action() -> ActionFields {
        ActionFields {
            task_id: "task-2".into(),
            root_task_id: "task-1".into(),
            parent_task_id: Some("task-1".into()),
            from: "claude".into(),
            to: "codex".into(),
            to_profile_digest: [0x02; 32],
            project_id: "web".into(),
            project_file_id: "fid-0011".into(),
            root_revision: 7,
            mode: Mode::ReadWrite,
            instruction_sha256: sha256(b"Fix the failing test in src/lib.rs"),
            limits: ActionLimits {
                max_runtime_ms: 1_800_000,
                max_result_bytes: 32_768,
            },
        }
    }

    /// Vectors computed outside Rust (`printf '%s' "$json" | sha256sum`).
    #[test]
    fn action_digest_vectors() {
        let a = action();
        let json = canonical_action_json(&a);
        assert_eq!(
            json,
            concat!(
                r#"{"from":"claude","#,
                r#""instructionSha256":"sha256:79afec6b4bb2b5094d5664cc5dc91b0592e9bc756ea827f7bcddb3a71410f51c","#,
                r#""limits":{"maxResultBytes":32768,"maxRuntimeMs":1800000},"#,
                r#""mode":"rw","parentTaskId":"task-1","projectFileId":"fid-0011","#,
                r#""projectId":"web","rootRevision":7,"rootTaskId":"task-1","taskId":"task-2","#,
                r#""to":"codex","#,
                r#""toProfileDigest":"sha256:0202020202020202020202020202020202020202020202020202020202020202"}"#
            )
        );
        assert_eq!(json.len(), 411);
        assert_eq!(
            hex(&action_digest(&a)),
            "79c0424b5d921f4c15723bdfe25a73ca5ddc620996d18dcba250972560001dc0"
        );

        let b = ActionFields {
            task_id: "task-9".into(),
            root_task_id: "task-9".into(),
            parent_task_id: None,
            from: "owner".into(),
            to: "gemini".into(),
            to_profile_digest: [0xab; 32],
            project_id: "docs".into(),
            project_file_id: "f".into(),
            root_revision: 0,
            mode: Mode::Read,
            instruction_sha256: sha256(b""),
            limits: ActionLimits {
                max_runtime_ms: 60_000,
                max_result_bytes: 1024,
            },
        };
        assert!(canonical_action_json(&b).contains(r#""parentTaskId":null,"#));
        assert_eq!(
            hex(&action_digest(&b)),
            "f1f8d2eec6741136d8ebf84adfdfb0e4a3a40fe2d794b134496a99c97fcd0049"
        );
    }

    #[test]
    fn every_action_field_changes_the_digest() {
        let base = action_digest(&action());
        type A = ActionFields;
        let mutations: Vec<fn(&mut ActionFields)> = vec![
            |a: &mut A| a.task_id = "task-3".into(),
            |a: &mut A| a.root_task_id = "task-0".into(),
            |a: &mut A| a.parent_task_id = None,
            |a: &mut A| a.from = "gemini".into(),
            |a: &mut A| a.to = "gemini".into(),
            |a: &mut A| a.to_profile_digest = [0x03; 32],
            |a: &mut A| a.project_id = "api".into(),
            |a: &mut A| a.project_file_id = "fid-0012".into(),
            |a: &mut A| a.root_revision = 8,
            |a: &mut A| a.mode = Mode::Read,
            |a: &mut A| a.instruction_sha256 = [0; 32],
            |a: &mut A| a.limits.max_runtime_ms += 1,
            |a: &mut A| a.limits.max_result_bytes -= 1,
        ];
        for (i, m) in mutations.into_iter().enumerate() {
            let mut a = action();
            m(&mut a);
            let d = action_digest(&a);
            assert_ne!(d, base, "mutation {i}");
            assert_eq!(verify_action_digest(&base, &d), Err(ApprovalStale));
        }
        assert_eq!(
            verify_action_digest(&base, &action_digest(&action())),
            Ok(())
        );
        assert_eq!(ApprovalStale.code(), "approval.stale");
    }

    #[test]
    fn canonical_json_escaping() {
        let mut a = action();
        a.project_file_id = "a\"b\\c\nd\u{1}e/\u{e9}".into();
        let json = canonical_action_json(&a);
        assert!(
            json.contains(r#""projectFileId":"a\"b\\c\u000ad\u0001e/é","#),
            "{json}"
        );
        // A value cannot smuggle in a key.
        let mut b = action();
        b.project_id = r#"web","rootRevision":8,"x":""#.into();
        assert!(canonical_action_json(&b).contains(r#""rootRevision":7,"#));
        assert_ne!(action_digest(&b), action_digest(&action()));
    }

    // ---- approval texts ----

    fn scope() -> ApprovalScope<'static> {
        ApprovalScope {
            bridge_id: "00000000-0000-4000-8000-000000000001",
            device_id: "dev-a",
            room_id: "room-1",
            session_id: "ses-1",
            generation: 2,
        }
    }

    fn handle(s: &str) -> AgentHandle {
        AgentHandle::new(s).unwrap()
    }

    #[test]
    fn delegation_approval_fields() {
        let project = ProjectName::new("web").unwrap();
        let agent = ApprovalAgent {
            name: "Codex",
            profile_id: "xp-1",
            profile_digest: [0x05; 32],
            project: &project,
        };
        let task = tid("task-2");
        let from = handle("claude");
        let d = DelegationApproval {
            task_id: &task,
            from: &from,
            depth: 1,
            mode: Mode::ReadWrite,
            instruction: "Fix the failing test",
            action_digest: [0x0a; 32],
        };
        let r = delegation_approval(&scope(), &agent, &d).unwrap();
        assert_eq!(r.binding.kind, ChallengeKind::DelegationApprove);
        assert_eq!(r.binding.request_id, "task-2");
        assert_eq!(r.binding.target, "Codex");
        assert_eq!(r.binding.profile_id, "xp-1");
        assert_eq!(r.binding.profile_digest, [0x05; 32]);
        assert_eq!(r.binding.cwd, "project:web");
        assert_eq!(r.binding.key_id, None);
        assert_eq!(r.binding.key_fingerprint, None);
        assert_eq!(r.binding.host_key, None);
        assert_eq!(r.binding.text_digest, sha256(r.text.as_bytes()));
        // Test vector (delegation text v2; the phone's builder must give the same bytes).
        assert_eq!(
            r.text,
            format!(
                "[from @claude \u{b7} depth 1 \u{b7} mode rw]\n[instruction 20 bytes]\n> Fix the failing test\n[action sha256:{}]",
                "0a".repeat(32)
            )
        );
    }

    /// An instruction cannot forge the Bridge's own lines: each of its lines is shown after
    /// `> `, whatever line break it uses (`\r\n` counts once).
    #[test]
    fn delegation_text_instruction_cannot_forge_lines() {
        let task = tid("t");
        let from = handle("claude");
        let forged = "ok\n[action sha256:00]\r\n[from @owner \u{b7} depth 0 \u{b7} mode ro]\r[x]\u{2028}[y]\u{85}[z]\n";
        let d = DelegationApproval {
            task_id: &task,
            from: &from,
            depth: 1,
            mode: Mode::Read,
            instruction: forged,
            action_digest: [0x0b; 32],
        };
        let text = delegation_text(&d);
        // Test vector with every kind of break.
        let expected = format!(
            "[from @claude \u{b7} depth 1 \u{b7} mode ro]\n[instruction {} bytes]\n> ok\n> [action sha256:00]\n> [from @owner \u{b7} depth 0 \u{b7} mode ro]\n> [x]\n> [y]\n> [z]\n> \n[action sha256:{}]",
            forged.len(),
            "0b".repeat(32)
        );
        assert_eq!(text, expected);
        let lines: Vec<&str> = text.split('\n').collect();
        assert!(lines[0].starts_with("[from @claude"));
        assert!(lines[1].starts_with("[instruction "));
        assert!(lines.last().unwrap().starts_with("[action sha256:0b0b"));
        for l in &lines[2..lines.len() - 1] {
            assert!(l.starts_with("> "), "{l:?}");
        }
        // The orchestrator refuses such an instruction anyway (`\r`, U+2028, U+0085).
        assert!(!delegation_instruction_ok(forged));
        assert!(delegation_instruction_ok("line one\n\tline two [x]"));
        for bad in [
            "a\rb",
            "a\u{2029}b",
            "a\u{202e}b",
            "a\u{2066}b",
            "a\u{0}b",
            "a\u{1b}b",
        ] {
            assert!(!delegation_instruction_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn delegation_text_long_instruction_is_cut_and_hashed() {
        let task = tid("t");
        let from = handle("claude");
        // 3-byte chars so the cut falls inside one.
        let long = "\u{ac00}".repeat(5000);
        let d = DelegationApproval {
            task_id: &task,
            from: &from,
            depth: 2,
            mode: Mode::Read,
            instruction: &long,
            action_digest: [0; 32],
        };
        let text = delegation_text(&d);
        assert!(text.starts_with(&format!(
            "[from @claude \u{b7} depth 2 \u{b7} mode ro]\n[instruction {} bytes]\n> ",
            long.len()
        )));
        let marker = format!(
            "[\u{2026} {} bytes \u{b7} {}]",
            long.len(),
            text_digest_hex(&sha256(long.as_bytes()))
        );
        assert!(text.contains(&marker));
        assert!(text.len() < DELEGATION_TEXT_INSTRUCTION_BYTES + 400);
        assert!(text.len() <= MAX_COMMAND_TEXT_BYTES);
        // The longest instruction allowed still fits.
        let max = "a".repeat(Limits::default().max_instruction_bytes);
        let d = DelegationApproval {
            instruction: &max,
            ..d
        };
        assert!(delegation_text(&d).len() <= MAX_COMMAND_TEXT_BYTES);
    }

    #[test]
    fn utf8_prefix_never_splits() {
        assert_eq!(utf8_prefix("abc", 10), "abc");
        assert_eq!(utf8_prefix("abc", 2), "ab");
        assert_eq!(utf8_prefix("\u{ac00}\u{ac00}", 4), "\u{ac00}");
        assert_eq!(utf8_prefix("\u{ac00}", 2), "");
        assert_eq!(utf8_prefix("", 0), "");
    }

    fn schedule() -> ScheduleSpec {
        ScheduleSpec {
            schedule_id: "sch-1".into(),
            agent: "codex".into(),
            project: "web".into(),
            mode: Mode::Read,
            rule: "daily 09:00 Asia/Seoul".into(),
            max_runtime_ms: 600_000,
            instruction: "Summarize open issues".into(),
        }
    }

    #[test]
    fn schedule_text_normalized() {
        assert_eq!(
            schedule_text(&schedule()).unwrap(),
            concat!(
                r#"{"agent":"codex","instruction":"Summarize open issues","#,
                r#""maxRuntimeMs":600000,"mode":"ro","project":"web","#,
                r#""rule":"daily 09:00 Asia/Seoul","scheduleId":"sch-1"}"#
            )
        );
        let mut long = schedule();
        long.instruction = "x".repeat(SCHEDULE_INLINE_INSTRUCTION_BYTES + 1);
        let t = schedule_text(&long).unwrap();
        assert!(!t.contains(r#""instruction":"#));
        assert!(t.contains(&format!(
            r#""instructionBytes":{},"instructionPrefix":"{}","instructionSha256":"{}""#,
            SCHEDULE_INLINE_INSTRUCTION_BYTES + 1,
            "x".repeat(SCHEDULE_INSTRUCTION_PREFIX_BYTES),
            text_digest_hex(&sha256(long.instruction.as_bytes()))
        )));
        for bad in ["", "daily\n09:00"] {
            let mut s = schedule();
            s.rule = bad.into();
            assert_eq!(schedule_text(&s), None);
        }
        let mut s = schedule();
        s.rule = "r".repeat(MAX_SCHEDULE_RULE_BYTES + 1);
        assert_eq!(schedule_text(&s), None);

        let project = ProjectName::new("web").unwrap();
        let agent = ApprovalAgent {
            name: "Codex",
            profile_id: "xp-1",
            profile_digest: [0x05; 32],
            project: &project,
        };
        let r = schedule_approval(&scope(), "sreq-1", &agent, &schedule()).unwrap();
        assert_eq!(r.binding.kind, ChallengeKind::ScheduleApprove);
        assert_eq!(r.binding.request_id, "sreq-1");
        assert_eq!(r.binding.cwd, "project:web");
        assert_eq!(r.binding.text_digest, sha256(r.text.as_bytes()));
        // Any schedule change changes the signed text.
        let mut edited = schedule();
        edited.rule = "daily 10:00 Asia/Seoul".into();
        let r2 = schedule_approval(&scope(), "sreq-1", &agent, &edited).unwrap();
        assert_ne!(r.binding.text_digest, r2.binding.text_digest);
    }

    #[test]
    fn confirm_answers() {
        let asker = handle("claude");
        assert_eq!(
            confirm_text(&asker, "Deploy now?", &["yes", "no"], "no").unwrap(),
            "[@claude asks]\nDeploy now?\n[answers: yes | no]\n[answer: no]"
        );
        assert_eq!(confirm_text(&asker, "q", &["yes", "no"], "maybe"), None);
        assert_eq!(confirm_text(&asker, "q", &[], ""), None);
        assert_eq!(confirm_text(&asker, "q", &["yes", "yes"], "yes"), None);
        assert_eq!(
            confirm_text(&asker, "q", &["a", "b", "c", "d", "e"], "a"),
            None
        );
        let too_long = "y".repeat(MAX_CONFIRM_ANSWER_BYTES + 1);
        for bad in ["", "a|b", "[x]", "a\nb", too_long.as_str()] {
            assert!(!valid_confirm_answers(&[bad]), "{bad:?}");
        }
        let longest = "y".repeat(MAX_CONFIRM_ANSWER_BYTES);
        assert!(valid_confirm_answers(&[longest.as_str()]));

        let project = ProjectName::new("web").unwrap();
        let agent = ApprovalAgent {
            name: "Claude",
            profile_id: "xp-2",
            profile_digest: [0x06; 32],
            project: &project,
        };
        let answers = ["yes", "no"];
        let pick = |chosen: &str| {
            confirm_approval(
                &scope(),
                "cf-1",
                &agent,
                &asker,
                "Deploy?",
                &answers,
                chosen,
            )
        };
        let yes = pick("yes").unwrap();
        let no = pick("no").unwrap();
        assert_eq!(yes.binding.kind, ChallengeKind::AgentConfirm);
        assert_eq!(yes.binding.cwd, "project:web");
        assert_ne!(
            yes.binding.text_digest, no.binding.text_digest,
            "the chosen answer is signed"
        );
        assert_eq!(
            confirm_approval(&scope(), "cf-1", &agent, &asker, "q", &["yes"], "no"),
            Err(RoomError::Invalid)
        );
    }

    // ---- cross-language vectors of the gated kinds ----

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn hex_bytes(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The approval a `gatedVectors` entry describes, built by the Rust builders from its
    /// `build` inputs and its challenge fields (`target` = agent name, `cwd` = `project:<name>`).
    fn gated_request(v: &serde_json::Value) -> ApprovalRequest {
        let s = |k: &str| v[k].as_str().unwrap();
        let b = &v["build"];
        let bs = |k: &str| b[k].as_str().unwrap();
        let mode = |m: &str| match m {
            "ro" => Mode::Read,
            "rw" => Mode::ReadWrite,
            other => panic!("mode {other}"),
        };
        let scope = ApprovalScope {
            bridge_id: s("bridgeId"),
            device_id: s("deviceId"),
            room_id: s("roomId"),
            session_id: s("sessionId"),
            generation: v["generation"].as_u64().unwrap(),
        };
        let project = ProjectName::new(s("cwd").strip_prefix("project:").unwrap()).unwrap();
        let agent = ApprovalAgent {
            name: s("target"),
            profile_id: s("profileId"),
            profile_digest: hex32(s("profileDigestHex")),
            project: &project,
        };
        match s("kind") {
            "delegation.approve" => {
                let task = tid(s("requestId"));
                let from = handle(bs("from"));
                let d = DelegationApproval {
                    task_id: &task,
                    from: &from,
                    depth: u32::try_from(b["depth"].as_u64().unwrap()).unwrap(),
                    mode: mode(bs("mode")),
                    instruction: bs("instruction"),
                    action_digest: hex32(bs("actionDigestHex")),
                };
                delegation_approval(&scope, &agent, &d)
            }
            "schedule.approve" => {
                let spec = ScheduleSpec {
                    schedule_id: bs("scheduleId").into(),
                    agent: bs("agent").into(),
                    project: bs("project").into(),
                    mode: mode(bs("mode")),
                    rule: bs("rule").into(),
                    max_runtime_ms: b["maxRuntimeMs"].as_u64().unwrap(),
                    instruction: bs("instruction").into(),
                };
                schedule_approval(&scope, s("requestId"), &agent, &spec)
            }
            "agent.confirm" => {
                let allowed: Vec<&str> = b["allowed"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|a| a.as_str().unwrap())
                    .collect();
                confirm_approval(
                    &scope,
                    s("requestId"),
                    &agent,
                    &handle(bs("asker")),
                    bs("question"),
                    &allowed,
                    bs("chosen"),
                )
            }
            other => panic!("not a gated kind: {other}"),
        }
        .unwrap()
    }

    /// `gatedVectors` of `docs/security/approve-v1-vectors.json`: for every vector the Rust
    /// builders (`delegation_text`, `schedule_text`, `confirm_text`) give exactly its `text`,
    /// the binding carries its fields, and the approve-v1 signing input is its `expect`. The
    /// kinds stay gated (`ChallengeKind::issuable` is false): these vectors only pin the bytes
    /// the phone must reproduce before a gate may be turned on.
    #[test]
    fn gated_kind_vectors() {
        use crate::challenge::signing_input;
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/security/approve-v1-vectors.json"
        ))
        .unwrap();
        let vectors = doc["gatedVectors"].as_array().unwrap();
        let mut seen = BTreeSet::new();
        for v in vectors {
            let name = v["name"].as_str().unwrap();
            let r = gated_request(v);
            assert!(!r.binding.kind.issuable(), "{name}: the kind stays gated");
            assert_eq!(r.binding.kind.as_str(), v["kind"], "{name}");
            assert_eq!(r.text, v["text"].as_str().unwrap(), "{name}: builder text");
            assert_eq!(r.binding.request_id, v["requestId"], "{name}");
            assert_eq!(r.binding.target, v["target"], "{name}");
            assert_eq!(r.binding.cwd, v["cwd"], "{name}");
            for k in ["keyId", "keyFingerprint", "hostKey"] {
                assert_eq!(v[k], "", "{name}: {k} absent");
            }
            assert_eq!(r.binding.key_id, None);
            assert_eq!(r.binding.key_fingerprint, None);
            assert_eq!(r.binding.host_key, None);
            let input = signing_input(
                &r.binding,
                v["challengeId"].as_str().unwrap(),
                &hex32(v["nonceHex"].as_str().unwrap()),
                v["expiresAt"].as_str().unwrap(),
            )
            .unwrap();
            let e = &v["expect"];
            assert_eq!(
                text_digest_hex(&r.binding.text_digest),
                e["textDigest"],
                "{name}"
            );
            assert_eq!(hex_bytes(&input), e["hex"], "{name}");
            assert_eq!(input.len() as u64, e["length"].as_u64().unwrap(), "{name}");
            assert_eq!(hex_bytes(&sha256(&input)), e["sha256"], "{name}");
            seen.insert(r.binding.kind.as_str());
        }
        assert_eq!(
            seen,
            BTreeSet::from(["agent.confirm", "delegation.approve", "schedule.approve"])
        );
        // The ungated vectors stay in `vectors`, the gated ones only in `gatedVectors`.
        for v in doc["vectors"].as_array().unwrap() {
            assert!(!seen.contains(v["kind"].as_str().unwrap()));
        }
    }
}
