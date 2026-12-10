//! [`Orchestrator::submit`]: the only way task work enters the Bridge (design §3.1, §8).
//!
//! Checks, in this order; the first failure refuses and nothing is stored:
//! 1. feature switches (`delegation_read`, the one delegation switch; `scheduler` for a fire) —
//!    `feature.disabled`;
//! 2. restart recovery done (`history.unavailable` before), the emergency lock;
//! 3. the caller principal fits the origin (a run token for delegation/review, a device for an
//!    owner task, the scheduler for a fire);
//! 4. idempotency: the same `(originRef, idempotencyKey)` answers the same task, unchanged;
//! 5. the caller agent is active and may delegate; the target agent is active and accepts work
//!    (MCP on: every task may write its project, there is no read-only mode since 2026-12-10);
//! 6. the project on both sides (caller and target may work in it);
//! 7. the instruction (not empty; with the completion note it must fit one lane input; a
//!    delegated one has no `\r`, line separator or bidi control and is at most
//!    `tasks::DELEGATION_TEXT_INSTRUCTION_BYTES`, so the owner signs all of it);
//! 8. cycles and limits (`tasks::check_delegation`; owner and schedule tasks: the target's
//!    waiting limit only), handoff needs the caller's own lock (and is used whenever the caller
//!    holds the target project's lock);
//! 9. the approval policy (`approvals.rs`): `pending_approval` or `queued`.
//!
//! Steps 4 to the end run under the orchestrator's `submitting` mutex (one at a time), so the
//! limits are never checked against a snapshot a concurrent submit is about to change.
//!
//! Then one store transaction holds the task, its `task_dep` row and its `task.state` outbox row.
//! The call returns at once; the dispatcher does the rest.

use bridge_rooms::challenge::sha256;
use bridge_rooms::features::Feature;
use bridge_rooms::tasks::{
    self, ActionFields, ActionLimits, Actor, DelegationError, DelegationRequest, Mode, Reason,
    TaskState,
};

use super::approvals::Policy;
use super::outbox;
use super::principal::Caller;
use super::store::{Origin, Submitted, TaskRecord};
use super::{AgentInfo, OrchError, Orchestrator, ProjectInfo};

/// Longest idempotency key (as the MCP tools allow).
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;

/// What is asked for.
#[derive(Clone, PartialEq, Eq)]
pub struct TaskSpec {
    pub origin: Origin,
    pub caller: Caller,
    /// The target agent's handle (never an id from an agent's arguments).
    pub target: String,
    /// The project's name (never a path).
    pub project: String,
    pub instruction: String,
    /// Delegation into the caller's own locked project: hand the lock to the child (refused when
    /// the caller does not hold it). Also done without asking when the caller holds it.
    pub handoff: bool,
    /// `idempotencyKey` (MCP), the group message id (owner), the occurrence key (schedule).
    pub idempotency_key: String,
    pub max_runtime_ms: Option<u64>,
}

impl std::fmt::Debug for TaskSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskSpec")
            .field("origin", &self.origin)
            .field("target", &self.target)
            .field("project", &self.project)
            .field("handoff", &self.handoff)
            .finish_non_exhaustive()
    }
}

/// The accepted task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskHandle {
    pub task_id: String,
    pub root_task_id: String,
    pub state: TaskState,
    /// An earlier call with the same idempotency key made it; nothing new was stored.
    pub existing: bool,
}

impl TaskHandle {
    fn of(rec: &TaskRecord, existing: bool) -> Self {
        Self {
            task_id: rec.task_id.clone(),
            root_task_id: rec.root_task_id.clone(),
            state: rec.state,
            existing,
        }
    }
}

pub(crate) fn new_task_id() -> String {
    format!("tsk-{}", uuid::Uuid::new_v4().simple())
}

/// The feature a spec needs (step 1). One delegation switch: every task may write.
pub(crate) fn feature_of(origin: Origin) -> Feature {
    match origin {
        Origin::Schedule => Feature::Scheduler,
        Origin::OwnerMsg | Origin::Delegation | Origin::Review => Feature::Delegation,
    }
}

/// The action digest of `rec` with live `agent` and `project` data (§10).
pub(crate) fn action_of(rec: &TaskRecord, agent: &AgentInfo, project: &ProjectInfo) -> [u8; 32] {
    tasks::action_digest(&ActionFields {
        task_id: rec.task_id.clone(),
        root_task_id: rec.root_task_id.clone(),
        parent_task_id: rec.parent_task_id.clone(),
        from: rec.from_label.clone(),
        to: agent.handle.clone(),
        to_profile_digest: agent.profile_digest,
        project_id: project.project_id.clone(),
        project_file_id: project.file_id.clone(),
        root_revision: project.root_revision,
        mode: rec.mode,
        instruction_sha256: rec.instruction_sha256,
        limits: ActionLimits {
            max_runtime_ms: rec.max_runtime_ms,
            max_result_bytes: rec.max_result_bytes,
        },
    })
}

impl Orchestrator {
    /// See the module docs. Returns at once with the task's id and first state.
    pub async fn submit(&self, spec: TaskSpec) -> Result<TaskHandle, OrchError> {
        // 1. Feature switches, before anything else is looked at.
        if !self.feature_on(feature_of(spec.origin)) {
            return Err(OrchError::FeatureDisabled);
        }
        // 2.
        if !self.is_recovered() {
            return Err(OrchError::Unavailable);
        }
        if self.env.emergency_locked() {
            return Err(OrchError::EmergencyLocked);
        }
        // 3. The caller principal fits the origin.
        let (origin_ref, run) = match (&spec.origin, &spec.caller) {
            (Origin::Delegation | Origin::Review, Caller::Run(r)) => (r.origin_ref(), Some(r)),
            (Origin::OwnerMsg, Caller::Owner { device_id }) => (format!("owner:{device_id}"), None),
            (Origin::Schedule, Caller::Scheduler { schedule_id, .. }) => {
                (format!("schedule:{schedule_id}"), None)
            }
            _ => return Err(OrchError::Denied("caller")),
        };
        if self.env.room_of_project(&spec.project).is_none() {
            return Err(OrchError::Denied("no_group"));
        }
        // From here to the new task's place in `open`, one submit at a time: the limits of
        // step 8 are checked against what is committed, never against a snapshot another submit
        // is about to change (concurrent `delegate_task` calls, SEC-DLG-03).
        let _one = self.submitting.lock().await;
        // 4. Idempotency.
        let key = &spec.idempotency_key;
        if key.is_empty()
            || key.len() > MAX_IDEMPOTENCY_KEY_BYTES
            || key.chars().any(char::is_control)
        {
            return Err(OrchError::Invalid);
        }
        if let Some(rec) = self
            .store
            .find_by_key(&origin_ref, key)
            .await
            .map_err(|_| OrchError::Unavailable)?
        {
            return Ok(TaskHandle::of(&rec, true));
        }
        // 5. Agents.
        let caller_agent = match run {
            Some(r) => {
                let a = self
                    .env
                    .agent(&r.agent_id)
                    .filter(|a| a.active && a.may_delegate)
                    .ok_or(OrchError::Denied("caller"))?;
                Some(a)
            }
            None => None,
        };
        let target = self
            .env
            .agent_by_handle(&spec.target)
            .filter(|a| a.active)
            .ok_or(OrchError::Denied("target"))?;
        // Every task may write its project (no read-only mode since 2026-12-10): only an agent
        // with MCP on takes one, whatever the origin.
        if !target.accepts_delegation {
            return Err(OrchError::Denied("target"));
        }
        // 6. The project, both sides.
        let project = self
            .env
            .project(&spec.project)
            .ok_or(OrchError::Denied("project"))?;
        if let Some(c) = &caller_agent
            && !self.env.project_allowed(&c.agent_id, &project.name)
        {
            return Err(OrchError::Denied("project"));
        }
        if !self.env.project_allowed(&target.agent_id, &project.name) {
            return Err(OrchError::Denied("project"));
        }
        // 7. The instruction.
        if spec.instruction.trim().is_empty() || spec.instruction.contains('\0') {
            return Err(OrchError::Invalid);
        }
        // A delegated instruction is shown in a signed text: nothing in it may change what the
        // owner reads there (no `\r`, line separators or bidi controls; T80).
        if spec.origin.is_delegated() && !tasks::delegation_instruction_ok(&spec.instruction) {
            return Err(OrchError::Invalid);
        }
        // The lane gets the instruction plus the completion note in one input.
        let max = self.limits.max_instruction_bytes.min(
            bridge_pty::input::MAX_TEXT_BYTES.saturating_sub(super::COMPLETION_NOTE_MAX_BYTES),
        );
        if spec.instruction.len() > max {
            return Err(OrchError::Delegation(DelegationError::InstructionTooLarge));
        }
        // What the owner signs for a delegation (every one may write) is all of it: never a cut
        // prefix and a hash (the sheet shows `DELEGATION_TEXT_INSTRUCTION_BYTES`).
        if spec.origin.is_delegated()
            && spec.instruction.len() > tasks::DELEGATION_TEXT_INSTRUCTION_BYTES
        {
            return Err(OrchError::Delegation(DelegationError::InstructionTooLarge));
        }
        // 8. Cycles and limits.
        let now = self.now_ms();
        let tree = match run {
            Some(r) => {
                let place = self.delegation_place(r, &target, &spec, now).await?;
                Some(place)
            }
            None => {
                if self.waiting_for(&target.agent_id) >= self.limits.max_waiting_per_agent {
                    return Err(OrchError::Delegation(DelegationError::QueueFull));
                }
                None
            }
        };
        // 9. The record, then the approval policy.
        let task_id = super::queue::new_task_id();
        let (root_task_id, parent_task_id, depth, tree_started_ms) = match &tree {
            Some(p) => (
                p.root_task_id.clone().unwrap_or_else(|| task_id.clone()),
                p.parent_task_id.clone(),
                p.depth,
                p.tree_started_ms,
            ),
            None => (task_id.clone(), None, 0, now),
        };
        let tree_remaining = self
            .limits
            .tree_budget_ms
            .saturating_sub(now.saturating_sub(tree_started_ms));
        let max_runtime_ms = self.limits.runtime_ms(spec.max_runtime_ms, tree_remaining);
        if max_runtime_ms == 0 {
            return Err(OrchError::Delegation(DelegationError::Budget));
        }
        let (from_label, from_agent, from_project) = match (&caller_agent, run) {
            (Some(c), Some(r)) => (
                c.handle.clone(),
                Some(c.agent_id.clone()),
                Some(r.project.clone()),
            ),
            _ => match spec.origin {
                Origin::Schedule => ("schedule".to_owned(), None, None),
                _ => ("owner".to_owned(), None, None),
            },
        };
        let schedule_id = match &spec.caller {
            Caller::Scheduler { schedule_id, .. } => Some(schedule_id.clone()),
            _ => None,
        };
        let mut rec = TaskRecord {
            task_id: task_id.clone(),
            root_task_id,
            parent_task_id,
            origin: spec.origin,
            origin_ref,
            idempotency_key: key.clone(),
            from_agent,
            from_project,
            from_label,
            to_agent: target.agent_id.clone(),
            to_handle: target.handle.clone(),
            to_name: target.name.clone(),
            to_profile_id: target.profile_id.clone(),
            to_profile_digest: target.profile_digest,
            project: project.name.clone(),
            project_id: project.project_id.clone(),
            project_file_id: project.file_id.clone(),
            root_revision: project.root_revision,
            mode: Mode::ReadWrite,
            instruction: spec.instruction.clone(),
            instruction_sha256: sha256(spec.instruction.as_bytes()),
            depth,
            max_runtime_ms,
            max_result_bytes: u64::try_from(self.limits.max_result_bytes).unwrap_or(u64::MAX),
            // The place's: also on when the caller holds the project's lock (`delegation.rs`).
            handoff: tree.as_ref().map_or(spec.handoff, |p| p.handoff),
            action_digest: [0; 32],
            state: TaskState::Draft,
            reason: None,
            created_ms: now,
            state_since_ms: now,
            tree_started_ms,
            schedule_id,
        };
        rec.action_digest = action_of(&rec, &target, &project);
        let policy = self.policy(&spec, &rec).await?;
        let (first, standing) = match policy {
            Policy::Queued => (TaskState::Queued, None),
            Policy::Standing(id) => (TaskState::Queued, Some(id)),
            Policy::NeedsSignature => (TaskState::PendingApproval, None),
        };
        // `draft → first` is the orchestrator's alone (design §3.1).
        if let Err(e) = tasks::transition(
            &Self::subject(&rec),
            TaskState::Draft,
            first,
            &Actor::Orchestrator,
            Reason::Request,
        ) {
            self.give_back(standing.as_deref()).await;
            return Err(OrchError::Transition(e));
        }
        rec.state = first;
        let group = self.env.room_of_project(&rec.project).unwrap_or_default();
        let row = outbox::task_state_event(&group, &rec, first, None, now);
        let submitted = match self.store.submit_task(rec.clone(), row).await {
            Ok(s) => s,
            Err(_) => {
                // Nothing stored: the standing approval's use was not spent on anything.
                self.give_back(standing.as_deref()).await;
                return Err(OrchError::Unavailable);
            }
        };
        match submitted {
            Submitted::Created => {
                {
                    let mut st = self.st();
                    st.last_order += 1;
                    let order = st.last_order;
                    st.order.insert(task_id.clone(), order);
                    st.open.insert(task_id, rec.clone());
                }
                self.notify.notify_one();
                Ok(TaskHandle::of(&rec, false))
            }
            // Another call with the same key committed first: its task is the answer (this one
            // stored nothing, so its standing approval use goes back).
            Submitted::Existing(other) => {
                self.give_back(standing.as_deref()).await;
                Ok(TaskHandle::of(&other, true))
            }
        }
    }

    /// A standing approval use taken for a task that was not stored goes back. A failure to
    /// give it back only costs the owner that one use (logged by the store); never retried here.
    async fn give_back(&self, standing: Option<&str>) {
        if let Some(id) = standing
            && self.store.restore_standing_approval(id).await.is_err()
        {
            tracing::warn!("a standing approval use could not be given back after a failed submit");
        }
    }

    /// Delegated tasks (and owner tasks) waiting for `agent_id` (its waiting limit).
    pub(crate) fn waiting_for(&self, agent_id: &str) -> u32 {
        let st = self.st();
        let n = st
            .open
            .values()
            .filter(|t| {
                t.to_agent == agent_id
                    && matches!(
                        t.state,
                        TaskState::PendingApproval
                            | TaskState::Queued
                            | TaskState::WaitingLock
                            | TaskState::Held
                    )
            })
            .count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// The pure delegation request of a spec.
    pub(crate) fn delegation_request(spec: &TaskSpec, target: &AgentInfo) -> DelegationRequest {
        DelegationRequest {
            target_agent: target.agent_id.clone(),
            target_project: spec.project.clone(),
            instruction_bytes: spec.instruction.len(),
            handoff: spec.handoff,
        }
    }
}
