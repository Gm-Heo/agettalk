//! The approval policy and the signed `delegation.approve` (design §10, PROTOCOL §13.2).
//!
//! Policy at submit:
//! * an owner task: the owner's own command (no extra signature);
//! * a schedule fire: its approved schedule (active, same agent, project and mode);
//! * a delegation or review (every task may write since 2026-12-10): a signature
//!   (`pending_approval`), unless the `standing_approvals` feature is on and a `delegate.write`
//!   standing approval covers (target, project, profile digest, delegating agent) now (one use
//!   consumed; given back if the task is then not stored, so a failed submit never spends it).
//!   A legacy `delegate.read` grant never covers a task (it was given for read-only work);
//! * a prompt the lane's PTY detected is **never** pre-approved: it moves a running task to
//!   `awaiting_approval` and only the owner's answer, through the existing signed answer path,
//!   moves it back (`dispatch.rs`).
//!
//! A signature needs the `delegation.approve` challenge kind, which `ChallengeBook::issue`
//! refuses while its build gate is off: that is `feature.disabled`, both at submit (no
//! pending task is created that could never be approved) and for a challenge request.
//!
//! The challenge binds the action digest (in its text). [`Orchestrator::approve`] recomputes
//! the digest from live data and the text digest from it; any difference is `approval.stale` and
//! nothing changes.
//!
//! **No time limit** (2026-12-14): a pending approval waits for its owner however long (the
//! owner may give a task, close the app and sign hours later). What still ends it: the owner's
//! rejection, the emergency lock ([`Orchestrator::reject_pending_if_locked`]:
//! `rejected{emergency_locked}`), and a Bridge restart (`recover.rs`: `held`). A signature made
//! long after the request still has to match the live action (target agent and its profile
//! digest, project file id and root revision, the room): anything changed is `approval.stale`.

use bridge_rooms::RoomError;
use bridge_rooms::challenge::{ApprovedChallenge, ChallengeKind, sha256};
use bridge_rooms::features::Feature;
use bridge_rooms::talk::{AgentHandle, ProjectName};
use bridge_rooms::tasks::{
    self, Actor, ApprovalAgent, ApprovalRequest, ApprovalScope, DelegationApproval, Reason, TaskId,
    TaskState,
};

use super::queue::{TaskHandle, TaskSpec, action_of, feature_of};
use super::store::{Origin, StandingScope, TaskRecord};
use super::{AgentInfo, OrchError, Orchestrator, ProjectInfo};

/// The first state the policy gives a new task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Policy {
    Queued,
    /// Queued on one use of this standing approval: given back if the task is then not stored
    /// (`queue.rs`), so a failed submit never spends it.
    Standing(String),
    NeedsSignature,
}

/// A verified, consumed approve-v1 signature, as the orchestrator needs it. Made only from an
/// [`ApprovedChallenge`] (which only `ChallengeBook::verify_and_consume` creates), so no other
/// path can claim an approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalProof {
    kind: ChallengeKind,
    request_id: String,
    device_id: String,
    room_id: String,
    text_digest: [u8; 32],
}

impl ApprovalProof {
    pub fn from_challenge(a: &ApprovedChallenge) -> Self {
        Self {
            kind: a.kind(),
            request_id: a.request_id().to_owned(),
            device_id: a.device_id().to_owned(),
            room_id: a.room_id().to_owned(),
            text_digest: a.text_digest(),
        }
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        kind: ChallengeKind,
        request_id: &str,
        device_id: &str,
        room_id: &str,
        text_digest: [u8; 32],
    ) -> Self {
        Self {
            kind,
            request_id: request_id.to_owned(),
            device_id: device_id.to_owned(),
            room_id: room_id.to_owned(),
            text_digest,
        }
    }
}

/// The owner's decision on a `held` or `needs_confirmation` task (`task.resume_held`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldDecision {
    MarkSucceeded,
    MarkFailed,
    /// Queue it again. A delegated task needs a fresh signature (`proof`).
    Rerun,
    Cancel,
}

/// `ChallengeBook::issue` refusals as orchestrator errors: a gated kind while its build gate is
/// off (`room.not_implemented`) is `feature.disabled`.
pub fn issue_error(e: RoomError) -> OrchError {
    match e {
        RoomError::NotImplemented => OrchError::FeatureDisabled,
        RoomError::ApprovalStale => OrchError::ApprovalStale,
        RoomError::RateLimited => OrchError::Denied("rate"),
        _ => OrchError::Invalid,
    }
}

impl Orchestrator {
    /// Step 9 of submit.
    pub(crate) async fn policy(
        &self,
        spec: &TaskSpec,
        rec: &TaskRecord,
    ) -> Result<Policy, OrchError> {
        match spec.origin {
            Origin::OwnerMsg => Ok(Policy::Queued),
            Origin::Schedule => {
                let id = rec
                    .schedule_id
                    .as_deref()
                    .ok_or(OrchError::Denied("schedule"))?;
                let s = self
                    .store
                    .approved_schedule(id)
                    .await
                    .map_err(|_| OrchError::Unavailable)?
                    .ok_or(OrchError::Denied("schedule"))?;
                if !s.active
                    || s.agent_id != rec.to_agent
                    || s.project != rec.project
                    || s.mode != rec.mode
                {
                    return Err(OrchError::Denied("schedule"));
                }
                Ok(Policy::Queued)
            }
            Origin::Delegation | Origin::Review => {
                // A standing approval stands in for the owner's signature on a delegated task
                // inside its scope. Every task may write since 2026-12-10 (no read-only mode); a
                // standing approval never answers a CLI permission prompt (those always go to
                // the phone, SEC-DLG-06).
                if self.feature_on(Feature::StandingApprovals) {
                    let scope = StandingScope {
                        target_agent: rec.to_agent.clone(),
                        project: rec.project.clone(),
                        profile_digest: rec.to_profile_digest,
                        from_agent: rec.from_agent.clone(),
                    };
                    let used = self
                        .store
                        .consume_standing_approval(&scope, rec.created_ms)
                        .await
                        .map_err(|_| OrchError::Unavailable)?;
                    if let Some(id) = used {
                        return Ok(Policy::Standing(id));
                    }
                }
                if !self.gates.issuable(ChallengeKind::DelegationApprove) {
                    return Err(OrchError::FeatureDisabled);
                }
                Ok(Policy::NeedsSignature)
            }
        }
    }

    /// The target agent and the project as they are now. `None`: either is gone.
    pub(crate) fn live(&self, rec: &TaskRecord) -> Option<(AgentInfo, ProjectInfo)> {
        let agent = self.env.agent(&rec.to_agent)?;
        let project = self.env.project(&rec.project)?;
        Some((agent, project))
    }

    /// The approve-v1 `delegation.approve` fields of a pending task for `device_id`, built from
    /// live data (pass them to `ChallengeBook::issue`, map its refusal with [`issue_error`]; build
    /// them again as `current` for `verify_and_consume`). `feature.disabled` while the kind's
    /// build gate is off; `approval.stale` when the live action digest differs from the stored.
    pub async fn approval_challenge(
        &self,
        task_id: &str,
        bridge_id: &str,
        device_id: &str,
    ) -> Result<ApprovalRequest, OrchError> {
        if !self.feature_on(Feature::Delegation)
            || !self.gates.issuable(ChallengeKind::DelegationApprove)
        {
            return Err(OrchError::FeatureDisabled);
        }
        let rec = self.task(task_id).await?.ok_or(OrchError::UnknownTask)?;
        if rec.state != TaskState::PendingApproval {
            return Err(OrchError::Denied("not_pending"));
        }
        self.signed_request(&rec, bridge_id, device_id)
    }

    /// The `delegation.approve` binding of a pending task **rebuilt from live data now**, for the
    /// challenge book's `verify_and_consume(current)` at `approval.sign`. Synchronous (the open
    /// task index and the live agent and project only); the caller holds no rooms lock.
    /// `approval.stale` when the task is no longer pending or anything bound changed.
    pub(crate) fn live_delegation_binding(
        &self,
        task_id: &str,
        bridge_id: &str,
        device_id: &str,
    ) -> Result<bridge_rooms::challenge::ChallengeBinding, OrchError> {
        let rec = self
            .st()
            .open
            .get(task_id)
            .cloned()
            .ok_or(OrchError::ApprovalStale)?;
        if rec.state != TaskState::PendingApproval {
            return Err(OrchError::ApprovalStale);
        }
        self.signed_request(&rec, bridge_id, device_id)
            .map(|r| r.binding)
    }

    fn signed_request(
        &self,
        rec: &TaskRecord,
        bridge_id: &str,
        device_id: &str,
    ) -> Result<ApprovalRequest, OrchError> {
        let group = self
            .env
            .room_of_project(&rec.project)
            .ok_or(OrchError::ApprovalStale)?;
        let (agent, project) = self.live(rec).ok_or(OrchError::ApprovalStale)?;
        let digest = action_of(rec, &agent, &project);
        tasks::verify_action_digest(&rec.action_digest, &digest)
            .map_err(|_| OrchError::ApprovalStale)?;
        let from = AgentHandle::new(&rec.from_label).ok_or(OrchError::Invalid)?;
        let pname = ProjectName::new(&rec.project).ok_or(OrchError::Invalid)?;
        let task = TaskId::new(&rec.task_id);
        tasks::delegation_approval(
            &ApprovalScope {
                bridge_id,
                device_id,
                room_id: &group,
                // A task has no lane session yet: the tree's root id stands for it, generation 0.
                session_id: &rec.root_task_id,
                generation: 0,
            },
            &ApprovalAgent {
                name: &agent.name,
                profile_id: &agent.profile_id,
                profile_digest: agent.profile_digest,
                project: &pname,
            },
            &DelegationApproval {
                task_id: &task,
                from: &from,
                depth: rec.depth,
                mode: rec.mode,
                instruction: &rec.instruction,
                action_digest: digest,
            },
        )
        .map_err(|_| OrchError::Invalid)
    }

    /// Check a proof against the task and the live action (kind, task, group, text digest of
    /// the live action).
    fn check_proof(&self, rec: &TaskRecord, proof: &ApprovalProof) -> Result<(), OrchError> {
        if proof.kind != ChallengeKind::DelegationApprove || proof.request_id != rec.task_id {
            return Err(OrchError::Invalid);
        }
        // The proof was signed for the room the task's project is (a proof from another
        // room, or for a room deleted meanwhile, is stale).
        if self.env.room_of_project(&rec.project).as_deref() != Some(proof.room_id.as_str()) {
            return Err(OrchError::ApprovalStale);
        }
        // Any bridge id: it is not part of the text; the challenge book checked the binding.
        let req = self.signed_request(rec, "-", &proof.device_id)?;
        if sha256(req.text.as_bytes()) != proof.text_digest {
            return Err(OrchError::ApprovalStale);
        }
        Ok(())
    }

    /// `approval.sign` of a `delegation.approve` verified by the challenge book:
    /// `pending_approval → queued` (signer's device), if the live action still matches, however
    /// long after the request (no time limit); changed: `approval.stale` (nothing changes). The
    /// emergency lock refuses it (`emergency.locked`; the tick rejects the task).
    pub async fn approve(&self, proof: &ApprovalProof) -> Result<TaskHandle, OrchError> {
        if !self.feature_on(Feature::Delegation) {
            return Err(OrchError::FeatureDisabled);
        }
        if !self.is_recovered() {
            return Err(OrchError::Unavailable);
        }
        if self.env.emergency_locked() {
            return Err(OrchError::EmergencyLocked);
        }
        let rec = self
            .task(&proof.request_id)
            .await?
            .ok_or(OrchError::UnknownTask)?;
        if !self.feature_on(feature_of(rec.origin)) {
            return Err(OrchError::FeatureDisabled);
        }
        match rec.state {
            TaskState::PendingApproval => {}
            s if s.is_terminal() => return Err(OrchError::AlreadyTerminal),
            _ => return Err(OrchError::Conflict),
        }
        self.check_proof(&rec, proof)?;
        let next = self
            .commit(
                &rec,
                TaskState::Queued,
                &Actor::OwnerDevice,
                Reason::Request,
                "approved",
            )
            .await?;
        Ok(TaskHandle {
            task_id: next.task_id.clone(),
            root_task_id: next.root_task_id.clone(),
            state: next.state,
            existing: false,
        })
    }

    /// The owner declines a pending task: `rejected`.
    pub async fn reject(&self, task_id: &str) -> Result<(), OrchError> {
        let rec = self.task(task_id).await?.ok_or(OrchError::UnknownTask)?;
        self.commit(
            &rec,
            TaskState::Rejected,
            &Actor::OwnerDevice,
            Reason::Request,
            "rejected",
        )
        .await
        .map(|_| ())
    }

    /// While the emergency lock is on, every `pending_approval` task is
    /// `rejected{emergency_locked}` (system), and every task that only waits to run (`queued`,
    /// `waiting_lock`) is `cancelled{emergency_locked}` (system, 2026-12-14: the lock purges
    /// queues; its lock wait goes too). Nothing waits for the owner by time any more, so this
    /// is what ends them when the lock goes on. Run by every tick; one whose change did not
    /// commit (history unavailable, another change first) is tried again next tick. A running
    /// task is left alone here (its lane is the rooms' business).
    pub(crate) async fn reject_pending_if_locked(&self) {
        // Destroys waiting work: only when the lock is read as on (not when it cannot be read).
        if !self.env.emergency_lock_seen_on() {
            return;
        }
        let due: Vec<TaskRecord> = self
            .st()
            .open
            .values()
            .filter(|t| {
                matches!(
                    t.state,
                    TaskState::PendingApproval | TaskState::Queued | TaskState::WaitingLock
                )
            })
            .cloned()
            .collect();
        for rec in due {
            if rec.state == TaskState::PendingApproval {
                let _ = self
                    .commit(
                        &rec,
                        TaskState::Rejected,
                        &Actor::System,
                        Reason::EmergencyLock,
                        "emergency_locked",
                    )
                    .await;
                continue;
            }
            // Not while a dispatch step has it (it re-checks the lock itself); next tick.
            if !self.claim(&rec.task_id) {
                continue;
            }
            let id = rec.task_id.clone();
            let _ = self
                .cancel_one(
                    rec,
                    &Actor::System,
                    (Reason::EmergencyLock, "emergency_locked"),
                )
                .await;
            self.unclaim(&id);
        }
    }

    /// `task.resume_held`: the owner's decision on a `held` / `needs_confirmation` task. Never
    /// automatic. `Rerun` of a delegated task needs a fresh signature over the live action.
    pub async fn resume_held(
        &self,
        task_id: &str,
        decision: HeldDecision,
        proof: Option<&ApprovalProof>,
    ) -> Result<TaskState, OrchError> {
        if !self.is_recovered() {
            return Err(OrchError::Unavailable);
        }
        let rec = self.task(task_id).await?.ok_or(OrchError::UnknownTask)?;
        if !self.feature_on(feature_of(rec.origin)) {
            return Err(OrchError::FeatureDisabled);
        }
        let (to, reason, code) = match decision {
            HeldDecision::MarkSucceeded => (TaskState::Succeeded, Reason::OwnerMark, "owner_mark"),
            HeldDecision::MarkFailed => (TaskState::Failed, Reason::OwnerMark, "owner_mark"),
            HeldDecision::Rerun => {
                if rec.origin.is_delegated() {
                    let p = proof.ok_or(OrchError::Denied("signature_required"))?;
                    self.check_proof(&rec, p)?;
                } else {
                    // Owner and schedule tasks: the live action must still be the stored one.
                    let (agent, project) = self.live(&rec).ok_or(OrchError::ApprovalStale)?;
                    tasks::verify_action_digest(
                        &rec.action_digest,
                        &action_of(&rec, &agent, &project),
                    )
                    .map_err(|_| OrchError::ApprovalStale)?;
                }
                (TaskState::Queued, Reason::Request, "owner_rerun")
            }
            HeldDecision::Cancel => {
                self.cancel(
                    task_id,
                    super::delegation::Canceller::Owner {
                        device_id: String::new(),
                    },
                )
                .await?;
                return Ok(TaskState::Cancelled);
            }
        };
        let next = self
            .commit(&rec, to, &Actor::OwnerDevice, reason, code)
            .await?;
        if next.state.is_terminal() {
            self.finish(&next, false).await;
        }
        Ok(next.state)
    }
}
