//! Delegation specifics (design §3.2, §4, §5): the [`DelegationContext`] of a calling run, taken
//! from the store's task tree and the orchestrator's memory (never from the tool's arguments),
//! the handoff rule, and cancel propagation.
//!
//! * Cycles: the target may not be the caller's agent, any ancestor's agent, or the agent of the
//!   lane a tree was delegated from (`delegation.cycle`, SEC-DLG-01/02). A lane running an
//!   ancestor is refused as well.
//! * Locks: an ancestor's lock on the target project is `lock.ancestor_holds` at once unless the
//!   caller hands its own lock over (`handoff`). A caller that holds the target project's lock
//!   itself always hands it over (`delegate_task`, `ask_agent` and `request_review` alike; it is
//!   the only way the child could run there): the caller goes `waiting_child` when the child is
//!   dispatched, its fence stops being valid, the child gets a new fence, and the caller gets
//!   another new fence when the child ends (SEC-DLG-05). The chain may go deeper (A → B → C on
//!   one project): each suspended task gets the lock back as its child ends. An ancestor that
//!   holds the lock without having handed it down to the caller is still refused at once (it
//!   may be waiting for this very child: a wait would deadlock).
//! * Cancel: the owner's cancel cascades to every open descendant (deepest first); a parent run
//!   may name its **own children** only (`tasks::Actor::ParentRun`), and the named child's open
//!   descendants then go with it as the system's `cancelled{parent_ended}` (deepest first). A
//!   descendant that cannot be cancelled is an error for the caller (`history.unavailable`,
//!   `task.conflict`), never a silent success; a system cascade (`cancel_orphans`) is tried again
//!   every tick until none is left open.

use std::collections::HashMap;

use bridge_rooms::tasks::{
    self, Actor, DelegationContext, HeldLock, Lane, LockError, Reason, TaskId, TaskState,
};

use super::principal::RunIdentity;
use super::queue::TaskSpec;
use super::store::TaskRecord;
use super::{AgentInfo, OrchError, Orchestrator};

/// Where a new delegated task goes in its tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    /// `None`: the new task is the root of a new tree.
    pub(crate) root_task_id: Option<String>,
    pub(crate) parent_task_id: Option<String>,
    pub(crate) depth: u32,
    pub(crate) tree_started_ms: u64,
    /// The caller hands its lock on the project to the new task (asked for, or the caller holds
    /// that project's lock now).
    pub(crate) handoff: bool,
}

/// Who cancels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Canceller {
    /// A device with `room.write` and the group's management ACL (checked by the caller).
    Owner { device_id: String },
    /// The PC's admin channel.
    Pc,
    /// A run, cancelling one of its own children (its token's binding).
    ParentRun(RunIdentity),
}

const MINUTE_MS: u64 = 60 * 1000;

fn active(state: TaskState) -> bool {
    !state.is_terminal() && state != TaskState::Held && state != TaskState::NeedsConfirmation
}

impl Orchestrator {
    /// Steps 8 of submit for a run caller: the context, the call counted, the pure check, the
    /// handoff rule; then where the task goes.
    pub(crate) async fn delegation_place(
        &self,
        run: &RunIdentity,
        target: &AgentInfo,
        spec: &TaskSpec,
        now: u64,
    ) -> Result<Place, OrchError> {
        // The caller's task comes from the store; the binding only names it. It must be the
        // task this run executes now.
        let (caller, tree) = match &run.task_id {
            Some(t) => {
                let rec = self
                    .store
                    .get_task(t)
                    .await
                    .map_err(|_| OrchError::Unavailable)?
                    .ok_or(OrchError::Denied("caller_task"))?;
                let live_run = self
                    .st()
                    .runs
                    .get(t)
                    .is_some_and(|r| r.lane.room_id == run.lane_room_id);
                if rec.to_agent != run.agent_id || rec.state != TaskState::Running || !live_run {
                    return Err(OrchError::Denied("caller_task"));
                }
                let tree = self
                    .store
                    .tasks_of_tree(&rec.root_task_id)
                    .await
                    .map_err(|_| OrchError::Unavailable)?;
                (Some(rec), tree)
            }
            None => (None, Vec::new()),
        };
        let target_waiting = self.waiting_for(&target.agent_id);
        let ctx = self.delegation_context(run, caller.as_ref(), &tree, target_waiting, now);
        // Refused calls count too: a run cannot probe the limits for free.
        self.note_call(&run.origin_ref(), now);
        // The caller holds the target project's lock itself (it is that project's running
        // writer): the child can only ever run there with that lock, so it is handed down
        // whatever the tool (`delegate_task`, `ask_agent`, `request_review`) asked. Otherwise
        // the child would wait on its own ancestor (`lock.ancestor_holds`).
        let own = ctx
            .ancestor_locks
            .iter()
            .any(|h| h.holder == ctx.caller_task && h.project == spec.project);
        let mut req = Self::delegation_request(spec, target);
        req.handoff = spec.handoff || own;
        tasks::check_delegation(&ctx, &req, &self.limits).map_err(OrchError::Delegation)?;
        if spec.handoff && !own {
            return Err(OrchError::Lock(LockError::NotHolder));
        }
        Ok(Place {
            root_task_id: caller.as_ref().map(|c| c.root_task_id.clone()),
            parent_task_id: caller.as_ref().map(|c| c.task_id.clone()),
            depth: ctx.caller_depth.saturating_add(1),
            tree_started_ms: ctx.tree_started_ms,
            handoff: req.handoff,
        })
    }

    /// The pure check's input. `caller`: the run's task (from the store), `tree`: its tree.
    pub(crate) fn delegation_context(
        &self,
        run: &RunIdentity,
        caller: Option<&TaskRecord>,
        tree: &[TaskRecord],
        target_waiting: u32,
        now: u64,
    ) -> DelegationContext {
        let by_id: HashMap<&str, &TaskRecord> =
            tree.iter().map(|t| (t.task_id.as_str(), t)).collect();
        let caller_task = caller.map_or_else(
            || TaskId::new(&format!("lane:{}", run.origin_ref())),
            |c| TaskId::new(&c.task_id),
        );
        let mut ancestor_agents: Vec<String> = Vec::new();
        // The caller's own lane is busy with the caller.
        let mut ancestor_lanes = vec![Lane {
            agent: run.agent_id.clone(),
            project: run.project.clone(),
        }];
        // The caller and its ancestors (for their locks).
        let mut lineage: Vec<String> = Vec::new();
        if let Some(c) = caller {
            lineage.push(c.task_id.clone());
            let mut cur = c.parent_task_id.clone();
            // Bounded by the tree size (a corrupt parent chain cannot loop).
            for _ in 0..tree.len() {
                let Some(p) = cur else {
                    break;
                };
                let Some(t) = by_id.get(p.as_str()) else {
                    break;
                };
                ancestor_agents.push(t.to_agent.clone());
                if active(t.state) {
                    ancestor_lanes.push(Lane {
                        agent: t.to_agent.clone(),
                        project: t.project.clone(),
                    });
                }
                lineage.push(p);
                cur = t.parent_task_id.clone();
            }
            // A tree delegated from a lane without a task: that lane's agent is an ancestor.
            if let Some(root) = by_id.get(c.root_task_id.as_str())
                && let Some(a) = &root.from_agent
            {
                ancestor_agents.push(a.clone());
                if let Some(p) = &root.from_project {
                    ancestor_lanes.push(Lane {
                        agent: a.clone(),
                        project: p.clone(),
                    });
                }
            }
        }
        let caller_children = caller.map_or(0, |c| {
            tree.iter()
                .filter(|t| t.parent_task_id.as_deref() == Some(c.task_id.as_str()))
                .count()
        });
        let st = self.st();
        let recent_calls_ms = st
            .calls
            .get(&run.origin_ref())
            .map(|v| {
                v.iter()
                    .copied()
                    .filter(|t| now.saturating_sub(*t) < MINUTE_MS)
                    .collect()
            })
            .unwrap_or_default();
        let ancestor_locks = lineage
            .iter()
            .filter_map(|t| {
                st.held.get(t).map(|p| HeldLock {
                    project: p.clone(),
                    holder: TaskId::new(t),
                })
            })
            .collect();
        DelegationContext {
            caller_task,
            caller_agent: run.agent_id.clone(),
            ancestor_agents,
            ancestor_lanes,
            caller_depth: caller.map_or(0, |c| c.depth),
            caller_children: u32::try_from(caller_children).unwrap_or(u32::MAX),
            tree_tasks: u32::try_from(tree.len()).unwrap_or(u32::MAX),
            tree_started_ms: caller.map_or(now, |c| c.tree_started_ms),
            now_ms: now,
            recent_calls_ms,
            target_waiting,
            ancestor_locks,
        }
    }

    fn note_call(&self, origin_ref: &str, now: u64) {
        let mut st = self.st();
        // Forget runs with no call in the last minute (bounded memory).
        st.calls
            .retain(|_, v| v.iter().any(|t| now.saturating_sub(*t) < MINUTE_MS));
        let v = st.calls.entry(origin_ref.to_owned()).or_default();
        v.retain(|t| now.saturating_sub(*t) < MINUTE_MS);
        v.push(now);
    }

    /// The strict ancestors of `rec`, from the store. `Err`: the store failed (the caller fails
    /// closed rather than risk waiting on an ancestor's lock).
    pub(crate) async fn ancestors_of(&self, rec: &TaskRecord) -> Result<Vec<TaskId>, OrchError> {
        let Some(first) = rec.parent_task_id.clone() else {
            return Ok(Vec::new());
        };
        let tree = self
            .store
            .tasks_of_tree(&rec.root_task_id)
            .await
            .map_err(|_| OrchError::Unavailable)?;
        let by_id: HashMap<&str, &TaskRecord> =
            tree.iter().map(|t| (t.task_id.as_str(), t)).collect();
        let mut out = Vec::new();
        let mut cur = Some(first);
        for _ in 0..=tree.len() {
            let Some(p) = cur else {
                break;
            };
            cur = by_id.get(p.as_str()).and_then(|t| t.parent_task_id.clone());
            out.push(TaskId::new(&p));
        }
        Ok(out)
    }

    /// `task.cancel` (owner, PC) or a parent run's cancel of its own child (and the child's
    /// subtree, `parent_ended`). Returns the tasks that were cancelled (descendants first). Of a
    /// cancel and another change racing, the first commit wins (`task.already_terminal` for the
    /// loser). If a descendant is left open (the history failed, or its cancel kept losing), the
    /// task itself is still cancelled but the answer is that error, so the owner sees it.
    pub async fn cancel(&self, task_id: &str, by: Canceller) -> Result<Vec<String>, OrchError> {
        if !self.is_recovered() {
            return Err(OrchError::Unavailable);
        }
        let rec = self.task(task_id).await?.ok_or(OrchError::UnknownTask)?;
        if rec.state.is_terminal() {
            return Err(OrchError::AlreadyTerminal);
        }
        match by {
            Canceller::ParentRun(run) => {
                let parent = rec
                    .parent_task_id
                    .clone()
                    .ok_or(OrchError::Denied("not_parent"))?;
                let live = self
                    .st()
                    .runs
                    .get(&parent)
                    .is_some_and(|r| r.lane.room_id == run.lane_room_id);
                if run.task_id.as_deref() != Some(parent.as_str()) || !live {
                    return Err(OrchError::Denied("not_parent"));
                }
                // The child's own subtree goes with it: its grandchildren could never report
                // back, and a handed-off one may hold the lock with its CLI running. The run
                // names its own child only; the rest is the system's `parent_ended` (deepest
                // first, like the owner's cascade), never the run's.
                let _no_submit = self.submitting.lock().await;
                let mut done = Vec::new();
                let below = self
                    .cancel_descendants(
                        &rec,
                        task_id,
                        &Actor::System,
                        (Reason::ParentEnded, "parent_ended"),
                        &mut done,
                    )
                    .await;
                self.cancel_one(
                    rec.clone(),
                    &Actor::ParentRun(TaskId::new(&parent)),
                    (Reason::Request, "cancelled"),
                )
                .await?;
                done.push(task_id.to_owned());
                below?;
                // Once more: a grandchild that slipped in before the child itself ended.
                self.cancel_descendants(
                    &rec,
                    task_id,
                    &Actor::System,
                    (Reason::ParentEnded, "parent_ended"),
                    &mut done,
                )
                .await?;
                Ok(done)
            }
            Canceller::Owner { .. } | Canceller::Pc => {
                let actor = match by {
                    Canceller::Pc => Actor::Pc,
                    _ => Actor::OwnerDevice,
                };
                // No new task enters any tree while the cascade runs (a submit in progress
                // finishes first and is then seen below).
                let _no_submit = self.submitting.lock().await;
                let mut done = Vec::new();
                let why = (Reason::Request, "cancelled");
                // A descendant that could not be cancelled does not keep the task itself
                // running; the error still reaches the owner (below).
                let below = self
                    .cancel_descendants(&rec, task_id, &actor, why, &mut done)
                    .await;
                self.cancel_one(rec.clone(), &actor, why).await?;
                done.push(task_id.to_owned());
                below?;
                // Once more: a child that slipped in before the task itself was cancelled.
                self.cancel_descendants(&rec, task_id, &actor, why, &mut done)
                    .await?;
                Ok(done)
            }
        }
    }

    /// A `waiting_child` parent ended by the Bridge (`timed_out{wait_timeout}`,
    /// `failed{process_exit}`): its children can never report back, and the handed-off one
    /// still holds the parent's lock with its CLI possibly running. Every open descendant is
    /// `cancelled{parent_ended}` by the system (deepest first; each running lane is stopped
    /// before its lock goes). Call it **after** the parent's own `finish`: once the parent's lane
    /// is gone its suspended claim is gone too, so the child's release frees the project (or
    /// returns it to a grandparent that handed it on). While the parent's stopped lane is still
    /// ending, the child's release returns the lock to the parent's claim, which holds it until
    /// that lane is gone (a CLI that may still write never runs without the lock). Returns the
    /// cancelled tasks.
    pub(crate) async fn cancel_orphans(&self, parent: &TaskRecord) -> Vec<String> {
        // No new child enters the tree while the walk runs (as for the owner's cancel).
        let _no_submit = self.submitting.lock().await;
        let mut done = Vec::new();
        let r = self
            .cancel_descendants(
                parent,
                &parent.task_id,
                &Actor::System,
                (Reason::ParentEnded, "parent_ended"),
                &mut done,
            )
            .await;
        // What was cancelled stays cancelled; the rest is tried again every tick
        // (`retry_orphans`) until none is left open. Meanwhile the dispatcher's re-check still
        // refuses any queued child of an ended parent (`task.parent_ended`).
        let mut st = self.st();
        match r {
            Ok(()) => {
                st.orphans.remove(&parent.task_id);
            }
            Err(e) => {
                if st.orphans.insert(parent.task_id.clone()) {
                    tracing::warn!(
                        task = %parent.task_id,
                        code = e.code(),
                        "children of an ended task could not all be cancelled; trying again"
                    );
                }
            }
        }
        done
    }

    /// Every tick: the ended parents whose children are not all cancelled yet, again.
    pub(crate) async fn retry_orphans(&self) {
        let parents: Vec<String> = self.st().orphans.iter().cloned().collect();
        for id in parents {
            match self.task(&id).await {
                Ok(Some(p)) => {
                    self.cancel_orphans(&p).await;
                }
                // Gone from the history: nothing below it to find.
                Ok(None) => {
                    self.st().orphans.remove(&id);
                }
                Err(_) => {}
            }
        }
    }

    /// Cancel every open descendant of `task_id` (deepest first), reading the tree again until
    /// none is left open: a child submitted after a pass is cancelled by the next one. Bounded
    /// (a tree holds at most `max_tree` tasks; a few more passes for races). `Err` when open
    /// descendants remain (the history could not be read, or a cancel kept failing): never `Ok`
    /// with a descendant still open; what was cancelled is in `done` either way.
    async fn cancel_descendants(
        &self,
        rec: &TaskRecord,
        task_id: &str,
        actor: &Actor,
        why: (Reason, &str),
        done: &mut Vec<String>,
    ) -> Result<(), OrchError> {
        let passes = usize::try_from(self.limits.max_tree)
            .unwrap_or(usize::MAX)
            .saturating_add(2);
        let mut last_err = OrchError::Conflict;
        for _ in 0..passes {
            let tree = self
                .store
                .tasks_of_tree(&rec.root_task_id)
                .await
                .map_err(|_| OrchError::Unavailable)?;
            let mut below: Vec<TaskRecord> = descendants(&tree, task_id)
                .into_iter()
                .filter(|d| !d.state.is_terminal())
                .collect();
            if below.is_empty() {
                return Ok(());
            }
            below.sort_by_key(|t| std::cmp::Reverse(t.depth));
            let mut progressed = false;
            for d in below {
                let id = d.task_id.clone();
                match self.cancel_one(d, actor, why).await {
                    Ok(()) => {
                        progressed = true;
                        if !done.contains(&id) {
                            done.push(id);
                        }
                    }
                    // Another change ended it first: not open any more.
                    Err(OrchError::AlreadyTerminal) => progressed = true,
                    Err(e) => last_err = e,
                }
            }
            if !progressed {
                // Every remaining one refused twice: stop rather than spin, and say so (the
                // dispatcher's re-check still refuses a child of an ended parent).
                return Err(last_err);
            }
        }
        // Out of passes: whatever is still open is reported, never passed over.
        let tree = self
            .store
            .tasks_of_tree(&rec.root_task_id)
            .await
            .map_err(|_| OrchError::Unavailable)?;
        if descendants(&tree, task_id)
            .iter()
            .any(|d| !d.state.is_terminal())
        {
            return Err(last_err);
        }
        Ok(())
    }

    /// Cancel one task (one retry on a conflict with a non-terminal change), then end its run.
    pub(super) async fn cancel_one(
        &self,
        rec: TaskRecord,
        actor: &Actor,
        (reason, code): (Reason, &str),
    ) -> Result<(), OrchError> {
        let mut rec = rec;
        for attempt in 0..2 {
            let was = rec.state;
            match self
                .commit(&rec, TaskState::Cancelled, actor, reason, code)
                .await
            {
                Ok(next) => {
                    // `dispatching` too: once its input was handed to the lane it may be in the
                    // CLI already (a `sent` not yet seen), so the lane is stopped before the
                    // lock goes; `needs_confirmation` likewise (its delivery is unknown). A
                    // `dispatching` task that has no run yet has no lane to stop (`finish`
                    // stops only a run's lane).
                    let stop = matches!(
                        was,
                        TaskState::Dispatching
                            | TaskState::Running
                            | TaskState::AwaitingApproval
                            | TaskState::WaitingChild
                            | TaskState::NeedsConfirmation
                    );
                    self.finish(&next, stop).await;
                    return Ok(());
                }
                Err(OrchError::Conflict) if attempt == 0 => {
                    rec = self
                        .refresh(&rec.task_id)
                        .await
                        .ok_or(OrchError::UnknownTask)?;
                }
                Err(e) => return Err(e),
            }
        }
        Err(OrchError::Conflict)
    }
}

/// Every task below `task_id` in `tree` (bounded by the tree size).
fn descendants(tree: &[TaskRecord], task_id: &str) -> Vec<TaskRecord> {
    let mut out: Vec<TaskRecord> = Vec::new();
    let mut frontier = vec![task_id.to_owned()];
    for _ in 0..=tree.len() {
        if frontier.is_empty() {
            break;
        }
        let mut next = Vec::new();
        for t in tree {
            if t.parent_task_id
                .as_deref()
                .is_some_and(|p| frontier.iter().any(|f| f == p))
                && !out.iter().any(|o| o.task_id == t.task_id)
            {
                next.push(t.task_id.clone());
                out.push(t.clone());
            }
        }
        frontier = next;
    }
    out
}
