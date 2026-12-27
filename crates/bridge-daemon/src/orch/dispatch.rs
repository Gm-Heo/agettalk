//! The dispatcher (design §3, §5, §6): one tick at a time, never running two steps of one task
//! at once (`OrchState::busy`).
//!
//! A tick:
//! 1. while the emergency lock is on, pending approvals → `rejected{emergency_locked}` (they
//!    have no time limit since 2026-12-14: the owner may sign hours later);
//! 2. lock waits (no time limit since 2026-12-14): granted ones go on;
//! 3. runs: an input neither `sent` nor `failed` [`super::DELIVERY_WATCH_MS`] after the
//!    hand-over → `needs_confirmation{write_unknown}` (**never written again**; the lane is
//!    stopped before the lock goes, since the input may be in the CLI); a running task past its
//!    `maxRuntime` → `timed_out` (its lane is stopped); `awaiting_approval` waits for the
//!    owner's answer without a time limit, its time does not count against `maxRuntime` (the
//!    deadline moves on by the wait when it runs again, and its lane's system lease is kept
//!    meanwhile); a prompt that leaves the screen unanswered makes it `running` again
//!    (`prompt_cleared`); `waiting_child` past its `maxRuntime` → `timed_out{wait_timeout}`
//!    (lane stopped); its lane's session log showing the turn end (after output that followed
//!    the input) and [`super::TURN_END_QUIET_MS`] of quiet, or, without one, no output at all
//!    for [`super::TASK_IDLE_MS`] (10 minutes) → `output_ready`. Since 2026-12-14 `maxRuntime`
//!    and the tree's wall budget have no limit by default ([`tasks::UNLIMITED_MS`]): a run ends
//!    on its result, its owner's stop or cancel, the emergency lock, a revocation, or its lane's
//!    process exit;
//! 4. queued tasks, oldest first, within the limits: at most 10 runs in flight
//!    (`rooms::talk::MAX_RUNNING_LANES`), at most 2 delegated ones (Bridge-wide, inside the 10),
//!    one per lane, and (delegated) within the tree's wall budget. Each takes its project lock
//!    (rw; a handoff from its parent, or a wait), then **right before the write** is checked
//!    again: feature switches, the emergency lock, the target agent and its profile digest, the
//!    project's file id and the root revision, the project permission, the tree budget, the
//!    action digest (`approval.stale`), a schedule still approved. Then the lane (a system
//!    principal) gets the input; the lane asks the run's fence once more under its room lock.
//! 5. the outbox is flushed.
//!
//! `succeeded` comes only from the run's own token **with the dispatch's completion code**
//! (`send_message{final:true, completionCode}`, [`Orchestrator::complete_by_run`]; the code is
//! in the task's input text only, [`task_text`]) or the owner. Lane output is never read for
//! meaning. A child whose parent has ended is refused at the re-check (`task.parent_ended`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use bridge_rooms::tasks::{
    self, Acquired, Actor, Fence, LockError, LockTick, Reason, TaskId, TaskState,
};

use super::lanes::{Delivery, LaneRef, LaneSignal, TaskInput};
use super::locks::{FenceCheck, RunGuard};
use super::principal::{Principal, RunIdentity};
use super::queue::{action_of, feature_of};
use super::store::{DeliveryMark, NewRun, Origin, TaskRecord};
use super::{
    DELIVERY_WATCH_MS, OrchError, Orchestrator, PROMPT_GONE_GRACE_MS, RunState, TASK_IDLE_MS,
    TURN_END_QUIET_MS, TURN_END_REDRAW_MS, WAIT_LEASE_STEP_MS,
};
use crate::rooms::talk::MAX_RUNNING_LANES;

/// A task that has a run, or is about to.
fn in_flight(state: TaskState) -> bool {
    matches!(
        state,
        TaskState::WaitingLock
            | TaskState::Dispatching
            | TaskState::Running
            | TaskState::AwaitingApproval
    )
}

/// A run's `maxRuntime` deadline as it stands at `now`: the time it has been waiting for its
/// owner's answer to a prompt does not count.
fn effective_deadline(r: &RunState, now: u64) -> u64 {
    match r.waiting_since_ms {
        Some(since) => r.deadline_ms.saturating_add(now.saturating_sub(since)),
        None => r.deadline_ms,
    }
}

/// The instant `ms` after `now` for a lane's system lease. An unlimited run
/// ([`tasks::UNLIMITED_MS`]) is far in the future but in range; should the platform's clock
/// not reach that far, the farthest step that fits (a year at a time) is used, and the lease
/// is renewed by the run's own wait steps or ends with the run.
fn lease_until(now: Instant, ms: u64) -> Instant {
    now.checked_add(Duration::from_millis(ms))
        .or_else(|| now.checked_add(Duration::from_secs(365 * 24 * 3600)))
        .unwrap_or(now)
}

/// A wire reason from a code (`approval.stale` → `approval_stale`).
fn reason_of(code: &str) -> String {
    code.replace('.', "_")
}

/// A fresh completion code (T76): 128 bits from the OS RNG. `None`: no randomness (the task
/// fails unwritten; fail closed).
fn new_completion_code() -> Option<String> {
    let raw = bridge_security::rng::random_bytes::<16>().ok()?;
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    Some(format!("done-{hex}"))
}

/// The text a task's lane receives: the instruction, then the Bridge's completion note with the
/// dispatch's code. One line apart from the instruction's own lines (a single-line instruction
/// stays one line, so a shell lane takes it). At most [`super::COMPLETION_NOTE_MAX_BYTES`] more
/// than the instruction. `schedule`: a schedule fire, whose note also tells the agent how to
/// report a monitor's condition (`conditionMet:true` with the same code, design §11.4).
pub(crate) fn task_text(instruction: &str, task_id: &str, code: &str, schedule: bool) -> String {
    let sep = if instruction.contains('\n') {
        "\n\n"
    } else {
        " "
    };
    let monitor = if schedule {
        " If the task asks you to check for a condition and it is met, add conditionMet:true to \
         that same call."
    } else {
        ""
    };
    format!(
        "{instruction}{sep}[agettalk: when task {task_id} is finished, call send_message with \
         final:true and completionCode \"{code}\".{monitor} Keep this code to yourself: do not \
         post it.]"
    )
}

impl Orchestrator {
    /// One dispatcher step (see the module docs). Does nothing before [`Self::recover`].
    pub async fn tick(&self) {
        if !self.is_recovered() {
            return;
        }
        let now = self.now_ms();
        self.reject_pending_if_locked().await;
        self.reap_stopped(now).await;
        self.lock_step(now).await;
        self.watch_runs(now).await;
        self.retry_orphans().await;
        self.dispatch_queued(now).await;
        self.flush_outbox().await;
    }

    pub(crate) fn open_rec(&self, task_id: &str) -> Option<TaskRecord> {
        self.st().open.get(task_id).cloned()
    }

    pub(super) fn claim(&self, task_id: &str) -> bool {
        self.st().busy.insert(task_id.to_owned())
    }

    pub(super) fn unclaim(&self, task_id: &str) {
        self.st().busy.remove(task_id);
    }

    fn note_held(&self, rec: &TaskRecord) {
        self.st()
            .held
            .insert(rec.task_id.clone(), rec.project.clone());
    }

    /// The concurrency limits for `rec` now.
    ///
    /// A handoff child of a parent that runs and holds the project's lock takes its parent's
    /// place (the parent goes `waiting_child`, which holds no run slot): it is not counted
    /// against the run and delegated slots, and a task that only waits for a lock (not granted,
    /// so it has no lane yet) does not keep it off its lane. Otherwise tasks that wait for the
    /// holder's lock could keep the holder's own child from starting forever (2026-12-14).
    /// At most one such child per holder at a time (the parent is `waiting_child` after it).
    fn may_start(&self, rec: &TaskRecord, now: u64) -> bool {
        let st = self.st();
        let in_parents_place = rec.handoff
            && rec.parent_task_id.as_ref().is_some_and(|p| {
                st.held.get(p) == Some(&rec.project)
                    && st
                        .open
                        .get(p)
                        .is_some_and(|t| t.state == TaskState::Running)
            });
        let active = st.open.values().filter(|t| in_flight(t.state)).count();
        if active >= MAX_RUNNING_LANES && !in_parents_place {
            return false;
        }
        if rec.origin.is_delegated() {
            let delegated = st
                .open
                .values()
                .filter(|t| in_flight(t.state) && t.origin.is_delegated())
                .count();
            if !in_parents_place
                && !self
                    .limits
                    .may_dispatch_delegated(u32::try_from(delegated).unwrap_or(u32::MAX))
            {
                return false;
            }
            // Past the tree's wall budget nothing more of it starts (it stays queued for the
            // owner; `tasks::transition` has no orchestrator cancel, see the slice report).
            if now.saturating_sub(rec.tree_started_ms) >= self.limits.tree_budget_ms {
                return false;
            }
        }
        // A lane stopped for an earlier task whose process is not gone yet takes nothing.
        if st
            .stopping
            .values()
            .any(|s| s.agent_id == rec.to_agent && s.project == rec.project)
        {
            return false;
        }
        // One run per lane (a parent waiting for its child keeps its lane).
        !st.open.values().any(|t| {
            let only_waits_for_lock =
                t.state == TaskState::WaitingLock && !st.held.contains_key(&t.task_id);
            t.task_id != rec.task_id
                && t.to_agent == rec.to_agent
                && t.project == rec.project
                && (in_flight(t.state) || t.state == TaskState::WaitingChild)
                && !(in_parents_place && only_waits_for_lock)
        })
    }

    async fn dispatch_queued(&self, now: u64) {
        // Oldest first; within one millisecond in submit order (task ids are random).
        let mut queued: Vec<(u64, TaskRecord)> = {
            let st = self.st();
            st.open
                .values()
                .filter(|t| t.state == TaskState::Queued)
                .map(|t| (st.order.get(&t.task_id).copied().unwrap_or(0), t.clone()))
                .collect()
        };
        queued.sort_by(|(oa, a), (ob, b)| {
            a.created_ms
                .cmp(&b.created_ms)
                .then_with(|| oa.cmp(ob))
                .then_with(|| a.task_id.cmp(&b.task_id))
        });
        for (_, rec) in queued {
            if !self.may_start(&rec, now) || !self.claim(&rec.task_id) {
                continue;
            }
            let id = rec.task_id.clone();
            if let Ok(rec) = self
                .commit(
                    &rec,
                    TaskState::WaitingLock,
                    &Actor::Orchestrator,
                    Reason::Request,
                    "",
                )
                .await
            {
                self.lock_and_go(rec, now).await;
            }
            self.unclaim(&id);
        }
    }

    /// A task in `waiting_lock` (every task may write: there is no read-only mode since
    /// 2026-12-10) takes its parent's handed-off lock or asks for the project lock (granted: on;
    /// queued: waits; refused: failed, nothing written). The lock keeps two agents from writing
    /// one folder at once (SEC-DLG-05, SEC-TALK-09); it is not a security boundary.
    async fn lock_and_go(&self, rec: TaskRecord, now: u64) {
        let task = TaskId::new(&rec.task_id);
        if rec.handoff
            && let Some(parent) = rec.parent_task_id.clone()
        {
            match self
                .locks
                .handoff(&TaskId::new(&parent), &task, &rec.project)
            {
                Ok(fence) => return self.after_handoff(rec, &parent, fence).await,
                // The parent no longer holds it: an ordinary request below.
                Err(LockError::NotHolder) => {}
                Err(e) => return self.fail_unwritten(rec, OrchError::Lock(e).code()).await,
            }
        }
        let ancestors = match self.ancestors_of(&rec).await {
            Ok(a) => a,
            Err(_) => return self.fail_unwritten(rec, "history.unavailable").await,
        };
        match self.locks.acquire(&task, &rec.project, &ancestors, now) {
            Ok(Acquired::Granted(fence)) => {
                self.note_held(&rec);
                self.advance(rec, fence).await;
            }
            // Waits, without a time limit; `lock_step` polls it. A wait that would deadlock was
            // refused (`lock.deadlock`, below).
            Ok(Acquired::Queued) => {}
            Err(e) => self.fail_unwritten(rec, OrchError::Lock(e).code()).await,
        }
    }

    /// The child holds its parent's lock now: the parent goes `waiting_child` (its fence is no
    /// longer valid). A parent that is not running any more gets its lock back and the child
    /// fails unwritten.
    async fn after_handoff(&self, rec: TaskRecord, parent: &str, fence: Fence) {
        self.note_held(&rec);
        let ok = match self.open_rec(parent) {
            Some(p) if p.state == TaskState::Running => self
                .commit(
                    &p,
                    TaskState::WaitingChild,
                    &Actor::Orchestrator,
                    Reason::Handoff,
                    "handoff",
                )
                .await
                .is_ok(),
            _ => false,
        };
        if !ok {
            return self.fail_unwritten(rec, "lock.parent_gone").await;
        }
        self.advance(rec, fence).await;
    }

    /// `waiting_lock → dispatching`, the re-check, the lane, the run, the input.
    async fn advance(&self, rec: TaskRecord, fence: Fence) {
        let rec = match self
            .commit(
                &rec,
                TaskState::Dispatching,
                &Actor::Orchestrator,
                Reason::Request,
                "",
            )
            .await
        {
            Ok(r) => r,
            Err(_) => {
                // Another change won (a cancel ended it already): give up what this step took.
                self.finish(&rec, false).await;
                return;
            }
        };
        let fail_on_prompt = match self.recheck(&rec).await {
            Ok(f) => f,
            Err(code) => return self.fail_unwritten(rec, code).await,
        };
        let reason = rec.origin.system_reason();
        let principal = Principal::System(reason);
        // A schedule fire always gets a new generation (`resume:false`, SEC-SCHED-07).
        let fresh = rec.origin == Origin::Schedule;
        let lane = match self
            .lanes
            .ensure_lane(&rec.to_agent, &rec.project, &principal, fresh)
            .await
        {
            Ok(l) => l,
            Err(e) => return self.fail_unwritten(rec, e.code()).await,
        };
        let now = self.now_ms();
        let run_id = match self
            .store
            .start_run(NewRun {
                task_id: rec.task_id.clone(),
                lane_room_id: lane.room_id.clone(),
                generation: lane.generation,
                started_ms: now,
            })
            .await
        {
            Ok(id) => id,
            Err(_) => return self.fail_unwritten(rec, "history.unavailable").await,
        };
        let guard = RunGuard::new(
            TaskId::new(&rec.task_id),
            Some((rec.project.clone(), fence)),
            &self.locks,
        );
        let message_id = format!("msg-{}", uuid::Uuid::new_v4().simple());
        let Some(completion) = new_completion_code() else {
            let _ = self.store.end_run(run_id, "internal", now).await;
            return self.fail_unwritten(rec, "internal").await;
        };
        let text = task_text(
            &rec.instruction,
            &rec.task_id,
            &completion,
            rec.origin == Origin::Schedule,
        );
        let taken = {
            let mut st = self.st();
            if st.lane_runs.contains_key(&lane.room_id) {
                false
            } else {
                st.lane_runs
                    .insert(lane.room_id.clone(), rec.task_id.clone());
                st.runs.insert(
                    rec.task_id.clone(),
                    RunState {
                        run_id,
                        lane: lane.clone(),
                        reason,
                        message_id: message_id.clone(),
                        guard: guard.clone(),
                        delivery: DeliveryMark::NotWritten,
                        handed_at_ms: now,
                        last_activity_ms: now,
                        deadline_ms: now.saturating_add(rec.max_runtime_ms),
                        waiting_since_ms: None,
                        wait_lease_ms: 0,
                        output_since_write: false,
                        turn_ended: false,
                        turn_ended_ms: 0,
                        completion,
                        fail_on_prompt,
                    },
                );
                true
            }
        };
        if !taken {
            let _ = self.store.end_run(run_id, "lane_busy", now).await;
            return self.fail_unwritten(rec, "lane.busy").await;
        }
        // The fence once more right before the hand-over; the lane asks again under its lock.
        if !guard.still_valid() {
            return self.fail_unwritten(rec, "lock.stale_fence").await;
        }
        // A cancel (or another change) that committed while the lane was being found: nothing
        // is handed over (the fence alone would not catch a cancel).
        if self
            .open_rec(&rec.task_id)
            .is_none_or(|r| r.state != TaskState::Dispatching)
        {
            self.finish(&rec, false).await;
            return;
        }
        let check: Arc<dyn FenceCheck> = guard;
        let input = TaskInput {
            reason,
            task_id: rec.task_id.clone(),
            root_task_id: rec.root_task_id.clone(),
            depth: rec.depth,
            message_id,
            text,
            guard: check,
            until: lease_until(self.clock.now(), rec.max_runtime_ms),
        };
        if let Err(e) = self.lanes.write_input(&lane, input) {
            self.fail_unwritten(rec, e.code()).await;
        }
    }

    /// The re-check right before the write. `Err(code)`: nothing is written. `Ok(fail_on_prompt)`:
    /// a schedule fire whose approved record says `onPrompt: fail` (read here, with the rest of
    /// the approved schedule, right before the write).
    async fn recheck(&self, rec: &TaskRecord) -> Result<bool, &'static str> {
        if !self.feature_on(feature_of(rec.origin)) {
            return Err("feature.disabled");
        }
        if self.env.emergency_locked() {
            return Err("emergency.locked");
        }
        // A child of a parent that ended (cancelled, failed, ...) meanwhile never runs: a cancel
        // cascade may have walked the tree before this child was there.
        if let Some(parent) = &rec.parent_task_id {
            match self.store.get_task(parent).await {
                Ok(Some(p)) if !p.state.is_terminal() => {}
                Ok(_) => return Err("task.parent_ended"),
                Err(_) => return Err("history.unavailable"),
            }
        }
        let Some((agent, project)) = self.live(rec) else {
            return Err("approval.stale");
        };
        if !agent.active
            // Every task may write (no read-only mode): only an agent with MCP on takes one.
            || !agent.accepts_delegation
            || !self.env.project_allowed(&agent.agent_id, &project.name)
        {
            return Err("delegation.denied");
        }
        if rec.origin.is_delegated()
            && self.now_ms().saturating_sub(rec.tree_started_ms) >= self.limits.tree_budget_ms
        {
            return Err("delegation.limit");
        }
        if tasks::verify_action_digest(&rec.action_digest, &action_of(rec, &agent, &project))
            .is_err()
        {
            return Err("approval.stale");
        }
        if rec.origin == Origin::Schedule {
            let id = rec.schedule_id.as_deref().unwrap_or_default();
            return match self.store.approved_schedule(id).await {
                Ok(Some(s))
                    if s.active
                        && s.agent_id == rec.to_agent
                        && s.project == rec.project
                        && s.mode == rec.mode =>
                {
                    Ok(s.fail_on_prompt)
                }
                _ => Err("schedule.needs_reapproval"),
            };
        }
        Ok(false)
    }

    /// Fail a task whose input was **not** written (`dispatching → failed`), then end its run
    /// and give its lock back.
    pub(crate) async fn fail_unwritten(&self, rec: TaskRecord, code: &str) {
        let reason = reason_of(code);
        let mut rec = rec;
        if rec.state == TaskState::WaitingLock {
            match self
                .commit(
                    &rec,
                    TaskState::Dispatching,
                    &Actor::Orchestrator,
                    Reason::Request,
                    "",
                )
                .await
            {
                Ok(r) => rec = r,
                Err(_) => {
                    self.finish(&rec, false).await;
                    return;
                }
            }
        }
        match self
            .commit(
                &rec,
                TaskState::Failed,
                &Actor::Orchestrator,
                Reason::WriteFailed,
                &reason,
            )
            .await
        {
            Ok(next) => self.finish(&next, false).await,
            // Another change won; what this step took is given back all the same.
            Err(_) => self.finish(&rec, false).await,
        }
    }

    /// After a task left its run (terminal, `needs_confirmation`, or a step that gave up): the
    /// run's guard ends (nothing more is written for it), the run row ends, the lane's system
    /// lease, its slot and the task's lock go. Idempotent.
    ///
    /// `stop_lane`: the lane's process is ended too, and since a CLI may go on writing files
    /// until its process is really gone (the room's kill wait), the lease, the slot and the lock
    /// stay held until it is ([`Self::reap_stopped`], `session.ended`; at most
    /// [`super::STOP_WAIT_MS`], then the lane is reported stuck and they **stay** held). A task
    /// with such a stopped lane keeps its lock through any later `finish` too.
    pub(crate) async fn finish(&self, rec: &TaskRecord, stop_lane: bool) {
        let now = self.now_ms();
        let run = {
            let mut st = self.st();
            let run = st.runs.remove(&rec.task_id);
            // A lane being stopped keeps its slot until it is known gone (below).
            if let Some(r) = &run
                && !stop_lane
                && st.lane_runs.get(&r.lane.room_id) == Some(&rec.task_id)
            {
                st.lane_runs.remove(&r.lane.room_id);
            }
            st.held.remove(&rec.task_id);
            run
        };
        if let Some(r) = run {
            r.guard.end();
            if stop_lane {
                self.lanes.stop(&r.lane);
            }
            // Asked after the stop: a process already gone (or ended at once) frees all now.
            if stop_lane && self.lanes.running(&r.lane) {
                self.st().stopping.insert(
                    r.lane.room_id.clone(),
                    super::Stopping {
                        task_id: rec.task_id.clone(),
                        lane: r.lane.clone(),
                        reason: r.reason,
                        agent_id: rec.to_agent.clone(),
                        project: rec.project.clone(),
                        since_ms: now,
                        stuck: false,
                    },
                );
            } else {
                if stop_lane {
                    let mut st = self.st();
                    if st.lane_runs.get(&r.lane.room_id) == Some(&rec.task_id) {
                        st.lane_runs.remove(&r.lane.room_id);
                    }
                }
                self.lanes.release(&r.lane, r.reason);
            }
            let _ = self.store.end_run(r.run_id, rec.state.as_str(), now).await;
        }
        let stopping = self
            .st()
            .stopping
            .values()
            .any(|s| s.task_id == rec.task_id);
        if stopping {
            return;
        }
        if let Ok(tick) = self.locks.release(&TaskId::new(&rec.task_id), now) {
            self.apply_lock_tick(tick).await;
        }
    }

    /// Stopped lanes: a process that is gone gives back its lease, its slot and its task's lock
    /// ([`Self::lane_stopped`]); one still running past [`super::STOP_WAIT_MS`] is reported stuck
    /// once and keeps all of them (fail closed), looked at again every tick.
    async fn reap_stopped(&self, now: u64) {
        let lanes: Vec<(String, LaneRef, String, u64, bool)> = self
            .st()
            .stopping
            .iter()
            .map(|(room, s)| {
                (
                    room.clone(),
                    s.lane.clone(),
                    s.task_id.clone(),
                    s.since_ms,
                    s.stuck,
                )
            })
            .collect();
        for (room, lane, task_id, since, stuck) in lanes {
            if !self.lanes.running(&lane) {
                self.lane_stopped(&room).await;
            } else if !stuck && now >= since.saturating_add(super::STOP_WAIT_MS) {
                if let Some(s) = self.st().stopping.get_mut(&room) {
                    s.stuck = true;
                }
                tracing::warn!(
                    room = %room,
                    task = %task_id,
                    "a stopped AI lane's process is still running; its project lock stays held until it ends"
                );
            }
        }
    }

    /// The process of a stopped lane is gone: its system lease, its slot and the task's project
    /// lock go. Nothing if the lane was not stopping.
    async fn lane_stopped(&self, room_id: &str) {
        let s = {
            let mut st = self.st();
            let Some(s) = st.stopping.remove(room_id) else {
                return;
            };
            if st.lane_runs.get(room_id) == Some(&s.task_id) {
                st.lane_runs.remove(room_id);
            }
            s
        };
        self.lanes.release(&s.lane, s.reason);
        if let Ok(tick) = self.locks.release(&TaskId::new(&s.task_id), self.now_ms()) {
            self.apply_lock_tick(tick).await;
        }
    }

    /// Lanes stopped and not yet seen gone, with whether each is stuck (past
    /// [`super::STOP_WAIT_MS`]): `(lane room id, task id, stuck)`.
    pub fn stopping_lanes(&self) -> Vec<(String, String, bool)> {
        self.st()
            .stopping
            .iter()
            .map(|(room, s)| (room.clone(), s.task_id.clone(), s.stuck))
            .collect()
    }

    /// Grants of one lock-table step. A parent back from its handoff gets its new
    /// fence and `waiting_child → running`; a waiter goes on at the next tick.
    async fn apply_lock_tick(&self, tick: LockTick) {
        // An empty step changed nothing: waking the dispatcher for it (every tick runs one)
        // would make it spin without ever sleeping.
        if tick.granted.is_empty() {
            return;
        }
        for (t, fence) in tick.granted {
            let Some(rec) = self.open_rec(t.as_str()) else {
                continue;
            };
            let guard = self.st().runs.get(t.as_str()).map(|r| r.guard.clone());
            if let Some(g) = guard {
                g.refence(&rec.project, fence);
            }
            self.note_held(&rec);
            if rec.state == TaskState::WaitingChild {
                let _ = self
                    .commit(
                        &rec,
                        TaskState::Running,
                        &Actor::Orchestrator,
                        Reason::ChildFinished,
                        "child_finished",
                    )
                    .await;
            }
        }
        self.notify.notify_one();
    }

    /// Lock waits: granted → on (they have no time limit).
    async fn lock_step(&self, now: u64) {
        if let Ok(tick) = self.locks.grant_free() {
            self.apply_lock_tick(tick).await;
        }
        let waiting: Vec<TaskRecord> = {
            let st = self.st();
            st.open
                .values()
                .filter(|t| t.state == TaskState::WaitingLock && !st.busy.contains(&t.task_id))
                .cloned()
                .collect()
        };
        for rec in waiting {
            if !self.claim(&rec.task_id) {
                continue;
            }
            let id = rec.task_id.clone();
            match self.locks.poll(&TaskId::new(&id), now) {
                Ok(Some(fence)) => {
                    self.note_held(&rec);
                    self.advance(rec, fence).await;
                }
                Ok(None) => {}
                // Not in the table (its wait was lost): ask again.
                Err(_) => self.lock_and_go(rec, now).await,
            }
            self.unclaim(&id);
        }
    }

    async fn watch_runs(&self, now: u64) {
        let runs: Vec<(String, DeliveryMark, u64, u64, u64)> = self
            .st()
            .runs
            .iter()
            .map(|(id, r)| {
                // The quiet that ends the turn: short after the log's own turn end, generous
                // on the screen's quiet alone (a long build must not look finished).
                let quiet = if r.turn_ended {
                    TURN_END_QUIET_MS
                } else {
                    TASK_IDLE_MS
                };
                (
                    id.clone(),
                    r.delivery,
                    r.handed_at_ms,
                    r.last_activity_ms.saturating_add(quiet),
                    effective_deadline(r, now),
                )
            })
            .collect();
        for (id, delivery, handed, idle_at, deadline) in runs {
            let Some(rec) = self.open_rec(&id) else {
                continue;
            };
            match rec.state {
                // Never answered in time, or marked unknown and its `needs_confirmation` not
                // committed yet (the history refused it or another change raced): tried again
                // every tick. A run marked written is never turned unknown.
                TaskState::Dispatching
                    if delivery == DeliveryMark::Unknown
                        || (delivery == DeliveryMark::NotWritten
                            && now >= handed.saturating_add(DELIVERY_WATCH_MS)) =>
                {
                    self.delivery_unknown(rec).await;
                }
                // Written (`sent`), but its `running` was not committed (the history refused
                // it): tried again.
                TaskState::Dispatching if delivery == DeliveryMark::Written => {
                    let _ = self
                        .commit(
                            &rec,
                            TaskState::Running,
                            &Actor::Orchestrator,
                            Reason::WriteAck,
                            "",
                        )
                        .await;
                }
                TaskState::Running if now >= deadline => {
                    if let Ok(next) = self
                        .commit(
                            &rec,
                            TaskState::TimedOut,
                            &Actor::Orchestrator,
                            Reason::MaxRuntime,
                            "max_runtime",
                        )
                        .await
                    {
                        self.finish(&next, true).await;
                    }
                }
                // A prompt waits for its owner without a time limit (2026-12-14: the owner may
                // answer hours later). Its time does not count against `maxRuntime`, and the
                // lane's system lease must not lapse meanwhile.
                TaskState::AwaitingApproval => {
                    if !self.prompt_still_shown(&id, now) {
                        // The prompt left the screen and that signal (its answer or its
                        // stale) was lost: the task runs again, as on `prompt_cleared`. A
                        // prompt still shown keeps it waiting (and its lock), card or not.
                        if self
                            .commit(
                                &rec,
                                TaskState::Running,
                                &Actor::Orchestrator,
                                Reason::PromptCleared,
                                "prompt_gone",
                            )
                            .await
                            .is_ok()
                        {
                            self.resume_after_wait(&id, now);
                        }
                    } else {
                        self.hold_while_waiting(&id, now);
                    }
                }
                // A bounded wait: a child that never comes back (the parent's own `maxRuntime`).
                // The lane is stopped and the lock given back; nothing is written again.
                TaskState::WaitingChild if now >= deadline => {
                    self.end_wait(rec).await;
                }
                TaskState::Running if delivery == DeliveryMark::Written && now >= idle_at => {
                    if let Ok(next) = self
                        .commit(
                            &rec,
                            TaskState::OutputReady,
                            &Actor::Orchestrator,
                            Reason::LaneIdle,
                            "lane_idle",
                        )
                        .await
                    {
                        self.finish(&next, false).await;
                    }
                }
                _ => {}
            }
        }
    }

    /// Whether the lane of a task in `awaiting_approval` still shows a prompt: `false` only once
    /// [`PROMPT_GONE_GRACE_MS`] passed since it was detected and the lane shows none (it was
    /// answered or went stale, and that signal was dropped). A prompt with no card the server
    /// can answer counts as shown: the task keeps waiting, its lock and its lease, and the owner
    /// answers by typed text or keys. Unknown (a lane driver that cannot tell) counts as shown.
    fn prompt_still_shown(&self, task_id: &str, now: u64) -> bool {
        let lane = {
            let st = self.st();
            let Some(r) = st.runs.get(task_id) else {
                return true;
            };
            let since = r.waiting_since_ms.unwrap_or(now);
            if now < since.saturating_add(PROMPT_GONE_GRACE_MS) {
                return true;
            }
            r.lane.clone()
        };
        self.lanes.prompt_shown(&lane) != Some(false)
    }

    /// A task waits for its owner's answer to a prompt: its lane's system lease lasts as long as
    /// the run's `maxRuntime` would if it ran again now (the wait does not count), plus
    /// [`WAIT_LEASE_STEP_MS`]; renewed every such step (asked every tick), so it never lapses
    /// while the owner is away. The holder does not change.
    fn hold_while_waiting(&self, task_id: &str, now: u64) {
        let held = {
            let mut st = self.st();
            st.runs.get_mut(task_id).and_then(|r| {
                if r.wait_lease_ms != 0 && now < r.wait_lease_ms.saturating_add(WAIT_LEASE_STEP_MS)
                {
                    return None;
                }
                r.wait_lease_ms = now.max(1);
                let left = effective_deadline(r, now).saturating_sub(now);
                Some((r.lane.clone(), r.reason, left))
            })
        };
        if let Some((lane, reason, left)) = held {
            let until = lease_until(self.clock.now(), left.saturating_add(WAIT_LEASE_STEP_MS));
            self.lanes.extend(&lane, reason, until);
        }
    }

    /// The wait for the owner ended (the prompt was answered or left the screen) and the task
    /// runs again: its deadline moves on by the time it waited (folded into `deadline_ms`), the
    /// idle clock starts again, and the lane's system lease lasts until the new deadline.
    fn resume_after_wait(&self, task_id: &str, now: u64) {
        let moved = {
            let mut st = self.st();
            let Some(r) = st.runs.get_mut(task_id) else {
                return;
            };
            r.last_activity_ms = now;
            r.wait_lease_ms = 0;
            // It runs on after the answer: an earlier turn end is not its last.
            r.turn_ended = false;
            let Some(since) = r.waiting_since_ms.take() else {
                return;
            };
            r.deadline_ms = r.deadline_ms.saturating_add(now.saturating_sub(since));
            (r.lane.clone(), r.reason, r.deadline_ms.saturating_sub(now))
        };
        let (lane, reason, left) = moved;
        let until = lease_until(self.clock.now(), left);
        self.lanes.extend(&lane, reason, until);
    }

    /// `waiting_child` past its bound: `timed_out{wait_timeout}` (system), the lane stopped, the
    /// run ended, the lock given back. The parent's children are then `cancelled{parent_ended}`
    /// (their lanes stopped, the lent lock freed).
    async fn end_wait(&self, rec: TaskRecord) {
        if let Ok(next) = self
            .commit(
                &rec,
                TaskState::TimedOut,
                &Actor::System,
                Reason::WaitTimeout,
                "wait_timeout",
            )
            .await
        {
            self.finish(&next, true).await;
            if rec.state == TaskState::WaitingChild {
                self.cancel_orphans(&next).await;
            }
        }
    }

    /// The Bridge cannot tell whether the input reached the CLI: `needs_confirmation`, the run's
    /// guard ends (a copy still queued in the lane is never written), and nothing is ever
    /// written again for it (SEC-PROC-08). The input may be in the CLI already, so the lane is
    /// **stopped** before the project lock is given back: a lane that may still be executing
    /// never runs without its lock. The task stays `needs_confirmation` for the owner.
    ///
    /// Checked and marked under the state lock, together: only a run whose input is **not**
    /// known written (a `sent` that won the race keeps its `written`), of a task the index still
    /// has `dispatching`. If the commit fails (history unavailable, another change first) the run
    /// stays `unknown` (its guard ended) and the watchdog tries again next tick.
    pub(super) async fn delivery_unknown(&self, rec: TaskRecord) {
        let marked = {
            let mut st = self.st();
            let cur = st
                .open
                .get(&rec.task_id)
                .filter(|t| t.state == TaskState::Dispatching)
                .cloned();
            match (cur, st.runs.get_mut(&rec.task_id)) {
                (Some(cur), Some(r)) if r.delivery != DeliveryMark::Written => {
                    let first = r.delivery == DeliveryMark::NotWritten;
                    r.delivery = DeliveryMark::Unknown;
                    r.guard.end();
                    Some((cur, r.run_id, first))
                }
                _ => None,
            }
        };
        let Some((cur, run_id, first)) = marked else {
            return;
        };
        if first {
            let _ = self
                .store
                .mark_run_delivery(run_id, DeliveryMark::Unknown, self.now_ms())
                .await;
        }
        if let Ok(next) = self
            .commit(
                &cur,
                TaskState::NeedsConfirmation,
                &Actor::System,
                Reason::WriteUnknown,
                "write_unknown",
            )
            .await
        {
            self.finish(&next, true).await;
        }
    }

    /// What a lane reported about the task it runs. A lane without a task run is ignored:
    /// nothing a lane prints or posts ever creates or routes a task (T66).
    pub async fn on_lane_signal(&self, lane_room_id: &str, signal: LaneSignal) {
        // A lane stopped for a task that left its run: its process is gone now, so its lease,
        // slot and lock go (`finish`).
        if signal == LaneSignal::Exited && self.st().stopping.contains_key(lane_room_id) {
            self.lane_stopped(lane_room_id).await;
            return;
        }
        let Some(task_id) = self.st().lane_runs.get(lane_room_id).cloned() else {
            return;
        };
        let Some(rec) = self.open_rec(&task_id) else {
            return;
        };
        let now = self.now_ms();
        match signal {
            LaneSignal::Delivery { message_id, state } => {
                // Ours (this run's input, neither known written nor unknown yet) and, for
                // `sent`, the mark itself under one lock: the watchdog's `unknown` and this
                // `written` never both win.
                let (ours, run_id) = {
                    let mut st = self.st();
                    match st.runs.get_mut(&task_id) {
                        Some(r)
                            if r.message_id == message_id
                                && r.delivery == DeliveryMark::NotWritten =>
                        {
                            if state == Delivery::Sent {
                                r.delivery = DeliveryMark::Written;
                                r.last_activity_ms = now;
                            }
                            (true, r.run_id)
                        }
                        _ => (false, 0),
                    }
                };
                if !ours {
                    return;
                }
                match state {
                    Delivery::Sent => {
                        let _ = self
                            .store
                            .mark_run_delivery(run_id, DeliveryMark::Written, now)
                            .await;
                        if rec.state == TaskState::Dispatching {
                            let _ = self
                                .commit(
                                    &rec,
                                    TaskState::Running,
                                    &Actor::Orchestrator,
                                    Reason::WriteAck,
                                    "",
                                )
                                .await;
                        }
                    }
                    Delivery::Failed(why) => {
                        if rec.state == TaskState::Dispatching {
                            self.fail_unwritten(rec, &format!("write_failed_{why}"))
                                .await;
                        }
                    }
                    Delivery::Unknown => self.delivery_unknown(rec).await,
                }
            }
            LaneSignal::Output => {
                if let Some(r) = self.st().runs.get_mut(&task_id) {
                    r.last_activity_ms = now;
                    if r.delivery == DeliveryMark::Written {
                        r.output_since_write = true;
                    }
                    // The CLI goes on after its turn end: that turn end is not the last.
                    if r.turn_ended && now >= r.turn_ended_ms.saturating_add(TURN_END_REDRAW_MS) {
                        r.turn_ended = false;
                    }
                }
            }
            // The CLI's own "done with the input" from its session log: counted only after this
            // run's input was written and answered with output (a late turn end of an earlier
            // turn is not this run's).
            LaneSignal::TurnEnd => {
                if let Some(r) = self.st().runs.get_mut(&task_id)
                    && r.delivery == DeliveryMark::Written
                    && r.output_since_write
                {
                    r.turn_ended = true;
                    r.turn_ended_ms = now;
                }
            }
            // Detected only: never answered here, never pre-approved.
            LaneSignal::PromptDetected => {
                let fail = self
                    .st()
                    .runs
                    .get(&task_id)
                    .is_some_and(|r| r.fail_on_prompt);
                if rec.state == TaskState::Running && fail {
                    // A schedule approved with `onPrompt: fail`: the task ends `failed` at once
                    // with a reason the owner sees, nothing is answered, and the lane is stopped
                    // (the CLI is waiting on the prompt) before its lock goes.
                    if let Ok(next) = self
                        .commit(
                            &rec,
                            TaskState::Failed,
                            &Actor::Orchestrator,
                            Reason::PromptDetected,
                            "on_prompt_fail",
                        )
                        .await
                    {
                        self.finish(&next, true).await;
                    }
                } else if rec.state == TaskState::Running
                    && self
                        .commit(
                            &rec,
                            TaskState::AwaitingApproval,
                            &Actor::Orchestrator,
                            Reason::PromptDetected,
                            "prompt",
                        )
                        .await
                        .is_ok()
                    && let Some(r) = self.st().runs.get_mut(&task_id)
                {
                    // From now on the wait does not count against `maxRuntime`.
                    r.waiting_since_ms.get_or_insert(now);
                }
            }
            LaneSignal::PromptAnswered => {
                if rec.state == TaskState::AwaitingApproval
                    && self
                        .commit(
                            &rec,
                            TaskState::Running,
                            &Actor::OwnerDevice,
                            Reason::PromptAnswered,
                            "prompt_answered",
                        )
                        .await
                        .is_ok()
                {
                    self.resume_after_wait(&task_id, now);
                }
            }
            // The prompt left the screen without an answer (the CLI moved on, other input used
            // it up): the task runs again, nothing was answered. A stale prompt of a task that
            // is not waiting changes nothing.
            LaneSignal::PromptCleared => {
                if rec.state == TaskState::AwaitingApproval
                    && self
                        .commit(
                            &rec,
                            TaskState::Running,
                            &Actor::Orchestrator,
                            Reason::PromptCleared,
                            "prompt_cleared",
                        )
                        .await
                        .is_ok()
                {
                    self.resume_after_wait(&task_id, now);
                }
            }
            LaneSignal::Exited => {
                // A process gone while it waited for a prompt's answer or a child ends its task
                // too (its run can never continue).
                if matches!(
                    rec.state,
                    TaskState::Running | TaskState::AwaitingApproval | TaskState::WaitingChild
                ) && let Ok(next) = self
                    .commit(
                        &rec,
                        TaskState::Failed,
                        &Actor::Orchestrator,
                        Reason::ProcessExit,
                        "process_exit",
                    )
                    .await
                {
                    self.finish(&next, false).await;
                    // A parent gone while its child works: the child (and its CLI) is
                    // cancelled, the lock it was lent freed.
                    if rec.state == TaskState::WaitingChild {
                        self.cancel_orphans(&next).await;
                    }
                }
                // `dispatching`: its input's own `failed{exited}` (or the watchdog) ends it.
            }
        }
    }

    /// `send_message{final:true, completionCode}` of a run: only **its own** task, only from the
    /// run that executes it now (same lane and generation), and only with the completion code of
    /// this very dispatch, which the agent got inside its task input only (T76). A holder of the
    /// lane token alone (a process left over from an earlier task of the lane, anything that read
    /// the environment) cannot complete a later task. `running → succeeded`; the code dies with
    /// the run.
    pub async fn complete_by_run(
        &self,
        run: &RunIdentity,
        task_id: &str,
        completion_code: &str,
    ) -> Result<(), OrchError> {
        self.own_run_proof(run, task_id, completion_code)?;
        let rec = self.task(task_id).await?.ok_or(OrchError::UnknownTask)?;
        if !self.feature_on(feature_of(rec.origin)) {
            return Err(OrchError::FeatureDisabled);
        }
        let next = self
            .commit(
                &rec,
                TaskState::Succeeded,
                &Actor::RunToken(TaskId::new(task_id)),
                Reason::Final,
                "final",
            )
            .await?;
        self.finish(&next, false).await;
        Ok(())
    }

    /// `send_message{conditionMet:true, completionCode}` of a run (design §11.4 monitor): the
    /// same proof as `final` ([`Self::complete_by_run`]: its own task, the run executing it now,
    /// this dispatch's completion code), and the task must be a **schedule** fire still in
    /// flight. Nothing changes state here; the scheduler reads it once the task has ended
    /// ([`Self::take_condition_met`]) and ends a monitor schedule whose condition is
    /// `condition_met`. Call it before a `final` of the same message (that ends the run).
    pub async fn note_condition_met(
        &self,
        run: &RunIdentity,
        task_id: &str,
        completion_code: &str,
    ) -> Result<(), OrchError> {
        self.own_run_proof(run, task_id, completion_code)?;
        let rec = self.task(task_id).await?.ok_or(OrchError::UnknownTask)?;
        if !self.feature_on(feature_of(rec.origin)) {
            return Err(OrchError::FeatureDisabled);
        }
        if rec.origin != Origin::Schedule {
            return Err(OrchError::Denied("not_schedule_task"));
        }
        if rec.state.is_terminal() {
            return Err(OrchError::AlreadyTerminal);
        }
        let mut st = self.st();
        if !st.conditions_met.iter().any(|t| t == task_id) {
            if st.conditions_met.len() >= super::MAX_CONDITIONS_MET {
                st.conditions_met.pop_front();
            }
            st.conditions_met.push_back(task_id.to_owned());
        }
        Ok(())
    }

    /// Read-only: would [`Self::note_condition_met`] (`condition_met`) and
    /// [`Self::complete_by_run`] (`is_final`) of this run accept it now? The same proof (its own
    /// task, the run executing it now, this dispatch's completion code), the feature, and the
    /// task's state (a schedule task in flight for a condition; `running → succeeded` allowed
    /// for its own token for a `final`). Nothing changes. The MCP backend asks this **before**
    /// it posts a message flagged final, so a refused one posts nothing.
    pub async fn check_run_report(
        &self,
        run: &RunIdentity,
        task_id: &str,
        completion_code: &str,
        condition_met: bool,
        is_final: bool,
    ) -> Result<(), OrchError> {
        self.own_run_proof(run, task_id, completion_code)?;
        let rec = self.task(task_id).await?.ok_or(OrchError::UnknownTask)?;
        if !self.feature_on(feature_of(rec.origin)) {
            return Err(OrchError::FeatureDisabled);
        }
        if condition_met {
            if rec.origin != Origin::Schedule {
                return Err(OrchError::Denied("not_schedule_task"));
            }
            if rec.state.is_terminal() {
                return Err(OrchError::AlreadyTerminal);
            }
        }
        if is_final {
            tasks::transition(
                &Self::subject(&rec),
                rec.state,
                TaskState::Succeeded,
                &Actor::RunToken(TaskId::new(task_id)),
                Reason::Final,
            )
            .map_err(OrchError::from_transition)?;
        }
        Ok(())
    }

    /// Whether the run of `task_id` reported its monitor condition met; forgets it (once).
    pub fn take_condition_met(&self, task_id: &str) -> bool {
        let mut st = self.st();
        match st.conditions_met.iter().position(|t| t == task_id) {
            Some(i) => {
                st.conditions_met.remove(i);
                true
            }
            None => false,
        }
    }

    /// The run's proof for its own task (T76): the binding names the task, the run executing it
    /// now (same lane and generation), and the completion code of this very dispatch (compared
    /// in constant time).
    fn own_run_proof(
        &self,
        run: &RunIdentity,
        task_id: &str,
        completion_code: &str,
    ) -> Result<(), OrchError> {
        if run.task_id.as_deref() != Some(task_id) {
            return Err(OrchError::Denied("not_own_task"));
        }
        let (live, code_ok) = {
            let st = self.st();
            match st.runs.get(task_id) {
                Some(r) => (
                    r.lane.room_id == run.lane_room_id
                        && u64::from(r.lane.generation) == run.generation,
                    !r.completion.is_empty()
                        && bridge_security::fingerprint::fingerprint_eq(
                            &r.completion,
                            completion_code,
                        ),
                ),
                None => (false, false),
            }
        };
        if !live {
            return Err(OrchError::Denied("not_own_run"));
        }
        if !code_ok {
            return Err(OrchError::CompletionCode);
        }
        Ok(())
    }

    /// The owner marks a running task done.
    pub async fn mark_succeeded_by_owner(&self, task_id: &str) -> Result<(), OrchError> {
        let rec = self.task(task_id).await?.ok_or(OrchError::UnknownTask)?;
        let next = self
            .commit(
                &rec,
                TaskState::Succeeded,
                &Actor::OwnerDevice,
                Reason::OwnerMark,
                "owner_mark",
            )
            .await?;
        self.finish(&next, false).await;
        Ok(())
    }
}
