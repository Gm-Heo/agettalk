//! In-memory fakes of the orchestrator's dependencies: the [`TaskStore`] (with the CAS and
//! same-transaction outbox semantics the P3b adapter must keep), the live world, the lanes and
//! the group sink.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bridge_rooms::challenge::{ChallengeKind, sha256};
use bridge_rooms::clock::ManualClock;
use bridge_rooms::features::{Feature, OwnerToggles};
use bridge_rooms::tasks::{Mode, TaskState};

use crate::orch::lanes::{Delivery, LaneError, LaneFuture, LaneRef, LaneSignal, TaskInput};
use crate::orch::outbox::{GroupSink, SinkError, SinkFuture};
use crate::orch::principal::{Caller, Principal, RunIdentity, SystemReason};
use crate::orch::queue::{TaskHandle, TaskSpec};
use crate::orch::store::{
    ApprovedSchedule, Cas, DeliveryMark, NewOutbox, NewRun, Origin, OutboxRow, StandingScope,
    StoreError, StoreFuture, Submitted, TaskRecord, TaskStore,
};
use crate::orch::{
    AgentInfo, ApprovalProof, Gates, LaneDriver, OrchEnv, OrchError, Orchestrator, ProjectInfo,
};

pub(crate) const GROUP: &str = "grp-1";
pub(crate) const WALL0: u64 = 1_800_000_000_000;

fn ready<T: Send + 'static>(r: Result<T, StoreError>) -> StoreFuture<'static, T> {
    Box::pin(std::future::ready(r))
}

// ------------------------------------------------------------------------------------- store

#[derive(Default)]
pub(crate) struct StoreData {
    pub(crate) tasks: BTreeMap<String, TaskRecord>,
    pub(crate) keys: HashMap<(String, String), String>,
    /// `(row, acked)`, in commit order.
    pub(crate) outbox: Vec<(OutboxRow, bool)>,
    pub(crate) next_outbox: u64,
    pub(crate) runs: BTreeMap<u64, (NewRun, DeliveryMark, Option<String>)>,
    pub(crate) next_run: u64,
    pub(crate) standing: Vec<(String, StandingScope, u32)>,
    pub(crate) schedules: HashMap<String, ApprovedSchedule>,
    /// Every write fails (nothing changes).
    pub(crate) fail: bool,
    /// Applied state changes `(task, from, to, reason)`.
    pub(crate) changes: Vec<(String, TaskState, TaskState, String)>,
    /// Set: a state change is applied at once, but its future then waits for a permit (the
    /// commit landed; the caller has not seen it yet). Cancel-safety tests drop the caller there.
    pub(crate) pause: Option<Arc<tokio::sync::Semaphore>>,
    /// A tree read yields to the runtime before it answers (concurrent submits interleave).
    pub(crate) yield_reads: bool,
    /// `submit_task` alone fails (the history refused the new task; nothing stored).
    pub(crate) fail_submit: bool,
    /// State changes of these tasks fail (history unavailable for them; nothing changes).
    pub(crate) fail_transitions: BTreeSet<String>,
    /// Standing approval uses given back.
    pub(crate) restored: Vec<String>,
}

impl StoreData {
    fn push_outbox(&mut self, o: NewOutbox) {
        self.next_outbox += 1;
        self.outbox.push((
            OutboxRow {
                id: self.next_outbox,
                room_id: o.room_id,
                kind: o.kind,
                payload: o.payload,
            },
            false,
        ));
    }
}

#[derive(Default)]
pub(crate) struct FakeStore(pub(crate) Mutex<StoreData>);

impl FakeStore {
    pub(crate) fn d(&self) -> MutexGuard<'_, StoreData> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn state(&self, id: &str) -> TaskState {
        self.d().tasks[id].state
    }

    pub(crate) fn rec(&self, id: &str) -> TaskRecord {
        self.d().tasks[id].clone()
    }

    /// Put a task in as if a previous boot had stored it.
    pub(crate) fn seed(&self, rec: TaskRecord) {
        let mut d = self.d();
        d.keys.insert(
            (rec.origin_ref.clone(), rec.idempotency_key.clone()),
            rec.task_id.clone(),
        );
        d.tasks.insert(rec.task_id.clone(), rec);
    }
}

impl TaskStore for FakeStore {
    fn submit_task(&self, task: TaskRecord, outbox: NewOutbox) -> StoreFuture<'_, Submitted> {
        let mut d = self.d();
        if d.fail || d.fail_submit {
            return ready(Err(StoreError::Unavailable));
        }
        let key = (task.origin_ref.clone(), task.idempotency_key.clone());
        if let Some(id) = d.keys.get(&key) {
            let other = d.tasks[id].clone();
            return ready(Ok(Submitted::Existing(other)));
        }
        d.keys.insert(key, task.task_id.clone());
        d.changes.push((
            task.task_id.clone(),
            TaskState::Draft,
            task.state,
            String::new(),
        ));
        d.tasks.insert(task.task_id.clone(), task);
        d.push_outbox(outbox);
        ready(Ok(Submitted::Created))
    }

    fn find_by_key<'a>(
        &'a self,
        origin_ref: &'a str,
        key: &'a str,
    ) -> StoreFuture<'a, Option<TaskRecord>> {
        let d = self.d();
        let r = d
            .keys
            .get(&(origin_ref.to_owned(), key.to_owned()))
            .map(|id| d.tasks[id].clone());
        ready(if d.fail {
            Err(StoreError::Unavailable)
        } else {
            Ok(r)
        })
    }

    fn get_task<'a>(&'a self, task_id: &'a str) -> StoreFuture<'a, Option<TaskRecord>> {
        let d = self.d();
        ready(Ok(d.tasks.get(task_id).cloned()))
    }

    fn tasks_of_tree<'a>(&'a self, root_task_id: &'a str) -> StoreFuture<'a, Vec<TaskRecord>> {
        let d = self.d();
        let v: Vec<TaskRecord> = d
            .tasks
            .values()
            .filter(|t| t.root_task_id == root_task_id)
            .cloned()
            .collect();
        if d.yield_reads {
            return Box::pin(async move {
                tokio::task::yield_now().await;
                Ok(v)
            });
        }
        ready(Ok(v))
    }

    fn open_tasks(&self) -> StoreFuture<'_, Vec<TaskRecord>> {
        let d = self.d();
        if d.fail {
            return ready(Err(StoreError::Unavailable));
        }
        ready(Ok(d
            .tasks
            .values()
            .filter(|t| !t.state.is_terminal())
            .cloned()
            .collect()))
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
        let mut d = self.d();
        if d.fail || d.fail_transitions.contains(task_id) {
            return ready(Err(StoreError::Unavailable));
        }
        let Some(t) = d.tasks.get_mut(task_id) else {
            return ready(Ok(Cas::Conflict { current: None }));
        };
        if t.state != expected {
            return ready(Ok(Cas::Conflict {
                current: Some(t.state),
            }));
        }
        t.state = new;
        t.reason = (!reason.is_empty()).then(|| reason.to_owned());
        t.state_since_ms = now_ms;
        d.changes
            .push((task_id.to_owned(), expected, new, reason.to_owned()));
        d.push_outbox(outbox);
        if let Some(p) = d.pause.clone() {
            return Box::pin(async move {
                let _permit = p.acquire().await;
                Ok(Cas::Applied)
            });
        }
        ready(Ok(Cas::Applied))
    }

    fn start_run(&self, run: NewRun) -> StoreFuture<'_, u64> {
        let mut d = self.d();
        if d.fail {
            return ready(Err(StoreError::Unavailable));
        }
        d.next_run += 1;
        let id = d.next_run;
        d.runs.insert(id, (run, DeliveryMark::NotWritten, None));
        ready(Ok(id))
    }

    fn mark_run_delivery(
        &self,
        run_id: u64,
        delivery: DeliveryMark,
        _now_ms: u64,
    ) -> StoreFuture<'_, ()> {
        if let Some(r) = self.d().runs.get_mut(&run_id) {
            r.1 = delivery;
        }
        ready(Ok(()))
    }

    fn end_run<'a>(&'a self, run_id: u64, outcome: &'a str, _now_ms: u64) -> StoreFuture<'a, ()> {
        if let Some(r) = self.d().runs.get_mut(&run_id) {
            r.2 = Some(outcome.to_owned());
        }
        ready(Ok(()))
    }

    fn ack_outbox(&self, id: u64) -> StoreFuture<'_, ()> {
        if let Some(r) = self.d().outbox.iter_mut().find(|(r, _)| r.id == id) {
            r.1 = true;
        }
        ready(Ok(()))
    }

    fn list_unacked_outbox(&self, limit: usize) -> StoreFuture<'_, Vec<OutboxRow>> {
        let d = self.d();
        ready(Ok(d
            .outbox
            .iter()
            .filter(|(_, acked)| !acked)
            .take(limit)
            .map(|(r, _)| r.clone())
            .collect()))
    }

    fn consume_standing_approval<'a>(
        &'a self,
        scope: &'a StandingScope,
        _now_ms: u64,
    ) -> StoreFuture<'a, Option<String>> {
        let mut d = self.d();
        // As the store: a stored scope without a delegating agent covers any caller.
        let covers = |s: &StandingScope| {
            s.target_agent == scope.target_agent
                && s.project == scope.project
                && s.profile_digest == scope.profile_digest
                && (s.from_agent.is_none() || s.from_agent == scope.from_agent)
        };
        let hit = d
            .standing
            .iter_mut()
            .find(|(_, s, uses)| covers(s) && *uses > 0)
            .map(|(id, _, uses)| {
                *uses -= 1;
                id.clone()
            });
        ready(Ok(hit))
    }

    fn restore_standing_approval<'a>(&'a self, id: &'a str) -> StoreFuture<'a, ()> {
        let mut d = self.d();
        if let Some((_, _, uses)) = d.standing.iter_mut().find(|(i, _, _)| i == id) {
            *uses += 1;
        }
        d.restored.push(id.to_owned());
        ready(Ok(()))
    }

    fn approved_schedule<'a>(
        &'a self,
        schedule_id: &'a str,
    ) -> StoreFuture<'a, Option<ApprovedSchedule>> {
        ready(Ok(self.d().schedules.get(schedule_id).cloned()))
    }
}

// --------------------------------------------------------------------------------------- env

pub(crate) struct EnvData {
    pub(crate) agents: Vec<AgentInfo>,
    pub(crate) projects: Vec<ProjectInfo>,
    /// `(agent, project)` pairs the owner did not allow.
    pub(crate) denied: BTreeSet<(String, String)>,
    pub(crate) emergency: bool,
    /// The lock cannot be read (fail closed for refusals, no purge).
    pub(crate) emergency_unread: bool,
    pub(crate) group: Option<String>,
    /// Projects in another chat room than `group` (project name → room id).
    pub(crate) project_rooms: BTreeMap<String, String>,
    pub(crate) toggles: OwnerToggles,
}

pub(crate) struct FakeEnv(pub(crate) Mutex<EnvData>);

impl FakeEnv {
    pub(crate) fn d(&self) -> MutexGuard<'_, EnvData> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn agent_mut(&self, id: &str, f: impl FnOnce(&mut AgentInfo)) {
        let mut d = self.d();
        if let Some(a) = d.agents.iter_mut().find(|a| a.agent_id == id) {
            f(a);
        }
    }
}

impl OrchEnv for FakeEnv {
    fn owner_toggles(&self) -> OwnerToggles {
        self.d().toggles
    }
    fn emergency_locked(&self) -> bool {
        let d = self.d();
        d.emergency || d.emergency_unread
    }
    fn emergency_lock_seen_on(&self) -> bool {
        self.d().emergency
    }
    fn room_of_project(&self, project: &str) -> Option<String> {
        let d = self.d();
        d.project_rooms
            .get(project)
            .cloned()
            .or_else(|| d.group.clone())
    }
    fn agent(&self, agent_id: &str) -> Option<AgentInfo> {
        self.d()
            .agents
            .iter()
            .find(|a| a.agent_id == agent_id)
            .cloned()
    }
    fn agent_by_handle(&self, handle: &str) -> Option<AgentInfo> {
        self.d().agents.iter().find(|a| a.handle == handle).cloned()
    }
    fn project(&self, name: &str) -> Option<ProjectInfo> {
        self.d().projects.iter().find(|p| p.name == name).cloned()
    }
    fn project_allowed(&self, agent_id: &str, project: &str) -> bool {
        !self
            .d()
            .denied
            .contains(&(agent_id.to_owned(), project.to_owned()))
    }
}

// ------------------------------------------------------------------------------------- lanes

#[derive(Default)]
pub(crate) struct LaneData {
    pub(crate) lanes: HashMap<(String, String), LaneRef>,
    pub(crate) ensured: Vec<(String, String, Principal, bool)>,
    pub(crate) writes: Vec<(LaneRef, TaskInput)>,
    pub(crate) stops: Vec<LaneRef>,
    pub(crate) releases: Vec<(LaneRef, SystemReason)>,
    /// Every system lease extension (`LaneDriver::extend`): lane, reason, new deadline.
    pub(crate) extends: Vec<(LaneRef, SystemReason, Instant)>,
    pub(crate) write_err: Option<LaneError>,
    pub(crate) ensure_err: Option<LaneError>,
    /// Set: a stopped lane's process lives on (`running` stays true) until the test ends it
    /// ([`H::lane_exits`]). Unset: a stop ends it at once.
    pub(crate) slow_exit: bool,
    /// Lane rooms stopped but whose process is still running (`slow_exit`).
    pub(crate) lingering: BTreeSet<String>,
    /// `prompt_shown` per lane room (unset: `None`, the driver cannot tell).
    pub(crate) prompts: BTreeMap<String, bool>,
}

#[derive(Default)]
pub(crate) struct FakeLanes(pub(crate) Mutex<LaneData>);

impl FakeLanes {
    pub(crate) fn d(&self) -> MutexGuard<'_, LaneData> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn writes_of(&self, task: &str) -> usize {
        self.d()
            .writes
            .iter()
            .filter(|(_, i)| i.task_id == task)
            .count()
    }

    /// The last input written for `task`.
    pub(crate) fn last(&self, task: &str) -> Option<(LaneRef, TaskInput)> {
        self.d()
            .writes
            .iter()
            .rev()
            .find(|(_, i)| i.task_id == task)
            .cloned()
    }
}

impl LaneDriver for FakeLanes {
    fn ensure_lane<'a>(
        &'a self,
        agent_id: &'a str,
        project: &'a str,
        principal: &'a Principal,
        fresh: bool,
    ) -> LaneFuture<'a> {
        let mut d = self.d();
        d.ensured.push((
            agent_id.to_owned(),
            project.to_owned(),
            principal.clone(),
            fresh,
        ));
        if let Some(e) = d.ensure_err {
            return Box::pin(std::future::ready(Err(e)));
        }
        let key = (agent_id.to_owned(), project.to_owned());
        let lane = d.lanes.entry(key).or_insert_with(|| LaneRef {
            room_id: format!("lane-{agent_id}-{project}"),
            generation: 1,
        });
        if fresh {
            lane.generation += 1;
        }
        let lane = lane.clone();
        Box::pin(std::future::ready(Ok(lane)))
    }

    fn write_input(&self, lane: &LaneRef, input: TaskInput) -> Result<(), LaneError> {
        let mut d = self.d();
        if let Some(e) = d.write_err {
            return Err(e);
        }
        d.writes.push((lane.clone(), input));
        Ok(())
    }

    fn stop(&self, lane: &LaneRef) {
        let mut d = self.d();
        d.stops.push(lane.clone());
        if d.slow_exit {
            d.lingering.insert(lane.room_id.clone());
        }
    }

    fn running(&self, lane: &LaneRef) -> bool {
        self.d().lingering.contains(&lane.room_id)
    }

    fn prompt_shown(&self, lane: &LaneRef) -> Option<bool> {
        self.d().prompts.get(&lane.room_id).copied()
    }

    fn release(&self, lane: &LaneRef, reason: SystemReason) {
        self.d().releases.push((lane.clone(), reason));
    }

    fn extend(&self, lane: &LaneRef, reason: SystemReason, until: Instant) {
        self.d().extends.push((lane.clone(), reason, until));
    }
}

// -------------------------------------------------------------------------------------- sink

#[derive(Default)]
pub(crate) struct FakeSink {
    pub(crate) rows: Mutex<Vec<OutboxRow>>,
    pub(crate) fail: Mutex<bool>,
}

impl GroupSink for FakeSink {
    fn publish<'a>(&'a self, row: &'a OutboxRow) -> SinkFuture<'a> {
        if *self.fail.lock().unwrap_or_else(|p| p.into_inner()) {
            return Box::pin(std::future::ready(Err(SinkError)));
        }
        self.rows
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(row.clone());
        Box::pin(std::future::ready(Ok(())))
    }
}

// ------------------------------------------------------------------------------------- gates

/// The owner toggle alone decides (the build gates are not consulted).
pub(crate) struct TestGates {
    pub(crate) issuable: bool,
}

impl Gates for TestGates {
    fn on(&self, feature: Feature, toggles: &OwnerToggles) -> bool {
        toggles.is_on(feature)
    }
    fn issuable(&self, _kind: ChallengeKind) -> bool {
        self.issuable
    }
}

// ----------------------------------------------------------------------------------- harness

pub(crate) fn agent(id: &str, handle: &str, n: u8) -> AgentInfo {
    AgentInfo {
        agent_id: id.to_owned(),
        handle: handle.to_owned(),
        name: format!("Agent {handle}"),
        profile_id: format!("prof-{handle}"),
        profile_digest: [n; 32],
        vendor_from: vec![],
        active: true,
        may_delegate: true,
        accepts_delegation: true,
    }
}

pub(crate) fn project(name: &str, n: u8) -> ProjectInfo {
    ProjectInfo {
        name: name.to_owned(),
        project_id: format!("prj-{name}"),
        file_id: format!("fid-{n}"),
        root_revision: 1,
    }
}

pub(crate) fn all_on() -> OwnerToggles {
    let mut t = OwnerToggles::new();
    for f in Feature::ALL {
        t.set(f, true);
    }
    t
}

pub(crate) struct H {
    pub(crate) o: Arc<Orchestrator>,
    pub(crate) store: Arc<FakeStore>,
    pub(crate) env: Arc<FakeEnv>,
    pub(crate) lanes: Arc<FakeLanes>,
    pub(crate) sink: Arc<FakeSink>,
    pub(crate) clock: Arc<ManualClock>,
}

pub(crate) fn env_default() -> FakeEnv {
    FakeEnv(Mutex::new(EnvData {
        agents: vec![
            agent("ag-a", "alpha", 1),
            agent("ag-b", "beta", 2),
            agent("ag-c", "gamma", 3),
            agent("ag-d", "delta", 4),
            // MCP off: takes no task (every task may write since 2026-12-10).
            AgentInfo {
                accepts_delegation: false,
                ..agent("ag-r", "nomcp", 5)
            },
        ],
        projects: vec![project("p", 1), project("q", 2), project("r", 3)],
        denied: BTreeSet::new(),
        emergency: false,
        emergency_unread: false,
        group: Some(GROUP.to_owned()),
        project_rooms: BTreeMap::new(),
        toggles: all_on(),
    }))
}

/// Not recovered yet.
pub(crate) fn harness_raw(store: FakeStore, issuable: bool) -> H {
    let store = Arc::new(store);
    let env = Arc::new(env_default());
    let lanes = Arc::new(FakeLanes::default());
    let sink = Arc::new(FakeSink::default());
    let clock = Arc::new(ManualClock::new(WALL0));
    let o = Orchestrator::with_gates(
        env.clone(),
        store.clone(),
        lanes.clone(),
        sink.clone(),
        clock.clone(),
        Box::new(TestGates { issuable }),
    );
    H {
        o,
        store,
        env,
        lanes,
        sink,
        clock,
    }
}

pub(crate) async fn harness() -> H {
    let h = harness_raw(FakeStore::default(), true);
    h.o.recover().await.unwrap();
    h
}

impl H {
    pub(crate) fn advance(&self, by: Duration) {
        self.clock.advance(by);
    }

    pub(crate) fn state(&self, id: &str) -> TaskState {
        self.store.state(id)
    }

    pub(crate) fn reason(&self, id: &str) -> Option<String> {
        self.store.rec(id).reason
    }

    pub(crate) async fn signal(&self, task: &str, s: LaneSignal) {
        let (lane, _) = self.lanes.last(task).expect("written");
        self.o.on_lane_signal(&lane.room_id, s).await;
    }

    /// A stopped lane's process ends now (`slow_exit`): `session.ended` reaches the orchestrator.
    pub(crate) async fn lane_exits(&self, room_id: &str) {
        self.lanes.d().lingering.remove(room_id);
        self.o.on_lane_signal(room_id, LaneSignal::Exited).await;
    }

    /// The lane reports the task's input as written.
    pub(crate) async fn sent(&self, task: &str) {
        let (lane, input) = self.lanes.last(task).expect("written");
        self.o
            .on_lane_signal(
                &lane.room_id,
                LaneSignal::Delivery {
                    message_id: input.message_id,
                    state: Delivery::Sent,
                },
            )
            .await;
    }

    pub(crate) async fn submit_owner(
        &self,
        target: &str,
        project: &str,
        key: &str,
    ) -> Result<TaskHandle, OrchError> {
        self.o
            .submit(TaskSpec {
                origin: Origin::OwnerMsg,
                caller: Caller::Owner {
                    device_id: "dev-1".into(),
                },
                target: target.into(),
                project: project.into(),
                instruction: "run the tests".into(),
                handoff: false,
                idempotency_key: key.into(),
                max_runtime_ms: None,
            })
            .await
    }

    /// An owner task, dispatched and `running`.
    pub(crate) async fn running_owner(&self, target: &str, project: &str) -> String {
        let key = format!("gmsg-{target}-{project}");
        let t = self
            .submit_owner(target, project, &key)
            .await
            .unwrap()
            .task_id;
        self.o.tick().await;
        self.sent(&t).await;
        assert_eq!(self.state(&t), TaskState::Running);
        t
    }

    /// The run that executes `task` now (its token's binding).
    pub(crate) fn run_of(&self, task: &str) -> RunIdentity {
        let rec = self.store.rec(task);
        let (lane, _) = self.lanes.last(task).expect("written");
        RunIdentity {
            lane_room_id: lane.room_id,
            session_id: "ses-1".into(),
            generation: u64::from(lane.generation),
            agent_id: rec.to_agent,
            project: rec.project,
            task_id: Some(task.to_owned()),
            root_task_id: Some(rec.root_task_id),
            depth: rec.depth,
        }
    }

    /// The completion code of `task`'s current dispatch (what its input text carries).
    pub(crate) fn code_of(&self, task: &str) -> String {
        self.o
            .st()
            .runs
            .get(task)
            .map(|r| r.completion.clone())
            .expect("a run in flight")
    }

    /// A lane the owner talks to directly (no task).
    pub(crate) fn lane_run(agent_id: &str, project: &str) -> RunIdentity {
        RunIdentity {
            lane_room_id: format!("lane-{agent_id}-{project}"),
            session_id: "ses-0".into(),
            generation: 1,
            agent_id: agent_id.into(),
            project: project.into(),
            task_id: None,
            root_task_id: None,
            depth: 0,
        }
    }

    pub(crate) async fn delegate(
        &self,
        run: &RunIdentity,
        target: &str,
        project: &str,
        handoff: bool,
        key: &str,
    ) -> Result<TaskHandle, OrchError> {
        self.o
            .submit(TaskSpec {
                origin: Origin::Delegation,
                caller: Caller::Run(run.clone()),
                target: target.into(),
                project: project.into(),
                instruction: "please review module x".into(),
                handoff,
                idempotency_key: key.into(),
                max_runtime_ms: None,
            })
            .await
    }

    /// A signed approval of the task as it is now (what `approval.sign` + the challenge book
    /// would hand over).
    pub(crate) async fn approve(&self, task: &str) -> Result<TaskHandle, OrchError> {
        let req = self.o.approval_challenge(task, "brg-1", "dev-1").await?;
        let proof = ApprovalProof::for_test(
            ChallengeKind::DelegationApprove,
            task,
            "dev-1",
            GROUP,
            sha256(req.text.as_bytes()),
        );
        self.o.approve(&proof).await
    }

    /// Delegate, approve, dispatch, mark written: the child is `running`.
    pub(crate) async fn running_child(
        &self,
        run: &RunIdentity,
        target: &str,
        project: &str,
        key: &str,
    ) -> String {
        let c = self
            .delegate(run, target, project, false, key)
            .await
            .unwrap()
            .task_id;
        self.approve(&c).await.unwrap();
        self.o.tick().await;
        self.sent(&c).await;
        assert_eq!(self.state(&c), TaskState::Running);
        c
    }
}

/// A stored task in `state`, as a previous boot left it.
pub(crate) fn stored(id: &str, state: TaskState, origin: Origin) -> TaskRecord {
    TaskRecord {
        task_id: id.into(),
        root_task_id: id.into(),
        parent_task_id: None,
        origin,
        origin_ref: format!("owner:{id}"),
        idempotency_key: id.into(),
        from_agent: None,
        from_project: None,
        from_label: "owner".into(),
        to_agent: "ag-a".into(),
        to_handle: "alpha".into(),
        to_name: "Agent alpha".into(),
        to_profile_id: "prof-alpha".into(),
        to_profile_digest: [1; 32],
        project: "p".into(),
        project_id: "prj-p".into(),
        project_file_id: "fid-1".into(),
        root_revision: 1,
        mode: Mode::ReadWrite,
        instruction: "x".into(),
        instruction_sha256: sha256(b"x"),
        depth: 0,
        max_runtime_ms: 60_000,
        max_result_bytes: 1024,
        handoff: false,
        action_digest: [0; 32],
        state,
        reason: None,
        created_ms: WALL0,
        state_since_ms: WALL0,
        tree_started_ms: WALL0,
        schedule_id: None,
    }
}
