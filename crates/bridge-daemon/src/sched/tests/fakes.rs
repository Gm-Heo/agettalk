//! In-memory fakes of the scheduler's ports, with the semantics of the real ones that the
//! fence relies on (the store's cursor CAS, `UNIQUE(scheduleId, occurrenceKey)`, the draft rules),
//! and a clock whose wall time can jump either way without the monotonic clock.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bridge_rooms::challenge::ChallengeKind;
use bridge_rooms::clock::Clock;
use bridge_rooms::features::{Feature, OwnerToggles};
use bridge_rooms::tasks::TaskState;
use bridge_storage::history::{OccurrenceClaim, OccurrenceOutcome};
use bridge_storage::orchestration::{
    CursorAdvance, DRAFT_NEVER_EXPIRES_MS, DRAFT_TTL_MS, MAX_ACTIVE_SCHEDULES,
    MAX_DRAFTS_PER_OWNER, MAX_SCHEDULE_RETRY_RECORDS, ScheduleOp, ScheduleRecord,
    ScheduleRetryRecord, ScheduleState, Schedules,
};
use serde_json::Value;

use crate::mcp::Binding;
use crate::orch::{
    AgentInfo, Caller, Gates, OrchEnv, OrchError, ProjectInfo, TaskHandle, TaskSpec,
};
use crate::sched::ports::{
    DraftOrigin, FirePort, Occupancy, OriginMessage, PortError, PortFuture, SchedSink, SchedStore,
    TaskView,
};

pub(crate) const GROUP: &str = "grp-1";
pub(crate) const AGENT: &str = "codex";
pub(crate) const PROJECT: &str = "app";
pub(crate) const DIGEST: [u8; 32] = [7; 32];
pub(crate) const FILE_ID: &str = "fid-1";
pub(crate) const ORIGINAL: &str = "@codex #app 매일 새벽 3시에 테스트 돌려줘";

fn ready<'a, T: Send + 'a>(v: T) -> PortFuture<'a, T> {
    Box::pin(std::future::ready(v))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

// ---------------------------------------------------------------------------------- clock

/// Monotonic and wall time move together with [`Self::advance`]; [`Self::jump_wall`] moves only
/// the wall clock (either way), as a manual clock change or an NTP step does.
pub(crate) struct TestClock {
    base: Instant,
    st: Mutex<(Duration, i64)>,
}

impl TestClock {
    pub(crate) fn new(wall_ms: i64) -> Self {
        Self {
            base: Instant::now(),
            st: Mutex::new((Duration::ZERO, wall_ms)),
        }
    }

    pub(crate) fn advance(&self, ms: i64) {
        let mut g = lock(&self.st);
        g.0 += Duration::from_millis(u64::try_from(ms).unwrap_or(0));
        g.1 += ms;
    }

    /// Advance both clocks to wall time `wall_ms` (later than now).
    pub(crate) fn advance_to(&self, wall_ms: i64) {
        let now = lock(&self.st).1;
        self.advance(wall_ms - now);
    }

    pub(crate) fn jump_wall(&self, ms: i64) {
        lock(&self.st).1 += ms;
    }

    pub(crate) fn wall(&self) -> i64 {
        lock(&self.st).1
    }
}

impl Clock for TestClock {
    fn now(&self) -> Instant {
        self.base + lock(&self.st).0
    }

    fn unix_ms(&self) -> u64 {
        u64::try_from(lock(&self.st).1).unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------------- gates

/// Every gate on (toggles ignored), but the ones listed.
pub(crate) struct TestGates {
    pub(crate) off: Vec<Feature>,
}

impl Gates for TestGates {
    fn on(&self, feature: Feature, _: &OwnerToggles) -> bool {
        !self.off.contains(&feature)
    }

    fn issuable(&self, _: ChallengeKind) -> bool {
        true
    }
}

// ---------------------------------------------------------------------------------- env

pub(crate) struct EnvData {
    pub(crate) locked: bool,
    /// The lock cannot be read (fail closed for refusals, no purge).
    pub(crate) lock_unread: bool,
    /// Some stored room did not load: no room is known to be gone.
    pub(crate) rooms_unloaded: bool,
    pub(crate) group: Option<String>,
    /// Projects in another chat room than `group` (project name → room id).
    pub(crate) project_rooms: BTreeMap<String, String>,
    pub(crate) agents: HashMap<String, AgentInfo>,
    pub(crate) projects: HashMap<String, ProjectInfo>,
    /// The owner's switches at their default (all off) instead of all on.
    pub(crate) switches_off: bool,
}

pub(crate) struct FakeEnv(pub(crate) Mutex<EnvData>);

impl FakeEnv {
    pub(crate) fn new() -> Self {
        let agent = AgentInfo {
            agent_id: AGENT.into(),
            handle: AGENT.into(),
            name: "Codex".into(),
            profile_id: AGENT.into(),
            profile_digest: DIGEST,
            vendor_from: vec![],
            active: true,
            may_delegate: true,
            accepts_delegation: true,
        };
        let project = ProjectInfo {
            name: PROJECT.into(),
            project_id: PROJECT.into(),
            file_id: FILE_ID.into(),
            root_revision: 1,
        };
        Self(Mutex::new(EnvData {
            locked: false,
            lock_unread: false,
            rooms_unloaded: false,
            group: Some(GROUP.into()),
            project_rooms: BTreeMap::new(),
            agents: HashMap::from([(AGENT.to_owned(), agent)]),
            projects: HashMap::from([(PROJECT.to_owned(), project)]),
            switches_off: false,
        }))
    }

    pub(crate) fn d(&self) -> MutexGuard<'_, EnvData> {
        lock(&self.0)
    }
}

impl OrchEnv for FakeEnv {
    fn owner_toggles(&self) -> OwnerToggles {
        let mut t = OwnerToggles::new();
        for f in Feature::ALL {
            t.set(f, !self.d().switches_off);
        }
        t
    }
    fn emergency_locked(&self) -> bool {
        let d = self.d();
        d.locked || d.lock_unread
    }
    fn emergency_lock_seen_on(&self) -> bool {
        self.d().locked
    }
    fn project_room_known_gone(&self, project: &str) -> bool {
        !self.d().rooms_unloaded && self.room_of_project(project).is_none()
    }
    fn room_of_project(&self, project: &str) -> Option<String> {
        let d = self.d();
        d.project_rooms
            .get(project)
            .cloned()
            .or_else(|| d.group.clone())
    }
    fn agent(&self, agent_id: &str) -> Option<AgentInfo> {
        self.d().agents.get(agent_id).cloned()
    }
    fn agent_by_handle(&self, handle: &str) -> Option<AgentInfo> {
        self.d()
            .agents
            .values()
            .find(|a| a.handle == handle)
            .cloned()
    }
    fn project(&self, name: &str) -> Option<ProjectInfo> {
        self.d().projects.get(name).cloned()
    }
    fn project_allowed(&self, agent_id: &str, project: &str) -> bool {
        let d = self.d();
        d.agents.contains_key(agent_id) && d.projects.contains_key(project)
    }
}

// ---------------------------------------------------------------------------------- store

#[derive(Default)]
pub(crate) struct StoreData {
    pub(crate) schedules: Schedules,
    /// `history.db` `occurrence` rows.
    pub(crate) occurrences: BTreeSet<(String, String)>,
    /// The next claim fails this way (then claims work again).
    pub(crate) fail_claim: Option<PortError>,
    /// `schedules()` answers this old copy (a reader's stale view); writes use the real one.
    pub(crate) stale_view: Option<Schedules>,
    pub(crate) advances: usize,
    /// Audit entries committed with a schedule write (the PC's changes).
    pub(crate) notes: Vec<bridge_storage::AuditNote>,
    /// `set_retry` calls, and whether they fail (nothing saved).
    pub(crate) retry_writes: usize,
    pub(crate) fail_retry_writes: bool,
    /// The next `FollowVendor` is refused this way (the real store's check of the profile).
    pub(crate) follow_refusals: std::collections::VecDeque<&'static str>,
}

#[derive(Default)]
pub(crate) struct FakeStore(pub(crate) Mutex<StoreData>);

impl FakeStore {
    pub(crate) fn d(&self) -> MutexGuard<'_, StoreData> {
        lock(&self.0)
    }

    pub(crate) fn rec(&self, id: &str) -> ScheduleRecord {
        self.d().schedules[id].clone()
    }

    pub(crate) fn put(&self, rec: ScheduleRecord) {
        self.d().schedules.insert(rec.id.clone(), rec);
    }
}

fn expired(r: &ScheduleRecord, now: i64) -> bool {
    r.state == ScheduleState::Draft && r.draft_expires_at_ms.is_none_or(|e| e <= now)
}

fn purge(s: &mut Schedules, now: i64) -> Vec<String> {
    let gone: Vec<String> = s
        .values()
        .filter(|r| expired(r, now))
        .map(|r| r.id.clone())
        .collect();
    for id in &gone {
        s.remove(id);
    }
    gone
}

impl SchedStore for FakeStore {
    fn schedules(&self) -> PortFuture<'_, Result<Schedules, PortError>> {
        let d = self.d();
        ready(Ok(d
            .stale_view
            .clone()
            .unwrap_or_else(|| d.schedules.clone())))
    }

    fn create_schedule(
        &self,
        rec: ScheduleRecord,
        now_ms: i64,
    ) -> PortFuture<'_, Result<Vec<String>, PortError>> {
        let mut d = self.d();
        let r = (|| {
            match rec.state {
                ScheduleState::Draft => {
                    if rec.created_at_ms > now_ms || expired(&rec, now_ms) {
                        return Err(PortError::Refused("the schedule draft has expired"));
                    }
                    if rec.draft_expires_at_ms.is_none_or(|e| {
                        e != DRAFT_NEVER_EXPIRES_MS && e - rec.created_at_ms > DRAFT_TTL_MS
                    }) {
                        return Err(PortError::Refused("a schedule record is malformed"));
                    }
                }
                ScheduleState::Active => {
                    if rec.cursor_last_occurrence_key.is_some() || rec.approved_digest.is_none() {
                        return Err(PortError::Refused("a schedule record is malformed"));
                    }
                }
                _ => return Err(PortError::Refused("a new schedule is a draft or active")),
            }
            if d.schedules.contains_key(&rec.id) {
                return Err(PortError::Refused("the schedule id is already in use"));
            }
            let gone = purge(&mut d.schedules, now_ms);
            if let Some(owner) = &rec.draft_owner
                && d.schedules
                    .values()
                    .filter(|r| r.draft_owner.as_ref() == Some(owner))
                    .count()
                    >= MAX_DRAFTS_PER_OWNER
            {
                return Err(PortError::Refused("too many open schedule drafts"));
            }
            let active = d
                .schedules
                .values()
                .filter(|r| {
                    matches!(
                        r.state,
                        ScheduleState::Active
                            | ScheduleState::Paused
                            | ScheduleState::NeedsReapproval
                    )
                })
                .count();
            if rec.state == ScheduleState::Active && active >= MAX_ACTIVE_SCHEDULES {
                return Err(PortError::Refused("too many active schedules"));
            }
            d.schedules.insert(rec.id.clone(), rec);
            Ok(gone)
        })();
        ready(r)
    }

    fn apply_schedule<'a>(
        &'a self,
        id: &'a str,
        expected: ScheduleState,
        op: ScheduleOp,
        now_ms: i64,
    ) -> PortFuture<'a, Result<ScheduleRecord, PortError>> {
        use ScheduleState as S;
        let mut d = self.d();
        let refusal = if matches!(op, ScheduleOp::FollowVendor { .. }) {
            d.follow_refusals.pop_front()
        } else {
            None
        };
        let r = (|| {
            let r = d
                .schedules
                .get(id)
                .ok_or(PortError::Refused("no such schedule"))?;
            if r.state != expected {
                return Err(PortError::Refused("the schedule has changed"));
            }
            let mut n = r.clone();
            match (r.state, op) {
                (
                    S::Draft | S::NeedsReapproval,
                    ScheduleOp::Approve {
                        approved_digest,
                        approved_by,
                        approved_at_ms,
                        profile_digest,
                        project_file_id,
                        next_due_utc_ms,
                    },
                ) => {
                    if expired(r, now_ms) {
                        return Err(PortError::Refused("the schedule draft has expired"));
                    }
                    n.state = S::Active;
                    n.approved_digest = Some(approved_digest);
                    n.approved_by = Some(approved_by);
                    n.approved_at_ms = Some(approved_at_ms);
                    n.profile_digest = profile_digest;
                    n.project_file_id = project_file_id;
                    n.next_due_utc_ms = Some(next_due_utc_ms);
                    n.draft_owner = None;
                    n.draft_expires_at_ms = None;
                }
                (S::Active, ScheduleOp::Pause) => {
                    n.state = S::Paused;
                    n.next_due_utc_ms = None;
                }
                (
                    S::Paused,
                    ScheduleOp::Resume {
                        approved_digest,
                        next_due_utc_ms,
                    },
                ) => {
                    if r.approved_digest != Some(approved_digest) {
                        return Err(PortError::Refused("the schedule needs a new approval"));
                    }
                    n.state = S::Active;
                    n.next_due_utc_ms = Some(next_due_utc_ms);
                }
                (S::Active | S::Paused, ScheduleOp::RequireReapproval) => {
                    n.state = S::NeedsReapproval;
                    n.next_due_utc_ms = None;
                }
                (S::Active, ScheduleOp::Reschedule { next_due_utc_ms }) => {
                    n.next_due_utc_ms = Some(next_due_utc_ms);
                }
                // The real store also checks the agent profile's record in the same commit.
                (
                    S::Active | S::Paused,
                    ScheduleOp::FollowVendor {
                        was,
                        profile_digest,
                        approved_digest,
                    },
                ) => {
                    if let Some(why) = refusal {
                        return Err(PortError::Refused(why));
                    }
                    if r.approved_digest != Some(was) {
                        return Err(PortError::Refused("the schedule has changed"));
                    }
                    n.profile_digest = profile_digest;
                    n.approved_digest = Some(approved_digest);
                }
                (S::Draft | S::Active | S::Paused | S::NeedsReapproval, ScheduleOp::End) => {
                    n.state = S::Ended;
                    n.next_due_utc_ms = None;
                    n.draft_owner = None;
                    n.draft_expires_at_ms = None;
                }
                _ => return Err(PortError::Refused("the schedule cannot change that way")),
            }
            d.schedules.insert(id.to_owned(), n.clone());
            Ok(n)
        })();
        ready(r)
    }

    fn remove_schedule<'a>(&'a self, id: &'a str) -> PortFuture<'a, Result<(), PortError>> {
        let mut d = self.d();
        let r = match d.schedules.get(id).map(|r| r.state) {
            None => Err(PortError::Refused("no such schedule")),
            Some(ScheduleState::Draft | ScheduleState::Ended) => {
                d.schedules.remove(id);
                Ok(())
            }
            Some(_) => Err(PortError::Refused(
                "only a draft or an ended schedule can be removed",
            )),
        };
        ready(r)
    }

    fn apply_schedule_noted<'a>(
        &'a self,
        id: &'a str,
        expected: ScheduleState,
        op: ScheduleOp,
        now_ms: i64,
        note: Option<bridge_storage::AuditNote>,
    ) -> PortFuture<'a, Result<ScheduleRecord, PortError>> {
        Box::pin(async move {
            let r = self.apply_schedule(id, expected, op, now_ms).await;
            if r.is_ok()
                && let Some(n) = note
            {
                self.d().notes.push(n);
            }
            r
        })
    }

    fn remove_schedule_noted<'a>(
        &'a self,
        id: &'a str,
        note: Option<bridge_storage::AuditNote>,
    ) -> PortFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let r = self.remove_schedule(id).await;
            if r.is_ok()
                && let Some(n) = note
            {
                self.d().notes.push(n);
            }
            r
        })
    }

    fn purge_drafts(&self, now_ms: i64) -> PortFuture<'_, Result<Vec<String>, PortError>> {
        let mut d = self.d();
        ready(Ok(purge(&mut d.schedules, now_ms)))
    }

    fn advance_cursor<'a>(
        &'a self,
        id: &'a str,
        expected_last_key: Option<&'a str>,
        new_key: &'a str,
        fired_at_ms: i64,
        next_due_utc_ms: Option<i64>,
    ) -> PortFuture<'a, Result<CursorAdvance, PortError>> {
        let mut d = self.d();
        d.advances += 1;
        let r = (|| {
            let r = d
                .schedules
                .get(id)
                .ok_or(PortError::Refused("no such schedule"))?;
            if r.state != ScheduleState::Active {
                return Err(PortError::Refused("the schedule is not active"));
            }
            if r.cursor_last_occurrence_key.as_deref() != expected_last_key {
                return Ok(CursorAdvance::Conflict {
                    current: r.cursor_last_occurrence_key.clone(),
                });
            }
            if Some(new_key) == expected_last_key {
                return Err(PortError::Refused("a malformed occurrence key"));
            }
            if r.cursor_fired_at_ms.is_some_and(|t| fired_at_ms < t) {
                return Err(PortError::Refused("the fire time went backwards"));
            }
            let mut n = r.clone();
            n.cursor_last_occurrence_key = Some(new_key.to_owned());
            n.cursor_fired_at_ms = Some(fired_at_ms);
            n.fired_count += 1;
            let count_reached = r.end_count.is_some_and(|c| n.fired_count >= u64::from(c));
            let ended = next_due_utc_ms.is_none() || count_reached;
            if ended {
                n.state = ScheduleState::Ended;
                n.next_due_utc_ms = None;
            } else {
                n.next_due_utc_ms = next_due_utc_ms;
            }
            let fired_count = n.fired_count;
            d.schedules.insert(id.to_owned(), n);
            Ok(CursorAdvance::Advanced { fired_count, ended })
        })();
        ready(r)
    }

    fn claim_occurrence(
        &self,
        claim: OccurrenceClaim,
    ) -> PortFuture<'_, Result<OccurrenceOutcome, PortError>> {
        let mut d = self.d();
        if let Some(e) = d.fail_claim.take() {
            return ready(Err(e));
        }
        let k = (claim.schedule_id.clone(), claim.occurrence_key.clone());
        let r = if d.occurrences.contains(&k) {
            OccurrenceOutcome::Duplicate(claim)
        } else {
            d.occurrences.insert(k);
            OccurrenceOutcome::Fresh
        };
        ready(Ok(r))
    }

    /// As the store's `set_retry`: one per occurrence, never a lower count, at most
    /// [`MAX_SCHEDULE_RETRY_RECORDS`], no draft.
    fn set_retry<'a>(
        &'a self,
        id: &'a str,
        occurrence_key: &'a str,
        record: Option<ScheduleRetryRecord>,
    ) -> PortFuture<'a, Result<(), PortError>> {
        let mut d = self.d();
        d.retry_writes += 1;
        if d.fail_retry_writes {
            return ready(Err(PortError::NotSaved));
        }
        let r = (|| {
            let r = d
                .schedules
                .get_mut(id)
                .ok_or(PortError::Refused("no such schedule"))?;
            if r.state == ScheduleState::Draft {
                return Err(PortError::Refused("a draft has no fires"));
            }
            let at = r
                .retries
                .iter()
                .position(|x| x.occurrence_key == occurrence_key);
            match (record, at) {
                (None, None) => {}
                (None, Some(i)) => {
                    r.retries.remove(i);
                }
                (Some(rec), Some(i)) => {
                    if rec.attempt < r.retries[i].attempt {
                        return Err(PortError::Refused("the schedule retry count went down"));
                    }
                    r.retries[i] = rec;
                }
                (Some(rec), None) => {
                    if r.retries.len() >= MAX_SCHEDULE_RETRY_RECORDS {
                        return Err(PortError::Refused("too many followed schedule fires"));
                    }
                    r.retries.push(rec);
                }
            }
            Ok(())
        })();
        ready(r)
    }
}

// ---------------------------------------------------------------------------------- fire

#[derive(Default)]
pub(crate) struct FireData {
    pub(crate) specs: Vec<TaskSpec>,
    /// Answers of the next submits (`Ok` when empty).
    pub(crate) answers: VecDeque<Result<(), OrchError>>,
    pub(crate) occupancy: HashMap<String, Occupancy>,
    /// `(scheduleId, key)` → the task.
    pub(crate) tasks: HashMap<(String, String), TaskView>,
    pub(crate) next: u64,
    /// Task ids whose run reported its monitor condition met (taken once, like the orchestrator).
    pub(crate) conditions: std::collections::HashSet<String>,
}

#[derive(Default)]
pub(crate) struct FakeFire(pub(crate) Mutex<FireData>);

impl FakeFire {
    pub(crate) fn d(&self) -> MutexGuard<'_, FireData> {
        lock(&self.0)
    }

    pub(crate) fn keys(&self) -> Vec<String> {
        self.d()
            .specs
            .iter()
            .map(|s| s.idempotency_key.clone())
            .collect()
    }

    /// Finish the task of `(schedule, key)`.
    pub(crate) fn finish(&self, schedule: &str, key: &str, state: TaskState, reason: Option<&str>) {
        let mut d = self.d();
        if let Some(t) = d.tasks.get_mut(&(schedule.to_owned(), key.to_owned())) {
            t.state = state;
            t.reason = reason.map(str::to_owned);
        }
    }
}

impl FirePort for FakeFire {
    fn fire(&self, spec: TaskSpec) -> PortFuture<'_, Result<TaskHandle, OrchError>> {
        let mut d = self.d();
        let sid = match &spec.caller {
            Caller::Scheduler { schedule_id, .. } => schedule_id.clone(),
            _ => String::new(),
        };
        let key = spec.idempotency_key.clone();
        d.specs.push(spec);
        let answer = d.answers.pop_front().unwrap_or(Ok(()));
        let r = answer.map(|()| {
            d.next += 1;
            let task_id = format!("tsk-{}", d.next);
            d.tasks.insert(
                (sid, key),
                TaskView {
                    task_id: task_id.clone(),
                    state: TaskState::Queued,
                    reason: None,
                },
            );
            TaskHandle {
                task_id: task_id.clone(),
                root_task_id: task_id,
                state: TaskState::Queued,
                existing: false,
            }
        });
        ready(r)
    }

    fn occupancy(&self, schedule_id: &str) -> Occupancy {
        self.d()
            .occupancy
            .get(schedule_id)
            .copied()
            .unwrap_or_default()
    }

    fn task_by_key<'a>(
        &'a self,
        schedule_id: &'a str,
        key: &'a str,
    ) -> PortFuture<'a, Result<Option<TaskView>, ()>> {
        let d = self.d();
        ready(Ok(d
            .tasks
            .get(&(schedule_id.to_owned(), key.to_owned()))
            .cloned()))
    }

    fn condition_met(&self, task_id: &str) -> bool {
        self.d().conditions.remove(task_id)
    }
}

// ---------------------------------------------------------------------------------- sink, origin

#[derive(Default)]
pub(crate) struct FakeSink(pub(crate) Mutex<Vec<(String, Value)>>);

impl FakeSink {
    pub(crate) fn of(&self, kind: &str) -> Vec<Value> {
        lock(&self.0)
            .iter()
            .filter(|(k, _)| k == kind)
            .map(|(_, v)| v.clone())
            .collect()
    }

    pub(crate) fn len(&self) -> usize {
        lock(&self.0).len()
    }
}

impl SchedSink for FakeSink {
    fn publish<'a>(
        &'a self,
        room_id: &'a str,
        kind: &'static str,
        payload: Value,
    ) -> PortFuture<'a, Result<(), ()>> {
        assert_eq!(room_id, GROUP);
        lock(&self.0).push((kind.to_owned(), payload));
        ready(Ok(()))
    }
}

pub(crate) struct FakeOrigin;

impl DraftOrigin for FakeOrigin {
    fn origin(&self, _: &Binding) -> Option<OriginMessage> {
        Some(OriginMessage {
            group_message_id: "msg-1".into(),
            text: Some(ORIGINAL.into()),
        })
    }
}

pub(crate) fn binding() -> Binding {
    Binding {
        lane_room_id: "lane-1".into(),
        session_id: "s-1".into(),
        generation: 1,
        agent_id: AGENT.into(),
        project_id: PROJECT.into(),
        allowed_tools: BTreeSet::from(["schedule_task".to_owned()]),
        current_task_id: None,
        root_task_id: None,
        depth: 0,
        expires_at: time::OffsetDateTime::UNIX_EPOCH,
    }
}
