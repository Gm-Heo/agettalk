//! The scheduler (P4b) and the schedule lifecycle (P4c): design `ai-talk-orchestration.md` §11,
//! PROTOCOL §13.3/§13.6, SEC-SCHED-01..17, T81-T86. **Inert while the owner's `scheduler` switch is
//! off** (its default; the build gate is on since 2026-12-10): every entry checks
//! the `scheduler` feature first, so nothing
//! is read, written, fired or published.
//!
//! # What it is
//! A plain program loop, **not** an AI: [`Scheduler::spawn`] wakes at the earliest next due time
//! (a Tokio timer) or every [`SAFETY_TICK`] at the latest, reads the approved active schedules
//! from the store, computes their due occurrences with `bridge_rooms::schedule`, and fires each in
//! the fence order of design §11.3:
//!
//! 1. the store cursor CAS ([`ports::SchedStore::advance_cursor`]): `Conflict` or an unknown
//!    outcome ⇒ **no fire**;
//! 2. the `occurrence` claim in `history.db` (`UNIQUE(scheduleId, occurrenceKey)`): `Duplicate`
//!    or an error ⇒ **no fire**;
//! 3. [`crate::orch::Orchestrator::submit`] with `Origin::Schedule`, `Caller::Scheduler`, the
//!    idempotency key = the occurrence key (a retry: `<key>/r<n>`). The orchestrator dispatches
//!    it with a **new generation** (`resume:false`, SEC-SCHED-07) and the run's output reaches the
//!    group through the lane as the agent's bubbles.
//!
//! A crash between 1 and 2 leaves the cursor on a key nobody claimed: the first tick after a
//! start claims every cursor key without a task (never firing) and a fresh claim is published as
//! `needs_confirmation{fence_interrupted}`. A `history.db` put back to an older copy cannot repeat
//! a fire: the store's cursor and next due time moved on (T81), and [`model::key_after`] refuses
//! any key at or before the cursor.
//!
//! # Policies (design §11.4)
//! Overlap `skip` (default) / `queue` (one waiting); missed runs after the Bridge was off `skip`
//! (default) / `once_on_return` (the latest only) — an occurrence is "on time" within
//! [`ON_TIME_GRACE_MS`]; retries only for failures **before** the input was written (≤ 3, the
//! record's backoffs; the count and a waiting retry are kept in the store, so a restart neither
//! resets nor loses them); `maxRuntime` is the orchestrator's; `onPrompt: fail` is the
//! orchestrator's too (a detected prompt ends the run `failed{on_prompt_fail}`, never answered);
//! `endUntil`/`endCount` end the schedule; monitor schedules need `scheduler_monitor`, keep their
//! limits and end when a run reported `conditionMet` (condition `condition_met` only); a wall clock that moved against the monotonic clock by more than 2 minutes
//! ([`bridge_rooms::schedule::clock_drift`]) stops that tick's fires, skips what the jump passed
//! and publishes `schedule.clock`; a changed profile digest, project file id or tzdb marker ⇒
//! `needs_reapproval`, except a profile digest changed only by vendor auto-approvals, which is
//! followed (SEC-PROF-11, SEC-SCHED-08; `engine::Scheduler::follow_vendor`). Nothing fires while the PC or the Bridge is off, and nothing is caught up
//! except by `once_on_return`.
//!
//! # Lifecycle (P4c)
//! `schedule_task` (MCP, P3e2's thin call into [`crate::mcp::backend::ScheduleBackend`],
//! implemented in `mcp_impl.rs`) makes a **draft** only and posts the `schedule.card`. The
//! owner's signed `schedule.approve` (approve-v1, challenge kind `schedule.approve`, issued by
//! `ChallengeBook` — refused while its build gate is off) activates it ([`Scheduler::approve`]);
//! `schedule.reject`/`pause`/`resume`/`delete`/`list` are [`lifecycle`].
//!
//! # Wiring (P4d, P4e; compiled and unit-tested 2026-12-10, not yet tried with real CLIs)
//! Built by `rooms/live/ai_rooms/group/orch_wire.rs` (`enable_orchestration`) only when the
//! orchestrator exists, `scheduler` is in effect (at the start, or later through
//! `Live::start_orchestration` after the owner's switch) and the store has a history:
//! sink = the group sequencer, origin = the lane's last owner message, fire = the orchestrator.
//! MCP reaches it through [`SchedSlotBackend`] (`feature.disabled` while unset). The group's
//! `schedule.*` commands and the `approval.sign` of a `schedule.approve` challenge are routed in
//! `orch_wire.rs`; the owner's switch wakes it; [`Scheduler::stop`] at the Bridge's shutdown makes
//! every later tick inert. The PC's admin commands are [`pc`] (`admin/schedule.rs` maps the wire).
//!
//! # Deviations from the slice text (see the report)
//! 1. The occurrence is claimed **without** a task (`claim_occurrence(claim, None)`):
//!    `Orchestrator::submit` makes the task row itself (id, action digest, outbox in one
//!    transaction). A task pre-inserted with the claim would make `submit` answer `Existing`
//!    without queueing it. The link is `(originRef = schedule:<id>, idemKey = occurrence key)`.
//! 2. The task's result text is not stored by the scheduler (the orchestrator's `TaskStore` has no
//!    result write); the outcome (final state + reason) is published as `schedule.occurrence`.
//! 3. `schedule.*` events are published after the store commit, not through the history outbox
//!    (the schedule record lives in the store, not in `history.db`); the sink stores them in the
//!    group's history (persistent kinds, committed before any device gets them; `schedule.clock`
//!    only when `needsCheck` changes), but not in the store's transaction: a crash or a history
//!    failure between the two leaves the store ahead of the history. `schedule.list` re-reads
//!    the store, which stays the truth.
//!
//! # Concurrency
//! One async mutex ([`Scheduler::op`]) serializes a tick and every lifecycle command, so a pause
//! never interleaves with a fire of the same schedule. The `std` mutex of [`SchedState`] is never
//! held across an `.await`.

pub mod drafts;
pub mod engine;
pub mod lifecycle;
mod mcp_impl;
pub mod model;
pub mod pc;
pub mod ports;

#[cfg(test)]
pub(crate) mod tests;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bridge_rooms::challenge::ChallengeKind;
use bridge_rooms::clock::Clock;
use bridge_rooms::features::Feature;
use bridge_storage::orchestration::ScheduleRetryRecord;
use serde_json::Value;

use crate::orch::{BuildGates, Gates, OrchEnv};
pub use mcp_impl::{SchedSlot, SchedSlotBackend};
use ports::{DraftOrigin, FirePort, SchedSink, SchedStore};

/// The loop wakes at least this often (design §11.4 "30초 tick").
pub const SAFETY_TICK: Duration = Duration::from_secs(30);
/// Shortest sleep between two ticks.
pub const MIN_WAKE: Duration = Duration::from_millis(250);
/// An occurrence due at most this long ago is on time; older ones are missed (the Bridge or
/// the PC was off). Above the 30 s tick so a late wake is not a missed run.
pub const ON_TIME_GRACE_MS: i64 = 2 * 60 * 1000;

pub const KIND_CARD: &str = "schedule.card";
pub const KIND_CARD_UPDATE: &str = "schedule.card.update";
pub const KIND_STATE: &str = "schedule.state";
pub const KIND_OCCURRENCE: &str = "schedule.occurrence";
pub const KIND_CLOCK: &str = "schedule.clock";

/// Why a schedule command or a draft was refused. Nothing changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SchedError {
    #[error("feature disabled")]
    FeatureDisabled,
    #[error("emergency locked")]
    EmergencyLocked,
    #[error("unknown schedule")]
    Unknown,
    #[error("the schedule is in another state")]
    Conflict,
    #[error("invalid schedule")]
    Invalid,
    #[error("a value needs the owner's confirmation")]
    NeedsConfirmation,
    #[error("the draft has expired")]
    DraftExpired,
    #[error("the schedule needs a new approval")]
    NeedsReapproval,
    #[error("not signed")]
    Unsigned,
    #[error("schedule limit")]
    Limit,
    #[error("approval stale")]
    ApprovalStale,
    #[error("agent not a participant")]
    AgentUnknown,
    #[error("unknown project")]
    ProjectUnknown,
    #[error("permission denied")]
    Denied,
    #[error("too large")]
    TooLarge,
    #[error("store unavailable")]
    StoreUnavailable,
}

impl SchedError {
    /// Wire code (PROTOCOL §13.3, §13.6).
    pub fn code(self) -> &'static str {
        match self {
            SchedError::FeatureDisabled => "feature.disabled",
            SchedError::EmergencyLocked => "emergency.locked",
            SchedError::Unknown => "schedule.unknown",
            SchedError::Conflict => "schedule.conflict",
            SchedError::Invalid => "schedule.invalid",
            SchedError::NeedsConfirmation => "schedule.needs_confirmation",
            SchedError::DraftExpired => "schedule.draft_expired",
            SchedError::NeedsReapproval => "schedule.needs_reapproval",
            SchedError::Unsigned => "schedule.unsigned",
            SchedError::Limit => "schedule.limit",
            SchedError::ApprovalStale => "approval.stale",
            SchedError::AgentUnknown => "agent.not_invited",
            SchedError::ProjectUnknown => "ai.project_unknown",
            SchedError::Denied => "perm.denied",
            SchedError::TooLarge => "proto.too_large",
            SchedError::StoreUnavailable => "store.unavailable",
        }
    }

    /// A store refusal of a schedule write, by the store's rule text.
    pub(crate) fn of_refusal(rule: &str) -> Self {
        match rule {
            "the schedule draft has expired" => SchedError::DraftExpired,
            "the schedule needs a new approval" => SchedError::NeedsReapproval,
            "the schedule has changed" | "the schedule cannot change that way" => {
                SchedError::Conflict
            }
            "no such schedule" => SchedError::Unknown,
            "too many open schedule drafts"
            | "too many schedule drafts"
            | "too many active schedules"
            | "too many schedules" => SchedError::Limit,
            _ => SchedError::Invalid,
        }
    }
}

/// A fired occurrence the scheduler still follows. The working copy is in memory; every change
/// is written through to the store with its schedule (`ScheduleRecord::retries`), and the first
/// tick after a start reads them back, so a restart neither resets a retry count nor loses a
/// waiting retry (the attempt's key `<key>/r<n>` keeps the orchestrator's submit idempotent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Watch {
    pub(crate) due_utc_ms: i64,
    pub(crate) nominal_local: Option<String>,
    /// The idempotency key of the current attempt.
    pub(crate) key: String,
    /// 0 for the first attempt.
    pub(crate) attempt: u32,
    /// Set while a retry waits.
    pub(crate) retry_at_ms: Option<i64>,
    pub(crate) task_id: Option<String>,
}

impl Watch {
    /// The idempotency key of attempt `attempt` of occurrence `okey`.
    pub(crate) fn key_of(okey: &str, attempt: u32) -> String {
        if attempt == 0 {
            okey.to_owned()
        } else {
            format!("{okey}/r{attempt}")
        }
    }

    pub(crate) fn to_record(&self, okey: &str) -> ScheduleRetryRecord {
        ScheduleRetryRecord {
            occurrence_key: okey.to_owned(),
            due_utc_ms: self.due_utc_ms,
            nominal_local: self.nominal_local.clone(),
            attempt: u8::try_from(self.attempt).unwrap_or(u8::MAX),
            retry_at_ms: self.retry_at_ms,
            task_id: self.task_id.clone(),
        }
    }

    pub(crate) fn of_record(r: &ScheduleRetryRecord) -> Self {
        let attempt = u32::from(r.attempt);
        Self {
            due_utc_ms: r.due_utc_ms,
            nominal_local: r.nominal_local.clone(),
            key: Self::key_of(&r.occurrence_key, attempt),
            attempt,
            retry_at_ms: r.retry_at_ms,
            task_id: r.task_id.clone(),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct SchedState {
    /// `(monotonic, wall ms)` of the last tick (clock jump detection).
    pub(crate) last_tick: Option<(Instant, i64)>,
    /// The cursor keys were claimed after this start (crash between fence steps 1 and 2).
    pub(crate) reconciled: bool,
    /// `(scheduleId, occurrenceKey)` → its fire.
    pub(crate) watches: BTreeMap<(String, String), Watch>,
    /// The stored watches were read back after this start.
    pub(crate) watches_loaded: bool,
}

/// See the module docs.
pub struct Scheduler {
    pub(crate) env: Arc<dyn OrchEnv>,
    pub(crate) gates: Box<dyn Gates>,
    pub(crate) store: Arc<dyn SchedStore>,
    pub(crate) fire: Arc<dyn FirePort>,
    pub(crate) sink: Arc<dyn SchedSink>,
    pub(crate) origin: Arc<dyn DraftOrigin>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) st: Mutex<SchedState>,
    /// Serializes ticks and lifecycle commands.
    pub(crate) op: tokio::sync::Mutex<()>,
    pub(crate) notify: tokio::sync::Notify,
    /// Set by [`Scheduler::stop`] (the Bridge is shutting down): no tick reads, writes or fires
    /// any more, and the loop ends.
    pub(crate) stopped: AtomicBool,
}

impl std::fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scheduler").finish_non_exhaustive()
    }
}

/// The scheduler's collaborators (see [`ports`]).
pub struct SchedDeps {
    pub env: Arc<dyn OrchEnv>,
    pub store: Arc<dyn SchedStore>,
    pub fire: Arc<dyn FirePort>,
    pub sink: Arc<dyn SchedSink>,
    pub origin: Arc<dyn DraftOrigin>,
    pub clock: Arc<dyn Clock>,
}

impl Scheduler {
    /// With the build's gates (build gate and the owner's switches).
    pub fn new(deps: SchedDeps) -> Arc<Self> {
        Self::build(deps, Box::new(BuildGates))
    }

    /// Test builds only: other gates than the build's.
    #[cfg(test)]
    pub(crate) fn with_gates(deps: SchedDeps, gates: Box<dyn Gates>) -> Arc<Self> {
        Self::build(deps, gates)
    }

    fn build(deps: SchedDeps, gates: Box<dyn Gates>) -> Arc<Self> {
        Arc::new(Self {
            env: deps.env,
            gates,
            store: deps.store,
            fire: deps.fire,
            sink: deps.sink,
            origin: deps.origin,
            clock: deps.clock,
            st: Mutex::new(SchedState::default()),
            op: tokio::sync::Mutex::new(()),
            notify: tokio::sync::Notify::new(),
            stopped: AtomicBool::new(false),
        })
    }

    /// The Bridge is shutting down: from now on a tick does nothing (no read, no write, no
    /// fire) and the loop ends at its next wake (woken now). A tick already past its gate check
    /// finishes its current fence step against a store that may be closing: a failed write is
    /// "no fire" by the fence rules. Lifecycle commands keep their own checks (the router is
    /// gone with the connections).
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    pub(crate) fn st(&self) -> MutexGuard<'_, SchedState> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn on(&self, f: Feature) -> bool {
        let toggles = self.env.owner_toggles();
        self.gates.on(f, &toggles)
    }

    /// The scheduler feature is in effect (build gate, owner toggle).
    pub fn enabled(&self) -> bool {
        self.on(Feature::Scheduler)
    }

    pub(crate) fn issuable(&self) -> bool {
        self.gates.issuable(ChallengeKind::ScheduleApprove)
    }

    /// Wall time as the schedule functions take it (UTC ms, never negative).
    pub(crate) fn now_ms(&self) -> i64 {
        i64::try_from(self.clock.unix_ms())
            .unwrap_or(i64::MAX)
            .min(bridge_rooms::schedule::MAX_UTC_MS)
    }

    /// Publish an event into the chat room `room` (best effort; see `ports::SchedSink`);
    /// nothing for `""` (the room is gone).
    pub(crate) async fn emit(&self, room: &str, kind: &'static str, payload: Value) {
        if !room.is_empty() {
            let _ = self.sink.publish(room, kind, payload).await;
        }
    }

    /// The chat room whose folder is `project` (a schedule runs in its project's room); `""`
    /// when there is none (deleted meanwhile).
    pub(crate) fn room_of(&self, project: &str) -> String {
        self.env.room_of_project(project).unwrap_or_default()
    }

    pub(crate) fn handle_of(&self, agent_id: &str) -> Option<String> {
        self.env.agent(agent_id).map(|a| a.handle)
    }

    /// Wake the loop now (a lifecycle change moved a next due time).
    pub fn wake(&self) {
        self.notify.notify_one();
    }

    /// Run the loop on the current Tokio runtime until the scheduler is dropped. Each round is
    /// one [`Self::tick`], then a sleep until the earliest next due time (at most
    /// [`SAFETY_TICK`], at least [`MIN_WAKE`]) or a [`Self::wake`].
    pub fn spawn(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let Some(s) = weak.upgrade() else {
                    return;
                };
                if s.is_stopped() {
                    return;
                }
                let report = s.tick().await;
                let wait = report.next_wake.clamp(MIN_WAKE, SAFETY_TICK);
                tokio::select! {
                    () = s.notify.notified() => {}
                    () = tokio::time::sleep(wait) => {}
                }
            }
        })
    }
}
