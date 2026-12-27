//! One scheduler tick (see `sched/mod.rs` for the rules). Order inside a tick:
//!
//! 1. the `scheduler` gate (off: nothing at all);
//! 2. the clock check (wall vs monotonic since the last tick);
//! 3. expired drafts are removed (`schedule.card.update{expired}`);
//! 4. once per start: every recent cursor key is claimed without a task (crash between fence
//!    steps 1 and 2 ⇒ `needs_confirmation{fence_interrupted}`, never a fire);
//! 5. a clock jump ends the tick here (no fire; what the jump passed is skipped);
//! 6. fired occurrences are followed (outcome, retries before the input was written);
//! 7. every active schedule: live checks, due occurrences, missed and overlap policies, then the
//!    three fence steps.

use std::collections::BTreeSet;
use std::time::Duration;

use bridge_rooms::features::Feature;
use bridge_rooms::schedule::{self, AttemptFailure, Decision, Due, Recurrence};
use bridge_rooms::tasks::{DelegationError, LockError, TaskState};
use bridge_storage::history::{OccurrenceClaim, OccurrenceOutcome, TASK_KEEP_MS};
use bridge_storage::orchestration::{
    ConditionKind, CursorAdvance, FOLLOW_PROFILE_MOVED, FOLLOW_PROFILE_NOT_APPROVED, ScheduleOp,
    ScheduleRecord, ScheduleState, Schedules,
};
use bridge_storage::{AuditEvent, AuditNote};
use serde_json::json;
use time::OffsetDateTime;

use super::model::{self, OccurrenceNote};
use super::ports::PortError;
use super::{
    KIND_CARD_UPDATE, KIND_CLOCK, KIND_OCCURRENCE, KIND_STATE, MIN_WAKE, ON_TIME_GRACE_MS,
    SAFETY_TICK, Scheduler, Watch,
};
use crate::orch::{AgentInfo, Caller, OrchError, Origin, TaskSpec};

/// What [`Scheduler::follow_vendor`] did.
#[derive(Debug)]
pub(super) enum Follow {
    /// Bound to the profile's digest now (the new record).
    Followed(Box<ScheduleRecord>),
    /// Not a vendor-only change, or the store refused it: the owner approves it again.
    Refused,
    /// The store did not answer: tried again on the next tick.
    Later,
}

/// What one tick did (for the loop and the tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickReport {
    /// The scheduler gate is off: nothing was looked at.
    pub inert: bool,
    /// `(scheduleId, idempotency key)` of every submit that was accepted.
    pub fired: Vec<(String, String)>,
    pub clock_jump: bool,
    /// Until the earliest next due time or retry.
    pub next_wake: Duration,
}

impl Default for TickReport {
    fn default() -> Self {
        Self {
            inert: false,
            fired: Vec::new(),
            clock_jump: false,
            next_wake: SAFETY_TICK,
        }
    }
}

/// A submit refusal, as the retry rule sees it. Every refusal of `submit` is before any input
/// was written; only the transient ones are worth a retry.
fn submit_failure(e: OrchError) -> AttemptFailure {
    match e {
        OrchError::Unavailable => AttemptFailure::StartFailed,
        OrchError::Delegation(DelegationError::QueueFull) => AttemptFailure::LaneBusy,
        // A refused deadlock is before any input too (a schedule's root task never closes one).
        OrchError::Lock(LockError::Deadlock) => AttemptFailure::LockTimeout,
        // Refused by policy or switches: a retry would be refused the same way.
        _ => AttemptFailure::Unknown,
    }
}

/// The reason of a task that ended `failed`, as the retry rule sees it. Only the orchestrator's
/// "failed before the input was written" reasons (`dispatch.rs::fail_unwritten`) count; anything
/// else (written, unknown, timed out) is never retried.
fn task_failure(state: TaskState, reason: Option<&str>) -> AttemptFailure {
    if state != TaskState::Failed {
        return AttemptFailure::Unknown;
    }
    match reason.unwrap_or_default() {
        "lane_start_failed" | "lane_not_running" => AttemptFailure::StartFailed,
        "exec_identity" => AttemptFailure::IdentityCheckFailed,
        "lane_busy" | "lane_lease_held" | "lane_input_locked" => AttemptFailure::LaneBusy,
        "lock_timeout" | "lock_deadlock" => AttemptFailure::LockTimeout,
        _ => AttemptFailure::Unknown,
    }
}

fn delays_of(rec: &ScheduleRecord) -> Vec<u64> {
    let backoffs: Vec<u64> = rec
        .retry_backoffs_sec
        .iter()
        .map(|s| u64::from(*s))
        .collect();
    schedule::retry_delays(usize::from(rec.retry_max), &backoffs)
}

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

impl Scheduler {
    /// One tick. See the module docs.
    pub async fn tick(&self) -> TickReport {
        let _one = self.op.lock().await;
        let mut report = TickReport::default();
        if self.is_stopped() || !self.enabled() {
            report.inert = true;
            return report;
        }
        let now = self.now_ms();
        let jump = self.clock_check(now);
        // Drafts wait for their owner without a time limit (2026-12-14); the emergency lock
        // removes every one of them (`schedule.card.update{expired}`), as their expiry did.
        // Only when the lock is read as on (it destroys the drafts; an unread lock is no purge).
        let purge_at = if self.env.emergency_lock_seen_on() {
            i64::MAX
        } else {
            now
        };
        self.purge_expired(purge_at).await;
        self.drop_roomless_drafts().await;
        if !self.st().reconciled {
            let ok = self.reconcile(now).await;
            self.st().reconciled = ok;
        }
        let Ok(schedules) = self.store.schedules().await else {
            return report;
        };
        self.load_watches(&schedules);
        if let Some((wall_d, mono_d)) = jump {
            report.clock_jump = true;
            self.on_clock_jump(&schedules, now, wall_d, mono_d).await;
            report.next_wake = self.next_wake(now).await;
            return report;
        }
        self.follow(&schedules, now, &mut report).await;
        if !self.env.emergency_locked() {
            // A schedule whose room is gone never fires (its task would have no room).
            for rec in schedules
                .values()
                .filter(|r| r.state == ScheduleState::Active)
                .filter(|r| self.env.room_of_project(&r.project_name).is_some())
            {
                // The Bridge began to shut down during this tick: nothing more is fired.
                if self.is_stopped() {
                    break;
                }
                self.consider(rec, now, &mut report).await;
            }
        }
        report.next_wake = self.next_wake(now).await;
        report
    }

    /// `Some((wall delta, monotonic delta))` when the wall clock jumped since the last tick.
    fn clock_check(&self, now: i64) -> Option<(i64, i64)> {
        let mono = self.clock.now();
        let mut st = self.st();
        let (m0, w0) = st.last_tick.replace((mono, now))?;
        let mono_d = ms(mono.saturating_duration_since(m0));
        let wall_d = now.saturating_sub(w0);
        schedule::clock_drift(wall_d, mono_d).then_some((wall_d, mono_d))
    }

    async fn note(&self, n: OccurrenceNote) {
        let room = self.room_of_schedule(&n.schedule_id).await;
        self.emit(&room, KIND_OCCURRENCE, model::occurrence_payload(&room, &n))
            .await;
    }

    /// The chat room of the schedule `id` (its project's room); `""` when the schedule or its
    /// room is gone, or the store does not answer.
    pub(crate) async fn room_of_schedule(&self, id: &str) -> String {
        match self.store.schedules().await {
            Ok(all) => all
                .get(id)
                .map(|r| self.room_of(&r.project_name))
                .unwrap_or_default(),
            Err(_) => String::new(),
        }
    }

    async fn state_event(&self, rec: &ScheduleRecord, reason: Option<&str>, now: i64) {
        let room = self.room_of(&rec.project_name);
        let handle = self.handle_of(&rec.agent_profile_id);
        self.emit(
            &room,
            KIND_STATE,
            model::state_payload(&room, rec, handle.as_deref(), now, reason),
        )
        .await;
    }

    /// A draft whose project positively has no chat room any more (the group was deleted, or the
    /// project left it; not when a stored room did not load) can never be shown or signed: it
    /// is removed, so it does not hold a place under the draft limits for ever now that drafts
    /// do not expire (2026-12-14). No card update (there is no room to send it to). One that could not be removed is tried next tick.
    async fn drop_roomless_drafts(&self) {
        let Ok(all) = self.store.schedules().await else {
            return;
        };
        for r in all.values().filter(|r| {
            r.state == ScheduleState::Draft && self.env.project_room_known_gone(&r.project_name)
        }) {
            let _ = self.store.remove_schedule(&r.id).await;
        }
    }

    async fn purge_expired(&self, now: i64) {
        // Each draft's room, read before it goes (the purge returns ids only).
        let before = self.store.schedules().await.unwrap_or_default();
        let Ok(gone) = self.store.purge_drafts(now).await else {
            return;
        };
        for id in gone {
            let room = before
                .get(&id)
                .map(|r| self.room_of(&r.project_name))
                .unwrap_or_default();
            self.emit(
                &room,
                KIND_CARD_UPDATE,
                json!({
                    "v": 1,
                    "roomId": room,
                    "draftId": id,
                    "state": "expired",
                    "scheduleId": null,
                    "by": null,
                }),
            )
            .await;
        }
    }

    /// Claim every cursor key fired within the history's keep time, without a task. `Fresh`
    /// means fence step 2 never happened for it (or the history was put back): published as
    /// `needs_confirmation`, never fired. `false` when the history could not answer.
    async fn reconcile(&self, now: i64) -> bool {
        let Ok(all) = self.store.schedules().await else {
            return false;
        };
        let mut ok = true;
        for rec in all.values() {
            let (Some(key), Some(at)) = (&rec.cursor_last_occurrence_key, rec.cursor_fired_at_ms)
            else {
                continue;
            };
            if now.saturating_sub(at) > TASK_KEEP_MS {
                continue;
            }
            let claim = OccurrenceClaim {
                schedule_id: rec.id.clone(),
                occurrence_key: key.clone(),
                claimed_at_ms: now,
                task_id: None,
            };
            match self.store.claim_occurrence(claim).await {
                Ok(OccurrenceOutcome::Duplicate(_)) => {}
                Ok(OccurrenceOutcome::Fresh) => {
                    self.note(OccurrenceNote {
                        schedule_id: rec.id.clone(),
                        occurrence_key: key.clone(),
                        nominal_local: None,
                        due_utc_ms: at,
                        state: "needs_confirmation",
                        task_id: None,
                        reason: Some("fence_interrupted".into()),
                        attempt: 0,
                        count: 1,
                    })
                    .await;
                }
                Err(_) => ok = false,
            }
        }
        ok
    }

    /// No fire in this tick. A forward jump skips every occurrence it passed (published as
    /// `missed{clock_jump}`, the next due time moves past now); a backward jump changes nothing
    /// (the cursor and [`model::key_after`] keep a key from firing twice).
    async fn on_clock_jump(&self, schedules: &Schedules, now: i64, wall_d: i64, mono_d: i64) {
        // Every chat room with a schedule learns it (a jump is the Bridge's, not a room's).
        let rooms: BTreeSet<String> = schedules
            .values()
            .map(|r| self.room_of(&r.project_name))
            .filter(|r| !r.is_empty())
            .collect();
        for room in rooms {
            self.emit(
                &room,
                KIND_CLOCK,
                json!({
                    "v": 1,
                    "roomId": room,
                    "kind": "clock_jump",
                    "wallDeltaMs": wall_d,
                    "monoDeltaMs": mono_d,
                    "needsCheck": true,
                }),
            )
            .await;
        }
        if wall_d <= mono_d {
            return;
        }
        for rec in schedules
            .values()
            .filter(|r| r.state == ScheduleState::Active)
        {
            let Ok(rule) = model::recurrence_of(rec) else {
                continue;
            };
            let Ok(due) = model::due_now(rec, &rule, now) else {
                continue;
            };
            if let Some(last) = due.last() {
                self.note(missed_note(rec, last, due.len(), "clock_jump"))
                    .await;
            }
            if rec.next_due_utc_ms.is_some_and(|d| d <= now) {
                self.move_on(rec, &rule, now, Some("clock_jump")).await;
            }
        }
    }

    /// The next due time after `now` (Reschedule), or the end when there is none.
    async fn move_on(
        &self,
        rec: &ScheduleRecord,
        rule: &Recurrence,
        now: i64,
        reason: Option<&str>,
    ) {
        let next = match model::next_after(rec, rule, now) {
            Ok(n) => n,
            Err(_) => return self.require_reapproval(rec, "schedule_invalid", now).await,
        };
        let op = match next {
            Some(d) => ScheduleOp::Reschedule {
                next_due_utc_ms: d.due_utc_ms,
            },
            None => ScheduleOp::End,
        };
        if let Ok(r) = self.store.apply_schedule(&rec.id, rec.state, op, now).await
            && r.state == ScheduleState::Ended
        {
            self.state_event(&r, reason.or(Some("no_more_runs")), now)
                .await;
        }
    }

    /// SEC-PROF-11 (owner decision 2026-12-27): the active or paused schedule `rec`, bound to
    /// a digest its agent profile had before vendor auto-approvals only (`agent.vendor_from`),
    /// is bound to the profile's digest now, with the digest of the same definition under it
    /// as its approved digest, and an audit entry in the same commit. Only when its approval
    /// covered the definition exactly as stored (so only the profile digest differs); the store
    /// checks the profile's record again. Who approved it and when stay; its other bindings
    /// (folder, permissions, content, tzdb) are checked as before.
    pub(super) async fn follow_vendor(
        &self,
        rec: &ScheduleRecord,
        agent: &AgentInfo,
        now: i64,
    ) -> Follow {
        if agent.profile_digest == rec.profile_digest
            || !agent.vendor_from.contains(&rec.profile_digest)
        {
            return Follow::Refused;
        }
        let was = model::stored_digest(rec);
        if rec.approved_digest != Some(was) {
            return Follow::Refused;
        }
        let approved_digest =
            model::definition_digest(rec, &agent.profile_digest, &rec.project_file_id);
        let op = ScheduleOp::FollowVendor {
            was,
            profile_digest: agent.profile_digest,
            approved_digest,
        };
        let at = OffsetDateTime::from_unix_timestamp_nanos(i128::from(now) * 1_000_000)
            .unwrap_or(OffsetDateTime::UNIX_EPOCH);
        // The profile digests and the schedule's definition digests, before and after.
        let note = AuditNote {
            at,
            event: AuditEvent::ScheduleChanged,
            device_id: None,
            detail: Some(format!(
                "schedule={} change=vendor_followed profile={} from={} to={} defFrom={} \
                 defTo={} by=bridge",
                rec.id,
                rec.agent_profile_id,
                model::hex(&rec.profile_digest),
                model::hex(&agent.profile_digest),
                model::hex(&was),
                model::hex(&approved_digest),
            )),
        };
        match self
            .store
            .apply_schedule_noted(&rec.id, rec.state, op, now, Some(note))
            .await
        {
            Ok(r) => {
                tracing::info!(schedule = %rec.id, profile = %rec.agent_profile_id,
                    "schedule follows a vendor re-approval of its profile");
                Follow::Followed(Box::new(r))
            }
            // A passing state of the profile (it moved on since it was read, or a mark waits
            // for its re-approval): not fired meanwhile, looked at again on the next tick, when
            // a real change (an owner's write empties the list) needs the owner as always.
            Err(PortError::Refused(why))
                if why == FOLLOW_PROFILE_MOVED || why == FOLLOW_PROFILE_NOT_APPROVED =>
            {
                tracing::debug!(schedule = %rec.id, refusal = why, "schedule follow later");
                Follow::Later
            }
            Err(PortError::Refused(why)) => {
                tracing::info!(schedule = %rec.id, refusal = why, "schedule not followed");
                Follow::Refused
            }
            Err(PortError::NotSaved | PortError::Unknown) => Follow::Later,
        }
    }

    async fn require_reapproval(&self, rec: &ScheduleRecord, reason: &str, now: i64) {
        if let Ok(r) = self
            .store
            .apply_schedule(&rec.id, rec.state, ScheduleOp::RequireReapproval, now)
            .await
        {
            self.state_event(&r, Some(reason), now).await;
        }
    }

    async fn end(&self, rec: &ScheduleRecord, reason: &str, now: i64) {
        if let Ok(r) = self
            .store
            .apply_schedule(&rec.id, rec.state, ScheduleOp::End, now)
            .await
        {
            self.state_event(&r, Some(reason), now).await;
        }
    }

    /// Once per start: the followed fires kept in the store (a restart neither resets a retry
    /// count nor loses a waiting retry). Memory wins for a key it already has.
    fn load_watches(&self, schedules: &Schedules) {
        let mut st = self.st();
        if st.watches_loaded {
            return;
        }
        for rec in schedules.values() {
            for r in &rec.retries {
                st.watches
                    .entry((rec.id.clone(), r.occurrence_key.clone()))
                    .or_insert_with(|| Watch::of_record(r));
            }
        }
        st.watches_loaded = true;
    }

    /// Follow `w` (memory, then the store; a failed store write leaves memory in charge until a
    /// restart, which then only knows the last saved state).
    async fn put_watch(&self, sid: &str, okey: &str, w: Watch) {
        let rec = w.to_record(okey);
        self.st()
            .watches
            .insert((sid.to_owned(), okey.to_owned()), w);
        let _ = self.store.set_retry(sid, okey, Some(rec)).await;
    }

    /// Stop following `(sid, okey)`.
    async fn drop_watch(&self, sid: &str, okey: &str) {
        self.st().watches.remove(&(sid.to_owned(), okey.to_owned()));
        let _ = self.store.set_retry(sid, okey, None).await;
    }

    /// Fired occurrences: retries that are due, outcomes of finished tasks.
    async fn follow(&self, schedules: &Schedules, now: i64, report: &mut TickReport) {
        let watches: Vec<((String, String), Watch)> = self
            .st()
            .watches
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for ((sid, okey), w) in watches {
            let rec = schedules.get(&sid);
            if let Some(at) = w.retry_at_ms {
                if at > now {
                    continue;
                }
                let Some(rec) = rec.filter(|r| r.state == ScheduleState::Active) else {
                    self.drop_watch(&sid, &okey).await;
                    self.note(watch_note(
                        &sid,
                        &okey,
                        &w,
                        "failed",
                        Some("schedule_not_active"),
                    ))
                    .await;
                    continue;
                };
                if self.env.emergency_locked() {
                    continue;
                }
                let Some(agent) = self.env.agent(&rec.agent_profile_id).filter(|a| a.active) else {
                    continue;
                };
                let due = Due {
                    due_utc_ms: w.due_utc_ms,
                    nominal_local: w.nominal_local.clone(),
                    occurrence_key: okey.clone(),
                    tzdb_changed: false,
                };
                self.attempt(
                    rec,
                    &agent.handle,
                    &due,
                    w.attempt.saturating_add(1),
                    now,
                    report,
                )
                .await;
                continue;
            }
            let Ok(view) = self.fire.task_by_key(&sid, &w.key).await else {
                continue;
            };
            let Some(view) = view else {
                self.drop_watch(&sid, &okey).await;
                continue;
            };
            if !view.state.is_terminal() {
                continue;
            }
            let retry = rec.and_then(|r| {
                let delays = delays_of(r);
                schedule::retry_after(
                    task_failure(view.state, view.reason.as_deref()),
                    usize::try_from(w.attempt).unwrap_or(usize::MAX),
                    &delays,
                )
            });
            match retry {
                Some(sec) if rec.is_some_and(|r| r.state == ScheduleState::Active) => {
                    let at = now.saturating_add(i64::try_from(sec).unwrap_or(i64::MAX / 2) * 1000);
                    let mut next = w.clone();
                    next.retry_at_ms = Some(at);
                    self.put_watch(&sid, &okey, next).await;
                    self.note(watch_note(&sid, &okey, &w, "retry", view.reason.as_deref()))
                        .await;
                }
                _ => {
                    self.drop_watch(&sid, &okey).await;
                    let mut n = watch_note(&sid, &okey, &w, "done", view.reason.as_deref());
                    n.task_id = Some(view.task_id.clone());
                    n.reason = Some(match &view.reason {
                        Some(r) => format!("{}:{r}", view.state.as_str()),
                        None => view.state.as_str().to_owned(),
                    });
                    self.note(n).await;
                    // Asked once for every ended task (it is forgotten either way). Only a
                    // monitor whose condition is the run's own `conditionMet` ends on it; a
                    // `text_equals` condition is not evaluated (see the module docs).
                    let met = self.fire.condition_met(&view.task_id);
                    if met
                        && let Some(r) = rec
                        && r.monitor
                            .as_ref()
                            .is_some_and(|m| m.condition_kind == ConditionKind::ConditionMet)
                        && r.state != ScheduleState::Ended
                    {
                        self.end(r, "condition_met", now).await;
                    }
                }
            }
        }
    }

    /// One active schedule.
    async fn consider(&self, rec: &ScheduleRecord, now: i64, report: &mut TickReport) {
        // Live checks: an agent or project that can't be resolved now fires nothing (and is not
        // consumed: it becomes a missed run if it lasts).
        let Some(agent) = self.env.agent(&rec.agent_profile_id) else {
            return;
        };
        let Some(project) = self.env.project(&rec.project_name) else {
            return;
        };
        // A profile changed only by vendor auto-approvals is followed (SEC-PROF-11); any other
        // change needs the owner again.
        let followed;
        let rec = if agent.profile_digest == rec.profile_digest {
            rec
        } else {
            match self.follow_vendor(rec, &agent, now).await {
                Follow::Followed(r) => {
                    followed = *r;
                    &followed
                }
                Follow::Later => return,
                Follow::Refused => {
                    return self.require_reapproval(rec, "profile_changed", now).await;
                }
            }
        };
        if project.file_id != rec.project_file_id {
            return self.require_reapproval(rec, "project_changed", now).await;
        }
        let Some(intent) = rec.intent() else {
            return self.require_reapproval(rec, "schedule_invalid", now).await;
        };
        if model::tz_dependent(&intent) && rec.tzdb_version != model::tzdb_marker() {
            return self.require_reapproval(rec, "tzdb_changed", now).await;
        }
        let Ok(rule) = model::recurrence_of(rec) else {
            return self.require_reapproval(rec, "schedule_invalid", now).await;
        };
        if let Some(m) = &rec.monitor {
            if !self.on(Feature::SchedulerMonitor) {
                return;
            }
            let interval_ok = match &rule {
                Recurrence::Interval { every_sec, .. } => {
                    *every_sec >= u64::from(m.min_interval_sec)
                }
                _ => true,
            };
            if !interval_ok
                || !schedule::monitor_limits_ok(
                    u64::from(m.min_interval_sec),
                    u64::from(m.max_duration_sec),
                    m.max_count,
                )
            {
                return self.require_reapproval(rec, "monitor_limits", now).await;
            }
            let started = rec.approved_at_ms.unwrap_or(rec.created_at_ms);
            let over_time = now > started.saturating_add(i64::from(m.max_duration_sec) * 1000);
            if over_time || rec.fired_count >= u64::from(m.max_count) {
                return self.end(rec, "monitor_limit", now).await;
            }
        }
        if !agent.active || rec.next_due_utc_ms.is_none_or(|d| d > now) {
            return;
        }
        let due = match model::due_now(rec, &rule, now) {
            Ok(d) => d,
            Err(_) => return self.require_reapproval(rec, "schedule_invalid", now).await,
        };
        let Some(latest) = due.last().cloned() else {
            // Due by the record, but nothing left (past `endUntil`, or behind the cursor).
            return self.move_on(rec, &rule, now, None).await;
        };
        let on_time = latest.due_utc_ms >= now.saturating_sub(ON_TIME_GRACE_MS);
        let candidate = if on_time {
            Some(latest.clone())
        } else {
            schedule::apply_missed(model::missed_policy(rec.missed), due.clone())
        };
        let passed: Vec<&Due> = due
            .iter()
            .filter(|d| {
                candidate
                    .as_ref()
                    .is_none_or(|c| c.occurrence_key != d.occurrence_key)
            })
            .collect();
        if let Some(last) = passed.last() {
            self.note(missed_note(rec, last, passed.len(), "bridge_off"))
                .await;
        }
        let Some(cand) = candidate else {
            return self.move_on(rec, &rule, now, None).await;
        };
        let occ = self.fire.occupancy(&rec.id);
        match schedule::overlap_decision(
            model::overlap_policy(rec.overlap),
            occ.running,
            occ.queued,
        ) {
            Decision::Run | Decision::Queue => {}
            Decision::Skip => {
                self.note(skip_note(rec, &cand, "overlap")).await;
                return self.move_on(rec, &rule, now, None).await;
            }
            Decision::DropQueueFull => {
                self.note(skip_note(rec, &cand, "queue_full")).await;
                return self.move_on(rec, &rule, now, None).await;
            }
        }
        let Ok(next) = model::next_after(rec, &rule, now.max(cand.due_utc_ms)) else {
            return;
        };
        // Fence step 1: the store cursor (rollback-protected).
        let ended = match self
            .store
            .advance_cursor(
                &rec.id,
                rec.cursor_last_occurrence_key.as_deref(),
                &cand.occurrence_key,
                now,
                next.map(|d| d.due_utc_ms),
            )
            .await
        {
            Ok(CursorAdvance::Advanced { ended, .. }) => ended,
            // Someone fired it already (or this view is old): never fire.
            Ok(CursorAdvance::Conflict { .. }) => return,
            Err(PortError::Unknown) => {
                self.st().reconciled = false;
                return self.note(fence_note(rec, &cand, "store_unknown")).await;
            }
            Err(_) => return,
        };
        // Fence step 2: the history claim.
        let claim = OccurrenceClaim {
            schedule_id: rec.id.clone(),
            occurrence_key: cand.occurrence_key.clone(),
            claimed_at_ms: now,
            task_id: None,
        };
        match self.store.claim_occurrence(claim).await {
            Ok(OccurrenceOutcome::Fresh) => {}
            Ok(OccurrenceOutcome::Duplicate(_)) => {
                self.note(fence_note(rec, &cand, "already_claimed")).await;
                return self.after_advance(rec, ended, now).await;
            }
            Err(_) => {
                self.note(fence_note(rec, &cand, "history_unavailable"))
                    .await;
                return self.after_advance(rec, ended, now).await;
            }
        }
        // Fence step 3: the orchestrator (the only path).
        self.attempt(rec, &agent.handle, &cand, 0, now, report)
            .await;
        self.after_advance(rec, ended, now).await;
    }

    async fn after_advance(&self, rec: &ScheduleRecord, ended: bool, now: i64) {
        if !ended {
            return;
        }
        let mut r = rec.clone();
        r.state = ScheduleState::Ended;
        r.next_due_utc_ms = None;
        self.state_event(&r, Some("ended"), now).await;
    }

    /// Submit attempt `attempt` (0: the first) of `due`. A refusal is retried only when it is
    /// transient and retries are left.
    async fn attempt(
        &self,
        rec: &ScheduleRecord,
        handle: &str,
        due: &Due,
        attempt: u32,
        now: i64,
        report: &mut TickReport,
    ) {
        let key = Watch::key_of(&due.occurrence_key, attempt);
        let spec = TaskSpec {
            origin: Origin::Schedule,
            caller: Caller::Scheduler {
                schedule_id: rec.id.clone(),
                occurrence_key: due.occurrence_key.clone(),
            },
            target: handle.to_owned(),
            project: rec.project_name.clone(),
            instruction: rec.instruction.clone(),
            handoff: false,
            idempotency_key: key.clone(),
            max_runtime_ms: Some(u64::from(rec.max_runtime_sec) * 1000),
        };
        let mut w = Watch {
            due_utc_ms: due.due_utc_ms,
            nominal_local: due.nominal_local.clone(),
            key: key.clone(),
            attempt,
            retry_at_ms: None,
            task_id: None,
        };
        match self.fire.fire(spec).await {
            Ok(h) => {
                w.task_id = Some(h.task_id.clone());
                self.put_watch(&rec.id, &due.occurrence_key, w.clone())
                    .await;
                report.fired.push((rec.id.clone(), key));
                let mut n = watch_note(&rec.id, &due.occurrence_key, &w, "fired", None);
                n.task_id = Some(h.task_id);
                self.note(n).await;
            }
            Err(e) => {
                let delays = delays_of(rec);
                let retry = schedule::retry_after(
                    submit_failure(e),
                    usize::try_from(attempt).unwrap_or(usize::MAX),
                    &delays,
                );
                match retry {
                    Some(sec) => {
                        w.retry_at_ms = Some(
                            now.saturating_add(i64::try_from(sec).unwrap_or(i64::MAX / 2) * 1000),
                        );
                        self.put_watch(&rec.id, &due.occurrence_key, w.clone())
                            .await;
                        self.note(watch_note(
                            &rec.id,
                            &due.occurrence_key,
                            &w,
                            "retry",
                            Some(e.code()),
                        ))
                        .await;
                    }
                    None => {
                        self.drop_watch(&rec.id, &due.occurrence_key).await;
                        self.note(watch_note(
                            &rec.id,
                            &due.occurrence_key,
                            &w,
                            "failed",
                            Some(e.code()),
                        ))
                        .await;
                    }
                }
            }
        }
    }

    /// Until the earliest next due time or retry, at most [`SAFETY_TICK`].
    async fn next_wake(&self, now: i64) -> Duration {
        let mut best = ms(SAFETY_TICK);
        if let Ok(all) = self.store.schedules().await {
            for d in all
                .values()
                .filter(|r| r.state == ScheduleState::Active)
                .filter_map(|r| r.next_due_utc_ms)
            {
                best = best.min(d.saturating_sub(now));
            }
        }
        for at in self.st().watches.values().filter_map(|w| w.retry_at_ms) {
            best = best.min(at.saturating_sub(now));
        }
        Duration::from_millis(u64::try_from(best.max(ms(MIN_WAKE))).unwrap_or(0))
    }
}

fn missed_note(rec: &ScheduleRecord, last: &Due, count: usize, reason: &str) -> OccurrenceNote {
    OccurrenceNote {
        schedule_id: rec.id.clone(),
        occurrence_key: last.occurrence_key.clone(),
        nominal_local: last.nominal_local.clone(),
        due_utc_ms: last.due_utc_ms,
        state: "missed",
        task_id: None,
        reason: Some(reason.to_owned()),
        attempt: 0,
        count: u32::try_from(count).unwrap_or(u32::MAX),
    }
}

fn skip_note(rec: &ScheduleRecord, d: &Due, reason: &str) -> OccurrenceNote {
    OccurrenceNote {
        state: "skipped",
        ..missed_note(rec, d, 1, reason)
    }
}

fn fence_note(rec: &ScheduleRecord, d: &Due, reason: &str) -> OccurrenceNote {
    OccurrenceNote {
        state: "needs_confirmation",
        ..missed_note(rec, d, 1, reason)
    }
}

fn watch_note(
    sid: &str,
    okey: &str,
    w: &Watch,
    state: &'static str,
    reason: Option<&str>,
) -> OccurrenceNote {
    OccurrenceNote {
        schedule_id: sid.to_owned(),
        occurrence_key: okey.to_owned(),
        nominal_local: w.nominal_local.clone(),
        due_utc_ms: w.due_utc_ms,
        state,
        task_id: w.task_id.clone(),
        reason: reason.map(str::to_owned),
        attempt: w.attempt,
        count: 1,
    }
}
