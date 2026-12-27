//! Scheduler tests (P4b/P4c) with a manual clock and in-memory fakes (`fakes.rs`). Names follow
//! SEC-SCHED-xx where a test is that requirement's gate test.

/// Shared with the group wiring's shutdown test (`rooms/live/ai_tests/group.rs`).
pub(crate) mod fakes;

use std::sync::Arc;

use bridge_rooms::challenge::{ChallengeKind, sha256};
use bridge_rooms::clock::format_rfc3339_ms;
use bridge_rooms::features::Feature;
use bridge_rooms::schedule::{LocalTime, Recurrence};
use bridge_rooms::tasks::{Mode, TaskState};
use bridge_storage::orchestration::{
    ConditionKind, Missed, ModeRecord, MonitorRecord, OnPrompt, Overlap, ScheduleIntent,
    ScheduleRecord, ScheduleState,
};
use serde_json::{Value, json};

use super::engine::TickReport;
use super::lifecycle::{ScheduleApprovalProof, replacement_id};
use super::model;
use super::ports::{Occupancy, PortError};
use super::{
    KIND_CARD, KIND_CARD_UPDATE, KIND_CLOCK, KIND_OCCURRENCE, SchedDeps, SchedError, Scheduler,
};
use crate::mcp::tools::ScheduleTaskArgs;
use crate::orch::{BuildGates, Caller, Gates, OrchError, Origin};
use fakes::*;

const MIN: i64 = 60_000;
const HOUR: i64 = 60 * MIN;
const DAY: i64 = 24 * HOUR;

/// UTC ms of a civil UTC time.
fn utc(y: i64, m: i64, d: i64, h: i64, mi: i64) -> i64 {
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    (days * 86_400 + h * 3600 + mi * 60) * 1000
}

/// 2025-01-02 02:50 in Seoul.
fn seoul_0250() -> i64 {
    utc(2025, 1, 1, 17, 50)
}

/// 2025-01-02 03:00 in Seoul.
fn seoul_0300() -> i64 {
    utc(2025, 1, 1, 18, 0)
}

struct World {
    s: Arc<Scheduler>,
    env: Arc<FakeEnv>,
    store: Arc<FakeStore>,
    fire: Arc<FakeFire>,
    sink: Arc<FakeSink>,
    clock: Arc<TestClock>,
    all_on: bool,
}

fn build(
    env: &Arc<FakeEnv>,
    store: &Arc<FakeStore>,
    fire: &Arc<FakeFire>,
    sink: &Arc<FakeSink>,
    clock: &Arc<TestClock>,
    gates: Box<dyn Gates>,
) -> Arc<Scheduler> {
    Scheduler::with_gates(
        SchedDeps {
            env: env.clone(),
            store: store.clone(),
            fire: fire.clone(),
            sink: sink.clone(),
            origin: Arc::new(FakeOrigin),
            clock: clock.clone(),
        },
        gates,
    )
}

fn world_with(wall: i64, gates: Box<dyn Gates>, all_on: bool) -> World {
    let env = Arc::new(FakeEnv::new());
    // The real gates come with the owner's switches at their default (off): every build gate is
    // on since 2026-12-10, so the switches are what keeps the scheduler inert.
    env.d().switches_off = !all_on;
    let store = Arc::new(FakeStore::default());
    let fire = Arc::new(FakeFire::default());
    let sink = Arc::new(FakeSink::default());
    let clock = Arc::new(TestClock::new(wall));
    let s = build(&env, &store, &fire, &sink, &clock, gates);
    World {
        s,
        env,
        store,
        fire,
        sink,
        clock,
        all_on,
    }
}

fn world(wall: i64) -> World {
    world_with(wall, Box::new(TestGates { off: Vec::new() }), true)
}

impl World {
    /// A new scheduler (a Bridge restart): its memory is gone, the store, the history and the
    /// orchestrator stay.
    fn restart(&self) -> World {
        let gates: Box<dyn Gates> = if self.all_on {
            Box::new(TestGates { off: Vec::new() })
        } else {
            Box::new(BuildGates)
        };
        World {
            s: build(
                &self.env,
                &self.store,
                &self.fire,
                &self.sink,
                &self.clock,
                gates,
            ),
            env: self.env.clone(),
            store: self.store.clone(),
            fire: self.fire.clone(),
            sink: self.sink.clone(),
            clock: self.clock.clone(),
            all_on: self.all_on,
        }
    }

    async fn tick(&self) -> TickReport {
        self.s.tick().await
    }

    /// Tick every `step` ms (both clocks move) until wall time `end`; the keys fired.
    async fn run_until(&self, end: i64, step: i64) -> Vec<String> {
        let mut fired = Vec::new();
        while self.clock.wall() + step <= end {
            self.clock.advance(step);
            fired.extend(self.tick().await.fired.into_iter().map(|(_, k)| k));
        }
        fired
    }

    fn notes(&self) -> Vec<Value> {
        self.sink.of(KIND_OCCURRENCE)
    }

    fn notes_with(&self, state: &str) -> Vec<Value> {
        self.notes()
            .into_iter()
            .filter(|n| n["state"] == state)
            .collect()
    }
}

/// A record of [`AGENT`] in [`PROJECT`], made at `now` (a draft; see [`seed_active`]).
fn base(id: &str, intent: ScheduleIntent, tz: &str, now: i64) -> ScheduleRecord {
    ScheduleRecord {
        id: id.into(),
        agent_profile_id: AGENT.into(),
        profile_digest: DIGEST,
        project_name: PROJECT.into(),
        project_file_id: FILE_ID.into(),
        instruction: "run the tests".into(),
        intent_json: intent.to_json(),
        tz: tz.into(),
        tzdb_version: model::tzdb_marker(),
        anchor_utc_ms: now,
        next_due_utc_ms: None,
        overlap: Overlap::Skip,
        retry_max: 3,
        retry_backoffs_sec: vec![60, 300, 900],
        max_runtime_sec: 1800,
        end_until_utc_ms: None,
        end_count: None,
        missed: Missed::Skip,
        on_prompt: OnPrompt::Wait,
        monitor: None,
        mode: ModeRecord::Rw,
        state: ScheduleState::Draft,
        approved_digest: None,
        approved_by: None,
        approved_at_ms: None,
        cursor_last_occurrence_key: None,
        cursor_fired_at_ms: None,
        fired_count: 0,
        origin_group_message_id: None,
        draft_owner: Some("run-test".into()),
        created_by: "run-test".into(),
        created_at_ms: now,
        draft_expires_at_ms: Some(now + 30 * MIN),
        retries: Vec::new(),
    }
}

fn activate(mut r: ScheduleRecord, now: i64) -> ScheduleRecord {
    r.state = ScheduleState::Active;
    r.draft_owner = None;
    r.draft_expires_at_ms = None;
    r.approved_digest = Some(model::stored_digest(&r));
    r.approved_by = Some("dev-1".into());
    r.approved_at_ms = Some(now);
    let rule = model::recurrence_of(&r).unwrap();
    r.next_due_utc_ms = Some(
        model::next_after(&r, &rule, now)
            .unwrap()
            .unwrap()
            .due_utc_ms,
    );
    r
}

fn daily(t: &str) -> ScheduleIntent {
    ScheduleIntent::Daily {
        local_time: t.into(),
    }
}

/// An approved daily schedule `id` at `t` in `tz`, put into the store at the clock's time.
fn seed_daily(w: &World, id: &str, t: &str, tz: &str) -> ScheduleRecord {
    seed(w, base(id, daily(t), tz, w.clock.wall()))
}

fn seed(w: &World, r: ScheduleRecord) -> ScheduleRecord {
    let r = activate(r, w.clock.wall());
    w.store.put(r.clone());
    r
}

fn args(v: Value) -> ScheduleTaskArgs {
    serde_json::from_value(v).unwrap()
}

fn daily_args(t: &str) -> ScheduleTaskArgs {
    args(json!({
        "instruction": "run the tests",
        "recurrence": { "kind": "daily", "at": t, "timezone": "Asia/Seoul" },
    }))
}

/// The owner signs the card of `id` on device `dev-1` (the challenge book's part is assumed:
/// the proof carries the digest of the text this scheduler built).
async fn approve(w: &World, id: &str) -> Result<ScheduleRecord, SchedError> {
    let req = w.s.approval_request(id, "bridge-1", "dev-1").await?;
    assert_eq!(req.binding.kind, ChallengeKind::ScheduleApprove);
    let proof = ScheduleApprovalProof::for_test(
        ChallengeKind::ScheduleApprove,
        id,
        "dev-1",
        GROUP,
        sha256(req.text.as_bytes()),
    );
    w.s.approve(&proof).await
}

// ------------------------------------------------------------------------------- gate

#[tokio::test]
async fn gate_off_everything_is_inert() {
    let w = world_with(seoul_0250(), Box::new(BuildGates), false);
    let r = seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    w.clock.advance_to(seoul_0300() + 10_000);
    let report = w.tick().await;
    assert!(report.inert);
    assert!(w.fire.d().specs.is_empty());
    assert_eq!(w.store.rec("sch-1"), r, "nothing read into a write");
    assert_eq!(w.store.d().advances, 0);
    assert_eq!(w.sink.len(), 0);
    assert_eq!(
        w.s.create_draft(&binding(), &daily_args("03:00")).await,
        Err(SchedError::FeatureDisabled)
    );
    assert_eq!(
        w.s.approval_request("sch-1", "b", "dev-1")
            .await
            .unwrap_err(),
        SchedError::FeatureDisabled
    );
    assert!(!w.s.enabled());
}

#[tokio::test]
async fn draft_needs_both_draft_and_scheduler_features() {
    for off in [Feature::Scheduler, Feature::McpScheduleDraft] {
        let w = world_with(seoul_0250(), Box::new(TestGates { off: vec![off] }), true);
        assert_eq!(
            w.s.create_draft(&binding(), &daily_args("03:00")).await,
            Err(SchedError::FeatureDisabled)
        );
        assert!(w.store.d().schedules.is_empty());
    }
}

// ------------------------------------------------------------------------------- drafts

#[tokio::test]
async fn sec_sched_09_agent_draft_inactive_until_signed() {
    let w = world(seoul_0250());
    let d =
        w.s.create_draft(&binding(), &daily_args("03:00"))
            .await
            .unwrap();
    assert_eq!(w.store.rec(&d.draft_id).state, ScheduleState::Draft);
    // 03:01: the draft does not fire.
    w.clock.advance_to(seoul_0300() + MIN);
    assert!(w.tick().await.fired.is_empty());
    assert!(w.fire.d().specs.is_empty());
    // Signed now: the first run is strictly after now (tomorrow 03:00), never a catch-up.
    let rec = approve(&w, &d.draft_id).await.unwrap();
    assert_eq!(rec.state, ScheduleState::Active);
    assert_eq!(rec.next_due_utc_ms, Some(seoul_0300() + DAY));
    assert_eq!(rec.approved_by.as_deref(), Some("dev-1"));
    assert_eq!(rec.approved_digest, Some(model::stored_digest(&rec)));
    assert!(w.tick().await.fired.is_empty());
    w.clock.advance_to(seoul_0300() + DAY);
    let fired = w.tick().await.fired;
    assert_eq!(
        fired,
        vec![(d.draft_id.clone(), "2025-01-03T03:00@Asia/Seoul".to_owned())]
    );
    assert_eq!(w.sink.of(KIND_CARD_UPDATE)[0]["state"], "approved");
}

/// SEC-SCHED-16 (2026-12-14): a draft waits for its owner's signature without a time limit
/// (it used to expire after 30 minutes): ten days later it is still there and can be signed;
/// the flood limit (3 open drafts per run) still holds; the emergency lock removes every draft
/// (`schedule.card.update{expired}`), after which it is unknown.
#[tokio::test]
async fn sec_sched_16_drafts_wait_for_the_owner_and_the_flood_limit() {
    use bridge_storage::orchestration::DRAFT_NEVER_EXPIRES_MS;
    let w = world(seoul_0250());
    let b = binding();
    let d = w.s.create_draft(&b, &daily_args("03:00")).await.unwrap();
    assert_eq!(d.expires_at_ms, DRAFT_NEVER_EXPIRES_MS);
    let d2 = w.s.create_draft(&b, &daily_args("04:00")).await.unwrap();
    w.s.create_draft(&b, &daily_args("05:00")).await.unwrap();
    assert_eq!(
        w.s.create_draft(&b, &daily_args("06:00")).await,
        Err(SchedError::Limit),
        "at most 3 open drafts per run"
    );
    w.clock.advance(10 * DAY);
    w.tick().await;
    assert_eq!(w.store.d().schedules.len(), 3);
    assert!(w.sink.of(KIND_CARD_UPDATE).is_empty(), "nothing expired");
    assert_eq!(
        w.s.create_draft(&b, &daily_args("06:00")).await,
        Err(SchedError::Limit)
    );
    // Signed ten days later: active.
    approve(&w, &d2.draft_id).await.unwrap();
    assert_eq!(w.store.rec(&d2.draft_id).state, ScheduleState::Active);
    // The emergency lock removes the drafts left.
    w.env.d().locked = true;
    w.tick().await;
    let gone: Vec<Value> = w
        .sink
        .of(KIND_CARD_UPDATE)
        .into_iter()
        .filter(|u| u["state"] == "expired")
        .collect();
    assert_eq!(gone.len(), 2);
    assert_eq!(
        w.store.d().schedules.len(),
        1,
        "the approved schedule stays"
    );
    w.env.d().locked = false;
    assert_eq!(approve(&w, &d.draft_id).await, Err(SchedError::Unknown));
}

/// After a sync the drafts still waiting for a signature are sent again (2026-12-14): each as
/// its card now (same draft, digest and state as the one first sent, `originalText` unknown),
/// with its group, oldest first; an approved or rejected one is not.
#[tokio::test]
async fn pending_draft_cards_are_the_ones_still_waiting() {
    let w = world(seoul_0250());
    let b = binding();
    let d1 = w.s.create_draft(&b, &daily_args("03:00")).await.unwrap();
    w.clock.advance(MIN);
    let d2 = w.s.create_draft(&b, &daily_args("04:00")).await.unwrap();
    w.clock.advance(MIN);
    let d3 = w.s.create_draft(&b, &daily_args("05:00")).await.unwrap();
    let first = w.sink.of(KIND_CARD);
    approve(&w, &d2.draft_id).await.unwrap();
    w.s.reject(&d3.draft_id, "dev-1").await.unwrap();
    w.clock.advance(2 * DAY);
    let again = w.s.pending_cards().await;
    assert_eq!(again.len(), 1);
    let (room, card) = &again[0];
    assert_eq!(room, GROUP);
    assert_eq!(card["draftId"], d1.draft_id.as_str());
    assert_eq!(card["state"], "draft");
    assert_eq!(card["digest"], first[0]["digest"]);
    assert_eq!(card["expiresAt"], first[0]["expiresAt"]);
    assert_eq!(card["originalText"], Value::Null);
    w.env.d().locked = true;
    w.tick().await;
    assert!(w.s.pending_cards().await.is_empty());
}

/// L4 (2026-12-14): a draft whose project positively has no chat room any more is removed at
/// the next tick (drafts no longer expire, so it would hold its place under the limits for
/// ever); not while a stored room did not load (it may be that one). The run can draft again
/// once its room is back.
#[tokio::test]
async fn a_draft_whose_room_is_gone_is_removed() {
    let w = world(seoul_0250());
    let b = binding();
    for at in ["03:00", "04:00", "05:00"] {
        w.s.create_draft(&b, &daily_args(at)).await.unwrap();
    }
    w.tick().await;
    assert_eq!(w.store.d().schedules.len(), 3, "its room is there: kept");
    let room = w.env.d().group.take();
    // A stored room did not load (it may be this one): not known to be gone, kept.
    w.env.d().rooms_unloaded = true;
    w.tick().await;
    assert_eq!(w.store.d().schedules.len(), 3, "not known to be gone: kept");
    w.env.d().rooms_unloaded = false;
    w.tick().await;
    assert!(w.store.d().schedules.is_empty());
    w.env.d().group = room;
    assert!(w.s.create_draft(&b, &daily_args("06:00")).await.is_ok());
}

/// 2026-12-14 review: an emergency lock that cannot be read refuses a new draft but removes
/// none of the drafts waiting for their owner.
#[tokio::test]
async fn an_unreadable_emergency_lock_keeps_the_drafts() {
    let w = world(seoul_0250());
    let b = binding();
    w.s.create_draft(&b, &daily_args("03:00")).await.unwrap();
    w.env.d().lock_unread = true;
    w.tick().await;
    assert_eq!(w.store.d().schedules.len(), 1);
    assert!(w.sink.of(KIND_CARD_UPDATE).is_empty());
    assert_eq!(
        w.s.create_draft(&b, &daily_args("04:00")).await,
        Err(SchedError::EmergencyLocked)
    );
}

#[tokio::test]
async fn sec_sched_12_draft_bound_to_credential() {
    let w = world(seoul_0250());
    let d =
        w.s.create_draft(&binding(), &daily_args("03:00"))
            .await
            .unwrap();
    let rec = w.store.rec(&d.draft_id);
    assert_eq!(rec.agent_profile_id, AGENT);
    assert_eq!(rec.project_name, PROJECT);
    assert_eq!(rec.project_file_id, FILE_ID);
    assert_eq!(rec.profile_digest, DIGEST);
    assert_eq!(
        rec.mode,
        ModeRecord::Rw,
        "every schedule may write (no read-only mode)"
    );
    assert_eq!(rec.origin_group_message_id.as_deref(), Some("msg-1"));
    assert!(
        rec.draft_owner
            .as_deref()
            .is_some_and(|o| o.starts_with("run-"))
    );
    // The arguments can't name an agent or a project at all.
    assert!(
        serde_json::from_value::<ScheduleTaskArgs>(json!({
            "instruction": "x", "project": "other",
            "recurrence": { "kind": "daily", "at": "03:00", "timezone": "Asia/Seoul" },
        }))
        .is_err()
    );
    // `mode` is ignored (no read-only mode since 2026-12-10): a legacy `ro` still parses and
    // the draft is stored as rw all the same.
    let ro = args(json!({
        "instruction": "x", "mode": "ro",
        "recurrence": { "kind": "daily", "at": "03:00", "timezone": "Asia/Seoul" },
    }));
    let d2 = w.s.create_draft(&binding(), &ro).await.unwrap();
    assert_eq!(w.store.rec(&d2.draft_id).mode, ModeRecord::Rw);
    // An agent with MCP off takes no task, so it drafts none.
    w.env
        .d()
        .agents
        .values_mut()
        .for_each(|a| a.accepts_delegation = false);
    assert_eq!(
        w.s.create_draft(&binding(), &daily_args("04:00")).await,
        Err(SchedError::Denied)
    );
    // Not a participant.
    w.env.d().agents.clear();
    assert_eq!(
        w.s.create_draft(&binding(), &daily_args("03:00")).await,
        Err(SchedError::AgentUnknown)
    );
}

#[tokio::test]
async fn sec_sched_17_ambiguous_values_not_guessed() {
    let w = world(seoul_0250());
    let b = binding();
    let try_ = |v: Value| {
        let s = w.s.clone();
        let b = b.clone();
        async move { s.create_draft(&b, &args(v)).await }
    };
    // No time zone for a wall-clock time.
    assert_eq!(
        try_(json!({"instruction":"x","recurrence":{"kind":"daily","at":"03:00"}})).await,
        Err(SchedError::NeedsConfirmation)
    );
    // Not an exact IANA name.
    assert_eq!(
        try_(json!({"instruction":"x","recurrence":{"kind":"daily","at":"03:00","timezone":"asia/seoul"}})).await,
        Err(SchedError::Invalid)
    );
    // A one-off time in the past, and a date that does not exist.
    assert_eq!(
        try_(json!({"instruction":"x","recurrence":{"kind":"once","date":"2025-01-01","at":"03:00","timezone":"Asia/Seoul"}})).await,
        Err(SchedError::Invalid)
    );
    assert_eq!(
        try_(json!({"instruction":"x","recurrence":{"kind":"once","date":"2025-02-30","at":"03:00","timezone":"Asia/Seoul"}})).await,
        Err(SchedError::Invalid)
    );
    // Instruction limits.
    let long = "a".repeat(model::MAX_DRAFT_INSTRUCTION_BYTES + 1);
    assert_eq!(
        try_(json!({"instruction": long,"recurrence":{"kind":"daily","at":"03:00","timezone":"Asia/Seoul"}})).await,
        Err(SchedError::TooLarge)
    );
    assert_eq!(
        try_(json!({"instruction":"   ","recurrence":{"kind":"daily","at":"03:00","timezone":"Asia/Seoul"}})).await,
        Err(SchedError::Invalid)
    );
    assert!(w.store.d().schedules.is_empty());
    // An interval needs no zone (UTC).
    let d = try_(json!({"instruction":"x","recurrence":{"kind":"interval","everyMinutes":30}}))
        .await
        .unwrap();
    assert_eq!(w.store.rec(&d.draft_id).tz, "UTC");
}

#[tokio::test]
async fn sec_sched_14_card_content_equals_signed_digest() {
    let w = world(seoul_0250());
    let d =
        w.s.create_draft(&binding(), &daily_args("03:00"))
            .await
            .unwrap();
    let rec = w.store.rec(&d.draft_id);
    let card = &w.sink.of(KIND_CARD)[0];
    let digest = model::stored_digest(&rec);
    assert_eq!(card["digest"], model::hex(&digest));
    assert_eq!(card["draftId"], d.draft_id.as_str());
    assert_eq!(card["agentId"], AGENT);
    assert_eq!(card["handle"], AGENT);
    assert_eq!(card["project"], PROJECT);
    assert_eq!(card["tz"], "Asia/Seoul");
    assert_eq!(card["instruction"], "run the tests");
    assert_eq!(card["originalText"], ORIGINAL);
    assert_eq!(card["state"], "draft");
    assert_eq!(card["mode"], "rw");
    assert_eq!(card["ruleText"], "매일 03:00 (Asia/Seoul)");
    assert_eq!(card["nextRuns"].as_array().unwrap().len(), 3);
    assert_eq!(card["nextRuns"][0], "2025-01-02(목) 03:00 Asia/Seoul");
    assert_eq!(card["defaults"]["overlap"], "skip");
    assert_eq!(card["defaults"]["missed"], "skip");
    assert_eq!(card["defaults"]["retry"]["max"], 3);
    // No time limit by default (2026-12-14): `u32::MAX` seconds, the tasks' unlimited value.
    assert_eq!(card["defaults"]["maxRuntimeSec"], u32::MAX);
    assert_eq!(
        u64::from(model::DEFAULT_MAX_RUNTIME_SEC) * 1000,
        bridge_rooms::tasks::UNLIMITED_MS
    );
    assert_eq!(
        card["expiresAt"],
        format_rfc3339_ms(253_402_300_799_000),
        "no time limit (2026-12-14)"
    );
    assert_eq!(card["note"], model::ONLY_WHILE_ON);
    // The signed text binds the same digest (and so every policy) and the exact instruction.
    let req =
        w.s.approval_request(&d.draft_id, "b", "dev-1")
            .await
            .unwrap();
    assert!(req.text.contains(&format!("def={}", model::hex(&digest))));
    assert!(req.text.contains("\"instruction\":\"run the tests\""));
    assert_eq!(req.binding.cwd, format!("project:{PROJECT}"));
    // A changed policy is a different digest.
    let mut other = rec.clone();
    other.overlap = Overlap::Queue;
    assert_ne!(model::stored_digest(&other), digest);
}

#[tokio::test]
async fn sec_sched_14_long_instruction_text_exact_on_card() {
    let w = world(seoul_0250());
    let instruction = "가".repeat(1200); // 3600 bytes: on the card in full, signed as hash + prefix
    let a = args(json!({
        "instruction": instruction,
        "recurrence": { "kind": "daily", "at": "03:00", "timezone": "Asia/Seoul" },
    }));
    let d = w.s.create_draft(&binding(), &a).await.unwrap();
    assert_eq!(w.sink.of(KIND_CARD)[0]["instruction"], instruction.as_str());
    let req =
        w.s.approval_request(&d.draft_id, "b", "dev-1")
            .await
            .unwrap();
    assert!(
        req.text
            .contains(&model::hex(&sha256(instruction.as_bytes())))
    );
}

// ------------------------------------------------------------------------------- approval

#[tokio::test]
async fn sec_sched_13_unsigned_expired_or_other_does_not_activate() {
    let w = world(seoul_0250());
    let d =
        w.s.create_draft(&binding(), &daily_args("03:00"))
            .await
            .unwrap();
    let id = d.draft_id.as_str();
    let req = w.s.approval_request(id, "b", "dev-1").await.unwrap();
    let good = sha256(req.text.as_bytes());
    let p = |kind, dev: &str, room: &str, digest| {
        ScheduleApprovalProof::for_test(kind, id, dev, room, digest)
    };
    let cases = [
        (
            p(ChallengeKind::DelegationApprove, "dev-1", GROUP, good),
            SchedError::Unsigned,
        ),
        (
            p(
                ChallengeKind::ScheduleApprove,
                "@system:schedule",
                GROUP,
                good,
            ),
            SchedError::Unsigned,
        ),
        (
            p(ChallengeKind::ScheduleApprove, "", GROUP, good),
            SchedError::Unsigned,
        ),
        (
            p(ChallengeKind::ScheduleApprove, "dev-1", "grp-other", good),
            SchedError::ApprovalStale,
        ),
        (
            p(ChallengeKind::ScheduleApprove, "dev-1", GROUP, [0; 32]),
            SchedError::ApprovalStale,
        ),
    ];
    for (proof, want) in cases {
        assert_eq!(w.s.approve(&proof).await, Err(want));
        assert_eq!(w.store.rec(id).state, ScheduleState::Draft);
    }
    // The profile changed after the card was shown: stale, not activated.
    w.env.d().agents.get_mut(AGENT).unwrap().profile_digest = [9; 32];
    assert_eq!(
        w.s.approve(&p(ChallengeKind::ScheduleApprove, "dev-1", GROUP, good))
            .await,
        Err(SchedError::ApprovalStale)
    );
    w.env.d().agents.get_mut(AGENT).unwrap().profile_digest = DIGEST;
    // No expiry since 2026-12-14: still an unsigned draft later, and nothing fires.
    w.clock.advance(30 * MIN);
    w.tick().await;
    assert_eq!(w.store.rec(id).state, ScheduleState::Draft);
    w.clock.advance_to(seoul_0300() + DAY);
    w.tick().await;
    assert!(w.fire.d().specs.is_empty());
}

#[tokio::test]
async fn sec_sched_15_nothing_but_a_signed_proof_activates() {
    // The scheduler takes no text from anyone: a draft stays a draft however long it waits,
    // whatever the group says. Only `approve(proof)` changes it.
    let w = world(seoul_0250());
    let d =
        w.s.create_draft(&binding(), &daily_args("02:55"))
            .await
            .unwrap();
    let fired = w.run_until(seoul_0250() + 20 * MIN, 30_000).await;
    assert!(fired.is_empty());
    assert_eq!(w.store.rec(&d.draft_id).state, ScheduleState::Draft);
}

// ------------------------------------------------------------------------------- DST

#[tokio::test]
async fn sec_sched_02_dst_gap_fires_once() {
    // New York 2025-03-09: 02:00 EST -> 03:00 EDT. Daily 02:30 runs at 03:30 EDT (07:30Z).
    let w = world(utc(2025, 3, 9, 5, 0));
    let r = seed_daily(&w, "sch-ny", "02:30", "America/New_York");
    assert_eq!(r.next_due_utc_ms, Some(utc(2025, 3, 9, 7, 30)));
    let fired = w.run_until(utc(2025, 3, 9, 12, 0), 60_000).await;
    assert_eq!(fired, vec!["2025-03-09T02:30@America/New_York".to_owned()]);
    let fired = w.run_until(utc(2025, 3, 10, 12, 0), 60_000).await;
    assert_eq!(fired, vec!["2025-03-10T02:30@America/New_York".to_owned()]);
    assert_eq!(w.store.rec("sch-ny").fired_count, 2);
}

#[tokio::test]
async fn sec_sched_02_dst_fold_fires_once() {
    // New York 2025-11-02: 02:00 EDT -> 01:00 EST. 01:30 happens at 05:30Z and 06:30Z; once.
    let w = world(utc(2025, 11, 2, 4, 0));
    seed_daily(&w, "sch-ny", "01:30", "America/New_York");
    let fired = w.run_until(utc(2025, 11, 2, 9, 0), 60_000).await;
    assert_eq!(fired, vec!["2025-11-02T01:30@America/New_York".to_owned()]);
    assert_eq!(
        w.store.rec("sch-ny").next_due_utc_ms,
        Some(utc(2025, 11, 3, 6, 30)),
        "the next one is the following day, 01:30 EST"
    );
}

// ------------------------------------------------------------------------------- fence

#[tokio::test]
async fn fire_spec_is_the_approved_record() {
    let w = world(seoul_0250());
    let r = seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    w.clock.advance_to(seoul_0300());
    w.tick().await;
    let spec = w.fire.d().specs[0].clone();
    assert_eq!(spec.origin, Origin::Schedule);
    assert_eq!(
        spec.caller,
        Caller::Scheduler {
            schedule_id: "sch-1".into(),
            occurrence_key: "2025-01-02T03:00@Asia/Seoul".into(),
        }
    );
    assert_eq!(spec.idempotency_key, "2025-01-02T03:00@Asia/Seoul");
    assert_eq!(spec.target, AGENT);
    assert_eq!(spec.project, PROJECT);
    assert_eq!(spec.instruction, r.instruction);
    assert_eq!(spec.max_runtime_ms, Some(1_800_000));
    assert!(!spec.handoff);
    // Fence order: cursor moved, occurrence claimed, then the submit.
    let rec = w.store.rec("sch-1");
    assert_eq!(
        rec.cursor_last_occurrence_key.as_deref(),
        Some("2025-01-02T03:00@Asia/Seoul")
    );
    assert_eq!(rec.next_due_utc_ms, Some(seoul_0300() + DAY));
    assert!(
        w.store
            .d()
            .occurrences
            .contains(&("sch-1".into(), "2025-01-02T03:00@Asia/Seoul".into()))
    );
    assert_eq!(w.notes_with("fired")[0]["taskId"], "tsk-1");
}

#[tokio::test]
async fn sec_sched_01_restart_and_history_rollback_no_refire() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    w.clock.advance_to(seoul_0300());
    assert_eq!(w.tick().await.fired.len(), 1);
    let before_fire = {
        let mut r = w.store.rec("sch-1");
        r.cursor_last_occurrence_key = None;
        r.cursor_fired_at_ms = None;
        r.fired_count = 0;
        r.next_due_utc_ms = Some(seoul_0300());
        r
    };
    // Restart with `history.db` put back to an older copy (no occurrence rows).
    w.store.d().occurrences.clear();
    let w2 = w.restart();
    w2.clock.advance(30_000);
    assert!(w2.tick().await.fired.is_empty());
    // The rolled-back history made the cursor key look unclaimed: shown, never fired.
    let nc = w2.notes_with("needs_confirmation");
    assert_eq!(nc.len(), 1);
    assert_eq!(nc[0]["reason"], "fence_interrupted");
    // A reader with an old view of the store: the cursor CAS refuses.
    w.store.d().stale_view = Some([("sch-1".to_owned(), before_fire)].into_iter().collect());
    let w3 = w.restart();
    w3.clock.advance(30_000);
    assert!(w3.tick().await.fired.is_empty());
    assert_eq!(w.fire.d().specs.len(), 1);
}

#[tokio::test]
async fn sec_sched_01_crash_between_fence_steps() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    // Step 2 fails after step 1 moved the cursor (what a crash in between leaves).
    w.store.d().fail_claim = Some(PortError::Unknown);
    w.clock.advance_to(seoul_0300());
    assert!(w.tick().await.fired.is_empty());
    assert_eq!(
        w.store.rec("sch-1").cursor_last_occurrence_key.as_deref(),
        Some("2025-01-02T03:00@Asia/Seoul")
    );
    assert_eq!(
        w.notes_with("needs_confirmation")[0]["reason"],
        "history_unavailable"
    );
    // After a restart the key is claimed without a task and shown; it never fires.
    let w2 = w.restart();
    w2.clock.advance(30_000);
    assert!(w2.tick().await.fired.is_empty());
    assert_eq!(
        w2.notes_with("needs_confirmation").last().unwrap()["reason"],
        "fence_interrupted"
    );
    assert!(w.fire.d().specs.is_empty());
    // The next occurrence fires normally.
    w2.clock.advance_to(seoul_0300() + DAY);
    assert_eq!(w2.tick().await.fired.len(), 1);
}

#[tokio::test]
async fn key_after_guards_the_cursor_order() {
    let d = Recurrence::Daily {
        local_time: LocalTime::parse("03:00").unwrap(),
        tz: "Asia/Seoul".into(),
    };
    assert!(model::key_after(None, "2025-01-02T03:00@Asia/Seoul", &d));
    assert!(model::key_after(
        Some("2025-01-02T03:00@Asia/Seoul"),
        "2025-01-03T03:00@Asia/Seoul",
        &d
    ));
    assert!(!model::key_after(
        Some("2025-01-02T03:00@Asia/Seoul"),
        "2025-01-02T03:00@Asia/Seoul",
        &d
    ));
    assert!(!model::key_after(
        Some("2025-01-02T03:00@Asia/Seoul"),
        "2025-01-01T03:00@Asia/Seoul",
        &d
    ));
    assert!(!model::key_after(
        Some("2025-01-02T03:00@Asia/Seoul"),
        "2025-01-03T03:00@Europe/Berlin",
        &d
    ));
    let i = Recurrence::Interval {
        every_sec: 900,
        anchor_utc_ms: 0,
    };
    assert!(
        model::key_after(Some("9"), "10", &i),
        "numeric, not text order"
    );
    assert!(!model::key_after(Some("10"), "9", &i));
    assert!(!model::key_after(
        Some("once"),
        "once",
        &Recurrence::Once { at_utc_ms: 1 }
    ));
    assert_eq!(
        model::local_to_utc("2025-01-02T03:00", "Asia/Seoul"),
        Ok(seoul_0300())
    );
    // New York gap: 02:30 runs at 03:30 EDT.
    assert_eq!(
        model::local_to_utc("2025-03-09T02:30", "America/New_York"),
        Ok(utc(2025, 3, 9, 7, 30))
    );
    assert!(model::local_to_utc("2025-02-30T03:00", "Asia/Seoul").is_err());
}

// ------------------------------------------------------------------------------- missed

#[tokio::test]
async fn sec_sched_03_missed_skip_default() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    // The Bridge was off until Jan 5 10:00 KST.
    w.clock.advance_to(utc(2025, 1, 5, 1, 0));
    assert!(w.tick().await.fired.is_empty());
    let missed = w.notes_with("missed");
    assert_eq!(missed.len(), 1);
    assert_eq!(missed[0]["count"], 4);
    assert_eq!(missed[0]["occurrenceKey"], "2025-01-05T03:00@Asia/Seoul");
    let next = utc(2025, 1, 5, 18, 0);
    assert_eq!(w.store.rec("sch-1").next_due_utc_ms, Some(next));
    assert_eq!(
        w.store.rec("sch-1").fired_count,
        0,
        "skipped runs are not fires"
    );
    w.clock.advance_to(next);
    assert_eq!(w.tick().await.fired[0].1, "2025-01-06T03:00@Asia/Seoul");
}

#[tokio::test]
async fn sec_sched_03_once_on_return_latest_only() {
    let w = world(seoul_0250());
    let mut r = base("sch-1", daily("03:00"), "Asia/Seoul", seoul_0250());
    r.missed = Missed::OnceOnReturn;
    seed(&w, r);
    w.clock.advance_to(utc(2025, 1, 5, 1, 0));
    let fired = w.tick().await.fired;
    assert_eq!(
        fired,
        vec![("sch-1".to_owned(), "2025-01-05T03:00@Asia/Seoul".to_owned())]
    );
    assert_eq!(w.notes_with("missed")[0]["count"], 3);
    assert_eq!(
        w.store.rec("sch-1").next_due_utc_ms,
        Some(utc(2025, 1, 5, 18, 0))
    );
    w.clock.advance(MIN);
    assert!(w.tick().await.fired.is_empty());
}

#[tokio::test]
async fn sec_sched_03_clock_drift_recompute() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    w.clock.advance(MIN);
    w.tick().await;
    // The wall clock jumps 3 hours ahead (monotonic time does not): no fire in that tick, the
    // passed 03:00 is skipped, the jump is published.
    w.clock.jump_wall(3 * HOUR);
    let r = w.tick().await;
    assert!(r.clock_jump);
    assert!(r.fired.is_empty());
    assert_eq!(w.sink.of(KIND_CLOCK).len(), 1);
    assert_eq!(w.notes_with("missed")[0]["reason"], "clock_jump");
    assert_eq!(
        w.store.rec("sch-1").next_due_utc_ms,
        Some(seoul_0300() + DAY)
    );
    w.clock.advance(MIN);
    let r = w.tick().await;
    assert!(!r.clock_jump && r.fired.is_empty());
    w.clock.advance_to(seoul_0300() + DAY);
    assert_eq!(w.tick().await.fired.len(), 1);
}

#[tokio::test]
async fn clock_going_back_never_fires_twice() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    w.clock.advance_to(seoul_0300());
    assert_eq!(w.tick().await.fired.len(), 1);
    w.clock.jump_wall(-HOUR);
    assert!(w.tick().await.clock_jump);
    w.clock.advance_to(seoul_0300() + 30_000);
    assert!(w.tick().await.fired.is_empty());
    assert_eq!(w.fire.d().specs.len(), 1);
}

// ------------------------------------------------------------------------------- overlap

#[tokio::test]
async fn sec_sched_04_overlap_skip() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    w.fire.d().occupancy.insert(
        "sch-1".into(),
        Occupancy {
            running: true,
            queued: 0,
        },
    );
    w.clock.advance_to(seoul_0300());
    assert!(w.tick().await.fired.is_empty());
    assert_eq!(w.notes_with("skipped")[0]["reason"], "overlap");
    assert_eq!(
        w.store.rec("sch-1").next_due_utc_ms,
        Some(seoul_0300() + DAY)
    );
    assert!(w.store.rec("sch-1").cursor_last_occurrence_key.is_none());
    // A queued run also counts as busy.
    w.fire.d().occupancy.insert(
        "sch-1".into(),
        Occupancy {
            running: false,
            queued: 1,
        },
    );
    w.clock.advance_to(seoul_0300() + DAY);
    assert!(w.tick().await.fired.is_empty());
}

#[tokio::test]
async fn sec_sched_04_overlap_queue_max_one() {
    let w = world(seoul_0250());
    let mut r = base("sch-1", daily("03:00"), "Asia/Seoul", seoul_0250());
    r.overlap = Overlap::Queue;
    seed(&w, r);
    w.fire.d().occupancy.insert(
        "sch-1".into(),
        Occupancy {
            running: true,
            queued: 0,
        },
    );
    w.clock.advance_to(seoul_0300());
    assert_eq!(w.tick().await.fired.len(), 1, "one may wait");
    w.fire.d().occupancy.insert(
        "sch-1".into(),
        Occupancy {
            running: true,
            queued: 1,
        },
    );
    w.clock.advance_to(seoul_0300() + DAY);
    assert!(w.tick().await.fired.is_empty());
    assert_eq!(w.notes_with("skipped")[0]["reason"], "queue_full");
}

// ------------------------------------------------------------------------------- retries

#[tokio::test]
async fn sec_sched_05_retry_only_unwritten_with_backoff() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    let k = "2025-01-02T03:00@Asia/Seoul";
    w.fire.d().answers.push_back(Err(OrchError::Unavailable));
    w.clock.advance_to(seoul_0300());
    assert!(w.tick().await.fired.is_empty());
    assert_eq!(w.notes_with("retry").len(), 1);
    w.clock.advance(59_000);
    assert!(w.tick().await.fired.is_empty());
    w.clock.advance(1_000);
    assert_eq!(w.tick().await.fired[0].1, format!("{k}/r1"));
    // Failed before its input was written (lane busy): retried after 5 minutes.
    w.fire.finish(
        "sch-1",
        &format!("{k}/r1"),
        TaskState::Failed,
        Some("lane_busy"),
    );
    assert!(w.tick().await.fired.is_empty());
    w.clock.advance(300_000);
    assert_eq!(w.tick().await.fired[0].1, format!("{k}/r2"));
    // Failed after the write (or unknown): never retried.
    w.fire.finish(
        "sch-1",
        &format!("{k}/r2"),
        TaskState::Failed,
        Some("lane_exited"),
    );
    w.tick().await;
    w.clock.advance(HOUR);
    assert!(w.tick().await.fired.is_empty());
    assert_eq!(
        w.fire.keys(),
        vec![k.to_owned(), format!("{k}/r1"), format!("{k}/r2")]
    );
    let done = w.notes_with("done");
    assert_eq!(done.last().unwrap()["reason"], "failed:lane_exited");
}

#[tokio::test]
async fn sec_sched_05_written_or_refused_never_retried() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    w.fire
        .d()
        .answers
        .push_back(Err(OrchError::Denied("project")));
    w.clock.advance_to(seoul_0300());
    w.tick().await;
    assert_eq!(w.notes_with("failed")[0]["reason"], "delegation.denied");
    w.clock.advance(HOUR);
    w.tick().await;
    assert_eq!(w.fire.d().specs.len(), 1);
    // Next day: the run timed out (input written): done, no retry.
    w.clock.advance_to(seoul_0300() + DAY);
    w.tick().await;
    w.fire.finish(
        "sch-1",
        "2025-01-03T03:00@Asia/Seoul",
        TaskState::TimedOut,
        Some("max_runtime"),
    );
    w.tick().await;
    w.clock.advance(HOUR);
    w.tick().await;
    assert_eq!(w.fire.d().specs.len(), 2);
}

/// Retry counts and waiting retries are kept in the store: a restart neither resets the count
/// (the next backoff is the second one) nor loses a waiting retry; the record goes when the
/// occurrence is done.
#[tokio::test]
async fn retry_state_survives_a_restart() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    let k = "2025-01-02T03:00@Asia/Seoul";
    w.fire.d().answers.push_back(Err(OrchError::Unavailable));
    w.clock.advance_to(seoul_0300());
    assert!(w.tick().await.fired.is_empty());
    let saved = w.store.rec("sch-1").retries;
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].occurrence_key, k);
    // The attempt that failed (0: the first) and when the next one is due.
    assert_eq!(saved[0].attempt, 0);
    assert_eq!(saved[0].retry_at_ms, Some(seoul_0300() + 60_000));
    // A restart while the retry waits: it still fires, once, as `/r1`.
    let w = w.restart();
    w.clock.advance(60_000);
    assert_eq!(
        w.tick().await.fired,
        vec![("sch-1".to_owned(), format!("{k}/r1"))]
    );
    let running = w.store.rec("sch-1").retries[0].clone();
    assert_eq!((running.attempt, running.retry_at_ms), (1, None));
    assert_eq!(running.task_id.as_deref(), Some("tsk-1"));
    // Another restart while it runs; it fails before its input was written: the second
    // backoff (5 minutes), not the first again.
    let w = w.restart();
    w.fire.finish(
        "sch-1",
        &format!("{k}/r1"),
        TaskState::Failed,
        Some("lane_busy"),
    );
    assert!(w.tick().await.fired.is_empty());
    let waiting = w.store.rec("sch-1").retries[0].clone();
    assert_eq!(waiting.attempt, 1);
    assert_eq!(waiting.retry_at_ms, Some(w.clock.wall() + 300_000));
    w.clock.advance(60_000);
    assert!(w.tick().await.fired.is_empty());
    w.clock.advance(240_000);
    assert_eq!(
        w.tick().await.fired,
        vec![("sch-1".to_owned(), format!("{k}/r2"))]
    );
    w.fire
        .finish("sch-1", &format!("{k}/r2"), TaskState::Succeeded, None);
    w.tick().await;
    assert!(w.store.rec("sch-1").retries.is_empty(), "done: forgotten");
    let w = w.restart();
    w.clock.advance(HOUR);
    assert!(w.tick().await.fired.is_empty());
    assert_eq!(w.fire.d().specs.len(), 3);
}

/// A store that can't save the retry state: memory still retries (until a restart).
#[tokio::test]
async fn retry_state_write_failure_keeps_memory_in_charge() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    let k = "2025-01-02T03:00@Asia/Seoul";
    w.store.d().fail_retry_writes = true;
    w.fire.d().answers.push_back(Err(OrchError::Unavailable));
    w.clock.advance_to(seoul_0300());
    assert!(w.tick().await.fired.is_empty());
    assert!(w.store.d().retry_writes > 0);
    assert!(w.store.rec("sch-1").retries.is_empty());
    w.clock.advance(60_000);
    assert_eq!(
        w.tick().await.fired,
        vec![("sch-1".to_owned(), format!("{k}/r1"))]
    );
}

// ------------------------------------------------------------------------------- re-approval

#[tokio::test]
async fn sec_sched_08_digest_change_pauses_and_reapproval() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    w.env.d().agents.get_mut(AGENT).unwrap().profile_digest = [8; 32];
    w.clock.advance_to(seoul_0300());
    assert!(w.tick().await.fired.is_empty());
    assert_eq!(w.store.rec("sch-1").state, ScheduleState::NeedsReapproval);
    // Signed again over the live digest: active, first run after now.
    let rec = approve(&w, "sch-1").await.unwrap();
    assert_eq!(rec.state, ScheduleState::Active);
    assert_eq!(rec.profile_digest, [8; 32]);
    assert_eq!(rec.next_due_utc_ms, Some(seoul_0300() + DAY));
    assert!(w.fire.d().specs.is_empty());
}

#[tokio::test]
async fn sec_sched_08_file_id_change_pauses() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    w.env.d().projects.get_mut(PROJECT).unwrap().file_id = "fid-2".into();
    w.tick().await;
    assert_eq!(w.store.rec("sch-1").state, ScheduleState::NeedsReapproval);
}

#[tokio::test]
async fn sec_sched_08_resume_same_digest_no_signature() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    w.s.pause("sch-1", "dev-1").await.unwrap();
    // Paused across its time: nothing fires, nothing is caught up on resume.
    w.clock.advance_to(seoul_0300() + 10 * MIN);
    assert!(w.tick().await.fired.is_empty());
    let r = w.s.resume("sch-1", "dev-1").await.unwrap();
    assert_eq!(r.state, ScheduleState::Active);
    assert_eq!(r.next_due_utc_ms, Some(seoul_0300() + DAY));
    // With a changed profile, resume asks for a new approval instead.
    w.s.pause("sch-1", "dev-1").await.unwrap();
    w.env.d().agents.get_mut(AGENT).unwrap().profile_digest = [8; 32];
    assert_eq!(
        w.s.resume("sch-1", "dev-1").await,
        Err(SchedError::NeedsReapproval)
    );
    assert_eq!(w.store.rec("sch-1").state, ScheduleState::NeedsReapproval);
}

#[tokio::test]
async fn tzdb_change_requires_reapproval_and_replaces_the_record() {
    let w = world(seoul_0250());
    let mut r = base("sch-1", daily("03:00"), "Asia/Seoul", seoul_0250());
    r.tzdb_version = "0000000000000000".into();
    seed(&w, r);
    w.tick().await;
    let old = w.store.rec("sch-1");
    assert_eq!(old.state, ScheduleState::NeedsReapproval);
    let new = approve(&w, "sch-1").await.unwrap();
    assert_eq!(new.id, replacement_id(&old));
    assert_eq!(new.tzdb_version, model::tzdb_marker());
    assert_eq!(new.state, ScheduleState::Active);
    assert_eq!(w.store.rec("sch-1").state, ScheduleState::Ended);
    w.clock.advance_to(seoul_0300());
    let fired = w.tick().await.fired;
    assert_eq!(
        fired,
        vec![(new.id.clone(), "2025-01-02T03:00@Asia/Seoul".to_owned())]
    );
}

// ------------------------------------------------------------------------------- end, monitor

#[tokio::test]
async fn once_and_end_count_end_the_schedule() {
    let w = world(seoul_0250());
    seed(
        &w,
        base(
            "sch-once",
            ScheduleIntent::Once {
                local_date_time: "2025-01-02T03:00".into(),
            },
            "Asia/Seoul",
            seoul_0250(),
        ),
    );
    let mut r = base("sch-2", daily("03:00"), "Asia/Seoul", seoul_0250());
    r.end_count = Some(2);
    seed(&w, r);
    let fired = w.run_until(seoul_0300() + 3 * DAY, 60_000).await;
    assert_eq!(
        fired,
        // Store order (`sch-2` before `sch-once`) within one tick.
        vec![
            "2025-01-02T03:00@Asia/Seoul".to_owned(),
            "once".to_owned(),
            "2025-01-03T03:00@Asia/Seoul".to_owned(),
        ]
    );
    assert_eq!(w.store.rec("sch-once").state, ScheduleState::Ended);
    assert_eq!(w.store.rec("sch-2").state, ScheduleState::Ended);
}

fn monitor_rec(now: i64) -> ScheduleRecord {
    let mut r = base(
        "sch-m",
        ScheduleIntent::Interval { every_sec: 900 },
        "UTC",
        now,
    );
    r.monitor = Some(MonitorRecord {
        min_interval_sec: 300,
        max_duration_sec: 604_800,
        max_count: 2,
        condition_kind: ConditionKind::ConditionMet,
        condition_value: None,
    });
    r
}

#[tokio::test]
async fn sec_sched_10_monitor_limits() {
    // `scheduler_monitor` off: a monitor schedule never fires.
    let w = world_with(
        seoul_0250(),
        Box::new(TestGates {
            off: vec![Feature::SchedulerMonitor],
        }),
        true,
    );
    seed(&w, monitor_rec(seoul_0250()));
    assert!(
        w.run_until(seoul_0250() + 2 * HOUR, 60_000)
            .await
            .is_empty()
    );
    // On: at most `maxCount` fires, then ended.
    let w = world(seoul_0250());
    seed(&w, monitor_rec(seoul_0250()));
    let fired = w.run_until(seoul_0250() + 2 * HOUR, 60_000).await;
    assert_eq!(fired, vec!["1".to_owned(), "2".to_owned()]);
    assert_eq!(w.store.rec("sch-m").state, ScheduleState::Ended);
}

/// `conditionMet`: the run's own report (the orchestrator's mark, taken once) ends the monitor;
/// without it the monitor goes on. `textEquals` is never ended by a run's report.
#[tokio::test]
async fn monitor_condition_met_ends_the_schedule() {
    for (kind, met, expect_end) in [
        (ConditionKind::ConditionMet, true, true),
        (ConditionKind::ConditionMet, false, false),
        (ConditionKind::TextEquals, true, false),
    ] {
        let w = world(seoul_0250());
        let mut r = monitor_rec(seoul_0250());
        r.monitor.as_mut().unwrap().max_count = 3;
        r.monitor.as_mut().unwrap().condition_kind = kind;
        if kind == ConditionKind::TextEquals {
            r.monitor.as_mut().unwrap().condition_value = Some("ok".into());
        }
        seed(&w, r);
        let fired = w.run_until(seoul_0250() + 20 * MIN, 60_000).await;
        assert_eq!(fired, vec!["1".to_owned()], "{kind:?}");
        let id = w.fire.d().tasks[&("sch-m".to_owned(), "1".to_owned())]
            .task_id
            .clone();
        if met {
            w.fire.d().conditions.insert(id.clone());
        }
        w.fire.finish("sch-m", "1", TaskState::Succeeded, None);
        let fired = w.run_until(seoul_0250() + 2 * HOUR, 60_000).await;
        // Asked once (taken) either way.
        assert!(!w.fire.d().conditions.contains(&id));
        if expect_end {
            assert!(fired.is_empty(), "{kind:?}: {fired:?}");
            assert_eq!(w.store.rec("sch-m").state, ScheduleState::Ended);
            let ended = w.sink.of(super::KIND_STATE);
            assert!(
                ended.iter().any(|e| e["reason"] == "condition_met"),
                "{ended:?}"
            );
        } else {
            assert!(!fired.is_empty(), "{kind:?}");
        }
    }
}

// ------------------------------------------------------------------------------- lock, lifecycle

#[tokio::test]
async fn emergency_lock_fires_nothing_and_moves_nothing() {
    let w = world(seoul_0250());
    let r = seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    w.env.d().locked = true;
    w.clock.advance_to(seoul_0300());
    assert!(w.tick().await.fired.is_empty());
    assert_eq!(w.store.rec("sch-1"), r);
    assert_eq!(
        w.s.create_draft(&binding(), &daily_args("04:00")).await,
        Err(SchedError::EmergencyLocked)
    );
}

#[tokio::test]
async fn reject_delete_and_list() {
    let w = world(seoul_0250());
    let d =
        w.s.create_draft(&binding(), &daily_args("03:00"))
            .await
            .unwrap();
    w.s.reject(&d.draft_id, "dev-1").await.unwrap();
    assert!(w.store.d().schedules.is_empty());
    assert_eq!(w.sink.of(KIND_CARD_UPDATE)[0]["state"], "rejected");
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    let list = w.s.list(GROUP).await.unwrap();
    assert_eq!(list["schedules"][0]["scheduleId"], "sch-1");
    assert_eq!(list["schedules"][0]["state"], "active");
    assert_eq!(
        list["schedules"][0]["nextRuns"].as_array().unwrap().len(),
        3
    );
    assert_eq!(
        w.s.reject("sch-1", "dev-1").await,
        Err(SchedError::Conflict)
    );
    w.s.delete("sch-1", "dev-1").await.unwrap();
    assert!(w.store.d().schedules.is_empty());
    w.clock.advance_to(seoul_0300());
    assert!(w.tick().await.fired.is_empty());
}

// ------------------------------------------------------------------------------- daemon wiring

/// The MCP backend the daemon wires (`SchedSlotBackend`): `feature.disabled` and nothing made
/// while no scheduler is in the slot; once one is set, `schedule_task` makes its draft.
#[tokio::test]
async fn slot_backend_is_disabled_until_a_scheduler_is_set() {
    use crate::mcp::backend::ScheduleBackend;
    let slot: super::SchedSlot = Arc::default();
    let backend = super::SchedSlotBackend(slot.clone());
    let b = binding();
    let a = daily_args("03:00");
    assert_eq!(
        backend.create_draft(&b, &a).await.unwrap_err(),
        SchedError::FeatureDisabled.code()
    );
    let w = world(seoul_0250());
    assert!(w.store.d().schedules.is_empty());
    assert!(slot.set(w.s.clone()).is_ok());
    let ack = backend.create_draft(&b, &a).await.unwrap();
    assert_eq!(w.store.rec(&ack.draft_id).state, ScheduleState::Draft);
    assert_eq!(
        ack.expires_at_ms,
        u64::try_from(bridge_storage::orchestration::DRAFT_NEVER_EXPIRES_MS).unwrap()
    );
    // The build's gates with the owner's switches off: the same scheduler type answers
    // `feature.disabled`.
    let off = world_with(seoul_0250(), Box::new(BuildGates), false);
    let slot_off: super::SchedSlot = Arc::default();
    assert!(slot_off.set(off.s.clone()).is_ok());
    assert_eq!(
        super::SchedSlotBackend(slot_off)
            .create_draft(&b, &a)
            .await
            .unwrap_err(),
        "feature.disabled"
    );
    assert!(off.store.d().schedules.is_empty());
}

/// The Bridge's shutdown (`Scheduler::stop`): a tick after it reads, writes and fires nothing,
/// and the loop ends.
#[tokio::test]
async fn stop_makes_every_tick_inert_and_ends_the_loop() {
    let w = world(seoul_0250());
    let r = seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    w.s.stop();
    assert!(w.s.is_stopped());
    w.clock.advance_to(seoul_0300() + 10_000);
    let report = w.tick().await;
    assert!(report.inert);
    assert!(w.fire.d().specs.is_empty());
    assert_eq!(w.store.rec("sch-1"), r);
    assert_eq!(w.sink.len(), 0);
    let h = w.s.spawn();
    tokio::time::timeout(std::time::Duration::from_secs(5), h)
        .await
        .expect("the loop ends after stop")
        .unwrap();
}

// ------------------------------------------------------------------------------- PC commands (P4e)

/// The PC narrows with or without a scheduler, audited in the same commit; it never resumes
/// without one, never during the lock, never a `needs_reapproval` schedule (phone only).
#[tokio::test]
async fn pc_changes_are_audited_and_resume_only_widens_with_a_scheduler() {
    use super::pc::{PcChange, PcError, pc_change, pc_list};
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    let now = w.clock.wall();
    // Without a scheduler: pause and delete still work on the store; resume does not.
    let store: &dyn super::ports::SchedStore = &*w.store;
    assert_eq!(
        pc_change(store, None, PcChange::Pause, "sch-1", now, true).await,
        Ok(ScheduleState::Paused)
    );
    assert_eq!(
        pc_change(store, None, PcChange::Resume, "sch-1", now, false).await,
        Err(PcError::Refused(SchedError::FeatureDisabled))
    );
    assert_eq!(
        pc_change(store, None, PcChange::Pause, "sch-1", now, false).await,
        Err(PcError::Refused(SchedError::Conflict))
    );
    assert_eq!(
        pc_change(store, None, PcChange::Pause, "sch-none", now, false).await,
        Err(PcError::Refused(SchedError::Unknown))
    );
    {
        let d = w.store.d();
        assert_eq!(d.notes.len(), 1);
        assert_eq!(
            d.notes[0].event,
            bridge_storage::AuditEvent::ScheduleChanged
        );
        assert_eq!(
            d.notes[0].detail.as_deref(),
            Some("schedule=sch-1 change=paused by=pc")
        );
        assert!(bridge_storage::check_event_detail(
            d.notes[0].event,
            d.notes[0].detail.as_deref()
        ));
    }
    // With the scheduler: resume (lock first), then delete; the group hears `by: pc`.
    let s = Some(&*w.s);
    assert_eq!(
        pc_change(store, s, PcChange::Resume, "sch-1", now, true).await,
        Err(PcError::Refused(SchedError::EmergencyLocked))
    );
    assert_eq!(
        pc_change(store, s, PcChange::Resume, "sch-1", now, false).await,
        Ok(ScheduleState::Active)
    );
    let st = w.sink.of(super::KIND_STATE);
    assert_eq!(st.last().unwrap()["by"], "pc");
    assert_eq!(st.last().unwrap()["reason"], "resumed");
    let (all, on) = pc_list(store, s).await.unwrap();
    assert_eq!(all.len(), 1);
    assert!(on);
    assert_eq!(
        pc_change(store, s, PcChange::Delete, "sch-1", now, true).await,
        Ok(ScheduleState::Ended)
    );
    assert!(w.store.d().schedules.is_empty());
    let notes: Vec<String> = w
        .store
        .d()
        .notes
        .iter()
        .filter_map(|n| n.detail.clone())
        .collect();
    assert_eq!(
        notes,
        vec![
            "schedule=sch-1 change=paused by=pc".to_owned(),
            "schedule=sch-1 change=resumed by=pc".to_owned(),
            "schedule=sch-1 change=deleted by=pc".to_owned(),
        ]
    );
    // Nothing fires after the delete.
    w.clock.advance_to(seoul_0300());
    assert!(w.tick().await.fired.is_empty());
    let (all, _) = pc_list(store, None).await.unwrap();
    assert!(all.is_empty());
}

/// SEC-PROF-11 (owner decision 2026-12-27): a profile changed only by vendor auto-approvals
/// (two in a row here) is followed: still active, bound to the new digest with the digest of
/// the same definition under it, audited, and it fires on time without a new signature.
#[tokio::test]
async fn a_vendor_update_of_the_profile_is_followed() {
    let w = world(seoul_0250());
    let old = seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    {
        let mut d = w.env.d();
        let a = d.agents.get_mut(AGENT).unwrap();
        a.profile_digest = [8; 32];
        a.vendor_from = vec![[7; 32], DIGEST];
    }
    w.clock.advance_to(seoul_0300());
    let k = "2025-01-02T03:00@Asia/Seoul";
    assert_eq!(w.tick().await.fired, vec![("sch-1".to_owned(), k.to_owned())]);
    let rec = w.store.rec("sch-1");
    assert_eq!(rec.state, ScheduleState::Active);
    assert_eq!(rec.profile_digest, [8; 32]);
    assert_eq!(rec.approved_digest, Some(model::stored_digest(&rec)));
    assert_ne!(rec.approved_digest, old.approved_digest);
    // Who approved it and when stay; nothing else of the definition changed.
    assert_eq!(rec.approved_by, old.approved_by);
    assert_eq!(rec.approved_at_ms, old.approved_at_ms);
    assert_eq!(rec.project_file_id, old.project_file_id);
    let notes = w.store.d().notes.clone();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].event, bridge_storage::AuditEvent::ScheduleChanged);
    let detail = notes[0].detail.clone().unwrap();
    assert_eq!(
        detail,
        format!(
            "schedule=sch-1 change=vendor_followed profile={AGENT} from={} to={} defFrom={} \
             defTo={} by=bridge",
            model::hex(&DIGEST),
            model::hex(&[8; 32]),
            model::hex(&old.approved_digest.unwrap()),
            model::hex(&rec.approved_digest.unwrap()),
        )
    );
    assert!(bridge_storage::check_event_detail(
        notes[0].event,
        Some(&detail)
    ));
    // After a restart (the store's record is what counts) a further update is followed too.
    let w = w.restart();
    {
        let mut d = w.env.d();
        let a = d.agents.get_mut(AGENT).unwrap();
        a.profile_digest = [6; 32];
        a.vendor_from = vec![[7; 32], DIGEST, [8; 32]];
    }
    w.tick().await;
    let rec = w.store.rec("sch-1");
    assert_eq!(rec.state, ScheduleState::Active);
    assert_eq!(rec.profile_digest, [6; 32]);
}

/// An owner's change of the profile (its vendor digests are then empty), or a digest that is
/// not one of them, still needs a new approval.
#[tokio::test]
async fn an_owner_change_of_the_profile_still_needs_reapproval() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    seed_daily(&w, "sch-2", "03:00", "Asia/Seoul");
    let mut r = w.store.rec("sch-2");
    r.profile_digest = [5; 32];
    r.approved_digest = Some(model::stored_digest(&r));
    w.store.put(r);
    {
        let mut d = w.env.d();
        let a = d.agents.get_mut(AGENT).unwrap();
        a.profile_digest = [8; 32];
        // sch-1's DIGEST is not on the list (an owner's write emptied it since).
        a.vendor_from = vec![[5; 32]];
    }
    // sch-3: approved for another definition than the one stored: never followed.
    seed_daily(&w, "sch-3", "03:00", "Asia/Seoul");
    let mut r = w.store.rec("sch-3");
    r.profile_digest = [5; 32];
    r.approved_digest = Some([1; 32]);
    w.store.put(r);
    w.clock.advance_to(seoul_0300());
    let fired = w.tick().await.fired;
    assert_eq!(fired.len(), 1);
    assert_eq!(fired[0].0, "sch-2");
    assert_eq!(w.store.rec("sch-1").state, ScheduleState::NeedsReapproval);
    assert_eq!(w.store.rec("sch-1").profile_digest, DIGEST);
    assert_eq!(w.store.rec("sch-2").state, ScheduleState::Active);
    assert_eq!(w.store.rec("sch-3").state, ScheduleState::NeedsReapproval);
    assert_eq!(w.store.rec("sch-3").profile_digest, [5; 32]);
    assert_eq!(w.store.d().notes.len(), 1);
}

/// A passing state of the profile is never a lasting `needs_reapproval`: the store saying the
/// profile moved on since it was read, or is not approved right now (a mark before its
/// re-approval), or the profile not offered at all (marked), fires nothing and is looked at
/// again on the next tick. An owner's change seen then still needs a new approval.
#[tokio::test]
async fn a_passing_profile_state_is_tried_again_and_a_real_change_still_needs_reapproval() {
    use bridge_storage::orchestration::{FOLLOW_PROFILE_MOVED, FOLLOW_PROFILE_NOT_APPROVED};
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    seed_daily(&w, "sch-2", "03:00", "Asia/Seoul");
    {
        let mut d = w.env.d();
        let a = d.agents.get_mut(AGENT).unwrap();
        a.profile_digest = [8; 32];
        a.vendor_from = vec![DIGEST];
    }
    w.store
        .d()
        .follow_refusals
        .extend([FOLLOW_PROFILE_MOVED, FOLLOW_PROFILE_NOT_APPROVED]);
    w.clock.advance_to(seoul_0300());
    assert!(w.tick().await.fired.is_empty(), "not fired meanwhile");
    for id in ["sch-1", "sch-2"] {
        let r = w.store.rec(id);
        assert_eq!(r.state, ScheduleState::Active, "{id}");
        assert_eq!(r.profile_digest, DIGEST, "{id}");
    }
    assert!(w.store.d().notes.is_empty());
    // Not offered (the profile is marked): nothing changes either.
    let agent = w.env.d().agents.remove(AGENT).unwrap();
    w.clock.advance(MIN);
    assert!(w.tick().await.fired.is_empty());
    assert_eq!(w.store.rec("sch-1").state, ScheduleState::Active);
    // Approved again by the vendor check: followed, and the missed time is handled as before.
    w.env.d().agents.insert(AGENT.into(), agent.clone());
    w.clock.advance(MIN);
    w.tick().await;
    assert_eq!(w.store.rec("sch-1").profile_digest, [8; 32]);
    assert_eq!(w.store.rec("sch-1").state, ScheduleState::Active);
    // Then the owner's change (the list emptied): a new approval, as always.
    {
        let mut d = w.env.d();
        let a = d.agents.get_mut(AGENT).unwrap();
        a.profile_digest = [9; 32];
        a.vendor_from = vec![];
    }
    w.clock.advance(MIN);
    w.tick().await;
    assert_eq!(w.store.rec("sch-1").state, ScheduleState::NeedsReapproval);
}

/// Another binding still counts after the follow: a changed folder needs a new approval.
#[tokio::test]
async fn a_followed_schedule_keeps_its_other_bindings() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    {
        let mut d = w.env.d();
        let a = d.agents.get_mut(AGENT).unwrap();
        a.profile_digest = [8; 32];
        a.vendor_from = vec![DIGEST];
        d.projects.get_mut(PROJECT).unwrap().file_id = "fid-2".into();
    }
    w.clock.advance_to(seoul_0300());
    assert!(w.tick().await.fired.is_empty());
    let rec = w.store.rec("sch-1");
    assert_eq!(rec.state, ScheduleState::NeedsReapproval);
    assert_eq!(rec.project_file_id, FILE_ID);
}

/// A paused schedule follows on resume, without a new signature.
#[tokio::test]
async fn a_paused_schedule_resumes_across_a_vendor_update() {
    let w = world(seoul_0250());
    seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    w.s.pause("sch-1", "dev-1").await.unwrap();
    {
        let mut d = w.env.d();
        let a = d.agents.get_mut(AGENT).unwrap();
        a.profile_digest = [8; 32];
        a.vendor_from = vec![DIGEST];
    }
    let r = w.s.resume("sch-1", "dev-1").await.unwrap();
    assert_eq!(r.state, ScheduleState::Active);
    assert_eq!(r.profile_digest, [8; 32]);
    assert_eq!(r.approved_digest, Some(model::stored_digest(&r)));
}

/// A changed profile makes a PC resume `needs_reapproval` (approved on the phone only); the
/// move is not audited as a resume.
#[tokio::test]
async fn pc_resume_of_a_changed_profile_needs_the_phone() {
    use super::pc::{PcChange, PcError, pc_change};
    let w = world(seoul_0250());
    let mut r = seed_daily(&w, "sch-1", "03:00", "Asia/Seoul");
    r.state = ScheduleState::Paused;
    r.next_due_utc_ms = None;
    w.store.put(r);
    w.env.d().agents.get_mut(AGENT).unwrap().profile_digest = [9; 32];
    let store: &dyn super::ports::SchedStore = &*w.store;
    assert_eq!(
        pc_change(
            store,
            Some(&*w.s),
            PcChange::Resume,
            "sch-1",
            w.clock.wall(),
            false
        )
        .await,
        Err(PcError::Refused(SchedError::NeedsReapproval))
    );
    assert_eq!(w.store.rec("sch-1").state, ScheduleState::NeedsReapproval);
    assert!(w.store.d().notes.is_empty());
}

/// A schedule approved as `ro` before 2026-12-10 (the read-only mode is gone) never fires as a
/// writer without a new approval: the orchestrator's view of it is inactive, and it reads as rw.
#[test]
fn legacy_ro_schedule_is_not_active_for_a_fire() {
    let now = seoul_0250();
    let mut r = activate(base("sch-ro", daily("03:00"), "Asia/Seoul", now), now);
    assert!(model::approved_view(&r).active);
    r.mode = ModeRecord::Ro;
    let v = model::approved_view(&r);
    assert!(!v.active);
    assert_eq!(v.mode, Mode::ReadWrite);
}
