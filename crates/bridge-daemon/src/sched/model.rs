//! Pure helpers of the scheduler (P4b/P4c): a stored [`ScheduleRecord`] as a
//! [`bridge_rooms::schedule::Recurrence`], the definition digest the owner signs, the
//! `schedule.approve` text, and the group event payloads (PROTOCOL §13.6). No I/O, no clock.
//!
//! **One digest for what is shown and what is stored (SEC-SCHED-14).** [`definition_json`] is the
//! canonical JSON of every field a fire depends on (agent, profile digest, project and its file
//! id, mode, the instruction's SHA-256 and length, the intent, zone, tzdb marker, anchor and every
//! policy). Its SHA-256 is the card's `digest`, the `def=` part of the signed rule line and the
//! record's `approvedDigest`. The card shows the full instruction; the signed text carries it
//! inline up to 1 KiB, longer as prefix + SHA-256 (`bridge_rooms::tasks::schedule_text`).

use bridge_rooms::challenge::sha256;
use bridge_rooms::clock::format_rfc3339_ms;
use bridge_rooms::schedule::{
    self, Due, LocalTime, MissedPolicy, OverlapPolicy, Recurrence, ScheduleError, Weekday,
    WeekdaySet,
};
use bridge_rooms::tasks::{Mode, ScheduleSpec};
use bridge_rooms::wire;
use bridge_storage::orchestration::{
    ConditionKind, Missed, ModeRecord, OnPrompt, Overlap, ScheduleIntent, ScheduleRecord,
    ScheduleState,
};
use serde_json::{Value, json};

use crate::orch::store::ApprovedSchedule;

/// Default `maxRuntime` of a new draft: no time limit since 2026-12-14 (was 30 minutes; owner
/// decision: development tasks run for hours). `u32::MAX` seconds is "unlimited" on the wire
/// and in the signed schedule text (the field keeps its shape); as a task's `maxRuntimeMs` it is
/// exactly `bridge_rooms::tasks::UNLIMITED_MS`.
pub const DEFAULT_MAX_RUNTIME_SEC: u32 = u32::MAX;
/// Default retry waits of a new draft (design §11.4: 1, 5, 15 minutes; at most 3).
pub const DEFAULT_RETRY_BACKOFF_SEC: [u32; 3] = [60, 300, 900];
/// Longest instruction of a draft made through `schedule_task` (the store allows 16 KiB; a
/// chat-made schedule is kept short so the whole text fits on the card).
pub const MAX_DRAFT_INSTRUCTION_BYTES: usize = 4 * 1024;
/// Next runs shown on a card.
pub const CARD_NEXT_RUNS: usize = 3;
/// The line the card and the list always show (design §11.4).
pub const ONLY_WHILE_ON: &str = "PC와 Bridge가 켜져 있을 때만 실행";

const DAY_MS: i64 = 86_400_000;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The tzdb marker stored in `tzdbVersion`: the first 16 hex digits of SHA-256 of
/// [`schedule::tzdb_version`] (the store allows 1 to 16 lowercase letters and digits only).
pub fn tzdb_marker() -> String {
    let mut h = hex(&sha256(schedule::tzdb_version().as_bytes()));
    h.truncate(16);
    h
}

/// Whether the rule's times depend on the zone database (a tzdb change then needs a new
/// approval). An interval is plain UTC.
pub fn tz_dependent(intent: &ScheduleIntent) -> bool {
    !matches!(intent, ScheduleIntent::Interval { .. })
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn num(s: &str) -> Option<i64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

/// The UTC instant of the wall-clock time `YYYY-MM-DDTHH:MM` in `tz`, with the same DST rules as
/// a daily rule (a time in a gap runs shifted forward, a folded time at the earlier instant).
/// An impossible date (`2025-02-30`) or an unknown zone is an error, never a guess.
pub fn local_to_utc(local_date_time: &str, tz: &str) -> Result<i64, ScheduleError> {
    let b = local_date_time.as_bytes();
    if b.len() != 16 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' {
        return Err(ScheduleError::OutOfRange);
    }
    let part = |r: std::ops::Range<usize>| local_date_time.get(r).and_then(num);
    let (Some(y), Some(m), Some(d)) = (part(0..4), part(5..7), part(8..10)) else {
        return Err(ScheduleError::OutOfRange);
    };
    let time = local_date_time
        .get(11..)
        .ok_or(ScheduleError::BadLocalTime)?;
    let daily = Recurrence::Daily {
        local_time: LocalTime::parse(time)?,
        tz: tz.to_owned(),
    };
    let mut cursor = (days_from_civil(y, m, d) - 2).saturating_mul(DAY_MS).max(0);
    for _ in 0..6 {
        let Some(due) = schedule::next_due(&daily, cursor, schedule::tzdb_version())? else {
            break;
        };
        if due.nominal_local.as_deref() == Some(local_date_time) {
            return Ok(due.due_utc_ms);
        }
        cursor = due.due_utc_ms;
    }
    Err(ScheduleError::OutOfRange)
}

fn weekday_of(iso: u8) -> Option<Weekday> {
    Weekday::ALL.get(usize::from(iso.checked_sub(1)?)).copied()
}

/// The record's recurrence for the time functions. Any malformed part is an error (the caller
/// does not fire).
pub fn recurrence_of(rec: &ScheduleRecord) -> Result<Recurrence, ScheduleError> {
    let intent = rec.intent().ok_or(ScheduleError::OutOfRange)?;
    let rule = match intent {
        ScheduleIntent::Once { local_date_time } => Recurrence::Once {
            at_utc_ms: local_to_utc(&local_date_time, &rec.tz)?,
        },
        ScheduleIntent::Interval { every_sec } => Recurrence::Interval {
            every_sec,
            anchor_utc_ms: rec.anchor_utc_ms,
        },
        ScheduleIntent::Daily { local_time } => Recurrence::Daily {
            local_time: LocalTime::parse(&local_time)?,
            tz: rec.tz.clone(),
        },
        ScheduleIntent::Weekly {
            local_time,
            weekdays,
        } => {
            let days: Option<Vec<Weekday>> = weekdays.iter().map(|d| weekday_of(*d)).collect();
            Recurrence::Weekly {
                weekdays: WeekdaySet::new(&days.ok_or(ScheduleError::NoWeekdays)?)?,
                local_time: LocalTime::parse(&local_time)?,
                tz: rec.tz.clone(),
            }
        }
    };
    rule.validate()?;
    Ok(rule)
}

/// The first occurrence strictly after `after_ms` that is not past the record's `endUntil`.
pub fn next_after(
    rec: &ScheduleRecord,
    rule: &Recurrence,
    after_ms: i64,
) -> Result<Option<Due>, ScheduleError> {
    Ok(
        schedule::next_due(rule, after_ms, schedule::tzdb_version())?
            .filter(|d| rec.end_until_utc_ms.is_none_or(|u| d.due_utc_ms <= u)),
    )
}

/// Occurrences due at or after the record's `nextDueUtc` and at or before `now_ms`, oldest first
/// (at most [`schedule::MAX_MISSED_CAP`], the latest ones), within `endUntil`, and strictly after
/// the cursor ([`key_after`]).
pub fn due_now(
    rec: &ScheduleRecord,
    rule: &Recurrence,
    now_ms: i64,
) -> Result<Vec<Due>, ScheduleError> {
    let Some(next) = rec.next_due_utc_ms else {
        return Ok(Vec::new());
    };
    if next > now_ms {
        return Ok(Vec::new());
    }
    let list = schedule::missed_occurrences(
        rule,
        next.saturating_sub(1).max(0),
        now_ms,
        schedule::MAX_MISSED_CAP,
        schedule::tzdb_version(),
    )?;
    Ok(list
        .into_iter()
        .filter(|d| rec.end_until_utc_ms.is_none_or(|u| d.due_utc_ms <= u))
        .filter(|d| {
            key_after(
                rec.cursor_last_occurrence_key.as_deref(),
                &d.occurrence_key,
                rule,
            )
        })
        .collect())
}

/// A local guard on top of the store's cursor CAS: `key` comes strictly after `cursor` in the
/// rule's own order. The store only checks that the cursor did not move meanwhile; this makes
/// sure a key at or before the last fired one is never offered (a wall clock that went back).
pub fn key_after(cursor: Option<&str>, key: &str, rule: &Recurrence) -> bool {
    let Some(cur) = cursor else {
        return true;
    };
    match rule {
        Recurrence::Once { .. } => false,
        Recurrence::Interval { .. } => match (cur.parse::<u64>(), key.parse::<u64>()) {
            (Ok(c), Ok(k)) => k > c,
            _ => false,
        },
        Recurrence::Daily { tz, .. } | Recurrence::Weekly { tz, .. } => {
            let suffix = format!("@{tz}");
            match (cur.strip_suffix(&suffix), key.strip_suffix(&suffix)) {
                // `YYYY-MM-DDTHH:MM`: fixed width, so text order is time order.
                (Some(c), Some(k)) => c.len() == 16 && k.len() == 16 && k > c,
                _ => false,
            }
        }
    }
}

pub fn overlap_policy(o: Overlap) -> OverlapPolicy {
    match o {
        Overlap::Skip => OverlapPolicy::Skip,
        Overlap::Queue => OverlapPolicy::Queue,
    }
}

pub fn missed_policy(m: Missed) -> MissedPolicy {
    match m {
        Missed::Skip => MissedPolicy::Skip,
        Missed::OnceOnReturn => MissedPolicy::OnceOnReturn,
    }
}

/// Every schedule may write (no read-only mode since 2026-12-10). A record stored before with
/// `ro` reads as `rw`: its definition digest changes, so it needs the owner's approval again
/// before it fires (`schedule.needs_reapproval`), never a silent widening.
pub fn mode_of(m: ModeRecord) -> Mode {
    match m {
        ModeRecord::Ro | ModeRecord::Rw => Mode::ReadWrite,
    }
}

fn overlap_str(o: Overlap) -> &'static str {
    match o {
        Overlap::Skip => "skip",
        Overlap::Queue => "queue",
    }
}

fn missed_str(m: Missed) -> &'static str {
    match m {
        Missed::Skip => "skip",
        Missed::OnceOnReturn => "once_on_return",
    }
}

fn on_prompt_str(p: OnPrompt) -> &'static str {
    match p {
        OnPrompt::Wait => "wait",
        OnPrompt::Fail => "fail",
    }
}

pub fn state_str(s: ScheduleState) -> &'static str {
    match s {
        ScheduleState::Draft => "draft",
        ScheduleState::Active => "active",
        ScheduleState::Paused => "paused",
        ScheduleState::NeedsReapproval => "needs_reapproval",
        ScheduleState::Ended => "ended",
    }
}

/// The policies of the record as the card and the list show them.
pub fn policies_json(rec: &ScheduleRecord) -> Value {
    let monitor = rec.monitor.as_ref().map(|m| {
        json!({
            "minIntervalSec": m.min_interval_sec,
            "maxDurationSec": m.max_duration_sec,
            "maxCount": m.max_count,
            "condition": match m.condition_kind {
                ConditionKind::ConditionMet => "condition_met",
                ConditionKind::TextEquals => "text_equals",
            },
            "conditionValue": m.condition_value,
        })
    });
    json!({
        "overlap": overlap_str(rec.overlap),
        "missed": missed_str(rec.missed),
        "retry": { "max": rec.retry_max, "backoffSec": rec.retry_backoffs_sec },
        "maxRuntimeSec": rec.max_runtime_sec,
        "end": {
            "until": rec.end_until_utc_ms.and_then(|u| u64::try_from(u).ok()).map(format_rfc3339_ms),
            "count": rec.end_count,
        },
        "onPrompt": on_prompt_str(rec.on_prompt),
        "monitor": monitor,
    })
}

/// The canonical definition JSON (sorted keys: `serde_json` without `preserve_order`). The
/// profile digest and the project file id are passed in: the stored ones for a draft, the live
/// ones for a re-approval.
pub fn definition_json(
    rec: &ScheduleRecord,
    profile_digest: &[u8; 32],
    project_file_id: &str,
) -> String {
    json!({
        "v": 1,
        "scheduleId": rec.id,
        "agent": rec.agent_profile_id,
        "profileDigest": hex(profile_digest),
        "project": rec.project_name,
        "projectFileId": project_file_id,
        "mode": mode_of(rec.mode).as_str(),
        "instructionSha256": hex(&sha256(rec.instruction.as_bytes())),
        "instructionBytes": rec.instruction.len(),
        "intent": rec.intent_json,
        "tz": rec.tz,
        "tzdb": rec.tzdb_version,
        "anchorUtcMs": rec.anchor_utc_ms,
        "policies": policies_json(rec),
    })
    .to_string()
}

pub fn definition_digest(
    rec: &ScheduleRecord,
    profile_digest: &[u8; 32],
    project_file_id: &str,
) -> [u8; 32] {
    sha256(definition_json(rec, profile_digest, project_file_id).as_bytes())
}

/// The digest of the record as stored (draft card, resume).
pub fn stored_digest(rec: &ScheduleRecord) -> [u8; 32] {
    definition_digest(rec, &rec.profile_digest, &rec.project_file_id)
}

/// The `rule` of the signed `schedule.approve` text: the intent, the zone and the definition
/// digest (so every policy is bound, not only what `schedule_text` lists). At most 256 bytes.
pub fn rule_line(rec: &ScheduleRecord, digest: &[u8; 32]) -> String {
    format!("{} tz={} def={}", rec.intent_json, rec.tz, hex(digest))
}

/// What `bridge_rooms::tasks::schedule_approval` signs.
pub fn schedule_spec(rec: &ScheduleRecord, agent_handle: &str, digest: &[u8; 32]) -> ScheduleSpec {
    ScheduleSpec {
        schedule_id: rec.id.clone(),
        agent: agent_handle.to_owned(),
        project: rec.project_name.clone(),
        mode: mode_of(rec.mode),
        rule: rule_line(rec, digest),
        max_runtime_ms: u64::from(rec.max_runtime_sec) * 1000,
        instruction: rec.instruction.clone(),
    }
}

/// `describe_in_korean` split into the rule line and up to `n` run lines (without the
/// `다음 실행 i: ` prefix).
pub fn describe(
    rec: &ScheduleRecord,
    n: usize,
    after_ms: i64,
) -> Result<(String, Vec<String>), ScheduleError> {
    let rule = recurrence_of(rec)?;
    let mut lines = schedule::describe_in_korean(&rule, &rec.tz, n, after_ms.max(0))?.into_iter();
    let head = lines.next().unwrap_or_default();
    let runs = lines
        .filter(|l| l != "다음 실행 없음")
        .map(|l| {
            let rest = l
                .split_once(": ")
                .filter(|(p, _)| p.starts_with("다음 실행"))
                .map(|(_, r)| r.to_owned());
            rest.unwrap_or(l)
        })
        .collect();
    Ok((head, runs))
}

fn ms_text(ms: Option<i64>) -> Value {
    ms.and_then(|v| u64::try_from(v).ok())
        .map_or(Value::Null, |v| json!(format_rfc3339_ms(v)))
}

/// What a card names besides the record.
#[derive(Debug, Clone, Copy)]
pub struct CardCtx<'a> {
    pub room_id: &'a str,
    pub handle: &'a str,
    /// The owner's sentence the agent read (`None`: unknown or a secret message).
    pub original_text: Option<&'a str>,
    /// `draft`, `needs_reapproval`.
    pub state: &'a str,
    pub now_ms: i64,
    /// The digest the card stands for (stored for a draft, live for a re-approval).
    pub digest: [u8; 32],
}

/// `schedule.card` (PROTOCOL §13.6). Every field the owner decides on is here and in the digest.
pub fn card_payload(rec: &ScheduleRecord, c: &CardCtx<'_>) -> Result<Value, ScheduleError> {
    let (rule_text, next_runs) = describe(rec, CARD_NEXT_RUNS, c.now_ms)?;
    let intent: Value = serde_json::from_str(&rec.intent_json).unwrap_or(Value::Null);
    Ok(json!({
        "v": wire::EVENT_VERSION,
        "roomId": c.room_id,
        "draftId": rec.id,
        "agentId": rec.agent_profile_id,
        "handle": c.handle,
        "project": rec.project_name,
        "mode": mode_of(rec.mode).as_str(),
        "ruleText": rule_text,
        "intent": intent,
        "tz": rec.tz,
        "nextRuns": next_runs,
        "instruction": rec.instruction,
        "originalText": c.original_text,
        "defaults": policies_json(rec),
        "expiresAt": ms_text(rec.draft_expires_at_ms),
        "state": c.state,
        "digest": hex(&c.digest),
        "note": ONLY_WHILE_ON,
    }))
}

/// `schedule.state`: the record as the list and the updates show it.
pub fn state_payload(
    room_id: &str,
    rec: &ScheduleRecord,
    handle: Option<&str>,
    now_ms: i64,
    reason: Option<&str>,
) -> Value {
    let after = rec.next_due_utc_ms.map_or(now_ms, |d| d.saturating_sub(1));
    let (rule_text, next_runs) = match (rec.state, describe(rec, CARD_NEXT_RUNS, after)) {
        (ScheduleState::Active, Ok((r, n))) => (r, n),
        (_, Ok((r, _))) => (r, Vec::new()),
        (_, Err(_)) => (String::new(), Vec::new()),
    };
    json!({
        "v": wire::EVENT_VERSION,
        "roomId": room_id,
        "scheduleId": rec.id,
        "agentId": rec.agent_profile_id,
        "handle": handle,
        "project": rec.project_name,
        "mode": mode_of(rec.mode).as_str(),
        "state": state_str(rec.state),
        "ruleText": rule_text,
        "tz": rec.tz,
        "nextRuns": next_runs,
        "nextDueAt": ms_text(rec.next_due_utc_ms),
        "firedCount": rec.fired_count,
        "lastOccurrenceKey": rec.cursor_last_occurrence_key,
        "policies": policies_json(rec),
        "reason": reason,
        "note": ONLY_WHILE_ON,
    })
}

/// What happened to one occurrence (`schedule.occurrence`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OccurrenceNote {
    pub schedule_id: String,
    pub occurrence_key: String,
    pub nominal_local: Option<String>,
    pub due_utc_ms: i64,
    /// `fired`, `skipped`, `missed`, `failed`, `retry`, `done`, `needs_confirmation`.
    pub state: &'static str,
    pub task_id: Option<String>,
    pub reason: Option<String>,
    /// 0 for the first attempt, then the retry number.
    pub attempt: u32,
    /// For `missed`: how many occurrences this one note stands for.
    pub count: u32,
}

pub fn occurrence_payload(room_id: &str, n: &OccurrenceNote) -> Value {
    json!({
        "v": wire::EVENT_VERSION,
        "roomId": room_id,
        "scheduleId": n.schedule_id,
        "occurrenceKey": n.occurrence_key,
        "nominalLocal": n.nominal_local,
        "dueAt": ms_text(Some(n.due_utc_ms)),
        "state": n.state,
        "taskId": n.task_id,
        "reason": n.reason,
        "attempt": n.attempt,
        "count": n.count,
    })
}

/// The read view the orchestrator's store adapter returns for
/// [`crate::orch::store::TaskStore::approved_schedule`] (P3e2's `store_impl.rs`).
pub fn approved_view(rec: &ScheduleRecord) -> ApprovedSchedule {
    ApprovedSchedule {
        schedule_id: rec.id.clone(),
        agent_id: rec.agent_profile_id.clone(),
        project: rec.project_name.clone(),
        mode: mode_of(rec.mode),
        // A schedule approved as `ro` before 2026-12-10 never fires as a writer without a new
        // approval: the orchestrator refuses its fire (`schedule.needs_reapproval`).
        active: rec.state == ScheduleState::Active && rec.mode == ModeRecord::Rw,
        fail_on_prompt: rec.on_prompt == OnPrompt::Fail,
    }
}
