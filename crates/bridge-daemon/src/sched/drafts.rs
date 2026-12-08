//! `schedule_task` → a **draft** and its `schedule.card` (design §11.1, SEC-SCHED-09/12/16/17).
//!
//! Checks, in order; the first failure refuses and nothing is stored:
//! 1. the `mcp_schedule_draft` **and** `scheduler` features (`feature.disabled`), the emergency
//!    lock, a group;
//! 2. the caller's agent is an active participant (`agent.not_invited`): the target is the caller
//!    itself, from the token's binding — the arguments carry no agent and no project;
//! 3. the binding's project resolves below the root now (`ai.project_unknown`) and the agent may
//!    work there in the asked mode; `rw` only for an `rw` binding and an `rw` profile
//!    (`perm.denied`, never widened);
//! 4. the instruction: not blank, at most 4 KiB, no NUL (`proto.invalid` / `proto.too_large`);
//! 5. the recurrence, never guessed: a wall-clock rule without a time zone is
//!    `schedule.needs_confirmation`; an unknown zone, an impossible date, a time in the past, a
//!    too short or too long interval is `schedule.invalid`;
//! 6. the store: at most 3 open drafts per run, 32 active schedules (`schedule.limit`).
//!
//! The draft gets the defaults (overlap `skip`, missed `skip`, 3 retries 1/5/15 min, `maxRuntime`
//! 30 min, no end, `onPrompt` `wait`, no monitor) and expires after 30 minutes unless the owner
//! signs its card. `title` is not stored (the record has no field for it, and a card shows only
//! what the digest covers).

use bridge_rooms::challenge::sha256;
use bridge_rooms::schedule::{self, MAX_INTERVAL_SEC, MIN_INTERVAL_SEC};
use bridge_rooms::tasks::Mode;
use bridge_storage::orchestration::{
    DRAFT_TTL_MS, Missed, ModeRecord, OnPrompt, Overlap, ScheduleIntent, ScheduleRecord,
    ScheduleState, id_ok, tz_ok,
};

use super::model::{self, CardCtx};
use super::ports::PortError;
use super::{KIND_CARD, KIND_CARD_UPDATE, SchedError, Scheduler};
use crate::mcp::Binding;
use crate::mcp::Mode as BindingMode;
use crate::mcp::tools::{
    Recurrence as ArgRecurrence, RecurrenceKind, ScheduleTaskArgs, Weekday as ArgWeekday,
};

/// The answer to `schedule_task`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drafted {
    pub draft_id: String,
    pub expires_at_ms: i64,
}

fn iso_weekday(w: ArgWeekday) -> u8 {
    match w {
        ArgWeekday::Mon => 1,
        ArgWeekday::Tue => 2,
        ArgWeekday::Wed => 3,
        ArgWeekday::Thu => 4,
        ArgWeekday::Fri => 5,
        ArgWeekday::Sat => 6,
        ArgWeekday::Sun => 7,
    }
}

/// The run's draft-owner name: stable per run, bounded, no identity text of the token.
pub fn draft_owner(caller: &Binding) -> String {
    let r = format!(
        "run:{}:{}:{}",
        caller.lane_room_id, caller.session_id, caller.generation
    );
    let mut h = model::hex(&sha256(r.as_bytes()));
    h.truncate(24);
    format!("run-{h}")
}

/// The intent and zone of the arguments, never guessed. `now_ms` refuses a one-off time in the
/// past.
pub fn intent_of(r: &ArgRecurrence, now_ms: i64) -> Result<(ScheduleIntent, String), SchedError> {
    let tz = match (&r.timezone, r.kind) {
        (Some(t), _) => t.clone(),
        // An interval is plain UTC; its card is shown in UTC.
        (None, RecurrenceKind::Interval) => "UTC".to_owned(),
        // A wall-clock time without a zone: ask the owner, never assume one.
        (None, _) => return Err(SchedError::NeedsConfirmation),
    };
    if !tz_ok(&tz) || !schedule::is_known_tz(&tz) {
        return Err(SchedError::Invalid);
    }
    let at = || r.at.clone().ok_or(SchedError::NeedsConfirmation);
    let intent = match r.kind {
        RecurrenceKind::Once => {
            let date = r.date.clone().ok_or(SchedError::NeedsConfirmation)?;
            let ldt = format!("{date}T{}", at()?);
            let utc = model::local_to_utc(&ldt, &tz).map_err(|_| SchedError::Invalid)?;
            if utc <= now_ms {
                return Err(SchedError::Invalid);
            }
            ScheduleIntent::Once {
                local_date_time: ldt,
            }
        }
        RecurrenceKind::Interval => {
            let minutes = r.every_minutes.ok_or(SchedError::NeedsConfirmation)?;
            let every_sec = u64::from(minutes) * 60;
            if !(MIN_INTERVAL_SEC..=MAX_INTERVAL_SEC).contains(&every_sec) {
                return Err(SchedError::Invalid);
            }
            ScheduleIntent::Interval { every_sec }
        }
        RecurrenceKind::Daily => ScheduleIntent::Daily { local_time: at()? },
        RecurrenceKind::Weekly => {
            let mut days: Vec<u8> = r
                .weekdays
                .as_ref()
                .ok_or(SchedError::NeedsConfirmation)?
                .iter()
                .map(|w| iso_weekday(*w))
                .collect();
            days.sort_unstable();
            let n = days.len();
            days.dedup();
            if days.is_empty() || days.len() != n {
                return Err(SchedError::Invalid);
            }
            ScheduleIntent::Weekly {
                local_time: at()?,
                weekdays: days,
            }
        }
    };
    if !intent.well_formed() {
        return Err(SchedError::Invalid);
    }
    Ok((intent, tz))
}

impl Scheduler {
    /// `schedule_task` of the run `caller`. See the module docs.
    pub async fn create_draft(
        &self,
        caller: &Binding,
        args: &ScheduleTaskArgs,
    ) -> Result<Drafted, SchedError> {
        let _one = self.op.lock().await;
        // 1.
        if !self.on(bridge_rooms::features::Feature::McpScheduleDraft) || !self.enabled() {
            return Err(SchedError::FeatureDisabled);
        }
        if self.env.emergency_locked() {
            return Err(SchedError::EmergencyLocked);
        }
        let room = self
            .env
            .group_room_id()
            .ok_or(SchedError::FeatureDisabled)?;
        // 2. The agent is the caller (binding), never an argument.
        let agent = self
            .env
            .agent(&caller.agent_id)
            .filter(|a| a.active)
            .ok_or(SchedError::AgentUnknown)?;
        // 3. The project is the binding's.
        let project = self
            .env
            .project(&caller.project_id)
            .ok_or(SchedError::ProjectUnknown)?;
        let mode = match args.mode.unwrap_or(BindingMode::Ro) {
            BindingMode::Ro => Mode::Read,
            BindingMode::Rw => Mode::ReadWrite,
        };
        if mode == Mode::ReadWrite
            && (caller.mode != BindingMode::Rw || agent.max_mode != Mode::ReadWrite)
        {
            return Err(SchedError::Denied);
        }
        if !self
            .env
            .project_allowed(&agent.agent_id, &project.name, mode)
        {
            return Err(SchedError::Denied);
        }
        // 4.
        let instruction = args.instruction.as_str();
        if instruction.trim().is_empty() || instruction.contains('\0') {
            return Err(SchedError::Invalid);
        }
        if instruction.len() > model::MAX_DRAFT_INSTRUCTION_BYTES {
            return Err(SchedError::TooLarge);
        }
        // 5.
        let now = self.now_ms();
        let (intent, tz) = intent_of(&args.recurrence, now)?;
        let origin = self.origin.origin(caller);
        let owner = draft_owner(caller);
        let id = format!("sch-{}", uuid::Uuid::new_v4().simple());
        let rec = ScheduleRecord {
            id: id.clone(),
            agent_profile_id: agent.agent_id.clone(),
            profile_digest: agent.profile_digest,
            project_name: project.name.clone(),
            project_file_id: project.file_id.clone(),
            instruction: instruction.to_owned(),
            intent_json: intent.to_json(),
            tz,
            tzdb_version: model::tzdb_marker(),
            anchor_utc_ms: now,
            next_due_utc_ms: None,
            overlap: Overlap::Skip,
            retry_max: 3,
            retry_backoffs_sec: model::DEFAULT_RETRY_BACKOFF_SEC.to_vec(),
            max_runtime_sec: model::DEFAULT_MAX_RUNTIME_SEC,
            end_until_utc_ms: None,
            end_count: None,
            missed: Missed::Skip,
            on_prompt: OnPrompt::Wait,
            monitor: None,
            mode: match mode {
                Mode::Read => ModeRecord::Ro,
                Mode::ReadWrite => ModeRecord::Rw,
            },
            state: ScheduleState::Draft,
            approved_digest: None,
            approved_by: None,
            approved_at_ms: None,
            cursor_last_occurrence_key: None,
            cursor_fired_at_ms: None,
            fired_count: 0,
            origin_group_message_id: origin
                .as_ref()
                .map(|o| o.group_message_id.clone())
                .filter(|m| id_ok(m)),
            draft_owner: Some(owner.clone()),
            created_by: owner,
            created_at_ms: now,
            draft_expires_at_ms: Some(now.saturating_add(DRAFT_TTL_MS)),
            retries: Vec::new(),
        };
        // The rule must yield a run and its signed line must fit (checked before storing).
        let rule = model::recurrence_of(&rec).map_err(|_| SchedError::Invalid)?;
        if model::next_after(&rec, &rule, now)
            .map_err(|_| SchedError::Invalid)?
            .is_none()
        {
            return Err(SchedError::Invalid);
        }
        let digest = model::stored_digest(&rec);
        if model::rule_line(&rec, &digest).len() > bridge_rooms::tasks::MAX_SCHEDULE_RULE_BYTES {
            return Err(SchedError::Invalid);
        }
        let card = model::card_payload(
            &rec,
            &CardCtx {
                room_id: &room,
                handle: &agent.handle,
                original_text: origin.as_ref().and_then(|o| o.text.as_deref()),
                state: "draft",
                now_ms: now,
                digest,
            },
        )
        .map_err(|_| SchedError::Invalid)?;
        // 6.
        let gone = match self.store.create_schedule(rec, now).await {
            Ok(g) => g,
            Err(PortError::Refused(r)) => return Err(SchedError::of_refusal(r)),
            Err(_) => return Err(SchedError::StoreUnavailable),
        };
        for old in gone {
            self.emit(
                KIND_CARD_UPDATE,
                serde_json::json!({
                    "v": 1, "roomId": room, "draftId": old, "state": "expired",
                    "scheduleId": null, "by": null,
                }),
            )
            .await;
        }
        self.emit(KIND_CARD, card).await;
        Ok(Drafted {
            draft_id: id,
            expires_at_ms: now.saturating_add(DRAFT_TTL_MS),
        })
    }
}
