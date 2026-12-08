//! The AI talk group's schedules on the PC (P4e; PROTOCOL §13.6 appendix "admin side"). PC
//! only: a phone never reaches these commands (it has `schedule.*` in the group).
//!
//! * `scheduleList{}`: the `active`, `paused` and `needs_reapproval` schedules (no drafts, no
//!   ended ones), newest first, at most [`SCHEDULES_MAX`] (`omitted` counts the rest and any
//!   that can't be sent). No instruction, no path, no digest. `reason` and `lastRun` are always
//!   `null` in this build (neither the last `schedule.state` reason nor the occurrence history
//!   is stored where this reads).
//! * `schedulePause` / `scheduleResume` / `scheduleDelete{scheduleId}`: `sched/pc.rs` (the
//!   narrow/widen rules, the audit). Answers `configSaved{change: schedulePaused|
//!   scheduleResumed|scheduleDeleted{scheduleId, state}}`, or `scheduleRefused{scheduleId,
//!   reason}` (nothing changed), `itemNotFound` (unknown id), `configLocked` (resume during the
//!   emergency lock), `configSaveUnknown` (the store failed during the write: maybe saved).
//!
//! The PC never approves: a draft or a `needs_reapproval` schedule becomes active only by the
//! phone's signed `schedule.approve` (SEC-SCHED-13).
//!
//! Code written, not compiled or tested.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};

use bridge_admin::proto::{
    AgentHandle, AiProjectName, Bounded, Command, CommandResult, ConfigDone, ConfigSave,
    ConfigSaved, DisplayName, ErrorCode, ExecProfileId, OkResult, SCHEDULES_MAX, ScheduleAdminView,
    ScheduleChanged, ScheduleId, ScheduleLine, ScheduleListView, ScheduleMode, ScheduleRefusal,
    ScheduleRefusedView, ScheduleState as WState,
};
use bridge_storage::orchestration::{ModeRecord, ScheduleRecord, ScheduleState};

use super::map::{error, internal};
use crate::bridge::BridgeHandle;
use crate::sched::SchedError;
use crate::sched::model;
use crate::sched::pc::{PcChange, PcError, pc_change, pc_list};

type Task = Pin<Box<dyn Future<Output = CommandResult> + Send>>;

/// Shown when the agent of a schedule is no longer in the registry.
const GONE_AGENT: &str = "(없는 에이전트)";

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The schedule commands, answered once done or refused. `None`: another command.
pub(super) fn change(bridge: &BridgeHandle, cmd: &Command) -> Option<Task> {
    let change = match cmd {
        Command::ScheduleList(_) => None,
        Command::SchedulePause(r) => Some((PcChange::Pause, r.schedule_id.clone())),
        Command::ScheduleResume(r) => Some((PcChange::Resume, r.schedule_id.clone())),
        Command::ScheduleDelete(r) => Some((PcChange::Delete, r.schedule_id.clone())),
        _ => return None,
    };
    let Some((store, scheduler)) = bridge.schedule_env() else {
        return Some(Box::pin(async { internal() }));
    };
    match change {
        None => {
            let Some(agents) = agents_of(bridge) else {
                return Some(Box::pin(async { internal() }));
            };
            Some(Box::pin(async move {
                match pc_list(&*store, scheduler.as_deref()).await {
                    Ok((all, on)) => list_view(all, on, &agents, now_ms()),
                    Err(_) => internal(),
                }
            }))
        }
        Some((what, id)) => {
            let locked = bridge.is_emergency_locked();
            Some(Box::pin(async move {
                let r = pc_change(
                    &*store,
                    scheduler.as_deref(),
                    what,
                    id.as_str(),
                    now_ms(),
                    locked,
                )
                .await;
                change_result(what, id, r)
            }))
        }
    }
}

/// `profileId` → (name, handle), from the registry now. `None`: the rooms' state is poisoned.
fn agents_of(bridge: &BridgeHandle) -> Option<HashMap<String, (String, Option<String>)>> {
    let g = bridge.rooms().lock()?;
    let agents = g
        .exec()
        .registry()
        .iter()
        .map(|p| {
            (
                p.id().to_owned(),
                (p.spec().name.clone(), p.agent().handle.clone()),
            )
        })
        .collect();
    drop(g);
    Some(agents)
}

fn wire_state(s: ScheduleState) -> WState {
    match s {
        ScheduleState::Draft => WState::Draft,
        ScheduleState::Active => WState::Active,
        ScheduleState::Paused => WState::Paused,
        ScheduleState::NeedsReapproval => WState::NeedsReapproval,
        ScheduleState::Ended => WState::Ended,
    }
}

/// A display line, cut to its limit at a char boundary; `None` when it can't be one.
fn line(s: &str) -> Option<ScheduleLine> {
    let mut s: String = s.chars().filter(|c| !c.is_control()).collect();
    if s.len() > 256 {
        let mut end = 256;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    ScheduleLine::new(s).ok()
}

/// One schedule as the PC sees it. `None`: a field can't be sent (the schedule is counted in
/// `omitted` instead; it is still in the store).
pub(super) fn admin_view(
    rec: &ScheduleRecord,
    agents: &HashMap<String, (String, Option<String>)>,
    now_ms: i64,
) -> Option<ScheduleAdminView> {
    let (name, handle) = agents
        .get(&rec.agent_profile_id)
        .cloned()
        .unwrap_or_else(|| (GONE_AGENT.to_owned(), None));
    let after = rec.next_due_utc_ms.map_or(now_ms, |d| d.saturating_sub(1));
    let (rule_text, next_runs) = match (rec.state, model::describe(rec, 1, after)) {
        (ScheduleState::Active, Ok((r, n))) => (r, n),
        (_, Ok((r, _))) => (r, Vec::new()),
        (_, Err(_)) => (String::new(), Vec::new()),
    };
    let rule_text = line(&rule_text).or_else(|| line("-"))?;
    Some(ScheduleAdminView {
        schedule_id: ScheduleId::new(rec.id.clone()).ok()?,
        profile_id: ExecProfileId::new(rec.agent_profile_id.clone()).ok()?,
        agent_name: DisplayName::new(name)
            .or_else(|_| DisplayName::new(GONE_AGENT))
            .ok()?,
        handle: handle.and_then(|h| AgentHandle::new(h).ok()),
        project: AiProjectName::new(rec.project_name.clone()).ok()?,
        mode: match rec.mode {
            ModeRecord::Ro => ScheduleMode::Ro,
            ModeRecord::Rw => ScheduleMode::Rw,
        },
        rule_text,
        tz: line(&rec.tz)?,
        next_run: next_runs.first().and_then(|n| line(n)),
        state: wire_state(rec.state),
        reason: None,
        fired_count: u32::try_from(rec.fired_count).unwrap_or(u32::MAX),
        last_run: None,
    })
}

/// The list: newest first, at most [`SCHEDULES_MAX`]; the rest, and any that can't be sent, in
/// `omitted`.
pub(super) fn list_view(
    mut all: Vec<ScheduleRecord>,
    scheduler_on: bool,
    agents: &HashMap<String, (String, Option<String>)>,
    now_ms: i64,
) -> CommandResult {
    // Drafts (approved on the phone or gone in 30 minutes) and ended ones are not listed.
    all.retain(|r| {
        matches!(
            r.state,
            ScheduleState::Active | ScheduleState::Paused | ScheduleState::NeedsReapproval
        )
    });
    all.sort_by(|a, b| {
        b.created_at_ms
            .cmp(&a.created_at_ms)
            .then_with(|| a.id.cmp(&b.id))
    });
    let total = all.len();
    let views: Vec<ScheduleAdminView> = all
        .iter()
        .filter_map(|r| admin_view(r, agents, now_ms))
        .take(SCHEDULES_MAX)
        .collect();
    let omitted = u32::try_from(total - views.len()).unwrap_or(u32::MAX);
    let Ok(schedules) = Bounded::new(views) else {
        return internal();
    };
    CommandResult::Ok(OkResult::ScheduleList(ScheduleListView {
        schedules,
        scheduler_on,
        omitted,
    }))
}

/// The answer to a change.
pub(super) fn change_result(
    what: PcChange,
    schedule_id: ScheduleId,
    r: Result<ScheduleState, PcError>,
) -> CommandResult {
    let refused = |reason| {
        CommandResult::Ok(OkResult::ScheduleRefused(ScheduleRefusedView {
            schedule_id: schedule_id.clone(),
            reason,
        }))
    };
    match r {
        Ok(state) => {
            let done = ScheduleChanged {
                schedule_id: schedule_id.clone(),
                state: wire_state(state),
            };
            let change = match what {
                PcChange::Pause => ConfigDone::SchedulePaused(done),
                PcChange::Resume => ConfigDone::ScheduleResumed(done),
                PcChange::Delete => ConfigDone::ScheduleDeleted(done),
            };
            CommandResult::Ok(OkResult::ConfigSaved(ConfigSaved {
                change,
                save: ConfigSave::Saved,
            }))
        }
        Err(PcError::MaybeSaved) => error(ErrorCode::ConfigSaveUnknown),
        Err(PcError::Refused(e)) => match e {
            SchedError::Unknown => error(ErrorCode::ItemNotFound),
            SchedError::EmergencyLocked => error(ErrorCode::ConfigLocked),
            SchedError::FeatureDisabled => refused(ScheduleRefusal::FeatureOff),
            SchedError::NeedsReapproval | SchedError::ApprovalStale => {
                refused(ScheduleRefusal::NeedsReapproval)
            }
            SchedError::StoreUnavailable => refused(ScheduleRefusal::StoreUnavailable),
            // Conflict, a draft that expired, an invalid rule: not possible in its state.
            _ => refused(ScheduleRefusal::WrongState),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> ScheduleId {
        ScheduleId::new("sch-0123abcd").unwrap()
    }

    #[test]
    fn refusals_map_to_the_admin_contract() {
        let r = |e| change_result(PcChange::Resume, id(), Err(PcError::Refused(e)));
        let refused = |reason| {
            CommandResult::Ok(OkResult::ScheduleRefused(ScheduleRefusedView {
                schedule_id: id(),
                reason,
            }))
        };
        assert_eq!(r(SchedError::Unknown), error(ErrorCode::ItemNotFound));
        assert_eq!(
            r(SchedError::EmergencyLocked),
            error(ErrorCode::ConfigLocked)
        );
        assert_eq!(
            r(SchedError::FeatureDisabled),
            refused(ScheduleRefusal::FeatureOff)
        );
        assert_eq!(
            r(SchedError::NeedsReapproval),
            refused(ScheduleRefusal::NeedsReapproval)
        );
        assert_eq!(
            r(SchedError::Conflict),
            refused(ScheduleRefusal::WrongState)
        );
        assert_eq!(
            r(SchedError::StoreUnavailable),
            refused(ScheduleRefusal::StoreUnavailable)
        );
        assert_eq!(
            change_result(PcChange::Delete, id(), Err(PcError::MaybeSaved)),
            error(ErrorCode::ConfigSaveUnknown)
        );
        assert_eq!(
            change_result(PcChange::Delete, id(), Ok(ScheduleState::Ended)),
            CommandResult::Ok(OkResult::ConfigSaved(ConfigSaved {
                change: ConfigDone::ScheduleDeleted(ScheduleChanged {
                    schedule_id: id(),
                    state: WState::Ended,
                }),
                save: ConfigSave::Saved,
            }))
        );
    }

    #[test]
    fn an_empty_list_says_whether_the_scheduler_is_on() {
        let CommandResult::Ok(OkResult::ScheduleList(v)) =
            list_view(Vec::new(), false, &HashMap::new(), 0)
        else {
            panic!("not a list");
        };
        assert!(v.schedules.as_slice().is_empty());
        assert!(!v.scheduler_on);
        assert_eq!(v.omitted, 0);
    }
}
