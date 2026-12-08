//! `schedule.*` group commands and events (PROTOCOL §13.6). The envelope validator passes every
//! [`SCHEDULE_COMMAND_TYPES`] kind to the daemon as a group frame (like `task.*`; a `roomId` in
//! the payload must be a valid id); the group router decodes the payload with [`parse`] after its
//! own permission and ACL checks and calls the daemon's `sched::lifecycle`. Without a scheduler
//! (this build: the `scheduler` gate is off) the router answers `room.not_implemented`.

use serde::Deserialize;
use serde_json::Value;

use crate::error::{ErrorCode, ProtocolError};
use crate::validate::check_id;

pub const SCHEDULE_APPROVE: &str = "schedule.approve";
pub const SCHEDULE_REJECT: &str = "schedule.reject";
pub const SCHEDULE_PAUSE: &str = "schedule.pause";
pub const SCHEDULE_RESUME: &str = "schedule.resume";
pub const SCHEDULE_DELETE: &str = "schedule.delete";
pub const SCHEDULE_LIST: &str = "schedule.list";

/// Every `schedule.*` command a device may send.
pub const SCHEDULE_COMMAND_TYPES: [&str; 6] = [
    SCHEDULE_APPROVE,
    SCHEDULE_REJECT,
    SCHEDULE_PAUSE,
    SCHEDULE_RESUME,
    SCHEDULE_DELETE,
    SCHEDULE_LIST,
];

/// Group events the Bridge sends (persisted group events, `v: 1`).
pub const EVENT_CARD: &str = "schedule.card";
pub const EVENT_CARD_UPDATE: &str = "schedule.card.update";
pub const EVENT_STATE: &str = "schedule.state";
pub const EVENT_OCCURRENCE: &str = "schedule.occurrence";
pub const EVENT_CLOCK: &str = "schedule.clock";
/// The answer to `schedule.list`, to the asking device only (not persisted).
pub const EVENT_LIST_RESULT: &str = "schedule.list.result";

/// `schedule.approve` / `schedule.reject`: a draft (or a `needs_reapproval` schedule for approve).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DraftRef {
    pub room_id: String,
    pub draft_id: String,
}

/// `schedule.pause` / `schedule.resume` / `schedule.delete`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScheduleRef {
    pub room_id: String,
    pub schedule_id: String,
}

/// `schedule.list`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ListRef {
    pub room_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleCommand {
    Approve(DraftRef),
    Reject(DraftRef),
    Pause(ScheduleRef),
    Resume(ScheduleRef),
    Delete(ScheduleRef),
    List(ListRef),
}

impl ScheduleCommand {
    pub fn room_id(&self) -> &str {
        match self {
            ScheduleCommand::Approve(r) | ScheduleCommand::Reject(r) => &r.room_id,
            ScheduleCommand::Pause(r) | ScheduleCommand::Resume(r) | ScheduleCommand::Delete(r) => {
                &r.room_id
            }
            ScheduleCommand::List(r) => &r.room_id,
        }
    }

    /// Approve and resume widen what runs; the rest only narrow or read.
    pub fn widens(&self) -> bool {
        matches!(
            self,
            ScheduleCommand::Approve(_) | ScheduleCommand::Resume(_)
        )
    }
}

fn invalid(detail: &'static str) -> ProtocolError {
    ProtocolError::new(ErrorCode::ProtoInvalid, detail)
}

fn de<T: serde::de::DeserializeOwned>(payload: Value) -> Result<T, ProtocolError> {
    serde_json::from_value(payload).map_err(|_| invalid("schedule payload"))
}

/// The payload of a `schedule.*` command of type `kind`. Unknown fields, missing fields and
/// malformed ids are `proto.invalid`; an unknown kind is `proto.unknown_type`.
pub fn parse(kind: &str, payload: Value) -> Result<ScheduleCommand, ProtocolError> {
    let draft = |p: Value| -> Result<DraftRef, ProtocolError> {
        let r: DraftRef = de(p)?;
        check_id(&r.room_id)?;
        check_id(&r.draft_id)?;
        Ok(r)
    };
    let sched = |p: Value| -> Result<ScheduleRef, ProtocolError> {
        let r: ScheduleRef = de(p)?;
        check_id(&r.room_id)?;
        check_id(&r.schedule_id)?;
        Ok(r)
    };
    Ok(match kind {
        SCHEDULE_APPROVE => ScheduleCommand::Approve(draft(payload)?),
        SCHEDULE_REJECT => ScheduleCommand::Reject(draft(payload)?),
        SCHEDULE_PAUSE => ScheduleCommand::Pause(sched(payload)?),
        SCHEDULE_RESUME => ScheduleCommand::Resume(sched(payload)?),
        SCHEDULE_DELETE => ScheduleCommand::Delete(sched(payload)?),
        SCHEDULE_LIST => {
            let r: ListRef = de(payload)?;
            check_id(&r.room_id)?;
            ScheduleCommand::List(r)
        }
        _ => {
            return Err(ProtocolError::new(
                ErrorCode::ProtoUnknownType,
                "unknown schedule command",
            ));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_each_command() {
        let d = json!({"roomId": "grp-1", "draftId": "sch-abc"});
        let s = json!({"roomId": "grp-1", "scheduleId": "sch-abc"});
        assert!(matches!(
            parse(SCHEDULE_APPROVE, d.clone()),
            Ok(ScheduleCommand::Approve(_))
        ));
        assert!(matches!(
            parse(SCHEDULE_REJECT, d),
            Ok(ScheduleCommand::Reject(_))
        ));
        assert!(matches!(
            parse(SCHEDULE_PAUSE, s.clone()),
            Ok(ScheduleCommand::Pause(_))
        ));
        assert!(matches!(
            parse(SCHEDULE_RESUME, s.clone()),
            Ok(ScheduleCommand::Resume(_))
        ));
        let del = parse(SCHEDULE_DELETE, s).unwrap();
        assert_eq!(del.room_id(), "grp-1");
        assert!(!del.widens());
        assert!(
            parse(SCHEDULE_APPROVE, json!({"roomId": "g", "draftId": "d"}))
                .unwrap()
                .widens()
        );
        assert!(matches!(
            parse(SCHEDULE_LIST, json!({"roomId": "grp-1"})),
            Ok(ScheduleCommand::List(_))
        ));
    }

    #[test]
    fn refuses_extra_missing_and_bad_ids() {
        let extra = json!({"roomId": "g", "draftId": "d", "agentId": "codex"});
        assert_eq!(
            parse(SCHEDULE_APPROVE, extra).unwrap_err().code,
            ErrorCode::ProtoInvalid
        );
        // Approve names a draft, never a schedule id field.
        let wrong = json!({"roomId": "g", "scheduleId": "d"});
        assert_eq!(
            parse(SCHEDULE_APPROVE, wrong).unwrap_err().code,
            ErrorCode::ProtoInvalid
        );
        let bad_id = json!({"roomId": "g", "scheduleId": "a b"});
        assert_eq!(
            parse(SCHEDULE_PAUSE, bad_id).unwrap_err().code,
            ErrorCode::ProtoInvalid
        );
        let empty = json!({"roomId": "", "scheduleId": "s"});
        assert_eq!(
            parse(SCHEDULE_DELETE, empty).unwrap_err().code,
            ErrorCode::ProtoInvalid
        );
        assert_eq!(
            parse(SCHEDULE_LIST, json!({"roomId": "g", "all": true}))
                .unwrap_err()
                .code,
            ErrorCode::ProtoInvalid
        );
        assert_eq!(
            parse("schedule.create", json!({"roomId": "g"}))
                .unwrap_err()
                .code,
            ErrorCode::ProtoUnknownType
        );
    }

    #[test]
    fn command_list_is_complete() {
        for k in SCHEDULE_COMMAND_TYPES {
            assert_ne!(
                parse(k, json!({})).unwrap_err().code,
                ErrorCode::ProtoUnknownType,
                "{k}"
            );
        }
    }
}
