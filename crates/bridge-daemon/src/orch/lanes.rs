//! What the dispatcher needs from the AI talk group's lanes, and what the lanes tell it back.
//!
//! [`LaneDriver`] is implemented over the existing lane path (`rooms::ai::AiRooms` +
//! the group's lane start) by [`RoomsLaneDriver`]; the dispatcher's tests use a fake. Lane events
//! reach the orchestrator as [`LaneSignal`]s through [`super::Orchestrator::on_lane_signal`]
//! (the group's event observer maps `message.delivery`, `room.activity`, `session.ended`,
//! `interaction.detected`, its consumption and its going stale of a lane that runs a task; see
//! `mod.rs` "Hooks").

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use crate::rooms::ai::{AiError, AiRooms, TaskWrite};

use super::locks::FenceCheck;
use super::principal::{Principal, SystemReason};

pub type LaneFuture<'a> = Pin<Box<dyn Future<Output = Result<LaneRef, LaneError>> + Send + 'a>>;

/// A lane that is `active`, as the dispatcher uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneRef {
    pub room_id: String,
    pub generation: u32,
}

/// Why a lane could not take a task's input. Nothing was written in every case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaneError {
    NotRunning,
    /// Another principal (a phone, another run) holds the lane's lease.
    LeaseHeld,
    Busy,
    EmergencyLocked,
    InputLocked,
    TooLarge,
    Invalid,
    StartFailed,
}

impl LaneError {
    pub fn code(self) -> &'static str {
        match self {
            LaneError::NotRunning => "lane.not_running",
            LaneError::LeaseHeld => "lane.lease_held",
            LaneError::Busy => "lane.busy",
            LaneError::EmergencyLocked => "emergency.locked",
            LaneError::InputLocked => "lane.input_locked",
            LaneError::TooLarge => "proto.too_large",
            LaneError::Invalid => "proto.invalid",
            LaneError::StartFailed => "lane.start_failed",
        }
    }

    pub fn from_ai(e: &AiError) -> Self {
        match e {
            AiError::LeaseNotHeld { .. } => LaneError::LeaseHeld,
            AiError::Busy => LaneError::Busy,
            AiError::EmergencyLocked => LaneError::EmergencyLocked,
            AiError::InputLocked => LaneError::InputLocked,
            AiError::TooLarge => LaneError::TooLarge,
            AiError::Invalid => LaneError::Invalid,
            AiError::NotFound | AiError::IllegalState | AiError::Revoked => LaneError::NotRunning,
        }
    }
}

/// One task run's input.
#[derive(Clone)]
pub struct TaskInput {
    pub reason: SystemReason,
    pub task_id: String,
    /// The task's tree (the lane's MCP token acts for the task: `McpCred::bind_task`).
    pub root_task_id: String,
    pub depth: u32,
    /// The lane message id of the input (its `message.delivery` names it).
    pub message_id: String,
    pub text: String,
    pub guard: Arc<dyn FenceCheck>,
    /// The run's deadline (its system lease lasts until then).
    pub until: Instant,
}

impl std::fmt::Debug for TaskInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskInput")
            .field("reason", &self.reason)
            .field("task_id", &self.task_id)
            .field("message_id", &self.message_id)
            .field("text", &format_args!("<{} bytes>", self.text.len()))
            .finish_non_exhaustive()
    }
}

/// The lanes as the dispatcher uses them. Every method returns without blocking on a CLI.
pub trait LaneDriver: Send + Sync {
    /// The `active` lane of `(agent_id, project)`; started for `principal` through the group's
    /// lane path if it is not running. `fresh`: a new generation even if one runs (schedule
    /// fires, `resume:false`). An `interrupted` session is **never** resumed (SEC-PROC-07,
    /// SEC-SCHED-07).
    fn ensure_lane<'a>(
        &'a self,
        agent_id: &'a str,
        project: &'a str,
        principal: &'a Principal,
        fresh: bool,
    ) -> LaneFuture<'a>;

    /// Queue the input (the lane writes it when its turn comes, after its guard check).
    fn write_input(&self, lane: &LaneRef, input: TaskInput) -> Result<(), LaneError>;

    /// End the lane's process (`maxRuntime`, a cancelled running task). Returns at once; the
    /// process may live on for a while (the room's kill wait): see [`Self::running`].
    fn stop(&self, lane: &LaneRef);

    /// Whether the process of `lane` (this room, this generation) may still be running: the
    /// room's phase is still a running one. `false` once it ended, a newer generation runs, or
    /// the room is gone. The dispatcher keeps a stopped lane's project lock until this is
    /// `false` (or the lane's `session.ended`, [`LaneSignal::Exited`], comes).
    fn running(&self, lane: &LaneRef) -> bool;

    /// The run ended: the system principal's lease on the lane goes.
    fn release(&self, lane: &LaneRef, reason: SystemReason);

    /// The run's deadline moved on (it waited for its owner, which does not count against its
    /// `maxRuntime`): the system principal's lease on the lane lasts until `until` (plus the
    /// lease's slack) from now on. Nothing if the lease is no longer this principal's.
    fn extend(&self, lane: &LaneRef, reason: SystemReason, until: Instant);

    /// Whether `lane`'s screen shows a prompt now (detected by its room, with or without a card
    /// the server can answer). `Some(false)` also when the lane's process or room is gone.
    /// `None`: this driver cannot tell (the dispatcher then waits for the signals).
    fn prompt_shown(&self, _lane: &LaneRef) -> Option<bool> {
        None
    }
}

/// What a lane reports about the run it executes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaneSignal {
    /// `message.delivery` of the run's input.
    Delivery { message_id: String, state: Delivery },
    /// The lane printed something (resets the idle clock). Its text is data: never parsed.
    Output,
    /// `interaction.detected`: the CLI shows a prompt. Never answered by the orchestrator.
    PromptDetected,
    /// The owner answered the prompt through the existing (signed) answer path.
    PromptAnswered,
    /// `interaction.resolved{stale}` of the lane: the prompt left the screen (the CLI moved on,
    /// other input used it up, the emergency lock). A task that waited on it runs again; nothing
    /// was answered for it.
    PromptCleared,
    /// The lane's tied session log showed its turn end (`ReplyMark::TurnEnd`): the CLI's own
    /// signal that it is done with the input, unlike the screen's quiet.
    TurnEnd,
    /// `session.ended`: the lane's process ended.
    Exited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Sent,
    /// Known not written (`stale`, `lease_lost`, `exited`, ...).
    Failed(&'static str),
    /// `delivery_unknown`.
    Unknown,
}

/// Starting a lane for a system principal is the group's (`participant.start` path: folder
/// resolved from the PC's root now, the profile's argv). Implemented by the group wiring.
pub trait LaneStarter: Send + Sync {
    fn ensure<'a>(
        &'a self,
        agent_id: &'a str,
        project: &'a str,
        principal: &'a Principal,
        fresh: bool,
    ) -> LaneFuture<'a>;
}

/// [`LaneDriver`] over the AI rooms: writes go through
/// [`crate::rooms::ai::AiRoomHandle::send_task_input`] (lease and fence checked under the room
/// lock), starts through the group's [`LaneStarter`].
pub struct RoomsLaneDriver {
    pub rooms: Arc<AiRooms>,
    pub starter: Arc<dyn LaneStarter>,
}

impl LaneDriver for RoomsLaneDriver {
    fn ensure_lane<'a>(
        &'a self,
        agent_id: &'a str,
        project: &'a str,
        principal: &'a Principal,
        fresh: bool,
    ) -> LaneFuture<'a> {
        self.starter.ensure(agent_id, project, principal, fresh)
    }

    fn write_input(&self, lane: &LaneRef, input: TaskInput) -> Result<(), LaneError> {
        let h = self.rooms.get(&lane.room_id).ok_or(LaneError::NotRunning)?;
        if h.generation() != lane.generation {
            return Err(LaneError::NotRunning);
        }
        h.send_task_input(
            input.reason,
            &input.message_id,
            &input.text,
            TaskWrite {
                task_id: input.task_id,
                guard: input.guard,
            },
            input.until,
        )
        .map_err(|e| LaneError::from_ai(&e))
    }

    fn stop(&self, lane: &LaneRef) {
        if let Some(h) = self.rooms.get(&lane.room_id)
            && h.generation() == lane.generation
        {
            let _ = h.stop();
        }
    }

    fn running(&self, lane: &LaneRef) -> bool {
        self.rooms
            .get(&lane.room_id)
            .is_some_and(|h| h.generation() == lane.generation && h.phase().is_running())
    }

    fn release(&self, lane: &LaneRef, reason: SystemReason) {
        self.rooms.release_task_lease(&lane.room_id, reason);
    }

    fn extend(&self, lane: &LaneRef, reason: SystemReason, until: Instant) {
        self.rooms.extend_task_lease(&lane.room_id, reason, until);
    }
}
