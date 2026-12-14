//! Events, errors and failure codes of an AI room (design §4.1, §6.2, PROTOCOL §11.2, §11.6).
//!
//! The wire form (JSON, `"v":1`, `seq`) is made in `rooms/live/ai_rooms/seq.rs` (S7); output
//! blocks, deltas and prompt candidates are S8's (`bridge_pty::{assemble, detect}`); answering
//! prompts is S9's.

use bridge_rooms::RoomError;
use bridge_rooms::exec_profile::ReapprovalReason;

/// `room.state.phase`. `draft` is not a phase: before validation the room does not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    Validating,
    Starting,
    AwaitingReady,
    Active,
    Ended,
    /// Loaded from the store after a Bridge restart; never started automatically (S6b).
    Interrupted,
    /// The first start failed: the room was never stored and is gone.
    Failed,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Validating => "validating",
            Phase::Starting => "starting",
            Phase::AwaitingReady => "awaiting_ready",
            Phase::Active => "active",
            Phase::Ended => "ended",
            Phase::Interrupted => "interrupted",
            Phase::Failed => "failed",
        }
    }

    /// A process exists or is being started for the room.
    pub fn is_running(self) -> bool {
        matches!(
            self,
            Phase::Validating | Phase::Starting | Phase::AwaitingReady | Phase::Active
        )
    }
}

/// Why a queued item did not reach the child (`message.delivery{failed, reason}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailReason {
    /// The child ended (or was ended) before the item was written.
    Exited,
    /// The emergency lock invalidated the queue.
    EmergencyLocked,
    /// An earlier write timed out or failed: the queue was closed.
    InputBlocked,
    /// The device that queued it lost the lease before it was written (takeover, release,
    /// revocation, expiry, offline grace). Never written for another holder.
    LeaseLost,
    /// The conversation history could not record the room's events (S7, design §5.2 fail
    /// closed): input is locked until the next start, and nothing waiting is written.
    HistoryUnavailable,
    /// An answer to a prompt (S9): the prompt was no longer the one shown when its turn came
    /// (other input used it up, the screen changed). Nothing was written.
    Stale,
    /// A chat text (a device's, a group delivery, a task run's) came up while the CLI shows a
    /// prompt the owner answers on its card (a menu, `Press Enter`, a yes/no at the cursor):
    /// never typed into it (SEC-PROC-12, 2026-12-11: an update menu's default was chosen by a
    /// message's Enter). Nothing was written; keys and answers still go.
    InteractionPending,
}

impl FailReason {
    pub fn as_str(self) -> &'static str {
        match self {
            FailReason::Exited => "exited",
            FailReason::EmergencyLocked => "emergency",
            FailReason::InputBlocked => "input_blocked",
            FailReason::LeaseLost => "lease_lost",
            FailReason::HistoryUnavailable => "history_unavailable",
            FailReason::Stale => "stale",
            FailReason::InteractionPending => "interaction_pending",
        }
    }
}

/// `message.delivery.state`. No state is ever sent twice for one item, and nothing is resent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryState {
    Queued,
    Sent,
    Failed(FailReason),
    /// The write timed out or failed part-way: some, all or none of it may have reached the
    /// child. Never retried (SEC-PROC-08, SEC-APPR-10).
    DeliveryUnknown,
}

impl DeliveryState {
    pub fn as_str(self) -> &'static str {
        match self {
            DeliveryState::Queued => "queued",
            DeliveryState::Sent => "sent",
            DeliveryState::Failed(_) => "failed",
            DeliveryState::DeliveryUnknown => "delivery_unknown",
        }
    }
}

/// `session.ended.reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    /// The child ended by itself.
    Exited,
    /// Ended by the Bridge: `room.stop`, a revoked starter.
    Killed,
    /// The Bridge is shutting down.
    BridgeRestart,
    /// Nobody took the room's events for [`super::CONSUMER_STALL`]: the process was ended
    /// rather than block the room (and its persistent events) forever.
    ConsumerStalled,
    /// The profile changed or no longer matches (disabled, updated, reapproved, marked
    /// `needs_reapproval`): design §6.2 `identity`.
    Identity,
    /// AI talk group: the PC owner changed the root folder (`ai.root_changed`, design §3); the
    /// lane must be started again by hand.
    RootChanged,
}

impl EndReason {
    pub fn as_str(self) -> &'static str {
        match self {
            EndReason::Exited => "exited",
            EndReason::Killed => "killed",
            EndReason::BridgeRestart => "bridge_restart",
            EndReason::ConsumerStalled => "consumer_stalled",
            EndReason::Identity => "identity",
            EndReason::RootChanged => "root_changed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityState {
    Output,
    /// Quiet is not "done" (design §6.1).
    Quiet,
}

/// The lease as shown in `room.state`. The caller turns the device ID into `mine`/`holderName`
/// per connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseView {
    pub holder_device_id: String,
    /// Wall time, Unix milliseconds (display only; the limit is enforced on the monotonic clock).
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenRow {
    pub i: u16,
    /// Empty when `masked`.
    pub text: String,
    /// The row may show what a `secret` message made the child echo (`bridge_pty::assemble`'s
    /// masking gate).
    pub masked: bool,
}

/// What a room reports, in order, on its bounded channel ([`super::EVENT_CAPACITY`]). Every
/// event comes from the room's actor thread. `MessageDelta`, `ScreenSnapshot`, `RoomActivity`,
/// `OutputGap` and `InteractionGap` are dropped when the channel is full (a dropped snapshot
/// makes the next one full, a dropped delta is sent again from where it started, a dropped gap
/// is counted into the next); the others wait for room in it, at most [`super::CONSUMER_STALL`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiEvent {
    RoomState {
        room_id: String,
        phase: Phase,
        generation: u32,
        /// The start this state belongs to (new for every start); `None` before the first start
        /// after a Bridge restart (`interrupted`).
        session_id: Option<String>,
        input_locked: bool,
        lease: Option<LeaseView>,
    },
    /// `message.send` was queued (S7). Only with [`super::AiDeps::recorded_input`]; it comes
    /// right before the message's `queued`. `text` is `None` for a `secret`: its text never
    /// leaves the queue item (AI-D6).
    MessageUser {
        room_id: String,
        message_id: String,
        device_id: String,
        client_request_id: String,
        text: Option<String>,
    },
    MessageDelivery {
        room_id: String,
        message_id: String,
        state: DeliveryState,
    },
    /// Delivery of an interaction reply. `answer`: a verified answer to a detected prompt
    /// (S9: `sent`, `delivery_unknown`, or `stale` when it was never written); else typed text.
    InteractionDelivery {
        room_id: String,
        request_id: String,
        state: DeliveryState,
        answer: bool,
    },
    /// A verified answer was consumed and queued (S9, `interaction.resolved{consumed}`, stored).
    /// The answer is written only after this is recorded (the commit gate, as for messages).
    InteractionConsumed {
        room_id: String,
        request_id: String,
        device_id: String,
        option_id: String,
    },
    /// After an answer was written: whether the prompt's region changed within
    /// [`super::ANSWER_WATCH`] (`handled`) or not (`unconfirmed`). Display only.
    InteractionOutcome {
        room_id: String,
        request_id: String,
        handled: bool,
    },
    SessionEnded {
        room_id: String,
        generation: u32,
        session_id: Option<String>,
        exit_code: Option<u32>,
        reason: EndReason,
    },
    RoomActivity {
        room_id: String,
        state: ActivityState,
        since_ms: u64,
    },
    ScreenSnapshot {
        room_id: String,
        generation: u32,
        rev: u64,
        /// Changed rows only, except after [`super::AiRoomHandle::request_snapshot`] (all).
        rows: Vec<ScreenRow>,
        cursor: (u16, u16),
        alt: bool,
        /// Sent only because a device asked for the whole screen (the screen did not change):
        /// not the lane's output (the AI talk group's relay does not count it; never sent).
        asked: bool,
    },
    /// The open output block grew (`message.delta`, never stored, droppable): `text` replaces
    /// what the client has of `message_id` from character `replace_from` on. A dropped one is
    /// made good by the next (it starts again where the dropped one did) and by the block's
    /// `MessageOutput`.
    MessageDelta {
        room_id: String,
        generation: u32,
        message_id: String,
        text: String,
        replace_from: u64,
    },
    /// A closed output block (`message.output`, stored). CLI output is data: plain text, never
    /// parsed into anything else.
    MessageOutput {
        room_id: String,
        generation: u32,
        message_id: String,
        /// At most 32 KiB; masked lines are empty.
        text: String,
        /// Output was lost before or inside it (too much at once, or the room's output limit).
        truncated: bool,
        /// Some lines were masked after a `secret` message.
        masked: bool,
        /// The last screen of a full-screen program (`confidence:"low"`).
        screen: bool,
    },
    /// Output blocks were not stored because of the room's output limit
    /// ([`super::OUTPUT_BYTES_PER_SEC`]): `stream.gap`, droppable (what it misses is counted
    /// on until one gets through, and the next stored block is `truncated`). `message_ids`: the
    /// blocks not stored (at most [`super::GAP_IDS`]), whose deltas the client drops.
    OutputGap {
        room_id: String,
        generation: u32,
        dropped_bytes: u64,
        message_ids: Vec<String>,
    },
    /// Prompt candidates were not announced because of the room's limit
    /// ([`super::INTERACTIONS_PER_MIN`]): `stream.gap{reason:"interaction_limit"}`, droppable
    /// (counted on until one gets through).
    InteractionGap {
        room_id: String,
        generation: u32,
        dropped: u64,
    },
    /// A prompt candidate on the screen (`interaction.detected`, stored; S8). Detected only:
    /// nothing is ever written to the child because of it; an answer is written only after the
    /// server checked it (S9, `AiRoomHandle::answer`).
    InteractionDetected {
        room_id: String,
        generation: u32,
        session_id: Option<String>,
        request_id: String,
        /// `yes_no`, `press_enter`, `menu`.
        kind: &'static str,
        title: String,
        excerpt: String,
        /// `(id, label)` as shown, only those the server can answer (S9: none when it is not
        /// sure which bytes the prompt takes; then the phone offers typed text only).
        options: Vec<(String, String)>,
        /// The bytes of each option (same order), decided by the server, never by the phone.
        answers: Vec<Vec<u8>>,
        /// `sha256:<hex>` of the screen region it was found in.
        screen_digest: String,
    },
    /// A detected prompt is gone from the screen, or its process ended
    /// (`interaction.resolved{state:"stale"}`, stored).
    InteractionStale { room_id: String, request_id: String },
    /// The lease was taken over (`lease.lost` to the previous holder; audit by the caller).
    LeaseLost {
        room_id: String,
        previous_holder: String,
        by_device_id: String,
    },
    /// A mark of the room's reply source (design `ai-cli-rooms.md` §6.1a), after that poll's
    /// output: internal only, **never stored or sent** (dropped by the sequencer and the
    /// forwarder). The AI talk group's relay reads it (design `ai-talk-group.md` §6.1).
    ReplyMark {
        room_id: String,
        generation: u32,
        mark: ReplyMark,
    },
    /// A lane's current turn's tool calls as its tied log shows them (`reply::tools`), the whole
    /// list after each change: internal, **never stored**, droppable (the next carries it all).
    /// The AI talk group sends it on as `participant.activity` (PROTOCOL §12.3) to devices that
    /// asked for it; the sequencer and the forwarder drop it.
    ToolActivity {
        room_id: String,
        generation: u32,
        items: Vec<super::reply::tools::ToolItem>,
        /// Calls of the turn no longer in `items` (the oldest go first).
        earlier: u32,
    },
}

/// See [`AiEvent::ReplyMark`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyMark {
    /// A session log is tied now: the lane's replies come from it, and so do its turn ends.
    Bound,
    /// The tied log is no longer followed (the screen again).
    Unbound,
    /// The tied log showed a turn ending (`reply::Line::turn_end`).
    TurnEnd,
}

/// Refusal of a room command. Nothing was queued or changed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AiError {
    /// The input queue is full (16 items or 256 KiB).
    #[error("room busy")]
    Busy,
    /// Another device holds the lease.
    #[error("lease held by another device")]
    LeaseNotHeld { holder: String },
    /// No input is accepted: not active, ended, or the input was blocked by a stuck write.
    #[error("input locked")]
    InputLocked,
    #[error("emergency locked")]
    EmergencyLocked,
    /// Unknown key, a multi-line text in a shell room, a size out of range, a wrong generation.
    #[error("invalid")]
    Invalid,
    #[error("too large")]
    TooLarge,
    #[error("room not found")]
    NotFound,
    /// The command does not fit the room's phase (start while running, ready when not waiting).
    #[error("illegal state")]
    IllegalState,
    /// The device was revoked (a command that passed the connection's check just before).
    #[error("device revoked")]
    Revoked,
}

impl AiError {
    /// Wire error code (PROTOCOL §7, §11.6).
    pub fn code(&self) -> &'static str {
        match self {
            AiError::Revoked => "perm.denied",
            AiError::Busy => "room.busy",
            AiError::LeaseNotHeld { .. } => "lease.not_held",
            AiError::InputLocked => "room.input_locked",
            AiError::EmergencyLocked => "emergency.locked",
            AiError::Invalid => "proto.invalid",
            AiError::TooLarge => "proto.too_large",
            AiError::NotFound => "room.not_found",
            AiError::IllegalState => "command.illegal_state",
        }
    }
}

/// `room.create.failed.stage` (PROTOCOL §11.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Draft,
    Validating,
    Starting,
    Identity,
    AwaitingReady,
    Active,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Draft => "draft",
            Stage::Validating => "validating",
            Stage::Starting => "starting",
            Stage::Identity => "identity",
            Stage::AwaitingReady => "awaiting_ready",
            Stage::Active => "active",
        }
    }
}

/// `room.create.failed.code` (design §4.1 table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailCode {
    RoomLimit,
    EmergencyLocked,
    /// `startable` refused: `profile.not_found`, `profile.reapproval_required`.
    Profile(RoomError),
    /// The profile is not usable as stored (environment names, argument list).
    ProfileInvalid,
    /// The profile changed (digest, state) while the room was starting.
    ProfileChanged,
    ExecIdentity,
    ExecCwd,
    /// Too many running AI processes, or too many starts per minute.
    RateLimited,
    SpawnFailed,
    ExitedEarly,
    ReadyTimeout,
    /// The room record could not be stored (`RoomPersist`).
    Store,
    /// Stopped, revoked or shut down while starting.
    Cancelled,
    /// The caller's room ID is already in use.
    Invalid,
}

impl FailCode {
    pub fn code(self) -> &'static str {
        match self {
            FailCode::RoomLimit => "room.limit",
            FailCode::EmergencyLocked => "emergency.locked",
            FailCode::Profile(e) => e.code(),
            FailCode::ProfileInvalid => "profile.invalid",
            FailCode::ProfileChanged => "profile.changed",
            FailCode::ExecIdentity => "exec.identity",
            FailCode::ExecCwd => "exec.cwd",
            FailCode::RateLimited => "rate.limited",
            FailCode::SpawnFailed => "exec.spawn_failed",
            FailCode::ExitedEarly => "exec.exited_early",
            FailCode::ReadyTimeout => "room.ready_timeout",
            FailCode::Store => "store.failed",
            FailCode::Cancelled => "room.closed",
            FailCode::Invalid => "proto.invalid",
        }
    }
}

/// `room.create.failed` (and a failed restart). The process, if any, was ended; nothing was
/// stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateFailed {
    pub stage: Stage,
    pub code: FailCode,
    /// `exec.spawn_failed{osCode}`.
    pub os_code: Option<i32>,
    /// `exec.exited_early{exitCode}`.
    pub exit_code: Option<u32>,
    /// What the identity check found (design §3.3): the caller marks the profile
    /// `needs_reapproval` with these and audits `execIdentityMismatch` (S6b).
    pub reasons: Vec<ReapprovalReason>,
}

impl CreateFailed {
    pub fn new(stage: Stage, code: FailCode) -> Self {
        Self {
            stage,
            code,
            os_code: None,
            exit_code: None,
            reasons: Vec::new(),
        }
    }
}
