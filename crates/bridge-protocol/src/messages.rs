use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Client -> server envelope. Every field is listed; unknown fields are rejected.
///
/// `sequence` and `timestamp` are accepted for schema compatibility but are **never** used for
/// authorization or ordering decisions (PROTOCOL.md §3).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ClientEnvelope {
    pub protocol_version: u32,
    pub event_id: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub room_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub client_request_id: Option<String>,
    #[serde(default)]
    pub sequence: Option<u64>,
    #[serde(default)]
    pub timestamp: Option<String>,
    /// Claimed device id. Only a claim: compared against the TLS principal, never trusted.
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default = "empty_object")]
    pub payload: Value,
}

fn empty_object() -> Value {
    Value::Object(Default::default())
}

/// `sync.request {afterSequence, historyEpoch?}` (PROTOCOL §6, §11.4). `historyEpoch` is the
/// epoch the client's `afterSequence` belongs to (hex, from `hello` or an earlier `sync.*`);
/// without it, or with another one, the AI rooms answer with a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SyncRequest {
    pub after_sequence: u64,
    #[serde(default)]
    pub history_epoch: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

/// Types of the SSH/DB room protocol (PROTOCOL.md §10.2). Their payloads are **not** decoded
/// here: `bridge_rooms::wire::parse_room_command` does that with the raw frame bytes (duplicate
/// keys, `secret.submit` zeroization). Includes `room.create`, whose payload is the §10.2 one
/// `{profileId, name, strict?}` (the earlier `{name, profileId, cwd?}` is gone).
pub const ROOM_COMMAND_TYPES: [&str; 14] = [
    "room.create",
    "room.delete",
    "room.attach",
    "room.disconnect",
    "room.connect",
    "secret.submit",
    "input.submit",
    "approval.sign",
    "command.cancel",
    "log.stop",
    "session.keepalive",
    "approvalKey.enroll",
    "profile.list",
    // The PC's view of this device's own approval key (answer: `approvalKey.status`).
    "approvalKey.check",
];

/// Types of the AI talk group (PROTOCOL §12.2, capability `ai.group.v1`). Their payloads are
/// decoded by the daemon (`rooms/talk`, `deny_unknown_fields`) with the raw frame bytes
/// (duplicate keys). `message.send` to the group room is the ordinary `message.send`.
pub const GROUP_COMMAND_TYPES: [&str; 12] = [
    "group.create",
    "group.invite",
    "group.remove",
    "participant.start",
    "participant.stop",
    "participant.limited",
    "participant.next",
    "ai.projects.list",
    "agent.icon",
    // The owner stops the agents' talk of the room's current message (PROTOCOL §12.2).
    "talk.stop_exchange",
    // One part of an image an agent posted (`message.image`, PROTOCOL §12.2).
    "image.get",
    // This device gets the room's lanes' tool-call lists (`participant.activity`, PROTOCOL
    // §12.2, capability `ai.activity.v1`).
    "activity.watch",
];

/// Task commands of the AI talk group's orchestrator (PROTOCOL §13.1, capability `ai.orch.v1`).
/// Decoded like [`GROUP_COMMAND_TYPES`] (the payload names the group as `roomId`); a Bridge
/// without a running orchestrator answers `room.not_implemented`. The `schedule.*` commands
/// (`crate::schedule_frames::SCHEDULE_COMMAND_TYPES`, PROTOCOL §13.6) take the same group path
/// (a Bridge without a scheduler answers `room.not_implemented`).
pub const TASK_COMMAND_TYPES: [&str; 5] = [
    "task.get",
    "task.cancel",
    "task.resume_held",
    "task.approve",
    "task.reject",
];

/// The owner's answer to an agent's confirm card (MCP `request_approval`, PROTOCOL §13.7).
/// Decoded like [`TASK_COMMAND_TYPES`] (group path); a Bridge without the card feature answers
/// `feature.disabled` or `room.not_implemented`.
pub const CONFIRM_COMMAND_TYPES: [&str; 1] = ["confirm.answer"];
/// The persisted group event of a new confirm card.
pub const CONFIRM_CARD_EVENT: &str = "confirm.card";
/// The persisted group event of a card's change (answered, expired, cancelled).
pub const CONFIRM_CARD_UPDATE_EVENT: &str = "confirm.card.update";

/// The owner's answers about the agent browser's saved logins (design `agent-browser.md` step
/// 5, PROTOCOL §13.9). Decoded like [`TASK_COMMAND_TYPES`] (group path). Never a user name or a
/// password: those are entered on the PC only.
pub const BROWSER_CREDENTIAL_COMMAND_TYPES: [&str; 4] = [
    "browser.credential.approve",
    "browser.credential.reject",
    "browser.credential.list",
    "browser.credential.revoke",
];
/// A run asks to use a saved login (not persisted; sent again after `sync.complete`).
pub const BROWSER_CREDENTIAL_REQUEST_EVENT: &str = "browser.credential.request";
/// A request's end (approved, rejected, cancelled), not persisted.
pub const BROWSER_CREDENTIAL_UPDATE_EVENT: &str = "browser.credential.update";
/// The answer of `browser.credential.list` and `.revoke`: the remembered approvals.
pub const BROWSER_CREDENTIAL_APPROVALS_EVENT: &str = "browser.credential.approvals";

/// `browser.credential.approve {roomId, requestId, scope}`: the Bridge answers with a
/// `browser.credential` approve-v1 challenge for that scope (`session`, `1d`, `7d`, `30d`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BrowserCredentialApprove {
    pub room_id: String,
    pub request_id: String,
    pub scope: String,
}

/// `browser.credential.reject {roomId, requestId}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BrowserCredentialReject {
    pub room_id: String,
    pub request_id: String,
}

/// `browser.credential.list {roomId}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BrowserCredentialList {
    pub room_id: String,
}

/// `browser.credential.revoke {roomId, approvalId}`: no signature (it only takes away).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BrowserCredentialRevoke {
    pub room_id: String,
    pub approval_id: String,
}

/// The live view of an agent's browser (design `agent-browser.md` step 6, PROTOCOL §13.10,
/// capability `browser.view.v1`). Decoded like [`TASK_COMMAND_TYPES`] (group path), with their
/// own budget. The phone names the agent, never a lane.
pub const BROWSER_VIEW_COMMAND_TYPES: [&str; 3] =
    ["browser.view.open", "browser.view.close", "browser.view.ack"];

/// `browser.view.open|close {roomId, agentId}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BrowserViewRef {
    pub room_id: String,
    pub agent_id: String,
}

/// `browser.view.ack {roomId, agentId, frameId}`: the phone showed that frame (the next one may
/// come). Not answered and not remembered for duplicates.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BrowserViewAck {
    pub room_id: String,
    pub agent_id: String,
    pub frame_id: u64,
}

/// The owner's remote control of a viewed agent browser (PROTOCOL §13.10, capability
/// `browser.control.v1`): `start`/`end` take `{roomId, agentId}` ([`BrowserViewRef`]), `input`
/// a [`BrowserControlInput`]. Decoded like [`BROWSER_VIEW_COMMAND_TYPES`].
pub const BROWSER_CONTROL_COMMAND_TYPES: [&str; 3] = [
    "browser.control.start",
    "browser.control.end",
    "browser.control.input",
];

/// Text of one `browser.control.input{kind:"text"}` at most (characters).
pub const MAX_CONTROL_TEXT_CHARS: usize = 1000;

/// `browser.control.input {roomId, agentId, kind, x?, y?, dx?, dy?, text?, key?}`: `tap{x,y}`,
/// `scroll{x,y,dx,dy}` (fractions of the shown frame; `dx`/`dy` positive scroll down/right),
/// `text{text}`, `key{key: Enter|Backspace|Tab}`. `text` may be a password: never logged.
#[derive(Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BrowserControlInput {
    pub room_id: String,
    pub agent_id: String,
    pub kind: String,
    #[serde(default)]
    pub x: Option<f64>,
    #[serde(default)]
    pub y: Option<f64>,
    #[serde(default)]
    pub dx: Option<f64>,
    #[serde(default)]
    pub dy: Option<f64>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
}

impl std::fmt::Debug for BrowserControlInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserControlInput")
            .field("room_id", &self.room_id)
            .field("agent_id", &self.agent_id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// `confirm.answer {roomId, cardId, answer}`: the owner picked `answer` (one of the card's
/// options). The Bridge answers with an `agent.confirm` approve-v1 challenge for that answer;
/// the card is answered only once that challenge is signed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ConfirmAnswer {
    pub room_id: String,
    pub card_id: String,
    pub answer: String,
}

/// `task.get` / `task.cancel` / `task.approve` / `task.reject {roomId, taskId}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TaskRef {
    pub room_id: String,
    pub task_id: String,
}

/// The owner's decision on a `held` task (`needs_confirmation`, PROTOCOL §13.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldChoice {
    MarkSucceeded,
    MarkFailed,
    Rerun,
    Cancel,
}

/// `task.resume_held {roomId, taskId, decision}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TaskResumeHeld {
    pub room_id: String,
    pub task_id: String,
    pub decision: HeldChoice,
}

/// An AI talk group command whose payload is decoded by the daemon (see
/// [`GROUP_COMMAND_TYPES`], [`TASK_COMMAND_TYPES`]). No stored secret is ever in it; the text of a
/// `browser.control.input` may be something the owner types into a page (a password): never log
/// a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupFrame {
    pub kind: String,
    pub payload: Value,
}

/// The room command type whose payload carries a secret (PROTOCOL §10.2).
pub const SECRET_SUBMIT: &str = "secret.submit";

/// A room command whose payload still has to be decoded (see [`ROOM_COMMAND_TYPES`]).
/// `Debug` never shows the payload: a `secret.submit` value is in it.
///
/// **Wiped on drop:** for `secret.submit`, every string in the payload is overwritten with
/// zeros when the frame is dropped, on every path (a refused claim, a duplicate
/// `clientRequestId`, a full dedupe table, a decode error). Take the payload out with
/// [`RoomFrame::take_payload`] to decode it; the decoder moves the value into zeroizing storage
/// first (`bridge_rooms::wire::parse_room_command`).
#[derive(Clone, PartialEq, Eq)]
pub struct RoomFrame {
    pub kind: String,
    pub payload: Value,
}

impl RoomFrame {
    /// The payload, leaving `null` behind (nothing left to wipe).
    pub fn take_payload(&mut self) -> Value {
        std::mem::take(&mut self.payload)
    }
}

impl Drop for RoomFrame {
    fn drop(&mut self) {
        if self.kind == SECRET_SUBMIT {
            scrub_strings(&mut self.payload);
        }
    }
}

/// Overwrites every string inside `v` with zeros, in its own heap buffer, then drops it. Best
/// effort without `unsafe`: `String::into_bytes` keeps the buffer, and `black_box` keeps the
/// writes from being removed as dead stores. Copies made earlier (serde's scratch buffer for
/// escaped strings, the WebSocket and TLS buffers) are not reached from here.
pub fn scrub_strings(v: &mut Value) {
    match v {
        Value::String(s) => {
            let mut bytes = std::mem::take(s).into_bytes();
            bytes.fill(0);
            std::hint::black_box(&bytes);
        }
        Value::Array(items) => items.iter_mut().for_each(scrub_strings),
        Value::Object(map) => map.values_mut().for_each(scrub_strings),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

impl std::fmt::Debug for RoomFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoomFrame")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// `message.send` (PROTOCOL §11.3). `roomId` may be in the envelope, the payload or both (then
/// they must be equal). `secret`: the text is neither logged nor echoed (`message.user` is
/// `redacted`). `Debug` shows only the text's length.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MessageSend {
    #[serde(default)]
    pub room_id: Option<String>,
    pub text: String,
    #[serde(default)]
    pub secret: bool,
    /// Uploads (`attach.done`) this message carries (AI talk group only, 1..=10, PROTOCOL
    /// §12.2 `attach.*`). Elsewhere refused by the daemon.
    #[serde(default)]
    pub attachments: Option<Vec<String>>,
}

impl std::fmt::Debug for MessageSend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageSend")
            .field("room_id", &self.room_id)
            .field("text_len", &self.text.len())
            .field("secret", &self.secret)
            .field("attachments", &self.attachments.as_ref().map(Vec::len))
            .finish()
    }
}

/// `lease.acquire {roomId?, takeover?}` (PROTOCOL §11.3).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LeaseAcquire {
    #[serde(default)]
    pub room_id: Option<String>,
    #[serde(default)]
    pub takeover: bool,
}

/// `lease.release {roomId?}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LeaseRelease {
    #[serde(default)]
    pub room_id: Option<String>,
}

/// `room.ready {roomId, generation, sessionId}` (AI rooms, `readiness: user_confirm`). Both the
/// generation and the session of the start that is waiting must match (S7): a `ready` meant for
/// an earlier start, also one from before a Bridge restart, never confirms a new one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RoomReady {
    pub room_id: String,
    pub generation: u32,
    pub session_id: String,
}

/// The most events one `history.page` asks for (PROTOCOL §11.3).
pub const MAX_HISTORY_PAGE: u32 = 100;

/// `history.page {roomId, beforeSeq?, limit}` (AI rooms): stored events of one room older than
/// `beforeSeq` (none: the newest), at most `limit` (1 to [`MAX_HISTORY_PAGE`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct HistoryPage {
    pub room_id: String,
    #[serde(default)]
    pub before_seq: Option<u64>,
    pub limit: u32,
}

/// `history.clear {roomId}` (AI rooms, H3): the user deletes every stored event of one room.
/// Explicit only; the phone asks the user to confirm first.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct HistoryClear {
    pub room_id: String,
}

/// `room.start {roomId, resume}` (AI rooms): an explicit restart, never automatic.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RoomStart {
    pub room_id: String,
    pub resume: bool,
}

/// `room.stop {roomId}` (AI rooms).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RoomStop {
    pub room_id: String,
}

/// Longest key name of `message.key` (the server's table has short names only).
pub const MAX_KEY_NAME_BYTES: usize = 16;

/// `message.key {roomId, key}` (AI rooms). Only a name of the server's fixed table is accepted
/// later; here only its form is checked.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MessageKey {
    pub room_id: String,
    pub key: String,
    /// AI talk group (PROTOCOL §12.2): `roomId` is the group's, the key goes to this agent's
    /// running lane (in `project`, or the root).
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
}

/// `room.resize {roomId, rows, cols}` (AI rooms; the range is checked by the room).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RoomResize {
    pub room_id: String,
    pub rows: u16,
    pub cols: u16,
}

/// `room.create` of an AI room (PROTOCOL §11.1): a profile, a name, a folder **by index**. No
/// `strict`, and no path, argument, environment or folder field: any other field is refused.
/// Decoded by the daemon from a `room.create` [`RoomFrame`] whose profile is an execution profile.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AiRoomCreate {
    pub profile_id: String,
    pub name: String,
    #[serde(default)]
    pub cwd_index: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ApprovalResponse {
    pub request_id: String,
    pub selected_option_id: String,
    pub action_digest: String,
    /// Optional claim; must equal the TLS principal if present.
    #[serde(default)]
    pub device_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct InteractionInput {
    /// Optional; must equal the envelope's `roomId` when both are given.
    #[serde(default)]
    pub room_id: Option<String>,
    pub interaction_id: String,
    #[serde(default)]
    pub option_id: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlChallengeRequest {
    pub op: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ControlSigned {
    pub challenge_id: String,
    pub signature: String,
}

/// Typed client command after full validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientCommand {
    SyncRequest(SyncRequest),
    RoomList,
    /// An SSH/DB room command (PROTOCOL §10.2), decoded later by `bridge-rooms`.
    Room(RoomFrame),
    MessageSend(MessageSend),
    LeaseAcquire(LeaseAcquire),
    LeaseRelease(LeaseRelease),
    ApprovalResponse(ApprovalResponse),
    InteractionInput(InteractionInput),
    ControlChallengeRequest(ControlChallengeRequest),
    ControlSigned(ControlSigned),
    // AI rooms (PROTOCOL §11.3).
    RoomReady(RoomReady),
    RoomStart(RoomStart),
    RoomStop(RoomStop),
    MessageKey(MessageKey),
    RoomResize(RoomResize),
    HistoryPage(HistoryPage),
    /// `history.clear {roomId}` (AI rooms, H3).
    HistoryClear(HistoryClear),
    /// `exec.profile.list {}` (AI rooms, PROTOCOL §11.3): the execution profiles a device may
    /// create an AI room with. Read only; no field at all.
    ExecProfileList,
    /// `cert.renew {csrDer}` (PROTOCOL §1.3): device certificate renewal for the same key.
    CertRenew(CertRenew),
    /// `server.keyAck {fingerprint}` (PROTOCOL §1.4): the phone keeps the announced next server
    /// key's pin.
    ServerKeyAck(ServerKeyAck),
    /// An AI talk group command (PROTOCOL §12.2), decoded by the daemon.
    Group(GroupFrame),
}

/// `cert.renew {csrDer}` (PROTOCOL §1.3). `csrDer` is standard base64 (with padding) of a
/// PKCS#10 CSR for the key of the connection's certificate. Decoded and checked by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CertRenew {
    pub csr_der: String,
}

/// `server.keyAck {fingerprint}` (PROTOCOL §1.4). `fingerprint` is the announced next key's
/// (`sha256:` + 43 base64url characters); checked by the daemon against the announcement.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ServerKeyAck {
    pub fingerprint: String,
}

/// Longest `cert.renew.csrDer` text: base64 of a 4 KiB CSR.
pub const MAX_CERT_RENEW_CSR_TEXT: usize = 4 * 1024 * 4 / 3 + 4;

impl ClientCommand {
    /// The `roomId` named in the payload of an AI room command, if the type carries one. The
    /// daemon compares it with the envelope's (PROTOCOL §11.1).
    pub fn payload_room_id(&self) -> Option<&str> {
        match self {
            ClientCommand::MessageSend(m) => m.room_id.as_deref(),
            ClientCommand::LeaseAcquire(l) => l.room_id.as_deref(),
            ClientCommand::LeaseRelease(l) => l.room_id.as_deref(),
            ClientCommand::InteractionInput(i) => i.room_id.as_deref(),
            ClientCommand::RoomReady(r) => Some(&r.room_id),
            ClientCommand::RoomStart(r) => Some(&r.room_id),
            ClientCommand::RoomStop(r) => Some(&r.room_id),
            ClientCommand::MessageKey(k) => Some(&k.room_id),
            ClientCommand::RoomResize(r) => Some(&r.room_id),
            ClientCommand::HistoryPage(h) => Some(&h.room_id),
            ClientCommand::HistoryClear(h) => Some(&h.room_id),
            ClientCommand::Group(g) => g.payload.get("roomId").and_then(Value::as_str),
            _ => None,
        }
    }

    /// Device id claimed inside the payload, if the command type carries one.
    pub fn payload_device_claim(&self) -> Option<&str> {
        match self {
            ClientCommand::ApprovalResponse(a) => a.device_id.as_deref(),
            _ => None,
        }
    }
}

/// Envelope metadata + typed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCommand {
    pub event_id: String,
    pub kind: String,
    pub room_id: Option<String>,
    pub session_id: Option<String>,
    pub client_request_id: Option<String>,
    pub device_claim: Option<String>,
    pub command: ClientCommand,
}

/// Server -> client envelope. `sequence` is assigned only by the server (bridge-wide cursor)
/// for persisted events; ephemeral replies (errors, hello, results) carry `null`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerEvent {
    pub protocol_version: u32,
    pub event_id: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub room_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_request_id: Option<String>,
    pub sequence: Option<u64>,
    pub timestamp: String,
    pub payload: Value,
}
