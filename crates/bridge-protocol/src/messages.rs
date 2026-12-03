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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SyncRequest {
    pub after_sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

/// Types of the SSH/DB room protocol (PROTOCOL.md §10.2). Their payloads are **not** decoded
/// here: `bridge_rooms::wire::parse_room_command` does that with the raw frame bytes (duplicate
/// keys, `secret.submit` zeroization). Includes `room.create`, whose payload is the §10.2 one
/// `{profileId, name, strict?}` (the earlier `{name, profileId, cwd?}` is gone).
pub const ROOM_COMMAND_TYPES: [&str; 13] = [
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
];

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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageSend {
    pub text: String,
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
    LeaseAcquire,
    LeaseRelease,
    ApprovalResponse(ApprovalResponse),
    InteractionInput(InteractionInput),
    ControlChallengeRequest(ControlChallengeRequest),
    ControlSigned(ControlSigned),
}

impl ClientCommand {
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
