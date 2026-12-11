//! Room protocol messages (PROTOCOL.md §10, draft). Strict decoding in the style of
//! `bridge_protocol::validate`: `deny_unknown_fields`, every field checked for length and
//! charset, static error details only.
//!
//! The envelope is still parsed by `bridge_protocol::parse_client_frame`; wiring these types
//! into it (and replacing the legacy `room.create` payload) is slice S5. Until then the daemon
//! calls [`parse_room_command`] with the raw frame bytes and the envelope's `type` and
//! `payload`. The raw bytes are scanned for duplicate object keys first, which
//! `bridge_protocol::parse_client_frame` does not do.

use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bridge_protocol::error::{ErrorCode, ProtocolError};
use bridge_protocol::validate::check_id;
use serde::de::{DeserializeOwned, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::challenge::{
    ApprovalPublicKey, ChallengeBinding, IssuedChallenge, MAX_SIGNATURE_DER_BYTES, P256_SPKI_LEN,
    text_digest_hex,
};
use crate::error::RoomError;
use crate::room::{RoomSpec, check_room_name};

/// Payload `"v"` of every room event.
pub const EVENT_VERSION: u32 = 1;
/// Added to `hello.capabilities` once S5 wires the room commands.
pub const CAPABILITIES: [&str; 4] = ["rooms.v1", "ssh.v1", "db.v1", "approve.v1"];

/// Limits (PROTOCOL §10.5).
pub mod limits {
    pub const MAX_SECRET_VALUE_BYTES: usize = 1024;
    pub const MAX_INPUT_TEXT_BYTES: usize = 16 * 1024;
    /// base64 of a ≤ 72-byte DER signature.
    pub const MAX_SIGNATURE_B64_BYTES: usize = 96;
    /// base64 of the 91-byte SPKI.
    pub const SPKI_B64_BYTES: usize = 124;
    pub const MAX_OUTPUT_CHUNK_BYTES: usize = 32 * 1024;
    pub const MAX_OUTPUT_PER_COMMAND_BYTES: usize = 1024 * 1024;
    pub const MAX_LOG_BATCH_LINES: usize = 200;
    pub const MAX_LOG_BATCH_BYTES: usize = 64 * 1024;
    pub const MAX_LOG_BUFFER_LINES: usize = 5000;
    pub const DB_ROWS_PER_BATCH: usize = 50;
    pub const DB_MAX_ROWS: usize = 200;
    pub const DB_MAX_RESULT_BYTES: usize = 2 * 1024 * 1024;
    pub const DB_CELL_PREVIEW_BYTES: usize = 4 * 1024;
    pub const SFTP_MAX_LIST_ENTRIES: usize = 2000;
    pub const TAIL_MAX_LINES: usize = 1000;
    pub const TAIL_MAX_BYTES: usize = 1024 * 1024;
    pub const MAX_ACTIVE_SESSIONS_PER_BRIDGE: usize = 8;
    pub const MAX_ACTIVE_SESSIONS_PER_DEVICE: usize = 4;
}

const fn invalid(detail: &'static str) -> ProtocolError {
    ProtocolError::new(ErrorCode::ProtoInvalid, detail)
}

fn too_large(detail: &'static str) -> ProtocolError {
    ProtocolError::new(ErrorCode::ProtoTooLarge, detail)
}

fn payload<T: DeserializeOwned>(v: Value) -> Result<T, ProtocolError> {
    serde_json::from_value(v).map_err(|_| invalid("payload schema"))
}

fn id(s: &str) -> Result<(), ProtocolError> {
    check_id(s)
}

fn opt_id(s: &Option<String>) -> Result<(), ProtocolError> {
    match s {
        Some(v) => check_id(v),
        None => Ok(()),
    }
}

/// Canonical standard base64 (padding required, no trailing bits) of at most `max` chars.
fn b64_std(s: &str, max: usize) -> Result<Vec<u8>, ProtocolError> {
    if s.is_empty() || s.len() > max {
        return Err(invalid("base64 length"));
    }
    let v = STANDARD.decode(s).map_err(|_| invalid("base64"))?;
    if STANDARD.encode(&v) != s {
        return Err(invalid("base64 not canonical"));
    }
    Ok(v)
}

/// Decoding only checks shapes; registry lookups (`profile.not_found`) happen in the daemon.
fn room_err(_: RoomError) -> ProtocolError {
    invalid("room field invalid")
}

// ---------------------------------------------------------------- duplicate JSON keys

/// Visits a whole JSON document and fails on the first object that repeats a key (after
/// escape decoding, so `"a"` and `"a"` are the same key). serde_json itself keeps the
/// last value, which would let a frame show one value to a logger or proxy and another to the
/// decoder. String values are borrowed, not copied, so a `secret.submit` value is not
/// duplicated here (an escaped string goes through serde_json's scratch buffer, which this
/// crate cannot zeroize).
struct UniqueKeys;

impl<'de> DeserializeSeed<'de> for UniqueKeys {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for UniqueKeys {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JSON value")
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(UniqueKeys)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(serde::de::Error::custom("duplicate key"));
            }
            map.next_value_seed(UniqueKeys)?;
        }
        Ok(())
    }
}

/// Refuse a frame in which any object (envelope, payload or nested) repeats a key. Run on the
/// raw frame bytes; [`parse_room_command`] does this itself.
pub fn check_unique_keys(raw_frame: &[u8]) -> Result<(), ProtocolError> {
    let mut de = serde_json::Deserializer::from_slice(raw_frame);
    UniqueKeys
        .deserialize(&mut de)
        .and_then(|()| de.end())
        .map_err(|_| invalid("duplicate or malformed key"))
}

// ---------------------------------------------------------------- client -> server payloads

/// `room.create`: only a registered profile, a name and the tightening-only `strict` flag.
/// The kind, target, user, port, database, tunnel, auth method, `keyId` and `readOnly` all
/// come from the PC-registered profile; a payload that names any of them is refused as an
/// unknown field.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RoomCreateWire {
    profile_id: String,
    name: String,
    #[serde(default)]
    strict: bool,
}

impl RoomCreateWire {
    fn into_spec(self) -> Result<RoomSpec, ProtocolError> {
        id(&self.profile_id)?;
        check_room_name(&self.name).map_err(room_err)?;
        Ok(RoomSpec {
            profile_id: self.profile_id,
            name: self.name,
            strict: self.strict,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RoomRef {
    pub room_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RoomRequestRef {
    pub room_id: String,
    #[serde(default)]
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputMode {
    Query,
    Direct,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct InputSubmitWire {
    room_id: String,
    mode: String,
    text: String,
    /// L7: ask for the unmasked result of `@c` SQL. Absent = `false`.
    #[serde(default)]
    export: bool,
}

/// `input.submit`. `mode` is the client's claim; S2 re-derives it from `text` and refuses a
/// mismatch. Its `Debug` output shows only the text length: command and SQL text may hold
/// credentials typed by the user and must not reach logs through `{:?}`.
#[derive(Clone, PartialEq, Eq)]
pub struct InputSubmit {
    pub room_id: String,
    pub mode: InputMode,
    pub text: String,
    /// `true`: an export (L7): `@c` SQL in a DB room whose result is sent **unmasked**. Only
    /// with `mode: direct`. The daemon requires the device permission
    /// [`crate::sensitive::DB_EXPORT_PERMISSION`] and a signed `db.export` approval every time.
    pub export: bool,
}

impl std::fmt::Debug for InputSubmit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputSubmit")
            .field("room_id", &self.room_id)
            .field("mode", &self.mode)
            .field("export", &self.export)
            .field("text_len", &self.text.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ApprovalSignWire {
    challenge_id: String,
    signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalSign {
    pub challenge_id: String,
    pub signature_der: Vec<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ApprovalKeyEnrollWire {
    spki_der: String,
    pop_signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalKeyEnroll {
    pub key: ApprovalPublicKey,
    pub pop_signature_der: Vec<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ApprovalKeyCheckWire {
    fingerprint: String,
}

/// `approvalKey.check{fingerprint}`: `sha256:` + base64url (no padding) of SHA-256(SPKI), the
/// form of [`ApprovalPublicKey::fingerprint`]. Checked to be exactly that shape.
fn approval_key_fingerprint(s: &str) -> Result<(), ProtocolError> {
    let ok = s.strip_prefix("sha256:").is_some_and(|b| {
        URL_SAFE_NO_PAD
            .decode(b)
            .is_ok_and(|d| d.len() == 32 && URL_SAFE_NO_PAD.encode(&d) == b)
    });
    if ok { Ok(()) } else { Err(invalid("fingerprint")) }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SecretSubmitMeta {
    attempt_id: String,
    field: String,
}

/// `secret.submit`. What is and is not wiped:
///
/// - The decoded `value` `String` is moved (not copied) out of the payload `Value` into
///   [`Zeroizing`] before any other check, so that one heap buffer is wiped on drop on every
///   path, including errors. It is never printed.
/// - Not wiped by this crate: the raw WebSocket frame bytes, buffers inside the TLS/WS stack,
///   and serde_json's scratch buffer used when the JSON string contained escapes. S5 should
///   zeroize the frame buffer it owns once decoding is done, and must not log the frame.
///
/// Duties of the daemon (S5), not enforced here:
/// - The sending TLS principal must be the device that started the connection attempt
///   `attemptId`; any other sender gets `perm.denied`, the attempt is unaffected, and the
///   value is dropped.
/// - Each attempt is one-shot: the first `secret.submit` for an `(attemptId, field)` is used
///   once for one authentication and then dropped; a repeat is refused, and a failed
///   authentication needs a new attempt (session goes back to `idle`).
pub struct SecretSubmit {
    pub attempt_id: String,
    pub field: String,
    pub value: Zeroizing<String>,
    /// The pages of `value`'s buffer, kept out of the page file while this lives (L6, best
    /// effort: [`crate::secret_mem`]). Declared after `value`, so the value is wiped first.
    _lock: crate::secret_mem::PageLock,
}

impl std::fmt::Debug for SecretSubmit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretSubmit")
            .field("attempt_id", &self.attempt_id)
            .field("field", &self.field)
            .field("value", &"<redacted>")
            .finish()
    }
}

#[derive(Debug)]
pub enum RoomCommand {
    RoomCreate(RoomSpec),
    RoomDelete(RoomRef),
    RoomAttach(RoomRef),
    RoomDisconnect(RoomRef),
    RoomConnect(RoomRef),
    SecretSubmit(SecretSubmit),
    InputSubmit(InputSubmit),
    ApprovalSign(ApprovalSign),
    CommandCancel(RoomRequestRef),
    LogStop(RoomRequestRef),
    SessionKeepalive(RoomRequestRef),
    ApprovalKeyEnroll(ApprovalKeyEnroll),
    ProfileList,
    /// `approvalKey.check{fingerprint}`: the state of the sender's own key with that fingerprint.
    ApprovalKeyCheck(String),
}

/// `profile.list {}`: no field at all.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileListWire {}

/// One list for both crates: the frame parser passes exactly these on undecoded.
pub use bridge_protocol::ROOM_COMMAND_TYPES;

/// The `value` of a `secret.submit` payload, moved (not copied) into zeroizing storage. Anything
/// else that is there is wiped in place. Runs before any other check of the frame.
fn take_secret_value(v: &mut Value) -> Option<Zeroizing<String>> {
    match v.as_object_mut().and_then(|m| m.remove("value")) {
        Some(Value::String(s)) => Some(Zeroizing::new(s)),
        Some(mut other) => {
            bridge_protocol::scrub_strings(&mut other);
            None
        }
        None => None,
    }
}

fn parse_secret_submit(
    v: Value,
    value: Option<Zeroizing<String>>,
) -> Result<SecretSubmit, ProtocolError> {
    let Value::Object(map) = v else {
        return Err(invalid("payload must be an object"));
    };
    let Some(value) = value else {
        return Err(invalid("payload schema"));
    };
    if value.len() > limits::MAX_SECRET_VALUE_BYTES {
        return Err(too_large("secret too long"));
    }
    let meta: SecretSubmitMeta = payload(Value::Object(map))?;
    id(&meta.attempt_id)?;
    id(&meta.field)?;
    let lock = crate::secret_mem::PageLock::of_string(&value);
    Ok(SecretSubmit {
        attempt_id: meta.attempt_id,
        field: meta.field,
        value,
        _lock: lock,
    })
}

fn room_request_ref(v: Value) -> Result<RoomRequestRef, ProtocolError> {
    let p: RoomRequestRef = payload(v)?;
    id(&p.room_id)?;
    opt_id(&p.request_id)?;
    Ok(p)
}

fn room_ref(v: Value) -> Result<RoomRef, ProtocolError> {
    let p: RoomRef = payload(v)?;
    id(&p.room_id)?;
    Ok(p)
}

/// Decode a room command. `raw_frame` is the complete WebSocket text frame that `payload` was
/// parsed from; it is scanned for duplicate object keys before anything else. `Ok(None)`
/// means `kind` is not a room command type.
pub fn parse_room_command(
    raw_frame: &[u8],
    kind: &str,
    mut v: Value,
) -> Result<Option<RoomCommand>, ProtocolError> {
    // The secret first: every check below may return early, and it must be wiped then too.
    let secret = if kind == bridge_protocol::SECRET_SUBMIT {
        take_secret_value(&mut v)
    } else {
        None
    };
    check_unique_keys(raw_frame)?;
    if !v.is_object() {
        return Err(invalid("payload must be an object"));
    }
    let cmd = match kind {
        "room.create" => {
            let p: RoomCreateWire = payload(v)?;
            RoomCommand::RoomCreate(p.into_spec()?)
        }
        "room.delete" => RoomCommand::RoomDelete(room_ref(v)?),
        "room.attach" => RoomCommand::RoomAttach(room_ref(v)?),
        "room.disconnect" => RoomCommand::RoomDisconnect(room_ref(v)?),
        "room.connect" => RoomCommand::RoomConnect(room_ref(v)?),
        "secret.submit" => RoomCommand::SecretSubmit(parse_secret_submit(v, secret)?),
        "input.submit" => {
            let p: InputSubmitWire = payload(v)?;
            id(&p.room_id)?;
            let mode = match p.mode.as_str() {
                "query" => InputMode::Query,
                "direct" => InputMode::Direct,
                _ => return Err(invalid("mode")),
            };
            if p.text.len() > limits::MAX_INPUT_TEXT_BYTES {
                return Err(too_large("text too long"));
            }
            if p.text.is_empty() {
                return Err(invalid("text empty"));
            }
            // An export is always a direct (`@c`) statement: a plain query has no export.
            if p.export && mode != InputMode::Direct {
                return Err(invalid("export needs mode direct"));
            }
            RoomCommand::InputSubmit(InputSubmit {
                room_id: p.room_id,
                mode,
                text: p.text,
                export: p.export,
            })
        }
        "approval.sign" => {
            let p: ApprovalSignWire = payload(v)?;
            id(&p.challenge_id)?;
            let sig = b64_std(&p.signature, limits::MAX_SIGNATURE_B64_BYTES)?;
            if sig.len() > MAX_SIGNATURE_DER_BYTES {
                return Err(invalid("signature too long"));
            }
            RoomCommand::ApprovalSign(ApprovalSign {
                challenge_id: p.challenge_id,
                signature_der: sig,
            })
        }
        "command.cancel" => RoomCommand::CommandCancel(room_request_ref(v)?),
        "log.stop" => RoomCommand::LogStop(room_request_ref(v)?),
        "session.keepalive" => RoomCommand::SessionKeepalive(room_request_ref(v)?),
        "approvalKey.enroll" => {
            let p: ApprovalKeyEnrollWire = payload(v)?;
            let spki = b64_std(&p.spki_der, limits::SPKI_B64_BYTES)?;
            if spki.len() != P256_SPKI_LEN {
                return Err(invalid("spki length"));
            }
            let key = ApprovalPublicKey::from_spki_der(&spki).map_err(|_| invalid("spki"))?;
            let pop = b64_std(&p.pop_signature, limits::MAX_SIGNATURE_B64_BYTES)?;
            if pop.len() > MAX_SIGNATURE_DER_BYTES {
                return Err(invalid("signature too long"));
            }
            RoomCommand::ApprovalKeyEnroll(ApprovalKeyEnroll {
                key,
                pop_signature_der: pop,
            })
        }
        "profile.list" => {
            let _: ProfileListWire = payload(v)?;
            RoomCommand::ProfileList
        }
        "approvalKey.check" => {
            let p: ApprovalKeyCheckWire = payload(v)?;
            approval_key_fingerprint(&p.fingerprint)?;
            RoomCommand::ApprovalKeyCheck(p.fingerprint)
        }
        _ => return Ok(None),
    };
    Ok(Some(cmd))
}

// ---------------------------------------------------------------- server -> client events

/// Every room event has a fixed `type` and a payload with `"v": 1`.
pub trait RoomEvent: Serialize {
    const TYPE: &'static str;

    fn to_payload(&self) -> Result<Value, RoomError> {
        serde_json::to_value(self).map_err(|_| RoomError::Internal)
    }
}

macro_rules! event {
    ($ty:literal, $name:ident { $($(#[$m:meta])* $f:ident : $t:ty),* $(,)? }) => {
        #[derive(Debug, Clone, PartialEq, Serialize)]
        #[serde(rename_all = "camelCase")]
        pub struct $name {
            pub v: u32,
            $($(#[$m])* pub $f: $t,)*
        }
        impl RoomEvent for $name {
            const TYPE: &'static str = $ty;
        }
    };
}

event!("room.state", RoomState {
    room_id: String,
    kind: &'static str,
    name: String,
    env_label: &'static str,
    /// The PC-registered profile this room uses, and its display target.
    profile_id: String,
    target: String,
    /// DB rooms only: the PC-registered profile's read-only flag (`true` = the session is opened
    /// read-only and `@c` SQL outside the read-only allowlist needs approval; `false` = changes
    /// are possible). Absent for SSH rooms. Display only: the server enforces it.
    #[serde(skip_serializing_if = "Option::is_none")]
    read_only: Option<bool>,
    /// `lifecycle::SessionState::as_str`, or `"none"` with no session.
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining_ms: Option<u64>,
    /// SSH: the session's managed cwd, only when verified by the Bridge's own probe (S5-2).
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<String>,
    /// The session's live log follow: the running one, else the last one that ended in this
    /// session. Lets the phone recover a `log.state` it missed (PROTOCOL §10.10).
    #[serde(skip_serializing_if = "Option::is_none")]
    follow: Option<RoomFollow>,
});

/// `room.state.follow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoomFollow {
    pub subscription_id: String,
    /// The plain query that started it.
    pub request_id: String,
    /// [`log_state::FOLLOWING`] or [`log_state::STOPPED`].
    pub state: &'static str,
    /// Only with `stopped`, as in `log.state`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

/// One enabled profile as the phone sees it. Only what is needed to choose one: no secret, key
/// reference, TLS anchor, registered log path or digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileItem {
    pub profile_id: String,
    pub name: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dialect: Option<&'static str>,
    pub env_label: &'static str,
    pub display: String,
}

event!("profile.list.result", ProfileListResult {
    items: Vec<ProfileItem>,
});

impl ProfileListResult {
    /// The enabled profiles of `registry`, in profile-id order. `name` is the host (SSH) or the
    /// database name (DB): a profile has no separate name.
    pub fn from_registry(registry: &crate::profile::ProfileRegistry) -> Self {
        let items = registry
            .iter()
            .filter(|p| p.is_enabled())
            .map(|p| {
                let (name, display) = match p.target() {
                    crate::room::RoomTarget::Ssh(e) => (e.host().to_owned(), e.display()),
                    crate::room::RoomTarget::Db {
                        endpoint,
                        database,
                        tunnel,
                    } => {
                        let mut d = format!("{}/{database}", endpoint.display());
                        if let Some(t) = tunnel {
                            d.push_str(&format!(" via {}", t.endpoint.display()));
                        }
                        (database.clone(), d)
                    }
                };
                ProfileItem {
                    profile_id: p.id().to_owned(),
                    name,
                    kind: p.kind().as_str(),
                    dialect: p.db_dialect().map(|d| d.as_str()),
                    env_label: p.env_label().as_str(),
                    display,
                }
            })
            .collect();
        Self {
            v: EVENT_VERSION,
            items,
        }
    }
}

/// Caps of `exec.profile.list.result` (PROTOCOL §11.2): at most this many items, and the items
/// together at most this many bytes of JSON. What does not fit is left out and `truncated` set.
pub const MAX_EXEC_PROFILE_LIST_ITEMS: usize = 128;
pub const MAX_EXEC_PROFILE_LIST_BYTES: usize = 128 * 1024;

/// Bytes kept free per item for the agent fields the daemon adds after capping (`handle`, at
/// most 32 bytes, and `adapterKind`).
const AGENT_RESERVE: usize = 80;

/// One work folder of an execution profile as the phone sees it: its index, and the label the PC
/// owner gave it, if any. The folder's path (which holds the user name and the home folder)
/// never leaves the PC; the phone sends the index back in `room.create{cwdIndex}`, and shows
/// "폴더 N" for a folder without a label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecCwdSlot {
    pub index: u8,
    /// The owner's label (`exec_profile::check_cwd_label`: name rules, at most 64 bytes, no
    /// `/`, `\` or `:`). Left out when there is none. Display only: not in the digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// One execution profile as the phone sees it: what is needed to choose one and to show what
/// it does. Never a path (executable, entry file, work folder), argument, environment name or
/// value, file hash, file ID or size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecProfileItem {
    pub profile_id: String,
    /// The owner's display name (name rules, PROTOCOL §9).
    pub name: String,
    /// `approved`, or `needs_reapproval` (a `room.create` is refused until the PC approves).
    pub state: &'static str,
    /// High risk: what the user sends runs as a command (design §3.4).
    pub shell: bool,
    /// Always `workdir` (ADR-0003: "작업 폴더 지정: 격리 아님").
    pub access: &'static str,
    /// AI-D3 "부분 확인": an interpreter whose listed entry files only are checked.
    pub partial_check: bool,
    /// Allow-type answers need an approve-v1 signature (`ai.approve`).
    pub sign_allow: bool,
    /// `off` | `basic`.
    pub detectors: &'static str,
    /// `user_confirm` | `first_output`.
    pub readiness: &'static str,
    /// The profile has `resumeArgs`: `room.start{resume:true}` is possible.
    pub resume: bool,
    pub cwd_slots: Vec<ExecCwdSlot>,
    /// `sha256:` + hex of the profile digest, as in an `ai.approve` challenge. Only for an
    /// approved profile and a device that may answer approvals (`room.approve`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_digest: Option<String>,
    /// The agent's `@handle` (PROTOCOL §12, outside the digest). Filled in by the daemon, which
    /// holds the agent part; the phone lists only profiles with one for a new chat.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    /// The agent's adapter kind (`generic`, `claude`, ...). Filled in by the daemon.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adapter_kind: Option<String>,
}

event!("exec.profile.list.result", ExecProfileListResult {
    items: Vec<ExecProfileItem>,
    /// Some profiles were left out by the caps.
    truncated: bool,
});

impl ExecProfileListResult {
    /// The profiles of `registry` that a device with `room.create` may pick, in profile-id
    /// order: approved and needing reapproval; a disabled one is hidden. `with_digest`: the
    /// device has `room.approve`.
    pub fn from_registry(
        registry: &crate::exec_profile::ExecProfileRegistry,
        with_digest: bool,
    ) -> Self {
        Self::capped(
            registry,
            with_digest,
            MAX_EXEC_PROFILE_LIST_ITEMS,
            MAX_EXEC_PROFILE_LIST_BYTES,
        )
    }

    fn capped(
        registry: &crate::exec_profile::ExecProfileRegistry,
        with_digest: bool,
        max_items: usize,
        max_bytes: usize,
    ) -> Self {
        use crate::exec_profile::ExecProfileState;
        let mut items = Vec::new();
        let mut bytes = 0usize;
        let mut truncated = false;
        for p in registry.iter() {
            let approved = match p.state() {
                ExecProfileState::Approved => true,
                ExecProfileState::NeedsReapproval(_) => false,
                ExecProfileState::Disabled => continue,
            };
            let spec = p.spec();
            // Registered under the same rules; checked again so that nothing else is ever sent.
            if check_room_name(&spec.name).is_err() {
                continue;
            }
            let item = ExecProfileItem {
                profile_id: p.id().to_owned(),
                name: spec.name.clone(),
                state: p.state().as_str(),
                shell: p.is_shell(),
                access: spec.access.as_str(),
                partial_check: p.partial_check(),
                sign_allow: spec.approval.sign_allow,
                detectors: spec.approval.detectors.as_str(),
                readiness: spec.readiness.as_str(),
                resume: spec.resume_args.is_some(),
                cwd_slots: (0..spec.cwd_choices.len())
                    .filter_map(|i| {
                        let index = u8::try_from(i).ok()?;
                        // Registered under the same rule; checked again so that nothing else (a
                        // path, a control character) is ever sent. A bad one is left out.
                        let label = p
                            .cwd_label(i)
                            .filter(|l| crate::exec_profile::check_cwd_label(l).is_ok())
                            .map(str::to_owned);
                        Some(ExecCwdSlot { index, label })
                    })
                    .collect(),
                profile_digest: (with_digest && approved).then(|| text_digest_hex(&p.digest())),
                handle: None,
                adapter_kind: None,
            };
            // Room for the daemon's handle (≤ 32 bytes) and adapter kind, added later.
            let size = serde_json::to_vec(&item).map_or(usize::MAX, |v| v.len() + 1 + AGENT_RESERVE);
            if items.len() >= max_items || bytes.saturating_add(size) > max_bytes {
                truncated = true;
                break;
            }
            bytes += size;
            items.push(item);
        }
        Self {
            v: EVENT_VERSION,
            items,
            truncated,
        }
    }
}

event!("connection.state", ConnectionState {
    room_id: String,
    session_id: String,
    generation: u64,
    state: &'static str,
});

event!(
    "hostkey.pending",
    HostkeyPending {
        room_id: String,
        algorithm: String,
        /// `SHA256:` + base64 (OpenSSH style).
        fingerprint: String,
    }
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretField {
    pub field: String,
    pub prompt: String,
    pub echo: bool,
}

event!("secret.request", SecretRequest {
    room_id: String,
    attempt_id: String,
    fields: Vec<SecretField>,
});

event!(
    "session.expiring",
    SessionExpiring {
        room_id: String,
        session_id: String,
        remaining_ms: u64,
    }
);

event!("session.ended", SessionEnded {
    room_id: String,
    session_id: String,
    /// `lifecycle::EndReason::as_str`.
    reason: &'static str,
});

event!(
    "cwd.updated",
    CwdUpdated {
        room_id: String,
        path: String,
        verified: bool,
    }
);

event!("command.prepared", CommandPrepared {
    room_id: String,
    request_id: String,
    /// `command::ExecPolicy::as_str`.
    policy: &'static str,
});

event!("approval.challenge", ApprovalChallenge {
    challenge_id: String,
    kind: &'static str,
    bridge_id: String,
    device_id: String,
    request_id: String,
    room_id: String,
    session_id: String,
    generation: u64,
    target: String,
    profile_id: String,
    /// `sha256:` + lowercase hex of the 32-byte profile digest; the raw 32 bytes are signed.
    profile_digest: String,
    cwd: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,
    /// The public fingerprint (`SHA256:...`) of the SSH key `keyId` names, shown with the
    /// approval and signed (PROTOCOL §10.3). Present exactly with `keyId`.
    #[serde(skip_serializing_if = "Option::is_none")]
    key_fingerprint: Option<String>,
    /// The verified SSH host key's fingerprint (`SHA256:...`), shown with the approval and
    /// signed (PROTOCOL §10.3). Absent for a DB room without a tunnel.
    #[serde(skip_serializing_if = "Option::is_none")]
    host_key: Option<String>,
    text: String,
    text_digest: String,
    /// base64url without padding of the 32-byte nonce.
    nonce: String,
    expires_at: String,
});

impl ApprovalChallenge {
    pub fn new(binding: &ChallengeBinding, issued: &IssuedChallenge, text: &str) -> Self {
        Self {
            v: EVENT_VERSION,
            challenge_id: issued.challenge_id.clone(),
            kind: binding.kind.as_str(),
            bridge_id: binding.bridge_id.clone(),
            device_id: binding.device_id.clone(),
            request_id: binding.request_id.clone(),
            room_id: binding.room_id.clone(),
            session_id: binding.session_id.clone(),
            generation: binding.generation,
            target: binding.target.clone(),
            profile_id: binding.profile_id.clone(),
            profile_digest: text_digest_hex(&binding.profile_digest),
            cwd: binding.cwd.clone(),
            key_id: binding.key_id.clone(),
            key_fingerprint: binding.key_fingerprint.clone(),
            host_key: binding.host_key.clone(),
            text: text.to_owned(),
            text_digest: text_digest_hex(&binding.text_digest),
            nonce: URL_SAFE_NO_PAD.encode(issued.nonce),
            expires_at: issued.expires_at.clone(),
        }
    }
}

event!("command.state", CommandStateEvent {
    room_id: String,
    request_id: String,
    /// `command::CommandState::as_str`.
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    /// A failed `@c` SQL: the database's own error number (`mysql:<n>`, `sqlstate:<5>`,
    /// `ora:<n>`; PROTOCOL §10.6). Never the server's message text.
    #[serde(skip_serializing_if = "Option::is_none")]
    error_detail: Option<String>,
});

event!("output.chunk", OutputChunk {
    room_id: String,
    request_id: String,
    /// `stdout` | `stderr`.
    stream: &'static str,
    text: String,
    seq: u64,
});

event!("log.batch", LogBatch {
    room_id: String,
    /// The tail (= `request_id`) or the live follow (`logf-…`) the lines belong to.
    subscription_id: String,
    /// The plain query that asked for these lines (`q-…`): the phone's card for it.
    request_id: String,
    lines: Vec<String>,
    seq: u64,
    /// Indexes (ascending) of `lines` whose line goes on past the text sent: in the next line
    /// (marked in `cont`), or not sent at all (counted in `cut_bytes`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    cut: Vec<u32>,
    /// Indexes (ascending) of `lines` that continue the line before (the previous batch's last
    /// line, for index 0).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    cont: Vec<u32>,
    /// Bytes of these lines removed by the one-line cap (16 KiB) and not sent.
    #[serde(skip_serializing_if = "is_zero")]
    cut_bytes: u64,
});

fn is_zero(n: &u64) -> bool {
    *n == 0
}

// Events of one stream were not delivered: dropped or coalesced by a full WebSocket queue (or
// no WebSocket at all), or log bytes skipped at the source by the follow's rate cap. Seqs
// `from_seq..=to_seq` of that stream are missing (with the source skip, `from_seq = to_seq` is
// a seq consumed by the skip itself). `request_id` names a command's output or DB rows;
// `subscription_id` a log stream (tail or follow). The phone never sees a silent loss.
event!("stream.gap", StreamGap {
    room_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subscription_id: Option<String>,
    from_seq: u64,
    to_seq: u64,
    /// Bytes of payload not delivered (event text, lines or row cells; approximate).
    dropped_bytes: u64,
});

/// Live log follow states (`log.state.state`).
pub mod log_state {
    pub const FOLLOWING: &str = "following";
    /// The followed file shrank below the read offset: reading restarts at 0.
    pub const TRUNCATED: &str = "truncated";
    /// The path now names another file: the old one was drained (within the cap), the new
    /// one is read from 0.
    pub const ROTATED: &str = "rotated";
    pub const STOPPED: &str = "stopped";
    /// Reasons of `stopped` besides the session's `session.ended` reasons.
    pub const REASON_USER: &str = "stopped";
    pub const REASON_MAX_DURATION: &str = "max_duration";
    pub const REASON_FAILED: &str = "failed";
    /// The path named another file too often (a rotation flood): the follow ended.
    pub const REASON_ROTATIONS: &str = "rotation_limit";
}

event!("log.state", LogState {
    room_id: String,
    /// The plain query this answers (start: `실시간 로그 보여줘`; `로그 중지`).
    request_id: String,
    /// The follow, when there is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    subscription_id: Option<String>,
    /// [`log_state`]: `following` | `truncated` | `rotated` | `stopped`.
    state: &'static str,
    /// Only with `stopped`: [`log_state::REASON_USER`], `max_duration`, `failed`, or the
    /// session's end reason (`lifecycle::EndReason::as_str`).
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
});

event!("result.truncated", ResultTruncated {
    room_id: String,
    request_id: String,
    /// `bytes` | `rows` | `lines` | `entries`.
    reason: &'static str,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpEntry {
    pub name: String,
    /// `file` | `dir` | `symlink` | `other`.
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtime: Option<u64>,
}

event!("sftp.list", SftpList {
    room_id: String,
    path: String,
    entries: Vec<SftpEntry>,
    truncated: bool,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbColumn {
    pub name: String,
    #[serde(rename = "type")]
    pub column_type: String,
    /// L8: the Bridge masked every value of this column (the profile's sensitive column
    /// policy); its cells are all [`DbCell::masked`]. Absent when `false`.
    #[serde(skip_serializing_if = "is_false")]
    pub masked: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

event!("db.result.schema", DbResultSchema {
    room_id: String,
    request_id: String,
    columns: Vec<DbColumn>,
    /// L7: this is the result of an approved export (`db.export`): nothing was masked. Absent
    /// when `false`. Only such a result may ever be exported from the phone.
    #[serde(skip_serializing_if = "is_false")]
    export: bool,
});

/// Tagged DB cell. Numbers are strings (precision), times are the server's text, BLOBs carry
/// only length and type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DbCell {
    /// `null` | `int` | `dec` | `str` | `bytes` | `dt` | `json` | `bool` | `other` | `masked`.
    /// A `masked` cell (L8) has no other field: not the value, its length, or whether it was
    /// `NULL`.
    pub t: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub len: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trunc: Option<bool>,
}

impl DbCell {
    /// A value the Bridge masked (L8): only the tag.
    pub fn masked() -> Self {
        Self {
            t: "masked",
            v: None,
            len: None,
            trunc: None,
        }
    }
}

/// Mask one result in place (L8): every cell of a column whose `plan` entry is `true` becomes
/// [`DbCell::masked`] and the column is marked. `plan` comes from
/// [`crate::sensitive::mask_plan`]; a length that differs from `columns` masks everything
/// (fail closed). Rows shorter or longer than the columns are masked in full too.
pub fn mask_result(columns: &mut [DbColumn], rows: &mut [Vec<DbCell>], plan: &[bool]) {
    let all = plan.len() != columns.len();
    for (i, c) in columns.iter_mut().enumerate() {
        c.masked = all || plan[i];
    }
    for row in rows.iter_mut() {
        let row_all = all || row.len() != columns.len();
        for (i, cell) in row.iter_mut().enumerate() {
            if row_all || plan[i] {
                *cell = DbCell::masked();
            }
        }
    }
}

event!("db.result.rows", DbResultRows {
    room_id: String,
    request_id: String,
    rows: Vec<Vec<DbCell>>,
    seq: u64,
});

event!("db.result.done", DbResultDone {
    room_id: String,
    request_id: String,
    row_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    affected: Option<u64>,
    elapsed_ms: u64,
});

event!("query.unsupported", QueryUnsupported {
    room_id: String,
    suggestions: Vec<String>,
});

event!(
    "approvalKey.pending",
    ApprovalKeyPending {
        enrollment_id: String,
        /// base64url without padding of the 32-byte server nonce for the 6-digit code.
        server_nonce: String,
        fingerprint: String,
    }
);

/// What the PC holds for one approval key of the device it is sent to (PROTOCOL §10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalKeyStatusKind {
    /// The PC owner approved it: challenges are verified with it.
    Approved,
    /// Enrolled, waiting for the PC owner to compare the code.
    Pending,
    /// The PC owner removed it (sent when that happens).
    Revoked,
    /// The PC has no key of this device with that fingerprint (never enrolled, replaced, an
    /// expired enrollment, or removed earlier).
    None,
}

impl ApprovalKeyStatusKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Pending => "pending",
            Self::Revoked => "revoked",
            Self::None => "none",
        }
    }
}

event!(
    "approvalKey.status",
    ApprovalKeyStatusEvent {
        fingerprint: String,
        /// [`ApprovalKeyStatusKind::as_str`].
        status: &'static str,
    }
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::challenge::tests::TestKey;
    use serde_json::json;

    /// The raw frame the daemon would hand over with the payload.
    fn frame(kind: &str, v: &Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"protocolVersion":1,"type":kind,"payload":v})).unwrap()
    }

    fn parse(kind: &str, v: Value) -> Result<RoomCommand, ProtocolError> {
        parse_room_command(&frame(kind, &v), kind, v).map(|o| o.expect("room type"))
    }

    fn ok(kind: &str, v: Value) -> RoomCommand {
        parse(kind, v).unwrap_or_else(|e| panic!("{kind}: {e}"))
    }

    fn rejected(kind: &str, v: Value) -> ErrorCode {
        parse(kind, v).expect_err(kind).code
    }

    fn with(mut v: Value, k: &str, x: Value) -> Value {
        v[k] = x;
        v
    }

    fn without(mut v: Value, k: &str) -> Value {
        v.as_object_mut().unwrap().remove(k);
        v
    }

    fn sig_b64() -> String {
        let k = TestKey::new();
        STANDARD.encode(k.sign(b"x"))
    }

    fn valid_payloads() -> Vec<(&'static str, Value)> {
        let k = TestKey::new();
        vec![
            ("room.create", json!({"profileId":"prof-1","name":"app"})),
            ("room.delete", json!({"roomId":"r1"})),
            ("room.attach", json!({"roomId":"r1"})),
            ("room.disconnect", json!({"roomId":"r1"})),
            ("room.connect", json!({"roomId":"r1"})),
            (
                "secret.submit",
                json!({"attemptId":"a1","field":"password","value":"hunter2"}),
            ),
            (
                "input.submit",
                json!({"roomId":"r1","mode":"direct","text":"@c ls -al"}),
            ),
            (
                "approval.sign",
                json!({"challengeId":"ch-1","signature":sig_b64()}),
            ),
            ("command.cancel", json!({"roomId":"r1","requestId":"req-1"})),
            ("log.stop", json!({"roomId":"r1"})),
            ("profile.list", json!({})),
            ("session.keepalive", json!({"roomId":"r1"})),
            (
                "approvalKey.enroll",
                json!({"spkiDer":STANDARD.encode(k.spki()),"popSignature":STANDARD.encode(k.sign(b"x"))}),
            ),
            (
                "approvalKey.check",
                json!({"fingerprint": ApprovalPublicKey::from_spki_der(&k.spki()).unwrap().fingerprint()}),
            ),
        ]
    }

    /// `approvalKey.check`: only the exact `sha256:` + 43 base64url form of a key fingerprint;
    /// `approvalKey.status` carries the fingerprint and one of the four words.
    #[test]
    fn approval_key_check_and_status() {
        let k = TestKey::new();
        let fp = ApprovalPublicKey::from_spki_der(&k.spki())
            .unwrap()
            .fingerprint();
        let v = json!({ "fingerprint": fp });
        match ok("approvalKey.check", v) {
            RoomCommand::ApprovalKeyCheck(f) => assert_eq!(f, fp),
            other => panic!("{other:?}"),
        }
        let body = fp.strip_prefix("sha256:").unwrap().to_owned();
        for bad in [
            body.clone(),
            format!("SHA256:{body}"),
            format!("sha256:{body}="),
            format!("sha256:{}", &body[1..]),
            format!("sha256:{body}A"),
            format!("sha256:{}", body.replace(|c: char| c.is_ascii_alphanumeric(), "+")),
            String::new(),
        ] {
            assert!(
                parse("approvalKey.check", json!({ "fingerprint": bad })).is_err(),
                "{bad}"
            );
        }
        let ev = ApprovalKeyStatusEvent {
            v: EVENT_VERSION,
            fingerprint: fp.clone(),
            status: ApprovalKeyStatusKind::Approved.as_str(),
        };
        assert_eq!(ApprovalKeyStatusEvent::TYPE, "approvalKey.status");
        assert_eq!(
            ev.to_payload().unwrap(),
            json!({"v": 1, "fingerprint": fp, "status": "approved"})
        );
        let words: Vec<_> = [
            ApprovalKeyStatusKind::Approved,
            ApprovalKeyStatusKind::Pending,
            ApprovalKeyStatusKind::Revoked,
            ApprovalKeyStatusKind::None,
        ]
        .iter()
        .map(|s| s.as_str())
        .collect();
        assert_eq!(words, ["approved", "pending", "revoked", "none"]);
    }

    #[test]
    fn every_room_type_covered() {
        let v = valid_payloads();
        assert_eq!(v.len(), ROOM_COMMAND_TYPES.len());
        for (t, _) in &v {
            assert!(ROOM_COMMAND_TYPES.contains(t));
        }
        let empty = json!({});
        assert!(
            parse_room_command(&frame("message.send", &empty), "message.send", empty)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn each_message_decodes_strictly() {
        for (kind, v) in valid_payloads() {
            ok(kind, v.clone());
            // Unknown field.
            assert_eq!(
                rejected(kind, with(v.clone(), "extra", json!(1))),
                ErrorCode::ProtoInvalid,
                "{kind} unknown field"
            );
            // Each required field missing / wrong type.
            for field in v.as_object().unwrap().keys() {
                let optional = matches!((kind, field.as_str()), ("command.cancel", "requestId"));
                if !optional {
                    assert!(
                        parse(kind, without(v.clone(), field)).is_err(),
                        "{kind} missing {field}"
                    );
                }
                assert!(
                    parse(kind, with(v.clone(), field, json!([1]))).is_err(),
                    "{kind} wrong type {field}"
                );
            }
            // Non-object payload.
            let arr = json!([1]);
            assert!(parse_room_command(&frame(kind, &arr), kind, arr).is_err());
        }
    }

    /// `profile.list.result`: enabled profiles only, the documented shape, and nothing a phone
    /// must never see (secrets, key ids, TLS anchor, registered logs, digest).
    #[test]
    fn profile_list_result_shows_enabled_profiles_and_no_secret_field() {
        use crate::profile::{DbTlsTrust, ProfileRegistry, tests as pt};
        let mut reg = ProfileRegistry::new();
        let ssh = reg.create(pt::ssh_profile()).unwrap();
        let mut db_spec = pt::db_profile();
        db_spec.db_tls = Some(DbTlsTrust {
            anchor_der: vec![0xAB, 0xCD, 0xEF, 0x12],
            server_name: Some("tls-name.example".into()),
        });
        let db = reg.create(db_spec).unwrap();
        let gone = reg.create(pt::ssh_profile()).unwrap();
        reg.disable(&gone).unwrap();
        let ev = ProfileListResult::from_registry(&reg);
        assert_eq!(ProfileListResult::TYPE, "profile.list.result");
        let p = ev.to_payload().unwrap();
        assert_eq!(p["v"], 1);
        let items = p["items"].as_array().unwrap();
        assert_eq!(items.len(), 2, "the disabled profile is hidden");
        assert!(items.iter().all(|i| i["profileId"] != gone.as_str()));
        let s = items
            .iter()
            .find(|i| i["profileId"] == ssh.as_str())
            .unwrap();
        assert_eq!(s["kind"], "ssh");
        assert_eq!(s["envLabel"], "prod");
        assert_eq!(s["display"], "support@host.example:22");
        assert!(s.get("dialect").is_none());
        let d = items
            .iter()
            .find(|i| i["profileId"] == db.as_str())
            .unwrap();
        assert_eq!(d["kind"], "db");
        assert_eq!(d["dialect"], "mysql");
        assert_eq!(d["display"], "ro@127.0.0.1:3306/shop via jump@10.0.0.1:22");
        // Only these keys may ever appear, and none of the forbidden values.
        let allowed = [
            "profileId",
            "name",
            "kind",
            "dialect",
            "envLabel",
            "display",
        ];
        for i in items {
            for k in i.as_object().unwrap().keys() {
                assert!(allowed.contains(&k.as_str()), "forbidden field {k}");
            }
        }
        let text = p.to_string();
        for bad in [
            "/var/log/app.log",
            "key-1",
            "tls-name.example",
            "anchor",
            "digest",
            "171,205",
            "readOnly",
        ] {
            assert!(!text.contains(bad), "leaked {bad}");
        }
    }

    /// `exec.profile.list.result`: approved and reapproval-needing profiles only, the folders by
    /// index only, the digest only for an approved profile and an approving device, and never a
    /// path, argument, environment entry or file fact.
    #[test]
    fn exec_profile_list_result_shows_no_path_and_hides_disabled() {
        use crate::exec_profile::{
            EntryFile, ExecProfileRegistry, ReapprovalReason, tests::win_spec,
        };
        let mut reg = ExecProfileRegistry::new();
        let mut spec = win_spec();
        spec.requested_path = r"C:\Users\alice\AppData\Local\bin\claude.exe".into();
        spec.canonical_path = r"C:\Users\alice\AppData\Local\bin\claude.exe".into();
        spec.cwd_choices = vec![
            r"C:\Users\alice\proj-secret".into(),
            r"D:\clients\acme".into(),
        ];
        let approved = reg.create(spec.clone(), |_| false).unwrap();
        let mut stale_spec = spec.clone();
        stale_spec.name = "Old CLI".into();
        stale_spec.resume_args = None;
        let stale = reg.create(stale_spec, |_| false).unwrap();
        reg.mark_needs_reapproval(&stale, &[ReapprovalReason::FileHashMismatch])
            .unwrap();
        let gone = reg.create(spec.clone(), |_| false).unwrap();
        reg.disable(&gone).unwrap();

        let ev = ExecProfileListResult::from_registry(&reg, true);
        assert_eq!(ExecProfileListResult::TYPE, "exec.profile.list.result");
        let p = ev.to_payload().unwrap();
        assert_eq!(p["v"], 1);
        assert_eq!(p["truncated"], false);
        let items = p["items"].as_array().unwrap();
        assert_eq!(items.len(), 2, "the disabled profile is hidden");
        assert!(items.iter().all(|i| i["profileId"] != gone.as_str()));
        let a = items
            .iter()
            .find(|i| i["profileId"] == approved.as_str())
            .unwrap();
        assert_eq!(a["name"], "Claude");
        assert_eq!(a["state"], "approved");
        assert_eq!(a["shell"], false);
        assert_eq!(a["access"], "workdir");
        assert_eq!(a["partialCheck"], false);
        assert_eq!(a["signAllow"], true);
        assert_eq!(a["detectors"], "basic");
        assert_eq!(a["readiness"], "user_confirm");
        assert_eq!(a["resume"], true);
        assert_eq!(a["cwdSlots"], json!([{"index":0},{"index":1}]));
        assert_eq!(
            a["profileDigest"],
            text_digest_hex(&reg.current_digest(&approved).unwrap())
        );
        let s = items
            .iter()
            .find(|i| i["profileId"] == stale.as_str())
            .unwrap();
        assert_eq!(s["state"], "needs_reapproval");
        assert_eq!(s["resume"], false);
        assert!(
            s.get("profileDigest").is_none(),
            "no digest that no challenge can carry"
        );

        // Only these keys may ever appear, and nothing that names a path or the user.
        let allowed = [
            "profileId",
            "name",
            "state",
            "shell",
            "access",
            "partialCheck",
            "signAllow",
            "detectors",
            "readiness",
            "resume",
            "cwdSlots",
            "profileDigest",
        ];
        for i in items {
            for k in i.as_object().unwrap().keys() {
                assert!(allowed.contains(&k.as_str()), "forbidden field {k}");
            }
            for slot in i["cwdSlots"].as_array().unwrap() {
                assert_eq!(
                    slot.as_object().unwrap().len(),
                    1,
                    "a slot is its index only"
                );
            }
        }
        let text = p.to_string();
        for bad in [
            "alice",
            "Users",
            "AppData",
            "claude.exe",
            "proj-secret",
            "acme",
            "clients",
            "\\\\",
            "C:",
            "D:",
            "--verbose",
            "--continue",
            "NO_COLOR",
            "ANTHROPIC_API_KEY",
            "HTTPS_PROXY",
        ] {
            assert!(!text.contains(bad), "leaked {bad}");
        }

        // Without `room.approve`: no digest at all.
        let p = ExecProfileListResult::from_registry(&reg, false)
            .to_payload()
            .unwrap();
        assert!(!p.to_string().contains("profileDigest"));

        // An interpreter with entry files is "부분 확인"; its entry file stays on the PC.
        let mut reg = ExecProfileRegistry::new();
        let mut node = win_spec();
        node.canonical_path = r"C:\Program Files\nodejs\node.exe".into();
        node.requested_path = node.canonical_path.clone();
        node.entry_files = vec![EntryFile {
            path: r"C:\Users\alice\cli\main.js".into(),
            sha256: [9; 32],
        }];
        node.args = vec![r"C:\Users\alice\cli\main.js".into()];
        node.resume_args = None;
        reg.create(node, |_| false).unwrap();
        let p = ExecProfileListResult::from_registry(&reg, true)
            .to_payload()
            .unwrap();
        assert_eq!(p["items"][0]["partialCheck"], true);
        assert!(!p.to_string().contains("main.js"));
    }

    /// The owner's folder labels go out with their index (none: no `label` key); setting them
    /// changes neither the digest nor the state, and the folder path still never goes out.
    #[test]
    fn exec_profile_list_result_carries_folder_labels() {
        use crate::exec_profile::{ExecProfileRegistry, MAX_CWD_CHOICES, tests::win_spec};
        let mut reg = ExecProfileRegistry::new();
        let mut spec = win_spec();
        spec.cwd_choices = vec![
            r"C:\Users\alice\proj-secret".into(),
            r"D:\clients\acme".into(),
            r"D:\w\third".into(),
        ];
        let id = reg.create(spec, |_| false).unwrap();
        let before = ExecProfileListResult::from_registry(&reg, true)
            .to_payload()
            .unwrap();
        assert_eq!(
            before["items"][0]["cwdSlots"],
            json!([{"index":0},{"index":1},{"index":2}])
        );
        reg.set_cwd_labels(&id, vec!["회사 일".into(), String::new(), "개인".into()])
            .unwrap();
        let p = ExecProfileListResult::from_registry(&reg, true)
            .to_payload()
            .unwrap();
        let item = &p["items"][0];
        assert_eq!(
            item["cwdSlots"],
            json!([{"index":0,"label":"회사 일"},{"index":1},{"index":2,"label":"개인"}])
        );
        assert_eq!(item["state"], "approved");
        assert_eq!(item["profileDigest"], before["items"][0]["profileDigest"]);
        assert_eq!(
            item["profileDigest"],
            text_digest_hex(&reg.current_digest(&id).unwrap())
        );
        let text = p.to_string();
        for bad in [
            "alice",
            "proj-secret",
            "acme",
            "clients",
            "third",
            "C:",
            "D:",
        ] {
            assert!(!text.contains(bad), "leaked {bad}");
        }

        // Sixteen labels of 64 bytes: an item stays far below the caps.
        let mut reg = ExecProfileRegistry::new();
        let mut spec = win_spec();
        spec.cwd_choices = (0..MAX_CWD_CHOICES).map(|i| format!(r"D:\w\{i}")).collect();
        let id = reg.create(spec, |_| false).unwrap();
        // Distinct: one label may not be on two folders.
        let label = |i: usize| format!("{}{i:x}", "a".repeat(63));
        reg.set_cwd_labels(&id, (0..MAX_CWD_CHOICES).map(label).collect())
            .unwrap();
        let full = ExecProfileListResult::from_registry(&reg, true);
        assert!(!full.truncated);
        let slots = &full.items[0].cwd_slots;
        assert_eq!(slots.len(), MAX_CWD_CHOICES);
        assert!(
            slots
                .iter()
                .enumerate()
                .all(|(i, s)| s.label.as_deref() == Some(label(i).as_str()))
        );
        assert!(serde_json::to_vec(&full.items[0]).unwrap().len() < 4096);
    }

    /// The caps: at most `max_items` items and `max_bytes` of item JSON; the rest is left out
    /// and said so.
    #[test]
    fn exec_profile_list_result_is_capped() {
        use crate::exec_profile::{ExecProfileRegistry, MAX_CWD_CHOICES, tests::win_spec};
        let mut reg = ExecProfileRegistry::new();
        let mut spec = win_spec();
        spec.name = "가".repeat(80);
        spec.cwd_choices = (0..MAX_CWD_CHOICES).map(|i| format!(r"D:\w\{i}")).collect();
        for _ in 0..(MAX_EXEC_PROFILE_LIST_ITEMS + 5) {
            reg.create(spec.clone(), |_| false).unwrap();
        }
        let full = ExecProfileListResult::from_registry(&reg, true);
        assert_eq!(full.items.len(), MAX_EXEC_PROFILE_LIST_ITEMS);
        assert!(full.truncated);
        let p = full.to_payload().unwrap();
        assert!(
            serde_json::to_vec(&p).unwrap().len() <= MAX_EXEC_PROFILE_LIST_BYTES + 64,
            "the whole payload stays near the byte cap"
        );
        assert_eq!(
            p["items"][0]["cwdSlots"].as_array().unwrap().len(),
            MAX_CWD_CHOICES
        );
        assert_eq!(p["items"][0]["cwdSlots"][15]["index"], 15);

        // The byte cap on its own.
        let one = serde_json::to_vec(&full.items[0]).unwrap().len() + 1 + AGENT_RESERVE;
        let few = ExecProfileListResult::capped(&reg, true, usize::MAX, one * 3);
        assert_eq!(few.items.len(), 3);
        assert!(few.truncated);
        let none = ExecProfileListResult::capped(&reg, true, usize::MAX, one - 1);
        assert!(none.items.is_empty());
        assert!(none.truncated);
        let fits = ExecProfileListResult::capped(&reg, true, 3, usize::MAX);
        assert_eq!(fits.items.len(), 3);
        assert!(fits.truncated);
        let empty = ExecProfileListResult::from_registry(&ExecProfileRegistry::new(), true);
        assert!(empty.items.is_empty());
        assert!(!empty.truncated);
    }

    #[test]
    fn profile_list_takes_an_empty_payload_only() {
        assert!(matches!(
            ok("profile.list", json!({})),
            RoomCommand::ProfileList
        ));
        assert_eq!(
            rejected("profile.list", json!({"all":true})),
            ErrorCode::ProtoInvalid
        );
    }
    #[test]
    fn duplicate_keys_rejected() {
        let cases: [&[u8]; 5] = [
            br#"{"type":"room.create","payload":{"profileId":"p1","profileId":"p2","name":"a"}}"#,
            br#"{"type":"room.create","type":"room.delete","payload":{"roomId":"r1"}}"#,
            br#"{"type":"x","payload":{"roomId":"r1","roomId":"r2"}}"#,
            br#"{"type":"x","payload":{"a":[{"k":1,"k":2}]}}"#,
            br#"{"type":"x","payload":{"roomId":"r1"}} trailing"#,
        ];
        for raw in cases {
            let payload = json!({"roomId":"r1"});
            assert_eq!(
                parse_room_command(raw, "room.delete", payload)
                    .unwrap_err()
                    .code,
                ErrorCode::ProtoInvalid,
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
        check_unique_keys(br#"{"a":{"k":1},"b":{"k":2},"c":[{"k":1},{"k":2}],"d":null}"#).unwrap();
    }

    #[test]
    fn id_fields_charset_enforced() {
        for kind in [
            "room.delete",
            "room.attach",
            "room.disconnect",
            "room.connect",
        ] {
            assert_eq!(
                rejected(kind, json!({"roomId":"r\u{1b}[31m"})),
                ErrorCode::ProtoInvalid
            );
            assert!(parse(kind, json!({"roomId":""})).is_err());
            assert!(parse(kind, json!({"roomId":"x".repeat(257)})).is_err());
        }
        assert!(parse("command.cancel", json!({"roomId":"r","requestId":"a b"})).is_err());
        assert!(
            parse(
                "secret.submit",
                json!({"attemptId":"a\n","field":"password","value":"x"})
            )
            .is_err()
        );
    }

    /// Owner decision 2026-12-02: the phone names a registered profile only. Any field that
    /// would pick or alter a connection target is an unknown field.
    #[test]
    fn room_create_takes_profile_id_only() {
        let base = valid_payloads().remove(0).1;
        match ok("room.create", base.clone()) {
            RoomCommand::RoomCreate(spec) => {
                assert_eq!(spec.profile_id, "prof-1");
                assert!(!spec.strict);
            }
            other => panic!("{other:?}"),
        }
        match ok("room.create", with(base.clone(), "strict", json!(true))) {
            RoomCommand::RoomCreate(spec) => assert!(spec.strict),
            other => panic!("{other:?}"),
        }
        for (k, x) in [
            ("host", json!("169.254.169.254")),
            ("port", json!(22)),
            ("user", json!("root")),
            ("target", json!({"user":"u","host":"h.example","port":22})),
            (
                "tunnel",
                json!({"user":"j","host":"jump.example","port":22,"authMethod":"password"}),
            ),
            ("kind", json!("ssh")),
            ("envLabel", json!("dev")),
            ("authMethod", json!("password")),
            ("keyId", json!("k1")),
            ("database", json!("shop")),
            ("readOnly", json!(true)),
            ("cwd", json!("/")),
        ] {
            assert_eq!(
                rejected("room.create", with(base.clone(), k, x)),
                ErrorCode::ProtoInvalid,
                "{k} must not be accepted from the phone"
            );
        }
        for (k, x) in [
            ("name", json!("")),
            ("name", json!("bad\u{202e}name")),
            ("profileId", json!("a b")),
            ("profileId", json!("")),
        ] {
            assert!(
                parse("room.create", with(base.clone(), k, x)).is_err(),
                "{k}"
            );
        }
    }

    #[test]
    fn input_submit_debug_redacts_text() {
        match ok(
            "input.submit",
            json!({"roomId":"r1","mode":"direct","text":"@c mysql -psecret123"}),
        ) {
            cmd @ RoomCommand::InputSubmit(_) => {
                let shown = format!("{cmd:?}");
                assert!(!shown.contains("secret123"), "{shown}");
                assert!(shown.contains("text_len"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn input_submit_limits() {
        let v = json!({"roomId":"r1","mode":"direct","text":"x"});
        assert!(parse("input.submit", with(v.clone(), "mode", json!("shell"))).is_err());
        assert!(parse("input.submit", with(v.clone(), "text", json!(""))).is_err());
        assert_eq!(
            rejected(
                "input.submit",
                with(
                    v.clone(),
                    "text",
                    json!("a".repeat(limits::MAX_INPUT_TEXT_BYTES + 1))
                )
            ),
            ErrorCode::ProtoTooLarge
        );
        ok(
            "input.submit",
            with(
                v.clone(),
                "text",
                json!("a".repeat(limits::MAX_INPUT_TEXT_BYTES)),
            ),
        );
        // L7: `export` is optional, a boolean, and only with `mode: direct`.
        match ok("input.submit", v.clone()) {
            RoomCommand::InputSubmit(i) => assert!(!i.export),
            other => panic!("{other:?}"),
        }
        match ok("input.submit", with(v.clone(), "export", json!(true))) {
            RoomCommand::InputSubmit(i) => assert!(i.export),
            other => panic!("{other:?}"),
        }
        assert!(parse("input.submit", with(v.clone(), "export", json!("yes"))).is_err());
        let query = with(v, "mode", json!("query"));
        assert!(parse("input.submit", with(query.clone(), "export", json!(true))).is_err());
        ok("input.submit", with(query, "export", json!(false)));
    }

    /// L8: a masked column has only the tag in every cell (no value, length or NULL), the
    /// column says so, and anything that doesn't line up is masked in full.
    #[test]
    fn mask_result_hides_value_length_and_null() {
        let col = |n: &str| DbColumn {
            name: n.into(),
            column_type: "VARCHAR".into(),
            masked: false,
        };
        let cell = |v: Option<&str>| match v {
            None => DbCell {
                t: "null",
                v: None,
                len: None,
                trunc: None,
            },
            Some(s) => DbCell {
                t: "str",
                v: Some(s.into()),
                len: Some(s.len() as u64),
                trunc: Some(false),
            },
        };
        let mut columns = vec![col("id"), col("password")];
        let mut rows = vec![
            vec![cell(Some("1")), cell(Some("hunter2"))],
            vec![cell(Some("2")), cell(None)],
            vec![cell(Some("3"))],
        ];
        mask_result(&mut columns, &mut rows, &[false, true]);
        assert!(!columns[0].masked && columns[1].masked);
        assert_eq!(rows[0][0], cell(Some("1")));
        assert_eq!(rows[0][1], DbCell::masked());
        assert_eq!(rows[1][1], DbCell::masked(), "NULL is not told apart");
        assert_eq!(
            rows[2],
            vec![DbCell::masked()],
            "a short row is masked in full"
        );
        let json = serde_json::to_value(&rows[0]).unwrap();
        assert_eq!(
            json,
            json!([{"t":"str","v":"1","len":1,"trunc":false},{"t":"masked"}])
        );
        let json = serde_json::to_value(&columns).unwrap();
        assert_eq!(
            json,
            json!([{"name":"id","type":"VARCHAR"},{"name":"password","type":"VARCHAR","masked":true}])
        );
        // A plan of the wrong length masks everything.
        let mut columns = vec![col("id")];
        let mut rows = vec![vec![cell(Some("1"))]];
        mask_result(&mut columns, &mut rows, &[]);
        assert!(columns[0].masked);
        assert_eq!(rows[0][0], DbCell::masked());
    }

    #[test]
    fn secret_submit_limits_and_redaction() {
        let v = json!({"attemptId":"a1","field":"password","value":"hunter2"});
        match ok("secret.submit", v.clone()) {
            RoomCommand::SecretSubmit(s) => {
                assert_eq!(s.value.as_str(), "hunter2");
                assert!(!format!("{s:?}").contains("hunter2"));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            rejected(
                "secret.submit",
                with(
                    v.clone(),
                    "value",
                    json!("a".repeat(limits::MAX_SECRET_VALUE_BYTES + 1))
                )
            ),
            ErrorCode::ProtoTooLarge
        );
        assert!(parse("secret.submit", with(v, "value", json!(5))).is_err());
    }

    #[test]
    fn approval_sign_base64_strict() {
        let v = json!({"challengeId":"ch-1","signature":sig_b64()});
        let sig = v["signature"].as_str().unwrap().to_owned();
        let unpadded = sig.trim_end_matches('=').to_owned();
        if unpadded != sig {
            assert!(
                parse(
                    "approval.sign",
                    with(v.clone(), "signature", json!(unpadded))
                )
                .is_err()
            );
        }
        let urlsafe = sig.replace('+', "-").replace('/', "_");
        if urlsafe != sig {
            assert!(
                parse(
                    "approval.sign",
                    with(v.clone(), "signature", json!(urlsafe))
                )
                .is_err()
            );
        }
        let long = STANDARD.encode([0x30u8; 73]);
        assert!(parse("approval.sign", with(v.clone(), "signature", json!(long))).is_err());
        assert!(parse("approval.sign", with(v.clone(), "signature", json!(""))).is_err());
        assert!(parse("approval.sign", with(v, "signature", json!(" AAAA"))).is_err());
    }

    #[test]
    fn approval_key_enroll_strict() {
        let k = TestKey::new();
        let mut spki = k.spki();
        spki[26] = 0x03;
        let v =
            json!({"spkiDer":STANDARD.encode(&spki),"popSignature":STANDARD.encode(k.sign(b"x"))});
        assert!(parse("approvalKey.enroll", v).is_err(), "compressed point");
        let v = json!({"spkiDer":STANDARD.encode([0u8; 3]),"popSignature":STANDARD.encode(k.sign(b"x"))});
        assert!(parse("approvalKey.enroll", v).is_err());
    }

    #[test]
    fn challenge_event_shape() {
        use crate::challenge::{ChallengeBook, ChallengeKind, sha256};
        use crate::clock::ManualClock;
        use std::sync::Arc;
        let clock = Arc::new(ManualClock::new(1_796_169_600_000));
        let mut book = ChallengeBook::new(clock);
        let reg = crate::challenge::tests::registry();
        let b = ChallengeBinding {
            bridge_id: "00000000-0000-4000-8000-000000000001".into(),
            device_id: "dev-a".into(),
            request_id: "req-1".into(),
            kind: ChallengeKind::DbQuery,
            room_id: "r1".into(),
            session_id: "s1".into(),
            generation: 1,
            target: "support@host.example:22".into(),
            profile_id: "prof-1".into(),
            profile_digest: reg.current_digest("prof-1").unwrap(),
            cwd: String::new(),
            key_id: None,
            key_fingerprint: None,
            host_key: Some("SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into()),
            text_digest: sha256(b"DELETE FROM t"),
        };
        let issued = book.issue(b.clone(), "DELETE FROM t", &reg).unwrap();
        let ev = ApprovalChallenge::new(&b, &issued, "DELETE FROM t");
        let p = ev.to_payload().unwrap();
        assert_eq!(ApprovalChallenge::TYPE, "approval.challenge");
        assert_eq!(p["v"], 1);
        assert_eq!(p["kind"], "db.query");
        assert_eq!(p["expiresAt"], "2026-12-02T00:00:30.000Z");
        assert_eq!(p["nonce"].as_str().unwrap().len(), 43);
        assert!(p.get("keyId").is_none());
        assert!(p.get("keyFingerprint").is_none());
        assert_eq!(
            p["hostKey"],
            "SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
        );
        assert!(p["textDigest"].as_str().unwrap().starts_with("sha256:"));
        assert_eq!(p["profileId"], "prof-1");
        assert_eq!(p["profileDigest"].as_str().unwrap().len(), 71);
    }
}
