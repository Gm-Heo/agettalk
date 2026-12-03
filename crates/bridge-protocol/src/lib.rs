//! AGETTALK wire protocol (docs/PROTOCOL.md is the normative contract).
//!
//! Untrusted input flows through [`validate::parse_client_frame`] which enforces, in order:
//! frame size -> JSON nesting depth (byte scan, *before* full deserialization) ->
//! strict envelope schema (`deny_unknown_fields`) -> known `type` -> strict payload schema ->
//! field length / charset limits.

pub mod error;
pub mod limits;
pub mod messages;
pub mod pairing;
pub mod text;
pub mod validate;

pub use error::{ErrorCode, ProtocolError, close_code};
pub use messages::{
    ClientCommand, ClientEnvelope, ParsedCommand, ROOM_COMMAND_TYPES, RoomFrame, SECRET_SUBMIT,
    ServerEvent, scrub_strings,
};
pub use validate::{check_json_depth, parse_client_frame};
