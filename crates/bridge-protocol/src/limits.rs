//! Protocol limits (PROTOCOL.md §3). Changing these is a protocol change.

/// Current protocol version. Other versions are rejected.
pub const PROTOCOL_VERSION: u32 = 1;
/// Maximum size of a single WebSocket text frame / JSON document.
pub const MAX_FRAME_BYTES: usize = 256 * 1024;
/// Maximum JSON nesting depth (objects + arrays) of a client document.
pub const MAX_JSON_DEPTH: usize = 16;
/// Maximum size of free text fields (message body, interaction text).
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// Maximum size of identifier-like fields (ids, type, digests, op names).
pub const MAX_ID_BYTES: usize = 256;
/// Maximum size of short human-readable names (room/device names).
pub const MAX_NAME_BYTES: usize = 256;
/// Maximum size of a base64 CSR in a pairing request.
pub const MAX_CSR_B64_BYTES: usize = 8 * 1024;
/// Maximum size of a pairing HTTP request body.
pub const MAX_PAIRING_BODY_BYTES: usize = 16 * 1024;
/// Length of 32 bytes in base64url without padding (pairing nonces and commitment).
pub const B64URL_32_LEN: usize = 43;
