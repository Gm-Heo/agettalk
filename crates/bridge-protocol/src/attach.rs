//! Phone attachments to an AI chat room (PROTOCOL §12.2 `attach.*`, design
//! `docs/design/attachments.md` §3): the command payloads, their limits and the error codes.
//!
//! The payloads are group frames ([`crate::GROUP_COMMAND_TYPES`]): the daemon decodes them with
//! these types (`deny_unknown_fields`) from the raw frame (duplicate keys refused there). Every
//! value here is data: the phone's file name never becomes a path or an extension, its `kind`
//! and `textType` only choose which byte check the Bridge runs.

use serde::Deserialize;

/// `attach.begin`, `attach.part`, `attach.cancel`, `attach.thumb`, `attach.get`.
pub const ATTACH_COMMAND_TYPES: [&str; 5] = [
    "attach.begin",
    "attach.part",
    "attach.cancel",
    "attach.thumb",
    "attach.get",
];

/// Raw bytes in one `attach.part` (its base64 is about 171 KiB, inside the 256 KiB frame).
pub const ATTACH_PART_BYTES: usize = 128 * 1024;
/// Raw bytes in one `attach.get.result` (as `image.get`).
pub const ATTACH_GET_PART_BYTES: usize = 144 * 1024;
/// The phone's thumbnail (a JPEG), at most.
pub const ATTACH_THUMB_BYTES: usize = 64 * 1024;
/// The phone's file name, at most (bytes; data only).
pub const ATTACH_NAME_BYTES: usize = 255;
/// Attachments of one `message.send`.
pub const MAX_ATTACHMENTS_PER_MESSAGE: usize = 10;

/// Every `attach.*` error code (PROTOCOL §12.4). Besides these the commands answer the usual
/// `emergency.locked`, `history.unavailable`, `perm.denied`, `rate.limited`, `proto.invalid`.
pub const ATTACH_ERROR_CODES: [&str; 18] = [
    "attach.disabled",
    "attach.denied",
    "attach.type",
    "attach.too_large",
    "attach.dimensions",
    "attach.hash",
    "attach.offset",
    "attach.unknown",
    "attach.not_ready",
    "attach.too_many",
    "attach.quota",
    "attach.disk",
    "attach.busy",
    "attach.folder",
    "attach.write",
    "attach.with_secret",
    "attach.with_command",
    "attach.changed",
];

/// What the phone says it sends: only chooses the Bridge's byte check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttachKind {
    Image,
    Text,
    Pdf,
    Video,
}

impl AttachKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AttachKind::Image => "image",
            AttachKind::Text => "text",
            AttachKind::Pdf => "pdf",
            AttachKind::Video => "video",
        }
    }
}

/// A text attachment's extension, as the phone asks for it (`json` that does not parse is
/// stored as `txt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextType {
    Md,
    Txt,
    Json,
    Csv,
}

/// `thumb` of `attach.begin`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachThumb {
    /// Standard base64 of a JPEG of at most [`ATTACH_THUMB_BYTES`].
    pub data: String,
}

/// `attach.begin {roomId, clientUploadId, kind, name, bytes, sha256, textType?, thumb?,
/// durationMs?}`. `Debug` leaves the name and the thumbnail out.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AttachBegin {
    pub room_id: String,
    pub client_upload_id: String,
    pub kind: AttachKind,
    pub name: String,
    pub bytes: u64,
    /// `sha256:` and 64 lowercase hex digits.
    pub sha256: String,
    #[serde(default)]
    pub text_type: Option<TextType>,
    #[serde(default)]
    pub thumb: Option<AttachThumb>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
}

impl std::fmt::Debug for AttachBegin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachBegin")
            .field("room_id", &self.room_id)
            .field("kind", &self.kind)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// `attach.part {roomId, uploadId, offset, data}`. `Debug` shows the data's length only.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AttachPart {
    pub room_id: String,
    pub upload_id: String,
    pub offset: u64,
    /// Standard base64 of at most [`ATTACH_PART_BYTES`].
    pub data: String,
}

impl std::fmt::Debug for AttachPart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachPart")
            .field("upload_id", &self.upload_id)
            .field("offset", &self.offset)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// `attach.cancel {roomId, uploadId}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AttachCancel {
    pub room_id: String,
    pub upload_id: String,
}

/// `attach.thumb {roomId, attachmentId}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AttachThumbGet {
    pub room_id: String,
    pub attachment_id: String,
}

/// `attach.get {roomId, attachmentId, part}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AttachGet {
    pub room_id: String,
    pub attachment_id: String,
    #[serde(default)]
    pub part: u32,
}

/// `sha256:` and 64 lowercase hex digits: the digest's bytes.
pub fn parse_sha256(s: &str) -> Option<[u8; 32]> {
    let hex = s.strip_prefix("sha256:")?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// The wire form of a digest (`sha256:` + lowercase hex).
pub fn sha256_text(d: &[u8; 32]) -> String {
    let mut s = String::with_capacity(7 + 64);
    s.push_str("sha256:");
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn begin_is_strict() {
        let ok = json!({"roomId": "grp-1", "clientUploadId": "u-1", "kind": "image",
            "name": "IMG_1.jpg", "bytes": 10, "sha256": format!("sha256:{}", "a".repeat(64))});
        let b: AttachBegin = serde_json::from_value(ok.clone()).unwrap();
        assert_eq!(b.kind, AttachKind::Image);
        assert!(!format!("{b:?}").contains("IMG_1"));
        for (k, v) in [
            ("path", json!("C:\\x")),
            ("mime", json!("image/png")),
            ("kind", json!("exe")),
            ("textType", json!("html")),
        ] {
            let mut bad = ok.clone();
            bad[k] = v;
            assert!(serde_json::from_value::<AttachBegin>(bad).is_err(), "{k}");
        }
        let p: AttachPart = serde_json::from_value(
            json!({"roomId": "g", "uploadId": "att-1", "offset": 0, "data": "AAAA"}),
        )
        .unwrap();
        assert!(!format!("{p:?}").contains("AAAA"));
        let g: AttachGet =
            serde_json::from_value(json!({"roomId": "g", "attachmentId": "att-1"})).unwrap();
        assert_eq!(g.part, 0);
    }

    #[test]
    fn digests_round_trip_and_refuse_other_forms() {
        let d = [0xabu8; 32];
        let t = sha256_text(&d);
        assert_eq!(parse_sha256(&t), Some(d));
        for bad in [
            "",
            "sha256:",
            "sha256:ABAB",
            &format!("sha256:{}", "A".repeat(64)),
            &format!("sha1:{}", "a".repeat(64)),
            &format!("sha256:{}", "a".repeat(63)),
        ] {
            assert_eq!(parse_sha256(bad), None, "{bad}");
        }
    }
}
