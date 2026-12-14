//! The index of the files the phone attached to an AI chat room's messages (design
//! `attachments.md` §7, SEC-ATT-*) in `history.db` (schema version 3).
//!
//! * **Table:** `attachment`, one row per attachment: its id, room and time in plain (for the
//!   lookups, the room's deletion and the retention period), everything else in a record sealed
//!   exactly like an event's ([`Sealer`], bound to the store, the table and the row), and the
//!   phone's small thumbnail sealed on its own (another table name in the seal). Every read
//!   checks the plain columns against the opened record ([`HistoryError::Corrupt`]).
//! * **Never the file:** the file itself is in the room's folder (`uploads/`); the row holds where
//!   (relative to the room folder), its size, digest and file ID, so a read-back can tell a file
//!   that changed. Never the bytes.
//! * **Deletion:** with the room's events ([`History::clear_room`], [`History::clear_room_with`])
//!   and by age with [`History::trim_before`]; the files in the room folder stay.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::images::TxError;
use super::{Db, History, HistoryError, SEAL_SCHEMA, room_id_ok};
use crate::db::{self, DbError};
use crate::exec_profiles::FileIdRecord;
use crate::seal::Sealer;

/// The kinds of attachments.
pub const ATTACHMENT_KINDS: [&str; 4] = ["image", "text", "pdf", "video"];
/// The phone's thumbnail (a JPEG), at most.
pub const MAX_ATTACHMENT_THUMB_BYTES: usize = 64 << 10;
/// A relative path or a display name, at most (bytes).
const MAX_TEXT: usize = 1024;

const TABLE: &str = "history.attachment";
const THUMB_TABLE: &str = "history.attachment_thumb";

/// Schema version 3: the attachment index. `db::check_objects` refuses anything else.
pub(super) const V3: db::Step = &[
    (
        "attachment",
        "CREATE TABLE attachment (attachment_id TEXT PRIMARY KEY NOT NULL, \
         room_id TEXT NOT NULL, at INTEGER NOT NULL, body BLOB NOT NULL, thumb BLOB)",
    ),
    (
        "attachment_room",
        "CREATE INDEX attachment_room ON attachment (room_id)",
    ),
];

/// One attachment of a room's message: where the Bridge put it and what it is.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentRecord {
    pub room_id: String,
    pub attachment_id: String,
    /// The device that uploaded it.
    pub device_id: String,
    /// One of [`ATTACHMENT_KINDS`].
    pub kind: String,
    pub mime: String,
    /// Relative to the room folder, `/` between names (`uploads/…`).
    pub rel_path: String,
    /// The name the phone showed (data only, cleaned for display).
    pub display_name: String,
    pub bytes: u64,
    /// `sha256:` and lowercase hex.
    pub sha256: String,
    pub file_id: FileIdRecord,
    #[serde(default)]
    pub width: Option<u32>,
    #[serde(default)]
    pub height: Option<u32>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    /// Whether a thumbnail is stored.
    pub thumb: bool,
    /// Unix seconds (retention by age).
    pub at: i64,
}

impl std::fmt::Debug for AttachmentRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachmentRecord")
            .field("attachment_id", &self.attachment_id)
            .field("kind", &self.kind)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

/// An attachment to index, with its thumbnail (when the phone sent one).
#[derive(Clone, PartialEq, Eq)]
pub struct NewAttachment {
    /// `thumb` is set from [`NewAttachment::thumb`].
    pub record: AttachmentRecord,
    pub thumb: Option<Vec<u8>>,
}

impl std::fmt::Debug for NewAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAttachment")
            .field("record", &self.record)
            .field("thumb", &self.thumb.as_ref().map(Vec::len))
            .finish()
    }
}

fn record_ok(r: &AttachmentRecord) -> bool {
    room_id_ok(&r.room_id)
        && room_id_ok(&r.attachment_id)
        && room_id_ok(&r.device_id)
        && ATTACHMENT_KINDS.contains(&r.kind.as_str())
        && !r.mime.is_empty()
        && r.mime.len() <= 64
        && !r.rel_path.is_empty()
        && r.rel_path.len() <= MAX_TEXT
        && r.display_name.len() <= MAX_TEXT
        && r.sha256.len() <= 80
}

/// Version 2 to 3 (the attachment table), in one transaction, on a file that has exactly the
/// version 2 objects. Anything else of a version 2 file is [`DbError::Corrupt`]. Other versions
/// are left to `read_facts` (a version 1 file is brought to 2 first, `images::upgrade`).
pub(super) fn upgrade(conn: &Connection) -> Result<(), DbError> {
    let version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != 2 {
        return Ok(());
    }
    db::check_objects(conn, &[super::V1, super::images::V2])?;
    let tx = conn.unchecked_transaction()?;
    for (_, sql) in V3 {
        tx.execute_batch(sql)?;
    }
    tx.pragma_update(None, "user_version", 3u32)?;
    tx.commit()?;
    Ok(())
}

/// Delete the attachment rows of `room_id`. Inside the caller's transaction.
pub(super) fn delete_room_attachments(c: &Connection, room_id: &str) -> Result<(), DbError> {
    c.execute("DELETE FROM attachment WHERE room_id = ?1", params![room_id])?;
    Ok(())
}

fn read_row(
    c: &Connection,
    sealer: &Sealer,
    room_id: &str,
    id: &str,
) -> Result<Option<(AttachmentRecord, Option<Vec<u8>>)>, HistoryError> {
    let row: Option<(String, i64, Vec<u8>, Option<Vec<u8>>)> = c
        .query_row(
            "SELECT room_id, at, body, thumb FROM attachment WHERE attachment_id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(|e| HistoryError::Read(DbError::from(e).to_string()))?;
    let Some((room, at, body, thumb)) = row else {
        return Ok(None);
    };
    let bad = || HistoryError::Corrupt(format!("attachment {id} fails its seal"));
    let plain = sealer
        .open(SEAL_SCHEMA, TABLE, id, &body)
        .map_err(|_| bad())?;
    let rec: AttachmentRecord = serde_json::from_slice(&plain).map_err(|_| bad())?;
    if rec.room_id != room
        || rec.attachment_id != id
        || rec.at != at
        || rec.thumb != thumb.is_some()
        || !record_ok(&rec)
    {
        return Err(bad());
    }
    // Another room's attachment is none of this one.
    if rec.room_id != room_id {
        return Ok(None);
    }
    let thumb = match thumb {
        Some(t) => Some(
            sealer
                .open(SEAL_SCHEMA, THUMB_TABLE, id, &t)
                .map_err(|_| bad())?
                .to_vec(),
        ),
        None => None,
    };
    Ok(Some((rec, thumb)))
}

impl Db {
    fn put_attachment(&mut self, a: &NewAttachment) -> Result<(), HistoryError> {
        let mut rec = a.record.clone();
        rec.thumb = a.thumb.is_some();
        self.image_write(|tx, sealer| {
            let taken: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM attachment WHERE attachment_id = ?1",
                    params![rec.attachment_id],
                    |r| r.get(0),
                )
                .optional()?;
            if taken.is_some() {
                return Err(TxError::Refused("the attachment id is taken"));
            }
            let plain = Zeroizing::new(serde_json::to_vec(&rec).map_err(|_| {
                TxError::Refused("the attachment record")
            })?);
            let seal_err = |_| TxError::Db(DbError::Encode("sealing failed"));
            let body = sealer
                .seal(SEAL_SCHEMA, TABLE, &rec.attachment_id, &plain)
                .map_err(seal_err)?;
            let thumb = match &a.thumb {
                Some(t) => Some(
                    sealer
                        .seal(SEAL_SCHEMA, THUMB_TABLE, &rec.attachment_id, t)
                        .map_err(seal_err)?,
                ),
                None => None,
            };
            tx.execute(
                "INSERT INTO attachment (attachment_id, room_id, at, body, thumb) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![rec.attachment_id, rec.room_id, rec.at, body, thumb],
            )?;
            Ok(())
        })
    }

    /// Attachment rows older than `cutoff` (Unix seconds) go (the retention period). How many.
    pub(super) fn trim_attachments_before(&mut self, cutoff: i64) -> Result<u64, HistoryError> {
        let old: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM attachment WHERE at < ?1",
                params![cutoff],
                |r| r.get(0),
            )
            .map_err(|e| HistoryError::Read(DbError::from(e).to_string()))?;
        if old == 0 {
            return Ok(0);
        }
        self.image_write(|tx, _| {
            let n = tx.execute("DELETE FROM attachment WHERE at < ?1", params![cutoff])?;
            Ok(n as u64)
        })
    }
}

impl History {
    /// Index an attachment the Bridge placed in a room folder (`message.send{attachments}`),
    /// **before** the room's `message.user` naming it is sent. A taken id is refused.
    pub async fn put_attachment(&self, a: NewAttachment) -> Result<(), HistoryError> {
        if !record_ok(&a.record) {
            return Err(HistoryError::Refused("malformed attachment"));
        }
        if a
            .thumb
            .as_ref()
            .is_some_and(|t| t.is_empty() || t.len() > MAX_ATTACHMENT_THUMB_BYTES)
        {
            return Err(HistoryError::Refused("the thumbnail size is out of range"));
        }
        self.run(move |db| db.put_attachment(&a)).await
    }

    /// The attachment `id` of `room_id` (its thumbnail left out). `None`: not in this room
    /// (never indexed, deleted, trimmed, another room's).
    pub async fn attachment(
        &self,
        room_id: &str,
        id: &str,
    ) -> Result<Option<AttachmentRecord>, HistoryError> {
        if !room_id_ok(room_id) || !room_id_ok(id) {
            return Err(HistoryError::Refused("malformed id"));
        }
        let (room, id) = (room_id.to_owned(), id.to_owned());
        self.run(move |db| Ok(read_row(&db.conn, &db.sealer, &room, &id)?.map(|(r, _)| r)))
            .await
    }

    /// The thumbnail of the attachment `id` of `room_id`. `None`: no such attachment in this
    /// room, or it has no thumbnail.
    pub async fn attachment_thumb(
        &self,
        room_id: &str,
        id: &str,
    ) -> Result<Option<Vec<u8>>, HistoryError> {
        if !room_id_ok(room_id) || !room_id_ok(id) {
            return Err(HistoryError::Refused("malformed id"));
        }
        let (room, id) = (room_id.to_owned(), id.to_owned());
        self.run(move |db| Ok(read_row(&db.conn, &db.sealer, &room, &id)?.and_then(|(_, t)| t)))
            .await
    }

    /// Delete the attachment row `id` of `room_id` (one indexed for a message that was then
    /// never sent). `true` when it was there; another room's is left alone.
    pub async fn delete_attachment(&self, room_id: &str, id: &str) -> Result<bool, HistoryError> {
        if !room_id_ok(room_id) || !room_id_ok(id) {
            return Err(HistoryError::Refused("malformed id"));
        }
        let (room, id) = (room_id.to_owned(), id.to_owned());
        self.run(move |db| {
            db.image_write(|tx, _| {
                let n = tx.execute(
                    "DELETE FROM attachment WHERE attachment_id = ?1 AND room_id = ?2",
                    params![id, room],
                )?;
                Ok(n > 0)
            })
        })
        .await
    }
}
