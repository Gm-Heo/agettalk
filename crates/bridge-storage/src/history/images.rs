//! Images an agent posted to an AI chat room (MCP `send_image`, design `ai-talk-group.md` §6.3,
//! SEC-TALK-18) in `history.db` (schema version 2).
//!
//! * **Tables:** `image` (one row per image: id, room, order, time, size and a sealed record of
//!   them with the type) and `image_part` (the bytes in parts of [`IMAGE_PART_BYTES`], each sealed
//!   on its own, so one `image.get` reads and opens one part, never the whole image). Every body is
//!   sealed exactly like an event's ([`Sealer`], AES-256-GCM inside SQLCipher), bound to the store,
//!   the table and its row (the part's: the image id and the part number). The plain columns are
//!   for the indexes and the limits only, and every read checks them against the opened record
//!   ([`HistoryError::Corrupt`] when they differ).
//! * **Never in an event:** the room's `message.image` event carries the id, type, size and
//!   dimensions only; a replay or a history page never holds image bytes.
//! * **Limits:** per room [`MAX_ROOM_IMAGES`] and [`MAX_ROOM_IMAGE_BYTES`], in all
//!   [`MAX_TOTAL_IMAGE_BYTES`]; the oldest go first, in the commit that went over.
//! * **Deletion:** with the room's events ([`History::clear_room`], [`History::clear_room_with`]:
//!   a room's deletion and a history clear), and by age with [`History::trim_before`].
//! * **Failures:** as the task writes (`tasks.rs`): a failure before `commit` is
//!   [`HistoryError::NotSaved`]; a failure of `commit` itself stops the history.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{Db, History, HistoryError, HistoryFault, SEAL_SCHEMA, WriteFailure, commit, room_id_ok};
use crate::db::{self, DbError};
use crate::seal::Sealer;

/// The image types an agent may post (detected by their bytes, never by a name).
pub const IMAGE_MIMES: [&str; 4] = ["image/png", "image/jpeg", "image/gif", "image/webp"];
/// The largest image (raw bytes).
pub const MAX_IMAGE_BYTES: usize = 5 << 20;
/// One part of an image: what one `image.get.result` carries. Its base64 (192 KiB) and the
/// envelope stay well below the 256 KiB WebSocket frame (PROTOCOL §3).
pub const IMAGE_PART_BYTES: usize = 144 << 10;
/// Parts of the largest image.
pub const MAX_IMAGE_PARTS: u32 = MAX_IMAGE_BYTES.div_ceil(IMAGE_PART_BYTES) as u32;
/// Images kept per room; the oldest go first.
pub const MAX_ROOM_IMAGES: u64 = 200;
/// Raw image bytes kept per room; the oldest go first.
pub const MAX_ROOM_IMAGE_BYTES: u64 = 200 << 20;
/// Raw image bytes kept in all; the oldest of every room go first.
pub const MAX_TOTAL_IMAGE_BYTES: u64 = 1 << 30;

const IMAGE_TABLE: &str = "history.image";
const PART_TABLE: &str = "history.image_part";

/// Schema version 2: the image tables. `db::check_objects` refuses anything else.
pub(super) const V2: db::Step = &[
    (
        "image",
        "CREATE TABLE image (image_id TEXT PRIMARY KEY NOT NULL, room_id TEXT NOT NULL, \
         n INTEGER NOT NULL, at INTEGER NOT NULL, bytes INTEGER NOT NULL, body BLOB NOT NULL)",
    ),
    ("image_room", "CREATE INDEX image_room ON image (room_id, n)"),
    (
        "image_part",
        "CREATE TABLE image_part (image_id TEXT NOT NULL, part INTEGER NOT NULL, \
         body BLOB NOT NULL, PRIMARY KEY (image_id, part))",
    ),
];

/// An image to store. The caller checked what it is (type by its bytes, dimensions); the store
/// checks the type name, the size and the ids again.
#[derive(Clone, PartialEq, Eq)]
pub struct NewImage {
    pub room_id: String,
    pub image_id: String,
    /// One of [`IMAGE_MIMES`].
    pub mime: String,
    pub bytes: Vec<u8>,
    /// Unix seconds (retention by age).
    pub at: i64,
}

impl std::fmt::Debug for NewImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewImage")
            .field("image_id", &self.image_id)
            .field("bytes", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// One part of a stored image.
#[derive(Clone, PartialEq, Eq)]
pub struct ImagePart {
    pub mime: String,
    /// The whole image's size.
    pub bytes: u64,
    pub parts: u32,
    pub part: u32,
    pub data: Vec<u8>,
}

impl std::fmt::Debug for ImagePart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImagePart")
            .field("part", &self.part)
            .field("parts", &self.parts)
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// The sealed record of an image row.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageRecord {
    room: String,
    mime: String,
    bytes: u64,
    parts: u32,
    at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ImageLimits {
    pub(crate) room_images: u64,
    pub(crate) room_bytes: u64,
    pub(crate) total_bytes: u64,
}

impl Default for ImageLimits {
    fn default() -> Self {
        Self {
            room_images: MAX_ROOM_IMAGES,
            room_bytes: MAX_ROOM_IMAGE_BYTES,
            total_bytes: MAX_TOTAL_IMAGE_BYTES,
        }
    }
}

pub(super) enum TxError {
    Refused(&'static str),
    Corrupt(String),
    Db(DbError),
}

impl From<rusqlite::Error> for TxError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Db(DbError::from(e))
    }
}

impl From<DbError> for TxError {
    fn from(e: DbError) -> Self {
        Self::Db(e)
    }
}

fn part_row(image_id: &str, part: u32) -> String {
    format!("{part}:{}:{image_id}", image_id.len())
}

fn parts_of(len: usize) -> u32 {
    u32::try_from(len.div_ceil(IMAGE_PART_BYTES)).unwrap_or(u32::MAX)
}

fn to_i64(v: u64) -> Result<i64, TxError> {
    i64::try_from(v).map_err(|_| TxError::Refused("number out of range"))
}

/// Version 1 to 2 (the image tables), in one transaction, on a file that has exactly the
/// version 1 objects. Anything else of a version 1 file is [`DbError::Corrupt`] (set aside as
/// damaged by the caller). Other versions are left to `read_facts`.
pub(super) fn upgrade(conn: &Connection) -> Result<(), DbError> {
    let version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != 1 {
        return Ok(());
    }
    db::check_objects(conn, &[super::V1])?;
    let tx = conn.unchecked_transaction()?;
    for (_, sql) in V2 {
        tx.execute_batch(sql)?;
    }
    tx.pragma_update(None, "user_version", 2u32)?;
    tx.commit()?;
    Ok(())
}

/// Delete the images of `room_id` (and their parts). Inside the caller's transaction.
pub(super) fn delete_room_images(c: &Connection, room_id: &str) -> Result<(), DbError> {
    c.execute(
        "DELETE FROM image_part WHERE image_id IN (SELECT image_id FROM image WHERE room_id = ?1)",
        params![room_id],
    )?;
    c.execute("DELETE FROM image WHERE room_id = ?1", params![room_id])?;
    Ok(())
}

fn delete_image(c: &Connection, image_id: &str) -> Result<(), DbError> {
    c.execute(
        "DELETE FROM image_part WHERE image_id = ?1",
        params![image_id],
    )?;
    c.execute("DELETE FROM image WHERE image_id = ?1", params![image_id])?;
    Ok(())
}

/// The oldest images of `room_id` while it is over its limits, then the oldest of all while the
/// total is over. Counts what went.
fn trim_images(c: &Connection, room_id: &str, limits: ImageLimits) -> Result<u64, DbError> {
    let mut dropped = 0;
    let (mut count, mut bytes): (i64, i64) = c.query_row(
        "SELECT COUNT(*), COALESCE(SUM(bytes), 0) FROM image WHERE room_id = ?1",
        params![room_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let over = |n: i64, b: i64| {
        u64::try_from(n).unwrap_or(u64::MAX) > limits.room_images
            || u64::try_from(b).unwrap_or(u64::MAX) > limits.room_bytes
    };
    if over(count, bytes) {
        let oldest: Vec<(String, i64)> = {
            let mut q =
                c.prepare("SELECT image_id, bytes FROM image WHERE room_id = ?1 ORDER BY n")?;
            q.query_map(params![room_id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?
        };
        for (id, b) in oldest {
            if !over(count, bytes) {
                break;
            }
            delete_image(c, &id)?;
            count -= 1;
            bytes -= b;
            dropped += 1;
        }
    }
    let mut total: i64 =
        c.query_row("SELECT COALESCE(SUM(bytes), 0) FROM image", [], |r| r.get(0))?;
    if u64::try_from(total).unwrap_or(u64::MAX) > limits.total_bytes {
        let oldest: Vec<(String, i64)> = {
            let mut q = c.prepare("SELECT image_id, bytes FROM image ORDER BY n")?;
            q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?
        };
        for (id, b) in oldest {
            if u64::try_from(total).unwrap_or(u64::MAX) <= limits.total_bytes {
                break;
            }
            delete_image(c, &id)?;
            total -= b;
            dropped += 1;
        }
    }
    Ok(dropped)
}

fn put_in(
    tx: &Transaction<'_>,
    sealer: &Sealer,
    img: &NewImage,
    limits: ImageLimits,
) -> Result<u64, TxError> {
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM image WHERE image_id = ?1",
            params![img.image_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_some() {
        return Err(TxError::Refused("the image id is taken"));
    }
    let n: i64 = tx.query_row("SELECT COALESCE(MAX(n), 0) + 1 FROM image", [], |r| r.get(0))?;
    let parts = parts_of(img.bytes.len());
    let rec = ImageRecord {
        room: img.room_id.clone(),
        mime: img.mime.clone(),
        bytes: img.bytes.len() as u64,
        parts,
        at: img.at,
    };
    let plain = Zeroizing::new(
        serde_json::to_vec(&rec).map_err(|_| TxError::Refused("the image record"))?,
    );
    let body = sealer
        .seal(SEAL_SCHEMA, IMAGE_TABLE, &img.image_id, &plain)
        .map_err(|_| TxError::Db(DbError::Encode("sealing failed")))?;
    tx.execute(
        "INSERT INTO image (image_id, room_id, n, at, bytes, body) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            img.image_id,
            img.room_id,
            n,
            img.at,
            to_i64(rec.bytes)?,
            body
        ],
    )?;
    let mut insert =
        tx.prepare("INSERT INTO image_part (image_id, part, body) VALUES (?1, ?2, ?3)")?;
    for (i, chunk) in img.bytes.chunks(IMAGE_PART_BYTES).enumerate() {
        let part = u32::try_from(i).map_err(|_| TxError::Refused("too many parts"))?;
        let sealed = sealer
            .seal(SEAL_SCHEMA, PART_TABLE, &part_row(&img.image_id, part), chunk)
            .map_err(|_| TxError::Db(DbError::Encode("sealing failed")))?;
        insert.execute(params![img.image_id, part, sealed])?;
    }
    drop(insert);
    // The new image itself is never what goes (it is the newest), unless it alone is over.
    Ok(trim_images(tx, &img.room_id, limits)?)
}

fn read_part(
    c: &Connection,
    sealer: &Sealer,
    room_id: &str,
    image_id: &str,
    part: u32,
) -> Result<Option<ImagePart>, TxError> {
    let row: Option<(String, i64, i64, Vec<u8>)> = c
        .query_row(
            "SELECT room_id, at, bytes, body FROM image WHERE image_id = ?1",
            params![image_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((room, at, bytes, body)) = row else {
        return Ok(None);
    };
    let bad = || TxError::Corrupt(format!("image {image_id} fails its seal"));
    let plain = sealer
        .open(SEAL_SCHEMA, IMAGE_TABLE, image_id, &body)
        .map_err(|_| bad())?;
    let rec: ImageRecord = serde_json::from_slice(&plain).map_err(|_| bad())?;
    if rec.room != room
        || rec.at != at
        || i64::try_from(rec.bytes).ok() != Some(bytes)
        || !IMAGE_MIMES.contains(&rec.mime.as_str())
        || rec.parts != parts_of(usize::try_from(rec.bytes).unwrap_or(usize::MAX))
    {
        return Err(bad());
    }
    // Another room's image is no image of this one.
    if rec.room != room_id {
        return Ok(None);
    }
    if part >= rec.parts {
        return Err(TxError::Refused("no such part"));
    }
    let sealed: Option<Vec<u8>> = c
        .query_row(
            "SELECT body FROM image_part WHERE image_id = ?1 AND part = ?2",
            params![image_id, part],
            |r| r.get(0),
        )
        .optional()?;
    let Some(sealed) = sealed else {
        return Err(TxError::Corrupt(format!("image {image_id} misses a part")));
    };
    let data = sealer
        .open(SEAL_SCHEMA, PART_TABLE, &part_row(image_id, part), &sealed)
        .map_err(|_| bad())?;
    let want = if part + 1 == rec.parts {
        usize::try_from(rec.bytes).unwrap_or(usize::MAX) - (rec.parts as usize - 1) * IMAGE_PART_BYTES
    } else {
        IMAGE_PART_BYTES
    };
    if data.len() != want {
        return Err(bad());
    }
    Ok(Some(ImagePart {
        mime: rec.mime,
        bytes: rec.bytes,
        parts: rec.parts,
        part,
        data: data.to_vec(),
    }))
}

impl Db {
    /// One write transaction of the image tables (the task writes' failure rules).
    pub(super) fn image_write<T>(
        &mut self,
        f: impl FnOnce(&Transaction<'_>, &Sealer) -> Result<T, TxError>,
    ) -> Result<T, HistoryError> {
        if let Some(why) = &self.stopped {
            return Err(HistoryError::Stopped(why.clone()));
        }
        let fault = self.fault.clone();
        let sealer = &self.sealer;
        let conn = &mut self.conn;
        let outcome = (move || -> Result<Result<T, HistoryError>, WriteFailure> {
            let before = |e: DbError| WriteFailure::Before(e.to_string());
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| before(e.into()))?;
            match f(&tx, sealer) {
                Ok(v) => {
                    commit(tx, &fault)?;
                    fault
                        .at(HistoryFault::AfterCommit)
                        .map_err(|e| WriteFailure::After(e.to_string()))?;
                    Ok(Ok(v))
                }
                // Dropping the transaction rolls it back: nothing was written.
                Err(TxError::Refused(r)) => Ok(Err(HistoryError::Refused(r))),
                Err(TxError::Corrupt(c)) => Ok(Err(HistoryError::Corrupt(c))),
                Err(TxError::Db(e)) => Err(before(e)),
            }
        })();
        match outcome {
            Ok(result) => result,
            Err(WriteFailure::Before(why)) => Err(self.settle(why)),
            Err(WriteFailure::Commit(why) | WriteFailure::After(why)) => Err(self.stop(why)),
        }
    }

    fn put_image(&mut self, img: &NewImage) -> Result<u64, HistoryError> {
        let limits = self.limits.images;
        self.image_write(|tx, sealer| put_in(tx, sealer, img, limits))
    }

    fn image_part(
        &self,
        room_id: &str,
        image_id: &str,
        part: u32,
    ) -> Result<Option<ImagePart>, HistoryError> {
        read_part(&self.conn, &self.sealer, room_id, image_id, part).map_err(|e| match e {
            TxError::Refused(r) => HistoryError::Refused(r),
            TxError::Corrupt(c) => HistoryError::Corrupt(c),
            TxError::Db(e) => HistoryError::Read(e.to_string()),
        })
    }

    /// Images older than `cutoff` (Unix seconds) go (the retention period, H4). How many.
    pub(super) fn trim_images_before(&mut self, cutoff: i64) -> Result<u64, HistoryError> {
        let old: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM image WHERE at < ?1",
                params![cutoff],
                |r| r.get(0),
            )
            .map_err(|e| HistoryError::Read(DbError::from(e).to_string()))?;
        if old == 0 {
            return Ok(0);
        }
        self.image_write(|tx, _| {
            tx.execute(
                "DELETE FROM image_part WHERE image_id IN (SELECT image_id FROM image WHERE at < ?1)",
                params![cutoff],
            )?;
            let n = tx.execute("DELETE FROM image WHERE at < ?1", params![cutoff])?;
            tx.execute_batch("PRAGMA incremental_vacuum;")?;
            Ok(n as u64)
        })
    }

    #[cfg(test)]
    fn image_count(&self, room_id: &str) -> Result<u64, HistoryError> {
        let n: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM image WHERE room_id = ?1",
                params![room_id],
                |r| r.get(0),
            )
            .map_err(|e| HistoryError::Read(DbError::from(e).to_string()))?;
        Ok(u64::try_from(n).unwrap_or(0))
    }
}

impl History {
    /// Store an image of `room_id` (MCP `send_image`), in one commit with the trims it makes
    /// necessary (the oldest of the room, then of all). Returns how many older images went.
    /// Store it **before** its `message.image` event is sent.
    pub async fn put_image(&self, img: NewImage) -> Result<u64, HistoryError> {
        if !room_id_ok(&img.room_id) || !room_id_ok(&img.image_id) {
            return Err(HistoryError::Refused("malformed id"));
        }
        if !IMAGE_MIMES.contains(&img.mime.as_str()) {
            return Err(HistoryError::Refused("not an image type"));
        }
        if img.bytes.is_empty() || img.bytes.len() > MAX_IMAGE_BYTES {
            return Err(HistoryError::Refused("the image size is out of range"));
        }
        self.run(move |db| db.put_image(&img)).await
    }

    /// Delete the image `image_id` of `room_id` (and its parts): an image stored for an event
    /// that was then never sent (`send_image` refused after the store). `true` when it was
    /// there; another room's image is left alone (`false`).
    pub async fn delete_image(&self, room_id: &str, image_id: &str) -> Result<bool, HistoryError> {
        if !room_id_ok(room_id) || !room_id_ok(image_id) {
            return Err(HistoryError::Refused("malformed id"));
        }
        let (room, id) = (room_id.to_owned(), image_id.to_owned());
        self.run(move |db| {
            db.image_write(|tx, _| {
                let mine: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM image WHERE image_id = ?1 AND room_id = ?2",
                        params![id, room],
                        |r| r.get(0),
                    )
                    .optional()?;
                if mine.is_none() {
                    return Ok(false);
                }
                delete_image(tx, &id)?;
                Ok(true)
            })
        })
        .await
    }

    /// Part `part` of the image `image_id` of `room_id`. `None`: no such image in this room
    /// (never stored, deleted, trimmed, or another room's). A part past the last is refused.
    pub async fn image_part(
        &self,
        room_id: &str,
        image_id: &str,
        part: u32,
    ) -> Result<Option<ImagePart>, HistoryError> {
        if !room_id_ok(room_id) || !room_id_ok(image_id) {
            return Err(HistoryError::Refused("malformed id"));
        }
        let (room, id) = (room_id.to_owned(), image_id.to_owned());
        self.run(move |db| db.image_part(&room, &id, part)).await
    }

    /// **Tests only**: images of `room_id`.
    #[cfg(test)]
    pub(super) async fn image_count(&self, room_id: &str) -> Result<u64, HistoryError> {
        let room = room_id.to_owned();
        self.run(move |db| db.image_count(&room)).await
    }
}
