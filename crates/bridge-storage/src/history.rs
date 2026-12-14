//! The conversation history of AI rooms: `history.db` (`docs/design/ai-cli-rooms.md` §5.2 to
//! §5.4, AI-D5 to AI-D7, threat T53).
//!
//! A SQLCipher database of its own, next to `store/` in the data directory, so that a busy room
//! never rewrites the authenticated store (root, anchor, rollback record). It holds only the
//! **persistent** events of [`PERSISTENT_KINDS`]: the caller never passes the others, nor raw PTY
//! bytes (a body is a JSON object or empty, and only converted event kinds are accepted).
//!
//! * **Key**: [`HistoryKey`], HKDF-SHA256 over the store's record sealing key (salt: the store id,
//!   info: `agettalk-history-v1`), 64 bytes: the SQLCipher key, then the body sealing key. Only a
//!   store that opened (and so checked its data directory, `acl`/`acl_unix`) gives one out, in
//!   [`crate::Loaded::history_key`].
//! * **File**: `<data dir>/history.db`, WAL, exclusive locking (so no `-shm`), `synchronous=FULL`,
//!   `secure_delete=ON`, incremental auto-vacuum, and the SQLCipher format pinned and checked by
//!   [`db::unlock`]. The store's start-up check judges it (and its `-wal`) like every other entry
//!   of the data directory (owner, permissions, no link). [`History::open`] checks the directory
//!   path again (`CheckedDir::prepare`) and refuses a link or a folder in its place.
//! * **Rows**: `event(seq, room_id, kind, body)`; `body` is `flags || payload`, sealed with
//!   AES-256-GCM ([`Sealer`]) and bound by its associated data to the store, `seq`, `room_id` and
//!   `kind`. A body put in another row, swapped with another, or copied to another room or kind
//!   fails to open: the read returns [`HistoryError::Corrupt`] ([`History::range`]: the room is
//!   named in [`RangeFrame::damaged`] and left out), it never skips the row silently. `meta`
//!   holds the sealed `historyEpoch` (random 128 bits), `oldestSeq` and `lastSeq`; `room_trim`
//!   the first sequence still kept per room. Deleting rows is **not** detected (there is no root
//!   over them): the history is never used for a permission decision.
//! * **Writer**: one dedicated thread owns the connection. [`History::append`] returns the
//!   sequence number **only once its commit is on disk**: send nothing to a client before. Appends
//!   that are queued together go into one commit, at most [`GROUP_COMMIT_MAX`]; the worker never
//!   waits for more (so no event waits longer than one commit, well within 50 ms). A failed
//!   commit returns the error to every caller of the batch and uses up no sequence number (fail
//!   closed). Only a failure **before** the commit is called (the rows, the trim, the metadata)
//!   is [`HistoryError::NotSaved`]. If `commit` itself fails, or it is not certain that nothing
//!   was written, the history stops for good: [`HistoryError::Unknown`], then
//!   [`HistoryError::Stopped`].
//! * **Sequence**: one counter for all rooms. It starts after the largest of `max(seq)`,
//!   `lastSeq` and the checkpoint, and never goes back, also not across a new file or epoch.
//! * **Rollback (T53, §5.3)**: the caller keeps a [`HistoryCheckpoint`] in the store
//!   ([`crate::StoreHandle::save_history_checkpoint`]) and passes it to [`History::open`]. A file
//!   with another epoch, or one that ends before the checkpoint, gets a new epoch
//!   ([`OpenReport::rolled_back`]): clients then take a snapshot. A missing or damaged file is
//!   created anew, also with a new epoch, and the reason is reported. The store is not affected.
//!   A damaged file is not deleted: it is renamed to `history.db.damaged` (its `-wal` to
//!   `history.db.damaged-wal`), **one generation** kept, an older one overwritten. If the rename
//!   fails the file stays and the open fails (fail closed). Both names are plain private files,
//!   which the store's start-up check of the data directory accepts like any other file of the
//!   owner with mode 0600.
//! * **Checkpoint duty**: [`OpenReport::needs_checkpoint`] says to save [`History::checkpoint`] in
//!   the store right after the open; after that call [`History::checkpoint_due`] now and then and
//!   save what it returns, then tell [`History::checkpoint_saved`]. Save it at a normal stop too.
//!   A save that the store refuses with "must not go backwards" means that the store already has
//!   a newer value: count it as saved.
//! * **Deleting a room**: the history does not follow the room records. When a room is deleted,
//!   the caller must also call [`History::clear_room`] for it (and append `room.deleted` if it
//!   wants that event); until then its events stay in the file and in [`History::range`].
//! * **Retention (AI-D7)**: per room [`MAX_ROOM_EVENTS`] events and [`MAX_ROOM_BYTES`], in all
//!   [`MAX_TOTAL_BYTES`] (sealed body bytes, not the file size). The oldest go first, in the
//!   commit that went over; `room_trim` or `oldestSeq` say what is gone. **Output first**: the
//!   kinds of [`OUTPUT_KINDS`] (a flood of output) also have their own limit per room,
//!   [`MAX_ROOM_OUTPUT_EVENTS`], and a room that is over any of its limits loses its oldest
//!   output events before anything else (the user's messages, delivery states, approvals and
//!   `session.ended` stay until the room holds nothing else to drop). The room's floor goes to
//!   just past the newest event dropped, so a replay from below it is incomplete (a snapshot, as
//!   after any trim), even if older events of the other kinds are still there (`page` has them).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bridge_security::rng::random_bytes;
use ring::hkdf;
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

use crate::db::{self, DbError};
use crate::seal::{KEY_LEN, STORE_ID_LEN, SealError, Sealer};

/// The file name in the data directory.
pub const HISTORY_FILE: &str = "history.db";
/// What SQLite may keep next to it.
const SIDE_FILES: [&str; 3] = ["-wal", "-shm", "-journal"];
/// What a damaged `history.db` and its `-wal` are renamed to (appended to the file name).
pub const DAMAGED: &str = ".damaged";
pub const DAMAGED_WAL: &str = ".damaged-wal";
/// An event every this many sequence numbers past the saved checkpoint makes
/// [`History::checkpoint_due`] answer (§5.3).
pub const CHECKPOINT_EVERY: u64 = 4096;

/// Events kept per room; the oldest go first.
pub const MAX_ROOM_EVENTS: u64 = 20_000;
/// Events of [`OUTPUT_KINDS`] kept per room; the oldest go first.
pub const MAX_ROOM_OUTPUT_EVENTS: u64 = 15_000;
/// Sealed body bytes kept per room.
pub const MAX_ROOM_BYTES: u64 = 32 << 20;
/// Sealed body bytes kept in all.
pub const MAX_TOTAL_BYTES: u64 = 512 << 20;
/// The largest [`History::page`].
pub const MAX_PAGE: usize = 100;
/// The largest [`History::recent`].
pub const MAX_RECENT: usize = 100;
/// The most room ids of one set read ([`History::range_rooms`] and its siblings): a group room
/// and its lanes.
pub const MAX_ROOM_SET: usize = 64;
/// The largest [`History::range_rooms`] limit (the global cap of a set read).
pub const MAX_ROOMS_RANGE: usize = 500;
/// The largest [`History::recent_rooms`]: a group snapshot.
pub const MAX_ROOMS_RECENT: usize = 50;
/// What one [`History::range`] frame may hold (see [`HistoryEvent::frame_size`]). A single
/// event is always sent, and [`MAX_EVENT_BODY`] keeps it below this.
pub const MAX_FRAME_BYTES: usize = 200 << 10;
/// The largest body: a 32 KiB `message.output` with room for JSON escapes.
pub const MAX_EVENT_BODY: usize = 192 << 10;
/// The most appends in one commit.
pub const GROUP_COMMIT_MAX: usize = 64;
/// Events of a persistent kind (§5.2, §6.2). Everything else (`message.delta`,
/// `screen.snapshot`, `room.activity`, errors, raw PTY output) is never stored.
///
/// The AI talk group's orchestration events (PROTOCOL §13.1, §13.6) are stored under the
/// group's room id like its `message.user`: `task.state` (never any instruction text),
/// `message.agent`, and `schedule.card` (its instruction by design, sealed like every body),
/// `schedule.card.update`, `schedule.state`, `schedule.occurrence`, `schedule.clock` (the daemon
/// stores only a change of its `needsCheck`), and an agent's confirm card (`confirm.card`: its
/// title, detail and options; `confirm.card.update`: its answer or end; PROTOCOL §13.7).
/// `schedule.list.result` is an answer to one device and is never stored. None of them is an
/// [`OUTPUT_KINDS`] kind (retention).
pub const PERSISTENT_KINDS: [&str; 23] = [
    "room.state",
    "room.deleted",
    "room.history_cleared",
    "message.user",
    "message.delivery",
    "message.output",
    "interaction.detected",
    "interaction.resolved",
    "approval.request",
    "approval.resolved",
    "session.ended",
    "task.state",
    "message.agent",
    "schedule.card",
    "schedule.card.update",
    "schedule.state",
    "schedule.occurrence",
    "schedule.clock",
    "confirm.card",
    "confirm.card.update",
    // The AI talk group's relay steps (PROTOCOL §12.3): ids and counts only, never text.
    "relay.step",
    // The agents' talk of a message (PROTOCOL §12.3, design §6.2): ids and counts only.
    "talk.exchange",
    // An agent's image post (MCP `send_image`, design §6.3): id, type, size and caption only;
    // the bytes are in the image tables (`images.rs`), never in an event.
    "message.image",
];

/// The kinds a flood of output makes: dropped before any other kind (retention, AI-D7).
pub const OUTPUT_KINDS: [&str; 3] = [
    "message.output",
    "interaction.detected",
    "interaction.resolved",
];

fn is_output_kind(kind: &str) -> bool {
    OUTPUT_KINDS.contains(&kind)
}

/// `'a', 'b'`: the output kinds for an SQL `IN (...)` (fixed names, never user input).
fn output_kinds_sql() -> String {
    OUTPUT_KINDS
        .iter()
        .map(|k| format!("'{k}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

const MAX_ROOM_ID: usize = 128;
/// Queued requests; when it is full, callers wait without blocking a thread.
const QUEUE: usize = 256;
/// Rows one [`History::range`] call looks at, matching or not.
const RANGE_SCAN_ROWS: usize = 4096;
/// `PRAGMA user_version`. Version 2 adds the image tables (`images.rs`), version 3 the attachment
/// index (`attachments.rs`); an older file is brought up to it when it is opened
/// ([`images::upgrade`], then [`attachments::upgrade`]).
const VERSION: u32 = 3;
/// The schema number in each seal's associated data.
const SEAL_SCHEMA: u32 = 1;
const EVENT_TABLE: &str = "history.event";
const META_TABLE: &str = "history.meta";
const META_EPOCH: &str = "historyEpoch";
const META_OLDEST: &str = "oldestSeq";
const META_LAST: &str = "lastSeq";
const HKDF_INFO: &[u8] = b"agettalk-history-v1";
const FLAG_REDACTED: u8 = 1;

/// The exact schema. `db::check_objects` refuses anything else (a trigger, a view).
const V1: db::Step = &[
    (
        "event",
        "CREATE TABLE event (seq INTEGER PRIMARY KEY NOT NULL, room_id TEXT NOT NULL, \
         kind TEXT NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "event_room",
        "CREATE INDEX event_room ON event (room_id, seq)",
    ),
    (
        "meta",
        "CREATE TABLE meta (k TEXT PRIMARY KEY NOT NULL, v BLOB NOT NULL)",
    ),
    (
        "room_trim",
        "CREATE TABLE room_trim (room_id TEXT PRIMARY KEY NOT NULL, first_seq INTEGER NOT NULL)",
    ),
    // The orchestration's tasks (`ai-talk-orchestration.md` §2.2, edited into version 1 in
    // place: a file without them is refused as damaged and made anew). `body` is a sealed JSON
    // record bound to its table and row id (`tasks.rs`); the plain columns are for the indexes
    // and the uniqueness only, and are checked against the body whenever a row is read.
    (
        "task",
        "CREATE TABLE task (task_id TEXT PRIMARY KEY NOT NULL, root_task_id TEXT NOT NULL, \
         origin_ref TEXT NOT NULL, idem_key TEXT NOT NULL, state TEXT NOT NULL, \
         finished INTEGER NOT NULL, updated_at INTEGER NOT NULL, body BLOB NOT NULL, \
         UNIQUE (origin_ref, idem_key))",
    ),
    ("task_root", "CREATE INDEX task_root ON task (root_task_id)"),
    (
        "task_finished",
        "CREATE INDEX task_finished ON task (finished, updated_at)",
    ),
    (
        "task_dep",
        "CREATE TABLE task_dep (task_id TEXT NOT NULL, depends_on TEXT NOT NULL, \
         body BLOB NOT NULL, PRIMARY KEY (task_id, depends_on))",
    ),
    (
        "run",
        "CREATE TABLE run (run_id TEXT PRIMARY KEY NOT NULL, task_id TEXT NOT NULL, \
         ended INTEGER NOT NULL, body BLOB NOT NULL)",
    ),
    ("run_task", "CREATE INDEX run_task ON run (task_id)"),
    (
        "occurrence",
        "CREATE TABLE occurrence (schedule_id TEXT NOT NULL, occurrence_key TEXT NOT NULL, \
         claimed_at INTEGER NOT NULL, body BLOB NOT NULL, \
         PRIMARY KEY (schedule_id, occurrence_key))",
    ),
    (
        "outbox",
        "CREATE TABLE outbox (id INTEGER PRIMARY KEY NOT NULL, acked INTEGER NOT NULL, \
         body BLOB NOT NULL)",
    ),
];

// ------------------------------------------------------------------ key, epoch, checkpoint

/// The key of `history.db`. See the module docs. Never printed.
#[derive(Clone)]
pub struct HistoryKey {
    cipher: Zeroizing<[u8; KEY_LEN]>,
    seal: Zeroizing<[u8; KEY_LEN]>,
    store_id: [u8; STORE_ID_LEN],
}

impl fmt::Debug for HistoryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HistoryKey(..)")
    }
}

struct OkmLen(usize);

impl hkdf::KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

impl HistoryKey {
    /// HKDF-SHA256(ikm = the store's record sealing key, salt = store id,
    /// info = `agettalk-history-v1`), 64 bytes.
    pub(crate) fn derive(
        seal_key: &[u8; KEY_LEN],
        store_id: [u8; STORE_ID_LEN],
    ) -> Result<Self, SealError> {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &store_id).extract(seal_key);
        let mut okm = Zeroizing::new([0u8; 2 * KEY_LEN]);
        prk.expand(&[HKDF_INFO], OkmLen(2 * KEY_LEN))
            .and_then(|o| o.fill(okm.as_mut_slice()))
            .map_err(|_| SealError)?;
        let (cipher, seal) = okm.split_at(KEY_LEN);
        let mut key = Self {
            cipher: Zeroizing::new([0; KEY_LEN]),
            seal: Zeroizing::new([0; KEY_LEN]),
            store_id,
        };
        key.cipher.copy_from_slice(cipher);
        key.seal.copy_from_slice(seal);
        Ok(key)
    }

    fn sealer(&self) -> Result<Sealer, SealError> {
        Sealer::new(self.seal.as_slice(), self.store_id)
    }

    /// **Tests only** (`test-hooks`): a key made from `seed`, for a history in a test directory
    /// of another crate (no store needed).
    #[cfg(feature = "test-hooks")]
    pub fn for_tests(seed: u8) -> Self {
        Self::derive(&[seed; KEY_LEN], [seed; STORE_ID_LEN]).expect("HKDF of a fixed length")
    }
}

/// Random 128 bits, new for every new file and every detected rollback.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HistoryEpoch([u8; 16]);

impl HistoryEpoch {
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// 32 lowercase hex digits, as in the protocol.
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Exactly 32 lowercase hex digits.
    pub fn from_hex(text: &str) -> Option<Self> {
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        let bytes = text.as_bytes();
        if bytes.len() != 32 {
            return None;
        }
        let mut out = [0u8; 16];
        let (pairs, _) = bytes.as_chunks::<2>();
        for (o, [hi, lo]) in out.iter_mut().zip(pairs) {
            *o = (digit(*hi)? << 4) | digit(*lo)?;
        }
        Some(Self(out))
    }

    fn random() -> Result<Self, DbError> {
        random_bytes::<16>()
            .map(Self)
            .map_err(|_| DbError::Encode("the random number generator failed"))
    }
}

impl fmt::Debug for HistoryEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HistoryEpoch({})", self.to_hex())
    }
}

/// What the store keeps about the history (§5.3): its epoch and the last committed sequence.
/// Save it right after [`History::open`], every 4,096 events and at a normal stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryCheckpoint {
    pub epoch: HistoryEpoch,
    pub seq: u64,
}

/// The checkpoint as a state record of the store (schema 5).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HistoryCheckpointRow {
    epoch: String,
    seq: u64,
}

impl HistoryCheckpointRow {
    pub(crate) fn of(cp: &HistoryCheckpoint) -> Self {
        Self {
            epoch: cp.epoch.to_hex(),
            seq: cp.seq,
        }
    }

    /// `None` if malformed.
    pub(crate) fn checkpoint(&self) -> Option<HistoryCheckpoint> {
        let seq = (i64::try_from(self.seq).is_ok()).then_some(self.seq)?;
        Some(HistoryCheckpoint {
            epoch: HistoryEpoch::from_hex(&self.epoch)?,
            seq,
        })
    }
}

// ------------------------------------------------------------------ public types

/// Why [`History::open`] made a new epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewEpochReason {
    /// No file and no checkpoint: the first start with a history. Not a rollback.
    Created,
    /// No file, but a checkpoint: it was removed.
    Missing,
    /// The file could not be read as a history of this store (damaged, truncated, another key,
    /// a modified `meta` row). It was set aside and a new one created. `kept` says that the old
    /// file is now `history.db.damaged` (always, when this is reported: a failed rename fails the
    /// open instead).
    Damaged { why: String, kept: bool },
    /// The file has another epoch than the checkpoint.
    EpochMismatch,
    /// The file ends before the checkpoint: an older copy was put back.
    Behind { found: u64, checkpoint: u64 },
}

impl NewEpochReason {
    /// A fixed word, for an audit `detail`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Missing => "missing",
            Self::Damaged { .. } => "damaged",
            Self::EpochMismatch => "epoch_mismatch",
            Self::Behind { .. } => "behind",
        }
    }
}

/// What [`History::open`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenReport {
    pub epoch: HistoryEpoch,
    /// The history known to clients may be gone: a new epoch for any [`NewEpochReason`] except
    /// [`NewEpochReason::Created`]. Tell the PC, write an audit entry, save the new checkpoint.
    pub rolled_back: bool,
    /// `None` if the file was accepted as it is.
    pub reason: Option<NewEpochReason>,
    /// The last committed sequence; the next append gets one more.
    pub last_seq: u64,
    /// See [`History::oldest_seq`].
    pub oldest_seq: u64,
    /// Save [`History::checkpoint`] in the store now: there is no saved checkpoint, or it has
    /// another epoch, or a new epoch was made (also for [`NewEpochReason::Created`], so that a
    /// start that was cut off while a lost file was made anew cannot look like a first start).
    pub needs_checkpoint: bool,
}

/// Why [`History::open`] failed. Nothing was removed or renamed, except after
/// [`NewEpochReason::Damaged`] for [`Self::Database`] and [`Self::Remove`].
#[derive(Debug, thiserror::Error)]
pub enum HistoryOpenError {
    #[error("the data directory must be an absolute path: {0}")]
    NotAbsolute(PathBuf),
    #[error("the data directory is not safe to use: {0}")]
    UnsafeDirectory(String),
    /// A link, a folder or something else has the name of the history file. Left as it is.
    #[error("'{0}' is not a regular file; it was left as it is")]
    UnsafeFile(PathBuf),
    /// Written by a newer build. Left as it is.
    #[error(
        "the conversation history uses version {found}, but this build supports up to \
         {supported}"
    )]
    Newer { found: u32, supported: u32 },
    /// It could not be opened or read now (for example a disk error). Left as it is.
    #[error("the conversation history cannot be opened: {0}")]
    Database(String),
    #[error("cannot remove the damaged conversation history '{path}': {source}")]
    Remove { path: PathBuf, source: io::Error },
    /// The damaged file could not be set aside (renamed), so it was left where it is.
    #[error("cannot set aside the damaged conversation history '{path}': {source}")]
    SetAside { path: PathBuf, source: io::Error },
    /// The empty private file for a new history could not be made.
    #[error("cannot create the conversation history file '{path}': {source}")]
    CreateFile { path: PathBuf, source: io::Error },
    #[error("the conversation history is not supported on this platform")]
    Unsupported,
    #[error("the history worker could not start")]
    Worker,
}

/// Why a history request failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HistoryError {
    /// The request itself is invalid. Nothing was written.
    #[error("refused: {0}")]
    Refused(&'static str),
    /// Nothing was written, and no sequence number was used.
    #[error("not saved: {0}")]
    NotSaved(String),
    /// It may have been written. The history stopped: nothing more is written until it is
    /// opened again. Do not send the event.
    #[error("it is unknown whether this was saved, so the history stopped: {0}")]
    Unknown(String),
    /// An earlier failure stopped the history. Nothing was written.
    #[error("the history stopped after an earlier failure: {0}")]
    Stopped(String),
    /// A row failed its seal or the database is damaged.
    #[error("the history is damaged or was modified: {0}")]
    Corrupt(String),
    /// A read failed.
    #[error("the history could not be read: {0}")]
    Read(String),
    #[error("the history is closed")]
    Closed,
}

impl HistoryError {
    /// True only if this request certainly left nothing on disk.
    pub fn nothing_written(&self) -> bool {
        matches!(
            self,
            Self::Refused(_) | Self::NotSaved(_) | Self::Stopped(_) | Self::Closed
        )
    }
}

/// One event to append. `redacted` marks a secret input whose content the caller left out
/// (AI-D6): the body then holds only what may be kept, for example the message id, or nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEvent {
    pub room_id: String,
    /// One of [`PERSISTENT_KINDS`].
    pub kind: String,
    /// A JSON object, or empty. At most [`MAX_EVENT_BODY`].
    pub body: Vec<u8>,
    pub redacted: bool,
}

impl NewEvent {
    pub fn new(room_id: impl Into<String>, kind: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            room_id: room_id.into(),
            kind: kind.into(),
            body,
            redacted: false,
        }
    }

    /// A secret input: only the marker and what the caller put in `body` are kept.
    pub fn redacted(room_id: impl Into<String>, kind: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            redacted: true,
            ..Self::new(room_id, kind, body)
        }
    }
}

/// One stored event, checked against its seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEvent {
    pub seq: u64,
    pub room_id: String,
    pub kind: String,
    pub redacted: bool,
    pub body: Vec<u8>,
}

impl HistoryEvent {
    /// What this counts against [`MAX_FRAME_BYTES`]: its fields and 64 bytes of framing.
    pub fn frame_size(&self) -> usize {
        self.body.len() + self.room_id.len() + self.kind.len() + 64
    }
}

/// What [`History::trim_before`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrimmedBefore {
    /// Events deleted.
    pub count: u64,
    /// The count stopped at an event whose time can't be read: it and everything after it were
    /// kept, whatever their age, until that event goes some other way (a room clear, a limit).
    pub unreadable: bool,
}

/// One page of a room, oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub events: Vec<HistoryEvent>,
    /// Whether the room has older events than these.
    pub more: bool,
}

/// One frame of a replay, in sequence order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeFrame {
    pub events: Vec<HistoryEvent>,
    /// Every event up to here was looked at. Ask again with this as `after_seq` unless `done`.
    pub scanned_to: u64,
    pub done: bool,
    /// `after_seq` is **larger than the last sequence**: this client has seen more than this
    /// history has (it was rolled back or replaced). The frame is empty and `done`, but it is not
    /// "nothing new": the caller must answer with a snapshot instead.
    pub ahead: bool,
    /// Rooms with a row of this frame that failed its seal ([`HistoryError::Corrupt`]). Their
    /// events are left out of this frame and of the rest of it; the caller drops them from the
    /// replay and answers for them with a snapshot (S4b review L3: one bad row costs its room, not
    /// the whole call). A malformed sequence number still fails the call.
    pub damaged: BTreeSet<String>,
}

/// Points at which tests can make a history write fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryFault {
    /// Every row of the commit was written, the transaction was not committed.
    BeforeCommit,
    /// `commit` itself failed (nothing is written in the test, but the history cannot know).
    AtCommit,
    /// Committed, but reported as failed.
    AfterCommit,
}

#[cfg(feature = "test-hooks")]
pub type HistoryFaultHook = Arc<dyn Fn(HistoryFault) -> io::Result<()> + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Limits {
    pub(crate) room_events: u64,
    pub(crate) room_output_events: u64,
    pub(crate) room_bytes: u64,
    pub(crate) total_bytes: u64,
    /// The image tables' own limits (`images.rs`).
    pub(crate) images: images::ImageLimits,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            room_events: MAX_ROOM_EVENTS,
            room_output_events: MAX_ROOM_OUTPUT_EVENTS,
            room_bytes: MAX_ROOM_BYTES,
            total_bytes: MAX_TOTAL_BYTES,
            images: images::ImageLimits::default(),
        }
    }
}

pub struct HistoryOptions {
    /// The data directory of the store that gave out `key`.
    pub data_dir: PathBuf,
    pub key: HistoryKey,
    /// The last one saved in the store, `None` if there is none yet.
    pub checkpoint: Option<HistoryCheckpoint>,
    #[cfg(feature = "test-hooks")]
    pub fault_hook: Option<HistoryFaultHook>,
    pub(crate) limits: Limits,
}

impl HistoryOptions {
    pub fn new(data_dir: PathBuf, key: HistoryKey, checkpoint: Option<HistoryCheckpoint>) -> Self {
        Self {
            data_dir,
            key,
            checkpoint,
            #[cfg(feature = "test-hooks")]
            fault_hook: None,
            limits: Limits::default(),
        }
    }

    #[cfg(feature = "test-hooks")]
    fn fault(&self) -> Fault {
        Fault(self.fault_hook.clone())
    }

    #[cfg(not(feature = "test-hooks"))]
    fn fault(&self) -> Fault {
        Fault
    }
}

#[cfg(feature = "test-hooks")]
#[derive(Clone)]
struct Fault(Option<HistoryFaultHook>);

#[cfg(not(feature = "test-hooks"))]
#[derive(Clone)]
struct Fault;

impl Fault {
    #[cfg(feature = "test-hooks")]
    fn at(&self, p: HistoryFault) -> io::Result<()> {
        self.0.as_ref().map_or(Ok(()), |h| h(p))
    }

    #[cfg(not(feature = "test-hooks"))]
    fn at(&self, _p: HistoryFault) -> io::Result<()> {
        Ok(())
    }
}

// ------------------------------------------------------------------ checks of input

fn room_id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ROOM_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// A set of room ids for a set read: at most [`MAX_ROOM_SET`] given, each a valid room id,
/// duplicates removed (order kept). Ids only ever reach SQL as bound parameters.
fn check_room_set(rooms: &[&str]) -> Result<Vec<String>, HistoryError> {
    if rooms.len() > MAX_ROOM_SET {
        return Err(HistoryError::Refused("too many rooms"));
    }
    let mut out: Vec<String> = Vec::with_capacity(rooms.len());
    for r in rooms {
        if !room_id_ok(r) {
            return Err(HistoryError::Refused("malformed room id"));
        }
        if !out.iter().any(|o| o.as_str() == *r) {
            out.push((*r).to_string());
        }
    }
    Ok(out)
}

/// Whether events of `kind` are stored.
pub fn is_persistent_kind(kind: &str) -> bool {
    PERSISTENT_KINDS.contains(&kind)
}

fn check_event(e: &NewEvent) -> Result<(), &'static str> {
    if !room_id_ok(&e.room_id) {
        return Err("malformed room id");
    }
    if !is_persistent_kind(&e.kind) {
        return Err("this kind of event is never stored");
    }
    if e.body.len() > MAX_EVENT_BODY {
        return Err("the event body is too large");
    }
    // A JSON object or nothing: raw terminal bytes are not valid JSON.
    let object = e.body.trim_ascii_start().first() == Some(&b'{');
    if !e.body.is_empty()
        && (!object || serde_json::from_slice::<serde::de::IgnoredAny>(&e.body).is_err())
    {
        return Err("the event body is not a JSON object");
    }
    Ok(())
}

// ------------------------------------------------------------------ database

fn corrupt(what: impl Into<String>) -> DbError {
    DbError::Corrupt(what.into())
}

fn to_i64(seq: u64) -> Result<i64, DbError> {
    i64::try_from(seq).map_err(|_| DbError::Exhausted("history sequence overflow"))
}

fn to_u64(v: i64, what: &str) -> Result<u64, DbError> {
    u64::try_from(v).map_err(|_| corrupt(format!("negative {what}")))
}

/// Open and unlock. Never creates the file unless `create` is set. A database that is not ours
/// (wrong key, garbage, another format) is [`DbError::Corrupt`].
fn connect(path: &Path, key: &[u8; KEY_LEN], create: bool) -> Result<Connection, DbError> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let conn = Connection::open_with_flags(path, flags)?;
    db::unlock(&conn, key)?;
    // Exclusive locking before the first access in WAL mode: the WAL index stays in memory, so
    // there is no `-shm` file. RUSTSEC-2026-0459 (a crafted `-wal`) is fixed in the SQLite this
    // links (3.54.1, ADR-0004), and a `-wal` is SQLCipher-encrypted and authenticated too.
    conn.execute_batch(
        "PRAGMA locking_mode = EXCLUSIVE;
         PRAGMA trusted_schema = OFF;
         PRAGMA temp_store = MEMORY;
         PRAGMA mmap_size = 0;
         PRAGMA secure_delete = ON;",
    )?;
    if create {
        // Only possible before the first table. Lets trims give pages back to the file system.
        conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
    }
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    if mode != "wal" {
        return Err(DbError::Encode("write-ahead logging is not available"));
    }
    // FULL: a commit is on disk before `append` returns its sequence number.
    conn.execute_batch(
        "PRAGMA synchronous = FULL;
         PRAGMA journal_size_limit = 4194304;",
    )?;
    let secure: i64 = conn.query_row("PRAGMA secure_delete", [], |r| r.get(0))?;
    if secure != 1 {
        return Err(DbError::Encode("secure_delete is not available"));
    }
    Ok(conn)
}

fn put_meta(c: &Connection, sealer: &Sealer, key: &str, value: &[u8]) -> Result<(), DbError> {
    let sealed = sealer.seal(SEAL_SCHEMA, META_TABLE, key, value)?;
    c.execute(
        "INSERT INTO meta (k, v) VALUES (?1, ?2) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
        params![key, sealed],
    )?;
    Ok(())
}

/// Length-prefixed, so no two (seq, room, kind) share an encoding.
fn event_row(seq: u64, room_id: &str, kind: &str) -> String {
    format!("{seq}:{}:{room_id}{kind}", room_id.len())
}

fn seal_event(sealer: &Sealer, seq: u64, e: &NewEvent) -> Result<Vec<u8>, SealError> {
    let mut plain = Zeroizing::new(Vec::with_capacity(1 + e.body.len()));
    plain.push(if e.redacted { FLAG_REDACTED } else { 0 });
    plain.extend_from_slice(&e.body);
    sealer.seal(
        SEAL_SCHEMA,
        EVENT_TABLE,
        &event_row(seq, &e.room_id, &e.kind),
        &plain,
    )
}

fn open_event(
    sealer: &Sealer,
    seq: u64,
    room_id: String,
    kind: String,
    sealed: &[u8],
) -> Result<HistoryEvent, HistoryError> {
    let bad = || HistoryError::Corrupt(format!("event {seq} fails its seal"));
    let plain = sealer
        .open(
            SEAL_SCHEMA,
            EVENT_TABLE,
            &event_row(seq, &room_id, &kind),
            sealed,
        )
        .map_err(|_| bad())?;
    let (flags, body) = plain.split_first().ok_or_else(bad)?;
    if *flags & !FLAG_REDACTED != 0 {
        return Err(bad());
    }
    Ok(HistoryEvent {
        seq,
        room_id,
        kind,
        redacted: *flags & FLAG_REDACTED != 0,
        body: body.to_vec(),
    })
}

/// When an event was made: the `t` of its body, as the daemon's sequencer writes it
/// (`{"t":"<RFC 3339>","p":...}`). `None` for a body without one: such an event is never
/// deleted by age.
fn event_time(body: &[u8]) -> Option<time::OffsetDateTime> {
    #[derive(Deserialize)]
    struct Stamp {
        t: String,
    }
    let stamp: Stamp = serde_json::from_slice(body).ok()?;
    time::OffsetDateTime::parse(&stamp.t, &time::format_description::well_known::Rfc3339).ok()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RoomStats {
    events: u64,
    /// Of `events`, those of [`OUTPUT_KINDS`].
    output_events: u64,
    bytes: u64,
}

/// Everything the worker keeps in memory, as read from (or about to be written to) the file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Facts {
    epoch: HistoryEpoch,
    last_seq: u64,
    oldest_seq: u64,
    rooms: HashMap<String, RoomStats>,
    floors: HashMap<String, u64>,
    total_bytes: u64,
}

impl Facts {
    fn room_oldest(&self, room_id: &str) -> u64 {
        self.floors
            .get(room_id)
            .copied()
            .unwrap_or(0)
            .max(self.oldest_seq)
    }

    /// See [`History::replay_complete`]. The global floor is part of every `room_oldest`; it is
    /// checked on its own too, so that an empty `rooms` still sees it.
    fn replay_complete(&self, after_seq: u64, rooms: &HashSet<String>) -> bool {
        let next = after_seq.saturating_add(1);
        after_seq <= self.last_seq
            && next >= self.oldest_seq
            && rooms.iter().all(|r| next >= self.room_oldest(r))
    }
}

/// Read and check everything except the event bodies (those are checked when read).
fn read_facts(conn: &Connection, sealer: &Sealer) -> Result<Facts, DbError> {
    let version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version > VERSION {
        return Err(DbError::Newer {
            found: version,
            supported: VERSION,
        });
    }
    if version != VERSION {
        return Err(corrupt("the history has no schema"));
    }
    db::check_objects(conn, &[V1, images::V2, attachments::V3])?;

    let mut q = conn.prepare("SELECT k, v FROM meta")?;
    let meta: Vec<(String, Vec<u8>)> = q
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let mut values = HashMap::new();
    for (k, v) in meta {
        if ![META_EPOCH, META_OLDEST, META_LAST].contains(&k.as_str()) {
            return Err(corrupt("unexpected history meta record"));
        }
        let plain = sealer
            .open(SEAL_SCHEMA, META_TABLE, &k, &v)
            .map_err(|_| corrupt("a history meta record fails its seal"))?;
        values.insert(k, plain);
    }
    let get = |k: &str| {
        values
            .get(k)
            .ok_or_else(|| corrupt(format!("{k} is missing")))
    };
    let epoch = <[u8; 16]>::try_from(get(META_EPOCH)?.as_slice())
        .map(HistoryEpoch)
        .map_err(|_| corrupt("malformed history epoch"))?;
    let number = |k: &str| -> Result<u64, DbError> {
        <[u8; 8]>::try_from(get(k)?.as_slice())
            .map(u64::from_be_bytes)
            .map_err(|_| corrupt(format!("malformed {k}")))
    };
    let (meta_oldest, meta_last) = (number(META_OLDEST)?, number(META_LAST)?);

    let max_seq: Option<i64> = conn.query_row("SELECT MAX(seq) FROM event", [], |r| r.get(0))?;
    let max_seq = max_seq.map(|s| to_u64(s, "sequence")).transpose()?;
    let last_seq = meta_last.max(max_seq.unwrap_or(0));
    to_i64(last_seq)?;
    if max_seq == Some(0) || meta_oldest == 0 || meta_oldest > last_seq + 1 {
        return Err(corrupt("history sequence numbers are out of range"));
    }

    let mut rooms = HashMap::new();
    let mut total_bytes = 0u64;
    let mut q = conn.prepare(&format!(
        "SELECT room_id, COUNT(*), SUM(length(body)), \
         SUM(CASE WHEN kind IN ({}) THEN 1 ELSE 0 END) FROM event GROUP BY room_id",
        output_kinds_sql()
    ))?;
    let mut rows = q.query([])?;
    while let Some(r) = rows.next()? {
        let room: String = r.get(0)?;
        let stats = RoomStats {
            events: to_u64(r.get(1)?, "count")?,
            bytes: to_u64(r.get(2)?, "size")?,
            output_events: to_u64(r.get(3)?, "count")?,
        };
        total_bytes = total_bytes.saturating_add(stats.bytes);
        rooms.insert(room, stats);
    }
    let mut floors = HashMap::new();
    let mut q = conn.prepare("SELECT room_id, first_seq FROM room_trim")?;
    let mut rows = q.query([])?;
    while let Some(r) = rows.next()? {
        let floor = to_u64(r.get(1)?, "room floor")?;
        if floor == 0 || floor > last_seq + 1 {
            return Err(corrupt("a room floor is out of range"));
        }
        floors.insert(r.get::<_, String>(0)?, floor);
    }
    Ok(Facts {
        epoch,
        last_seq,
        oldest_seq: meta_oldest,
        rooms,
        floors,
        total_bytes,
    })
}

/// A new, empty history whose sequence goes on after `floor`.
fn create(
    path: &Path,
    key: &HistoryKey,
    sealer: &Sealer,
    floor: u64,
) -> Result<Connection, DbError> {
    let mut conn = connect(path, &key.cipher, true)?;
    let epoch = HistoryEpoch::random()?;
    let next = floor
        .checked_add(1)
        .ok_or(DbError::Exhausted("history sequence overflow"))?;
    to_i64(next)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (_, sql) in V1.iter().chain(images::V2).chain(attachments::V3) {
        tx.execute_batch(sql)?;
    }
    tx.pragma_update(None, "user_version", VERSION)?;
    put_meta(&tx, sealer, META_EPOCH, &epoch.0)?;
    put_meta(&tx, sealer, META_OLDEST, &next.to_be_bytes())?;
    put_meta(&tx, sealer, META_LAST, &floor.to_be_bytes())?;
    tx.commit()?;
    Ok(conn)
}

/// What the file is. Never follows a link.
fn is_regular_file(path: &Path) -> Result<bool, HistoryOpenError> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() && !m.file_type().is_symlink() => Ok(true),
        Ok(_) => Err(HistoryOpenError::UnsafeFile(path.to_path_buf())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(HistoryOpenError::Database(e.to_string())),
    }
}

fn side_file(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(suffix);
    PathBuf::from(p)
}

/// Remove the files of a history that is not used any more. Regular files only: a link or a
/// folder in their place is left and refused.
fn remove_files(path: &Path, with_main: bool) -> Result<(), HistoryOpenError> {
    let main = with_main.then(|| path.to_path_buf());
    let sides = SIDE_FILES.iter().map(|s| side_file(path, s));
    for p in main.into_iter().chain(sides) {
        if is_regular_file(&p)? {
            std::fs::remove_file(&p).map_err(|source| HistoryOpenError::Remove {
                path: p.clone(),
                source,
            })?;
        }
    }
    Ok(())
}

/// Set a damaged history aside instead of deleting it: `history.db` becomes `history.db.damaged`
/// and its `-wal` `history.db.damaged-wal`, replacing what an earlier damage left there (one
/// generation is kept). Regular files only. If a rename fails the files stay where they are as
/// far as possible (the `-wal` is put back) and the error is returned.
fn keep_damaged(path: &Path) -> Result<(), HistoryOpenError> {
    let (kept, kept_wal) = (side_file(path, DAMAGED), side_file(path, DAMAGED_WAL));
    let wal = side_file(path, "-wal");
    let set_aside = |path: &Path, source: io::Error| HistoryOpenError::SetAside {
        path: path.to_path_buf(),
        source,
    };
    // What would be replaced must be a plain file too.
    for p in [&kept, &kept_wal] {
        is_regular_file(p)?;
    }
    let moved_wal = is_regular_file(&wal)?;
    if moved_wal {
        crate::fsutil::durable_rename(&wal, &kept_wal, true).map_err(|e| set_aside(&wal, e))?;
    } else if is_regular_file(&kept_wal)? {
        // The log of an older damage does not belong to this file.
        std::fs::remove_file(&kept_wal).map_err(|source| HistoryOpenError::Remove {
            path: kept_wal.clone(),
            source,
        })?;
    }
    if let Err(e) = crate::fsutil::durable_rename(path, &kept, true) {
        if moved_wal {
            let _ = crate::fsutil::durable_rename(&kept_wal, &wal, true);
        }
        return Err(set_aside(path, e));
    }
    Ok(())
}

/// Unix: make the empty file of a new history first, with the same call as every other file of
/// the store (`create_new`, mode 0600 whatever the umask, then the folder is flushed). SQLite
/// gives its `-wal` and `-journal` the mode of the main file, so none of them is looser than the
/// store's start-up check allows. Fails if the name exists in any form.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn precreate(path: &Path) -> Result<(), HistoryOpenError> {
    crate::fsutil::write_new(path, b"").map_err(|source| HistoryOpenError::CreateFile {
        path: path.to_path_buf(),
        source,
    })
}

/// Windows: the file inherits the protected ACL of the data directory; SQLite creates it.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn precreate(_path: &Path) -> Result<(), HistoryOpenError> {
    Ok(())
}

#[cfg(windows)]
fn check_dir(dir: &Path) -> Result<(), HistoryOpenError> {
    crate::acl::CheckedDir::prepare(dir)
        .map(drop)
        .map_err(|e| HistoryOpenError::UnsafeDirectory(e.to_string()))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_dir(dir: &Path) -> Result<(), HistoryOpenError> {
    crate::acl_unix::CheckedDir::prepare(dir)
        .map(drop)
        .map_err(|e| HistoryOpenError::UnsafeDirectory(e.to_string()))
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn check_dir(_dir: &Path) -> Result<(), HistoryOpenError> {
    Err(HistoryOpenError::Unsupported)
}

fn open_error(e: DbError) -> HistoryOpenError {
    match e {
        DbError::Newer { found, supported } => HistoryOpenError::Newer { found, supported },
        e => HistoryOpenError::Database(e.to_string()),
    }
}

// ------------------------------------------------------------------ the worker's state

/// What [`History::checkpoint_due`] reads without asking the worker: the worker publishes the
/// epoch and the last committed sequence after every request, and the caller says what it saved.
#[derive(Debug, Default)]
struct Progress {
    epoch: Option<HistoryEpoch>,
    last_seq: u64,
    /// The newest checkpoint known to be saved in the store.
    saved: Option<HistoryCheckpoint>,
}

type SharedProgress = Arc<Mutex<Progress>>;

fn lock_progress(shared: &SharedProgress) -> MutexGuard<'_, Progress> {
    // Plain numbers: whatever a panicking holder left is still a valid value.
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Db {
    conn: Connection,
    sealer: Sealer,
    facts: Facts,
    limits: Limits,
    fault: Fault,
    progress: SharedProgress,
    /// Set when it is not certain what is on disk. Nothing is written after it.
    stopped: Option<String>,
}

/// How a write of the worker failed.
enum WriteFailure {
    /// Before `commit` was called: the transaction was dropped, so the file may still be
    /// checked for being unchanged ([`Db::settle`]).
    Before(String),
    /// `commit` itself failed: it is never certain what is on disk.
    Commit(String),
    /// After a commit that returned `Ok` (a test fault reports it as failed).
    After(String),
}

/// One queued append.
struct Pending {
    event: NewEvent,
    reply: oneshot::Sender<Result<u64, HistoryError>>,
}

impl Db {
    fn open(
        opts: &HistoryOptions,
        progress: SharedProgress,
    ) -> Result<(Self, OpenReport), HistoryOpenError> {
        let dir = &opts.data_dir;
        if !dir.is_absolute() {
            return Err(HistoryOpenError::NotAbsolute(dir.clone()));
        }
        check_dir(dir)?;
        let path = dir.join(HISTORY_FILE);
        let sealer = opts
            .key
            .sealer()
            .map_err(|_| HistoryOpenError::Database("the history key is not usable".into()))?;
        let cp = opts.checkpoint;
        let mut reason = None;
        let mut existing = None;
        if is_regular_file(&path)? {
            let opened = connect(&path, &opts.key.cipher, false).and_then(|conn| {
                // A version 1 file gets the image tables first (one transaction).
                images::upgrade(&conn)?;
                // A version 2 file gets the attachment table (one transaction).
                attachments::upgrade(&conn)?;
                let facts = read_facts(&conn, &sealer)?;
                Ok((conn, facts))
            });
            match opened {
                Ok(found) => existing = Some(found),
                // Only a certain fault of the file's content. The connection is closed by now.
                Err(DbError::Corrupt(why)) => {
                    // Set aside, not deleted (one generation); if that fails, nothing changes.
                    keep_damaged(&path)?;
                    reason = Some(NewEpochReason::Damaged { why, kept: true });
                }
                Err(e) => return Err(open_error(e)),
            }
        }
        let (conn, facts, accepted) = match existing {
            Some((conn, facts)) => (conn, facts, true),
            None => {
                // What is left of a file that is gone belongs to no database.
                remove_files(&path, false)?;
                reason.get_or_insert(if cp.is_some() {
                    NewEpochReason::Missing
                } else {
                    NewEpochReason::Created
                });
                let floor = cp.map_or(0, |c| c.seq);
                precreate(&path)?;
                let conn = create(&path, &opts.key, &sealer, floor).map_err(open_error)?;
                let facts = read_facts(&conn, &sealer).map_err(open_error)?;
                (conn, facts, false)
            }
        };
        let mut db = Self {
            conn,
            sealer,
            facts,
            limits: opts.limits,
            fault: opts.fault(),
            progress,
            stopped: None,
        };
        if accepted && let Some(cp) = cp {
            if db.facts.epoch != cp.epoch {
                reason = Some(NewEpochReason::EpochMismatch);
            } else if db.facts.last_seq < cp.seq {
                reason = Some(NewEpochReason::Behind {
                    found: db.facts.last_seq,
                    checkpoint: cp.seq,
                });
            }
            if reason.is_some() {
                db.new_epoch(cp.seq).map_err(open_error)?;
            }
        }
        // A checkpoint of this epoch is the only one that counts as saved. Any new epoch (a new
        // file included) and any other state asks for a save right away.
        let saved = cp.filter(|c| reason.is_none() && c.epoch == db.facts.epoch);
        let report = OpenReport {
            epoch: db.facts.epoch,
            rolled_back: reason
                .as_ref()
                .is_some_and(|r| *r != NewEpochReason::Created),
            needs_checkpoint: saved.is_none(),
            reason,
            last_seq: db.facts.last_seq,
            oldest_seq: db.facts.oldest_seq,
        };
        lock_progress(&db.progress).saved = saved;
        db.publish();
        Ok((db, report))
    }

    /// Tell [`History::checkpoint_due`] where the history is.
    fn publish(&self) {
        let mut p = lock_progress(&self.progress);
        p.epoch = Some(self.facts.epoch);
        p.last_seq = self.facts.last_seq;
    }

    /// A new epoch. The sequence goes on after the checkpoint, and a replay from before it is
    /// never complete: what lies between the file and the checkpoint is gone.
    fn new_epoch(&mut self, checkpoint_seq: u64) -> Result<(), DbError> {
        let epoch = HistoryEpoch::random()?;
        let last = self.facts.last_seq.max(checkpoint_seq);
        let oldest = last
            .checked_add(1)
            .ok_or(DbError::Exhausted("history sequence overflow"))?;
        to_i64(oldest)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        put_meta(&tx, &self.sealer, META_EPOCH, &epoch.0)?;
        put_meta(&tx, &self.sealer, META_LAST, &last.to_be_bytes())?;
        put_meta(&tx, &self.sealer, META_OLDEST, &oldest.to_be_bytes())?;
        tx.commit()?;
        self.facts.epoch = epoch;
        self.facts.last_seq = last;
        self.facts.oldest_seq = oldest;
        Ok(())
    }

    fn checkpoint(&self) -> HistoryCheckpoint {
        HistoryCheckpoint {
            epoch: self.facts.epoch,
            seq: self.facts.last_seq,
        }
    }

    /// After a failed write: read the file again. If it is exactly as before, nothing was
    /// written. Otherwise, or if it cannot be read, stop.
    fn settle(&mut self, why: String) -> HistoryError {
        match read_facts(&self.conn, &self.sealer) {
            Ok(found) if found == self.facts => HistoryError::NotSaved(why),
            Ok(found) => {
                self.facts = found;
                self.stopped = Some(why.clone());
                HistoryError::Unknown(why)
            }
            Err(e) => {
                let why = format!("{why}; {e}");
                self.stopped = Some(why.clone());
                HistoryError::Unknown(why)
            }
        }
    }

    /// After a failed `commit`: whatever is on disk, nothing more is written. The facts are read
    /// again if the file can be read, so that reads are right, but the answer is always
    /// [`HistoryError::Unknown`].
    fn stop(&mut self, why: String) -> HistoryError {
        if let Ok(found) = read_facts(&self.conn, &self.sealer) {
            self.facts = found;
        }
        self.stopped = Some(why.clone());
        HistoryError::Unknown(why)
    }

    fn append_batch(&mut self, batch: Vec<Pending>) {
        let events: Vec<&NewEvent> = batch.iter().map(|p| &p.event).collect();
        let result = self.try_append(&events);
        // Before anyone is told: a caller that got its sequence sees it in `checkpoint_due`.
        self.publish();
        match result {
            Ok(first) => {
                for (seq, p) in (first..).zip(batch) {
                    let _ = p.reply.send(Ok(seq));
                }
            }
            Err(e) => {
                for p in batch {
                    let _ = p.reply.send(Err(e.clone()));
                }
            }
        }
    }

    /// Returns the first sequence number of the batch.
    fn try_append(&mut self, events: &[&NewEvent]) -> Result<u64, HistoryError> {
        if let Some(why) = &self.stopped {
            return Err(HistoryError::Stopped(why.clone()));
        }
        let first = self.facts.last_seq + 1;
        let last = self.facts.last_seq + events.len() as u64;
        if i64::try_from(last).is_err() {
            return Err(HistoryError::NotSaved("history sequence overflow".into()));
        }
        let mut rows = Vec::with_capacity(events.len());
        for (seq, e) in (first..).zip(events) {
            let sealed = seal_event(&self.sealer, seq, e)
                .map_err(|_| HistoryError::NotSaved("sealing failed".into()))?;
            rows.push((seq, *e, sealed));
        }
        let mut next = self.facts.clone();
        next.last_seq = last;
        let written = write_batch(
            &mut self.conn,
            &self.sealer,
            &rows,
            &mut next,
            self.limits,
            &self.fault,
        )
        .and_then(|()| {
            self.fault
                .at(HistoryFault::AfterCommit)
                .map_err(|e| WriteFailure::After(e.to_string()))
        });
        match written {
            Ok(()) => {
                self.facts = next;
                Ok(first)
            }
            Err(WriteFailure::Before(why) | WriteFailure::After(why)) => Err(self.settle(why)),
            Err(WriteFailure::Commit(why)) => Err(self.stop(why)),
        }
    }

    /// A write that stores nothing new: `lastSeq` sealed again with its own value, in a commit
    /// of its own. Tells whether the history takes writes now (see [`History::probe`]).
    fn probe(&mut self) -> Result<(), HistoryError> {
        if let Some(why) = &self.stopped {
            return Err(HistoryError::Stopped(why.clone()));
        }
        let last = self.facts.last_seq;
        let fault = self.fault.clone();
        let written = (|| -> Result<(), WriteFailure> {
            let s = |e: DbError| WriteFailure::Before(e.to_string());
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| s(e.into()))?;
            put_meta(&tx, &self.sealer, META_LAST, &last.to_be_bytes()).map_err(s)?;
            commit(tx, &fault)
        })();
        match written {
            Ok(()) => Ok(()),
            // As for an append: after a failed `commit` nothing is certain.
            Err(WriteFailure::Commit(why)) => Err(self.stop(why)),
            Err(WriteFailure::Before(why) | WriteFailure::After(why)) => Err(self.settle(why)),
        }
    }

    /// Remove every event of a room, and append `events` (all of this room, checked by the
    /// caller) after it **in the same transaction**: either the deletion and the events are both
    /// on disk, or neither is. Returns the room's new first sequence: the next one, which is the
    /// first appended event's.
    fn clear_room(&mut self, room_id: &str, events: &[NewEvent]) -> Result<u64, HistoryError> {
        if let Some(why) = &self.stopped {
            return Err(HistoryError::Stopped(why.clone()));
        }
        let floor = self.facts.last_seq + 1;
        let last = self.facts.last_seq + events.len() as u64;
        if i64::try_from(last).is_err() {
            return Err(HistoryError::NotSaved("history sequence overflow".into()));
        }
        let mut rows = Vec::with_capacity(events.len());
        for (seq, e) in (floor..).zip(events) {
            let sealed = seal_event(&self.sealer, seq, e)
                .map_err(|_| HistoryError::NotSaved("sealing failed".into()))?;
            rows.push((seq, e, sealed));
        }
        let fault = self.fault.clone();
        let sealer = &self.sealer;
        let written = (|| -> Result<(), WriteFailure> {
            let s = |e: DbError| WriteFailure::Before(e.to_string());
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| s(e.into()))?;
            tx.execute("DELETE FROM event WHERE room_id = ?1", params![room_id])
                .map_err(|e| s(e.into()))?;
            // Its images go with its events (SEC-TALK-18).
            images::delete_room_images(&tx, room_id).map_err(s)?;
            // And its attachment index (the files in the room folder stay).
            attachments::delete_room_attachments(&tx, room_id).map_err(s)?;
            set_floor(&tx, room_id, floor).map_err(s)?;
            if !rows.is_empty() {
                let mut insert = tx
                    .prepare("INSERT INTO event (seq, room_id, kind, body) VALUES (?1, ?2, ?3, ?4)")
                    .map_err(|e| s(e.into()))?;
                for (seq, e, sealed) in &rows {
                    insert
                        .execute(params![to_i64(*seq).map_err(s)?, e.room_id, e.kind, sealed])
                        .map_err(|e| s(e.into()))?;
                }
                drop(insert);
                put_meta(&tx, sealer, META_LAST, &last.to_be_bytes()).map_err(s)?;
            }
            tx.execute_batch("PRAGMA incremental_vacuum;")
                .map_err(|e| s(e.into()))?;
            commit(tx, &fault)
        })()
        .and_then(|()| {
            fault
                .at(HistoryFault::AfterCommit)
                .map_err(|e| WriteFailure::After(e.to_string()))
        });
        // What the file shows once both are done.
        let done = |f: &Facts| {
            f.floors.get(room_id) == Some(&floor)
                && f.last_seq == last
                && f.rooms.get(room_id).map_or(0, |s| s.events) == events.len() as u64
        };
        match written {
            Ok(()) => {
                if let Some(st) = self.facts.rooms.remove(room_id) {
                    self.facts.total_bytes = self.facts.total_bytes.saturating_sub(st.bytes);
                }
                self.facts.floors.insert(room_id.to_string(), floor);
                for (_, e, sealed) in &rows {
                    let st = self.facts.rooms.entry(room_id.to_string()).or_default();
                    st.events += 1;
                    st.output_events += u64::from(is_output_kind(&e.kind));
                    st.bytes += sealed.len() as u64;
                    self.facts.total_bytes += sealed.len() as u64;
                }
                self.facts.last_seq = last;
                Ok(floor)
            }
            Err(WriteFailure::Commit(why)) => Err(self.stop(why)),
            Err(WriteFailure::Before(why) | WriteFailure::After(why)) => {
                match read_facts(&self.conn, &self.sealer) {
                    Ok(found) if found == self.facts => Err(HistoryError::NotSaved(why)),
                    // Removing it twice is the same: say so if that is what the file shows.
                    Ok(found) if done(&found) => {
                        self.facts = found;
                        Ok(floor)
                    }
                    _ => Err(self.settle(why)),
                }
            }
        }
    }

    /// Delete the oldest events, of every room, that are older than `cutoff` (H4: the owner's
    /// retention period), at most `max` of them. Counted from the oldest and stopping at the
    /// first event that is not older, or whose time can't be read (see [`event_time`]): a clock
    /// that went backwards keeps events rather than dropping newer ones. Says how many went, and
    /// whether an unreadable time stopped it.
    ///
    /// Images older than the cutoff go too, in their own commit **after** the events: a failing
    /// image trim never keeps the events (the owner's retention period) from going. Its error is
    /// not the result: the next pass tries again, and a commit that failed stopped the history
    /// (its state shows it).
    fn trim_before(
        &mut self,
        cutoff: time::OffsetDateTime,
        max: usize,
    ) -> Result<TrimmedBefore, HistoryError> {
        let events = self.trim_events_before(cutoff, max);
        if self.stopped.is_none() {
            let _ = self.trim_images_before(cutoff.unix_timestamp());
        }
        if self.stopped.is_none() {
            let _ = self.trim_attachments_before(cutoff.unix_timestamp());
        }
        events
    }

    fn trim_events_before(
        &mut self,
        cutoff: time::OffsetDateTime,
        max: usize,
    ) -> Result<TrimmedBefore, HistoryError> {
        if let Some(why) = &self.stopped {
            return Err(HistoryError::Stopped(why.clone()));
        }
        let read = |e: rusqlite::Error| HistoryError::Read(DbError::from(e).to_string());
        let mut cut = None;
        let mut count = 0u64;
        let mut unreadable = false;
        {
            let mut q = self
                .conn
                .prepare("SELECT seq, room_id, kind, body FROM event ORDER BY seq LIMIT ?1")
                .map_err(read)?;
            let limit = i64::try_from(max).unwrap_or(i64::MAX);
            let mut rows = q.query(params![limit]).map_err(read)?;
            while let Some(r) = rows.next().map_err(read)? {
                let seq = to_u64(r.get(0).map_err(read)?, "sequence")
                    .map_err(|e| HistoryError::Read(e.to_string()))?;
                let ev = open_event(
                    &self.sealer,
                    seq,
                    r.get(1).map_err(read)?,
                    r.get(2).map_err(read)?,
                    &r.get::<_, Vec<u8>>(3).map_err(read)?,
                )?;
                match event_time(&ev.body) {
                    Some(at) if at < cutoff => {
                        cut = Some(seq);
                        count += 1;
                    }
                    Some(_) => break,
                    None => {
                        unreadable = true;
                        break;
                    }
                }
            }
        }
        let Some(cut) = cut else {
            return Ok(TrimmedBefore {
                count: 0,
                unreadable,
            });
        };
        let oldest = self.facts.oldest_seq.max(cut + 1);
        let fault = self.fault.clone();
        let sealer = &self.sealer;
        let written = (|| -> Result<(), WriteFailure> {
            let s = |e: DbError| WriteFailure::Before(e.to_string());
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| s(e.into()))?;
            let cut = to_i64(cut).map_err(s)?;
            tx.execute("DELETE FROM event WHERE seq <= ?1", params![cut])
                .map_err(|e| s(e.into()))?;
            put_meta(&tx, sealer, META_OLDEST, &oldest.to_be_bytes()).map_err(s)?;
            tx.execute_batch("PRAGMA incremental_vacuum;")
                .map_err(|e| s(e.into()))?;
            commit(tx, &fault)
        })()
        .and_then(|()| {
            fault
                .at(HistoryFault::AfterCommit)
                .map_err(|e| WriteFailure::After(e.to_string()))
        });
        match written {
            Ok(()) => match read_facts(&self.conn, &self.sealer) {
                Ok(found) => {
                    self.facts = found;
                    Ok(TrimmedBefore { count, unreadable })
                }
                Err(e) => Err(self.settle(e.to_string())),
            },
            Err(WriteFailure::Commit(why)) => Err(self.stop(why)),
            Err(WriteFailure::Before(why) | WriteFailure::After(why)) => Err(self.settle(why)),
        }
    }

    fn page(
        &self,
        room_id: &str,
        before_seq: Option<u64>,
        limit: usize,
    ) -> Result<Page, HistoryError> {
        let read = |e: rusqlite::Error| HistoryError::Read(DbError::from(e).to_string());
        let before = before_seq.map_or(i64::MAX, |s| i64::try_from(s).unwrap_or(i64::MAX));
        let mut q = self
            .conn
            .prepare(
                "SELECT seq, kind, body FROM event WHERE room_id = ?1 AND seq < ?2 \
                 ORDER BY seq DESC LIMIT ?3",
            )
            .map_err(read)?;
        let rows: Vec<(i64, String, Vec<u8>)> = q
            .query_map(params![room_id, before, (limit + 1) as i64], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .map_err(read)?
            .collect::<Result<_, _>>()
            .map_err(read)?;
        let more = rows.len() > limit;
        let mut events = Vec::with_capacity(limit);
        for (seq, kind, body) in rows.into_iter().take(limit) {
            let seq =
                u64::try_from(seq).map_err(|_| HistoryError::Corrupt("bad sequence".into()))?;
            events.push(open_event(&self.sealer, seq, room_id.into(), kind, &body)?);
        }
        events.reverse();
        Ok(Page { events, more })
    }

    /// The newest `n` events of `kinds` of a room, oldest first. Walks the room's index backwards
    /// and opens only the rows it returns.
    fn room_tail(
        &self,
        room_id: &str,
        kinds: &[&str],
        n: usize,
    ) -> Result<Vec<HistoryEvent>, HistoryError> {
        let read = |e: rusqlite::Error| HistoryError::Read(DbError::from(e).to_string());
        let mut q = self
            .conn
            .prepare("SELECT seq, kind, body FROM event WHERE room_id = ?1 ORDER BY seq DESC")
            .map_err(read)?;
        let mut rows = q.query(params![room_id]).map_err(read)?;
        let mut events = Vec::new();
        while events.len() < n
            && let Some(r) = rows.next().map_err(read)?
        {
            let kind: String = r.get(1).map_err(read)?;
            if !kinds.contains(&kind.as_str()) {
                continue;
            }
            let seq: i64 = r.get(0).map_err(read)?;
            let seq =
                u64::try_from(seq).map_err(|_| HistoryError::Corrupt("bad sequence".into()))?;
            let body: Vec<u8> = r.get(2).map_err(read)?;
            events.push(open_event(&self.sealer, seq, room_id.into(), kind, &body)?);
        }
        events.reverse();
        Ok(events)
    }

    fn range(
        &self,
        after_seq: u64,
        up_to_seq: u64,
        rooms: &HashSet<String>,
    ) -> Result<RangeFrame, HistoryError> {
        let read = |e: rusqlite::Error| HistoryError::Read(DbError::from(e).to_string());
        let up_to = up_to_seq.min(self.facts.last_seq);
        if after_seq >= up_to {
            return Ok(RangeFrame {
                events: Vec::new(),
                scanned_to: after_seq.max(up_to),
                done: true,
                // Not an empty answer: the client is ahead of this history.
                ahead: after_seq > self.facts.last_seq,
                damaged: BTreeSet::new(),
            });
        }
        let clamp = |s: u64| i64::try_from(s).unwrap_or(i64::MAX);
        let mut q = self
            .conn
            .prepare(
                "SELECT seq, room_id, kind, body FROM event WHERE seq > ?1 AND seq <= ?2 \
                 ORDER BY seq LIMIT ?3",
            )
            .map_err(read)?;
        let mut rows = q
            .query(params![
                clamp(after_seq),
                clamp(up_to),
                RANGE_SCAN_ROWS as i64
            ])
            .map_err(read)?;
        let (mut events, mut bytes, mut scanned_to, mut seen) = (Vec::new(), 0usize, after_seq, 0);
        let mut damaged = BTreeSet::new();
        while let Some(r) = rows.next().map_err(read)? {
            seen += 1;
            let seq: i64 = r.get(0).map_err(read)?;
            let seq =
                u64::try_from(seq).map_err(|_| HistoryError::Corrupt("bad sequence".into()))?;
            let room: String = r.get(1).map_err(read)?;
            if rooms.contains(&room) && !damaged.contains(&room) {
                let kind: String = r.get(2).map_err(read)?;
                let body: Vec<u8> = r.get(3).map_err(read)?;
                match open_event(&self.sealer, seq, room.clone(), kind, &body) {
                    Ok(e) => {
                        if !events.is_empty() && bytes + e.frame_size() > MAX_FRAME_BYTES {
                            return Ok(RangeFrame {
                                events,
                                scanned_to,
                                done: false,
                                ahead: false,
                                damaged,
                            });
                        }
                        bytes += e.frame_size();
                        events.push(e);
                    }
                    // L3: one bad row costs its room, not the whole replay. The room's events
                    // of this frame go too; the caller answers for it with a snapshot.
                    Err(HistoryError::Corrupt(_)) => {
                        events.retain(|e: &HistoryEvent| e.room_id != room);
                        bytes = events.iter().map(HistoryEvent::frame_size).sum();
                        damaged.insert(room);
                    }
                    Err(e) => return Err(e),
                }
            }
            scanned_to = seq;
        }
        // Fewer rows than asked for: everything up to `up_to` was looked at.
        if seen < RANGE_SCAN_ROWS {
            scanned_to = up_to;
        }
        Ok(RangeFrame {
            events,
            scanned_to,
            done: scanned_to >= up_to,
            ahead: false,
            damaged,
        })
    }

    /// The sequence numbers (and rooms) of the first `n` events of the set with
    /// `lo < seq <= hi`, in ascending (`desc` false) or descending order. One bounded query per
    /// room on the `(room_id, seq)` index (`LIMIT n`, nothing but the index is read), merged
    /// here: no scan beyond `rooms.len() * n` index entries, and no bodies are loaded yet.
    fn pick_rooms(
        &self,
        rooms: &[String],
        lo: i64,
        hi: i64,
        n: usize,
        desc: bool,
    ) -> Result<Vec<(u64, usize)>, HistoryError> {
        let read = |e: rusqlite::Error| HistoryError::Read(DbError::from(e).to_string());
        let mut q = self
            .conn
            .prepare(if desc {
                "SELECT seq FROM event WHERE room_id = ?1 AND seq > ?2 AND seq <= ?3 \
                 ORDER BY seq DESC LIMIT ?4"
            } else {
                "SELECT seq FROM event WHERE room_id = ?1 AND seq > ?2 AND seq <= ?3 \
                 ORDER BY seq LIMIT ?4"
            })
            .map_err(read)?;
        let mut picked: Vec<(u64, usize)> = Vec::new();
        for (i, room) in rooms.iter().enumerate() {
            let seqs: Vec<i64> = q
                .query_map(params![room, lo, hi, n as i64], |r| r.get(0))
                .map_err(read)?
                .collect::<Result<_, _>>()
                .map_err(read)?;
            for s in seqs {
                let s =
                    u64::try_from(s).map_err(|_| HistoryError::Corrupt("bad sequence".into()))?;
                picked.push((s, i));
            }
        }
        // Sequence numbers are unique over all rooms.
        if desc {
            picked.sort_unstable_by_key(|p| std::cmp::Reverse(p.0));
        } else {
            picked.sort_unstable_by_key(|p| p.0);
        }
        picked.truncate(n);
        Ok(picked)
    }

    /// Open the picked events in order, until [`MAX_FRAME_BYTES`] would be passed (the first one
    /// is always taken). `true` if the size cap cut the list short.
    fn load_picked(
        &self,
        rooms: &[String],
        picked: &[(u64, usize)],
    ) -> Result<(Vec<HistoryEvent>, bool), HistoryError> {
        let read = |e: rusqlite::Error| HistoryError::Read(DbError::from(e).to_string());
        let mut q = self
            .conn
            .prepare("SELECT kind, body FROM event WHERE seq = ?1 AND room_id = ?2")
            .map_err(read)?;
        let (mut events, mut bytes) = (Vec::with_capacity(picked.len()), 0usize);
        for &(seq, i) in picked {
            let room = &rooms[i];
            let key = to_i64(seq).map_err(|e| HistoryError::Read(e.to_string()))?;
            let (kind, sealed): (String, Vec<u8>) = q
                .query_row(params![key, room], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(read)?;
            let e = open_event(&self.sealer, seq, room.clone(), kind, &sealed)?;
            if !events.is_empty() && bytes + e.frame_size() > MAX_FRAME_BYTES {
                return Ok((events, true));
            }
            bytes += e.frame_size();
            events.push(e);
        }
        Ok((events, false))
    }

    /// See [`History::range_rooms`].
    fn range_rooms(
        &self,
        rooms: &[String],
        from_seq: u64,
        to_seq: Option<u64>,
        limit: usize,
    ) -> Result<(Vec<HistoryEvent>, bool), HistoryError> {
        let clamp = |s: u64| i64::try_from(s).unwrap_or(i64::MAX);
        let hi = to_seq.map_or(i64::MAX, clamp);
        // One more than asked for tells whether there is more.
        let picked = self.pick_rooms(rooms, clamp(from_seq), hi, limit + 1, false)?;
        let more_rows = picked.len() > limit;
        let picked = &picked[..picked.len().min(limit)];
        let (events, cut) = self.load_picked(rooms, picked)?;
        Ok((events, more_rows || cut))
    }

    /// See [`History::page_rooms`]. Newest first.
    fn page_rooms(
        &self,
        rooms: &[String],
        before_seq: Option<u64>,
        limit: usize,
    ) -> Result<(Vec<HistoryEvent>, bool), HistoryError> {
        let hi = match before_seq {
            None => i64::MAX,
            Some(0) => return Ok((Vec::new(), false)),
            Some(s) => i64::try_from(s - 1).unwrap_or(i64::MAX),
        };
        // One more than asked for tells whether there is more.
        let picked = self.pick_rooms(rooms, 0, hi, limit + 1, true)?;
        let more_rows = picked.len() > limit;
        let picked = &picked[..picked.len().min(limit)];
        let (events, cut) = self.load_picked(rooms, picked)?;
        Ok((events, more_rows || cut))
    }

    /// See [`History::recent_rooms`]. Oldest first.
    fn recent_rooms(
        &self,
        rooms: &[String],
        limit: usize,
    ) -> Result<Vec<HistoryEvent>, HistoryError> {
        // The size cap drops the oldest of the newest `limit`, never the newest.
        let (mut events, _) = self.page_rooms(rooms, None, limit)?;
        events.reverse();
        Ok(events)
    }

    /// See [`History::latest_seq_rooms`].
    fn latest_seq_rooms(&self, rooms: &[String]) -> Result<Option<u64>, HistoryError> {
        let read = |e: rusqlite::Error| HistoryError::Read(DbError::from(e).to_string());
        let mut q = self
            .conn
            .prepare("SELECT MAX(seq) FROM event WHERE room_id = ?1")
            .map_err(read)?;
        let mut latest = None;
        for room in rooms {
            let s: Option<i64> = q.query_row(params![room], |r| r.get(0)).map_err(read)?;
            if let Some(s) = s {
                let s =
                    u64::try_from(s).map_err(|_| HistoryError::Corrupt("bad sequence".into()))?;
                latest = latest.max(Some(s));
            }
        }
        Ok(latest)
    }
}

fn set_floor(c: &Connection, room_id: &str, floor: u64) -> Result<(), DbError> {
    c.execute(
        "INSERT INTO room_trim (room_id, first_seq) VALUES (?1, ?2) \
         ON CONFLICT (room_id) DO UPDATE SET first_seq = max(first_seq, excluded.first_seq)",
        params![room_id, to_i64(floor)?],
    )?;
    Ok(())
}

/// Write one group commit: the rows, the trims it makes necessary, and `lastSeq`. `next` comes
/// in with the new `last_seq` and leaves as the facts after the commit.
fn write_batch(
    conn: &mut Connection,
    sealer: &Sealer,
    rows: &[(u64, &NewEvent, Vec<u8>)],
    next: &mut Facts,
    limits: Limits,
    fault: &Fault,
) -> Result<(), WriteFailure> {
    let s = |e: DbError| WriteFailure::Before(e.to_string());
    let sq = |e: rusqlite::Error| WriteFailure::Before(DbError::from(e).to_string());
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sq)?;
    let mut touched = BTreeSet::new();
    {
        let mut insert = tx
            .prepare("INSERT INTO event (seq, room_id, kind, body) VALUES (?1, ?2, ?3, ?4)")
            .map_err(sq)?;
        for (seq, e, sealed) in rows {
            insert
                .execute(params![to_i64(*seq).map_err(s)?, e.room_id, e.kind, sealed])
                .map_err(sq)?;
            let st = next.rooms.entry(e.room_id.clone()).or_default();
            st.events += 1;
            st.output_events += u64::from(is_output_kind(&e.kind));
            st.bytes += sealed.len() as u64;
            next.total_bytes += sealed.len() as u64;
            touched.insert(e.room_id.as_str());
        }
    }
    let old_oldest = next.oldest_seq;
    let trimmed = trim(&tx, next, &touched, limits).map_err(s)?;
    put_meta(&tx, sealer, META_LAST, &next.last_seq.to_be_bytes()).map_err(s)?;
    if next.oldest_seq != old_oldest {
        put_meta(&tx, sealer, META_OLDEST, &next.oldest_seq.to_be_bytes()).map_err(s)?;
    }
    if trimmed {
        tx.execute_batch("PRAGMA incremental_vacuum;").map_err(sq)?;
    }
    commit(tx, fault)
}

/// The last step of a write. Only a failure up to the hooks leaves the transaction to be rolled
/// back with a certain result; a failure of `commit` itself never does (L1).
fn commit(tx: rusqlite::Transaction<'_>, fault: &Fault) -> Result<(), WriteFailure> {
    fault
        .at(HistoryFault::BeforeCommit)
        .map_err(|e| WriteFailure::Before(e.to_string()))?;
    fault
        .at(HistoryFault::AtCommit)
        .map_err(|e| WriteFailure::Commit(e.to_string()))?;
    tx.commit()
        .map_err(|e| WriteFailure::Commit(DbError::from(e).to_string()))
}

/// Delete the oldest events of each touched room over its limits, then the oldest of all while
/// the total is over its limit. Returns whether anything was deleted.
fn trim(
    tx: &Connection,
    next: &mut Facts,
    touched: &BTreeSet<&str>,
    limits: Limits,
) -> Result<bool, DbError> {
    let mut deleted = false;
    for &room in touched {
        let st = next.rooms.get(room).copied().unwrap_or_default();
        let over = |s: RoomStats| {
            s.events > limits.room_events
                || s.bytes > limits.room_bytes
                || s.output_events > limits.room_output_events
        };
        if !over(st) {
            continue;
        }
        let mut left = st;
        let mut cut_out = None;
        // First the oldest output events, as far as they help (the event and byte limits too).
        {
            let mut q = tx.prepare(&format!(
                "SELECT seq, length(body) FROM event WHERE room_id = ?1 AND kind IN ({}) \
                 ORDER BY seq",
                output_kinds_sql()
            ))?;
            let mut rows = q.query(params![room])?;
            while over(left) && left.output_events > 0 {
                let Some(r) = rows.next()? else { break };
                cut_out = Some(to_u64(r.get(0)?, "sequence")?);
                left.events = left.events.saturating_sub(1);
                left.output_events = left.output_events.saturating_sub(1);
                left.bytes = left.bytes.saturating_sub(to_u64(r.get(1)?, "size")?);
            }
        }
        if let Some(cut) = cut_out {
            tx.execute(
                &format!(
                    "DELETE FROM event WHERE room_id = ?1 AND seq <= ?2 AND kind IN ({})",
                    output_kinds_sql()
                ),
                params![room, to_i64(cut)?],
            )?;
        }
        // Then, if that was not enough, the oldest of any kind.
        let mut cut_any = None;
        if over(left) {
            let mut q = tx.prepare(
                "SELECT seq, length(body), kind FROM event WHERE room_id = ?1 ORDER BY seq",
            )?;
            let mut rows = q.query(params![room])?;
            while over(left) {
                let Some(r) = rows.next()? else { break };
                let seq = to_u64(r.get(0)?, "sequence")?;
                cut_any = Some(seq);
                left.events = left.events.saturating_sub(1);
                if is_output_kind(&r.get::<_, String>(2)?) {
                    left.output_events = left.output_events.saturating_sub(1);
                }
                left.bytes = left.bytes.saturating_sub(to_u64(r.get(1)?, "size")?);
            }
        }
        if let Some(cut) = cut_any {
            tx.execute(
                "DELETE FROM event WHERE room_id = ?1 AND seq <= ?2",
                params![room, to_i64(cut)?],
            )?;
        }
        let Some(cut) = cut_out.max(cut_any) else {
            continue;
        };
        next.total_bytes = next
            .total_bytes
            .saturating_sub(st.bytes.saturating_sub(left.bytes));
        if left.events == 0 {
            next.rooms.remove(room);
        } else {
            next.rooms.insert(room.to_string(), left);
        }
        let floor = next.floors.entry(room.to_string()).or_default();
        *floor = (*floor).max(cut + 1);
        set_floor(tx, room, cut + 1)?;
        deleted = true;
    }
    if next.total_bytes > limits.total_bytes {
        let mut cut = None;
        let mut minus: HashMap<String, RoomStats> = HashMap::new();
        {
            let mut q =
                tx.prepare("SELECT seq, room_id, length(body), kind FROM event ORDER BY seq")?;
            let mut rows = q.query([])?;
            let mut total = next.total_bytes;
            while total > limits.total_bytes {
                let Some(r) = rows.next()? else { break };
                cut = Some(to_u64(r.get(0)?, "sequence")?);
                let len = to_u64(r.get(2)?, "size")?;
                let m = minus.entry(r.get(1)?).or_default();
                m.events += 1;
                m.output_events += u64::from(is_output_kind(&r.get::<_, String>(3)?));
                m.bytes += len;
                total = total.saturating_sub(len);
            }
        }
        if let Some(cut) = cut {
            tx.execute("DELETE FROM event WHERE seq <= ?1", params![to_i64(cut)?])?;
            for (room, m) in minus {
                next.total_bytes = next.total_bytes.saturating_sub(m.bytes);
                if let Some(st) = next.rooms.get_mut(&room) {
                    st.events = st.events.saturating_sub(m.events);
                    st.output_events = st.output_events.saturating_sub(m.output_events);
                    st.bytes = st.bytes.saturating_sub(m.bytes);
                    if st.events == 0 {
                        next.rooms.remove(&room);
                    }
                }
            }
            next.oldest_seq = next.oldest_seq.max(cut + 1);
            deleted = true;
        }
    }
    Ok(deleted)
}

// ------------------------------------------------------------------ worker and handle

type Job = Box<dyn FnOnce(&mut Db) + Send>;

enum Msg {
    Append(Pending),
    Run(Job),
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerEnd {
    Finished,
    Died,
}

/// Like `handle.rs`: a second thread joins the worker, so the end is reported only once no code
/// of the worker can run any more, even after a panic.
fn spawn(worker: impl FnOnce() + Send + 'static) -> io::Result<watch::Receiver<Option<WorkerEnd>>> {
    let (tx, ended) = watch::channel(None);
    std::thread::Builder::new()
        .name("agettalk-history-end".into())
        .spawn(move || {
            let thread = std::thread::Builder::new().name("agettalk-history".into());
            let end = match thread.spawn(worker).map(|w| w.join()) {
                Ok(Ok(())) => WorkerEnd::Finished,
                Ok(Err(_panic)) => WorkerEnd::Died,
                Err(_) => WorkerEnd::Finished,
            };
            tx.send_replace(Some(end));
        })?;
    Ok(ended)
}

async fn wait_for_end(mut ended: watch::Receiver<Option<WorkerEnd>>) -> WorkerEnd {
    if let Ok(end) = ended.wait_for(Option::is_some).await
        && let Some(end) = *end
    {
        return end;
    }
    std::future::pending().await
}

/// The worker loop. Appends that are already queued go into one commit; any other request ends
/// the batch, and runs after its commit, so it sees every append queued before it.
fn serve(mut db: Db, mut rx: mpsc::Receiver<Msg>) {
    let mut carry = None;
    loop {
        let msg = match carry.take() {
            Some(m) => m,
            None => match rx.blocking_recv() {
                Some(m) => m,
                None => break,
            },
        };
        match msg {
            Msg::Append(p) => {
                let mut batch = vec![p];
                while batch.len() < GROUP_COMMIT_MAX {
                    match rx.try_recv() {
                        Ok(Msg::Append(p)) => batch.push(p),
                        Ok(other) => {
                            carry = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                db.append_batch(batch);
            }
            Msg::Run(job) => {
                job(&mut db);
                db.publish();
            }
            // Refuse new requests, finish the accepted ones.
            Msg::Close => rx.close(),
        }
    }
    // Checkpoints the WAL into the file and removes it.
    let _ = db.conn.close();
}

/// Handle to the history worker. Cheap to clone. When every clone is gone, the worker finishes
/// the queued requests and closes the file; [`Self::close`] does the same and waits for it.
#[derive(Clone)]
pub struct History {
    tx: mpsc::Sender<Msg>,
    closing: Arc<AtomicBool>,
    ended: watch::Receiver<Option<WorkerEnd>>,
    progress: SharedProgress,
}

impl fmt::Debug for History {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("History(..)")
    }
}

impl History {
    /// Open `<data_dir>/history.db`, or create it. `data_dir` must be the directory of the store
    /// that gave out `key`, and that store must be open. See [`OpenReport`] for what to do next.
    pub async fn open(
        data_dir: PathBuf,
        key: HistoryKey,
        checkpoint: Option<HistoryCheckpoint>,
    ) -> Result<(Self, OpenReport), HistoryOpenError> {
        Self::open_with(HistoryOptions::new(data_dir, key, checkpoint)).await
    }

    pub async fn open_with(opts: HistoryOptions) -> Result<(Self, OpenReport), HistoryOpenError> {
        let (tx, rx) = mpsc::channel::<Msg>(QUEUE);
        let (opened_tx, opened_rx) = oneshot::channel();
        let shared = SharedProgress::default();
        let worker_progress = shared.clone();
        let ended = spawn(move || {
            let db = match Db::open(&opts, worker_progress) {
                Ok((db, report)) => {
                    if opened_tx.send(Ok(report)).is_err() {
                        return;
                    }
                    db
                }
                Err(e) => {
                    let _ = opened_tx.send(Err(e));
                    return;
                }
            };
            drop(opts);
            serve(db, rx);
        })
        .map_err(|_| HistoryOpenError::Worker)?;
        match opened_rx.await.unwrap_or(Err(HistoryOpenError::Worker)) {
            Ok(report) => Ok((
                Self {
                    tx,
                    closing: Arc::default(),
                    progress: shared,
                    ended,
                },
                report,
            )),
            Err(e) => {
                wait_for_end(ended).await;
                Err(e)
            }
        }
    }

    fn not_accepted(&self) -> HistoryError {
        if self.closing.load(Ordering::SeqCst) {
            HistoryError::Closed
        } else {
            HistoryError::Stopped("the history worker stopped".into())
        }
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Db) -> Result<T, HistoryError> + Send + 'static,
    ) -> Result<T, HistoryError> {
        let (tx, rx) = oneshot::channel();
        let job: Job = Box::new(move |db| {
            let _ = tx.send(f(db));
        });
        if self.tx.send(Msg::Run(job)).await.is_err() {
            return Err(self.not_accepted());
        }
        rx.await
            .map_err(|_| HistoryError::Unknown("the history worker stopped".into()))?
    }

    /// Store one persistent event. Returns its sequence number **once its commit is on disk**;
    /// only then may it be sent to anyone. On any error the event must not be sent: lock the
    /// room's input and report `history.unavailable` (§5.2). Dropping the future does not cancel
    /// an append that was already queued.
    pub async fn append(&self, event: NewEvent) -> Result<u64, HistoryError> {
        check_event(&event).map_err(HistoryError::Refused)?;
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(Msg::Append(Pending { event, reply }))
            .await
            .is_err()
        {
            return Err(self.not_accepted());
        }
        rx.await
            .map_err(|_| HistoryError::Unknown("the history worker stopped".into()))?
    }

    /// Store several events, **in this order**: each one is queued before the next, so their
    /// sequence numbers follow the order of `events` (appends of other callers may fall between
    /// them). Queued together, they share commits ([`GROUP_COMMIT_MAX`] each). One result per
    /// event, in order; each means what [`Self::append`]'s does. A refused event (see
    /// [`Self::append`]) is not queued and does not stop the others.
    pub async fn append_many(&self, events: Vec<NewEvent>) -> Vec<Result<u64, HistoryError>> {
        let mut waits = Vec::with_capacity(events.len());
        for event in events {
            if let Err(why) = check_event(&event) {
                waits.push(Err(HistoryError::Refused(why)));
                continue;
            }
            let (reply, rx) = oneshot::channel();
            if self
                .tx
                .send(Msg::Append(Pending { event, reply }))
                .await
                .is_err()
            {
                waits.push(Err(self.not_accepted()));
                continue;
            }
            waits.push(Ok(rx));
        }
        let mut out = Vec::with_capacity(waits.len());
        for w in waits {
            out.push(match w {
                Ok(rx) => rx.await.unwrap_or_else(|_| {
                    Err(HistoryError::Unknown("the history worker stopped".into()))
                }),
                Err(e) => Err(e),
            });
        }
        out
    }

    /// The newest `n` (1 to [`MAX_RECENT`]) events of a room whose kind is one of `kinds`, oldest
    /// first. For the state of a room after a restart (its last generation, its unfinished
    /// inputs) without reading its whole history. A row that fails its seal fails the call.
    pub async fn room_tail(
        &self,
        room_id: &str,
        kinds: &[&'static str],
        n: usize,
    ) -> Result<Vec<HistoryEvent>, HistoryError> {
        if !(1..=MAX_RECENT).contains(&n) {
            return Err(HistoryError::Refused("count out of range"));
        }
        if !room_id_ok(room_id) {
            return Err(HistoryError::Refused("malformed room id"));
        }
        let (room, kinds) = (room_id.to_string(), kinds.to_vec());
        self.run(move |db| db.room_tail(&room, &kinds, n)).await
    }

    /// The epoch and the last committed sequence as the worker last published them (after
    /// every request, and before the callers of an append are told). Does not wait for the
    /// worker. `None` before the history is open.
    pub fn progress(&self) -> Option<HistoryCheckpoint> {
        let p = lock_progress(&self.progress);
        Some(HistoryCheckpoint {
            epoch: p.epoch?,
            seq: p.last_seq,
        })
    }

    /// Delete every event of a room (H3). Returns the room's new first sequence; the caller then
    /// appends `room.history_cleared`.
    ///
    /// **Also the way to delete a room's history when the room itself is deleted**: the history
    /// does not follow the room records, so the caller must call this separately (and, if the
    /// room is gone for good, may then append `room.deleted`). Without it the events stay.
    pub async fn clear_room(&self, room_id: &str) -> Result<u64, HistoryError> {
        if !room_id_ok(room_id) {
            return Err(HistoryError::Refused("malformed room id"));
        }
        let room = room_id.to_string();
        self.run(move |db| db.clear_room(&room, &[])).await
    }

    /// [`Self::clear_room`] and `events` appended after it, **in one transaction** (H3): either
    /// the room's old events are gone and `events` are stored, or nothing changed. For the
    /// marker (`room.history_cleared`) and the room's state, so that a failure or a crash never
    /// leaves a room without events whose generation would start again. Every event must be of
    /// `room_id` and pass the checks of [`Self::append`]. Returns the room's new first sequence,
    /// which is the first event's (the others follow it in order).
    pub async fn clear_room_with(
        &self,
        room_id: &str,
        events: Vec<NewEvent>,
    ) -> Result<u64, HistoryError> {
        if !room_id_ok(room_id) {
            return Err(HistoryError::Refused("malformed room id"));
        }
        for e in &events {
            check_event(e).map_err(HistoryError::Refused)?;
            if e.room_id != room_id {
                return Err(HistoryError::Refused("an event of another room"));
            }
        }
        if events.len() > GROUP_COMMIT_MAX {
            return Err(HistoryError::Refused("too many events"));
        }
        let room = room_id.to_string();
        self.run(move |db| db.clear_room(&room, &events)).await
    }

    /// Delete events older than `cutoff`, at most `max` of the oldest (H4, the owner's
    /// retention period). Says how many went. An event whose time can't be read stops the
    /// count, so nothing newer is ever deleted for it ([`TrimmedBefore::unreadable`]: the
    /// caller should say so, once). Call it again while it deletes `max`.
    pub async fn trim_before(
        &self,
        cutoff: time::OffsetDateTime,
        max: usize,
    ) -> Result<TrimmedBefore, HistoryError> {
        self.run(move |db| db.trim_before(cutoff, max)).await
    }

    /// Whether the history takes writes now: one commit that stores nothing new (no event, no
    /// sequence used). For a caller that locked something after a failed append and wants to
    /// know when appends would work again. A failure means what it means for an append (a
    /// failed `commit` stops the history, [`HistoryError::Stopped`] stays).
    pub async fn probe(&self) -> Result<(), HistoryError> {
        self.run(|db| db.probe()).await
    }

    /// The rooms that have events now (a deleted room's history that is still here can be
    /// found and cleared with [`Self::clear_room`]).
    pub async fn room_ids(&self) -> Result<Vec<String>, HistoryError> {
        self.run(|db| {
            let mut v: Vec<String> = db.facts.rooms.keys().cloned().collect();
            v.sort();
            Ok(v)
        })
        .await
    }

    /// Up to `limit` (1 to [`MAX_PAGE`]) events of a room before `before_seq` (`None`: the
    /// newest), oldest first.
    pub async fn page(
        &self,
        room_id: &str,
        before_seq: Option<u64>,
        limit: usize,
    ) -> Result<Page, HistoryError> {
        if !room_id_ok(room_id) {
            return Err(HistoryError::Refused("malformed room id"));
        }
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(HistoryError::Refused("page limit out of range"));
        }
        let room = room_id.to_string();
        self.run(move |db| db.page(&room, before_seq, limit)).await
    }

    /// The newest `n` (1 to [`MAX_RECENT`]) events of a room, oldest first.
    pub async fn recent(&self, room_id: &str, n: usize) -> Result<Vec<HistoryEvent>, HistoryError> {
        if !(1..=MAX_RECENT).contains(&n) {
            return Err(HistoryError::Refused("count out of range"));
        }
        if !room_id_ok(room_id) {
            return Err(HistoryError::Refused("malformed room id"));
        }
        let room = room_id.to_string();
        self.run(move |db| db.page(&room, None, n).map(|p| p.events))
            .await
    }

    /// One replay frame: the events with `after_seq < seq <= up_to_seq` of the rooms in `rooms`
    /// only (those the device may `view` now), in order, at most [`MAX_FRAME_BYTES`]. Call again
    /// from `scanned_to` until `done`.
    ///
    /// **If `after_seq` is larger than the last sequence, this is not an empty `done` answer:
    /// the frame has [`RangeFrame::ahead`] set, and the caller must handle the request as a
    /// snapshot.** (`after_seq == last_seq` is the normal "nothing new".) Whether a replay is
    /// complete at all, with the floors of the rooms, is [`Self::replay_complete`].
    pub async fn range(
        &self,
        after_seq: u64,
        up_to_seq: u64,
        rooms: HashSet<String>,
    ) -> Result<RangeFrame, HistoryError> {
        self.run(move |db| db.range(after_seq, up_to_seq, &rooms))
            .await
    }

    /// The events with `from_seq < seq <= to_seq` (`None`: no upper bound) of all `rooms` read as
    /// **one timeline** (a group room and its lanes), ascending by sequence, at most `limit`
    /// (1 to [`MAX_ROOMS_RANGE`]). Cut short as well when the events would pass
    /// [`MAX_FRAME_BYTES`] (the first is always returned). The flag (`more`) says whether the
    /// range has events after these: more than `limit` of them, or the size cap cut the list.
    /// While it is `true`, ask again with the last sequence as `from_seq`. Room ids are checked
    /// (at most [`MAX_ROOM_SET`], duplicates count once), bound as parameters, and read with one
    /// index-bounded query per room. No room floors are applied: use [`Self::replay_complete`]
    /// for completeness. A row that fails its seal fails the call.
    pub async fn range_rooms(
        &self,
        rooms: &[&str],
        from_seq: u64,
        to_seq: Option<u64>,
        limit: usize,
    ) -> Result<(Vec<HistoryEvent>, bool), HistoryError> {
        if !(1..=MAX_ROOMS_RANGE).contains(&limit) {
            return Err(HistoryError::Refused("range limit out of range"));
        }
        let rooms = check_room_set(rooms)?;
        if rooms.is_empty() {
            return Ok((Vec::new(), false));
        }
        self.run(move |db| db.range_rooms(&rooms, from_seq, to_seq, limit))
            .await
    }

    /// Up to `limit` (1 to [`MAX_PAGE`]) events of all `rooms` as one timeline before
    /// `before_seq` (`None`: the newest), **newest first**. The flag says whether there are older
    /// events of the set than these (also set when the size cap [`MAX_FRAME_BYTES`] cut the page
    /// short: ask again with the last sequence as `before_seq`).
    pub async fn page_rooms(
        &self,
        rooms: &[&str],
        before_seq: Option<u64>,
        limit: usize,
    ) -> Result<(Vec<HistoryEvent>, bool), HistoryError> {
        if !(1..=MAX_PAGE).contains(&limit) {
            return Err(HistoryError::Refused("page limit out of range"));
        }
        let rooms = check_room_set(rooms)?;
        if rooms.is_empty() {
            return Ok((Vec::new(), false));
        }
        self.run(move |db| db.page_rooms(&rooms, before_seq, limit))
            .await
    }

    /// The newest `limit` (1 to [`MAX_ROOMS_RECENT`]) events of all `rooms` as one timeline, oldest
    /// first: the snapshot of a group. If the size cap [`MAX_FRAME_BYTES`] applies, the oldest of
    /// them are left out (the newest is always kept).
    pub async fn recent_rooms(
        &self,
        rooms: &[&str],
        limit: usize,
    ) -> Result<Vec<HistoryEvent>, HistoryError> {
        if !(1..=MAX_ROOMS_RECENT).contains(&limit) {
            return Err(HistoryError::Refused("count out of range"));
        }
        let rooms = check_room_set(rooms)?;
        if rooms.is_empty() {
            return Ok(Vec::new());
        }
        self.run(move |db| db.recent_rooms(&rooms, limit)).await
    }

    /// The newest sequence of any of `rooms`, `None` if they have no events (or the set is
    /// invalid, too large, or the history cannot be read).
    pub async fn latest_seq_rooms(&self, rooms: &[&str]) -> Option<u64> {
        let rooms = check_room_set(rooms).ok()?;
        if rooms.is_empty() {
            return None;
        }
        self.run(move |db| db.latest_seq_rooms(&rooms))
            .await
            .ok()
            .flatten()
    }

    /// The smallest sequence S such that every event with a sequence of S or more is still kept
    /// (apart from what [`Self::room_oldest_seq`] says about one room). A replay after `A` has
    /// lost nothing only if `A + 1 >= S` **and** `A + 1 >= `[`Self::room_oldest_seq`] of every
    /// room that is replayed: the floor of a room can be higher than `S` (it was trimmed or
    /// cleared on its own). Use [`Self::replay_complete`], which checks both; otherwise send a
    /// snapshot.
    pub async fn oldest_seq(&self) -> Result<u64, HistoryError> {
        self.run(|db| Ok(db.facts.oldest_seq)).await
    }

    /// [`Self::oldest_seq`] for one room: also after its own trims and its clearing.
    pub async fn room_oldest_seq(&self, room_id: &str) -> Result<u64, HistoryError> {
        let room = room_id.to_string();
        self.run(move |db| Ok(db.facts.room_oldest(&room))).await
    }

    /// Whether a replay of `rooms` after `after_seq` loses nothing: `after_seq + 1` reaches the
    /// global [`Self::oldest_seq`] **and** the [`Self::room_oldest_seq`] of each room in `rooms`
    /// (a room's own floor can be above the global one, so the global one alone is not enough),
    /// and `after_seq` is not beyond the last sequence ([`RangeFrame::ahead`]). `false` means:
    /// send a snapshot. It is also `false` if the history cannot answer (closed, stopped): a
    /// snapshot is always the safe choice.
    pub async fn replay_complete(&self, after_seq: u64, rooms: &HashSet<String>) -> bool {
        let rooms = rooms.clone();
        self.run(move |db| Ok(db.facts.replay_complete(after_seq, &rooms)))
            .await
            .unwrap_or(false)
    }

    /// The epoch and the last committed sequence, to save in the store. Save it right after
    /// [`Self::open`] when [`OpenReport::needs_checkpoint`] is set, every [`CHECKPOINT_EVERY`]
    /// events ([`Self::checkpoint_due`]) and at a normal stop; then call
    /// [`Self::checkpoint_saved`]. If the store refuses it because it must not go backwards, the
    /// store already holds a newer one: count it as saved and go on.
    pub async fn checkpoint(&self) -> Result<HistoryCheckpoint, HistoryError> {
        self.run(|db| Ok(db.checkpoint())).await
    }

    /// For a caller that looks every now and then: the checkpoint to save now, or `None`. It is
    /// due if none is known to be saved for this epoch (see [`OpenReport::needs_checkpoint`]), or
    /// the history is [`CHECKPOINT_EVERY`] or more events past the saved one. It keeps answering
    /// until [`Self::checkpoint_saved`] is told that it was saved. Does not wait for the worker.
    pub fn checkpoint_due(&self) -> Option<HistoryCheckpoint> {
        let p = lock_progress(&self.progress);
        let epoch = p.epoch?;
        let due = match p.saved {
            Some(s) => s.epoch != epoch || p.last_seq.saturating_sub(s.seq) >= CHECKPOINT_EVERY,
            None => true,
        };
        due.then_some(HistoryCheckpoint {
            epoch,
            seq: p.last_seq,
        })
    }

    /// Tell [`Self::checkpoint_due`] that `checkpoint` is saved in the store (or that the store
    /// already holds a newer one). An older one than the one known is ignored.
    pub fn checkpoint_saved(&self, checkpoint: HistoryCheckpoint) {
        let mut p = lock_progress(&self.progress);
        let newer = match p.saved {
            Some(s) if s.epoch == checkpoint.epoch => checkpoint.seq > s.seq,
            _ => true,
        };
        if newer {
            p.saved = Some(checkpoint);
        }
    }

    /// Finish accepted requests and close the file. Returns once the worker's thread has ended;
    /// the error means that it died.
    pub async fn close(&self) -> Result<(), HistoryError> {
        self.closing.store(true, Ordering::SeqCst);
        let _ = self.tx.send(Msg::Close).await;
        match wait_for_end(self.ended.clone()).await {
            WorkerEnd::Finished => Ok(()),
            WorkerEnd::Died => Err(HistoryError::Unknown("the history worker stopped".into())),
        }
    }
}

#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod tests;

/// The orchestration's tasks, dependencies, runs, schedule occurrences and outbox.
mod tasks;
pub use tasks::{
    DEP_KINDS, FINISHED_STATES, MAX_CODE_BYTES, MAX_DEP_WALK, MAX_FINISHED_TASKS, MAX_OPEN_TASKS,
    MAX_OUTBOX_LIST, MAX_OUTBOX_PAYLOAD_BYTES, MAX_REF_BYTES, MAX_TASK_DEPTH,
    MAX_TASK_INSTRUCTION_BYTES, MAX_TASK_LABEL_BYTES, MAX_TASK_LIST, MAX_TASK_RESULT_BYTES,
    MAX_TREE_TASKS, NewOutbox, OccurrenceClaim, OccurrenceOutcome, OutboxEntry, PurgedTasks,
    RunRecord, SubmitOutcome, TASK_KEEP_MS, TASK_ORIGINS, TASK_STATES, TaskRecord, TaskTransition,
    TransitionOutcome, is_finished,
};

/// Tests of `tasks`, using the helpers of `tests`.
#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod task_tests;

/// Images agents posted (schema version 2, MCP `send_image`).
mod images;
pub use images::{
    IMAGE_MIMES, IMAGE_PART_BYTES, ImagePart, MAX_IMAGE_BYTES, MAX_IMAGE_PARTS, MAX_ROOM_IMAGE_BYTES,
    MAX_ROOM_IMAGES, MAX_TOTAL_IMAGE_BYTES, NewImage,
};

/// Tests of `images`, using the helpers of `tests`.
#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod image_tests;

/// The index of the phone's attachments (schema version 3, design `attachments.md` §7).
mod attachments;
pub use attachments::{
    ATTACHMENT_KINDS, AttachmentRecord, MAX_ATTACHMENT_THUMB_BYTES, NewAttachment,
};

/// Tests of `attachments`, using the helpers of `tests`.
#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod attachment_tests;
