//! Data directory layout, first run, start-up checks and commits. Synchronous; only the worker
//! thread in `handle.rs` calls this.
//!
//! ```text
//! <data dir>/
//!   bridge.lock       single-instance lock, held while the store is open
//!   initialized       written once a store exists; its presence rules out a first run
//!   store.init/       first-run staging, only ever present after an interrupted first run
//!   store/            appears complete, by one directory rename
//!     bridge.db       SQLCipher database with sealed records
//!     anchor          sealed generation + root of the last commit (rollback check)
//!     db.key  server-tls.key  device-ca.key      one OS-protected blob each
//! ```
//!
//! First run happens only if the directory holds nothing but the lock file. Identity is used only
//! after the rename, so an interrupted staging directory can never have paired a device. It is
//! still reported rather than deleted: the owner decides.
//!
//! # Commits
//!
//! Database first, then the anchor, then the rollback record in HKCU (set, then flushed), and only
//! then success. So the anchor and the record are equal to the database or exactly one generation
//! behind it, and both are accepted at start only if the hash chain links them. Before a request
//! writes anything, `ready` settles an unknown outcome, then brings the anchor up to date, then
//! the record (`catch_up`). After its commit, it only ever moves forward (`advance`).
//! **`catch_up` must never run after a request's own commit**: its error means that nothing was
//! saved. Every anchor or record failure after the commit means "saved, but not protected".
//! `Ok` means that all three are current, also from a request that had nothing to change.
//!
//! Restoring the database and the anchor together, or the whole directory, no longer matches the
//! record. **Not detected:** restoring HKCU to the same point as well. The same user and
//! administrators can bypass all of this.
//!
//! # Start
//!
//! 1. Check the path and permissions, lock, check the contents, then open and read the record.
//!    Only an empty directory without any record becomes a first run.
//! 2. Check the keys, the database, the anchor and the identity without writing anything. (SQLite
//!    may still roll back an interrupted transaction.) Then decide exactly once.
//! 3. Only if that allows it: repair the anchor, create or update the record, run each migration
//!    step as a commit of its own, write the marker, and raise the installed version with an
//!    ordinary commit. If anything fails, the store does not open.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bridge_security::identity::{BridgeIdentity, IdentityError, IdentityParts};
use bridge_security::registry::DeviceRecord;
use bridge_security::rng::{RngError, random_bytes};
use bridge_security::update::{UpdateState, Version};
use rusqlite::Connection;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::db::{
    self, AuditEntry, AuditEvent, AuditNote, DbError, IdentityRow, SCHEMA, Snapshot, State, Step,
};
use crate::fsutil::{self, exists};
use crate::protect::{KeyProtector, KeyPurpose, ProtectError};
use crate::seal::{KEY_LEN, STORE_ID_LEN, Sealer};

#[cfg(windows)]
use crate::acl::{CheckedDir, DirError, Layout, LockedDir};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::acl_unix::{CheckedDir, DirError, Layout, LockedDir};
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use crate::record::{
    Decision, Faults, FirstRecord, MissingCommit, RecordRoot, RecordStore, RefuseReason, StoreCheck,
};

pub(crate) const LOCK_FILE: &str = "bridge.lock";
pub(crate) const MARKER_FILE: &str = "initialized";
const MARKER_TEXT: &[u8] = b"AGETTALK store initialized. Do not delete: see docs/RECOVERY.md\n";
pub(crate) const STAGING_DIR: &str = "store.init";
pub(crate) const STORE_DIR: &str = "store";
const DB_FILE: &str = "bridge.db";
const ANCHOR_FILE: &str = "anchor";
pub(crate) const KEY_MAGIC: &[u8] = b"AGTKEY01";
/// Upper bound for key and anchor files; real ones are well below 1 KiB.
const MAX_SMALL_FILE: u64 = 64 * 1024;
/// The anchor is sealed independently of the schema version so that it stays readable if a
/// migration is interrupted between its database commit and its anchor update.
const ANCHOR_SCHEMA: u32 = 0;

const KEYS: [(KeyPurpose, &str); 3] = [
    (KeyPurpose::Database, "db.key"),
    (KeyPurpose::ServerTls, "server-tls.key"),
    (KeyPurpose::DeviceCa, "device-ca.key"),
];

/// Steps at which tests can inject a failure or kill the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    /// A request has reached the store, which has not done anything yet. Like at the points
    /// `AfterCommit`, `BeforeAnchor` and `Reopen`, an error of the kind `Unsupported` is permanent.
    BeforeRequest,
    InitStagingCreated,
    InitKeyWritten,
    InitKeysDone,
    InitDatabaseDone,
    InitBeforeRename,
    InitAfterRename,
    /// All rows written, transaction not committed.
    BeforeCommit,
    /// Committed, but reported to the store as a failed commit.
    AfterCommit,
    /// Committed and confirmed; the anchor still describes the previous generation.
    BeforeAnchor,
    /// The anchor describes the current commit, but the record does not yet.
    AfterAnchor,
    /// Everything up to the record is current after a commit, also one of a migration. Success was
    /// not reported yet.
    AfterRecord,
    /// Reopening the database after a failed write.
    Reopen,
    /// A start has checked and decided everything, and has written nothing.
    ChecksDone,
    /// A start has repaired the anchor, and created or updated the record if that was needed.
    StartRecordDone,
    BeforeMigration,
    /// A migration step was committed; the anchor and record were not updated yet.
    AfterMigration,
    BeforeMarker,
    AfterMarker,
}

#[cfg(feature = "test-hooks")]
pub type FaultHook = Arc<dyn Fn(FaultPoint) -> io::Result<()> + Send + Sync>;

pub struct StoreOptions {
    pub data_dir: PathBuf,
    pub protector: Arc<dyn KeyProtector>,
    /// Extra SANs for the server certificate, which is re-created at every start.
    pub server_names: Vec<String>,
    /// The running version. Seeds the update state, and raises it if this build is newer.
    pub installed_version: Version,
    /// Where the rollback records are: Windows, the registry key below HKCU; Linux and macOS, an
    /// absolute folder outside the data directory (design unix-bridge.md W9). There is
    /// deliberately no default. A build with `test-hooks` accepts only the places of tests.
    pub record_root: String,
    #[cfg(feature = "test-hooks")]
    pub fault_hook: Option<FaultHook>,
    #[cfg(all(
        feature = "test-hooks",
        any(windows, target_os = "linux", target_os = "macos")
    ))]
    pub record_fault_hook: Option<crate::record::RecordFaultHook>,
}

impl StoreOptions {
    pub fn new(
        data_dir: PathBuf,
        protector: Arc<dyn KeyProtector>,
        server_names: Vec<String>,
        installed_version: Version,
        record_root: String,
    ) -> Self {
        Self {
            data_dir,
            protector,
            server_names,
            installed_version,
            record_root,
            #[cfg(feature = "test-hooks")]
            fault_hook: None,
            #[cfg(all(
                feature = "test-hooks",
                any(windows, target_os = "linux", target_os = "macos")
            ))]
            record_fault_hook: None,
        }
    }

    /// Whether the record root is valid. Touches nothing.
    pub fn check_record_root(record_root: &str) -> Result<(), OpenError> {
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        parse_record_root(record_root)?;
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        let _ = record_root;
        Ok(())
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    fn parsed_record_root(&self) -> Result<RecordRoot, OpenError> {
        parse_record_root(&self.record_root)
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    fn record_faults(&self) -> Faults {
        Faults {
            #[cfg(feature = "test-hooks")]
            hook: self.record_fault_hook.clone(),
        }
    }

    #[cfg(feature = "test-hooks")]
    fn fault(&self, p: FaultPoint) -> io::Result<()> {
        self.fault_hook.as_ref().map_or(Ok(()), |h| h(p))
    }

    #[cfg(not(feature = "test-hooks"))]
    fn fault(&self, _p: FaultPoint) -> io::Result<()> {
        Ok(())
    }
}

/// Why the store did not open. None of these ever leads to a new identity.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("the data directory must be an absolute path: {0}")]
    NotAbsolute(PathBuf),
    #[error("another AGETTALK Bridge is already using {0}")]
    InUse(PathBuf),
    /// Its path, volume, owner, permissions or contents are not safe. No existing file or
    /// permission was changed, but missing folders and the lock file may have been created.
    #[error("the data directory is not safe to use: {0}")]
    UnsafeDirectory(String),
    #[cfg_attr(
        windows,
        error("the registry location for the rollback record is missing or not valid: '{0}'")
    )]
    #[cfg_attr(
        not(windows),
        error("the folder for the rollback records is missing or not valid: '{0}'")
    )]
    RecordRoot(String),
    /// Linux and macOS: the record root is the data directory or inside it. Refused before
    /// anything is touched.
    #[error(
        "the folder for the rollback records ('{0}') is the data directory or inside it. It must \
         be outside, so that a copy of the data directory can never bring its own record back"
    )]
    RecordRootInside(String),
    /// No saved data and no record value was changed, unless it says that something may not be
    /// saved. Like any refused start, it may have created folders and the lock file, and flushed
    /// the record. This never means that the record or the store is missing.
    #[cfg_attr(
        windows,
        error(
            "the rollback record in the Windows registry cannot be used: {0}. The Bridge does not \
             start without it"
        )
    )]
    #[cfg_attr(
        not(windows),
        error("the rollback record cannot be used: {0}. The Bridge does not start without it")
    )]
    Record(String),
    /// A newer version may have written the record, or it changed during the start.
    #[error("the rollback record does not allow a start: {0}")]
    RecordRefused(String),
    /// The store may be an older copy. The text says what may have happened anyway. Nothing ever
    /// accepts this store as it is. Whether putting the newest copy back can help depends on the
    /// reason (`review_action`): for some, no copy can pass. So this text names no option, and
    /// only `recover` shows the ones that apply.
    #[cfg_attr(
        windows,
        error(
            "AN OWNER'S REVIEW IS REQUIRED: {0}. An older copy could restore revoked devices or \
             lift an emergency lock, so neither the service nor pairing has started. No saved \
             change and no value of the rollback record was changed. But folders and the lock \
             file may have been created, the record was flushed to disk, and SQLite may have \
             rolled back a write that had been interrupted. Keep this folder, and starting again \
             does not help. Run 'agettalk-bridge recover' to see which options apply here. Do not \
             change or delete the registry record yourself. See docs/RECOVERY.md"
        )
    )]
    #[cfg_attr(
        not(windows),
        error(
            "AN OWNER'S REVIEW IS REQUIRED: {0}. An older copy could restore revoked devices or \
             lift an emergency lock, so neither the service nor pairing has started. No saved \
             change and no part of the rollback record was changed. But folders and the lock \
             file may have been created, the record was flushed to disk, and SQLite may have \
             rolled back a write that had been interrupted. Keep this folder, and starting again \
             does not help. Run 'agettalk-bridge recover' to see which options apply here. Do not \
             change or delete the rollback record files yourself. See docs/RECOVERY.md"
        )
    )]
    ReviewRequired(String),
    /// The directory is empty, but its record still exists.
    #[cfg_attr(
        windows,
        error(
            "the store of {0} was removed, but its rollback record still exists. The Bridge does \
             not create a new identity there. Put the newest copy of the whole data directory \
             back, or run 'agettalk-bridge recover' to forget the record and start over (every \
             phone must then be paired again). Do not change or delete the registry record \
             yourself. See docs/RECOVERY.md"
        )
    )]
    #[cfg_attr(
        not(windows),
        error(
            "the store of {0} was removed, but its rollback record still exists. The Bridge does \
             not create a new identity there. Put the newest copy of the whole data directory \
             back, or run 'agettalk-bridge recover' to forget the record and start over (every \
             phone must then be paired again). Do not change or delete the rollback record files \
             yourself. See docs/RECOVERY.md"
        )
    )]
    StoreRemoved(PathBuf),
    /// A write of the start failed. The next start checks everything again.
    #[error("the store could not be brought up to date, so the Bridge did not start: {0}")]
    NotStarted(StoreError),
    #[error(
        "{dir} is not an AGETTALK data directory and is not empty (found '{found}'); refusing to \
         create a new identity there"
    )]
    UnexpectedContents { dir: PathBuf, found: String },
    #[error(
        "first-run setup was interrupted. No device can have been paired with it. Delete {0} to \
         start setup again"
    )]
    InterruptedFirstRun(PathBuf),
    #[error(
        "{0} was initialized before, but its store is missing. Restore it from a backup; see \
         docs/RECOVERY.md"
    )]
    StoreMissing(PathBuf),
    #[error("the store is incomplete: '{0}' is missing. Refusing to start; see docs/RECOVERY.md")]
    MissingPart(&'static str),
    #[error("cannot unlock '{part}': {source}")]
    KeyLocked {
        part: &'static str,
        source: ProtectError,
    },
    #[error("'{0}' is damaged or belongs to another store")]
    KeyMismatch(&'static str),
    #[error(
        "the store uses schema version {found}, but this build supports up to {supported}. \
         Install a newer AGETTALK Bridge"
    )]
    NewerSchema { found: u32, supported: u32 },
    #[error("the store is corrupt or was modified: {0}")]
    Corrupt(String),
    #[error(
        "the database does not match its rollback anchor (database generation {database}, anchor \
         generation {anchor}). An older copy may have been put back, which could restore revoked \
         devices"
    )]
    RolledBack { database: u64, anchor: u64 },
    #[error("cannot {what}: {source}")]
    Io {
        what: &'static str,
        source: io::Error,
    },
    #[error("database error: {0}")]
    Database(String),
    #[error("creating the identity failed")]
    Create,
    #[error("the storage worker could not start")]
    Worker,
}

impl From<DbError> for OpenError {
    fn from(e: DbError) -> Self {
        match e {
            DbError::Corrupt(s) => Self::Corrupt(s),
            DbError::Newer { found, supported } => Self::NewerSchema { found, supported },
            DbError::Sqlite(e) => Self::Database(e.to_string()),
            DbError::Encode(s) | DbError::Exhausted(s) => Self::Database(s.into()),
            DbError::KeyRejected => Self::Database("the database key could not be applied".into()),
        }
    }
}

impl From<IdentityError> for OpenError {
    fn from(e: IdentityError) -> Self {
        match e {
            IdentityError::Inconsistent(s) => Self::Corrupt(s.into()),
            _ => Self::Create,
        }
    }
}

impl From<RngError> for OpenError {
    fn from(_: RngError) -> Self {
        Self::Create
    }
}

impl OpenError {
    /// What this says about the store itself, if it is certain. An error that does not prove
    /// anything about the store must never count as a damaged one. That includes every error of
    /// the key store: the same keys may work again later.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    fn store_check(&self) -> Option<StoreCheck> {
        match self {
            Self::MissingPart(_) | Self::KeyMismatch(_) | Self::Corrupt(_) => {
                Some(StoreCheck::Invalid)
            }
            Self::NewerSchema { .. } => Some(StoreCheck::NewerSchema),
            Self::RolledBack { .. } => Some(StoreCheck::AnchorMismatch),
            Self::NotAbsolute(_)
            | Self::InUse(_)
            | Self::UnsafeDirectory(_)
            | Self::RecordRoot(_)
            | Self::RecordRootInside(_)
            | Self::Record(_)
            | Self::RecordRefused(_)
            | Self::ReviewRequired(_)
            | Self::StoreRemoved(_)
            | Self::NotStarted(_)
            | Self::UnexpectedContents { .. }
            | Self::InterruptedFirstRun(_)
            | Self::StoreMissing(_)
            | Self::KeyLocked { .. }
            | Self::Io { .. }
            | Self::Database(_)
            | Self::Create
            | Self::Worker => None,
        }
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn parse_record_root(text: &str) -> Result<RecordRoot, OpenError> {
    let invalid = || OpenError::RecordRoot(text.into());
    let root = RecordRoot::parse(text).map_err(|_| invalid())?;
    #[cfg(feature = "test-hooks")]
    if !root.is_for_tests() {
        return Err(invalid());
    }
    Ok(root)
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn dir_error(e: DirError, root: &Path) -> OpenError {
    match e {
        DirError::InUse { .. } => OpenError::InUse(root.to_path_buf()),
        e @ (DirError::Path { .. }
        | DirError::Volume { .. }
        | DirError::Kind { .. }
        | DirError::Permissions { .. }
        | DirError::Io { .. }) => OpenError::UnsafeDirectory(e.to_string()),
        #[cfg(windows)]
        e @ DirError::User(_) => OpenError::UnsafeDirectory(e.to_string()),
    }
}

/// The error for every decision that does not allow the start to continue. `found` is what the
/// checks of the store found. It is the clearest error, but only if the decision is about the
/// store. None of these suggests to change the registry.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn refused(decision: Decision, root: &Path, found: Option<OpenError>) -> OpenError {
    match decision {
        Decision::Review(reason) => OpenError::ReviewRequired(reason.to_string()),
        Decision::StoreRemoved(_) => OpenError::StoreRemoved(root.to_path_buf()),
        Decision::Refuse(reason) => match reason {
            RefuseReason::StoreMissing => OpenError::StoreMissing(root.to_path_buf()),
            RefuseReason::InterruptedFirstRun => {
                OpenError::InterruptedFirstRun(root.join(STAGING_DIR))
            }
            RefuseReason::UnexpectedContents => unexpected_contents(root),
            RefuseReason::InvalidStore
            | RefuseReason::NewerSchema
            | RefuseReason::AnchorMismatch => {
                found.unwrap_or_else(|| OpenError::Corrupt(reason.to_string()))
            }
            RefuseReason::NewerRecordFormat(_)
            | RefuseReason::UnknownRecord(_)
            | RefuseReason::NewerRecordVersion(_)
            | RefuseReason::ImpossibleStore
            | RefuseReason::OutOfDate => OpenError::RecordRefused(reason.to_string()),
        },
        // These never get here, unless there is a program error. Then they must not continue.
        Decision::FirstRun
        | Decision::Serve
        | Decision::CreateRecord(_)
        | Decision::UpdateRecord(_) => {
            OpenError::RecordRefused(RefuseReason::OutOfDate.to_string())
        }
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn unexpected_contents(root: &Path) -> OpenError {
    let found = if matches!(exists(&root.join(STORE_DIR)), Ok(true)) {
        STAGING_DIR.into()
    } else {
        let names = fs::read_dir(root).into_iter().flatten().flatten();
        let mut names = names.map(|e| e.file_name());
        let other = names.find(|name| name != LOCK_FILE);
        other.map_or_else(|| "?".into(), |n| n.to_string_lossy().into_owned())
    };
    OpenError::UnexpectedContents {
        dir: root.to_path_buf(),
        found,
    }
}

/// Linux and macOS: a store that was ever initialized never gets a first record again. The marker
/// is written only after the first record was confirmed, and every later write keeps one valid
/// slot, so a generation 1 store with the marker and no valid record lost its record, or is
/// reached through another path than before (a bind mount, see `acl_unix`), whose record is
/// elsewhere. Creating a second record there could later let an older copy pass through the path
/// whose record falls behind. So that is a review, like the same case past generation 1. (Windows
/// keeps creating it: stores from before the record existed have the marker and no record. No
/// Unix store is older than its record.)
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn no_second_first_record(decision: Decision, marker: bool, record: &RecordStore) -> Decision {
    use crate::record::ReviewReason;
    match decision {
        Decision::CreateRecord(_) if marker => {
            let absent = record
                .found_slots()
                .is_some_and(|s| s == crate::record::Slots::ABSENT);
            Decision::Review(if absent {
                ReviewReason::NoRecord
            } else {
                ReviewReason::NoReadableRecord
            })
        }
        other => other,
    }
}

/// Linux and macOS: the record root must not be the data directory or inside it (a copy of the
/// directory would carry its record along). Both paths are walked without links later, so their
/// plain names are compared; macOS compares them without ASCII letter case (a case-insensitive
/// volume, which is the default; other case or Unicode spellings are not caught here, and the
/// directory check then refuses the record folder as an unexpected entry anyway). A data
/// directory that is not a plain absolute path is left to the directory check, which refuses it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn record_root_outside(record_root: &RecordRoot, data: &Path) -> Result<(), OpenError> {
    use std::os::unix::ffi::OsStrExt;
    let Ok(data) = crate::acl_unix::parse(data) else {
        return Ok(());
    };
    let fold = |name: &std::ffi::OsStr| -> Vec<u8> {
        let bytes = name.as_bytes();
        if cfg!(target_os = "macos") {
            bytes.to_ascii_lowercase()
        } else {
            bytes.to_vec()
        }
    };
    let root: Vec<Vec<u8>> = record_root.path().iter().skip(1).map(fold).collect();
    let data: Vec<Vec<u8>> = data.into_iter().map(fold).collect();
    if root.starts_with(&data) {
        return Err(OpenError::RecordRootInside(crate::acl_unix::show(
            record_root.path(),
        )));
    }
    Ok(())
}

/// What to do with the record once the anchor is up to date.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
enum RecordStep {
    Keep,
    Create(FirstRecord),
    Update(MissingCommit),
}

/// Why a data directory is inspected. Both use exactly the same checks and the same decision.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// A normal start. Only this creates a store, and only after [`Decision::FirstRun`].
    Start,
    /// `recover`. Never creates a store (R4 in appendix 7): a first run is reported as it is.
    Recover,
}

/// What [`Store::inspect`] found, under the directory lock, before anything was written (apart
/// from a first run at [`Purpose::Start`]).
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) struct Inspection {
    pub(crate) decision: Decision,
    /// `None` unless the layout is a store. Otherwise the store checks: everything that was checked,
    /// or the error that counted as a damaged or mismatched store in the decision.
    pub(crate) store: Option<Result<Checked, OpenError>>,
    /// Whether the `initialized` marker was there before anything was written.
    pub(crate) marker: bool,
    /// Whether this created a store. Only ever true at [`Purpose::Start`].
    pub(crate) first_run: bool,
    /// Owns the directory lock. **This must stay the last field**, so that the database in
    /// `store` closes before the lock is released.
    pub(crate) record: RecordStore,
}

/// A store that passed every check, before anything is written.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) struct Checked {
    store_id: [u8; STORE_ID_LEN],
    sealer: Sealer,
    cipher_key: Zeroizing<[u8; KEY_LEN]>,
    conn: Connection,
    version: u32,
    current: Snapshot,
    anchor_current: bool,
    identity: BridgeIdentity,
    history_key: crate::history::HistoryKey,
}

/// Every check of an existing store, in one place: its parts, keys, database, anchor, and that the
/// identity belongs to the keys. Writes nothing itself. Opening the database can make SQLite roll
/// back an interrupted transaction.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn check_existing(opts: &StoreOptions, schema: &[Step]) -> Result<Checked, OpenError> {
    let dir = opts.data_dir.join(STORE_DIR);
    let parts = KEYS.iter().map(|k| k.1).chain([DB_FILE, ANCHOR_FILE]);
    for part in parts {
        if !exists(&dir.join(part)).map_err(io_err("inspect the store"))? {
            return Err(OpenError::MissingPart(part));
        }
    }
    let load_key = |(purpose, part): (KeyPurpose, &'static str)| {
        let file = read_small(&dir.join(part), part)?;
        unwrap_key(&*opts.protector, purpose, part, &file)
    };
    let (store_id, db_secret) = load_key(KEYS[0])?;
    let (seal_key, cipher_key) =
        split_db_key(&db_secret).ok_or(OpenError::KeyMismatch(KEYS[0].1))?;
    let (server_id, server_key_der) = load_key(KEYS[1])?;
    let (ca_id, device_ca_key_der) = load_key(KEYS[2])?;
    for (id, part) in [(server_id, KEYS[1].1), (ca_id, KEYS[2].1)] {
        if id != store_id {
            return Err(OpenError::KeyMismatch(part));
        }
    }
    // All key files belong together. Only now does SQLCipher get to read the database.
    let conn = db::connect(&dir.join(DB_FILE), &cipher_key, false)?;
    let sealer = Sealer::new(seal_key, store_id).map_err(|_| OpenError::KeyMismatch(KEYS[0].1))?;
    let history_key = crate::history::HistoryKey::derive(seal_key, store_id)
        .map_err(|_| OpenError::KeyMismatch(KEYS[0].1))?;
    let (version, current) = db::load(&conn, &sealer, schema)?;
    let anchor_current = check_anchor(&current, read_anchor(&sealer, &dir)?)?;

    // A committed key change whose key files were not all replaced yet (SEC-KEY-06): the staged
    // keys are the ones that the identity row names, so they win over the files. Checked like a
    // file: same purpose, same store.
    let staged = current.state.key_change.staged.clone();
    let from_staged = |blob: Option<&String>,
                       (purpose, part): (KeyPurpose, &'static str),
                       file_key: Zeroizing<Vec<u8>>|
     -> Result<Zeroizing<Vec<u8>>, OpenError> {
        let Some(b64) = blob else {
            return Ok(file_key);
        };
        let file = bridge_security::rng::b64std_decode(b64).ok_or(OpenError::KeyMismatch(part))?;
        let (id, key) = unwrap_key(&*opts.protector, purpose, part, &file)?;
        if id != store_id {
            return Err(OpenError::KeyMismatch(part));
        }
        Ok(key)
    };
    let server_key_der = from_staged(
        staged.as_ref().and_then(|s| s.server.as_ref()),
        KEYS[1],
        server_key_der,
    )?;
    let device_ca_key_der = from_staged(
        staged.as_ref().and_then(|s| s.device_ca.as_ref()),
        KEYS[2],
        device_ca_key_der,
    )?;

    let row = &current.state.identity;
    let identity = BridgeIdentity::restore(
        &IdentityParts {
            bridge_id: row.bridge_id.clone(),
            server_key_der,
            device_ca_key_der,
            device_ca_cert_der: db::identity_cert(row)?,
        },
        &opts.server_names,
        OffsetDateTime::now_utc(),
    )?;
    if identity_row(&identity) != *row {
        return Err(OpenError::Corrupt(
            "the private keys do not belong to the stored identity".into(),
        ));
    }
    Ok(Checked {
        store_id,
        sealer,
        cipher_key,
        conn,
        version,
        current,
        anchor_current,
        identity,
        history_key,
    })
}

/// Cannot exist: other platforms never open a store.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
enum RecordStore {}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
impl RecordStore {
    fn facts(&self, _: [u8; STORE_ID_LEN], _: &db::Index) {
        match *self {}
    }

    fn catch_up(&mut self, _: &()) -> Result<(), StoreError> {
        match *self {}
    }

    fn advance(&mut self, _: &()) -> Result<(), StoreError> {
        match *self {}
    }
}

fn io_err(what: &'static str) -> impl FnOnce(io::Error) -> OpenError {
    move |source| OpenError::Io { what, source }
}

/// Why a write failed, and whether trying again can ever help. Both always travel together: when
/// errors are combined, see [`Self::and_then`], a permanent one stays permanent.
///
/// **Permanent** means that no later request to this open store can succeed, whatever is fixed
/// outside, short of opening it again (which may also be refused). Only use it if that is certain:
/// a disk that is full, locked or failing may recover. After a permanent error, the store refuses
/// every later write before it does anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreCause {
    text: String,
    permanent: bool,
}

impl StoreCause {
    /// Trying again may help, at least once the cause was fixed.
    pub fn temporary(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            permanent: false,
        }
    }

    /// Trying again never helps while this store is open.
    pub fn permanent(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            permanent: true,
        }
    }

    pub fn is_permanent(&self) -> bool {
        self.permanent
    }

    /// `self` happened first and led to `then`. Permanent if either of them is.
    pub(crate) fn and_then(self, then: Self) -> Self {
        Self {
            text: format!("{}; {}", self.text, then.text),
            permanent: self.permanent || then.permanent,
        }
    }

    /// Only an operation that this system does not support can never work.
    pub(crate) fn io(e: &io::Error) -> Self {
        Self {
            text: e.to_string(),
            permanent: e.kind() == io::ErrorKind::Unsupported,
        }
    }

    pub(crate) fn db(e: DbError) -> Self {
        let permanent = match &e {
            DbError::Exhausted(_) | DbError::Newer { .. } => true,
            // Reading the same file again can give another result, for example after a bad read.
            DbError::Corrupt(_)
            | DbError::Sqlite(_)
            | DbError::Encode(_)
            | DbError::KeyRejected => false,
        };
        Self {
            text: e.to_string(),
            permanent,
        }
    }

    fn open(e: OpenError) -> Self {
        match e {
            OpenError::Io { what, source } => Self {
                text: format!("cannot {what}: {source}"),
                ..Self::io(&source)
            },
            e => Self::temporary(e.to_string()),
        }
    }
}

impl std::fmt::Display for StoreCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)?;
        if self.permanent {
            f.write_str(
                ". Trying again will not help: nothing more can be saved while the Bridge runs, \
                 and its next start may be refused. A lock or revocation may only apply until it \
                 stops. Before you stop or restart anything, disconnect this PC from the network \
                 (running CLIs can keep working) and see docs/RECOVERY.md",
            )?;
        }
        Ok(())
    }
}

/// Short causes in tests. Other code must say whether trying again can help.
#[cfg(feature = "test-hooks")]
impl From<&str> for StoreCause {
    fn from(text: &str) -> Self {
        Self::temporary(text)
    }
}

/// Why a write did not fully succeed. The variants differ in what is on disk afterwards. Whether
/// trying again can help is independent of that: see [`Self::is_permanent`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The request itself is invalid. Nothing was written.
    #[error("refused: {0}")]
    Refused(&'static str),
    /// Nothing from this request was written.
    #[error("not saved: {0}")]
    NotSaved(StoreCause),
    /// Saved, but the rollback protection is one generation behind: putting back the previous
    /// database file would go unnoticed. Unless this is permanent, any later call first retries
    /// the update.
    #[error("saved, but the rollback protection could not be updated: {0}")]
    AnchorBehind(StoreCause),
    /// The write may or may not have been saved.
    #[error("it is unknown whether this was saved: {0}")]
    Unknown(StoreCause),
    /// The store is closed. Nothing was written.
    #[error("the store is closed")]
    Closed,
}

impl StoreError {
    /// True only if the request definitely left no trace on disk.
    pub fn nothing_written(&self) -> bool {
        matches!(self, Self::Refused(_) | Self::NotSaved(_) | Self::Closed)
    }

    /// Why no write can succeed any more, if that is so. `Refused` is about one request only, and
    /// `Closed` is the normal end of the store.
    pub fn permanent(&self) -> Option<&StoreCause> {
        match self {
            Self::NotSaved(cause) | Self::AnchorBehind(cause) | Self::Unknown(cause) => {
                cause.is_permanent().then_some(cause)
            }
            Self::Refused(_) | Self::Closed => None,
        }
    }

    /// Whether no write can succeed any more. Never suggest to try again then, whatever the
    /// variant says about this request.
    pub fn is_permanent(&self) -> bool {
        self.permanent().is_some()
    }
}

/// Result of a successful revocation write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeResult {
    Revoked,
    AlreadyRevoked,
    NotFound,
}

/// What was restored (or created) at start.
pub struct Loaded {
    /// True only if a new identity was created in an empty directory.
    pub first_run: bool,
    pub identity: BridgeIdentity,
    pub devices: Vec<DeviceRecord>,
    pub emergency_locked: bool,
    /// The SSH/DB room configuration (schema 3). Empty for a new store.
    pub rooms: crate::rooms::RoomsRecords,
    /// The network settings (schema 4). The defaults (same-network access off) for a new or
    /// upgraded store.
    pub network: crate::network::NetworkSettings,
    /// The execution profiles of AI rooms (schema 5), by profile id. Empty for a new or
    /// upgraded store.
    pub exec_profiles: crate::exec_profiles::ExecProfiles,
    /// The key of `history.db`, derived from this store's record sealing key. Only a store that
    /// passed every check of its data directory gives one out: see [`crate::history`].
    pub history_key: crate::history::HistoryKey,
    /// The last saved `history.db` checkpoint (schema 5), for
    /// [`crate::history::History::open`]. `None` until the first one is saved.
    pub history_checkpoint: Option<crate::history::HistoryCheckpoint>,
    /// The certificates from before a device's last renewal that are still accepted, by device
    /// id (PROTOCOL.md §1.3), for `RegistryWriter::restore_grace`.
    pub cert_grace: std::collections::BTreeMap<String, bridge_security::registry::CertGrace>,
    /// When each device was last seen connected (J1). Empty until the first save.
    pub last_seen: crate::retention::LastSeen,
    /// The owner's retention periods (H4). The defaults until first set.
    pub retention: crate::retention::Retention,
    /// The owner's desktop VM setting. The default (an hour) until first set.
    pub desktop_vm: crate::desktop_vm::DesktopVmSettings,
    /// The announced next server key (SEC-KEY-04), if a key change is in progress.
    pub pending_server_key: Option<PendingServerKey>,
    /// The AI group's participants, root folder and custom icons (schema 5). Empty until set.
    /// The group and its lanes are in `rooms`, the agents' metadata in `exec_profiles`.
    pub ai_group: crate::ai_group::AiGroupRecords,
    /// Schedules (with their fire cursors), standing approvals, MCP registrations, verified CLI
    /// versions, the owner's feature switches and the MCP port (schema 5). Empty until set.
    pub orchestration: crate::orchestration::OrchRecords,
}

pub(crate) struct Store {
    opts: StoreOptions,
    schema: &'static [Step],
    dir: PathBuf,
    store_id: [u8; STORE_ID_LEN],
    sealer: Sealer,
    /// Needed to reopen the database after a failed write.
    cipher_key: Zeroizing<[u8; KEY_LEN]>,
    /// `None` after a failed write, until the database was reopened and verified again.
    conn: Option<Connection>,
    /// Last state known to be committed.
    current: Snapshot,
    /// State of a write whose outcome is not known yet.
    candidate: Option<Snapshot>,
    anchor_current: bool,
    /// Set by the first permanent error. From then on, nothing is written any more.
    stopped: Option<StoreCause>,
    /// Owns the directory lock. **This must stay the last field**: fields are dropped in order, so
    /// the database closes before the registry key, and before the lock is released.
    record: RecordStore,
}

fn read_small(path: &Path, part: &'static str) -> Result<Vec<u8>, OpenError> {
    let len = fs::metadata(path).map_err(io_err("read the store"))?.len();
    if len > MAX_SMALL_FILE {
        return Err(OpenError::KeyMismatch(part));
    }
    fs::read(path).map_err(io_err("read the store"))
}

/// Protected payload: `purpose label || 0 || store id || secret`. The label and store id are
/// checked after unprotecting, so a key from another slot or store is refused even if the
/// protector itself would accept it. Returns the raw protector output, with no file magic.
pub(crate) fn protect_payload(
    protector: &dyn KeyProtector,
    purpose: KeyPurpose,
    store_id: &[u8; STORE_ID_LEN],
    secret: &[u8],
) -> Result<Vec<u8>, ProtectError> {
    let label = purpose.label().as_bytes();
    let mut p = Zeroizing::new(Vec::with_capacity(
        label.len() + 1 + STORE_ID_LEN + secret.len(),
    ));
    p.extend_from_slice(label);
    p.push(0);
    p.extend_from_slice(store_id);
    p.extend_from_slice(secret);
    protector.protect(purpose, &p)
}

/// The key file format: [`KEY_MAGIC`] followed by [`protect_payload`].
pub(crate) fn wrap_key(
    protector: &dyn KeyProtector,
    purpose: KeyPurpose,
    store_id: &[u8; STORE_ID_LEN],
    secret: &[u8],
) -> Result<Vec<u8>, ProtectError> {
    let mut out = KEY_MAGIC.to_vec();
    out.extend_from_slice(&protect_payload(protector, purpose, store_id, secret)?);
    Ok(out)
}

pub(crate) fn unwrap_key(
    protector: &dyn KeyProtector,
    purpose: KeyPurpose,
    part: &'static str,
    file: &[u8],
) -> Result<([u8; STORE_ID_LEN], Zeroizing<Vec<u8>>), OpenError> {
    let blob = file
        .strip_prefix(KEY_MAGIC)
        .ok_or(OpenError::KeyMismatch(part))?;
    unprotect_payload(protector, purpose, part, blob)
}

/// The inverse of [`protect_payload`], on the raw protector output. A protector failure is
/// [`OpenError::KeyLocked`]; a wrong label or length is [`OpenError::KeyMismatch`].
pub(crate) fn unprotect_payload(
    protector: &dyn KeyProtector,
    purpose: KeyPurpose,
    part: &'static str,
    blob: &[u8],
) -> Result<([u8; STORE_ID_LEN], Zeroizing<Vec<u8>>), OpenError> {
    let mismatch = || OpenError::KeyMismatch(part);
    let p = protector
        .unprotect(purpose, blob)
        .map_err(|source| OpenError::KeyLocked { part, source })?;
    let rest = p
        .strip_prefix(purpose.label().as_bytes())
        .and_then(|r| r.strip_prefix(&[0]))
        .ok_or_else(mismatch)?;
    let (id, secret) = rest
        .split_first_chunk::<STORE_ID_LEN>()
        .ok_or_else(mismatch)?;
    Ok((*id, Zeroizing::new(secret.to_vec())))
}

/// The `db.key` secret holds two independent random keys: record sealing, then SQLCipher.
fn split_db_key(secret: &[u8]) -> Option<(&[u8; KEY_LEN], Zeroizing<[u8; KEY_LEN]>)> {
    let (seal, cipher) = secret.split_first_chunk::<KEY_LEN>()?;
    let cipher = <&[u8; KEY_LEN]>::try_from(cipher).ok()?;
    Some((seal, Zeroizing::new(*cipher)))
}

fn anchor_bytes(sealer: &Sealer, snap: &Snapshot) -> Result<Vec<u8>, DbError> {
    let mut p = snap.index.generation.to_be_bytes().to_vec();
    p.extend_from_slice(&snap.index.root());
    Ok(sealer.seal(ANCHOR_SCHEMA, "anchor", "", &p)?)
}

fn read_anchor(sealer: &Sealer, dir: &Path) -> Result<(u64, db::Hash), OpenError> {
    let sealed = read_small(&dir.join(ANCHOR_FILE), "anchor")?;
    let bad = || OpenError::Corrupt("the rollback anchor is damaged".into());
    let p = sealer
        .open(ANCHOR_SCHEMA, "anchor", "", &sealed)
        .map_err(|_| bad())?;
    let (generation, root) = p.split_first_chunk::<8>().ok_or_else(bad)?;
    let root = db::Hash::try_from(root).map_err(|_| bad())?;
    Ok((u64::from_be_bytes(*generation), root))
}

/// Returns whether the anchor is up to date, or refuses the pair as rolled back.
fn check_anchor(snap: &Snapshot, anchor: (u64, db::Hash)) -> Result<bool, OpenError> {
    let (generation, root) = anchor;
    let ix = &snap.index;
    if ix.generation == generation && ix.root() == root {
        return Ok(true);
    }
    if generation.checked_add(1) == Some(ix.generation) && ix.prev_root == root {
        return Ok(false);
    }
    Err(OpenError::RolledBack {
        database: ix.generation,
        anchor: generation,
    })
}

impl Store {
    pub fn open(opts: StoreOptions) -> Result<(Self, Loaded), OpenError> {
        Self::open_with_schema(opts, SCHEMA)
    }

    pub(crate) fn open_with_schema(
        opts: StoreOptions,
        schema: &'static [Step],
    ) -> Result<(Self, Loaded), OpenError> {
        let root = opts.data_dir.clone();
        if !root.is_absolute() {
            return Err(OpenError::NotAbsolute(root));
        }
        Self::open_checked(opts, schema, root)
    }

    /// Other platforms have no protected record, so they never open a store.
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    fn open_checked(
        _opts: StoreOptions,
        _schema: &'static [Step],
        _root: PathBuf,
    ) -> Result<(Self, Loaded), OpenError> {
        Err(OpenError::Io {
            what: "protect the store on this platform",
            source: io::ErrorKind::Unsupported.into(),
        })
    }

    /// See the module docs for the order. Nothing in the directory or the registry is written
    /// before [`Self::finish_start`], except by a first run, and by SQLite, which may roll back
    /// an interrupted transaction when it opens the database.
    ///
    /// Everything that can keep the database open is declared after `record`. So on every error,
    /// the database closes before the lock is released.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    fn open_checked(
        opts: StoreOptions,
        schema: &'static [Step],
        root: PathBuf,
    ) -> Result<(Self, Loaded), OpenError> {
        let inspection = Self::inspect(&opts, schema, Purpose::Start)?;
        let (first_run, marker) = (inspection.first_run, inspection.marker);
        // Moved out first, so it is dropped before `inspection.record` on every return below: the
        // database closes before the lock is released.
        let checked = inspection.store;
        let decision = inspection.decision;
        let checked = match checked {
            Some(Ok(checked)) => checked,
            Some(Err(e)) => return Err(refused(decision, &root, Some(e))),
            None => return Err(refused(decision, &root, None)),
        };
        // Only these three may continue.
        let next = match decision {
            Decision::Serve => RecordStep::Keep,
            Decision::CreateRecord(permit) => RecordStep::Create(permit),
            Decision::UpdateRecord(permit) => RecordStep::Update(permit),
            Decision::FirstRun
            | Decision::Review(_)
            | Decision::StoreRemoved(_)
            | Decision::Refuse(_) => return Err(refused(decision, &root, None)),
        };
        let record = inspection.record;

        let Checked {
            store_id,
            sealer,
            cipher_key,
            conn,
            version,
            current,
            anchor_current,
            identity,
            history_key,
        } = checked;
        let mut store = Self {
            dir: root.join(STORE_DIR),
            opts,
            schema,
            store_id,
            sealer,
            cipher_key,
            conn: Some(conn),
            current,
            candidate: None,
            anchor_current,
            stopped: None,
            record,
        };
        store.finish_start(next, version, marker)?;
        // Finish a key change whose files were not all written (SEC-KEY-06). A failure is not
        // fatal: the staged keys stay in the database, win over the files, and this is tried again
        // at the next start and before the next key change.
        let _ = store.finish_staged_keys();
        let pending_server_key = store.pending_server_key()?;
        let loaded = Loaded {
            first_run,
            identity,
            devices: store.current.state.devices.values().cloned().collect(),
            emergency_locked: store.current.state.emergency_locked,
            rooms: store.current.state.rooms.clone(),
            network: store.current.state.network.clone(),
            exec_profiles: store.current.state.exec_profiles.clone(),
            history_key,
            history_checkpoint: store.current.state.history,
            cert_grace: store.current.state.cert_grace.clone(),
            last_seen: store.current.state.last_seen.clone(),
            retention: store.current.state.retention,
            desktop_vm: store.current.state.desktop_vm,
            pending_server_key,
            ai_group: store.current.state.ai.clone(),
            orchestration: store.current.state.orch.clone(),
        };
        Ok((store, loaded))
    }

    /// Everything up to and including the one decision about this directory, for start-up and for
    /// `recover` alike. Check the path and lock, check the contents, open the record, then decide.
    /// Writes nothing, except: missing folders and the lock file, the record flush of
    /// [`RecordStore::open`], SQLite rolling back an interrupted transaction, and **only at
    /// [`Purpose::Start`]** a new store after [`Decision::FirstRun`].
    ///
    /// An error that says nothing about the store itself, such as a key that cannot be unlocked
    /// now, ends this without a decision, for both purposes.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) fn inspect(
        opts: &StoreOptions,
        schema: &'static [Step],
        purpose: Purpose,
    ) -> Result<Inspection, OpenError> {
        let root = &opts.data_dir;
        if !root.is_absolute() {
            return Err(OpenError::NotAbsolute(root.clone()));
        }
        // Before the directory is touched.
        let record_root = opts.parsed_record_root()?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        record_root_outside(&record_root, root)?;
        let verified = CheckedDir::prepare(root)
            .and_then(CheckedDir::lock)
            .and_then(LockedDir::check_contents)
            .map_err(|e| dir_error(e, root))?;
        let protector = opts.protector.clone();
        let mut record =
            RecordStore::open_with(verified, record_root, protector, opts.record_faults())
                .map_err(|e| OpenError::Record(e.to_string()))?;
        let marker =
            exists(&root.join(MARKER_FILE)).map_err(io_err("inspect the data directory"))?;
        let without_store = |decision, record| Inspection {
            decision,
            store: None,
            marker,
            first_run: false,
            record,
        };

        let first_run = match record.layout() {
            Layout::Store => false,
            // Only an empty directory without any record may get a new store, and only at a start.
            Layout::Empty => match (record.decide(None), purpose) {
                (Decision::FirstRun, Purpose::Start) => {
                    // The only point where a protector may make a new key of its own (the macOS
                    // Keychain item): an empty directory without any record.
                    opts.protector.first_run();
                    create_store(opts, schema)?;
                    record.recheck_contents().map_err(|e| dir_error(e, root))?;
                    true
                }
                (decision, Purpose::Start | Purpose::Recover) => {
                    return Ok(without_store(decision, record));
                }
            },
            Layout::StoreMissing | Layout::StagingOnly | Layout::Unexpected => {
                let decision = record.decide(None);
                return Ok(without_store(decision, record));
            }
        };
        if record.layout() != Layout::Store {
            let decision = record.decide(None);
            return Ok(without_store(decision, record));
        }
        // A new store is checked in exactly the same way as an existing one. Only a certain fault
        // of the store itself takes part in the decision. Anything else, such as a key that
        // cannot be unlocked now, says nothing about the store and ends this here.
        let (check, checked) = match check_existing(opts, schema) {
            Ok(c) => {
                let facts = record.facts(c.store_id, &c.current.index);
                (StoreCheck::Valid(facts), Ok(c))
            }
            Err(e) => match e.store_check() {
                Some(check) => (check, Err(e)),
                None => return Err(e),
            },
        };
        // The only decision about this store.
        let decision = record.decide(Some(check));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let decision = no_second_first_record(decision, marker, &record);
        Ok(Inspection {
            decision,
            store: Some(checked),
            marker,
            first_run,
            record,
        })
    }

    /// The writes of a start, in this order: the anchor, the record, each migration step, the
    /// marker, and the installed version. Each of them starts only after everything before it is
    /// current. Nothing is served until all of it has succeeded.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    fn finish_start(
        &mut self,
        next: RecordStep,
        mut version: u32,
        marker: bool,
    ) -> Result<(), OpenError> {
        let start = |e: StoreError| OpenError::NotStarted(e);
        self.start_fault(FaultPoint::ChecksDone)?;
        if !self.anchor_current {
            self.sync_anchor()
                .map_err(|e| start(StoreError::NotSaved(e)))?;
        }
        match next {
            RecordStep::Keep => Ok(()),
            RecordStep::Create(permit) => self.record.create_first(&permit),
            RecordStep::Update(permit) => self.record.update(&permit),
        }
        .map_err(|e| OpenError::Record(e.to_string()))?;
        self.start_fault(FaultPoint::StartRecordDone)?;

        while (version as usize) < self.schema.len() {
            self.catch_up_record().map_err(start)?;
            self.start_fault(FaultPoint::BeforeMigration)?;
            let Some(conn) = self.conn.as_mut() else {
                return Err(start(StoreError::NotSaved(not_open())));
            };
            self.current =
                db::migrate_one(conn, &self.sealer, self.schema, version, &self.current)?;
            version += 1;
            self.anchor_current = false;
            self.start_fault(FaultPoint::AfterMigration)?;
            self.protect_commit().map_err(start)?;
            self.start_fault(FaultPoint::AfterRecord)?;
        }

        self.start_fault(FaultPoint::BeforeMarker)?;
        if !marker {
            fsutil::replace(&self.opts.data_dir.join(MARKER_FILE), MARKER_TEXT)
                .map_err(io_err("mark the data directory as initialized"))?;
        }
        self.start_fault(FaultPoint::AfterMarker)?;
        self.raise_installed_version()
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    fn start_fault(&self, p: FaultPoint) -> Result<(), OpenError> {
        self.opts.fault(p).map_err(io_err("start the store"))
    }

    fn raise_installed_version(&mut self) -> Result<(), OpenError> {
        let mut update = self.current.state.update;
        if self.opts.installed_version > update.installed_version {
            update.installed_version = self.opts.installed_version;
            self.record_update_state(update)
                .map_err(OpenError::NotStarted)?;
        }
        Ok(())
    }

    // -------------------------------------------------------------- commits

    /// Remember a permanent error, so that nothing is written after it.
    fn note<T>(&mut self, result: Result<T, StoreError>) -> Result<T, StoreError> {
        if self.stopped.is_none()
            && let Err(e) = &result
        {
            self.stopped = e.permanent().cloned();
        }
        result
    }

    /// Make the store usable for the next request: settle an unknown outcome, then bring the
    /// anchor and then the record up to date. Every request starts here, so retrying one also
    /// repairs these. This does nothing if all three are current, not even a registry call, so
    /// `audit_log` only reads then. After a permanent error, this only repeats that error. If it
    /// fails, nothing from this request was written.
    fn ready(&mut self) -> Result<(), StoreError> {
        if let Some(cause) = &self.stopped {
            return Err(StoreError::NotSaved(cause.clone()));
        }
        let result = self.make_ready();
        self.note(result)
    }

    fn make_ready(&mut self) -> Result<(), StoreError> {
        self.opts
            .fault(FaultPoint::BeforeRequest)
            .map_err(|e| StoreError::NotSaved(StoreCause::io(&e)))?;
        if self.conn.is_none() {
            self.recover().map_err(StoreError::NotSaved)?;
        }
        if !self.anchor_current {
            self.sync_anchor().map_err(StoreError::NotSaved)?;
        }
        self.catch_up_record()
    }

    /// **Only before a request writes anything**, with the anchor up to date. Its error always
    /// means that nothing was saved.
    fn catch_up_record(&mut self) -> Result<(), StoreError> {
        let facts = self.record.facts(self.store_id, &self.current.index);
        Ok(self.record.catch_up(&facts)?)
    }

    /// **Only after a commit**: update the anchor, then the record. Whatever fails here, the
    /// commit is saved, but not protected.
    fn protect_commit(&mut self) -> Result<(), StoreError> {
        self.sync_anchor().map_err(StoreError::AnchorBehind)?;
        let facts = self.record.facts(self.store_id, &self.current.index);
        Ok(self.record.advance(&facts)?)
    }

    fn sync_anchor(&mut self) -> Result<(), StoreCause> {
        self.opts
            .fault(FaultPoint::BeforeAnchor)
            .map_err(|e| StoreCause::io(&e))?;
        replace_anchor(&self.dir, &self.sealer, &self.current).map_err(StoreCause::open)?;
        self.anchor_current = true;
        // Whoever called this has not updated the record yet, so a failure here is true too.
        self.opts
            .fault(FaultPoint::AfterAnchor)
            .map_err(|e| StoreCause::io(&e))
    }

    /// After a failed write: reopen (which rolls back any unfinished transaction), verify
    /// everything, and find out whether the pending write was committed. Returns whether it was.
    fn recover(&mut self) -> Result<bool, StoreCause> {
        self.conn = None;
        self.opts
            .fault(FaultPoint::Reopen)
            .map_err(|e| StoreCause::io(&e))?;
        let conn = db::connect(&self.dir.join(DB_FILE), &self.cipher_key, false)
            .map_err(StoreCause::db)?;
        let (_, found) = db::load(&conn, &self.sealer, self.schema).map_err(StoreCause::db)?;
        let applied = if found == self.current {
            false
        } else if self.candidate.as_ref() == Some(&found) {
            self.current = found;
            self.anchor_current = false;
            true
        } else {
            // It was fully verified, so it is not just a bad read. No later write may be built on
            // this state, and only a new start can judge the other one.
            return Err(StoreCause::permanent(
                "the database was changed by something else",
            ));
        };
        self.candidate = None;
        self.conn = Some(conn);
        Ok(applied)
    }

    /// Commit `next` plus audit entries. The caller must have called [`Self::ready`] and derived
    /// `next` from `self.current.state` after that.
    fn commit(
        &mut self,
        next: State,
        audit: &[(OffsetDateTime, AuditEvent, Option<&str>)],
    ) -> Result<(), StoreError> {
        let result = self.try_commit(next, audit);
        self.note(result)
    }

    fn try_commit(
        &mut self,
        next: State,
        audit: &[(OffsetDateTime, AuditEvent, Option<&str>)],
    ) -> Result<(), StoreError> {
        let not_saved = |e: DbError| StoreError::NotSaved(StoreCause::db(e));
        let mut entries = Vec::new();
        for (at, event, device) in audit {
            entries.push(db::encode_audit(*at, *event, *device).map_err(not_saved)?);
        }
        self.try_commit_encoded(next, entries)
    }

    fn try_commit_encoded(
        &mut self,
        next: State,
        entries: Vec<Zeroizing<Vec<u8>>>,
    ) -> Result<(), StoreError> {
        self.try_commit_pruned(next, entries, 0)
    }

    /// [`Self::try_commit_encoded`], and the oldest `prune` audit entries go in the same commit.
    fn try_commit_pruned(
        &mut self,
        next: State,
        entries: Vec<Zeroizing<Vec<u8>>>,
        prune: usize,
    ) -> Result<(), StoreError> {
        let not_saved = |e: DbError| StoreError::NotSaved(StoreCause::db(e));
        let (snap, change) = db::prepare_pruned(
            &self.sealer,
            self.schema.len() as u32,
            &self.current,
            next,
            &entries,
            prune,
        )
        .map_err(not_saved)?;
        let Some(conn) = self.conn.as_mut() else {
            return Err(StoreError::NotSaved(not_open()));
        };
        let opts = &self.opts;
        let result = db::write(conn, &change, || opts.fault(FaultPoint::BeforeCommit))
            .map_err(StoreCause::db)
            .and_then(|()| {
                opts.fault(FaultPoint::AfterCommit)
                    .map_err(|e| StoreCause::io(&e))
            });
        match result {
            Ok(()) => {
                self.current = snap;
                self.anchor_current = false;
            }
            Err(write_error) => {
                self.candidate = Some(snap);
                match self.recover() {
                    Ok(true) => {}
                    Ok(false) => return Err(StoreError::NotSaved(write_error)),
                    Err(e) => return Err(StoreError::Unknown(write_error.and_then(e))),
                }
            }
        }
        self.protect_commit()?;
        // Only for stopping the process here: everything is current, so this is a success.
        let _ = self.opts.fault(FaultPoint::AfterRecord);
        Ok(())
    }

    // -------------------------------------------------------------- operations

    pub fn register_device(&mut self, rec: DeviceRecord) -> Result<(), StoreError> {
        self.ready()?;
        let mut next = self.current.state.clone();
        if next.devices.contains_key(&rec.device_id) {
            return Err(StoreError::Refused("device id already registered"));
        }
        let (id, at) = (rec.device_id.clone(), rec.registered_at);
        next.devices.insert(id.clone(), rec);
        self.commit(next, &[(at, AuditEvent::PairApproved, Some(&id))])
    }

    /// Idempotent, so a failed revocation can simply be retried.
    pub fn revoke_device(
        &mut self,
        device_id: &str,
        at: OffsetDateTime,
    ) -> Result<RevokeResult, StoreError> {
        self.ready()?;
        let mut next = self.current.state.clone();
        match next.devices.get_mut(device_id) {
            None => return Ok(RevokeResult::NotFound),
            Some(d) if d.revoked_at.is_some() => return Ok(RevokeResult::AlreadyRevoked),
            Some(d) => d.revoked_at = Some(at),
        }
        // A revoked device has no valid certificate, the grace one included.
        next.cert_grace.remove(device_id);
        // Its approval keys go in the same commit: a revoked device can never approve again,
        // also not after a restart that missed the daemon's own clean-up.
        next.rooms
            .approval_keys
            .retain(|_, k| k.device_id != device_id);
        // So do the standing approvals it signed (`ai-talk-orchestration.md` §10).
        next.orch.standing.retain(|_, a| a.signed_by != device_id);
        // And the remembered browser login approvals it signed (`agent-browser.md` §7).
        next.browser.settle(&next.devices);
        self.commit(next, &[(at, AuditEvent::DeviceRevoked, Some(device_id))])?;
        Ok(RevokeResult::Revoked)
    }

    /// Apply `ops` to the room records in one commit (schema 3). `Refused` for a malformed record
    /// or the removal of one that does not exist: nothing is written then. No audit entry.
    ///
    /// The AI group rules hold in the same commit (`ai_group::settle`): a removed group takes its
    /// lanes and participants along; a second group or a lane without its group is `Refused`.
    pub fn save_rooms(&mut self, ops: Vec<crate::rooms::RoomsOp>) -> Result<(), StoreError> {
        self.ready()?;
        let mut next = self.current.state.clone();
        rooms_ops_allowed(&next, &ops)?;
        next.rooms.apply(ops).map_err(StoreError::Refused)?;
        self.settle(&mut next)?;
        if next == self.current.state {
            return Ok(());
        }
        self.commit(next, &[])
    }

    /// [`Self::save_rooms`] plus one audit entry with a `detail`, in the same commit (S5-2: a
    /// phone's new room, a PC configuration change). The entry is written even if `ops` change
    /// nothing.
    pub fn save_rooms_audited(
        &mut self,
        ops: Vec<crate::rooms::RoomsOp>,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        let mut next = self.current.state.clone();
        rooms_ops_allowed(&next, &ops)?;
        next.rooms.apply(ops).map_err(StoreError::Refused)?;
        self.settle(&mut next)?;
        self.commit_note(next, note)
    }

    /// The AI group rules on `next`, derived from the current state (see `ai_group::settle`).
    fn settle(&self, next: &mut State) -> Result<(), StoreError> {
        crate::ai_group::settle(&self.current.state, next).map_err(StoreError::Refused)
    }

    // -------------------------------------------------------------- execution profiles (schema 5)

    fn exec_profiles_supported(&self) -> Result<(), StoreError> {
        if (self.schema.len() as u32) < db::AI_ROOMS_SINCE {
            return Err(StoreError::Refused("execution profiles need schema 5"));
        }
        Ok(())
    }

    /// Register a new execution profile, with one audit entry (`execProfileCreated`) in the same
    /// commit. `Refused` (nothing written) for a malformed record, an id that an execution or a
    /// connection profile already has, an id that an existing room names as its `profile_id`, or
    /// one active profile more than
    /// [`crate::exec_profiles::MAX_EXEC_PROFILES`].
    pub fn create_exec_profile(
        &mut self,
        record: crate::exec_profiles::ExecProfileRecord,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        self.exec_profiles_supported()?;
        let mut next = self.current.state.clone();
        // A room that already names this id as its profile would silently start to use the new
        // execution profile.
        let in_use = next.rooms.profiles.contains_key(&record.profile_id)
            || next
                .rooms
                .rooms
                .values()
                .any(|r| r.profile_id == record.profile_id);
        crate::exec_profiles::create(&mut next.exec_profiles, record, in_use)
            .map_err(StoreError::Refused)?;
        // A handle another profile has, or a `custom:` icon that is not stored, is refused.
        self.settle(&mut next)?;
        self.commit_note(next, note)
    }

    /// Replace a profile that is not disabled (content, state and digest), if its digest is still
    /// `expected_digest`, with one audit entry (`execProfileUpdated` or, for a reapproval,
    /// `execProfileApproved`) in the same commit. `Refused` (nothing written) otherwise.
    pub fn update_exec_profile(
        &mut self,
        expected_digest: [u8; 32],
        record: crate::exec_profiles::ExecProfileRecord,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        self.exec_profiles_supported()?;
        let mut next = self.current.state.clone();
        crate::exec_profiles::update(&mut next.exec_profiles, &expected_digest, record)
            .map_err(StoreError::Refused)?;
        // A record that is disabled now takes its participants (and an icon only it showed) along.
        self.settle(&mut next)?;
        self.commit_note(next, note)
    }

    /// Set the state of a profile whose digest is still `expected_digest` (`approved`,
    /// `needs_reapproval` with its reasons, or the final `disabled`), with one audit entry in the
    /// same commit. Disabling a disabled profile again writes only the entry. `Refused` (nothing
    /// written) otherwise.
    pub fn set_exec_profile_state(
        &mut self,
        id: &str,
        expected_digest: [u8; 32],
        state: crate::exec_profiles::ExecStateRecord,
        reasons: Vec<String>,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        self.exec_profiles_supported()?;
        let mut next = self.current.state.clone();
        crate::exec_profiles::set_state(
            &mut next.exec_profiles,
            id,
            &expected_digest,
            state,
            reasons,
        )
        .map_err(StoreError::Refused)?;
        // Disabling a profile removes it from the AI group in the same commit (it is never
        // deleted; disabled is final), and drops a custom icon that only it showed.
        self.settle(&mut next)?;
        self.commit_note(next, note)
    }

    /// Every execution profile, as last committed.
    pub fn exec_profiles(&self) -> crate::exec_profiles::ExecProfiles {
        self.current.state.exec_profiles.clone()
    }

    // -------------------------------------------------------------- AI talk group (schema 5)

    /// Set the agent metadata of a profile (`execProfileAgentSet`: handle, adapter kind, icon;
    /// `ai-talk-group.md` §1.2) under the digest the caller saw, with one audit entry
    /// (`execProfileUpdated`, ids and the `iconId` only, never a path) in the same commit. The
    /// digest and the state stay: no new approval. `Refused` (nothing written) for a malformed
    /// value, a changed or disabled profile, a handle another profile that is not disabled has,
    /// no handle on a profile that is in the group, or a `custom:` icon that is not stored. A
    /// custom icon that only this profile showed goes in the same commit.
    pub fn set_exec_profile_agent(
        &mut self,
        id: &str,
        expected_digest: [u8; 32],
        agent: crate::exec_profiles::ExecAgentRecord,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        self.exec_profiles_supported()?;
        let mut next = self.current.state.clone();
        crate::exec_profiles::set_agent(&mut next.exec_profiles, id, &expected_digest, agent)
            .map_err(StoreError::Refused)?;
        self.settle(&mut next)?;
        self.commit_note(next, note)
    }

    /// Invite an agent to the AI group, or change its participant record (`enabled`,
    /// `manualLimited`), with one audit entry (`aiGroupParticipantChanged`) in the same commit.
    /// `Refused` (nothing written) for a malformed record, a group that is not the stored one, a
    /// profile that is unknown, disabled or without a handle, or one participant more than
    /// [`crate::ai_group::MAX_PARTICIPANTS`]. The row id makes a profile a participant once.
    pub fn put_ai_participant(
        &mut self,
        record: crate::ai_group::ParticipantRecord,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        self.exec_profiles_supported()?;
        if !record.well_formed_strict() {
            return Err(StoreError::Refused("an AI participant record is malformed"));
        }
        // Only an approved profile, or one waiting for reapproval, can be invited (or changed).
        if let Some(p) = self.current.state.exec_profiles.get(&record.profile_id)
            && !matches!(
                p.state,
                crate::exec_profiles::ExecStateRecord::Approved
                    | crate::exec_profiles::ExecStateRecord::NeedsReapproval
            )
        {
            return Err(StoreError::Refused(
                "an AI participant's profile is disabled",
            ));
        }
        let mut next = self.current.state.clone();
        next.ai.participants.insert(record.row_id(), record);
        // Not `settle`: a participant whose group or profile is not there must be refused, not
        // dropped. `check` names the rule.
        crate::ai_group::check(&next).map_err(StoreError::Refused)?;
        self.commit_note(next, note)
    }

    /// Remove an agent from the AI group, with one audit entry in the same commit. `Refused`
    /// (nothing written) if it is not a participant.
    pub fn remove_ai_participant(&mut self, id: &str, note: AuditNote) -> Result<(), StoreError> {
        self.ready()?;
        self.exec_profiles_supported()?;
        let mut next = self.current.state.clone();
        if next.ai.participants.remove(id).is_none() {
            return Err(StoreError::Refused("no such AI participant"));
        }
        self.settle(&mut next)?;
        self.commit_note(next, note)
    }

    /// Every participant of the AI group, as last committed.
    pub fn ai_participants(&self) -> crate::ai_group::Participants {
        self.current.state.ai.participants.clone()
    }

    /// The AI group's root folder, as last committed. `None` until the PC owner sets one.
    pub fn ai_settings(&self) -> Option<crate::ai_group::AiSettings> {
        self.current.state.ai.settings.clone()
    }

    /// Remember (or with `None` forget) the CLI conversation of the lane `room_id` (design
    /// `ai-cli-rooms.md` §6.1a): the Bridge's own record, no audit entry (it changes no right).
    /// The same record again writes nothing. `Refused` (nothing written) for a malformed record,
    /// a room that is not a stored lane, or one lane more than
    /// [`crate::ai_group::MAX_LANE_SESSIONS`].
    pub fn set_ai_lane_session(
        &mut self,
        room_id: &str,
        record: Option<crate::ai_group::LaneSessionRecord>,
    ) -> Result<(), StoreError> {
        self.ready()?;
        self.exec_profiles_supported()?;
        if record.as_ref().is_some_and(|r| !r.well_formed()) {
            return Err(StoreError::Refused(
                "an AI lane session record is malformed",
            ));
        }
        let mut next = self.current.state.clone();
        match record {
            Some(r) => {
                if !next.rooms.rooms.get(room_id).is_some_and(|r| r.is_lane()) {
                    return Err(StoreError::Refused("no such AI lane"));
                }
                next.ai.lane_sessions.insert(room_id.to_owned(), r);
                if next.ai.lane_sessions.len() > crate::ai_group::MAX_LANE_SESSIONS {
                    return Err(StoreError::Refused("too many AI lane sessions"));
                }
            }
            None => {
                next.ai.lane_sessions.remove(room_id);
            }
        }
        if next == self.current.state {
            return Ok(());
        }
        self.settle(&mut next)?;
        self.commit(next, &[])
    }

    /// Every lane's remembered CLI conversation, as last committed.
    pub fn ai_lane_sessions(&self) -> crate::ai_group::LaneSessions {
        self.current.state.ai.lane_sessions.clone()
    }

    /// Set the AI group's root folder (`aiSettingsSet`, PC only, design §1.4), if its revision is
    /// still `expected_revision` (0 when none was set): compare and set. One audit entry in the
    /// same commit (`aiSettingsChanged`; the caller writes the path nowhere). A new folder or a
    /// new identity of it raises the revision by one and says `root_changed`: the caller must end
    /// every running lane. The same root again changes nothing but the audit entry. `Refused`
    /// (nothing written) for another revision (`"the AI settings have changed"`), a malformed
    /// path, or a revision that can't go up any more.
    pub fn set_ai_settings(
        &mut self,
        expected_revision: u64,
        root_canonical: String,
        root_file_id: crate::exec_profiles::FileIdRecord,
        note: AuditNote,
    ) -> Result<crate::ai_group::AiSettingsChange, StoreError> {
        use crate::ai_group::{AiSettings, AiSettingsChange};
        self.ready()?;
        self.exec_profiles_supported()?;
        let previous = self.current.state.ai.settings.clone();
        let revision = previous.as_ref().map_or(0, |s| s.revision);
        if revision != expected_revision {
            return Err(StoreError::Refused("the AI settings have changed"));
        }
        let same = previous
            .as_ref()
            .is_some_and(|s| s.root_canonical == root_canonical && s.root_file_id == root_file_id);
        let current = if same {
            previous
                .clone()
                .ok_or(StoreError::Refused("no AI settings"))?
        } else {
            AiSettings {
                root_canonical,
                root_file_id,
                revision: revision
                    .checked_add(1)
                    .ok_or(StoreError::Refused("the AI settings revision is exhausted"))?,
            }
        };
        if !current.well_formed() {
            return Err(StoreError::Refused("malformed AI settings"));
        }
        let mut next = self.current.state.clone();
        next.ai.settings = Some(current.clone());
        self.commit_note(next, note)?;
        Ok(AiSettingsChange {
            previous,
            current,
            root_changed: !same,
        })
    }

    /// Store a custom agent icon (design §1.5): checked without decoding
    /// ([`crate::ai_group::check_icon_png`]) and kept under its SHA-256, which is returned as the
    /// icon id (`custom:<id>` in a profile). The same bytes again write nothing. No audit entry
    /// (the profile change that uses it has one). `Refused` (nothing written) for bytes that are
    /// not a valid icon, or a new icon when [`crate::ai_group::MAX_CUSTOM_ICONS`] are stored. An
    /// icon that no profile uses yet stays until [`Self::gc_agent_icons`].
    pub fn put_agent_icon(&mut self, png: Vec<u8>) -> Result<String, StoreError> {
        use crate::ai_group::{AgentIconRecord, IconError, MAX_CUSTOM_ICONS};
        self.ready()?;
        self.exec_profiles_supported()?;
        let record = AgentIconRecord::new(png).map_err(|e| {
            StoreError::Refused(match e {
                IconError::TooLarge => "the icon is larger than 32 KiB",
                IconError::NotPng => "the icon is not a PNG file",
                IconError::NoHeader => "the icon has no valid PNG header",
                IconError::NotSquare => "the icon is not square",
                IconError::BadSize => "the icon must be 32 to 256 pixels wide",
            })
        })?;
        let id = record.row_id();
        if self.current.state.ai.icons.contains_key(&id) {
            return Ok(id);
        }
        if self.current.state.ai.icons.len() >= MAX_CUSTOM_ICONS {
            return Err(StoreError::Refused("too many agent icons"));
        }
        let mut next = self.current.state.clone();
        next.ai.icons.insert(id.clone(), record);
        self.commit(next, &[])?;
        Ok(id)
    }

    /// The bytes of a stored custom icon, by its id.
    pub fn agent_icon(&self, id: &str) -> Option<Vec<u8>> {
        self.current.state.ai.icons.get(id).map(|i| i.png.clone())
    }

    /// Remove every stored custom icon that no profile which is not disabled uses, in one commit
    /// without an audit entry. Returns how many went (0: nothing was written).
    pub fn gc_agent_icons(&mut self) -> Result<usize, StoreError> {
        self.ready()?;
        let mut next = self.current.state.clone();
        let n = crate::ai_group::collect_icons(&mut next);
        if n == 0 {
            return Ok(0);
        }
        self.commit(next, &[])?;
        Ok(n)
    }

    /// Save the `history.db` checkpoint (`ai-cli-rooms.md` §5.3), in one ordinary commit without
    /// an audit entry. Its sequence never goes down, also not with a new epoch (`History` goes on
    /// from the checkpoint): `Refused` then, and for a store before schema 5. Saving the same
    /// checkpoint again writes nothing.
    ///
    /// The `Refused("the history checkpoint must not go backwards")` is not a failure of the
    /// caller's data: the store already holds a **newer** value. Treat it as "already saved" and go
    /// on, never as a reason to stop the history.
    pub fn save_history_checkpoint(
        &mut self,
        checkpoint: crate::history::HistoryCheckpoint,
    ) -> Result<(), StoreError> {
        self.ready()?;
        if (self.schema.len() as u32) < db::AI_ROOMS_SINCE {
            return Err(StoreError::Refused("a history checkpoint needs schema 5"));
        }
        let old = self.current.state.history;
        if old.is_some_and(|old| checkpoint.seq < old.seq) {
            return Err(StoreError::Refused(
                "the history checkpoint must not go backwards",
            ));
        }
        if old == Some(checkpoint) {
            return Ok(());
        }
        let mut next = self.current.state.clone();
        next.history = Some(checkpoint);
        self.commit(next, &[])
    }

    /// One audit entry with a `detail` and no other change (S5-2: a remote connect, a command
    /// about to run, a refusal). `Ok` only once it is on disk.
    pub fn record_audit(&mut self, note: AuditNote) -> Result<(), StoreError> {
        self.ready()?;
        let next = self.current.state.clone();
        self.commit_note(next, note)
    }

    fn commit_note(&mut self, next: State, note: AuditNote) -> Result<(), StoreError> {
        if note
            .detail
            .as_deref()
            .is_some_and(|d| !db::check_audit_detail(d))
        {
            return Err(StoreError::Refused(
                "audit detail is not short printable ASCII",
            ));
        }
        if !db::check_event_detail(note.event, note.detail.as_deref()) {
            return Err(StoreError::Refused(
                "audit detail does not fit the form of this event",
            ));
        }
        let entry = db::encode_audit_detail(
            note.at,
            note.event,
            note.device_id.as_deref(),
            note.detail.as_deref(),
        )
        .map_err(|e| StoreError::NotSaved(StoreCause::db(e)));
        let result = entry.and_then(|e| self.try_commit_encoded(next, vec![e]));
        self.note(result)
    }

    /// Replace the network settings, with one audit entry in the same commit. `Refused` for a
    /// malformed record: nothing is written then. The entry is written even if nothing changes.
    pub fn save_network(
        &mut self,
        settings: crate::network::NetworkSettings,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        if !settings.well_formed() {
            return Err(StoreError::Refused("malformed network settings"));
        }
        let mut next = self.current.state.clone();
        next.network = settings;
        self.commit_note(next, note)
    }

    /// Save when devices were last seen connected (J1), in one ordinary commit without an audit
    /// entry. Only devices that are registered are kept; a time never goes backwards (the newer
    /// of the stored and the given one is kept). Saving the same times again writes nothing.
    /// `Refused` for a store before schema 5.
    pub fn save_last_seen(&mut self, seen: crate::retention::LastSeen) -> Result<(), StoreError> {
        self.ready()?;
        if (self.schema.len() as u32) < db::AI_ROOMS_SINCE {
            return Err(StoreError::Refused("last-seen times need schema 5"));
        }
        let mut next = self.current.state.clone();
        for (id, at) in seen {
            if at < 0 || !next.devices.contains_key(&id) {
                continue;
            }
            let slot = next.last_seen.entry(id).or_insert(at);
            *slot = (*slot).max(at);
        }
        if !crate::retention::last_seen_well_formed(&next.last_seen) {
            return Err(StoreError::Refused("malformed last-seen times"));
        }
        if next.last_seen == self.current.state.last_seen {
            return Ok(());
        }
        self.commit(next, &[])
    }

    /// Replace the owner's retention periods (H4), with one audit entry in the same commit.
    /// `Refused` (nothing written) for a period out of range or a store before schema 5.
    pub fn save_retention(
        &mut self,
        retention: crate::retention::Retention,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        if (self.schema.len() as u32) < db::AI_ROOMS_SINCE {
            return Err(StoreError::Refused("retention settings need schema 5"));
        }
        if !retention.well_formed() {
            return Err(StoreError::Refused("malformed retention settings"));
        }
        let mut next = self.current.state.clone();
        next.retention = retention;
        self.commit_note(next, note)
    }

    /// Replace the owner's desktop VM setting, with one audit entry in the same commit.
    /// `Refused` (nothing written) for a time that is not one of the choices or a store before
    /// schema 5. The default removes the row.
    pub fn save_desktop_vm(
        &mut self,
        settings: crate::desktop_vm::DesktopVmSettings,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        if (self.schema.len() as u32) < db::AI_ROOMS_SINCE {
            return Err(StoreError::Refused("the desktop VM setting needs schema 5"));
        }
        if !settings.well_formed() {
            return Err(StoreError::Refused("malformed desktop VM setting"));
        }
        let mut next = self.current.state.clone();
        next.desktop_vm = settings;
        self.commit_note(next, note)
    }

    /// Prune audit entries older than `cutoff` (H4), at most `max` of the oldest, in one commit
    /// with one `retention_pruned` entry (`count=<N> cutoff=<unix seconds>`) and nothing else.
    /// Returns how many went (0: nothing was written). Entries are counted from the oldest and
    /// the count stops at the first one that is not older, so a clock that went backwards keeps
    /// entries; the newest `AUDIT_KEEP_NEWEST` (200) are never pruned (see
    /// `db::audit_older_than`).
    pub fn prune_audit_before(
        &mut self,
        cutoff: OffsetDateTime,
        max: usize,
    ) -> Result<usize, StoreError> {
        self.ready()?;
        let Some(conn) = self.conn.as_ref() else {
            return Err(StoreError::NotSaved(not_open()));
        };
        let n = db::audit_older_than(
            conn,
            &self.sealer,
            self.schema.len() as u32,
            &self.current.index,
            cutoff,
            max,
        )
        .map_err(|e| StoreError::NotSaved(StoreCause::db(e)))?;
        if n == 0 {
            return Ok(0);
        }
        let detail = format!("count={n} cutoff={}", cutoff.unix_timestamp());
        let entry = db::encode_audit_detail(
            OffsetDateTime::now_utc(),
            AuditEvent::RetentionPruned,
            None,
            Some(&detail),
        )
        .map_err(|e| StoreError::NotSaved(StoreCause::db(e)))?;
        let next = self.current.state.clone();
        let result = self.try_commit_pruned(next, vec![entry], n);
        self.note(result).map(|()| n)
    }

    /// Give or take one permission of a registered device that is not revoked, with one audit
    /// entry in the same commit. `Refused` (nothing written) for an unknown or revoked device.
    pub fn set_device_permission(
        &mut self,
        device_id: &str,
        permission: &str,
        on: bool,
        note: AuditNote,
    ) -> Result<(), StoreError> {
        self.ready()?;
        let mut next = self.current.state.clone();
        match next.devices.get_mut(device_id) {
            Some(d) if d.revoked_at.is_none() => {
                if on {
                    d.permissions.insert(permission.to_owned());
                } else {
                    d.permissions.remove(permission);
                }
            }
            _ => return Err(StoreError::Refused("no such active device")),
        }
        // Taking `browser.credential` ends the approvals the device signed, in the same commit.
        next.browser.settle(&next.devices);
        self.commit_note(next, note)
    }

    pub fn set_emergency(&mut self, locked: bool, at: OffsetDateTime) -> Result<(), StoreError> {
        self.ready()?;
        let mut next = self.current.state.clone();
        next.emergency_locked = locked;
        // An emergency lock revokes every standing approval in the same commit (design
        // `ai-talk-orchestration.md` §10): unlocking never brings one back.
        if locked {
            next.orch.standing.clear();
            // And every remembered browser login approval (design `agent-browser.md` step 5).
            next.browser.approvals.clear();
        }
        let event = if locked {
            AuditEvent::EmergencyLocked
        } else {
            AuditEvent::EmergencyUnlocked
        };
        self.commit(next, &[(at, event, None)])
    }

    pub fn record_pairing_rejected(&mut self, at: OffsetDateTime) -> Result<(), StoreError> {
        self.ready()?;
        let next = self.current.state.clone();
        self.commit(next, &[(at, AuditEvent::PairRejected, None)])
    }

    /// A device certificate renewal (PROTOCOL.md §1.3), with its audit entry
    /// ([`AuditEvent::DeviceCertRenewed`]) in the same commit: the new certificate becomes the
    /// device's, and the one the request was authenticated with stays valid as its grace
    /// certificate (`bridge_security::registry::renewal_transition`). `Refused`, and nothing
    /// written, for an unknown or revoked device or a serial that is neither of its valid ones.
    pub fn renew_device_cert(
        &mut self,
        device_id: &str,
        presented_serial: &str,
        new_serial_hex: &str,
        new_not_after: OffsetDateTime,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.ready()?;
        let mut next = self.current.state.clone();
        let Some(rec) = next.devices.get(device_id) else {
            return Err(StoreError::Refused("no such active device"));
        };
        let Some((rec, grace)) = bridge_security::registry::renewal_transition(
            rec,
            next.cert_grace.get(device_id),
            presented_serial,
            new_serial_hex,
            new_not_after,
        ) else {
            return Err(StoreError::Refused("renewal not allowed for this device"));
        };
        next.devices.insert(device_id.to_owned(), rec);
        match grace {
            Some(g) => next.cert_grace.insert(device_id.to_owned(), g),
            None => next.cert_grace.remove(device_id),
        };
        let note = AuditNote {
            at,
            event: AuditEvent::DeviceCertRenewed,
            device_id: Some(device_id.to_owned()),
            detail: Some(format!(
                "serial={new_serial_hex} previous={presented_serial}"
            )),
        };
        self.commit_note(next, note)
    }

    /// The device used its current certificate `serial_hex`: its grace certificate is no longer
    /// accepted. `Ok(false)`, and nothing written, if there is none or `serial_hex` is not the
    /// current one. No audit entry (the renewal has one).
    pub fn confirm_device_cert(
        &mut self,
        device_id: &str,
        serial_hex: &str,
    ) -> Result<bool, StoreError> {
        self.ready()?;
        let mut next = self.current.state.clone();
        let current = next
            .devices
            .get(device_id)
            .is_some_and(|d| d.cert_serial_hex == serial_hex);
        if !current || next.cert_grace.remove(device_id).is_none() {
            return Ok(false);
        }
        self.commit(next, &[])?;
        Ok(true)
    }

    pub fn update_state(&self) -> UpdateState {
        self.current.state.update
    }

    /// Save the result of `bridge_security::update::state_after_install`. No field may go down.
    pub fn record_update_state(&mut self, new: UpdateState) -> Result<(), StoreError> {
        self.ready()?;
        let old = self.current.state.update;
        if new.installed_version < old.installed_version
            || new.highest_counter < old.highest_counter
            || new.floor_version < old.floor_version
        {
            return Err(StoreError::Refused("update state must not go backwards"));
        }
        let mut next = self.current.state.clone();
        next.update = new;
        self.commit(next, &[])
    }

    /// Like every request, this starts with [`Self::ready`], which may write. After a permanent
    /// error it writes nothing: the log can still be read if the database is open.
    pub fn audit_log(&mut self, limit: usize) -> Result<Vec<AuditEntry>, StoreError> {
        if self.stopped.is_none() || self.conn.is_none() {
            self.ready()?;
        }
        let Some(conn) = self.conn.as_ref() else {
            return Err(StoreError::NotSaved(not_open()));
        };
        db::read_audit(
            conn,
            &self.sealer,
            self.schema.len() as u32,
            &self.current.index,
            limit,
        )
        .map_err(|e| StoreError::NotSaved(StoreCause::db(e)))
    }
}

fn not_open() -> StoreCause {
    StoreCause::temporary("the database is not open")
}

/// What [`Store::save_rooms`] checks against the rest of the state before it applies `ops`.
fn rooms_ops_allowed(state: &State, ops: &[crate::rooms::RoomsOp]) -> Result<(), StoreError> {
    use crate::rooms::{RoomsOp, RoomsRecord};
    // An approval key only for a registered device that is not revoked: a revocation that was
    // committed first must not get its keys back.
    let active = |id: &str| {
        state
            .devices
            .get(id)
            .is_some_and(|d| d.revoked_at.is_none())
    };
    let keys_ok = ops.iter().all(|op| match op {
        RoomsOp::Put(RoomsRecord::ApprovalKey(k)) => active(&k.device_id),
        _ => true,
    });
    if !keys_ok {
        return Err(StoreError::Refused(
            "an approval key of a revoked or unknown device",
        ));
    }
    // Connection and execution profiles share one id space (ai-cli-rooms.md §2.5).
    let ids_ok = ops.iter().all(|op| match op {
        RoomsOp::Put(RoomsRecord::Profile(p)) => !state.exec_profiles.contains_key(&p.profile_id),
        _ => true,
    });
    if !ids_ok {
        return Err(StoreError::Refused("the profile id is already in use"));
    }
    Ok(())
}

pub(crate) fn replace_anchor(
    dir: &Path,
    sealer: &Sealer,
    snap: &Snapshot,
) -> Result<(), OpenError> {
    let sealed = anchor_bytes(sealer, snap)?;
    fsutil::replace(&dir.join(ANCHOR_FILE), &sealed).map_err(io_err("update the rollback anchor"))
}

fn identity_row(id: &BridgeIdentity) -> IdentityRow {
    use bridge_security::fingerprint::spki_fingerprint;
    IdentityRow {
        bridge_id: id.bridge_id.clone(),
        server_spki: id.server_fingerprint(),
        device_ca_spki: spki_fingerprint(&id.device_ca().spki_der()),
        device_ca_cert: db::encode_cert(id.device_ca().cert_der()),
    }
}

/// Build a complete store in the staging directory, then publish it with one rename. On failure
/// the staging directory is left for the owner to remove.
pub(crate) fn create_store(opts: &StoreOptions, schema: &[Step]) -> Result<(), OpenError> {
    let fault = |p| opts.fault(p).map_err(io_err("create the store"));
    let staging = opts.data_dir.join(STAGING_DIR);
    fsutil::create_dir(&staging).map_err(io_err("create the store"))?;
    fault(FaultPoint::InitStagingCreated)?;

    let identity = BridgeIdentity::generate(&opts.server_names, OffsetDateTime::now_utc())?;
    let parts = identity.export();
    let store_id = random_bytes::<STORE_ID_LEN>()?;
    let db_secret = Zeroizing::new(random_bytes::<{ 2 * KEY_LEN }>()?);
    let (seal_key, cipher_key) = split_db_key(db_secret.as_ref()).ok_or(OpenError::Create)?;
    for (purpose, part) in KEYS {
        let secret: &[u8] = match purpose {
            KeyPurpose::Database => db_secret.as_ref(),
            KeyPurpose::ServerTls => &parts.server_key_der,
            KeyPurpose::DeviceCa => &parts.device_ca_key_der,
            // Not in `KEYS`, so there is no key file to write for it.
            KeyPurpose::RollbackRecord => return Err(OpenError::Create),
        };
        let file = wrap_key(&*opts.protector, purpose, &store_id, secret)
            .map_err(|source| OpenError::KeyLocked { part, source })?;
        fsutil::write_new(&staging.join(part), &file).map_err(io_err("write a key file"))?;
        fault(FaultPoint::InitKeyWritten)?;
    }
    fault(FaultPoint::InitKeysDone)?;

    let sealer = Sealer::new(seal_key, store_id).map_err(|_| OpenError::Create)?;
    let mut conn = db::connect(&staging.join(DB_FILE), &cipher_key, true)?;
    let snap = db::initialize(
        &mut conn,
        &sealer,
        schema,
        State {
            identity: identity_row(&identity),
            devices: Default::default(),
            emergency_locked: false,
            update: UpdateState {
                installed_version: opts.installed_version,
                highest_counter: 0,
                floor_version: Version(0, 0, 0),
            },
            rooms: Default::default(),
            network: Default::default(),
            exec_profiles: Default::default(),
            history: None,
            cert_grace: Default::default(),
            last_seen: Default::default(),
            retention: Default::default(),
            desktop_vm: Default::default(),
            key_change: Default::default(),
            ai: Default::default(),
            orch: Default::default(),
            browser: Default::default(),
        },
    )?;
    conn.close().map_err(|(_, e)| DbError::from(e))?;
    fault(FaultPoint::InitDatabaseDone)?;
    fsutil::write_new(&staging.join(ANCHOR_FILE), &anchor_bytes(&sealer, &snap)?)
        .map_err(io_err("write the rollback anchor"))?;
    fault(FaultPoint::InitBeforeRename)?;
    fsutil::durable_rename(&staging, &opts.data_dir.join(STORE_DIR), false)
        .map_err(io_err("publish the new store"))?;
    fault(FaultPoint::InitAfterRename)
}

/// Read-only access to a closed store, for tests of `record`: they must use what a real store
/// produces, not made-up values. Nothing is repaired.
#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "read by the Windows record tests")
)]
pub(crate) struct Opened {
    pub store_id: [u8; STORE_ID_LEN],
    pub version: u32,
    pub current: Snapshot,
    /// Whether the anchor is current, or why the pair is refused.
    pub anchor: Result<bool, OpenError>,
}

#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
impl Opened {
    pub(crate) fn new(data_dir: &Path, schema: &[Step]) -> Self {
        let dir = data_dir.join(STORE_DIR);
        let protector = crate::test_support::protector();
        let file = fs::read(dir.join(KEYS[0].1)).unwrap();
        let (store_id, secret) = unwrap_key(&*protector, KEYS[0].0, KEYS[0].1, &file).unwrap();
        let (seal_key, cipher_key) = split_db_key(&secret).unwrap();
        let sealer = Sealer::new(seal_key, store_id).unwrap();
        let conn = db::connect(&dir.join(DB_FILE), &cipher_key, false).unwrap();
        let (version, current) = db::load(&conn, &sealer, schema).unwrap();
        let anchor = check_anchor(&current, read_anchor(&sealer, &dir).unwrap());
        Self {
            store_id,
            version,
            current,
            anchor,
        }
    }
}

#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod tests;

/// Device certificate renewal (PROTOCOL.md §1.3): its own file, using the helpers of `tests`.
#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod renew_tests;

/// Server key and Device CA changes (SEC-KEY-*, PROTOCOL.md §1.4).
mod keys;
pub use keys::{KeyChanged, PendingServerKey};

/// Tests of `keys`, using the helpers of `tests`.
#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod keys_tests;

/// Schedules, standing approvals, MCP registrations, verified versions, feature switches and
/// the MCP port (`ai-talk-orchestration.md` §2.1).
mod orch;

/// The agent browser's saved logins and approvals (schema 6).
mod browser;

/// Tests of `browser`, using the helpers of `tests`.
#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod browser_tests;

/// Tests of `orch`, using the helpers of `tests`.
#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod orch_tests;

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod unix_tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;
    use crate::test_support::TestRoot;

    fn opts_with(t: &TestRoot, data: &Path, protector: Arc<dyn KeyProtector>) -> StoreOptions {
        StoreOptions::new(
            data.to_path_buf(),
            protector,
            Vec::new(),
            Version(0, 1, 0),
            t.record_root(),
        )
    }

    fn opts(t: &TestRoot, data: &Path) -> StoreOptions {
        opts_with(t, data, crate::test_support::protector())
    }

    fn open_err(t: &TestRoot, data: &Path) -> OpenError {
        match Store::open(opts(t, data)) {
            Ok(_) => panic!("the store opened but had to be refused"),
            Err(e) => e,
        }
    }

    fn mode(p: &Path) -> u32 {
        fs::symlink_metadata(p).unwrap().mode() & 0o7777
    }

    /// A start makes the store in a private directory and its record outside it, below the record
    /// root, and the next start serves it. Other instances, loose directories and relative paths
    /// are refused as on Windows.
    #[test]
    fn a_start_keeps_its_record_outside_the_directory() {
        let t = TestRoot::new();
        let data = t.data();
        let (s, l) = Store::open(opts(&t, &data)).unwrap();
        assert!(l.first_run);
        drop(s);
        assert_eq!(mode(&data), 0o700);
        let record = crate::test_support::save_record(&data, &t.record_root());
        assert!(record.slot(0).is_some() && record.slot(1).is_none());
        let root = PathBuf::from(t.record_root());
        assert!(!root.starts_with(&data));
        let folders: Vec<_> = fs::read_dir(&root).unwrap().map(|e| e.unwrap()).collect();
        assert_eq!(folders.len(), 1);
        for f in [folders[0].path(), folders[0].path().join("A")] {
            let want = if f.is_dir() { 0o700 } else { 0o600 };
            assert_eq!(mode(&f), want, "{}", f.display());
        }
        let (s, l) = Store::open(opts(&t, &data)).unwrap();
        assert!(!l.first_run);

        // Held by this instance.
        assert!(matches!(open_err(&t, &data), OpenError::InUse(_)));
        drop(s);

        // Not safe: refused as such, and left alone.
        fs::set_permissions(&data, fs::Permissions::from_mode(0o750)).unwrap();
        let e = open_err(&t, &data);
        assert!(matches!(&e, OpenError::UnsafeDirectory(_)), "{e}");
        assert_eq!(mode(&data), 0o750);
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
        drop(Store::open(opts(&t, &data)).unwrap());

        assert!(matches!(
            open_err(&t, Path::new("relative/data")),
            OpenError::NotAbsolute(_)
        ));
    }

    /// A record root that could be anything but this program's own folder is refused before the
    /// directory is touched. A test build accepts only the roots of tests.
    #[test]
    fn a_record_root_must_be_absolute_and_named_for_the_program() {
        let t = TestRoot::new();
        let data = t.data();
        for root in [
            "",
            "relative/AGETTALK-Test-x",
            "/var/lib/other",
            "/x/AGETTALK-Test-x/../y",
            "/home/me/.local/state/agettalk/rollback",
        ] {
            let mut o = opts(&t, &data);
            o.record_root = root.into();
            let e = Store::open(o).err().unwrap();
            assert!(matches!(e, OpenError::RecordRoot(_)), "{root}: {e}");
            assert!(!data.exists(), "{root}");
        }
        assert!(StoreOptions::check_record_root("/home/me/AGETTALK-Test-x/Rollback").is_ok());
        assert!(StoreOptions::check_record_root("/home/me/state").is_err());
    }

    /// The record root may be neither the data directory nor inside it. Refused before anything
    /// is created; a sibling folder is fine.
    #[test]
    fn a_record_root_in_the_data_directory_is_refused_before_anything_is_touched() {
        let t = TestRoot::new();
        let inside = t.join("AGETTALK-Test-in/data");
        for (data, root) in [
            (inside.clone(), inside.join("Rollback")),
            (inside.clone(), inside.join("store/Rollback")),
            (inside.clone(), inside.clone()),
        ] {
            let mut o = opts(&t, &data);
            o.record_root = root.to_str().unwrap().into();
            let e = Store::open(o).err().unwrap();
            assert!(matches!(e, OpenError::RecordRootInside(_)), "{e}");
            assert!(e.to_string().contains("must be outside"), "{e}");
            assert!(!t.join("AGETTALK-Test-in").exists(), "{}", root.display());
            let mut o = opts(&t, &data);
            o.record_root = root.to_str().unwrap().into();
            let e = crate::Recovery::inspect(o).err().unwrap();
            assert!(matches!(e, OpenError::RecordRootInside(_)), "{e}");
        }
        let mut o = opts(&t, &inside);
        o.record_root = t
            .join("AGETTALK-Test-in/data-records")
            .to_str()
            .unwrap()
            .into();
        drop(Store::open(o).unwrap());
    }

    /// Linux: the key-encryption key of the passphrase-locked key file (design 2.1), unlocked by
    /// the caller and passed in the options (design S7 wires the daemon). A store made with it
    /// opens only with the same key; another key is a refused start, never a review or a first
    /// run, and changes nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_store_opens_with_the_unlocked_key_file() {
        use crate::protect::keyfile::{self, KeyFile, Passphrase};
        let t = TestRoot::new();
        let key = t.join("key/bridge-key");
        let pass = Passphrase::new(b"correct horse battery").unwrap();
        keyfile::create(&key, &pass).unwrap();
        let unlocked = || -> Arc<dyn KeyProtector> {
            Arc::new(KeyFile::open(&key).unwrap().unlock(&pass).unwrap())
        };
        let data = t.data();
        let (mut s, l) = Store::open(opts_with(&t, &data, unlocked())).unwrap();
        assert!(l.first_run);
        s.set_emergency(true, OffsetDateTime::now_utc()).unwrap();
        drop(s);
        let record = crate::test_support::save_record(&data, &t.record_root());

        let e = Store::open(opts(&t, &data)).err().unwrap();
        assert!(e.store_check().is_none(), "{e}");
        assert!(
            matches!(e, OpenError::KeyLocked { .. } | OpenError::Record(_)),
            "{e}"
        );
        assert_eq!(
            crate::test_support::save_record(&data, &t.record_root()),
            record
        );
        let (_s, l) = Store::open(opts_with(&t, &data, unlocked())).unwrap();
        assert!(l.emergency_locked && !l.first_run);
    }

    /// A protector may make a key of its own (the macOS Keychain item) only for a first run: an
    /// empty directory without any record. Never for an existing store, a removed one, or
    /// `recover`.
    #[test]
    fn only_a_first_run_lets_the_protector_make_a_key() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Counting(Arc<dyn KeyProtector>, Arc<AtomicUsize>);
        impl KeyProtector for Counting {
            fn protect(&self, p: KeyPurpose, s: &[u8]) -> Result<Vec<u8>, ProtectError> {
                self.0.protect(p, s)
            }
            fn unprotect(
                &self,
                p: KeyPurpose,
                b: &[u8],
            ) -> Result<Zeroizing<Vec<u8>>, ProtectError> {
                self.0.unprotect(p, b)
            }
            fn first_run(&self) {
                self.1.fetch_add(1, Ordering::SeqCst);
            }
        }
        let t = TestRoot::new();
        let data = t.data();
        let calls = Arc::new(AtomicUsize::new(0));
        let counting = || -> Arc<dyn KeyProtector> {
            Arc::new(Counting(crate::test_support::protector(), calls.clone()))
        };
        // `recover` in an empty directory: no store, and no key.
        drop(crate::Recovery::inspect(opts_with(&t, &data, counting())).unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        drop(Store::open(opts_with(&t, &data, counting())).unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        drop(Store::open(opts_with(&t, &data, counting())).unwrap());
        // Removed: the record is left, so it is not a first run.
        fs::remove_dir_all(&data).unwrap();
        let e = Store::open(opts_with(&t, &data, counting())).err().unwrap();
        assert!(matches!(e, OpenError::StoreRemoved(_)), "{e}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}

/// What `agettalk-bridge recover` uses.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub(crate) mod recovery;
