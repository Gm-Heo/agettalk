//! Admission gate for operations, plus what is known to be on disk for the emergency lock and
//! each revocation. Both share one mutex, so "nothing is running, everything is saved" and
//! "refuse new operations" are one step. Checking first and closing afterwards would let an
//! operation in between lose its save.
//!
//! An operation holds a [`Permit`] from before its first effect until after its last write, so
//! the store stays open for writes that are accepted but not queued yet, and for a second write
//! such as a withdrawal.
//!
//! # Revocations
//!
//! Every change that revokes a device in memory happens inside [`Saves::apply_revocation`], in
//! the same mutex section that lists it as unsaved. A revocation that is not listed counts as
//! saved only with evidence: the device was loaded as revoked, or a save of it was confirmed
//! (`Inner::revoked_on_disk`). Without evidence it counts as not saved, no matter who cut the
//! device off, or in what order requests arrive. Nothing on disk undoes a revocation, so
//! evidence is never lost again. A request for a device with full evidence writes nothing: it
//! could only fail. It clears no warning either, because that takes a write that succeeds.
//! (Such a write would not have added an audit entry: the store adds one only for a change.) A
//! revocation that is saved with the anchor behind is not in that set, so asking again still
//! retries the anchor.
//!
//! # No way around the tracking
//!
//! Only [`RegistryWriter`] can change the device registry, and only [`ConnectionControl`] can
//! lock, unlock or cut connections. [`Saves::new`] creates the registry and the tracker, and
//! keeps the only writer and control inside its mutex. Everyone else gets types that have no such
//! methods. So code elsewhere in this crate cannot make these changes by itself, and here they
//! can only be made with the mutex held. Compile-fail examples in `registry.rs` and at
//! `BridgeState` check this. They see a crate from outside, so they cannot see
//! `ConnectionControl`. It is safe inside this crate because it cannot be cloned, and because
//! `ConnectionTracker::new` only returns one for a new tracker.
//!
//! # Limits
//!
//! Stuck storage must not let work pile up. These may be accepted at a time: [`MAX_NORMAL`]
//! normal operations, one unlock, [`MAX_READS`] reads and [`MAX_RECORDS`] audit entries for
//! rejections. Each has its own limit and its own permits. Together they cannot fill the storage
//! queue (32), so a save can always queue, unless other saves fill it. Safety work has no such
//! limit and is never refused for being busy, but it is bounded too: one running and one waiting
//! lock save, and one save per device. One worker runs all store calls in order. So a stuck read
//! still delays the saves behind it, but never the effect of a lock or revocation, or its
//! acceptance.
//!
//! # Shutdown
//!
//! ```text
//! Running --begin_drain--> Draining --nothing running or unsaved--> Closing (store.close())
//! Closing --the worker's thread has ended--> Over(StoreClosed)
//! Draining | Closing --force--> Over(Forced)
//! Draining | Closing --abandon (stuck, nothing unsaved)--> Over(Abandoned)
//! ```| Closing --force--> Over(Forced)
//! ```
//! * **Draining** accepts only safety work. New reads are refused, so they cannot delay a save
//!   or the closing. Reads in progress may finish, but nothing waits for them before `Closing`.
//!   The same goes for the audit entries of rejections. The store runs its calls in order, so it
//!   cannot close before the ones that have reached it have ended. One that had not reached it
//!   is answered `Closed` once the worker has ended. **Until that answer has been counted, the
//!   view stays `Closing`**, like for a late lock, so a missing entry can never end as `Closed`.
//! * **Closing** still accepts safety work and passes it to the store. The store either takes it
//!   before it closes, and then finishes it, or answers `Closed`: nothing was written. Either
//!   way, the result is the real one. Nothing is retried automatically any more.
//! * **Over** accepts nothing. Locks and revocations still take effect in memory. They are
//!   reported as not saved, unless there is evidence that they already were. It never changes
//!   into another end.
//!
//! # A store that does not close
//!
//! **There is no automatic exit.** [`End`] has only the two ends above: the worker's thread has
//! ended, or the owner forced it. However long a read, a write or the close is stuck, and even if
//! nothing is unsaved or running, the process stays in `Closing`, with the network off. Locks
//! and revocations still take effect. The view says why ([`ExitBlocker`], always with
//! `StoreClosing`). If the store closes late, the shutdown ends normally. An automatic exit was
//! removed, because it could not be proven safe. Bringing one back takes new evidence and its
//! own review (appendix 4 of `storage-rollback-and-acl.md`).
//!
//! # Settled and protected
//!
//! The store is **unsettled** ([`Inner::unsettled_at`]) from the moment a write ends with
//! anything but `Ok`, `Refused` or `Closed`, or its future is dropped, until a write that started
//! after that was known returns `Ok`. Until then, even `audit_log` may write, because it starts
//! with `Store::ready`. That may reopen the database, replace the anchor, or set and flush the
//! record. This is only shown to the owner, and decides nothing.
//!
//! Two more things decide how the shutdown ends. Both are set and cleared in the same way, and
//! also apply to writes that are not a lock or revocation, such as audit entries:
//! * **Protection behind** ([`Inner::behind_at`]): a write was saved, but the anchor or the
//!   record was not updated. `Ok` means that the database, the anchor and the record are all
//!   current, and that the flush succeeded, so a later one clears it. With it, or with a warning
//!   about an item, the end is never `Closed` but `ClosedProtectionBehind`.
//! * **Uncertain** ([`Inner::uncertain_at`]): a write has an unknown result, or its future was
//!   dropped. If the worker dies, it stays uncertain for good. Then, or with anything unsaved,
//!   the end is `ClosedUnsaved`. That comes before the line above, so a warning never hides it.
//! * **Saving failed**: saving stopped after a permanent error, or audit entries of rejections
//!   are missing or may be missing ([`MissedRejections`]). Then the end is `ClosedSavingFailed`,
//!   after `ClosedUnsaved` and before `ClosedProtectionBehind`, because some records of this run
//!   may not have been saved.
//!
//! So a shutdown that was not forced ends as the first of `ClosedUnsaved`, `ClosedSavingFailed`,
//! `ClosedProtectionBehind` and `Closed` that applies, all decided in [`Saves::view`] under the
//! one mutex.
//!
//! # A shutdown task that panics
//!
//! The shutdown runs in a task of its own, with a supervisor that notices a panic
//! ([`Saves::shutdown_task_failed`]). The phase then stays where it was, because nothing is
//! known about the store, and the view shows `ExitBlocker::ShutdownFailed` instead of claiming
//! that the close is being waited for. Nothing ends the process automatically then.
//!
//! # What the revision does not cover
//!
//! `uncertain`, `protection_behind`, the missed audit entries and a failed shutdown task change
//! no revision, also when the death of the worker makes things uncertain. The revision is about
//! what a forced shutdown gives up: the unsaved locks and revocations, their states and the
//! running operations (A15). A permanent error changes it, because it changes whether an unsaved
//! item can still be saved. Whoever shows the others before a forced shutdown (S4) must compare
//! them again on its own when the owner confirms (A24).
//!
//! `NotSaved` wrote nothing, so it sets neither. `Refused` and `Closed` change nothing at all.
//!
//! The store counts as closed only once its worker's thread has ended
//! ([`StoreHandle::close`](bridge_storage::StoreHandle::close)). A worker that has not ended may
//! still be using SQLCipher. So the process must never run C exit handlers, which would free its
//! memory. `exit.rs` in the program explains how each end makes sure of that.
//!
//! # Permanent errors
//!
//! Saving stops for good (`Inner::stopped`) once any of these is known, in the mutex section that
//! also changes the revision:
//! * a write failed with a permanent error ([`StoreError::is_permanent`]),
//! * a read did, even if nobody waited for its result ([`Saves::read_ended`]),
//! * the storage worker's thread ended with a panic, even if nothing was using the store
//!   ([`Saves::worker_died`]). The thread that joins it reports that. Nothing here asks the store.
//!
//! A temporary error never stops saving. **That `saving_stopped` is false never means that saving
//! works.** A stuck worker says nothing, and one that panics is only noticed once its thread has
//! ended, so after it has closed the database. An error that comes up only in the next call is
//! not known before that call.
//!
//! From then on, no other write starts. The store refuses the ones already in its queue, or they
//! get no answer if its worker is gone. Locks and revocations still take effect
//! in memory at once. Their results stay true: what had already been saved stays saved, what is
//! saved but unprotected stays a warning, and everything else is not saved. A shutdown retries
//! nothing then. If something is unsaved, it stays in `BlockedUnsaved` until the owner forces it;
//! otherwise, it closes the store as usual. A warning never goes away, because that takes a
//! later write that succeeds. After a permanent error, the end is never `Closed` or
//! `ClosedProtectionBehind`, but at best `ClosedSavingFailed`.
//!
//! # Forced shutdown
//!
//! [`SavesGate`] gives up on unsaved locks and revocations. With none, it is refused in every
//! phase, whatever is stuck, also if something is only uncertain or the protection is behind. The
//! check that something is unsaved, the comparison of the revision, of every item, its state, the
//! running operations, `saving_stopped` and the concerns that the revision does not cover, and the
//! commit are one critical section. It is the only way to force a shutdown outside the tests
//! (`Saves::force`, which compares only the revision, exists only with `test-hooks`).
//!
//! The commit moves its `ForceRecord` into the phase with one `mem::replace`, sets the exit flag
//! that the exit thread reads without a lock ([`Saves::is_forced`]), releases the mutex, and only
//! then notifies and drops the old phase. A poisoned mutex commits nothing.
//!
//! # Abandoned shutdown (A30-가)
//!
//! The same [`SavesGate`] also ends a shutdown that cannot finish by itself (the shutdown task
//! failed, the close of the store is waited for, or the mutex is poisoned) **with nothing
//! unsaved**: `Over(Abandoned)`, code 5, with its own exit flag ([`Saves::is_abandoned`]). It is
//! refused while running and with anything unsaved, in every phase and also with a poisoned
//! mutex, which it reads through on purpose: see its `AbandonGate` impl.
//!
//! The revision changes with every lock and revocation, every change of an unsaved item's state
//! (not just when one is added or removed), and every change of
//! `ShutdownView::running_operations`. So a confirmation is only valid for exactly what was
//! shown. It may also change when the view does not, but it can always be confirmed in the end:
//! once a shutdown has begun, the count only goes up with a lock or revocation, which must make a
//! confirmation invalid anyway, the one automatic retry for each item, and withdrawals by
//! approvals that are already running. All of these come to an end unless the owner adds more.
//! Looking for devices to withdraw ([`Work::Withdrawal`]) is not in the count, because asking
//! for a shutdown again does that each time. Neither are reads.
//!
//! # Mutex order
//!
//! Only these std mutexes (the registry's is an `RwLock`) are ever nested, always in this order,
//! and none is held across an `.await`:
//! * `Saves::inner` -> device registry, and -> `ConnectionTracker::inner`
//! * `PairingManager::session` -> device registry, and -> `ConnectionTracker::inner`
//!
//! The registry and `ConnectionTracker::inner` are never held together: in `Saves::inner`, each
//! one is released before the other is taken. All changes of the registry, the lock and the
//! `stopped` flag happen with `Saves::inner` held, including the registration of an approved
//! device, which used to be done without it. Registering and dropping a connection takes
//! `ConnectionTracker::inner` alone. Connections are only snapshot with `Saves::inner` held, and
//! are cut after it has been released. A revocation also releases it before it enters the pairing
//! manager. `Saves::inner` and `PairingManager::session` are never held together. The pairing listener
//! slot is never held together with any other mutex. Dropping a [`Permit`] takes `Saves::inner`,
//! so never drop one while holding it. The same goes for a [`StoreWrite`] or a
//! [`RejectionRecord`]. Test hooks run with none of these mutexes held. The two async mutexes
//! (`emergency_writes` and `pairing_starts`) are only ever taken with no std mutex held, and never
//! together. Locking and cancelling take neither of them. The pairing start slots are a
//! semaphore that nobody waits for.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bridge_admin::proto::{
    AbandonExpectation, AbandonNow, AbandonRecord, AppliedPersistence, ExitBlockerSet,
    ForceExpectation, ForceGate, ForceNow, ForcePermit, ForcePhase, ForceRecord, ForceRefusal,
    Lifecycle, LockInput, ShutdownConcerns,
};
use bridge_security::registry::{
    DeviceRecord, InMemoryDeviceRegistry, RegistryError, RegistryWriter,
};
use bridge_storage::{RevokeResult, StoreCause, StoreError};
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::bridge::UnlockRefusal;
use crate::conns::{
    ConnectionControl, ConnectionTracker, LockEpoch, LockNumber, MAX_WIRE, PendingCut, StartValues,
};

/// Approvals and update records that may run or wait at once.
pub(crate) const MAX_NORMAL: usize = 8;
/// Reads of the store that may run or wait at once, until they really end.
pub(crate) const MAX_READS: usize = 2;
/// Audit entries of rejections that may be written or wait at once.
pub(crate) const MAX_RECORDS: usize = 4;
/// Phone-side room writes (a new room, an audit entry before a remote command, an approval-key
/// enrollment) that may run or wait at once. A class of its own, so phones can never take the
/// slots of pairing approvals or the PC's configuration changes.
pub(crate) const MAX_REMOTE: usize = 8;
/// The audit entries that must be on disk before a remote command runs (`remoteCommand`) and
/// those of remote connections (`remoteConnect`): a class of their own, so that room creation,
/// enrollment and refusals ([`MAX_REMOTE`]) can never take their slots.
pub(crate) const MAX_REMOTE_AUDITS: usize = 4;
/// Saves of pending SSH host keys: one, coalesced (see `PendingHostKeySaver`). A server that
/// presents a new key on every connection can never take any other slot.
pub(crate) const MAX_HOST_KEY_SAVES: usize = 1;

/// Reason for refusing a save once the process is going to exit, but the store is still open.
const EXITING: &str = "the bridge is exiting";

/// In `Inner::uncertain_at`: no write can come after this, so none can clear it.
const FOR_GOOD: u64 = u64::MAX;

/// What is known to be on disk about one lock or revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OnDisk {
    No,
    Yes,
    /// Saved, but the rollback anchor or record is behind.
    YesAnchorBehind,
    Unknown,
}

impl OnDisk {
    /// After a write that should leave it set (`wanted`) or cleared. A write that left no trace
    /// changes nothing: what was on disk before still is.
    fn after<T>(self, wanted: bool, result: &Result<T, StoreError>) -> Self {
        match result {
            Ok(_) if wanted => Self::Yes,
            Err(StoreError::AnchorBehind(_)) if wanted => Self::YesAnchorBehind,
            Ok(_) | Err(StoreError::AnchorBehind(_)) => Self::No,
            Err(StoreError::Unknown(_)) => Self::Unknown,
            Err(StoreError::Refused(_) | StoreError::NotSaved(_) | StoreError::Closed) => self,
        }
    }

    pub(crate) fn is_saved(self) -> bool {
        matches!(self, Self::Yes | Self::YesAnchorBehind)
    }

    fn state(self, saving: bool) -> SaveState {
        match self {
            _ if saving => SaveState::Pending,
            Self::Yes => SaveState::Saved,
            Self::YesAnchorBehind => SaveState::RollbackProtectionBehind,
            Self::No => SaveState::NotSaved,
            Self::Unknown => SaveState::Unknown,
        }
    }
}

/// Whether a lock or revocation that is in effect now would survive a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveState {
    /// Still being saved. How it ends is not known yet, no matter how long it takes.
    Pending,
    Saved,
    /// Saved, but the anchor or the rollback record does not describe it yet. Putting back the
    /// previous copy would go unnoticed. A warning only.
    RollbackProtectionBehind,
    NotSaved,
    /// It may or may not be on disk, for example because its save was interrupted.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveItem {
    EmergencyLock,
    /// By the owner, or of an approved device whose certificate was never in a response.
    Revocation {
        device_id: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownPhase {
    Running,
    /// The network is off. Accepted operations are still running, or are being retried.
    Draining,
    /// Nothing is running, but something is not saved even after one retry. The store stays
    /// open; locking or revoking again retries. Shutdown continues once everything is saved.
    BlockedUnsaved,
    /// No lock or revocation was unsaved, and the store is being closed, however long that takes.
    /// Locks and revocations are still accepted, so check `unsaved`. Other things may be
    /// `uncertain`, or their protection may be behind. With `store_closed`, the store has closed
    /// already, and only the results of late locks or revocations, and of audit entries or other
    /// writes that had not reached the store, are still awaited. They are answered `Closed`.
    Closing,
    /// The store is closed, its worker has ended, the data directory is free, and at that moment,
    /// **nothing was unsaved or uncertain, everything was protected against a rollback, saving
    /// never stopped, and no audit entry of a rejection was missing**. A
    /// lock or revocation that comes later changes this to [`Self::ClosedUnsaved`], so never keep
    /// this phase without the rest of its view. The only end that is a success.
    Closed,
    /// Like [`Self::Closed`], and everything is in the database, but the rollback protection
    /// (anchor or record) was not updated (`protection_behind`). **The next start may be
    /// refused.** The owner must keep this data directory and never put an older copy in its
    /// place.
    ClosedProtectionBehind,
    /// The worker has ended, but something in `unsaved` is not saved, and a restart may undo it.
    /// Or something is `uncertain`: then it is not known whether the last change was saved, or
    /// the database closed. This is also the end if any of the closed phases below applies too.
    ClosedUnsaved,
    /// Like [`Self::Closed`], and no lock or revocation is unsaved or uncertain, but saving
    /// stopped after a permanent error (`saving_stopped`), or audit entries of rejections are
    /// missing or may be missing (`missed_rejections`). So **some records of this run may not
    /// have been saved.** Never a success. Comes before [`Self::ClosedProtectionBehind`]: the
    /// protection may be behind as well.
    ClosedSavingFailed,
    /// The owner forced the shutdown. `unsaved` may be lost when the process exits.
    Forced,
    /// The owner ended a shutdown that could not finish by itself, with nothing listed as
    /// unsaved (`shutdownAbandon`, A30-가): the shutdown task had failed, the close of the store
    /// was stuck, or the state could not be trusted. **Whether everything was saved is not
    /// known** (code 5). A lock or revocation that came later may be in `unsaved`.
    Abandoned,
}

impl ShutdownPhase {
    /// Whether the process should exit now. Says nothing about whether everything is saved.
    pub fn is_over(self) -> bool {
        match self {
            Self::Closed
            | Self::ClosedProtectionBehind
            | Self::ClosedUnsaved
            | Self::ClosedSavingFailed
            | Self::Forced
            | Self::Abandoned => true,
            Self::Running | Self::Draining | Self::BlockedUnsaved | Self::Closing => false,
        }
    }
}

/// Rejected pairings that are missing from the audit log. Counted since this process started and
/// **lost when it ends**. They hold no details, stop at the largest value, and do not say when
/// it happened or which devices it was.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MissedRejections {
    /// Definitely not in the audit log.
    pub missing: u64,
    /// Possibly in the audit log, possibly not.
    pub uncertain: u64,
}

impl MissedRejections {
    /// Whether any entry is missing or may be missing.
    pub fn any(&self) -> bool {
        self.missing > 0 || self.uncertain > 0
    }
}

/// What an accepted operation does. It never says for which device, pairing or request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OperationKind {
    Approval,
    UpdateRecord,
    Unlock,
    LockSave,
    /// Also the withdrawal of an approved device.
    RevocationSave,
    /// The one automatic retry of everything unsaved during a shutdown. Each save that it starts
    /// is listed on its own as well.
    ShutdownRetry,
    /// The audit entry of a rejection that has already happened.
    RejectionRecord,
    /// A change of the SSH/DB configuration (S5-1), being saved.
    ConfigSave,
}

/// All running operations of one kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunningOperations {
    pub kind: OperationKind,
    /// Never 0.
    pub count: usize,
    /// When the oldest of them was accepted. This is a moment and not a duration, so it does not
    /// change as time passes: showing how long it has been waiting never makes a confirmation
    /// invalid. It is monotonic, and means nothing outside this process.
    pub oldest: Instant,
}

/// Why the process cannot exit by itself right now. Each reason is checked on its own, and more
/// than one can apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitBlocker {
    /// Accepted operations have not ended, whatever they are waiting for. Before `Closing`, the
    /// shutdown waits for them without a limit. Their results are unknown until they end, so
    /// nothing gives up on them, not even if nothing else is unsaved.
    OperationsRunning,
    /// A lock or revocation may be lost after a restart. See `ShutdownView::unsaved`.
    Unsaved,
    /// Together with `Unsaved`: after a permanent error, nothing more can be saved. Locking or
    /// revoking again does not help. Only the owner can give up on it. Without this, saving may
    /// still fail: see `ShutdownView::saving_stopped`.
    SavingStopped,
    /// The task that runs the shutdown stopped with a panic. Nothing will move the shutdown on
    /// any more, so it can never end by itself, and it is not known whether the store was asked
    /// to close. Takes the place of `StoreClosing`, which would claim that it is being waited
    /// for. See `ShutdownView::shutdown_failed`.
    ShutdownFailed,
    // The rest apply only in `Closing`. The shutdown waits for the store to close, without a
    // limit. The ones after the first say what may still be running, and what ending the process
    // by other means could interrupt.
    /// The storage worker has not ended. Always there in `Closing`, whatever else is, so the
    /// reason is never missing, however long it takes. Only `ShutdownFailed` replaces it.
    StoreClosing,
    /// Audit entries of rejections are still being written.
    AuditEntriesRunning,
    /// Writes have reached the store, or are about to, and their results are not known.
    WritesRunning,
    /// After a failed, interrupted or unprotected write, even a read may still have to write.
    StoreUnsettled,
}

/// One consistent look at shutdown and unsaved state. Also valid while running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownView {
    pub phase: ShutdownPhase,
    /// Why the process cannot exit by itself now, during a shutdown. Empty while running and
    /// once the shutdown is over. In `Closing`, it is never empty.
    pub exit_blockers: Vec<ExitBlocker>,
    /// [`Self::running_operations`] by kind. A change of it is also a new revision.
    pub operations: Vec<RunningOperations>,
    /// When the oldest read that has not ended was accepted.
    pub oldest_read: Option<Instant>,
    /// After a permanent error, nothing more is written until the process ends. Locks and
    /// revocations still take effect in memory, and are reported truthfully. **Never suggest to
    /// try again.** It never becomes false again.
    ///
    /// **`false` never means that saving works.** The disk may be full, or the worker may be
    /// stuck. And a permanent error is known only once a call fails with it, or once the thread
    /// of a worker that died has ended.
    pub saving_stopped: bool,
    /// A change was saved, but the rollback protection was not updated, and no later write has
    /// succeeded. True also for a change that is in neither list below, such as an audit entry,
    /// and whenever `warnings` is not empty. Does not block shutdown, but then it never ends as
    /// `Closed`.
    pub protection_behind: bool,
    /// The result of a write is unknown, and no later one has succeeded, or the storage worker
    /// died. Does not block shutdown and cannot be forced, but then it never ends as `Closed`,
    /// `ClosedSavingFailed` or `ClosedProtectionBehind`. `false` says nothing about `unsaved`.
    pub uncertain: bool,
    /// Rejections since the start whose audit entries are missing or may be missing. With any,
    /// the end is never `Closed` or `ClosedProtectionBehind`. Not part of `unsaved_revision`.
    pub missed_rejections: MissedRejections,
    /// The storage worker's thread has ended. In `Closing`, only the results of late locks or
    /// revocations, and of audit entries or writes that had not reached the store, are still
    /// waited for then, and none of them can be saved any more.
    pub store_closed: bool,
    /// The task that runs the shutdown stopped with a panic (`ExitBlocker::ShutdownFailed`). The
    /// shutdown cannot end by itself then, and nothing ends the process automatically. It never
    /// becomes false again. Not part of `unsaved_revision`.
    pub shutdown_failed: bool,
    /// When the store's close began (`Closing` only), on the monotonic clock of
    /// `tokio::time::Instant::now()`, like `oldest_read`. An abandon counts
    /// `ExitBlocker::StoreClosing` as stuck only once it has lasted `STORE_CLOSE_STUCK_AFTER`
    /// (A33); state replies send what is left of that. Not part of `unsaved_revision`.
    pub store_closing_since: Option<Instant>,
    /// Accepted operations that have not finished, stuck ones included. Reads are not counted,
    /// but audit entries for rejections are, although shutdown does not wait for them. A change
    /// of this number also changes `unsaved_revision`.
    pub running_operations: usize,
    /// Reads of the store that have not ended, stuck ones included, even if nobody waits for
    /// them any more.
    pub running_reads: usize,
    /// Everything in effect now that a restart might undo: `Pending`, `NotSaved` or `Unknown`.
    pub unsaved: Vec<(SaveItem, SaveState)>,
    /// Saved, but with `RollbackProtectionBehind`. Does not block shutdown.
    pub warnings: Vec<SaveItem>,
    /// Changes whenever `unsaved`, including the state of an item, or `running_operations`
    /// does. A new lock or revocation also changes it, even if neither of them looks different.
    /// A forced shutdown must name the current value. It also changes once `saving_stopped`
    /// becomes true. **It does not cover** `uncertain`, `protection_behind`,
    /// `missed_rejections` or `shutdown_failed`: whoever shows them before a forced shutdown
    /// must compare them again on its own when it is confirmed.
    ///
    /// It starts at a random value below 2^52 in each process, goes up, stays at or below 2^53-1
    /// and never wraps. So a value from another process matches the current one only by chance,
    /// about 2^-52 for each try. Callers must check the instance id as well (see the admin
    /// protocol). At 2^53-1 it cannot change any more, so a forced shutdown is refused.
    pub unsaved_revision: u64,
    /// The `Saves` mutex is poisoned: something panicked while it held it, maybe in the middle
    /// of an update. Nothing else in this view can be trusted then. A shutdown that looks over
    /// ends as unsaved or uncertain (`ending::Ending::Unsaved`, code 5), never cleaner, unless
    /// it was forced.
    pub poisoned: bool,
}

/// The emergency lock at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockView {
    pub locked: bool,
    /// Identifies the lock an unlock is meant for. Not for display.
    pub epoch: LockEpoch,
    /// What to show. It cannot be used to unlock.
    pub number: LockNumber,
    /// `None` while unlocked.
    pub save: Option<SaveState>,
    /// See [`ShutdownView::saving_stopped`].
    pub saving_stopped: bool,
    /// See [`ShutdownView::poisoned`]. Then nothing in here can be trusted, and an unlock is
    /// refused.
    pub poisoned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ForceError {
    #[error("the bridge is not shutting down; start a normal shutdown first")]
    NotShuttingDown,
    /// Also if the revision has reached its largest value. It deliberately does not say what the
    /// current revision is: the owner must look at the new state and confirm it again, and
    /// nothing may retry with the new value by itself.
    #[error(
        "the unsaved state or the running operations have changed. Nothing was forced. Look at \
         the current state and confirm it again"
    )]
    Changed,
    #[error("the shutdown has already finished")]
    Finished,
    /// In any phase of the shutdown, even if an operation or the close is stuck.
    #[error("no lock or revocation is unsaved, so there is nothing to force")]
    NothingUnsaved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Work {
    /// An approval. Refused once shutdown has begun, or with [`MAX_NORMAL`] of it and `Update`
    /// together in progress.
    Normal,
    /// An update record. It shares the limit of `Normal`.
    Update,
    /// A change of the SSH/DB configuration (S5-1). It shares the limit of `Normal`, and is
    /// refused once shutdown has begun, like an approval.
    Config,
    /// Like `Normal`, but with a limit of its own: one.
    Unlock,
    /// Locks, revocations and withdrawals: refused only once the shutdown is over.
    Safety,
    /// Looking for devices to withdraw. Accepted and waited for like `Safety`, but it never
    /// waits for anything itself, and usually finds none. So it is not shown as an operation.
    /// Each device that it finds gets a save with a `Safety` permit.
    Withdrawal,
    /// A read of the store. At most [`MAX_READS`], and refused once shutdown has begun.
    Read,
    /// The audit entry of a rejection that has already happened. At most [`MAX_RECORDS`], and
    /// refused once shutdown has begun. A shutdown does not wait for it before it closes the
    /// store, but afterwards it waits for its answer (`Closed`), so that a missing entry is
    /// counted before the end.
    Record,
    /// A phone-side room write (S5-2): at most [`MAX_REMOTE`], refused once shutdown has begun,
    /// not waited for (a write that fails because the store closed runs nothing). Not shown.
    Remote,
    /// A remote command's or connection's audit entry (S5-2): at most [`MAX_REMOTE_AUDITS`],
    /// otherwise like `Remote`. Its own class, so `Remote` work can't starve it.
    RemoteAudit,
    /// The coalesced save of pending SSH host keys: at most [`MAX_HOST_KEY_SAVES`], refused once
    /// shutdown has begun, waited for by a shutdown. Not shown.
    HostKeySave,
}

impl Work {
    fn holds_up_shutdown(self) -> bool {
        match self {
            Self::Normal
            | Self::Update
            | Self::Config
            | Self::Unlock
            | Self::Safety
            | Self::Withdrawal => true,
            // A pending host-key save is short and single: a shutdown waits for it, so a
            // restart shows the key.
            Self::HostKeySave => true,
            Self::Read | Self::Record | Self::Remote | Self::RemoteAudit => false,
        }
    }
}

/// What a permit is for. One of these is `Shown` for exactly the permits that are part of
/// `ShutdownView::running_operations`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Shown(OperationKind),
    Read,
    /// See [`Work::Withdrawal`].
    Hidden,
}

impl Role {
    /// `Work::Safety` covers several kinds. The places that start them say which one it is.
    fn of(work: Work, safety: OperationKind) -> Self {
        match work {
            Work::Normal => Self::Shown(OperationKind::Approval),
            Work::Update => Self::Shown(OperationKind::UpdateRecord),
            Work::Config => Self::Shown(OperationKind::ConfigSave),
            Work::Unlock => Self::Shown(OperationKind::Unlock),
            Work::Safety => Self::Shown(safety),
            Work::Record => Self::Shown(OperationKind::RejectionRecord),
            Work::Read => Self::Read,
            Work::Withdrawal | Work::Remote | Work::RemoteAudit | Work::HostKeySave => Self::Hidden,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotAdmitted {
    ShuttingDown,
    /// Too much is still running or waiting. Never the answer for `Work::Safety`.
    Busy,
}

/// Why [`Saves::admit_checked`] refused. Nothing was changed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotChecked<E> {
    /// The mutex is poisoned: see [`ShutdownView::poisoned`].
    Poisoned,
    NotAdmitted(NotAdmitted),
    /// The caller's own last check refused.
    Refused(E),
}

/// Why [`Saves::add_registered`] did not add the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotRegistered {
    Registry(RegistryError),
    /// The mutex is poisoned: see [`ShutdownView::poisoned`].
    Poisoned,
}

/// Not `Copy`: a forced end owns its record. Compare it with `matches!`.
#[derive(Debug)]
enum Phase {
    Running,
    // `Held` is never read, only dropped: see `Saves::commit_forced`.
    Draining(#[allow(dead_code)] Held),
    /// With when the store's close began, by [`Saves::now`]: an abandon counts the close as
    /// stuck only after `STORE_CLOSE_STUCK_AFTER` (A33).
    Closing(#[allow(dead_code)] Held, Instant),
    Over(End),
}

#[derive(Debug)]
enum End {
    StoreClosed,
    /// `None` only through the test-only `Saves::force`.
    Forced(Option<ForceRecord>),
    /// See [`ShutdownPhase::Abandoned`]. Only [`SavesGate`] commits it.
    Abandoned(AbandonRecord),
}

/// What a phase before the end owns: nothing, outside the tests. A test puts a probe in it, to
/// see that the commit of a forced shutdown drops the old phase only after the mutex has been
/// released.
#[derive(Default)]
struct Held {
    #[cfg(test)]
    probe: Option<Box<dyn FnOnce() + Send>>,
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Held")
    }
}

#[cfg(test)]
impl Drop for Held {
    fn drop(&mut self) {
        if let Some(probe) = self.probe.take() {
            probe();
        }
    }
}

/// [`BridgeHandle::admin_view`](crate::BridgeHandle::admin_view): everything that a state reply
/// of the admin server says about the lock, the unsaved changes and the shutdown, read in **one**
/// critical section of the `Saves` mutex, with the `seq` that was assigned in it. So a reply with
/// a higher `seq` never shows an older lock, unsaved state or phase. (The pairing and the counts
/// of devices and connections are read apart from it, and `seq` orders none of them.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminView {
    /// From 1, one higher for each call, in the same order as the states. `None` once it cannot
    /// go up any more (at 2^53-1): then send `internal`, never a state.
    pub seq: Option<u64>,
    pub view: ShutdownView,
    /// The same lock as in `view.unsaved`, from the same moment.
    pub lock: LockView,
    /// Changes whenever the device registry does. Starts at 0 in each process. `None` once it
    /// cannot change any more (past 2^53-1 changes): it could no longer tell one registry from
    /// the next, so send `internal`, never a state.
    pub devices_revision: Option<u64>,
    /// The mutex is poisoned: something panicked while it held it. Nothing in here can be
    /// trusted then. Send `internal` instead of a state, and keep applying locks and revocations.
    pub poisoned: bool,
}

/// What [`Saves::apply_lock_stamped`] decided about a lock in the step that set it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LockStamp {
    /// See [`AdminView::seq`].
    pub seq: Option<u64>,
    pub persistence: AppliedPersistence,
}

/// Result of one lock save. It covers every lock up to the epoch it was written for.
#[derive(Debug, Clone)]
pub(crate) struct LockSaved {
    pub on_disk: OnDisk,
    pub error: Option<StoreError>,
    /// Locks up to this epoch were lifted by an unlock before the save started.
    pub lifted: Option<LockEpoch>,
}

#[derive(Debug, Clone)]
pub(crate) struct Revoked {
    pub on_disk: OnDisk,
    pub result: Result<RevokeResult, StoreError>,
}

/// `None` until the save has finished. A closed channel without a value means that the save was
/// interrupted.
pub(crate) type Outcome<T> = watch::Receiver<Option<T>>;

struct Lock {
    on_disk: OnDisk,
    /// The step at which a write last reported that the anchor is behind.
    behind_at: u64,
    running: bool,
    /// A save that has not chosen its epoch yet. Newer locks join it.
    waiting: Option<Outcome<LockSaved>>,
    lifted: Option<LockEpoch>,
    retried: Option<LockEpoch>,
}

struct Revocation {
    at: OffsetDateTime,
    on_disk: OnDisk,
    /// Like `Lock::behind_at`.
    behind_at: u64,
    /// Later requests for the same device join this save.
    saving: Option<Outcome<Revoked>>,
    retried: bool,
}

impl Revocation {
    /// A saved revocation stays saved, so a save that runs again does not make it pending.
    fn state(&self) -> SaveState {
        self.on_disk
            .state(self.saving.is_some() && !self.on_disk.is_saved())
    }
}

/// Why a device cannot come back after a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proof {
    /// It is revoked on disk.
    Revoked,
    /// It is not on disk at all: its registration was never stored. Ids are never reused.
    Absent,
}

struct Inner {
    phase: Phase,
    /// Accepted operations that hold up the shutdown.
    inflight: usize,
    /// Every accepted operation and read, by the number of its permit, with the time it was
    /// accepted. Any change of the ones that are shown is a new revision.
    permits: BTreeMap<u64, (Role, Instant)>,
    /// The number of the next permit. Never reused.
    next_permit: u64,
    /// How many of `inflight` are `Work::Normal` or `Work::Update`.
    normal: usize,
    /// Whether one of `inflight` is `Work::Unlock`.
    unlocking: bool,
    reads: usize,
    records: usize,
    remote: usize,
    remote_audits: usize,
    host_key_saves: usize,
    /// Store writes that are queued or running (see [`StoreWrite`]).
    writes: usize,
    /// The step at which the store became unsettled. See the module docs.
    unsettled_at: Option<u64>,
    /// The step at which a write was last saved without its protection. See the module docs.
    behind_at: Option<u64>,
    /// The step at which something last became uncertain, or [`FOR_GOOD`]. See the module docs.
    uncertain_at: Option<u64>,
    /// The first permanent error. No other write starts after it.
    stopped: Option<StoreCause>,
    missed: MissedRejections,
    /// See [`ShutdownView::shutdown_failed`].
    shutdown_failed: bool,
    /// Shown to the owner, see [`ShutdownView::unsaved_revision`]. `step` is for everything
    /// else, because this one can stop at its largest value.
    revision: u64,
    /// Goes up with every change that another one may have to be compared with. It starts at 0
    /// and never leaves this process. 2^64 steps cannot happen.
    step: u64,
    lock: Lock,
    /// The ones that are not fully saved.
    revocations: BTreeMap<String, Revocation>,
    /// Devices known not to be active on disk: loaded as revoked, or confirmed by a save. Being
    /// in neither collection says nothing about the disk. Nothing on disk undoes a revocation,
    /// so entries stay. All of them are in the registry too, which bounds this map.
    revoked_on_disk: BTreeMap<String, Proof>,
    /// In here, so that nobody can change the registry without this mutex.
    registry: RegistryWriter,
    /// In here, so that nobody can lock, unlock or cut connections without this mutex.
    control: ConnectionControl,
    /// The next `seq` of the admin protocol. See [`AdminView::seq`].
    seq: u64,
    /// See [`AdminView::devices_revision`]. Goes up wherever `registry` changes.
    devices_revision: u64,
}

impl Inner {
    fn lock_pending(&self) -> bool {
        self.lock.running || self.lock.waiting.is_some()
    }

    fn new_revision(&mut self) {
        self.revision = (self.revision + 1).min(MAX_WIRE);
    }

    fn changed(&mut self) {
        self.new_revision();
        self.step += 1;
    }

    /// The registry has changed.
    fn devices_changed(&mut self) {
        // One past `MAX_WIRE` means used up; it stays there and is never reported.
        self.devices_revision = self.devices_revision.saturating_add(1).min(MAX_WIRE + 1);
    }

    /// `None` once there is none left. See [`AdminView::seq`].
    fn take_seq(&mut self) -> Option<u64> {
        let seq = (self.seq <= MAX_WIRE).then_some(self.seq);
        self.seq = self.seq.saturating_add(1).min(MAX_WIRE + 1);
        seq
    }

    /// The state of the lock now, if it is locked.
    fn lock_state(&self, locked: bool) -> Option<SaveState> {
        locked.then(|| self.lock.on_disk.state(self.lock_pending()))
    }

    /// What the revision does not cover, but decides how a shutdown ends. The view and the force
    /// gate both take it from here, so that what is shown is what is compared. Allocates nothing.
    fn concerns(&self, locked: bool) -> ShutdownConcerns {
        let behind = SaveState::RollbackProtectionBehind;
        let protection_behind = self.behind_at.is_some()
            || self.lock_state(locked) == Some(behind)
            || self.revocations.values().any(|r| r.state() == behind);
        ShutdownConcerns {
            uncertain: self.uncertain_at.is_some(),
            protection_behind,
            missed_rejections: bridge_admin::proto::MissedRejections::new(
                self.missed.missing,
                self.missed.uncertain,
            ),
            shutdown_failed: self.shutdown_failed,
        }
    }

    fn admits(&self, work: Work) -> Result<(), NotAdmitted> {
        let open = match self.phase {
            Phase::Running => true,
            Phase::Draining(_) | Phase::Closing(..) => {
                matches!(work, Work::Safety | Work::Withdrawal)
            }
            Phase::Over(_) => false,
        };
        let busy = match work {
            Work::Normal | Work::Update | Work::Config => self.normal >= MAX_NORMAL,
            Work::Unlock => self.unlocking,
            Work::Safety | Work::Withdrawal => false,
            Work::Read => self.reads >= MAX_READS,
            Work::Record => self.records >= MAX_RECORDS,
            Work::Remote => self.remote >= MAX_REMOTE,
            Work::RemoteAudit => self.remote_audits >= MAX_REMOTE_AUDITS,
            Work::HostKeySave => self.host_key_saves >= MAX_HOST_KEY_SAVES,
        };
        if !open {
            Err(NotAdmitted::ShuttingDown)
        } else if busy {
            Err(NotAdmitted::Busy)
        } else {
            Ok(())
        }
    }

    /// Why a lock or revocation cannot be saved once the shutdown is over. The store may still
    /// be open then. In both cases, nothing was written for this request.
    fn refusal(&self) -> StoreError {
        if matches!(self.phase, Phase::Over(End::StoreClosed)) {
            StoreError::Closed
        } else {
            // Not permanent: the same request can be made after a restart.
            StoreError::NotSaved(StoreCause::temporary(EXITING))
        }
    }

    /// Remember why nothing can be saved any more, as a new revision. Only for a permanent error.
    fn stop_saving(&mut self, cause: &StoreCause) {
        if self.stopped.is_none() && cause.is_permanent() {
            self.stopped = Some(cause.clone());
            self.new_revision();
        }
    }

    /// Why the process cannot exit by itself, given whether anything is unsaved. This is only for
    /// the view and for the abandon gate, which compares it with what was shown. Nothing decides
    /// to exit because it is empty.
    fn exit_blockers(&self, unsaved: bool) -> Vec<ExitBlocker> {
        let applies = self.blocker_checks(unsaved).into_iter();
        applies.filter(|(a, _)| *a).map(|(_, why)| why).collect()
    }

    /// [`Self::exit_blockers`], each with whether it applies, in their order. Allocates nothing,
    /// so the abandon gate can use it under the mutex.
    fn blocker_checks(&self, unsaved: bool) -> [(bool, ExitBlocker); 8] {
        use ExitBlocker::*;
        let closing = matches!(self.phase, Phase::Closing(..));
        let failed = self.shutdown_failed;
        let none = [(false, OperationsRunning); 8];
        match self.phase {
            Phase::Running | Phase::Over(End::Forced(_) | End::Abandoned(_)) => none,
            // Only the results of late saves and audit entries are still waited for.
            Phase::Over(End::StoreClosed) => {
                let mut checks = none;
                checks[0] = (self.inflight > 0, OperationsRunning);
                checks[1] = (self.records > 0, AuditEntriesRunning);
                checks[2] = (self.writes > 0, WritesRunning);
                checks
            }
            Phase::Draining(_) | Phase::Closing(..) => [
                (self.inflight > 0, OperationsRunning),
                (unsaved, Unsaved),
                (unsaved && self.stopped.is_some(), SavingStopped),
                (failed, ShutdownFailed),
                // Nobody waits for the store any more after that.
                (closing && !failed, StoreClosing),
                (closing && self.records > 0, AuditEntriesRunning),
                (closing && self.writes > 0, WritesRunning),
                (closing && self.unsettled_at.is_some(), StoreUnsettled),
            ],
        }
    }

    /// Whether the lock or any revocation is in a state that a restart may undo: exactly what
    /// `ShutdownView::unsaved` lists. Allocates nothing.
    fn anything_unsaved(&self, locked: bool) -> bool {
        let unsaved = |state: SaveState| wire::unsaved(state).is_some();
        self.lock_state(locked).is_some_and(unsaved)
            || self.revocations.values().any(|r| unsaved(r.state()))
    }

    /// The result of a write is unknown, or will never be known.
    fn interrupted(&mut self) {
        self.unsettled_at = Some(self.step);
        self.uncertain_at = self.uncertain_at.max(Some(self.step));
    }

    /// Once a revocation is fully saved, only the proof is kept.
    fn settle(&mut self, device_id: &str) {
        let settled = |r: &Revocation| r.on_disk == OnDisk::Yes && r.saving.is_none();
        if self.revocations.get(device_id).is_some_and(settled) {
            self.revocations.remove(device_id);
            self.revoked_on_disk
                .entry(device_id.to_string())
                .or_insert(Proof::Revoked);
        }
    }

    /// See [`StoreWrite::finish`].
    fn protection_is_current(&mut self, seen: u64) {
        let clear = |on_disk: &mut OnDisk, behind_at: u64| {
            if *on_disk == OnDisk::YesAnchorBehind && behind_at <= seen {
                *on_disk = OnDisk::Yes;
            }
        };
        clear(&mut self.lock.on_disk, self.lock.behind_at);
        for r in self.revocations.values_mut() {
            clear(&mut r.on_disk, r.behind_at);
        }
        let ids: Vec<_> = self.revocations.keys().cloned().collect();
        for id in ids {
            self.settle(&id);
        }
    }
}

pub(crate) struct Saves {
    inner: Mutex<Inner>,
    conns: ConnectionTracker,
    changed: watch::Sender<()>,
    /// Set by the commit of a forced shutdown, in the step that commits it, and never cleared.
    /// The exit thread reads only this, without the mutex ([`Self::is_forced`]).
    forced: AtomicBool,
    /// The same for an abandoned shutdown ([`Self::is_abandoned`]).
    abandoned: AtomicBool,
    /// The test clock of the 30 s rule (A33): added to every reading of [`Self::now`].
    #[cfg(feature = "test-hooks")]
    clock_skew_ms: std::sync::atomic::AtomicU64,
}

/// Keeps the store open, and counts towards the limit for its kind of work, until it is dropped.
pub(crate) struct Permit {
    saves: Arc<Saves>,
    work: Work,
    number: u64,
}

impl Drop for Permit {
    fn drop(&mut self) {
        {
            let mut g = self.saves.lock();
            if self.work.holds_up_shutdown() {
                g.inflight -= 1;
            }
            if let Some((Role::Shown(_), _)) = g.permits.remove(&self.number) {
                g.new_revision();
            }
            match self.work {
                Work::Normal | Work::Update | Work::Config => g.normal -= 1,
                Work::Unlock => g.unlocking = false,
                Work::Read => g.reads -= 1,
                Work::Record => g.records -= 1,
                Work::Remote => g.remote -= 1,
                Work::RemoteAudit => g.remote_audits -= 1,
                Work::HostKeySave => g.host_key_saves -= 1,
                Work::Safety | Work::Withdrawal => {}
            }
        }
        self.saves.notify();
    }
}

/// What the shutdown task should do next.
pub(crate) enum Step {
    Wait,
    Retry {
        lock: bool,
        devices: Vec<(String, OffsetDateTime)>,
        permit: Permit,
    },
    /// Close the store. Nothing is running, and unless the shutdown was forced, everything is
    /// saved. Only safety work can still be accepted.
    Close,
}

/// What a revocation did at once. The caller must do the cut right away, then run the save, if
/// there is one.
#[must_use = "the connections stay up until they are cut"]
pub(crate) struct AppliedRevocation {
    /// The device was not revoked before.
    pub newly_cut: bool,
    pub cut: PendingCut,
    pub outcome: Outcome<Revoked>,
    pub save: Option<RevocationSave>,
}

impl Saves {
    /// `devices` and `emergency_locked` are what was loaded from disk. Creates everything that
    /// only this type may change, and returns the shared read-only parts of it.
    pub(crate) fn new(
        devices: Vec<DeviceRecord>,
        emergency_locked: bool,
        start: StartValues,
    ) -> (Arc<Self>, Arc<InMemoryDeviceRegistry>, ConnectionTracker) {
        let on_disk = if emergency_locked {
            OnDisk::Yes
        } else {
            OnDisk::No
        };
        let revoked = devices.iter().filter(|d| d.revoked_at.is_some());
        let revoked_on_disk = revoked
            .map(|d| (d.device_id.clone(), Proof::Revoked))
            .collect();
        let (registry, writer) = InMemoryDeviceRegistry::load(devices);
        let (conns, control) = ConnectionTracker::new(emergency_locked, start.epoch);
        let saves = Self {
            inner: Mutex::new(Inner {
                phase: Phase::Running,
                inflight: 0,
                permits: BTreeMap::new(),
                next_permit: 0,
                normal: 0,
                unlocking: false,
                reads: 0,
                records: 0,
                remote: 0,
                remote_audits: 0,
                host_key_saves: 0,
                writes: 0,
                unsettled_at: None,
                behind_at: None,
                uncertain_at: None,
                stopped: None,
                missed: MissedRejections::default(),
                shutdown_failed: false,
                revision: start.revision,
                step: 0,
                lock: Lock {
                    on_disk,
                    behind_at: 0,
                    running: false,
                    waiting: None,
                    lifted: None,
                    retried: None,
                },
                revocations: BTreeMap::new(),
                revoked_on_disk,
                registry: writer,
                control,
                seq: 1,
                devices_revision: 0,
            }),
            conns: conns.clone(),
            changed: watch::Sender::new(()),
            forced: AtomicBool::new(false),
            abandoned: AtomicBool::new(false),
            #[cfg(feature = "test-hooks")]
            clock_skew_ms: std::sync::atomic::AtomicU64::new(0),
        };
        (Arc::new(saves), registry, conns)
    }

    /// The monotonic clock of the 30 s rule (A33): when the store's close began, and how long it
    /// has lasted. Takes no lock and allocates nothing, so the abandon gate reads it under the
    /// mutex.
    fn now(&self) -> Instant {
        Instant::now() + self.clock_skew()
    }

    #[cfg(feature = "test-hooks")]
    fn clock_skew(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.clock_skew_ms.load(Ordering::Acquire))
    }

    #[cfg(not(feature = "test-hooks"))]
    fn clock_skew(&self) -> std::time::Duration {
        std::time::Duration::ZERO
    }

    /// Test only: moves [`Self::now`] forward, as if that much time had passed.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn advance_clock(&self, by: std::time::Duration) {
        let ms = u64::try_from(by.as_millis()).unwrap_or(u64::MAX);
        self.clock_skew_ms.fetch_add(ms, Ordering::AcqRel);
    }

    /// How long the store has been closing, by [`Self::now`]; `None` outside `Closing`.
    /// Allocates nothing.
    fn store_closing_for(&self, g: &Inner) -> Option<std::time::Duration> {
        match g.phase {
            Phase::Closing(_, since) => Some(self.now().saturating_duration_since(since)),
            Phase::Running | Phase::Draining(_) | Phase::Over(_) => None,
        }
    }

    /// When the store's close began, on the plain clock (`Instant::now()`, without a test's
    /// skew), for the view: so `now - since` there is what [`Self::store_closing_for`] says.
    fn store_closing_since(&self, g: &Inner) -> Option<Instant> {
        match g.phase {
            Phase::Closing(_, since) => Some(since.checked_sub(self.clock_skew()).unwrap_or(since)),
            Phase::Running | Phase::Draining(_) | Phase::Over(_) => None,
        }
    }

    /// Ignores a poisoned mutex. Only for what must work whatever happened before: locks,
    /// revocations and withdrawals, the end of work that was already accepted, and the
    /// bookkeeping of the shutdown. Anything that lifts a protection or lets a device in uses
    /// [`Self::sound`] instead.
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `None` if the mutex is poisoned: then nothing in it can be trusted, so nothing that
    /// loosens a protection may be decided on it (A31).
    fn sound(&self) -> Option<MutexGuard<'_, Inner>> {
        self.inner.lock().ok()
    }

    /// Whether something panicked while it held the mutex. See [`ShutdownView::poisoned`].
    pub(crate) fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned()
    }

    /// For tests: a thread panics while it holds the mutex.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn poison(self: &Arc<Self>) {
        let s = self.clone();
        let died = std::thread::spawn(move || {
            let _g = s.inner.lock().unwrap();
            panic!("injected panic that poisons the Saves mutex");
        })
        .join();
        assert!(died.is_err() && self.is_poisoned());
    }

    fn notify(&self) {
        self.changed.send_replace(());
    }

    /// Change save state: counts as a new revision and wakes everyone who watches.
    fn update<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> T {
        let out = {
            let mut g = self.lock();
            g.changed();
            f(&mut g)
        };
        self.notify();
        out
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    pub(crate) fn admit(self: &Arc<Self>, work: Work) -> Result<Permit, NotAdmitted> {
        let mut g = self.lock();
        g.admits(work)?;
        // `Work::Safety` gets here only in tests; see `permit`.
        Ok(self.permit(&mut g, work, OperationKind::RevocationSave))
    }

    /// The admission of work that loosens a protection, with the caller's last `check`, in
    /// **one** critical section, in this order: the mutex is not poisoned, `work` is admitted,
    /// and `check` succeeds. Only then is the permit made. So a refusal by `check` never needs
    /// a permit to be released, and **a refusal changes nothing**, not even the revision (A20),
    /// and an admission refusal never runs `check` (A31).
    ///
    /// `check` runs with this mutex held. It may take the pairing manager's mutex, and the
    /// mutexes that are taken under that one (connections, registry), but never this one, and it
    /// must not wait. Nothing takes this mutex while it holds the pairing manager's.
    pub(crate) fn admit_checked<T, E>(
        self: &Arc<Self>,
        work: Work,
        check: impl FnOnce() -> Result<T, E>,
    ) -> Result<(Permit, T), NotChecked<E>> {
        let Some(mut g) = self.sound() else {
            return Err(NotChecked::Poisoned);
        };
        g.admits(work).map_err(NotChecked::NotAdmitted)?;
        let checked = check().map_err(NotChecked::Refused)?;
        let permit = self.permit(&mut g, work, OperationKind::RevocationSave);
        Ok((permit, checked))
    }

    /// Without the check in [`Inner::admits`]. `safety` is what it does if it is `Work::Safety`.
    fn permit(self: &Arc<Self>, g: &mut Inner, work: Work, safety: OperationKind) -> Permit {
        if work.holds_up_shutdown() {
            g.inflight += 1;
        }
        let (number, role) = (g.next_permit, Role::of(work, safety));
        g.next_permit += 1;
        g.permits.insert(number, (role, Instant::now()));
        if matches!(role, Role::Shown(_)) {
            g.new_revision();
        }
        match work {
            Work::Normal | Work::Update | Work::Config => g.normal += 1,
            Work::Unlock => g.unlocking = true,
            Work::Read => g.reads += 1,
            Work::Record => g.records += 1,
            Work::Remote => g.remote += 1,
            Work::RemoteAudit => g.remote_audits += 1,
            Work::HostKeySave => g.host_key_saves += 1,
            Work::Safety | Work::Withdrawal => {}
        }
        Permit {
            saves: self.clone(),
            work,
            number,
        }
    }

    // ------------------------------------------------------------- store writes

    /// Call this right before the first poll of every store call that can write, except reads
    /// (see the module docs for those). Never poll the call if this fails. After a permanent
    /// error, it always does, in the same step that would have started the write. (The store
    /// itself also refuses writes that had already reached its queue by then.)
    /// Tests only: store writes that are queued or running.
    #[cfg(all(test, windows))]
    pub(crate) fn writes_running(&self) -> usize {
        self.lock().writes
    }

    pub(crate) fn begin_write(self: &Arc<Self>) -> Result<StoreWrite, StoreError> {
        let mut g = self.lock();
        if let Some(cause) = &g.stopped {
            return Err(StoreError::NotSaved(cause.clone()));
        }
        g.writes += 1;
        Ok(StoreWrite {
            saves: self.clone(),
            seen: g.step,
            done: false,
        })
    }

    /// Why nothing more can be saved, after a permanent error. `None` does not mean that saving
    /// works.
    pub(crate) fn stopped(&self) -> Option<StoreCause> {
        self.lock().stopped.clone()
    }

    /// Call this with the result of every read, even if nobody waits for it. A read writes
    /// nothing that is tracked, so it changes nothing else. But its permanent error means that no
    /// write can succeed either.
    pub(crate) fn read_ended<T>(&self, result: &Result<T, StoreError>) {
        if let Some(cause) = result.as_ref().err().and_then(StoreError::permanent) {
            self.lock().stop_saving(cause);
            self.notify();
        }
    }

    /// The storage worker has died, so nothing can be saved any more, and the rest is uncertain.
    ///
    /// The revision changes only through `stop_saving`, as for every other permanent error. That
    /// it is uncertain from now on does not change it on purpose: `uncertain` is not part of the
    /// revision (see [`ShutdownView::unsaved_revision`]). The same goes for [`Self::store_closed`].
    pub(crate) fn worker_died(&self, cause: &StoreCause) {
        {
            let mut g = self.lock();
            g.stop_saving(cause);
            g.uncertain_at = Some(FOR_GOOD);
        }
        self.notify();
    }

    fn end_write(&self, f: impl FnOnce(&mut Inner)) {
        {
            let mut g = self.lock();
            g.writes -= 1;
            g.step += 1;
            f(&mut g);
        }
        self.notify();
    }

    // ------------------------------------------------------------- registrations

    /// Add an approved device that is on disk. `_permit` belongs to the approval, which must
    /// withdraw the device again if it fails later.
    ///
    /// **Refused with a poisoned mutex** (A31): letting a device in is never decided on a state
    /// that can't be trusted, also after the approval was accepted. The caller withdraws the
    /// registration then, through the same path as for any other failure here.
    pub(crate) fn add_registered(
        &self,
        record: DeviceRecord,
        _permit: &Permit,
    ) -> Result<(), NotRegistered> {
        let Some(mut g) = self.sound() else {
            return Err(NotRegistered::Poisoned);
        };
        let registered = g.registry.register(record);
        if registered.is_ok() {
            g.devices_changed();
        }
        registered.map_err(NotRegistered::Registry)
    }

    /// Give or take one permission of an active device, in memory; every later check sees it.
    /// `false`: unknown or revoked device, nothing changed. A grant is only applied after it is
    /// on disk; a removal before its write, so that it takes effect whatever the write does.
    ///
    /// **A grant is refused with a poisoned mutex** (A31), like a registration; a removal still
    /// applies.
    pub(crate) fn set_permission(&self, device_id: &str, permission: &str, on: bool) -> bool {
        let mut g = if on {
            match self.sound() {
                Some(g) => g,
                None => return false,
            }
        } else {
            self.lock()
        };
        let changed = g.registry.set_permission(device_id, permission, on);
        if changed {
            g.devices_changed();
        }
        changed
    }

    // ------------------------------------------------------------- certificate renewal

    /// At start, before any connection: the grace certificates that were on disk.
    pub(crate) fn restore_cert_grace(
        &self,
        grace: impl IntoIterator<Item = (String, bridge_security::registry::CertGrace)>,
    ) {
        self.lock().registry.restore_grace(grace);
    }

    /// A device certificate renewal, in memory (PROTOCOL.md §1.3). Only after it is on disk: it
    /// makes a new certificate valid. **Refused with a poisoned mutex** (A31), like a grant.
    /// False: revoked meanwhile, or the presented serial is no longer valid; nothing changed.
    pub(crate) fn apply_renewal(
        &self,
        device_id: &str,
        presented_serial: &str,
        new_serial_hex: &str,
        new_not_after: OffsetDateTime,
    ) -> bool {
        let Some(mut g) = self.sound() else {
            return false;
        };
        let changed = g
            .registry
            .renew(device_id, presented_serial, new_serial_hex, new_not_after);
        if changed {
            g.devices_changed();
        }
        changed
    }

    /// The device used its current certificate: its grace certificate is no longer accepted,
    /// from now on (memory first, then disk, like any removal). True if one was removed.
    pub(crate) fn confirm_renewal(&self, device_id: &str, serial_hex: &str) -> bool {
        let mut g = self.lock();
        let changed = g.registry.confirm(device_id, serial_hex);
        if changed {
            g.devices_changed();
        }
        changed
    }

    // ------------------------------------------------------------- rejections

    /// Call this for each rejection, after it took effect. If there is no room for its audit
    /// entry, or shutdown has begun, the entry is counted as missing.
    pub(crate) fn record_rejection(self: &Arc<Self>) -> Option<RejectionRecord> {
        match self.admit(Work::Record) {
            Ok(permit) => Some(RejectionRecord {
                done: false,
                permit,
            }),
            Err(_) => {
                self.count_missed(|m| &mut m.missing);
                None
            }
        }
    }

    fn count_missed(&self, count: impl FnOnce(&mut MissedRejections) -> &mut u64) {
        {
            let mut g = self.lock();
            let n = count(&mut g.missed);
            *n = n.saturating_add(1);
        }
        self.notify();
    }

    /// Test only: it would hide a poisoned mutex. Others read [`ShutdownView::missed_rejections`]
    /// with [`ShutdownView::poisoned`].
    #[cfg(test)]
    pub(crate) fn missed_rejections(&self) -> MissedRejections {
        self.lock().missed
    }

    // ------------------------------------------------------------- emergency lock

    /// Set the in-memory lock and register its save in one step. Never waits for storage, and
    /// locks even when nothing can be saved any more. The caller must do the cut right away,
    /// then run the returned save, if there is one.
    #[cfg(test)]
    pub(crate) fn apply_lock(
        self: &Arc<Self>,
    ) -> (LockEpoch, PendingCut, Outcome<LockSaved>, Option<LockSave>) {
        let (epoch, cut, outcome, save, _) = self.apply_lock_stamped();
        (epoch, cut, outcome, save)
    }

    /// [`Self::apply_lock`], with what the admin reply says about this lock, decided in the same
    /// step: its `seq`, and whether a save is waiting or running for it (also one that it joined)
    /// or none will be made.
    pub(crate) fn apply_lock_stamped(
        self: &Arc<Self>,
    ) -> (
        LockEpoch,
        PendingCut,
        Outcome<LockSaved>,
        Option<LockSave>,
        LockStamp,
    ) {
        self.update(|g| {
            let (epoch, cut) = g.control.begin_emergency_lock();
            let saving = g.admits(Work::Safety).is_ok();
            let (outcome, save) = if saving {
                self.queue_lock_save(g)
            } else {
                let saved = LockSaved {
                    on_disk: g.lock.on_disk,
                    error: Some(g.refusal()),
                    lifted: g.lock.lifted,
                };
                (watch::Sender::new(Some(saved)).subscribe(), None)
            };
            let stamp = LockStamp {
                // Taken after the lock was set: every state with a higher `seq` shows it.
                seq: g.take_seq(),
                persistence: if saving {
                    AppliedPersistence::Pending
                } else {
                    AppliedPersistence::NotSaved
                },
            };
            (epoch, cut, outcome, save, stamp)
        })
    }

    /// Save the current lock again without setting a new one.
    pub(crate) fn retry_lock(self: &Arc<Self>) -> Option<LockSave> {
        self.update(|g| self.queue_lock_save(g).1)
    }

    /// At most one save is waiting. It reads the newest epoch only when it starts, so every lock
    /// that was set until then can join it. At most one more is running.
    fn queue_lock_save(self: &Arc<Self>, g: &mut Inner) -> (Outcome<LockSaved>, Option<LockSave>) {
        if let Some(waiting) = &g.lock.waiting {
            return (waiting.clone(), None);
        }
        let (tx, rx) = watch::channel(None);
        g.lock.waiting = Some(rx.clone());
        let save = LockSave {
            started: false,
            done: false,
            tx,
            permit: self.permit(g, Work::Safety, OperationKind::LockSave),
        };
        (rx, Some(save))
    }

    /// With [`LockView::poisoned`]: it does not hide a poisoned mutex.
    pub(crate) fn lock_view(&self) -> LockView {
        match self.inner.lock() {
            Ok(g) => self.lock_view_of(&g, false),
            Err(poisoned) => self.lock_view_of(&poisoned.into_inner(), true),
        }
    }

    /// Only with `g` held: then nobody can change the lock (see [`ConnectionControl`]).
    fn lock_view_of(&self, g: &Inner, poisoned: bool) -> LockView {
        let (locked, epoch) = self.conns.lock_state();
        LockView {
            locked,
            epoch,
            number: self.conns.lock_number(epoch),
            save: g.lock_state(locked),
            saving_stopped: g.stopped.is_some(),
            poisoned,
        }
    }

    /// The acceptance of an unlock, when the request arrives: every check and the permit in
    /// **one** critical section, so a refusal is decided on the same state that an acceptance
    /// would change. Only one unlock is accepted at a time. A repeated request does not join it,
    /// so nobody waits for another request's result. **A refusal changes nothing**: not the
    /// revision, not the lock, and no permit is made (A20). A poisoned mutex refuses first: an
    /// unlock is never decided on a state that cannot be trusted (A31).
    pub(crate) fn admit_unlock(
        self: &Arc<Self>,
        expected: LockEpoch,
    ) -> Result<Permit, UnlockRefusal> {
        let Some(mut g) = self.sound() else {
            return Err(UnlockRefusal::Poisoned);
        };
        let admitted = g.admits(Work::Unlock);
        if admitted == Err(NotAdmitted::ShuttingDown) {
            return Err(UnlockRefusal::ShuttingDown);
        }
        // With `g` held, nobody can lock or unlock (see `ConnectionControl`).
        let (locked, epoch) = self.conns.lock_state();
        if epoch != expected || !expected.names_one_lock() {
            return Err(UnlockRefusal::EpochMismatch);
        }
        if !locked {
            return Err(UnlockRefusal::NotLocked);
        }
        if g.lock_pending() {
            return Err(UnlockRefusal::LockSavePending);
        }
        if admitted.is_err() {
            return Err(UnlockRefusal::InProgress);
        }
        Ok(self.permit(&mut g, Work::Unlock, OperationKind::Unlock))
    }

    /// Final check of an unlock: lift the lock only if it is still the expected one, **and never
    /// with a poisoned mutex** (A31), also for an unlock that was accepted before the panic.
    /// Then it returns `false`, changes nothing, and the lock stays in effect.
    pub(crate) fn lift_lock(&self, expected: LockEpoch) -> bool {
        let lifted = {
            // Not `Self::update`, which would ignore a poisoned mutex. No other thread can
            // poison it while this guard is held, so the check holds until the lock is lifted.
            let Some(mut g) = self.sound() else {
                return false;
            };
            g.changed();
            let lifted = g.control.emergency_unlock_if(expected);
            if lifted {
                g.lock.lifted = Some(expected);
            }
            lifted
        };
        self.notify();
        lifted
    }

    /// Lock in memory only, without a save or closing any pairing, to test other checks.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn lock_memory_only(&self) {
        let cut = self.update(|g| g.control.begin_emergency_lock().1);
        cut.cut();
    }

    /// Call before writing the emergency state. Until [`Self::emergency_written`] is called, the
    /// disk counts as unknown, also if the write is interrupted.
    pub(crate) fn writing_emergency(&self) -> OnDisk {
        self.update(|g| std::mem::replace(&mut g.lock.on_disk, OnDisk::Unknown))
    }

    /// Returns what is now known about the lock on disk.
    pub(crate) fn emergency_written(
        &self,
        before: OnDisk,
        locked: bool,
        result: &Result<(), StoreError>,
    ) -> OnDisk {
        self.update(|g| {
            g.lock.on_disk = before.after(locked, result);
            if matches!(result, Err(StoreError::AnchorBehind(_))) {
                g.lock.behind_at = g.step;
            }
            g.lock.on_disk
        })
    }

    // ------------------------------------------------------------- revocations

    /// Revoke the device in the registry and list its save, or join the one that is running for
    /// this device, in one step. Never waits for storage, and revokes in memory even when
    /// nothing can be saved any more. If there is proof that the device cannot come back, that
    /// is the result, and nothing is saved again (see the module docs).
    ///
    /// If the device is not in the registry, `missing` is added to it as revoked, so that the
    /// owner can see it. With the `parent` permit of a running operation, the save is always
    /// accepted.
    pub(crate) fn apply_revocation(
        self: &Arc<Self>,
        device_id: &str,
        at: OffsetDateTime,
        parent: Option<&Permit>,
        missing: Option<DeviceRecord>,
    ) -> AppliedRevocation {
        let applied = {
            let mut g = self.lock();
            let g = &mut *g;
            g.new_revision();
            let newly_cut = g.registry.revoke(device_id, at)
                || missing.is_some_and(|mut record| {
                    record.revoked_at = Some(at);
                    g.registry.register(record).is_ok()
                });
            if newly_cut {
                g.devices_changed();
            }
            // After the registry: whatever registers from now on is refused there. In `Closing`,
            // every connection has been cut already, so this changes nothing there.
            let cut = g.control.begin_disconnect(device_id);
            let (outcome, save) = self.queue_revocation_save(g, device_id, at, parent);
            AppliedRevocation {
                newly_cut,
                cut,
                outcome,
                save,
            }
        };
        self.notify();
        applied
    }

    fn queue_revocation_save(
        self: &Arc<Self>,
        g: &mut Inner,
        device_id: &str,
        at: OffsetDateTime,
        parent: Option<&Permit>,
    ) -> (Outcome<Revoked>, Option<RevocationSave>) {
        let known = |on_disk, result| {
            let revoked = Revoked { on_disk, result };
            (watch::Sender::new(Some(revoked)).subscribe(), None)
        };
        if let Some(proof) = g.revoked_on_disk.get(device_id) {
            let result = match proof {
                Proof::Revoked => RevokeResult::AlreadyRevoked,
                Proof::Absent => RevokeResult::NotFound,
            };
            return known(OnDisk::Yes, Ok(result));
        }
        let accepted = parent.is_some() || g.admits(Work::Safety).is_ok();
        let refusal = g.refusal();
        let entry = g
            .revocations
            .entry(device_id.to_string())
            .or_insert(Revocation {
                at,
                on_disk: OnDisk::No,
                behind_at: 0,
                saving: None,
                retried: false,
            });
        if let Some(saving) = &entry.saving {
            return (saving.clone(), None);
        }
        if !accepted {
            return known(entry.on_disk, Err(refusal));
        }
        let (tx, rx) = watch::channel(None);
        entry.saving = Some(rx.clone());
        let save = RevocationSave {
            device_id: device_id.to_string(),
            at: entry.at,
            done: false,
            tx,
            permit: self.permit(g, Work::Safety, OperationKind::RevocationSave),
        };
        (rx, Some(save))
    }

    // ------------------------------------------------------------- shutdown

    /// Cut every connection after a server key or Device CA change (SEC-KEY-05, SEC-KEY-07).
    /// Returns how many were cut.
    pub(crate) fn cut_all_for_key_change(&self) -> usize {
        let cut = self.lock().control.begin_cut_all();
        cut.cut()
    }

    /// Refuse every new connection for good, and cut the existing ones.
    pub(crate) fn stop_connections(&self) {
        let cut = self.lock().control.begin_stop();
        cut.cut();
    }

    /// Accept only safety work from now on. Returns true for the first call only.
    #[cfg(test)]
    pub(crate) fn begin_drain(&self) -> bool {
        self.begin_drain_with(|| {})
    }

    /// [`Self::begin_drain`]. `under_guard` runs with the mutex held, right after the phase has
    /// changed: only for a test hook, which may panic there to poison the mutex.
    pub(crate) fn begin_drain_with(&self, under_guard: impl FnOnce()) -> bool {
        let first = {
            let mut g = self.lock();
            let first = matches!(g.phase, Phase::Running);
            if first {
                g.phase = Phase::Draining(Held::default());
            }
            under_guard();
            first
        };
        self.notify();
        first
    }

    /// Only for the shutdown task. Each unsaved item is retried once; a newer lock counts as a
    /// new item. A retry gets its permit here, so it never looks as if nothing were running.
    /// After a permanent error, nothing is retried: it could only fail again.
    pub(crate) fn next_step(self: &Arc<Self>) -> Step {
        let step = {
            let mut g = self.lock();
            match g.phase {
                _ if g.inflight > 0 => return Step::Wait,
                Phase::Draining(_) => {}
                Phase::Over(_) => return Step::Close,
                Phase::Running | Phase::Closing(..) => return Step::Wait,
            }
            let (locked, epoch) = self.conns.lock_state();
            let lock_unsaved = locked && !g.lock.on_disk.is_saved();
            let can_save = g.stopped.is_none();
            let lock = can_save && lock_unsaved && g.lock.retried != Some(epoch);
            if lock {
                g.lock.retried = Some(epoch);
            }
            let mut devices = Vec::new();
            let mut unsaved = lock_unsaved;
            for (id, r) in &mut g.revocations {
                if r.on_disk.is_saved() {
                    continue;
                }
                unsaved = true;
                if can_save && !std::mem::replace(&mut r.retried, true) {
                    devices.push((id.clone(), r.at));
                }
            }
            if lock || !devices.is_empty() {
                Step::Retry {
                    lock,
                    devices,
                    permit: self.permit(&mut g, Work::Safety, OperationKind::ShutdownRetry),
                }
            } else if unsaved {
                Step::Wait
            } else {
                g.phase = Phase::Closing(Held::default(), self.now());
                Step::Close
            }
        };
        if !matches!(step, Step::Wait) {
            self.notify();
        }
        step
    }

    /// The worker's thread has ended: **only** pass the result of `StoreHandle::close` here.
    /// Every call that it had not taken by then is answered with `Closed`. If the worker died,
    /// that is known in the same step, so this never looks like a normal close. This is the only
    /// way to an end that the owner did not force.
    pub(crate) fn store_closed(&self, worker: Result<(), StoreCause>) {
        {
            let mut g = self.lock();
            if let Err(cause) = &worker {
                g.stop_saving(cause);
                g.uncertain_at = Some(FOR_GOOD);
            }
            if matches!(g.phase, Phase::Closing(..)) {
                g.phase = Phase::Over(End::StoreClosed);
            }
        }
        self.notify();
    }

    /// The task that runs the shutdown has stopped without reaching [`Self::store_closed`]: it
    /// panicked. Only its supervisor calls this. The shutdown stays where it was, because nothing
    /// is known about the store, and **nothing ends the process because of this.** The view
    /// says so instead of claiming that the close is being waited for. A forced shutdown is
    /// allowed exactly as before. Does not change the revision (see
    /// [`ShutdownView::unsaved_revision`]).
    pub(crate) fn shutdown_task_failed(&self) {
        self.lock().shutdown_failed = true;
        self.notify();
    }

    /// **Test only** (`test-hooks`): give up on unsaved locks and revocations for this revision,
    /// without comparing anything else. Outside the tests, only [`SavesGate`] can force, which
    /// also compares the items, the running operations, `saving_stopped` and the concerns. It
    /// commits in the same way, without a record.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn force(&self, revision: u64) -> Result<(), ForceError> {
        let g = self.lock();
        match g.phase {
            Phase::Running => return Err(ForceError::NotShuttingDown),
            Phase::Over(_) => return Err(ForceError::Finished),
            Phase::Draining(_) | Phase::Closing(..) => {}
        }
        // Anything else that is stuck or uncertain is waited for.
        if self.view_of(&g, false).unsaved.is_empty() {
            return Err(ForceError::NothingUnsaved);
        }
        // At its largest value, the revision cannot tell one state from the next.
        if g.revision != revision || revision >= MAX_WIRE {
            return Err(ForceError::Changed);
        }
        self.commit_forced(g, None);
        Ok(())
    }

    /// The only commit of a forced shutdown. Up to the assignment, nothing allocates, logs,
    /// waits or can panic. The record and the end are one value, so nobody can see one without
    /// the other. Others are notified once the mutex has been released, and only then is the old
    /// phase dropped (it may own anything, so its drop must not delay or prevent the news).
    fn commit_forced(&self, mut g: MutexGuard<'_, Inner>, record: Option<ForceRecord>) {
        let old = std::mem::replace(&mut g.phase, Phase::Over(End::Forced(record)));
        self.forced.store(true, Ordering::Release);
        drop(g);
        // Before the old phase is dropped: whatever it owns cannot delay the news.
        self.notify();
        drop(old);
    }

    /// Whether a forced shutdown has been committed. Takes no lock and allocates nothing, so the
    /// exit thread can always read it. Never becomes false again.
    pub(crate) fn is_forced(&self) -> bool {
        self.forced.load(Ordering::Acquire)
    }

    /// The committed forced shutdown, to answer a repeat of its request. Also with a poisoned
    /// mutex: the record was moved in with one assignment, so it is whole (the one exception in
    /// the `ForceGate` docs). Only the record is read; it is cloned (no allocation), and the
    /// mutex is released before anyone compares or replies.
    pub(crate) fn force_record(&self) -> Option<ForceRecord> {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match &g.phase {
            Phase::Over(End::Forced(record)) => record.clone(),
            Phase::Running | Phase::Draining(_) | Phase::Closing(..) | Phase::Over(_) => None,
        }
    }

    /// The only commit of an abandoned shutdown, in the same way as [`Self::commit_forced`].
    /// The guard may come from a poisoned mutex (see [`SavesGate`]).
    fn commit_abandoned(&self, mut g: MutexGuard<'_, Inner>, record: AbandonRecord) {
        let old = std::mem::replace(&mut g.phase, Phase::Over(End::Abandoned(record)));
        self.abandoned.store(true, Ordering::Release);
        drop(g);
        self.notify();
        drop(old);
    }

    /// Whether an abandoned shutdown has been committed. Like [`Self::is_forced`]: no lock, no
    /// allocation, never false again.
    pub(crate) fn is_abandoned(&self) -> bool {
        self.abandoned.load(Ordering::Acquire)
    }

    /// The committed abandon, to answer a repeat of its request, like [`Self::force_record`].
    pub(crate) fn abandon_record(&self) -> Option<AbandonRecord> {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match &g.phase {
            Phase::Over(End::Abandoned(record)) => Some(record.clone()),
            Phase::Running | Phase::Draining(_) | Phase::Closing(..) | Phase::Over(_) => None,
        }
    }

    /// The daemon's real state, for [`AbandonExpectation::check`]. Reads through a poisoned
    /// mutex on purpose (see [`SavesGate`]). Allocates nothing.
    ///
    /// Lock order (A33 review): `g` is the `Saves` mutex, and the connections' mutex is taken
    /// inside it here, as everywhere else (`view_of`, `lock_view_of`, `next_step`, and every
    /// lock or cut through `ConnectionControl`, which lives inside `Inner`). Nothing takes the
    /// connections' mutex first and then this one: `conns.rs` never calls back into `Saves`,
    /// and its guard is released before it returns. Reading it through a poisoned `Saves`
    /// mutex changes nothing about that order.
    fn abandon_now(&self, g: &Inner, poisoned: bool) -> AbandonNow {
        let (locked, _) = self.conns.lock_state();
        let anything_unsaved = g.anything_unsaved(locked);
        let (phase, lifecycle) = match g.phase {
            Phase::Running => (ForcePhase::Running, Lifecycle::Running),
            // With nothing unsaved, it is never shown as `blockedUnsaved`. With something, it is
            // refused before this is compared.
            Phase::Draining(_) => (ForcePhase::ShuttingDown, Lifecycle::Draining),
            Phase::Closing(..) => (ForcePhase::ShuttingDown, Lifecycle::Closing),
            // Never compared: an end refuses first. The store has closed here.
            Phase::Over(_) => (ForcePhase::Over, Lifecycle::Closing),
        };
        let checks = g.blocker_checks(anything_unsaved).into_iter();
        let applies = checks.filter(|(applies, _)| *applies);
        let exit_blockers: ExitBlockerSet = applies.map(|(_, why)| wire::blocker(why)).collect();
        AbandonNow {
            phase,
            poisoned,
            lifecycle,
            exit_blockers,
            revision: g.revision,
            concerns: g.concerns(locked),
            anything_unsaved,
            // A33: by the monotonic clock, now, under the same mutex as the rest.
            store_closing_for: self.store_closing_for(g),
        }
    }

    /// See [`AdminView`]. The view, the lock, the devices' revision and `seq` come from one
    /// critical section.
    pub(crate) fn admin_view(&self) -> AdminView {
        let (mut g, poisoned) = match self.inner.lock() {
            Ok(g) => (g, false),
            Err(poisoned) => (poisoned.into_inner(), true),
        };
        let view = self.view_of(&g, poisoned);
        let lock = self.lock_view_of(&g, poisoned);
        let devices_revision = (g.devices_revision <= MAX_WIRE).then_some(g.devices_revision);
        let seq = g.take_seq();
        drop(g);
        AdminView {
            seq,
            view,
            lock,
            devices_revision,
            poisoned,
        }
    }

    /// The next `seq` for a reply that carries no state, in the same order as
    /// [`Self::admin_view`]. `None` once there is none left.
    pub(crate) fn next_seq(&self) -> Option<u64> {
        self.lock().take_seq()
    }

    /// The daemon's real state, for [`ForceExpectation::check`]. Borrows everything from `g`,
    /// and allocates nothing.
    fn force_now<'g>(
        &self,
        g: &'g Inner,
    ) -> ForceNow<
        impl Iterator<Item = (&'g str, bridge_admin::proto::UnsavedState)> + 'g,
        impl Iterator<Item = (bridge_admin::proto::OperationKind, usize)> + 'g,
    > {
        let (locked, epoch) = self.conns.lock_state();
        let phase = match g.phase {
            Phase::Running => ForcePhase::Running,
            Phase::Draining(_) | Phase::Closing(..) => ForcePhase::ShuttingDown,
            Phase::Over(_) => ForcePhase::Over,
        };
        let revocations = g.revocations.iter().filter_map(|(id, r)| {
            let state = wire::unsaved(r.state())?;
            Some((id.as_str(), state))
        });
        let running = g.permits.values().filter_map(|(role, _)| match role {
            Role::Shown(kind) => Some((wire::kind(*kind), 1)),
            Role::Read | Role::Hidden => None,
        });
        ForceNow {
            phase,
            revision: g.revision,
            saving_stopped: g.stopped.is_some(),
            concerns: g.concerns(locked),
            lock: LockInput {
                epoch: epoch.to_wire(),
                number: self.conns.lock_number(epoch).for_display(),
                save: g.lock_state(locked).map(wire::save),
            },
            revocations,
            running,
        }
    }

    pub(crate) fn view(&self) -> ShutdownView {
        // Not `Self::lock`, which would hide a poisoned mutex.
        match self.inner.lock() {
            Ok(g) => self.view_of(&g, false),
            Err(poisoned) => self.view_of(&poisoned.into_inner(), true),
        }
    }

    fn view_of(&self, g: &Inner, poisoned: bool) -> ShutdownView {
        let (locked, epoch) = self.conns.lock_state();
        let mut unsaved = Vec::new();
        let mut warnings = Vec::new();
        let mut all_retried = true;
        let stopped = g.stopped.is_some();
        let mut add = |item, state, retried: bool| match state {
            SaveState::Saved => {}
            SaveState::RollbackProtectionBehind => warnings.push(item),
            _ => {
                all_retried &= retried || stopped;
                unsaved.push((item, state));
            }
        };
        if locked {
            let state = g.lock.on_disk.state(g.lock_pending());
            add(
                SaveItem::EmergencyLock,
                state,
                g.lock.retried == Some(epoch),
            );
        }
        for (id, r) in &g.revocations {
            let item = SaveItem::Revocation {
                device_id: id.clone(),
            };
            add(item, r.state(), r.retried);
        }
        // The same values that the force gate compares, so that what is shown is what counts.
        let concerns = g.concerns(locked);
        let protection_behind = concerns.protection_behind;
        debug_assert_eq!(
            protection_behind,
            g.behind_at.is_some() || !warnings.is_empty()
        );
        let uncertain = concerns.uncertain;
        // Decided here, in the same mutex section as everything else that decides the end.
        let saving_failed = stopped || g.missed.any();
        let phase = match g.phase {
            // Set in the step that commits it. Forced wins, also over a poisoned mutex.
            _ if self.is_forced() => ShutdownPhase::Forced,
            // The same for an abandon, which only ends a shutdown with nothing unsaved.
            _ if self.is_abandoned() => ShutdownPhase::Abandoned,
            Phase::Running => ShutdownPhase::Running,
            Phase::Draining(_) if g.inflight == 0 && !unsaved.is_empty() && all_retried => {
                ShutdownPhase::BlockedUnsaved
            }
            Phase::Draining(_) => ShutdownPhase::Draining,
            Phase::Closing(..) => ShutdownPhase::Closing,
            Phase::Over(End::Forced(_)) => ShutdownPhase::Forced,
            Phase::Over(End::Abandoned(_)) => ShutdownPhase::Abandoned,
            // A late lock or revocation gets its result right away now. Wait for it, so that the
            // result is final. The same goes for an audit entry of a rejection, or any other
            // write, that had not reached the store: it is about to be answered `Closed`, and only
            // then is it counted as missing. The worker has ended, so none of them can be stuck.
            // Every write runs under a permit, and none is admitted any more, so once all of
            // these are 0, they stay 0.
            Phase::Over(End::StoreClosed) if g.inflight > 0 || g.records > 0 || g.writes > 0 => {
                ShutdownPhase::Closing
            }
            // In this order: nothing may hide anything unsaved or uncertain, and a warning about
            // the protection must not hide that saving failed. A failed shutdown task cannot get
            // here, but if it ever did, nothing would be certain.
            Phase::Over(End::StoreClosed)
                if uncertain || !unsaved.is_empty() || g.shutdown_failed =>
            {
                ShutdownPhase::ClosedUnsaved
            }
            Phase::Over(End::StoreClosed) if saving_failed => ShutdownPhase::ClosedSavingFailed,
            Phase::Over(End::StoreClosed) if protection_behind => {
                ShutdownPhase::ClosedProtectionBehind
            }
            Phase::Over(End::StoreClosed) => ShutdownPhase::Closed,
        };
        let mut operations: BTreeMap<OperationKind, RunningOperations> = BTreeMap::new();
        let mut oldest_read = None;
        // Oldest first: the numbers go up, and each permit gets its number and its time together.
        for (role, since) in g.permits.values() {
            match *role {
                Role::Shown(kind) => {
                    let of_kind = operations.entry(kind).or_insert(RunningOperations {
                        kind,
                        count: 0,
                        oldest: *since,
                    });
                    of_kind.count += 1;
                }
                Role::Read => {
                    oldest_read.get_or_insert(*since);
                }
                Role::Hidden => {}
            }
        }
        ShutdownView {
            phase,
            exit_blockers: g.exit_blockers(!unsaved.is_empty()),
            running_operations: operations.values().map(|o| o.count).sum(),
            operations: operations.into_values().collect(),
            oldest_read,
            saving_stopped: stopped,
            protection_behind,
            uncertain,
            missed_rejections: g.missed,
            store_closed: matches!(g.phase, Phase::Over(End::StoreClosed)),
            shutdown_failed: g.shutdown_failed,
            store_closing_since: self.store_closing_since(g),
            running_reads: g.reads,
            unsaved,
            warnings,
            unsaved_revision: g.revision,
            poisoned,
        }
    }
}

/// The daemon's [`ForceGate`]: the only way to force a shutdown outside the tests. Get it from
/// [`BridgeHandle::force_gate`](crate::BridgeHandle::force_gate).
///
/// `check` takes the `Saves` mutex itself, never through `Saves::lock`, which would ignore a
/// poisoned one: a poisoned mutex is [`ForceRefusal::StateUnclear`], whatever the state looks
/// like. Under the mutex, it compares the phase, the revision (which must still be able to go
/// up), every unsaved item and its state, the running operations, `saving_stopped` and the four
/// concerns that the revision does not cover, and keeps the mutex until the commit. Nothing
/// under it allocates, logs, waits for anything but the mutex of the connections (always taken
/// after this one), or does I/O.
pub struct SavesGate<'a>(pub(crate) &'a Saves);

/// Holds the `Saves` mutex from the check to the commit. Dropping it commits nothing. Commit or
/// drop it at once: until then, every lock, revocation and state read waits.
///
/// **Never `mem::forget` it** (or leak it in any other way): that keeps the mutex locked for the
/// rest of the process, so no lock, revocation or shutdown could ever be applied again.
#[must_use = "commit it or drop it at once: it holds the `Saves` mutex"]
pub struct SavesPermit<'g> {
    guard: MutexGuard<'g, Inner>,
    saves: &'g Saves,
}

impl ForceGate for SavesGate<'_> {
    type Permit<'g>
        = SavesPermit<'g>
    where
        Self: 'g;

    fn check<'g>(&'g self, expected: &ForceExpectation) -> Result<SavesPermit<'g>, ForceRefusal> {
        let saves: &'g Saves = self.0;
        let Ok(guard) = saves.inner.lock() else {
            return Err(ForceRefusal::StateUnclear);
        };
        expected.check(saves.force_now(&guard))?;
        Ok(SavesPermit { guard, saves })
    }
}

impl ForcePermit for SavesPermit<'_> {
    /// See `Saves::commit_forced`.
    fn commit(self, record: ForceRecord) {
        let SavesPermit { guard, saves } = self;
        saves.commit_forced(guard, Some(record));
    }
}

/// The abandon gate (A30-가, A31). **Unlike the force gate, it reads through a poisoned mutex**,
/// because a poisoned state is one of the reasons to abandon: the shutdown can't be trusted to
/// finish, and nothing else could end the process but Task Manager, with no code or text. What
/// it does with that state (see `AbandonExpectation::check`):
/// * it still needs a shutdown that has begun and not ended (the phase is one plain value);
/// * it still refuses **anything** that the state lists as unsaved, poisoned or not. So an
///   abandon never hides an unsaved lock or revocation that the daemon can see; those are only
///   given up by a forced shutdown, which a poisoned state never commits;
/// * a confirmation of an unreadable state holds only while the state really is poisoned, and a
///   confirmation of a shown state only if every value is still the same.
///
/// A half-done update may hide something from this check. The owner was told so ("the state
/// can't be read; nobody knows what is unsaved"), and the end is code 5, which promises nothing.
/// The rest is as for the force gate: the check and the commit are one critical section, nothing
/// under it allocates, logs or waits for anything but the connections' mutex, and the old phase
/// is dropped after the mutex has been released.
// Named in full, so that a `use super::*` brings in only the force gate's `check` and `commit`.
impl bridge_admin::proto::AbandonGate for SavesGate<'_> {
    type Permit<'g>
        = SavesPermit<'g>
    where
        Self: 'g;

    fn check<'g>(&'g self, expected: &AbandonExpectation) -> Result<SavesPermit<'g>, ForceRefusal> {
        let saves: &'g Saves = self.0;
        let (guard, poisoned) = match saves.inner.lock() {
            Ok(guard) => (guard, false),
            Err(poisoned) => (poisoned.into_inner(), true),
        };
        expected.check(&saves.abandon_now(&guard, poisoned))?;
        Ok(SavesPermit { guard, saves })
    }
}

impl bridge_admin::proto::AbandonPermit for SavesPermit<'_> {
    /// See `Saves::commit_abandoned`.
    fn commit(self, record: AbandonRecord) {
        let SavesPermit { guard, saves } = self;
        saves.commit_abandoned(guard, record);
    }
}

/// The wire value of an exit blocker, for the admin server and the abandon gate alike, so that
/// what is shown is what is compared.
pub(crate) fn wire_blocker(b: ExitBlocker) -> bridge_admin::proto::ExitBlocker {
    wire::blocker(b)
}

/// The daemon's values as the admin protocol has them. Without a wildcard, so that a new value
/// does not compile until it has been decided.
mod wire {
    use super::{ExitBlocker, OperationKind, SaveState};
    use bridge_admin::proto as w;

    pub(super) fn save(state: SaveState) -> w::SaveState {
        match state {
            SaveState::Pending => w::SaveState::Pending,
            SaveState::Saved => w::SaveState::Saved,
            SaveState::RollbackProtectionBehind => w::SaveState::SavedRollbackProtectionBehind,
            SaveState::NotSaved => w::SaveState::NotSaved,
            SaveState::Unknown => w::SaveState::Unknown,
        }
    }

    /// Its state as an unsaved item, as in `ShutdownView::unsaved`. `None` if it is on disk.
    pub(super) fn unsaved(state: SaveState) -> Option<w::UnsavedState> {
        match state {
            SaveState::Pending => Some(w::UnsavedState::Pending),
            SaveState::NotSaved => Some(w::UnsavedState::NotSaved),
            SaveState::Unknown => Some(w::UnsavedState::Unknown),
            SaveState::Saved | SaveState::RollbackProtectionBehind => None,
        }
    }

    pub(super) fn blocker(b: ExitBlocker) -> w::ExitBlocker {
        match b {
            ExitBlocker::OperationsRunning => w::ExitBlocker::OperationsRunning,
            ExitBlocker::Unsaved => w::ExitBlocker::Unsaved,
            ExitBlocker::SavingStopped => w::ExitBlocker::SavingStopped,
            ExitBlocker::ShutdownFailed => w::ExitBlocker::ShutdownFailed,
            ExitBlocker::StoreClosing => w::ExitBlocker::StoreClosing,
            ExitBlocker::AuditEntriesRunning => w::ExitBlocker::AuditEntriesRunning,
            ExitBlocker::WritesRunning => w::ExitBlocker::WritesRunning,
            ExitBlocker::StoreUnsettled => w::ExitBlocker::StoreUnsettled,
        }
    }

    pub(super) fn kind(kind: OperationKind) -> w::OperationKind {
        match kind {
            OperationKind::Approval => w::OperationKind::Approval,
            OperationKind::UpdateRecord => w::OperationKind::UpdateRecord,
            OperationKind::Unlock => w::OperationKind::Unlock,
            OperationKind::LockSave => w::OperationKind::LockSave,
            OperationKind::RevocationSave => w::OperationKind::RevocationSave,
            OperationKind::ShutdownRetry => w::OperationKind::ShutdownRetry,
            OperationKind::RejectionRecord => w::OperationKind::RejectionRecord,
            OperationKind::ConfigSave => w::OperationKind::ConfigSave,
        }
    }
}

/// One store call that can write, from before it is queued until its result is known. If it is
/// dropped early, the store counts as unsettled, because the write may still be running.
#[must_use = "a write that is not tracked could be interrupted by an exit"]
pub(crate) struct StoreWrite {
    saves: Arc<Saves>,
    /// The step when this write began.
    seen: u64,
    done: bool,
}

impl StoreWrite {
    /// `Ok` proves that the store is settled, and its anchor and rollback record are up to date,
    /// even if it had nothing to change. That clears what was
    /// already known when this write began: the store runs its calls in order, so this one came
    /// after those writes. Something newer may come from a later write, even if its result
    /// arrived first, so it stays.
    ///
    /// Any permanent error, in whichever variant, stops all later writes in this same step, and
    /// leaves the store unsettled for good.
    pub(crate) fn finish<T>(mut self, result: &Result<T, StoreError>) {
        self.done = true;
        let seen = self.seen;
        self.saves.end_write(|g| {
            if let Some(cause) = result.as_ref().err().and_then(StoreError::permanent) {
                g.stop_saving(cause);
            }
            let now = Some(g.step);
            match result {
                Ok(_) => {
                    for at in [&mut g.unsettled_at, &mut g.behind_at, &mut g.uncertain_at] {
                        if at.is_some_and(|at| at <= seen) {
                            *at = None;
                        }
                    }
                    g.protection_is_current(seen);
                }
                // `Refused` changes nothing after a successful `ready`. `Closed` never got there.
                Err(StoreError::Refused(_) | StoreError::Closed) => {}
                // Nothing was written, so whether it is saved and protected has not changed.
                Err(StoreError::NotSaved(_)) => g.unsettled_at = now,
                Err(StoreError::AnchorBehind(_)) => (g.unsettled_at, g.behind_at) = (now, now),
                Err(StoreError::Unknown(_)) => g.interrupted(),
            }
        });
    }
}

impl Drop for StoreWrite {
    fn drop(&mut self) {
        if !self.done {
            self.saves.end_write(Inner::interrupted);
        }
    }
}

/// The audit entry of a rejection that has already happened. If it is dropped early, it counts as
/// uncertain.
#[must_use = "an audit entry that is not written must be counted"]
pub(crate) struct RejectionRecord {
    done: bool,
    permit: Permit,
}

impl RejectionRecord {
    pub(crate) fn finish(mut self, result: &Result<(), StoreError>) {
        self.done = true;
        match result {
            Ok(()) | Err(StoreError::AnchorBehind(_)) => {}
            Err(StoreError::Unknown(_)) => self.permit.saves.count_missed(|m| &mut m.uncertain),
            Err(StoreError::Refused(_) | StoreError::NotSaved(_) | StoreError::Closed) => {
                self.permit.saves.count_missed(|m| &mut m.missing);
            }
        }
    }
}

impl Drop for RejectionRecord {
    fn drop(&mut self) {
        if !self.done {
            self.permit.saves.count_missed(|m| &mut m.uncertain);
        }
    }
}

/// The save of one or more locks. If it is dropped early (panic, runtime shutdown), the lock on
/// disk counts as unknown.
#[must_use = "a lock that is not saved may be lost after a restart"]
pub(crate) struct LockSave {
    started: bool,
    done: bool,
    tx: watch::Sender<Option<LockSaved>>,
    permit: Permit,
}

impl LockSave {
    /// Call with `emergency_writes` held, right before the write. From here on, newer locks need
    /// another save. Returns false, and is finished, if an unlock already lifted the lock: a
    /// write would now contradict it.
    pub(crate) fn start(&mut self) -> bool {
        let saves = self.permit.saves.clone();
        self.started = true;
        let lifted = saves.update(|g| {
            g.lock.waiting = None;
            let (locked, epoch) = saves.conns.lock_state();
            g.lock.running = locked;
            (!locked).then_some(LockSaved {
                on_disk: g.lock.on_disk,
                error: None,
                lifted: Some(epoch),
            })
        });
        match lifted {
            None => true,
            Some(saved) => {
                self.done = true;
                self.tx.send_replace(Some(saved));
                false
            }
        }
    }

    pub(crate) fn finish(mut self, on_disk: OnDisk, result: Result<(), StoreError>) {
        self.done = true;
        let lifted = self.permit.saves.update(|g| {
            g.lock.running = false;
            g.lock.lifted
        });
        self.tx.send_replace(Some(LockSaved {
            on_disk,
            error: result.err(),
            lifted,
        }));
    }
}

impl Drop for LockSave {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        // Runs before the permit is released, so shutdown cannot miss it.
        let started = self.started;
        self.permit.saves.update(|g| {
            if started {
                g.lock.running = false;
            } else {
                g.lock.waiting = None;
            }
            g.lock.on_disk = OnDisk::Unknown;
        });
    }
}

/// The save of one device's revocation. If it is dropped early, its outcome counts as unknown.
#[must_use = "a revocation that is not saved may be lost after a restart"]
pub(crate) struct RevocationSave {
    pub device_id: String,
    pub at: OffsetDateTime,
    done: bool,
    tx: watch::Sender<Option<Revoked>>,
    permit: Permit,
}

impl RevocationSave {
    pub(crate) fn finish(mut self, result: Result<RevokeResult, StoreError>) {
        self.done = true;
        let on_disk = self.permit.saves.update(|g| {
            let step = g.step;
            let Some(r) = g.revocations.get_mut(&self.device_id) else {
                return OnDisk::Unknown; // Unreachable: it stays while `saving` is set.
            };
            r.saving = None;
            let now = r.on_disk.after(true, &result);
            // If it was saved before, it still is.
            if now.is_saved() || !r.on_disk.is_saved() {
                r.on_disk = now;
            }
            if matches!(result, Err(StoreError::AnchorBehind(_))) {
                r.behind_at = step;
            }
            let on_disk = r.on_disk;
            if matches!(result, Ok(RevokeResult::NotFound)) {
                g.revoked_on_disk
                    .insert(self.device_id.clone(), Proof::Absent);
            }
            g.settle(&self.device_id);
            on_disk
        });
        self.tx.send_replace(Some(Revoked { on_disk, result }));
    }
}

impl Drop for RevocationSave {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let on_disk = self.permit.saves.update(|g| {
            let Some(r) = g.revocations.get_mut(&self.device_id) else {
                return OnDisk::Unknown;
            };
            r.saving = None;
            // If it was saved before, it still is.
            if !r.on_disk.is_saved() {
                r.on_disk = OnDisk::Unknown;
            }
            let on_disk = r.on_disk;
            g.settle(&self.device_id);
            on_disk
        });
        let cause = StoreCause::temporary("the save was interrupted");
        let result = Err(StoreError::Unknown(cause));
        self.tx.send_replace(Some(Revoked { on_disk, result }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, revoked: bool) -> DeviceRecord {
        let now = OffsetDateTime::now_utc();
        DeviceRecord {
            device_id: id.into(),
            name: "phone".into(),
            platform: "android".into(),
            cert_serial_hex: "0a".into(),
            not_after: now + time::Duration::days(1),
            registered_at: now,
            revoked_at: revoked.then_some(now),
            permissions: Default::default(),
            device_spki_fingerprint: None,
        }
    }

    fn saves_from(start: StartValues) -> Arc<Saves> {
        let devices = vec![record("loaded", true), record("d", false)];
        Saves::new(devices, false, start).0
    }

    fn saves() -> Arc<Saves> {
        saves_from(StartValues::new(bridge_security::rng::random_bytes).unwrap())
    }

    fn not_saved() -> StoreError {
        StoreError::NotSaved("test".into())
    }

    /// S5-2 review: phones' room writes (room creation, enrollment, refusal entries) fill only
    /// their own class; the audit entries that a remote command waits for still get a slot.
    #[test]
    fn remote_writes_never_starve_command_audits() {
        let s = saves();
        let held: Vec<_> = (0..MAX_REMOTE)
            .map(|_| s.admit(Work::Remote).unwrap())
            .collect();
        assert!(s.admit(Work::Remote).is_err());
        let audits: Vec<_> = (0..MAX_REMOTE_AUDITS)
            .map(|_| s.admit(Work::RemoteAudit).unwrap())
            .collect();
        assert!(s.admit(Work::RemoteAudit).is_err());
        drop(audits);
        assert!(s.admit(Work::RemoteAudit).is_ok());
        drop(held);
    }

    /// However many locks arrive, at most one save runs and one waits, and the waiting one covers
    /// all of them. A save that has started never covers a newer lock.
    #[test]
    fn locks_join_one_waiting_save() {
        let s = saves();
        let (first, _, _, running) = s.apply_lock();
        let mut running = running.unwrap();
        assert!(running.start());
        let (_, _, _, waiting) = s.apply_lock();
        let waiting = waiting.expect("a running save cannot cover a newer lock");
        let mut outcomes = Vec::new();
        for _ in 0..100 {
            let (_, _, outcome, save) = s.apply_lock();
            assert!(save.is_none());
            outcomes.push(outcome);
        }
        assert_eq!(s.view().running_operations, 2);

        let before = s.writing_emergency();
        let on_disk = s.emergency_written(before, true, &Ok(()));
        running.finish(on_disk, Ok(()));
        let view = s.lock_view();
        let locks = view.epoch.to_wire() - first.to_wire();
        assert_eq!((view.locked, locks), (true, 101));
        assert_eq!(view.save, Some(SaveState::Pending), "newest lock not saved");

        let mut waiting = waiting;
        assert!(waiting.start());
        waiting.finish(OnDisk::Yes, Ok(()));
        for o in outcomes {
            assert!(o.borrow().as_ref().unwrap().on_disk.is_saved());
        }
        assert_eq!(s.lock_view().save, Some(SaveState::Saved));
        assert_eq!(s.view().running_operations, 0);
    }

    /// A save that is dropped early (a panic, for example) leaves its outcome unknown, and that
    /// blocks shutdown. Each item is retried exactly once.
    #[test]
    fn interrupted_saves_are_unknown_and_block_shutdown() {
        let s = saves();
        let now = OffsetDateTime::now_utc();
        drop(s.apply_lock().3);
        let permit = s.admit(Work::Safety).unwrap();
        drop(s.apply_revocation("d", now, Some(&permit), None).save);
        drop(permit);
        let device = SaveItem::Revocation {
            device_id: "d".into(),
        };
        let unknown = vec![
            (SaveItem::EmergencyLock, SaveState::Unknown),
            (device.clone(), SaveState::Unknown),
        ];
        assert_eq!(s.view().unsaved, unknown);

        assert!(s.begin_drain() && !s.begin_drain());
        assert_eq!(s.view().phase, ShutdownPhase::Draining);
        let Step::Retry {
            lock: true,
            devices,
            permit,
        } = s.next_step()
        else {
            panic!("no retry");
        };
        assert_eq!(devices, [("d".to_string(), now)]);
        assert_eq!(s.view().phase, ShutdownPhase::Draining);
        let mut lock = s.retry_lock().unwrap();
        assert!(lock.start());
        let before = s.writing_emergency();
        let on_disk = s.emergency_written(before, true, &Err(not_saved()));
        lock.finish(on_disk, Err(not_saved()));
        let revocation = s.apply_revocation("d", now, Some(&permit), None).save;
        let anchor = StoreError::AnchorBehind("test".into());
        revocation.unwrap().finish(Err(anchor));
        drop(permit);

        assert!(matches!(s.next_step(), Step::Wait), "retried twice");
        let view = s.view();
        assert_eq!(view.phase, ShutdownPhase::BlockedUnsaved);
        assert_eq!(
            view.unsaved,
            [(SaveItem::EmergencyLock, SaveState::Unknown)]
        );
        // An anchor that is behind is saved: a warning, not a reason to wait. A failed retry
        // that wrote nothing does not make it unsaved again.
        assert_eq!(view.warnings, std::slice::from_ref(&device));
        let permit = s.admit(Work::Safety).unwrap();
        let again = s.apply_revocation("d", now, Some(&permit), None).save;
        again.unwrap().finish(Err(not_saved()));
        drop(permit);
        assert_eq!(s.view().warnings, [device]);

        // Locking again is how the owner retries.
        let mut lock = s.apply_lock().3.unwrap();
        assert!(lock.start());
        let before = s.writing_emergency();
        let on_disk = s.emergency_written(before, true, &Ok(()));
        lock.finish(on_disk, Ok(()));
        assert!(matches!(s.next_step(), Step::Close));
    }

    /// A shutdown that has reached `Closing`.
    fn closing(s: &Arc<Saves>) {
        s.begin_drain();
        assert!(matches!(s.next_step(), Step::Close));
        assert_eq!(s.view().phase, ShutdownPhase::Closing);
    }

    /// Every condition of the removed automatic exit is met: nothing is unsaved, running or
    /// unsettled. The shutdown still stays in `Closing`, says why, and cannot be forced. The only
    /// way out is the end of the worker.
    #[test]
    fn no_state_ends_a_closing_shutdown_except_the_end_of_the_worker() {
        for reading in [false, true] {
            let s = saves();
            let read = reading.then(|| s.admit(Work::Read).unwrap());
            closing(&s);
            s.begin_write().unwrap().finish(&Ok(()));
            assert!(s.lock().unsettled_at.is_none());
            for _ in 0..10 {
                let view = s.view();
                assert_eq!(view.phase, ShutdownPhase::Closing);
                assert!(!view.phase.is_over());
                assert_eq!(view.exit_blockers, [ExitBlocker::StoreClosing]);
                assert_eq!(
                    s.force(view.unsaved_revision),
                    Err(ForceError::NothingUnsaved)
                );
                assert!(matches!(s.next_step(), Step::Wait));
                assert!(!s.begin_drain());
            }
            s.store_closed(Ok(()));
            assert_eq!(s.view().phase, ShutdownPhase::Closed);
            assert_eq!(s.view().exit_blockers, []);
            drop(read);
        }
    }

    /// The end of the worker against a late lock or revocation, in both orders. Either it gets a
    /// save, which the end waits for, or it gets none, is reported as `Closed`, and the end is
    /// never clean. It takes effect in memory either way.
    #[test]
    fn closing_races_with_late_locks_and_revocations() {
        let mut won = [0, 0];
        for round in 0..400 {
            let s = saves();
            closing(&s);
            let barrier = std::sync::Barrier::new(2);
            let change = || {
                barrier.wait();
                if round % 4 < 2 {
                    s.apply_lock()
                        .3
                        .map(|save| -> Box<dyn Send> { Box::new(save) })
                } else {
                    revoke(&s, "d")
                        .1
                        .map(|save| -> Box<dyn Send> { Box::new(save) })
                }
            };
            let close = || {
                barrier.wait();
                s.store_closed(Ok(()));
            };
            let save = std::thread::scope(|scope| {
                if round % 2 == 0 {
                    let change = scope.spawn(change);
                    close();
                    change.join().unwrap()
                } else {
                    let close = scope.spawn(close);
                    let save = change();
                    close.join().unwrap();
                    save
                }
            });
            won[usize::from(save.is_some())] += 1;
            let view = s.view();
            let (phase, state) = if save.is_some() {
                (ShutdownPhase::Closing, SaveState::Pending)
            } else {
                (ShutdownPhase::ClosedUnsaved, SaveState::NotSaved)
            };
            assert_eq!((view.phase, view.unsaved[0].1), (phase, state));
            assert_eq!(s.lock_view().locked, round % 4 < 2);
            drop(save);
            assert_eq!(s.view().phase, ShutdownPhase::ClosedUnsaved);
            assert!(s.admit(Work::Safety).is_err());
        }
        assert!(won[0] > 0 && won[1] > 0, "one side always won: {won:?}");
    }

    /// Revoking a device again that is known to be revoked on disk changes nothing that is
    /// shown, except the revision, and never turns a clean end into another one. Without that
    /// proof, the same request after the store has closed does. F1.
    #[test]
    fn f1_only_a_late_request_without_proof_changes_the_end() {
        for after_closing in [false, true] {
            for id in ["loaded", "d", "absent"] {
                let s = saves();
                let now = OffsetDateTime::now_utc();
                revoke(&s, "d").1.unwrap().finish(Ok(RevokeResult::Revoked));
                let absent = s.apply_revocation("absent", now, None, Some(record("absent", false)));
                absent.save.unwrap().finish(Ok(RevokeResult::NotFound));
                closing(&s);
                if after_closing {
                    s.store_closed(Ok(()));
                }
                let before = s.view();
                let again = s.apply_revocation(id, now, None, None);
                assert!(!again.newly_cut && again.save.is_none(), "{id}");
                let revoked = again.outcome.borrow().clone().unwrap();
                assert_eq!(revoked.on_disk, OnDisk::Yes, "{id}");
                let after = ShutdownView {
                    unsaved_revision: before.unsaved_revision + 1,
                    ..before
                };
                assert_eq!(s.view(), after, "{id}, after closing: {after_closing}");
                if !after_closing {
                    s.store_closed(Ok(()));
                }
                assert_eq!(s.view().phase, ShutdownPhase::Closed, "{id}");
            }
        }
        let s = saves();
        closing(&s);
        s.store_closed(Ok(()));
        // Revoked in memory, which proves nothing about the disk.
        assert!(s.lock().registry.revoke("d", OffsetDateTime::now_utc()));
        let (outcome, save) = revoke(&s, "d");
        assert!(save.is_none());
        let result = outcome.borrow().as_ref().unwrap().result.clone();
        assert_eq!(result, Err(StoreError::Closed));
        assert_eq!(s.view().phase, ShutdownPhase::ClosedUnsaved);
    }

    /// After any result that may leave the database to be reopened or the anchor behind, a read
    /// could write, so this is shown until a write that began later succeeds. A read proves
    /// nothing.
    #[test]
    fn an_unsettled_store_is_shown_until_a_later_write_succeeds() {
        let failed = [
            // Its future was dropped.
            None,
            Some(StoreError::NotSaved("test".into())),
            Some(StoreError::AnchorBehind("test".into())),
            Some(StoreError::Unknown("test".into())),
        ];
        for error in failed {
            for repaired in [false, true] {
                let s = saves();
                let overlapping = s.begin_write().unwrap();
                let write = s.begin_write().unwrap();
                match error.clone() {
                    None => drop(write),
                    Some(e) => write.finish::<()>(&Err(e)),
                }
                // It may have run before the failure, so it proves nothing.
                overlapping.finish(&Ok(()));
                for harmless in [StoreError::Refused("test"), StoreError::Closed] {
                    s.begin_write().unwrap().finish::<()>(&Err(harmless));
                }
                s.read_ended(&Ok(()));
                if repaired {
                    s.begin_write().unwrap().finish(&Ok(()));
                }
                closing(&s);
                let shown = s.view().exit_blockers;
                let mut expected = vec![ExitBlocker::StoreClosing];
                if !repaired {
                    expected.push(ExitBlocker::StoreUnsettled);
                }
                assert_eq!(shown, expected, "{error:?}");
            }
        }
        let s = saves();
        for harmless in [StoreError::Refused("test"), StoreError::Closed] {
            s.begin_write().unwrap().finish::<()>(&Err(harmless));
        }
        closing(&s);
        assert_eq!(s.view().exit_blockers, [ExitBlocker::StoreClosing]);
    }

    // The cases of [`the_end_is_the_worst_of_every_combination_of_states`], also for
    // [`every_real_end_is_a_row_of_the_shared_table`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Unsaved {
        No,
        /// Before the shutdown, and it stays, because nothing can be saved or it fails again.
        /// Only a forced shutdown can end then.
        Early,
        /// Once the store has closed.
        Late,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Behind {
        No,
        /// A write that is no lock or revocation, so there is no warning.
        Other,
        Item,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Uncertain {
        No,
        UnknownWrite,
        DroppedWrite,
        WorkerDied,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Missed {
        No,
        /// Its write wrote nothing.
        Missing,
        /// It was dropped before its result was known.
        Uncertain,
    }

    /// Sets up one case and ends it. Returns the phase that it must end in.
    fn end_of(
        unsaved: Unsaved,
        behind: Behind,
        uncertain: Uncertain,
        permanent: bool,
        missed: Missed,
        force: bool,
    ) -> (Arc<Saves>, ShutdownPhase) {
        let s = saves();
        let behind_error = || StoreError::AnchorBehind("test".into());
        match behind {
            Behind::No => {}
            Behind::Other => {
                s.begin_write().unwrap().finish::<()>(&Err(behind_error()));
            }
            // Only the item itself knows about this one.
            Behind::Item => {
                let save = revoke(&s, "item").1.unwrap();
                save.finish(Err(behind_error()));
            }
        }
        match uncertain {
            Uncertain::No | Uncertain::WorkerDied => {}
            Uncertain::UnknownWrite => {
                let e = StoreError::Unknown("test".into());
                s.begin_write().unwrap().finish::<()>(&Err(e));
            }
            Uncertain::DroppedWrite => drop(s.begin_write().unwrap()),
        }
        match missed {
            Missed::No => {}
            Missed::Missing => s.record_rejection().unwrap().finish(&Err(not_saved())),
            Missed::Uncertain => drop(s.record_rejection().unwrap()),
        }
        if unsaved == Unsaved::Early {
            revoke(&s, "d").1.unwrap().finish(Err(not_saved()));
        }
        if permanent {
            let e = StoreError::NotSaved(StoreCause::permanent("test"));
            s.begin_write().unwrap().finish::<()>(&Err(e));
        }
        s.begin_drain();
        let worker = if uncertain == Uncertain::WorkerDied {
            Err(StoreCause::permanent("died"))
        } else {
            Ok(())
        };
        let expected = if force {
            let mut step = s.next_step();
            if let Step::Retry { .. } = step {
                drop(step);
                step = s.next_step();
            }
            assert!(matches!(step, Step::Wait));
            let view = s.view();
            assert_eq!(view.phase, ShutdownPhase::BlockedUnsaved);
            assert_eq!(s.force(view.unsaved_revision), Ok(()));
            s.store_closed(worker);
            ShutdownPhase::Forced
        } else {
            assert!(matches!(s.next_step(), Step::Close));
            let view = s.view();
            assert_eq!(view.phase, ShutdownPhase::Closing);
            let nothing = Err(ForceError::NothingUnsaved);
            assert_eq!(s.force(view.unsaved_revision), nothing);
            s.store_closed(worker);
            if unsaved == Unsaved::Late {
                assert!(s.apply_lock().3.is_none());
            }
            if unsaved != Unsaved::No || uncertain != Uncertain::No {
                ShutdownPhase::ClosedUnsaved
            } else if permanent || missed != Missed::No {
                ShutdownPhase::ClosedSavingFailed
            } else if behind != Behind::No {
                ShutdownPhase::ClosedProtectionBehind
            } else {
                ShutdownPhase::Closed
            }
        };
        (s, expected)
    }

    /// Every combination of unsaved, uncertain, unprotected, permanent, missing audit entries and
    /// how it ends. Forced comes first, then anything unsaved or uncertain, then failed saving
    /// (a permanent error or a missing entry), then the protection. Only with none of them is it
    /// `Closed`, so a warning never hides anything, and nothing looks like success.
    #[test]
    fn the_end_is_the_worst_of_every_combination_of_states() {
        let mut seen = Vec::new();
        for unsaved in [Unsaved::No, Unsaved::Early, Unsaved::Late] {
            for behind in [Behind::No, Behind::Other, Behind::Item] {
                for uncertain in [
                    Uncertain::No,
                    Uncertain::UnknownWrite,
                    Uncertain::DroppedWrite,
                    Uncertain::WorkerDied,
                ] {
                    for permanent in [false, true] {
                        for missed in [Missed::No, Missed::Missing, Missed::Uncertain] {
                            for force in [false, true] {
                                let case = (unsaved, behind, uncertain, permanent, missed, force);
                                // Without an unsaved item, there is nothing to force. With an
                                // early one, nothing else ends the shutdown.
                                if force != (unsaved == Unsaved::Early) {
                                    continue;
                                }
                                let (s, expected) =
                                    end_of(unsaved, behind, uncertain, permanent, missed, force);
                                let view = s.view();
                                assert_eq!(view.phase, expected, "{case:?}");
                                let behind_now = behind != Behind::No;
                                assert_eq!(view.protection_behind, behind_now, "{case:?}");
                                let uncertain_now = uncertain != Uncertain::No;
                                assert_eq!(view.uncertain, uncertain_now, "{case:?}");
                                let stopped = permanent || uncertain == Uncertain::WorkerDied;
                                assert_eq!(view.saving_stopped, stopped, "{case:?}");
                                assert_eq!(view.unsaved.is_empty(), unsaved == Unsaved::No);
                                let counted = view.missed_rejections;
                                let expected = match missed {
                                    Missed::No => (0, 0),
                                    Missed::Missing => (1, 0),
                                    Missed::Uncertain => (0, 1),
                                };
                                let counted = (counted.missing, counted.uncertain);
                                assert_eq!(counted, expected, "{case:?}");
                                seen.push(view.phase);
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(seen.len(), 3 * 4 * 2 * 3 * 3);
        for phase in [
            ShutdownPhase::Closed,
            ShutdownPhase::ClosedProtectionBehind,
            ShutdownPhase::ClosedSavingFailed,
            ShutdownPhase::ClosedUnsaved,
            ShutdownPhase::Forced,
        ] {
            assert!(seen.contains(&phase), "{phase:?} never came up");
        }
        // Each alone is enough, even with the protection behind as well: a permanent error, or
        // one missing audit entry, is never hidden as a mere warning or as a success.
        for (permanent, missed) in [(true, Missed::No), (false, Missed::Missing)] {
            for behind in [Behind::No, Behind::Item] {
                let end = end_of(Unsaved::No, behind, Uncertain::No, permanent, missed, false);
                assert_eq!(end.0.view().phase, ShutdownPhase::ClosedSavingFailed);
            }
        }
    }

    /// The phase and flags of a view, as the shared table of endings names them
    /// (docs/design/shutdown-endings.json, A29 4.2).
    fn table_key(v: &ShutdownView) -> (&'static str, Vec<&'static str>) {
        let phase = match v.phase {
            ShutdownPhase::Running => "running",
            ShutdownPhase::Draining => "draining",
            ShutdownPhase::BlockedUnsaved => "blockedUnsaved",
            ShutdownPhase::Closing => "closing",
            ShutdownPhase::Closed => "closed",
            ShutdownPhase::ClosedProtectionBehind => "closedProtectionBehind",
            ShutdownPhase::ClosedSavingFailed => "closedSavingFailed",
            ShutdownPhase::ClosedUnsaved => "closedUnsaved",
            ShutdownPhase::Forced => "forced",
            ShutdownPhase::Abandoned => "abandoned",
        };
        let flags = [
            (!v.unsaved.is_empty(), "unsaved"),
            (v.uncertain, "uncertain"),
            (v.saving_stopped, "savingStopped"),
            (v.missed_rejections.missing > 0, "missing"),
            (v.missed_rejections.uncertain > 0, "maybeMissing"),
            (v.protection_behind, "protectionBehind"),
            (v.shutdown_failed, "shutdownFailed"),
            (!v.exit_blockers.is_empty(), "exitBlocker"),
            (v.store_closed, "storeClosed"),
        ];
        let on = flags
            .into_iter()
            .filter(|(on, _)| *on)
            .map(|(_, name)| name);
        (phase, on.collect())
    }

    /// A29 4.2, the half that only the library can do: every end that the **real** `Saves` reaches
    /// in [`the_end_is_the_worst_of_every_combination_of_states`] is a state that the shared
    /// table expects: never one of its `unclearRows`, and, where the table lists the same phase
    /// and flags, a row with an ending (not "none"). The endings and exit codes of all rows are
    /// checked against the console's real `ending` in `main.rs`
    /// (`every_row_of_the_shared_table_of_endings_matches_the_daemon`).
    #[test]
    fn every_real_end_is_a_row_of_the_shared_table() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/design/shutdown-endings.json"
        );
        let table: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let key = |row: &serde_json::Value| {
            let flags = row["flags"].as_array().unwrap().iter();
            let mut flags: Vec<String> = flags.map(|f| f.as_str().unwrap().into()).collect();
            flags.sort();
            (row["phase"].as_str().unwrap().to_string(), flags)
        };
        let rows: Vec<_> = table["rows"].as_array().unwrap().iter().collect();
        let unclear: Vec<_> = table["unclearRows"]
            .as_array()
            .unwrap()
            .iter()
            .map(key)
            .collect();
        let mut listed = 0;
        let mut ends = 0;
        for unsaved in [Unsaved::No, Unsaved::Early, Unsaved::Late] {
            for behind in [Behind::No, Behind::Other, Behind::Item] {
                for uncertain in [
                    Uncertain::No,
                    Uncertain::UnknownWrite,
                    Uncertain::DroppedWrite,
                    Uncertain::WorkerDied,
                ] {
                    for permanent in [false, true] {
                        for missed in [Missed::No, Missed::Missing, Missed::Uncertain] {
                            let force = unsaved == Unsaved::Early;
                            let (s, _) =
                                end_of(unsaved, behind, uncertain, permanent, missed, force);
                            let (phase, flags) = table_key(&s.view());
                            let mut flags: Vec<String> =
                                flags.into_iter().map(Into::into).collect();
                            flags.sort();
                            let real = (phase.to_string(), flags);
                            ends += 1;
                            assert!(!unclear.contains(&real), "{real:?}");
                            if let Some(row) = rows.iter().find(|r| key(r) == real) {
                                assert_ne!(row["ending"], "none", "{real:?}");
                                assert!(row["exitCode"].is_number(), "{real:?}");
                                listed += 1;
                            }
                        }
                    }
                }
            }
        }
        println!("REAL ENDS: {ends}, of which {listed} are rows of the shared table");
        assert_eq!(ends, 3 * 3 * 4 * 2 * 3);
        assert!(listed > 0);
    }

    /// Protection behind, and an unknown result, are cleared only by a write that began later and
    /// succeeded: not by one that overlapped, failed or was refused, and not by a read. After a
    /// permanent error, or the death of the worker, no write can come, so they stay.
    #[test]
    fn behind_and_uncertain_clear_only_with_later_evidence() {
        let flags = |s: &Arc<Saves>| (s.view().protection_behind, s.view().uncertain);
        for (error, expected) in [
            (Some(StoreError::AnchorBehind("test".into())), (true, false)),
            (Some(StoreError::Unknown("test".into())), (false, true)),
            (None, (false, true)),
        ] {
            let s = saves();
            let overlapping = s.begin_write().unwrap();
            let write = s.begin_write().unwrap();
            match &error {
                Some(e) => write.finish::<()>(&Err(e.clone())),
                None => drop(write),
            }
            assert_eq!(flags(&s), expected);
            overlapping.finish(&Ok(()));
            for e in [
                StoreError::NotSaved("test".into()),
                StoreError::Refused("test"),
                StoreError::Closed,
            ] {
                s.begin_write().unwrap().finish::<()>(&Err(e));
            }
            s.read_ended(&Ok(()));
            assert_eq!(flags(&s), expected, "{error:?}");
            s.begin_write().unwrap().finish(&Ok(()));
            assert_eq!(flags(&s), (false, false), "{error:?}");
        }
        // A failure that wrote nothing sets neither.
        let s = saves();
        s.begin_write().unwrap().finish::<()>(&Err(not_saved()));
        assert_eq!(flags(&s), (false, false));

        let s = saves();
        let write = s.begin_write().unwrap();
        s.worker_died(&StoreCause::permanent("died"));
        write.finish(&Ok(()));
        assert_eq!(flags(&s), (false, true), "it can never be certain again");
    }

    /// Saving stops in the same step that changes the revision, whoever notices a permanent
    /// error: a write, a read, or the death of the worker, idle or closing. Never for a temporary
    /// one. A lock and a revocation still take effect at once.
    #[test]
    fn every_permanent_error_stops_saving_and_no_temporary_one_does() {
        type Notice = fn(&Arc<Saves>, StoreCause);
        let write: Notice = |s, cause| {
            let error = Err(StoreError::NotSaved(cause));
            s.begin_write().unwrap().finish::<()>(&error);
        };
        let read: Notice = |s, cause| s.read_ended::<()>(&Err(StoreError::Unknown(cause)));
        for (how, notice) in [("write", write), ("read", read)] {
            for permanent in [false, true] {
                let cause = if permanent {
                    StoreCause::permanent("test")
                } else {
                    StoreCause::temporary("test")
                };
                let s = saves();
                let before = s.view().unsaved_revision;
                notice(&s, cause.clone());
                let view = s.view();
                assert_eq!(view.saving_stopped, permanent, "{how}");
                assert_eq!(view.unsaved_revision != before, permanent, "{how}");
                assert_eq!(s.stopped(), permanent.then_some(cause.clone()));
                assert_eq!(s.begin_write().is_err(), permanent, "{how}");
                // Again, and even if it is another one, changes nothing more.
                let again = s.view().unsaved_revision;
                s.read_ended::<()>(&Err(StoreError::Unknown(StoreCause::temporary("x"))));
                if permanent {
                    let other = StoreCause::permanent("another");
                    s.read_ended::<()>(&Err(StoreError::Unknown(other)));
                }
                assert_eq!(s.view().unsaved_revision, again);
                assert_eq!(s.stopped(), permanent.then_some(cause));
                // Neither of them waits for anything.
                assert!(s.apply_lock().3.is_some() && revoke(&s, "d").0.borrow().is_none());
                assert!(s.lock_view().locked);
                assert!(!s.lock().registry.revoke("d", OffsetDateTime::now_utc()));
                assert_eq!(s.lock_view().saving_stopped, permanent);
            }
        }
        for closing_first in [false, true] {
            let s = saves();
            if closing_first {
                closing(&s);
            }
            let before = s.view().unsaved_revision;
            let died = StoreCause::permanent("died");
            if closing_first {
                s.store_closed(Err(died.clone()));
            } else {
                s.worker_died(&died);
            }
            let view = s.view();
            assert!(view.saving_stopped && view.uncertain);
            assert_eq!(view.unsaved_revision, before + 1);
            assert_eq!(s.stopped(), Some(died));
            // Only the step that closes the store can end the shutdown.
            let over = closing_first.then_some(ShutdownPhase::ClosedUnsaved);
            assert_eq!(view.phase, over.unwrap_or(ShutdownPhase::Running));
        }
        // These say nothing about later calls.
        let s = saves();
        for harmless in [StoreError::Refused("test"), StoreError::Closed] {
            s.read_ended::<()>(&Err(harmless));
        }
        s.read_ended::<()>(&Ok(()));
        assert!(!s.view().saving_stopped);
    }

    /// While the store closes, a late revocation is saved like any other, and the end waits for
    /// its result. Once the store has closed, a late lock is reported as not saved, and the phase
    /// says so.
    #[test]
    fn closed_never_hides_a_late_lock_or_revocation() {
        for saved in [false, true] {
            let s = saves();
            closing(&s);
            let save = revoke(&s, "d").1.expect("not accepted while closing");
            assert!(!s.view().store_closed);
            s.store_closed(Ok(()));
            let view = s.view();
            assert_eq!(
                view.phase,
                ShutdownPhase::Closing,
                "its result is not known yet"
            );
            // The view says that the store has closed, and that only the result is awaited.
            assert!(view.store_closed);
            assert_eq!(view.exit_blockers, [ExitBlocker::OperationsRunning]);
            let (result, phase) = if saved {
                (Ok(RevokeResult::Revoked), ShutdownPhase::Closed)
            } else {
                (Err(StoreError::Closed), ShutdownPhase::ClosedUnsaved)
            };
            save.finish(result);
            let view = s.view();
            assert_eq!((view.phase, view.unsaved.is_empty()), (phase, saved));
        }

        let s = saves();
        closing(&s);
        s.store_closed(Ok(()));
        assert_eq!(s.view().phase, ShutdownPhase::Closed);
        let (_, _, outcome, save) = s.apply_lock();
        assert!(save.is_none() && s.lock_view().locked);
        let saved = outcome.borrow().clone().unwrap();
        assert_eq!(saved.on_disk, OnDisk::No);
        assert_eq!(saved.error, Some(StoreError::Closed));
        let view = s.view();
        assert_eq!(view.phase, ShutdownPhase::ClosedUnsaved);
        let unsaved = [(SaveItem::EmergencyLock, SaveState::NotSaved)];
        assert_eq!(view.unsaved, unsaved);
    }

    /// A shutdown task that stopped leaves the phase where it was, never ends anything, never
    /// claims that the store is being waited for, and still allows exactly the forced shutdowns
    /// that were allowed before. It changes no revision.
    #[test]
    fn a_failed_shutdown_task_is_shown_and_ends_nothing() {
        for (closing_first, unsaved) in [(false, true), (true, false), (true, true)] {
            let s = saves();
            let _save = unsaved.then(|| s.apply_lock().3.unwrap());
            if closing_first {
                s.begin_drain();
                s.lock().phase = Phase::Closing(Held::default(), Instant::now());
            } else {
                s.begin_drain();
            }
            let before = s.view();
            s.shutdown_task_failed();
            let view = s.view();
            assert!(view.shutdown_failed);
            assert_eq!(view.phase, before.phase);
            assert!(!view.phase.is_over());
            assert_eq!(view.unsaved_revision, before.unsaved_revision);
            assert!(view.exit_blockers.contains(&ExitBlocker::ShutdownFailed));
            assert!(!view.exit_blockers.contains(&ExitBlocker::StoreClosing));
            let forced = s.force(view.unsaved_revision);
            if unsaved {
                assert_eq!(forced, Ok(()));
                assert_eq!(s.view().phase, ShutdownPhase::Forced);
            } else {
                assert_eq!(forced, Err(ForceError::NothingUnsaved));
            }
        }
    }

    /// The store may still be open after a forced shutdown. So what comes later is not answered
    /// with `Closed`, but it still takes effect and is reported as not saved.
    #[test]
    fn after_a_forced_shutdown_changes_apply_but_are_not_saved() {
        let s = saves();
        closing(&s);
        let _late = revoke(&s, "other").1.unwrap();
        assert_eq!(s.force(s.view().unsaved_revision), Ok(()));
        let exiting = StoreError::NotSaved(StoreCause::temporary(EXITING));
        let (_, _, outcome, save) = s.apply_lock();
        assert!(save.is_none() && s.lock_view().locked);
        let saved = outcome.borrow().clone().unwrap();
        assert_eq!(saved.on_disk, OnDisk::No);
        assert_eq!(saved.error, Some(exiting.clone()));
        let (outcome, save) = revoke(&s, "d");
        assert!(save.is_none());
        let revoked = outcome.borrow().clone().unwrap();
        assert_eq!(revoked.on_disk, OnDisk::No);
        assert_eq!(revoked.result, Err(exiting));
        let view = s.view();
        assert_eq!(view.phase, ShutdownPhase::Forced);
        assert_eq!(view.unsaved.len(), 3);
        // The end of the worker changes nothing any more.
        s.store_closed(Ok(()));
        assert_eq!(s.view().phase, ShutdownPhase::Forced);
    }

    /// The revision stays in range and never wraps. At its largest value it cannot tell two
    /// states apart, so it forces nothing.
    #[test]
    fn the_largest_revision_never_wraps_and_never_forces() {
        // A lock with a new save changes it twice: the lock itself, and the number of operations.
        let start = StartValues::fixed(5, MAX_WIRE - 3);
        let s = saves_from(start);
        assert_eq!(s.view().unsaved_revision, MAX_WIRE - 3);
        s.begin_drain();
        let _held = s.apply_lock();
        assert_eq!(s.view().unsaved_revision, MAX_WIRE - 1);
        for _ in 0..3 {
            let _joined = s.apply_lock();
            assert_eq!(s.view().unsaved_revision, MAX_WIRE);
        }
        assert_eq!(s.force(MAX_WIRE), Err(ForceError::Changed));

        let s = saves_from(start);
        s.begin_drain();
        let _held = s.apply_lock();
        assert_eq!(s.force(MAX_WIRE - 1), Ok(()));
    }

    /// Both processes make the same changes. Only their random starts tell their revisions
    /// apart.
    #[test]
    fn a_revision_from_another_process_never_forces() {
        let unsaved = || {
            let s = saves();
            drop(s.apply_lock());
            s.begin_drain();
            s
        };
        let (here, other) = (unsaved(), unsaved());
        let current = here.view().unsaved_revision;
        let stale = other.view().unsaved_revision;
        assert_eq!(here.force(stale), Err(ForceError::Changed));
        assert_eq!(here.force(current), Ok(()));
    }

    /// Missing audit entries of rejections are counted by what is known about them, up to the
    /// largest value. They have room of their own and do not hold up a shutdown.
    #[test]
    fn missing_rejection_entries_are_counted() {
        let s = saves();
        let count = |missing, uncertain| MissedRejections { missing, uncertain };
        let entry = || s.record_rejection().unwrap();
        entry().finish(&Ok(()));
        entry().finish(&Err(StoreError::AnchorBehind("test".into())));
        assert_eq!(s.missed_rejections(), count(0, 0));
        entry().finish(&Err(not_saved()));
        entry().finish(&Err(StoreError::Closed));
        entry().finish(&Err(StoreError::Unknown("test".into())));
        drop(entry());
        assert_eq!(s.missed_rejections(), count(2, 2));

        let mut held: Vec<_> = (0..MAX_RECORDS).map(|_| entry()).collect();
        assert!(s.record_rejection().is_none());
        assert_eq!(s.missed_rejections(), count(3, 2));
        for work in [Work::Normal, Work::Unlock, Work::Safety, Work::Read] {
            assert!(s.admit(work).is_ok(), "{work:?}");
        }
        s.lock().missed = count(u64::MAX, u64::MAX);
        held.pop().unwrap().finish(&Err(not_saved()));
        drop(held.pop());
        assert_eq!(s.missed_rejections(), count(u64::MAX, u64::MAX));

        let s = saves();
        let _held = s.record_rejection().unwrap();
        closing(&s);
        assert!(s.record_rejection().is_none());
        assert_eq!(s.missed_rejections(), count(1, 0));
    }

    /// Reads have room of their own, use up none of the rest, and are refused from the start of
    /// a shutdown.
    #[test]
    fn reads_are_limited_and_never_block_other_work() {
        let s = saves();
        let reads: Vec<_> = (0..MAX_READS)
            .map(|_| s.admit(Work::Read).unwrap())
            .collect();
        assert_eq!(s.admit(Work::Read).err(), Some(NotAdmitted::Busy));
        let view = s.view();
        assert_eq!(view.running_reads, MAX_READS);
        assert_eq!(view.running_operations, 0);
        for work in [Work::Normal, Work::Update, Work::Unlock, Work::Safety] {
            assert!(s.admit(work).is_ok(), "{work:?}");
        }
        assert!(s.admit(Work::Record).is_ok());
        assert!(s.apply_lock().3.is_some() && revoke(&s, "d").1.is_some());
        drop(reads);
        drop(s.admit(Work::Read).unwrap());
        s.begin_drain();
        let refused = s.admit(Work::Read).err();
        assert_eq!(refused, Some(NotAdmitted::ShuttingDown));
    }

    /// Revoking a device again that is known to be saved writes nothing, keeps its result and
    /// hides no warning, also after closing. A device that was never on disk stays "not found".
    #[test]
    fn a_saved_revocation_is_not_written_again() {
        let s = saves();
        revoke(&s, "d").1.unwrap().finish(Ok(RevokeResult::Revoked));
        let now = OffsetDateTime::now_utc();
        let absent = s.apply_revocation("absent", now, None, Some(record("absent", false)));
        assert!(absent.newly_cut);
        absent.save.unwrap().finish(Ok(RevokeResult::NotFound));
        // A warning about something else.
        let mut lock = s.apply_lock().3.unwrap();
        assert!(lock.start());
        let behind = Err(StoreError::AnchorBehind("test".into()));
        let was = s.writing_emergency();
        let on_disk = s.emergency_written(was, true, &behind);
        lock.finish(on_disk, behind);
        for closed in [false, true] {
            if closed {
                closing(&s);
                s.store_closed(Ok(()));
            }
            for (id, expected) in [
                ("loaded", RevokeResult::AlreadyRevoked),
                ("d", RevokeResult::AlreadyRevoked),
                ("absent", RevokeResult::NotFound),
            ] {
                let (outcome, save) = revoke(&s, id);
                assert!(save.is_none(), "{id} was written again");
                let revoked = outcome.borrow().clone().unwrap();
                assert_eq!(revoked.on_disk, OnDisk::Yes);
                assert_eq!(revoked.result, Ok(expected), "{id}");
            }
            let view = s.view();
            assert_eq!(view.unsaved, []);
            assert_eq!(view.warnings, [SaveItem::EmergencyLock]);
        }
    }

    /// A revocation that is saved with the anchor behind is written again, to retry the anchor.
    /// While that runs, and however it ends, it never looks unsaved.
    #[test]
    fn retrying_the_anchor_never_makes_a_revocation_unsaved() {
        let device = SaveItem::Revocation {
            device_id: "d".into(),
        };
        let behind = || Err(StoreError::AnchorBehind("test".into()));
        let unknown = StoreError::Unknown("test".into());
        for error in [Some(not_saved()), Some(unknown), None] {
            let s = saves();
            revoke(&s, "d").1.unwrap().finish(behind());
            let (outcome, save) = revoke(&s, "d");
            let save = save.expect("the anchor is not retried");
            let saved = || {
                let view = s.view();
                view.unsaved.is_empty() && view.warnings == std::slice::from_ref(&device)
            };
            assert!(saved(), "{error:?}: looks unsaved while it runs");
            match error.clone() {
                Some(e) => save.finish(Err(e)),
                None => drop(save),
            }
            assert!(saved(), "{error:?}: looks unsaved at the end");
            let revoked = outcome.borrow().clone().unwrap();
            assert_eq!(revoked.on_disk, OnDisk::YesAnchorBehind, "{error:?}");
        }
        // Another write clears the warning while the save runs, which is then interrupted.
        let s = saves();
        revoke(&s, "d").1.unwrap().finish(behind());
        let save = revoke(&s, "d").1.unwrap();
        s.begin_write().unwrap().finish(&Ok(()));
        drop(save);
        let view = s.view();
        assert_eq!((view.unsaved, view.warnings), (vec![], vec![]));
        assert!(revoke(&s, "d").1.is_none(), "the evidence was lost");
    }

    /// Nothing can be forced without an unsaved lock or revocation, in any phase, with the
    /// current revision, and whatever else is stuck. That includes a save that ended just before.
    #[test]
    fn force_needs_something_unsaved_in_every_phase() {
        let force = |s: &Arc<Saves>| s.force(s.view().unsaved_revision);
        let nothing = Err(ForceError::NothingUnsaved);
        for late in [false, true] {
            // While running, nothing can be forced, unsaved or not.
            let s = saves();
            assert_eq!(force(&s), Err(ForceError::NotShuttingDown));
            let stuck = s.admit(Work::Normal).unwrap();
            let entry = s.record_rejection().unwrap();
            let write = s.begin_write().unwrap();
            s.begin_drain();
            assert_eq!(s.view().phase, ShutdownPhase::Draining);
            assert_eq!(force(&s), nothing, "draining, with everything stuck");
            if late {
                drop(stuck);
                assert!(matches!(s.next_step(), Step::Close));
                assert_eq!(force(&s), nothing, "closing, with a stuck write");
            }
            // Its save has ended, and nothing else has changed since the owner was asked.
            let save = revoke(&s, "d").1.unwrap();
            let shown = s.view().unsaved_revision;
            save.finish(Ok(RevokeResult::Revoked));
            assert_eq!(s.force(shown), nothing, "late: {late}");
            assert_eq!(force(&s), nothing);
            // Saved with the anchor behind is only a warning.
            let (_, _, _, lock) = s.apply_lock();
            let mut lock = lock.unwrap();
            assert!(lock.start());
            let behind = Err(StoreError::AnchorBehind("test".into()));
            let was = s.writing_emergency();
            let on_disk = s.emergency_written(was, true, &behind);
            lock.finish(on_disk, behind);
            assert_eq!(s.view().warnings, [SaveItem::EmergencyLock]);
            assert_eq!(force(&s), nothing);
            // Something is unsaved again, so it works, although the same things are stuck.
            let again = s.apply_lock().3.unwrap();
            let shown = s.view();
            assert_eq!(shown.unsaved[0].1, SaveState::Pending);
            assert_eq!(s.force(shown.unsaved_revision), Ok(()), "late: {late}");
            assert_eq!(force(&s), Err(ForceError::Finished));
            assert_eq!(s.view().phase, ShutdownPhase::Forced);
            drop((again, entry, write));
        }

        // Nothing is running, but something is unsaved even after the retry.
        let s = saves();
        revoke(&s, "d").1.unwrap().finish(Err(not_saved()));
        s.begin_drain();
        let Step::Retry { permit, .. } = s.next_step() else {
            panic!("no retry");
        };
        drop(permit);
        assert_eq!(s.view().phase, ShutdownPhase::BlockedUnsaved);
        assert_eq!(force(&s), Ok(()));

        for worker in [Ok(()), Err(StoreCause::permanent("died"))] {
            let s = saves();
            closing(&s);
            s.store_closed(worker);
            assert_eq!(force(&s), Err(ForceError::Finished));
            // A change that comes too late does not make it possible either.
            drop(s.apply_lock());
            assert_eq!(s.view().unsaved.len(), 1);
            assert_eq!(force(&s), Err(ForceError::Finished));
        }
    }

    /// The decision to force, and the refusal of everything after it, are one step. In a race, a
    /// new lock either makes the confirmation invalid and gets its save, or comes later and gets
    /// none. The same goes for the save that ends the only reason to force.
    #[test]
    fn force_races_with_locks_and_the_last_save() {
        let mut won = [0; 4];
        for round in 0..800 {
            let s = saves();
            let save = revoke(&s, "d").1.unwrap();
            s.begin_drain();
            let shown = s.view().unsaved_revision;
            let barrier = std::sync::Barrier::new(2);
            let locks = round % 4 < 2;
            // The spawned thread usually gets a head start, so both take turns there.
            let change = || {
                barrier.wait();
                if locks {
                    return s.apply_lock().3;
                }
                save.finish(Ok(RevokeResult::Revoked));
                None
            };
            let force = || {
                barrier.wait();
                s.force(shown)
            };
            let (lock_save, forced) = std::thread::scope(|scope| {
                if round % 2 == 0 {
                    let change = scope.spawn(change);
                    let forced = force();
                    (change.join().unwrap(), forced)
                } else {
                    let forced = scope.spawn(force);
                    let lock_save = change();
                    (lock_save, forced.join().unwrap())
                }
            });
            won[usize::from(locks) * 2 + usize::from(forced.is_ok())] += 1;
            match &forced {
                Ok(()) => assert!(lock_save.is_none(), "a lock was accepted anyway"),
                Err(ForceError::Changed) => assert!(locks && lock_save.is_some()),
                Err(e) => assert!(!locks && *e == ForceError::NothingUnsaved, "{e:?}"),
            }
        }
        assert!(!won.contains(&0), "one side always won: {won:?}");
    }

    /// F2: nothing that can be printed about this error reveals the current revision. A client
    /// that knew it could retry without showing the owner what has changed.
    #[test]
    fn f2_a_refused_force_never_reveals_the_current_revision() {
        let s = saves_from(StartValues::fixed(5, 7_700_000_000));
        s.begin_drain();
        let _held = s.apply_lock();
        let current = s.view().unsaved_revision;
        let error = s.force(current - 1).unwrap_err();
        for text in [
            error.to_string(),
            format!("{error:?}"),
            format!("{error:#?}"),
        ] {
            assert!(!text.contains("77"), "{text}");
            assert!(!text.contains(&current.to_string()), "{text}");
        }
        assert_eq!(error, ForceError::Changed);
        assert_eq!(size_of::<ForceError>(), 1, "it carries something");
        // It is still the same shutdown, and nothing was retried.
        assert_eq!(s.view().unsaved_revision, current);
        assert_eq!(s.force(current), Ok(()));
    }

    /// A permanent error in any variant stops later writes in the step that records it. Nothing
    /// clears that, the store stays unsettled, and a shutdown retries nothing. A temporary error
    /// does none of this.
    #[test]
    fn a_permanent_error_in_any_variant_stops_all_writes() {
        type Variant = fn(StoreCause) -> StoreError;
        let variants: [Variant; 3] = [
            StoreError::NotSaved,
            StoreError::AnchorBehind,
            StoreError::Unknown,
        ];
        for variant in variants {
            for permanent in [true, false] {
                let cause = if permanent {
                    StoreCause::permanent("test")
                } else {
                    StoreCause::temporary("test")
                };
                let error = variant(cause.clone());
                let s = saves();
                let earlier = s.begin_write().unwrap();
                let save = revoke(&s, "d").1.unwrap();
                let revision = s.view().unsaved_revision;
                s.begin_write().unwrap().finish::<()>(&Err(error.clone()));
                assert_eq!(s.view().saving_stopped, permanent, "{error:?}");
                assert_eq!(s.view().unsaved_revision != revision, permanent);
                // A write that began before it may still succeed.
                earlier.finish(&Ok(()));
                let refused = s.begin_write().err();
                let expected = permanent.then_some(StoreError::NotSaved(cause));
                assert_eq!(refused, expected, "{error:?}");
                save.finish(Err(StoreError::NotSaved("test".into())));
                assert_eq!(
                    s.lock().unsettled_at.is_some(),
                    permanent || refused.is_none()
                );
                s.begin_drain();
                let retried = matches!(s.next_step(), Step::Retry { .. });
                assert_eq!(retried, !permanent, "{error:?}");
                if permanent {
                    let view = s.view();
                    assert_eq!(view.phase, ShutdownPhase::BlockedUnsaved);
                    let blockers = [ExitBlocker::Unsaved, ExitBlocker::SavingStopped];
                    assert_eq!(view.exit_blockers, blockers);
                    assert_eq!(s.force(view.unsaved_revision), Ok(()));
                }
            }
        }
        // These say nothing about later writes.
        let s = saves();
        for error in [StoreError::Refused("test"), StoreError::Closed] {
            s.begin_write().unwrap().finish::<()>(&Err(error));
        }
        assert!(!s.view().saving_stopped);
    }

    /// F6: both orders of every race with a forced shutdown, one after the other on one thread,
    /// so each rule has a test that does not need luck.
    #[test]
    fn f6_every_order_around_a_forced_shutdown() {
        let unsaved = || {
            let s = saves();
            let save = revoke(&s, "d").1.unwrap();
            s.begin_drain();
            let shown = s.view().unsaved_revision;
            (s, save, shown)
        };
        let exiting = || StoreError::NotSaved(StoreCause::temporary(EXITING));

        // A lock first: it gets its save, and the confirmation is invalid.
        let (s, _save, shown) = unsaved();
        let lock = s.apply_lock().3;
        assert_eq!(s.force(shown), Err(ForceError::Changed));
        assert!(lock.is_some() && s.view().phase == ShutdownPhase::Draining);
        // Forced first: the lock applies, gets no save, and is reported as not saved.
        let (s, _save, shown) = unsaved();
        assert_eq!(s.force(shown), Ok(()));
        let (_, _, outcome, lock) = s.apply_lock();
        assert!(lock.is_none() && s.lock_view().locked);
        let saved = outcome.borrow().clone().unwrap();
        assert_eq!((saved.on_disk, saved.error), (OnDisk::No, Some(exiting())));

        // The same with a revocation of another device.
        let (s, _save, shown) = unsaved();
        let other = revoke(&s, "other").1;
        assert_eq!(s.force(shown), Err(ForceError::Changed));
        assert!(other.is_some());
        let (s, _save, shown) = unsaved();
        assert_eq!(s.force(shown), Ok(()));
        let (outcome, other) = revoke(&s, "other");
        assert!(other.is_none());
        assert_eq!(outcome.borrow().as_ref().unwrap().result, Err(exiting()));

        // The last save ends first: there is nothing left to force.
        let (s, save, shown) = unsaved();
        save.finish(Ok(RevokeResult::Revoked));
        assert_eq!(s.force(shown), Err(ForceError::NothingUnsaved));
        assert!(matches!(s.next_step(), Step::Close));
        // Forced first: its real result is still recorded, but it stays forced.
        let (s, save, shown) = unsaved();
        assert_eq!(s.force(shown), Ok(()));
        save.finish(Ok(RevokeResult::Revoked));
        let view = s.view();
        assert_eq!((view.phase, view.unsaved), (ShutdownPhase::Forced, vec![]));
        assert_eq!(view.exit_blockers, []);

        // The number of operations changes between the question and the answer.
        let (s, _save, _) = unsaved();
        let running = s.permit(&mut s.lock(), Work::Safety, OperationKind::LockSave);
        let shown = s.view().unsaved_revision;
        drop(running);
        assert_eq!(s.force(shown), Err(ForceError::Changed));
        let again = s.view().unsaved_revision;
        assert_eq!(s.force(again), Ok(()));
    }

    /// F6: both orders of the switch to `Closing` and a lock. Before it, the lock holds it up.
    /// After it, the lock still gets its save, and is late.
    #[test]
    fn f6_a_lock_on_either_side_of_the_switch_to_closing() {
        let s = saves();
        s.begin_drain();
        let save = s.apply_lock().3;
        assert!(save.is_some() && matches!(s.next_step(), Step::Wait));
        let blockers = [ExitBlocker::OperationsRunning, ExitBlocker::Unsaved];
        assert_eq!(s.view().exit_blockers, blockers, "not closing yet");
        let s = saves();
        closing(&s);
        let save = s.apply_lock().3;
        assert!(save.is_some());
        let blockers = [
            ExitBlocker::OperationsRunning,
            ExitBlocker::Unsaved,
            ExitBlocker::StoreClosing,
        ];
        assert_eq!(s.view().exit_blockers, blockers);
    }

    /// Each reason why the process cannot exit is shown by itself, and as exactly that reason.
    /// While the store closes, there is always one.
    #[test]
    fn exit_blockers_are_separate_and_never_missing_while_closing() {
        use ExitBlocker::*;
        #[track_caller]
        fn check(s: &Arc<Saves>, expected: &[ExitBlocker]) {
            let view = s.view();
            assert_eq!(view.phase, ShutdownPhase::Closing);
            assert_eq!(view.exit_blockers, expected);
        }
        let s = saves();
        assert_eq!(s.view().exit_blockers, [], "running");

        let s = saves();
        closing(&s);
        let operation = s.admit(Work::Safety).unwrap();
        check(&s, &[OperationsRunning, StoreClosing]);
        drop(operation);
        let write = s.begin_write().unwrap();
        check(&s, &[StoreClosing, WritesRunning]);
        drop(write);
        check(&s, &[StoreClosing, StoreUnsettled]);
        s.begin_write().unwrap().finish(&Ok(()));
        check(&s, &[StoreClosing]);
        s.store_closed(Ok(()));
        assert_eq!(s.view().exit_blockers, [], "once it is over");

        let s = saves();
        let entry = s.record_rejection().unwrap();
        closing(&s);
        check(&s, &[StoreClosing, AuditEntriesRunning]);
        entry.finish(&Ok(()));
        s.lock().revocations.insert(
            "x".into(),
            Revocation {
                at: OffsetDateTime::now_utc(),
                on_disk: OnDisk::No,
                behind_at: 0,
                saving: None,
                retried: true,
            },
        );
        check(&s, &[Unsaved, StoreClosing]);

        // A late save that the closed store will answer.
        let s = saves();
        closing(&s);
        let save = revoke(&s, "d").1.unwrap();
        s.store_closed(Ok(()));
        check(&s, &[OperationsRunning]);
        save.finish(Err(StoreError::Closed));
        assert_eq!(s.view().exit_blockers, [], "once it is over");
    }

    /// F3: every kind of operation is named and counted, and its oldest start is shown. Only an
    /// operation that starts or ends changes any of this, and each of them is a new revision.
    #[test]
    fn f3_operations_are_shown_by_kind_with_the_oldest_start() {
        let s = saves();
        let first = s.admit(Work::Normal).unwrap();
        let start = s.view().operations[0].oldest;
        let held = [
            s.admit(Work::Normal).unwrap(),
            s.admit(Work::Update).unwrap(),
            s.admit(Work::Unlock).unwrap(),
        ];
        let read = s.admit(Work::Read).unwrap();
        let hidden = s.admit(Work::Withdrawal).unwrap();
        let saves_held = (s.apply_lock().3, revoke(&s, "d").1);
        let entry = s.record_rejection();
        let view = s.view();
        let kinds: Vec<_> = view.operations.iter().map(|o| (o.kind, o.count)).collect();
        use OperationKind::*;
        let expected = [
            (Approval, 2),
            (UpdateRecord, 1),
            (Unlock, 1),
            (LockSave, 1),
            (RevocationSave, 1),
            (RejectionRecord, 1),
        ];
        assert_eq!(kinds, expected);
        assert_eq!(view.running_operations, 7);
        assert_eq!((view.operations[0].oldest, view.running_reads), (start, 1));
        assert!(view.oldest_read.is_some_and(|at| at >= start));
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_eq!(s.view(), view, "time alone changed it");
        drop(first);
        let after = s.view();
        assert_ne!(after.unsaved_revision, view.unsaved_revision);
        assert!(after.operations[0].oldest >= start);
        drop((held, read, hidden, saves_held, entry));
        let view = s.view();
        assert_eq!((view.operations, view.oldest_read), (vec![], None));

        // The automatic retry.
        let s = saves();
        revoke(&s, "d").1.unwrap().finish(Err(not_saved()));
        s.begin_drain();
        let retry = s.next_step();
        assert!(matches!(retry, Step::Retry { .. }));
        assert_eq!(s.view().operations[0].kind, ShutdownRetry);
    }

    /// Whenever an unsaved item, its state or the number of operations changes, so does the
    /// revision. That also holds if only a state or only the number changes, and if an earlier
    /// view comes back.
    #[test]
    fn every_change_that_a_warning_shows_changes_the_revision() {
        let s = saves();
        let mut seen = std::collections::BTreeMap::new();
        let mut last = None;
        let kinds = std::cell::Cell::new([0; 2]);
        let mut check = |what: &str| {
            let v = s.view();
            let shown = (v.unsaved, v.running_operations);
            let same = last.as_ref() == Some(&shown);
            if let Some(before) = seen.insert(v.unsaved_revision, shown.clone()) {
                assert_eq!(before, shown, "{what}: not a new revision");
            }
            let newest = seen.keys().next_back();
            assert_eq!(newest, Some(&v.unsaved_revision), "{what}: went back");
            if let Some((unsaved, running)) = &last {
                let [state, number] = kinds.get();
                kinds.set([
                    state + usize::from(*unsaved != shown.0 && *running == shown.1),
                    number + usize::from(*unsaved == shown.0 && *running != shown.1),
                ]);
            }
            last = Some(shown);
            same
        };
        check("start");
        let normal = s.admit(Work::Normal).unwrap();
        check("an operation starts");
        let unlock = s.admit(Work::Unlock).unwrap();
        check("an unlock starts");
        drop(unlock);
        check("an unlock ends");
        let entry = s.record_rejection().unwrap();
        check("an audit entry starts");
        for result in [
            Err(not_saved()),
            Err(StoreError::Unknown("test".into())),
            Err(not_saved()),
        ] {
            let save = revoke(&s, "d").1.unwrap();
            check("a revocation is pending");
            save.finish(result);
            check("a revocation is not saved, or unknown");
        }
        s.begin_drain();
        check("draining");
        // The state of the lock changes although its save does not end.
        let mut lock = s.apply_lock().3.unwrap();
        check("a lock is pending");
        let again = s.view().unsaved_revision;
        let _joined = s.apply_lock();
        assert_ne!(s.view().unsaved_revision, again, "a lock that joins a save");
        assert!(lock.start());
        let was = s.writing_emergency();
        check("a lock is being written");
        let on_disk = s.emergency_written(was, true, &Ok(()));
        lock.finish(on_disk, Ok(()));
        check("a lock is saved");
        // Like an unlock, which makes a saved lock unknown without any pending save.
        let was = s.writing_emergency();
        check("an unlock is being written");
        s.emergency_written(was, false, &Ok(()));
        check("the lock is off the disk");
        entry.finish(&Ok(()));
        check("an audit entry ends");
        drop(normal);
        check("an operation ends");
        drop(s.apply_lock());
        check("a lock save is interrupted");
        revoke(&s, "d").1.unwrap().finish(Ok(RevokeResult::Revoked));
        check("a revocation is saved");
        // [only what is unsaved or its state changed, only the number changed]
        let kinds = kinds.get();
        assert!(kinds[0] >= 4 && kinds[1] >= 4, "too few: {kinds:?}");

        // None of this is shown, so a confirmation stays valid.
        let revision = s.view().unsaved_revision;
        drop(s.admit(Work::Withdrawal).unwrap());
        s.begin_drain();
        assert!(s.admit(Work::Read).is_err());
        assert!(check("nothing"));
        assert_eq!(s.force(revision), Ok(()));
    }

    /// A forced shutdown needs a shutdown in progress and the revision that was shown.
    #[test]
    fn force_is_tied_to_the_current_revision() {
        let s = saves();
        let held = s.apply_lock().3.unwrap();
        let seen = s.view().unsaved_revision;
        assert_eq!(s.force(seen), Err(ForceError::NotShuttingDown));
        s.begin_drain();
        assert_eq!(s.force(seen - 1), Err(ForceError::Changed));
        let _joined = s.apply_lock();
        let current = s.view().unsaved_revision;
        assert_ne!(current, seen, "a new lock must change the revision");
        assert_eq!(s.force(seen), Err(ForceError::Changed));
        s.force(current).unwrap();
        let view = s.view();
        assert_eq!(view.phase, ShutdownPhase::Forced);
        assert_eq!(
            view.unsaved,
            [(SaveItem::EmergencyLock, SaveState::Pending)]
        );
        assert_eq!(s.force(current), Err(ForceError::Finished));
        assert!(s.admit(Work::Safety).is_err());
        assert!(matches!(s.next_step(), Step::Wait), "still running");
        drop(held);
        assert!(matches!(s.next_step(), Step::Close));
    }

    fn revoke(s: &Arc<Saves>, id: &str) -> (Outcome<Revoked>, Option<RevocationSave>) {
        let applied = s.apply_revocation(id, OffsetDateTime::now_utc(), None, None);
        (applied.outcome, applied.save)
    }

    /// F1: only evidence counts as saved, even if the registry says that the device was already
    /// revoked. Evidence is a device loaded as revoked or a confirmed save, also after closing.
    #[test]
    fn revocation_counts_as_saved_only_with_evidence() {
        let s = saves();
        let failed = |id| {
            let (outcome, save) = revoke(&s, id);
            save.unwrap().finish(Err(not_saved()));
            outcome.borrow().as_ref().unwrap().on_disk
        };
        assert_eq!(failed("unlisted"), OnDisk::No);
        assert!(revoke(&s, "loaded").1.is_none());
        assert_eq!(s.view().unsaved.len(), 1);
        revoke(&s, "unlisted")
            .1
            .unwrap()
            .finish(Ok(RevokeResult::AlreadyRevoked));
        assert_eq!(s.view().unsaved, []);

        closing(&s);
        s.store_closed(Ok(()));
        for (id, on_disk) in [
            ("loaded", OnDisk::Yes),
            ("unlisted", OnDisk::Yes),
            ("late", OnDisk::No),
            // The duplicate must not turn into a saved one.
            ("late", OnDisk::No),
        ] {
            let (outcome, save) = revoke(&s, id);
            assert!(save.is_none());
            assert_eq!(outcome.borrow().as_ref().unwrap().on_disk, on_disk, "{id}");
        }
        assert_eq!(s.view().unsaved.len(), 1);
    }

    /// Anyone who sees the device as revoked also sees it listed: both happen in one step. (The
    /// only writer of the registry is inside the mutex.) Any request that comes later joins the
    /// save.
    #[test]
    fn revocation_is_listed_in_the_step_that_revokes() {
        use bridge_security::registry::DeviceRegistry;
        for _ in 0..200 {
            let start = StartValues::fixed(1, 1);
            let (s, registry, _) = Saves::new(vec![record("d", false)], false, start);
            let seen = s.view().unsaved_revision;
            let barrier = std::sync::Barrier::new(2);
            let applied = std::thread::scope(|scope| {
                let watcher = scope.spawn(|| {
                    barrier.wait();
                    while registry.get("d").unwrap().revoked_at.is_none() {
                        std::hint::spin_loop();
                    }
                    s.view().unsaved.len()
                });
                barrier.wait();
                let now = OffsetDateTime::now_utc();
                let applied = s.apply_revocation("d", now, None, None);
                assert_eq!(watcher.join().unwrap(), 1, "revoked, but not listed");
                applied
            });
            assert!(applied.newly_cut && applied.save.is_some());
            let view = s.view();
            assert_eq!((view.unsaved.len(), view.running_operations), (1, 1));
            assert_ne!(view.unsaved_revision, seen);
            let (joined, second) = revoke(&s, "d");
            assert!(second.is_none() && joined.borrow().is_none());
        }
    }

    /// Only a store call that began after a warning was known clears it.
    #[test]
    fn protection_warnings_clear_only_with_later_evidence() {
        let s = saves();
        let behind = || StoreError::AnchorBehind("test".into());
        let before = s.begin_write().unwrap();
        revoke(&s, "d").1.unwrap().finish(Err(behind()));
        let mut lock = s.apply_lock().3.unwrap();
        assert!(lock.start());
        let between = s.begin_write().unwrap();
        let was = s.writing_emergency();
        let on_disk = s.emergency_written(was, true, &Err(behind()));
        lock.finish(on_disk, Err(behind()));
        let device = SaveItem::Revocation {
            device_id: "d".into(),
        };
        let both = [SaveItem::EmergencyLock, device];
        assert_eq!(s.view().warnings, both);

        // Its result came late, but it may have run before either write.
        before.finish(&Ok(()));
        assert_eq!(s.view().warnings, both);
        between.finish(&Ok(()));
        assert_eq!(s.view().warnings, [SaveItem::EmergencyLock]);
        s.begin_write().unwrap().finish(&Ok(()));
        assert_eq!(s.view().warnings, []);
        assert_eq!(s.lock_view().save, Some(SaveState::Saved));

        // The cleared revocation also counts as saved from now on.
        let (outcome, save) = revoke(&s, "d");
        assert!(save.is_none());
        assert_eq!(outcome.borrow().as_ref().unwrap().on_disk, OnDisk::Yes);
    }

    /// A lock save that is dropped in the middle of its write leaves the lock unknown on disk,
    /// and does not stop the next save.
    #[test]
    fn lock_save_dropped_during_its_write_is_unknown() {
        let s = saves();
        let mut save = s.apply_lock().3.unwrap();
        assert!(save.start());
        s.writing_emergency();
        assert_eq!(s.lock_view().save, Some(SaveState::Pending));
        drop(save);
        assert_eq!(s.lock_view().save, Some(SaveState::Unknown));
        assert_eq!(s.view().running_operations, 0);
        s.begin_drain();
        assert!(matches!(s.next_step(), Step::Retry { lock: true, .. }));
        assert!(s.retry_lock().unwrap().start());
    }

    /// F4: normal work and unlocks have separate limits. Neither ever stops safety work, not
    /// even the withdrawal of an operation that counts towards the limit.
    #[test]
    fn limits_apply_to_normal_work_and_unlocks_only() {
        let s = saves();
        let mut save = s.apply_lock().3.unwrap();
        assert!(save.start());
        let was = s.writing_emergency();
        let on_disk = s.emergency_written(was, true, &Ok(()));
        save.finish(on_disk, Ok(()));
        let epoch = s.lock_view().epoch;

        let mut normal: Vec<_> = (0..MAX_NORMAL)
            .map(|_| s.admit(Work::Normal).unwrap())
            .collect();
        let busy = Some(NotAdmitted::Busy);
        assert_eq!(s.admit(Work::Normal).err(), busy);
        assert_eq!(s.admit(Work::Update).err(), busy, "it shares the limit");
        let unlock = s.admit_unlock(epoch).unwrap();
        assert_eq!(s.admit_unlock(epoch).err(), Some(UnlockRefusal::InProgress));
        let older = LockEpoch::from_wire(epoch.to_wire() - 1).unwrap();
        assert_eq!(
            s.admit_unlock(older).err(),
            Some(UnlockRefusal::EpochMismatch)
        );

        assert!(s.admit(Work::Safety).is_ok());
        assert!(revoke(&s, "owner").1.is_some());
        let now = OffsetDateTime::now_utc();
        let withdrawn = s.apply_revocation("withdrawn", now, normal.last(), None);
        assert!(withdrawn.save.is_some());
        assert!(s.apply_lock().3.is_some());

        normal.pop();
        assert!(s.admit(Work::Normal).is_ok());
        drop(unlock);
        assert!(s.admit(Work::Unlock).is_ok());
    }
}

#[cfg(test)]
#[path = "saves_gate_tests.rs"]
mod gate_tests;
