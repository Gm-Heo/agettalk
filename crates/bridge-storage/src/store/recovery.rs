//! What `agettalk-bridge recover` may do with a data directory (appendix 7-나 of
//! docs/design/storage-rollback-and-acl.md, which overrides appendix 7 and 7-가).
//!
//! **It never accepts a store that a start refuses.** It only diagnoses, and then shows what the
//! owner can do: put the newest copy back, start over (`FORGET`), or install the newest Bridge.
//! There is no recovery commit and no way to revoke every device here.
//!
//! [`Recovery::inspect`] runs exactly the checks and the decision of a start ([`Store::inspect`]),
//! but never creates a store, and writes nothing apart from what every start may write before it
//! decides: missing folders, the lock file, the record flush, and SQLite rolling back an
//! interrupted transaction. [`offer`] turns that decision into the [`Offer`] with **no
//! wildcard**: a new decision or reason does not compile until its row is decided.
//!
//! The only change it can make is [`Recovery::forget`]: with the owner's exact `FORGET` code, and
//! only for [`Decision::StoreRemoved`], delete the two values of this directory's record
//! ([`RecordStore::delete`]). That offer exists only while the directory holds nothing but the
//! lock file, so the store must have been moved away first: a store that is still there is never
//! left without its record.

use std::path::PathBuf;

use super::{Checked, Inspection, OpenError, Purpose, SCHEMA, Step, Store, StoreOptions, refused};
use crate::record::{
    Decision, DeleteError, ForgetRequest, RecordStore, RefuseReason, ReviewAction, ReviewReason,
    Slot, State, review_action,
};

/// What `recover` may offer for one decision. Appendix 7-나 (D1): a store that shows any sign of
/// an older copy, a fork or a restore is never accepted, and nothing else is either.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Offer {
    /// A review. Only the newest copy at this path helps, or starting over: move the whole data
    /// directory away, then `FORGET` the record that is left.
    NewestCopyOnly(ReviewReason),
    /// A review that no copy can pass. Only starting over helps: move the whole data directory
    /// away, then `FORGET`.
    ForgetOnly(ReviewReason),
    /// The directory is empty, but its record is left. Put the newest copy back, or confirm
    /// `FORGET` to start over.
    NewestCopyOrForget(ForgetRequest),
    /// Nothing to recover. A normal start does what is needed.
    NothingToDo(NothingToDo),
    /// Never continue. The same error as a start, and the same advice.
    Refuse(RefuseReason),
}

/// Why there is nothing to recover. A normal start does what is needed, and `recover` changes
/// nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NothingToDo {
    /// An empty directory without a record. **No store was created.** A normal start creates a new
    /// identity.
    FirstRun,
    /// Generation 1 without a readable record. No device can be registered yet, and a normal start
    /// creates the record.
    CreateRecord,
    /// The store matches its record.
    Matches,
    /// The store is exactly one linked commit ahead of its record, as an interrupted commit leaves
    /// it. A normal start records that commit.
    RecordBehind,
}

/// The table of appendix 7-가 and 7-나 for whole decisions. No wildcard anywhere.
#[deny(
    clippy::wildcard_enum_match_arm,
    clippy::match_wildcard_for_single_variants
)]
pub(crate) fn offer(decision: Decision) -> Offer {
    match decision {
        Decision::FirstRun => Offer::NothingToDo(NothingToDo::FirstRun),
        Decision::CreateRecord(_) => Offer::NothingToDo(NothingToDo::CreateRecord),
        Decision::Serve => Offer::NothingToDo(NothingToDo::Matches),
        Decision::UpdateRecord(_) => Offer::NothingToDo(NothingToDo::RecordBehind),
        Decision::Review(reason) => match review_action(reason) {
            ReviewAction::NewestCopyOnly => Offer::NewestCopyOnly(reason),
            ReviewAction::ForgetOnly => Offer::ForgetOnly(reason),
        },
        Decision::StoreRemoved(request) => Offer::NewestCopyOrForget(request),
        Decision::Refuse(reason) => refuse(reason),
    }
}

/// Every reason to refuse, one by one, so that a new one needs a decision. All of them refuse:
/// `recover` never bypasses them and never suggests changing the registry.
#[deny(
    clippy::wildcard_enum_match_arm,
    clippy::match_wildcard_for_single_variants
)]
const fn refuse(reason: RefuseReason) -> Offer {
    match reason {
        // A newer version may have written the record. Install the newest Bridge; never delete it.
        RefuseReason::NewerRecordFormat(_)
        | RefuseReason::UnknownRecord(_)
        | RefuseReason::NewerRecordVersion(_)
        // The store itself is from a newer Bridge: install it; do not restore an older copy.
        | RefuseReason::NewerSchema
        // The marker without a store: restore the whole directory, or move it away to reset.
        | RefuseReason::StoreMissing
        // Only `store.init`: delete only that (docs/RECOVERY.md).
        | RefuseReason::InterruptedFirstRun
        // Unknown entries: nothing here may guess what they are.
        | RefuseReason::UnexpectedContents
        // A damaged or incomplete store, or a database that does not match its anchor:
        // restore one complete copy.
        | RefuseReason::InvalidStore
        | RefuseReason::AnchorMismatch
        // No valid store has generation 0.
        | RefuseReason::ImpossibleStore
        // A program error, or the record changed while it was checked: inspect again.
        | RefuseReason::OutOfDate => Offer::Refuse(reason),
    }
}

/// Whether only a newer Bridge can read what is there. Then the owner must install it.
#[deny(
    clippy::wildcard_enum_match_arm,
    clippy::match_wildcard_for_single_variants
)]
const fn needs_newer_bridge(reason: RefuseReason) -> bool {
    match reason {
        RefuseReason::NewerRecordFormat(_)
        | RefuseReason::UnknownRecord(_)
        | RefuseReason::NewerRecordVersion(_)
        | RefuseReason::NewerSchema => true,
        RefuseReason::StoreMissing
        | RefuseReason::InterruptedFirstRun
        | RefuseReason::UnexpectedContents
        | RefuseReason::InvalidStore
        | RefuseReason::AnchorMismatch
        | RefuseReason::ImpossibleStore
        | RefuseReason::OutOfDate => false,
    }
}

/// What `recover` shows the owner. Plain values only: nothing in here can change anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub data_dir: PathBuf,
    /// The first 8 hex digits of the path id, which `FORGET` names.
    pub path_id: String,
    /// The full name of the registry key that holds this directory's record.
    pub record_key: String,
    /// The two values of the record, `A` and `B`, as they were read.
    pub slots: [SlotView; 2],
    pub store: StoreView,
    pub action: RecoveryAction,
}

/// One value of the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotView {
    Absent,
    /// Damaged, or copied from another path.
    Damaged(&'static str),
    /// A record of the store whose id starts with `store`.
    Active {
        store: String,
        seq: u64,
        generation: u64,
    },
    /// A recovery that an older development build began and never finished.
    Pending {
        store: String,
        seq: u64,
    },
    /// Something this version does not know. It is never changed or deleted.
    Unknown,
}

/// The store in the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreView {
    /// There is no store (an empty directory, or not a store at all).
    None,
    /// Every check passed.
    Checked {
        bridge_id: String,
        generation: u64,
        /// Devices that are not revoked, and all of them.
        active_devices: usize,
        devices: usize,
        emergency_locked: bool,
        /// Whether the anchor is one commit behind, as an interrupted commit leaves it.
        anchor_behind: bool,
    },
    /// A check failed: this is why, as a start says it.
    Invalid(String),
}

/// What the owner can do. Nothing here accepts a store that a start refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryAction {
    NothingToDo(NothingToDo),
    /// A review: put the newest copy back, or start over (move the directory away, then run
    /// `recover` again to forget the record). `reason` says why, in plain words.
    NewestCopyOnly {
        reason: String,
    },
    /// A review that no copy can pass: only starting over helps.
    ForgetOnly {
        reason: String,
    },
    /// The directory is empty, but its record is left: put the newest copy back, or confirm
    /// exactly `code` to forget the record.
    NewestCopyOrForget {
        code: String,
    },
    /// Refused as a start refuses it, with the same text. `newer_bridge`: only installing the
    /// newest Bridge can help.
    Refuse {
        error: String,
        newer_bridge: bool,
    },
}

/// Why `FORGET` did not finish.
#[derive(Debug, thiserror::Error)]
pub enum ForgetError {
    /// Only an empty directory with a record offers `FORGET`. Nothing was deleted.
    #[error("FORGET is not offered for this data directory. Nothing was deleted")]
    NotOffered,
    /// The text was not exactly the code. Nothing was deleted.
    #[error("the confirmation was not exactly the code that was shown. Nothing was deleted")]
    NotConfirmed,
    /// A check before the deletion failed. Nothing was deleted.
    #[error("{0}. Nothing was deleted")]
    Refused(String),
    /// Some, all or none of the record may be deleted. Running `recover` again settles it.
    #[error("{0}")]
    Unknown(String),
}

/// A data directory inspected for `recover`, still locked. Nothing was written.
pub struct Recovery {
    report: RecoveryReport,
    offer: Offer,
    /// Owns the lock. The store's database was closed before this was made.
    record: RecordStore,
}

fn hex8(bytes: &[u8]) -> String {
    bytes.iter().take(4).map(|b| format!("{b:02x}")).collect()
}

fn slot_view(slot: &Slot) -> SlotView {
    match slot {
        Slot::Absent => SlotView::Absent,
        Slot::Damaged(why) => SlotView::Damaged(why),
        Slot::Valid(r) => match r.state {
            State::Active { generation, .. } => SlotView::Active {
                store: hex8(&r.store_id),
                seq: r.seq,
                generation,
            },
            State::ReviewPending => SlotView::Pending {
                store: hex8(&r.store_id),
                seq: r.seq,
            },
        },
        Slot::NewerVersion(_) | Slot::NewerFormat(_) | Slot::Unknown(_) => SlotView::Unknown,
    }
}

fn store_view(store: Option<Result<Checked, OpenError>>) -> (StoreView, Option<OpenError>) {
    match store {
        None => (StoreView::None, None),
        Some(Err(e)) => (StoreView::Invalid(e.to_string()), Some(e)),
        Some(Ok(c)) => {
            let state = &c.current.state;
            let active = state.devices.values().filter(|d| d.revoked_at.is_none());
            let view = StoreView::Checked {
                bridge_id: state.identity.bridge_id.clone(),
                generation: c.current.index.generation,
                active_devices: active.count(),
                devices: state.devices.len(),
                emergency_locked: state.emergency_locked,
                anchor_behind: !c.anchor_current,
            };
            // The database closes here, before anything else happens.
            drop(c);
            (view, None)
        }
    }
}

impl Recovery {
    /// The same checks and the same decision as a start, under the lock, but a first run creates
    /// nothing. An error that says nothing about the store ends this, as it ends a start.
    pub fn inspect(opts: StoreOptions) -> Result<Self, OpenError> {
        Self::inspect_with_schema(opts, SCHEMA)
    }

    pub(crate) fn inspect_with_schema(
        opts: StoreOptions,
        schema: &'static [Step],
    ) -> Result<Self, OpenError> {
        let inspection: Inspection = Store::inspect(&opts, schema, Purpose::Recover)?;
        // `Purpose::Recover` never creates a store.
        if inspection.first_run {
            return Err(OpenError::Create);
        }
        let Inspection {
            decision,
            store,
            record,
            ..
        } = inspection;
        let (store, found) = store_view(store);
        let root = &opts.data_dir;
        let offer = offer(decision);
        let action = match &offer {
            // The same error as a start, built by the same function.
            Offer::Refuse(reason) => RecoveryAction::Refuse {
                error: refused(Decision::Refuse(*reason), root, found).to_string(),
                newer_bridge: needs_newer_bridge(*reason),
            },
            Offer::NothingToDo(what) => RecoveryAction::NothingToDo(*what),
            Offer::NewestCopyOnly(why) => RecoveryAction::NewestCopyOnly {
                reason: why.to_string(),
            },
            Offer::ForgetOnly(why) => RecoveryAction::ForgetOnly {
                reason: why.to_string(),
            },
            Offer::NewestCopyOrForget(request) => RecoveryAction::NewestCopyOrForget {
                code: request.code(),
            },
        };
        let slots = record
            .found_slots()
            .map_or([SlotView::Unknown, SlotView::Unknown], |s| {
                [slot_view(&s.a), slot_view(&s.b)]
            });
        let report = RecoveryReport {
            data_dir: root.clone(),
            path_id: record.path_id()[..8].to_string(),
            record_key: record.key_name(),
            slots,
            store,
            action,
        };
        Ok(Self {
            report,
            offer,
            record,
        })
    }

    pub fn report(&self) -> &RecoveryReport {
        &self.report
    }

    #[cfg(test)]
    pub(crate) fn offer(&self) -> &Offer {
        &self.offer
    }

    /// `FORGET`: only if it was offered, and only with exactly its code (`typed` is one line
    /// without its line ending: no trimming, and the letter case counts). Deletes the two values
    /// of this directory's record and nothing else, after checking everything again
    /// ([`RecordStore::delete`]). Releases the lock in every case. If the outcome is unknown,
    /// running `recover` again settles it.
    pub fn forget(mut self, typed: &str) -> Result<(), ForgetError> {
        let offer = std::mem::replace(&mut self.offer, Offer::Refuse(RefuseReason::OutOfDate));
        let Offer::NewestCopyOrForget(request) = offer else {
            return Err(ForgetError::NotOffered);
        };
        let permit = request.confirm(typed).ok_or(ForgetError::NotConfirmed)?;
        self.record.delete(permit).map_err(|e| match e {
            DeleteError::Refused(_) | DeleteError::Directory(_) | DeleteError::Record(_) => {
                ForgetError::Refused(e.to_string())
            }
            DeleteError::Unknown { .. } => ForgetError::Unknown(e.to_string()),
        })
    }
}

impl std::fmt::Debug for Recovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recovery")
            .field("offer", &self.offer)
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
