//! How a shutdown ended, and its exit code. The console and the admin server use this one
//! decision, so that the code, the text and the reply always agree. Only the texts stay in the
//! program.

use crate::saves::{ShutdownPhase, ShutdownView};

/// Only for a normal shutdown with everything saved and protected.
pub const OK: u8 = 0;
/// The owner forced the shutdown. Says nothing about what was saved.
pub const FORCED: u8 = 3;
// 4 meant that the process gave up on closing its store automatically. That does not exist any
// more. Never use 4 for anything else.
/// The store has closed, but something is unsaved or uncertain.
pub const UNSAVED: u8 = 5;
/// The store has closed and every lock and revocation is saved, but the rollback protection was
/// not updated.
pub const PROTECTION_BEHIND: u8 = 6;
/// The store has closed and no lock or revocation is unsaved or uncertain, but saving stopped
/// after a permanent error, or audit entries are missing or may be missing. Some records of this
/// run may not have been saved. Comes before [`PROTECTION_BEHIND`].
pub const SAVING_FAILED: u8 = 7;

/// How the shutdown ended, for both the exit code and the text, so that these always agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    Forced,
    /// The owner ended a shutdown that could not finish, with nothing unsaved
    /// (`shutdownAbandon`, A30-가). Code 5, like [`Ending::Unsaved`]: whether everything was
    /// saved is not known. Its own text says why.
    Abandoned,
    /// Something is unsaved or uncertain, or it is not over yet but looks like it, or the state
    /// cannot be trusted (`ShutdownView::poisoned`) in a phase that is over.
    Unsaved,
    /// No lock or revocation is unsaved or uncertain, but saving stopped after a permanent error,
    /// or audit entries are missing. Some records of this run may not have been saved.
    SavingFailed,
    /// Every lock and revocation is saved, but the rollback protection was not updated.
    ProtectionBehind,
    Clean,
    /// Not over yet, so this must not look like a success. Also any poisoned state that is not
    /// over.
    NotOver,
}

impl Ending {
    /// 0 only if the store was closed, and everything is saved, protected and certain. `None`
    /// for [`Ending::NotOver`]: a shutdown that has not ended has no code. 4 is never used.
    pub fn exit_code(self) -> Option<u8> {
        match self {
            Ending::Forced => Some(FORCED),
            Ending::Abandoned | Ending::Unsaved => Some(UNSAVED),
            Ending::SavingFailed => Some(SAVING_FAILED),
            Ending::ProtectionBehind => Some(PROTECTION_BEHIND),
            Ending::Clean => Some(OK),
            Ending::NotOver => None,
        }
    }
}

/// In this order: forced, then abandoned (5), then unsaved or uncertain, then failed saving,
/// then the protection.
/// So nothing that could be lost is hidden by a warning, or by a phase that does not fit the
/// rest of the view.
pub fn ending(v: &ShutdownView) -> Ending {
    use ShutdownPhase::*;
    let failed = v.saving_stopped || v.missed_rejections.any();
    match v.phase {
        Forced => Ending::Forced,
        // Never cleaner than 5, and committed only with nothing unsaved. Also with a poisoned
        // state, which may be why it was abandoned.
        Abandoned => Ending::Abandoned,
        // Something panicked under the mutex, maybe in the middle of an update: nothing in the
        // view can be trusted, so an end that looks clean must not claim to be. But a phase that
        // is not over has no code at all, whatever else the view says (A31).
        _ if v.poisoned && v.phase.is_over() => Ending::Unsaved,
        _ if v.poisoned => Ending::NotOver,
        _ if !v.unsaved.is_empty() => Ending::Unsaved,
        Closed | ClosedProtectionBehind | ClosedSavingFailed | ClosedUnsaved
            if v.uncertain || v.shutdown_failed =>
        {
            Ending::Unsaved
        }
        ClosedUnsaved => Ending::Unsaved,
        ClosedSavingFailed => Ending::SavingFailed,
        Closed | ClosedProtectionBehind if failed => Ending::SavingFailed,
        ClosedProtectionBehind => Ending::ProtectionBehind,
        Closed if v.protection_behind || !v.warnings.is_empty() => Ending::ProtectionBehind,
        Closed => Ending::Clean,
        Running | Draining | BlockedUnsaved | Closing => Ending::NotOver,
    }
}

/// Whether the only reason for [`Ending::SavingFailed`] is that audit entries of rejected pairings
/// are missing or may be missing: saving never stopped. Then nothing is unsaved or uncertain, so
/// every lock, revocation and approval in effect is saved (an approval takes effect only once its
/// registration is saved). The owner is not told to check them, nor that the next start may be
/// refused (unless the protection is behind, which says so on its own). Otherwise frequent
/// rejections by someone else would teach the owner to ignore code 7.
pub fn only_audit_entries_missing(v: &ShutdownView) -> bool {
    ending(v) == Ending::SavingFailed && !v.saving_stopped && v.missed_rejections.any()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saves::{ExitBlocker, MissedRejections, SaveItem, SaveState};

    /// A view of nothing at all.
    fn empty_view(phase: ShutdownPhase) -> ShutdownView {
        ShutdownView {
            phase,
            exit_blockers: vec![],
            operations: vec![],
            oldest_read: None,
            saving_stopped: false,
            protection_behind: false,
            uncertain: false,
            missed_rejections: MissedRejections::default(),
            store_closed: false,
            shutdown_failed: false,
            running_operations: 0,
            running_reads: 0,
            unsaved: vec![],
            warnings: vec![],
            unsaved_revision: 1,
            poisoned: false,
            store_closing_since: None,
        }
    }

    /// The shared table of endings (`docs/design/shutdown-endings.json`), against the library's
    /// decision. Only a view that is over has an ending and a code; before the end there is
    /// neither. The console's own copy of this test (in `main.rs`) goes through its
    /// `final_view` and exit code as well.
    #[test]
    fn every_row_of_the_shared_table_matches_the_library_ending() {
        use ShutdownPhase::*;
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/design/shutdown-endings.json"
        );
        let table: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(table["version"], 1);
        let rows = table["rows"].as_array().unwrap();
        let mut endings = std::collections::BTreeMap::new();
        for row in rows {
            let phase = match row["phase"].as_str().unwrap() {
                "running" => Running,
                "draining" => Draining,
                "blockedUnsaved" => BlockedUnsaved,
                "closing" => Closing,
                "closed" => Closed,
                "closedProtectionBehind" => ClosedProtectionBehind,
                "closedSavingFailed" => ClosedSavingFailed,
                "closedUnsaved" => ClosedUnsaved,
                "forced" => Forced,
                "abandoned" => Abandoned,
                other => panic!("unknown phase {other}"),
            };
            let mut v = empty_view(phase);
            for flag in row["flags"].as_array().unwrap() {
                match flag.as_str().unwrap() {
                    "unsaved" => v.unsaved = vec![(SaveItem::EmergencyLock, SaveState::NotSaved)],
                    "uncertain" => v.uncertain = true,
                    "savingStopped" => v.saving_stopped = true,
                    "missing" => v.missed_rejections.missing = 1,
                    "maybeMissing" => v.missed_rejections.uncertain = 1,
                    "protectionBehind" => v.protection_behind = true,
                    "shutdownFailed" => v.shutdown_failed = true,
                    "storeClosed" => v.store_closed = true,
                    "exitBlocker" => v.exit_blockers = vec![ExitBlocker::OperationsRunning],
                    other => panic!("unknown flag {other}"),
                }
            }
            let over = v.phase.is_over();
            let got = match ending(&v) {
                _ if !over => "none",
                Ending::Forced => "forced",
                Ending::Abandoned => "abandoned",
                Ending::Unsaved => "unsaved",
                Ending::SavingFailed if only_audit_entries_missing(&v) => "auditEntriesOnly",
                Ending::SavingFailed => "savingFailed",
                Ending::ProtectionBehind => "protectionBehind",
                Ending::Clean => "clean",
                Ending::NotOver => panic!("an end that is not over: {row}"),
            };
            assert_eq!(got, row["ending"].as_str().unwrap(), "{row}");
            let code = over.then(|| ending(&v).exit_code()).flatten();
            assert_eq!(code.map(u64::from), row["exitCode"].as_u64(), "{row}");
            *endings.entry(got).or_insert(0) += 1;
        }
        assert_eq!(rows.len(), 289, "{endings:?}");
        let all = [
            "abandoned",
            "auditEntriesOnly",
            "clean",
            "forced",
            "none",
            "protectionBehind",
            "savingFailed",
            "unsaved",
        ];
        assert!(endings.keys().copied().eq(all), "{endings:?}");
    }

    /// A poisoned state that is over never ends cleaner than "unsaved or uncertain" (code 5),
    /// whatever its phase says. A phase that is not over is `NotOver`, without a code, also with
    /// something unsaved or uncertain. Only a committed forced shutdown still wins.
    #[test]
    fn a_poisoned_state_ends_as_unsaved_only_once_over_unless_forced() {
        use ShutdownPhase::*;
        type Flag = fn(&mut ShutdownView);
        let flags: [Flag; 5] = [
            |_| {},
            |v| v.unsaved = vec![(SaveItem::EmergencyLock, SaveState::NotSaved)],
            |v| v.uncertain = true,
            |v| v.shutdown_failed = true,
            |v| v.saving_stopped = true,
        ];
        for phase in [
            Running,
            Draining,
            BlockedUnsaved,
            Closing,
            Closed,
            ClosedProtectionBehind,
            ClosedSavingFailed,
            ClosedUnsaved,
            Forced,
            Abandoned,
        ] {
            for (i, flag) in flags.iter().enumerate() {
                let mut v = empty_view(phase);
                v.store_closed = true;
                flag(&mut v);
                let clean = ending(&v);
                v.poisoned = true;
                let (got, code) = (ending(&v), ending(&v).exit_code());
                let expected = match phase {
                    Forced => {
                        assert_eq!(clean, Ending::Forced);
                        (Ending::Forced, Some(FORCED))
                    }
                    Abandoned => {
                        assert_eq!(clean, Ending::Abandoned);
                        (Ending::Abandoned, Some(UNSAVED))
                    }
                    _ if phase.is_over() => (Ending::Unsaved, Some(UNSAVED)),
                    _ => (Ending::NotOver, None),
                };
                assert_eq!((got, code), expected, "{phase:?}, flags {i}");
            }
        }
    }
}
