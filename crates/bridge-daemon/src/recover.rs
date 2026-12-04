//! `agettalk-bridge recover [--data-dir ABSOLUTE_PATH]`: explain why a start is refused, and what
//! the owner can do (appendix 7-나 of docs/design/storage-rollback-and-acl.md).
//!
//! **It never accepts a store that a start refuses**, never starts the Bridge and never opens the
//! network: nothing here builds a listener, a pairing session or a Bridge. It reads the data
//! directory with the same checks and the same decision as a start (`bridge_storage::Recovery`),
//! under the same directory lock, and never creates a store.
//!
//! **Read-only until the owner confirms**, apart from what every start may do before it decides:
//! a missing data directory and its lock file may be created, the registry record (Linux and
//! macOS: the record files) is flushed to disk (its values are not changed), and SQLite may roll
//! back a write that an interrupted run left behind. The screen says so first.
//!
//! The only change it can make is `FORGET`, and only for an empty data directory whose record is
//! left (the store was moved away first). The owner must type exactly `FORGET <8 hex digits of the
//! path id>` in an interactive console. Anything else, the end of input, a line longer than
//! [`MAX_LINE`] or Ctrl-C ends with [`crate::exit::NOT_CONFIRMED`] and changes nothing. Lines typed
//! before the question are discarded first ([`read_console_line`]). Ctrl-C after the answer was
//! read is ignored: the two deletions take a moment, and stopping between them is handled anyway
//! (see `RecordStore::delete` and `forget_order`).
//!
//! Exit codes: 0 `FORGET` finished, 1 recover could not decide, or the start is refused with the
//! same error, 2 wrong command line or no console, 8 not confirmed, 9 `FORGET` not finished,
//! 10 nothing to recover, 11 a review that only the owner can resolve. See docs/RECOVERY.md.

use std::io::BufRead;

use bridge_daemon::{Bridge, BridgeConfig};
use bridge_storage::{
    ForgetError, NothingToDo, OpenError, Recovery, RecoveryAction, RecoveryReport, SlotView,
    StoreView,
};
use tokio::sync::{mpsc, oneshot};

/// The longest confirmation that is read, in bytes, without its line ending.
pub const MAX_LINE: usize = 128;

pub const NOT_A_CONSOLE: &str = "recover must be run in an interactive console window: its input \
     and its output must both be a console. Nothing was opened or changed";

#[cfg(windows)]
const HEADER: &str = "RECOVER: this only reads the data directory and explains what you can do. \
     It never starts the Bridge and never opens the network. It changes nothing unless you type \
     the confirmation that it asks for. Before that, only what every start may do can happen: a \
     missing data directory and its lock file may be created, the rollback record in the registry \
     is flushed to disk (its values are not changed), and SQLite may roll back a write that an \
     interrupted run left behind.";
#[cfg(not(windows))]
const HEADER: &str = "RECOVER: this only reads the data directory and explains what you can do. \
     It never starts the Bridge and never opens the network. It changes nothing unless you type \
     the confirmation that it asks for. Before that, only what every start may do can happen: a \
     missing data directory and its lock file may be created, the rollback record files are \
     flushed to disk (their contents are not changed), and SQLite may roll back a write that an \
     interrupted run left behind.";

/// Where the rollback record is, for the texts below.
#[cfg(windows)]
const RECORD_PLACE: &str = "in the registry";
#[cfg(not(windows))]
const RECORD_PLACE: &str = "in its record folder";
/// What `FORGET` deletes, before the name of the record's place.
#[cfg(windows)]
const FORGET_DELETES: &str = "exactly the two values A and B of";
#[cfg(not(windows))]
const FORGET_DELETES: &str = "exactly the two files A and B (not the leftovers A.tmp and B.tmp \
     of interrupted writes, which are never read) in";
/// What `FORGET` keeps.
#[cfg(windows)]
const FORGET_KEEPS: &str =
    "It deletes no file, no folder and no registry key, and not the Windows (DPAPI) keys.";
#[cfg(not(windows))]
const FORGET_KEEPS: &str = "It deletes nothing in the data directory, no folder, and not the key \
     of the Bridge (the macOS Keychain item or the Linux key file).";
#[cfg(windows)]
const DO_NOT_TOUCH: &str = "Do not delete or change the registry record.";
#[cfg(not(windows))]
const DO_NOT_TOUCH: &str = "Do not delete or change the rollback record files.";

pub const NOT_CONFIRMED: &str = "NOT CONFIRMED: nothing was changed";

/// Said once the answer was read, before it is checked. From then on Ctrl-C does nothing.
const ANSWERED: &str = "Checking the answer. If it is exactly the line above, the record is \
     deleted now. Ctrl-C is ignored until this ends.";

const IN_USE: &str = "Stop the Bridge that is running with this data directory first. recover \
     never runs next to it.";

#[cfg(windows)]
const START_OVER: &str = "Stop every AGETTALK Bridge, and move the whole data directory to \
     another place (keep it). Then run 'agettalk-bridge recover' again: it offers FORGET, which \
     deletes only the rollback record of this path in the registry. Afterwards a normal start \
     creates a new identity: EVERY PHONE MUST BE PAIRED AGAIN, and the emergency lock, the audit \
     log and the update rollback protection start anew. Never put the moved folder back here: it \
     would be refused.";
#[cfg(not(windows))]
const START_OVER: &str = "Stop every AGETTALK Bridge, and move the whole data directory to \
     another place (keep it). Then run 'agettalk-bridge recover' again: it offers FORGET, which \
     deletes only the rollback record of this path. Afterwards a normal start \
     creates a new identity: EVERY PHONE MUST BE PAIRED AGAIN, and the emergency lock, the audit \
     log and the update rollback protection start anew. Never put the moved folder back here: it \
     would be refused.";

const NEWEST_COPY: &str = "Put the newest copy back. Stop every AGETTALK Bridge, disconnect this \
     PC from the network, and put the newest copy of the whole data directory back at this path. \
     Then start the Bridge normally. Keep the current folder until that works.";

/// One line of input, read only once the question was shown. Only for [`run`]: in the program,
/// [`read_console_line`], which first discards whatever was typed before; in tests, a channel.
pub type ReadLine = Box<dyn FnOnce() -> oneshot::Receiver<Option<String>> + Send>;

/// Read one confirmation: the bytes up to a line feed, without it and without one carriage
/// return before it. `None` for the end of input, a line without a line feed, a line longer than
/// [`MAX_LINE`], a read error, or text that is not UTF-8. Nothing is trimmed, and the letter case
/// is kept: the comparison is exact.
pub fn read_confirmation(reader: impl BufRead) -> Option<String> {
    let mut line = Vec::new();
    // The longest line that can be right, its carriage return and its line feed.
    let limit = MAX_LINE as u64 + 2;
    reader.take(limit).read_until(b'\n', &mut line).ok()?;
    let line = line.strip_suffix(b"\n")?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.len() > MAX_LINE {
        return None;
    }
    String::from_utf8(line.to_vec()).ok()
}

/// The console, read on a thread of its own, which does not keep the process alive. Started only
/// when the question has been asked. Lines typed or pasted earlier are still in the console's
/// input buffer, so they are discarded first ([`discard_typed_ahead`]). Nothing reads standard
/// input before this in `recover`, so Rust's own buffer of it is empty. A line typed in the
/// moment between the question and the discard is lost too; the owner then types it again.
pub fn read_console_line() -> oneshot::Receiver<Option<String>> {
    read_line_after(discard_typed_ahead, || std::io::stdin().lock())
}

/// Run `discard`, and only if it succeeded, read one confirmation from what `open` returns. If it
/// failed, nothing is read and the answer is `None` (not confirmed): an earlier line might count.
fn read_line_after<R: BufRead>(
    discard: impl FnOnce() -> bool + Send + 'static,
    open: impl FnOnce() -> R + Send + 'static,
) -> oneshot::Receiver<Option<String>> {
    let (tx, rx) = oneshot::channel();
    std::thread::spawn(move || {
        let line = if discard() {
            read_confirmation(open())
        } else {
            None
        };
        let _ = tx.send(line);
    });
    rx
}

/// Discard everything in the input buffer of the console of standard input. `false` if that is
/// not a console or the call fails.
#[cfg(windows)]
#[allow(unsafe_code)]
fn discard_typed_ahead() -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(which: u32) -> *mut c_void;
    }
    /// `STD_INPUT_HANDLE`, `(DWORD)-10`.
    const STD_INPUT_HANDLE: u32 = u32::MAX - 9;
    // SAFETY: takes and returns only plain values. The handle is not owned and is not closed.
    let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    discard_console_input(input)
}

/// `FlushConsoleInputBuffer` on `handle`. `false` if it is not a console input handle (also null
/// or `INVALID_HANDLE_VALUE`) or the call fails.
#[cfg(windows)]
#[allow(unsafe_code)]
fn discard_console_input(handle: *mut std::ffi::c_void) -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn FlushConsoleInputBuffer(input: *mut c_void) -> i32;
    }
    // SAFETY: takes only a handle value and fails for anything that is not an open console input
    // handle. It is not closed here.
    unsafe { FlushConsoleInputBuffer(handle) != 0 }
}

/// Linux and macOS: everything typed on the terminal of standard input and not read yet.
#[cfg(not(windows))]
fn discard_typed_ahead() -> bool {
    bridge_os::tty::discard_typed_ahead()
}

fn slot_text(name: &str, slot: &SlotView) -> String {
    let what = match slot {
        SlotView::Absent => "empty".into(),
        SlotView::Damaged(why) => format!("damaged ({why})"),
        SlotView::Active {
            store,
            seq,
            generation,
        } => format!("store {store}..., saved change {generation} (write {seq})"),
        SlotView::Pending { store, seq } => {
            format!(
                "store {store}..., a recovery of an older build that never finished (write {seq})"
            )
        }
        SlotView::Unknown => "not known to this version (kept as it is)".into(),
    };
    format!("  value {name}: {what}")
}

fn store_text(store: &StoreView) -> String {
    match store {
        StoreView::None => "store: none".into(),
        StoreView::Invalid(why) => format!("store: cannot be used: {why}"),
        StoreView::Checked {
            bridge_id,
            generation,
            active_devices,
            devices,
            emergency_locked,
            anchor_behind,
        } => {
            let lock = if *emergency_locked { "on" } else { "off" };
            let anchor = if *anchor_behind {
                ", its anchor is one change behind"
            } else {
                ""
            };
            format!(
                "store: bridgeId {bridge_id}, saved change {generation}, {active_devices} of \
                 {devices} device(s) not revoked, emergency lock {lock}{anchor}"
            )
        }
    }
}

/// What was found, before any advice.
fn found_text(r: &RecoveryReport) -> String {
    let [a, b] = &r.slots;
    format!(
        "data directory:  {}\npath id:         {}...\nrollback record: {}\n{}\n{}\n{}",
        r.data_dir.display(),
        r.path_id,
        r.record_key,
        slot_text("A", a),
        slot_text("B", b),
        store_text(&r.store)
    )
}

fn nothing_text(what: NothingToDo) -> &'static str {
    match what {
        NothingToDo::FirstRun => {
            "NOTHING TO RECOVER: the data directory is empty and has no rollback record. recover \
             created no store. A normal start creates a new identity there."
        }
        NothingToDo::CreateRecord => {
            "NOTHING TO RECOVER: the store has no saved change yet, so no device can be \
             registered in it. A normal start creates its rollback record."
        }
        NothingToDo::Matches => {
            "NOTHING TO RECOVER: the store matches its rollback record. A normal start opens it."
        }
        NothingToDo::RecordBehind => {
            "NOTHING TO RECOVER: the store is one saved change ahead of its rollback record, as \
             an interrupted save leaves it. A normal start records that change."
        }
    }
}

/// What the owner can do, and the exit code if nothing is confirmed. For `FORGET`, the code is
/// only used if the owner does not confirm it.
fn advice(r: &RecoveryReport) -> (String, u8) {
    match &r.action {
        RecoveryAction::NothingToDo(what) => {
            (nothing_text(*what).into(), crate::exit::NOTHING_TO_DO)
        }
        RecoveryAction::Refuse {
            error,
            newer_bridge,
        } => {
            let what = if *newer_bridge {
                format!("What you can do: install the newest AGETTALK Bridge. {DO_NOT_TOUCH}")
            } else {
                "What you can do: follow the advice above and docs/RECOVERY.md.".into()
            };
            let text = format!(
                "THE BRIDGE CANNOT START WITH THIS DATA DIRECTORY, and recover cannot change \
                 that:\n  {error}\n{what}\nNothing was changed."
            );
            (text, crate::exit::FAILED)
        }
        RecoveryAction::NewestCopyOnly { reason } => {
            let text = format!(
                "AN OWNER'S REVIEW IS REQUIRED: {reason}.\nrecover cannot accept this store: an \
                 older copy could bring back revoked devices or lift an emergency lock.\nWhat you \
                 can do:\n  1. {NEWEST_COPY}\n  2. Or start over with a new identity. \
                 {START_OVER}\nNothing was changed."
            );
            (text, crate::exit::REVIEW_REQUIRED)
        }
        RecoveryAction::ForgetOnly { reason } => {
            let text = format!(
                "AN OWNER'S REVIEW IS REQUIRED: {reason}.\nNo copy can pass this check, not even \
                 the newest one. The only way on is to start over with a new identity. \
                 {START_OVER}\nNothing was changed."
            );
            (text, crate::exit::REVIEW_REQUIRED)
        }
        RecoveryAction::NewestCopyOrForget { code } => {
            let text = format!(
                "THE STORE OF THIS DATA DIRECTORY WAS REMOVED, but its rollback record is still \
                 {RECORD_PLACE}.\nWhat you can do:\n  1. {NEWEST_COPY} Do not FORGET then.\n  \
                 2. Or FORGET the record and start over with a new identity.\nFORGET deletes \
                 {FORGET_DELETES} {key}. {FORGET_KEEPS} Afterwards a normal start \
                 creates a new identity here: EVERY PHONE MUST BE PAIRED AGAIN, and the emergency \
                 lock, the audit log and the update rollback protection start anew. The old data \
                 directory must already have been moved away (this folder holds nothing else): \
                 keep it, but never put it back here, because it would be refused.\nTo FORGET, \
                 type exactly this line and press Enter:\n  {code}\nAnything else, an empty \
                 line, or Ctrl-C changes nothing.",
                key = r.record_key
            );
            (text, crate::exit::NOT_CONFIRMED)
        }
    }
}

/// The whole command. `console`: whether input and output are both an interactive console.
/// `interrupts`: Ctrl-C and Ctrl-Break, taken over before anything is opened. `read` is called
/// once, only after the question was asked. Returns the exit code; the caller ends the process
/// with `crate::exit::end`.
pub async fn run(
    config: BridgeConfig,
    console: bool,
    mut interrupts: mpsc::Receiver<()>,
    read: ReadLine,
    mut say: impl FnMut(String),
    mut say_error: impl FnMut(String),
) -> u8 {
    if !console {
        say_error(NOT_A_CONSOLE.into());
        return crate::exit::USAGE;
    }
    let options = match Bridge::store_options(&config) {
        Ok(options) => options,
        Err(e) => {
            say_error(format!(
                "recover cannot start: {e}. Nothing was opened or changed"
            ));
            return crate::exit::FAILED;
        }
    };
    say(HEADER.into());
    let inspected = tokio::task::spawn_blocking(move || Recovery::inspect(options)).await;
    let recovery = match inspected {
        Ok(Ok(recovery)) => recovery,
        Ok(Err(e)) => {
            say_error(e.to_string());
            if matches!(e, OpenError::InUse(_)) {
                say(IN_USE.into());
            }
            say("recover could not inspect the data directory. Nothing else was changed.".into());
            return crate::exit::FAILED;
        }
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    };
    let report = recovery.report().clone();
    say(found_text(&report));
    let (text, code) = advice(&report);
    say(text);
    let RecoveryAction::NewestCopyOrForget { .. } = &report.action else {
        return code;
    };
    // A Ctrl-C that came while the directory was inspected cancels as well.
    if interrupts.try_recv().is_ok() {
        say(NOT_CONFIRMED.into());
        return crate::exit::NOT_CONFIRMED;
    }
    let line = read();
    let typed = tokio::select! {
        biased;
        Some(()) = interrupts.recv() => None,
        line = line => line.ok().flatten(),
    };
    let Some(typed) = typed else {
        say(NOT_CONFIRMED.into());
        return crate::exit::NOT_CONFIRMED;
    };
    // From here on, Ctrl-C is not read any more, so it does nothing, and a close of the console
    // says that FORGET may not have finished (A33).
    crate::exit::recover_forget_started();
    say(ANSWERED.into());
    let forgotten = tokio::task::spawn_blocking(move || recovery.forget(&typed)).await;
    match forgotten {
        Ok(Ok(())) => {
            say(
                "FORGET FINISHED: the rollback record of this data directory was deleted. The \
                 next normal start creates a new identity here, and every phone must be paired \
                 again."
                    .into(),
            );
            crate::exit::OK
        }
        Ok(Err(ForgetError::NotConfirmed)) => {
            say(NOT_CONFIRMED.into());
            crate::exit::NOT_CONFIRMED
        }
        Ok(Err(e @ (ForgetError::NotOffered | ForgetError::Refused(_)))) => {
            say(format!(
                "FORGET IS NOT FINISHED: {e}. A normal start is still refused. Fix the cause and \
                 run 'agettalk-bridge recover' again. See docs/RECOVERY.md"
            ));
            crate::exit::NOT_FINISHED
        }
        Ok(Err(e @ ForgetError::Unknown(_))) => {
            say(format!(
                "FORGET OUTCOME UNKNOWN: {e}. Run 'agettalk-bridge recover' again: it shows what \
                 is left. See docs/RECOVERY.md"
            ));
            crate::exit::NOT_FINISHED
        }
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

// Real stores with DPAPI and the registry. On Linux and macOS the store and recovery rules are
// tested in bridge-storage, and the program's flow by scripts/linux-check/e2e-unlock.sh.
#[cfg(all(test, windows))]
#[path = "recover_tests.rs"]
mod tests;
