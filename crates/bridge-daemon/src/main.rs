//! `agettalk-bridge` — Phase 0/G1 daemon.
//!
//! Local console (stdin) stands in for the not-yet-implemented admin IPC / GUI. The console is
//! the PC owner's interface; it is not reachable over the network.
//!
//! Usage: agettalk-bridge [--data-dir ABSOLUTE_PATH] [--service-addr IP:PORT]
//!        [--pairing-addr IP:PORT] [--log-dir ABSOLUTE_PATH]
//!        agettalk-bridge recover [--data-dir ABSOLUTE_PATH]   (see `recover.rs`; never starts
//!        the Bridge)
//!        agettalk-bridge init-key | change-passphrase   (Linux only, see `keycmd.rs`; never
//!        start the Bridge)
//! Keys and state are kept in %LOCALAPPDATA%/AGETTALK (Linux `$XDG_DATA_HOME/agettalk`, macOS
//! `~/Library/Application Support/AGETTALK`; `bridge_admin::paths`) unless `--data-dir` is given.
//! Linux: the start first unlocks the key file made by `init-key`, with the passphrase from the
//! terminal or, without one, from `agettalk-admin unlock-keys` (`unlock.rs`).
//! `--log-dir` (the GUI's start, B3): log to `bridge.log` in that folder, with size rotation,
//! instead of standard output (`logging.rs`). Without it, the log goes to standard output.
//! Non-loopback addresses on the command line are refused. There is no flag to enable external
//! access: without address options, the network settings saved on the PC apply
//! (`config::apply_saved`): the server name, the ports, same-network access to one private
//! address of this PC, and internet access (owner decision 2026-12-08, off by default).

mod exit;
#[cfg(target_os = "linux")]
mod keycmd;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod recover;
#[cfg(target_os = "linux")]
mod unlock;

use std::io::{self, BufRead};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[cfg(all(test, windows))]
use bridge_daemon::Bridge;
use bridge_daemon::admin::{self, AdminServer};
use bridge_daemon::config::{default_data_dir, default_record_root};
use bridge_daemon::ending::{Ending, ending, only_audit_entries_missing};
use bridge_daemon::{
    BridgeConfig, BridgeHandle, ExitBlocker, LockEpoch, LockNumber, LockView, MissedRejections,
    OperationKind, PairingSession, PairingStartError, RevokeApplied, SaveItem, SaveState,
    ShutdownPhase, ShutdownView, StartError, UnlockOutcome,
};
use bridge_security::pairing::PendingView;
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use uuid::Uuid;

/// Slow commands that may run at the same time. Locking, revoking and quitting do not count.
const MAX_SLOW_COMMANDS: usize = 8;
/// How often a shutdown in progress repeats its status. Never ends the shutdown.
const PROGRESS_INTERVAL: Duration = Duration::from_secs(10);

fn usage() -> ! {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut text = String::from(
        "usage: agettalk-bridge [--data-dir ABSOLUTE_PATH] [--service-addr IP:PORT] \
         [--pairing-addr IP:PORT] [--log-dir ABSOLUTE_PATH]\n       \
         agettalk-bridge recover [--data-dir ABSOLUTE_PATH]",
    );
    #[cfg(target_os = "linux")]
    text.push_str("\n       agettalk-bridge init-key\n       agettalk-bridge change-passphrase");
    exit::say_error(text);
    exit::end(exit::USAGE)
}

/// What the command line asks for.
enum Command {
    /// Start the Bridge.
    Run(BridgeConfig),
    /// `recover`: explain a refused start, and offer `FORGET` where it applies. Never starts the
    /// Bridge.
    Recover(BridgeConfig),
    /// `init-key`: make the passphrase-locked key file. Never starts the Bridge.
    #[cfg(target_os = "linux")]
    InitKey,
    /// `change-passphrase`: lock the key file with a new passphrase. Never starts the Bridge.
    #[cfg(target_os = "linux")]
    ChangePassphrase,
}

/// The command, and the `--log-dir` folder if one was given.
fn parse_args() -> (Command, Option<std::path::PathBuf>) {
    // There is no option for this: the same records protect every data directory. `None` (Linux
    // and macOS, without a usable home or state folder) refuses the start before anything opens.
    let mut cfg = BridgeConfig {
        record_root: default_record_root(),
        ..BridgeConfig::default()
    };
    let mut args = std::env::args().skip(1).peekable();
    // Only as the first and only argument. Elsewhere these words stay unknown (usage).
    #[cfg(target_os = "linux")]
    if let Some(command) = args.next_if(|a| a == "init-key" || a == "change-passphrase") {
        if args.next().is_some() {
            usage();
        }
        let command = if command == "init-key" {
            Command::InitKey
        } else {
            Command::ChangePassphrase
        };
        return (command, None);
    }
    // Only as the first argument.
    let recover = args.next_if(|a| a == "recover").is_some();
    let mut addresses_given = false;
    let mut log_dir = None;
    while let Some(a) = args.next() {
        if a == "--data-dir" {
            cfg.data_dir = Some(args.next().unwrap_or_else(|| usage()).into());
            continue;
        }
        // The GUI's start (B3): log to a file there instead of standard output. Not for
        // `recover`, which talks to the owner on the console.
        if a == "--log-dir" && !recover {
            let dir = std::path::PathBuf::from(args.next().unwrap_or_else(|| usage()));
            if !dir.is_absolute() {
                usage();
            }
            log_dir = Some(dir);
            continue;
        }
        // `recover` takes no address: it never opens the network.
        if recover {
            usage();
        }
        let mut addr = || -> SocketAddr {
            args.next()
                .and_then(|v| v.parse().ok())
                .unwrap_or_else(|| usage())
        };
        match a.as_str() {
            "--service-addr" => cfg.service_addr = addr(),
            "--pairing-addr" => cfg.pairing_addr = addr(),
            _ => usage(),
        }
        // Addresses named here are used as they are (loopback only); the saved network
        // settings are then not read.
        addresses_given = true;
    }
    // The saved network settings (server name, same-network access, ports) apply only to a
    // start without address options. They are changed only on the PC (admin channel).
    cfg.use_saved_network = !recover && !addresses_given;
    if cfg.data_dir.is_none() {
        cfg.data_dir = default_data_dir();
    }
    let command = if recover {
        Command::Recover(cfg)
    } else {
        Command::Run(cfg)
    };
    (command, log_dir)
}

/// `approve` is left out on purpose: only [`pending_text`] suggests it, once there is a code.
const HELP: &str = "commands: pair | pending | reject <pairingId> | cancel | devices | \
revoke <deviceId> | lock | unlock | status | audit | quit";

fn pending_text(v: &PendingView) -> String {
    let PendingView {
        pairing_id: id,
        device_name,
        platform,
        ..
    } = v;
    let request = format!("pairingId={id} device='{device_name}' platform={platform}");
    match v.sas.as_deref() {
        None => format!(
            "{request}\n  Waiting for the phone. There is no code yet. Run 'pending' again.\n  \
             Not your phone? reject {id}"
        ),
        Some(code) => format!(
            "{request}\n  Code: {code}\n  \
             1. Type this code into your phone.\n  \
             2. Only after your phone shows that the code matches: approve {id}\n  \
             If it does not match, or this is not your phone: reject {id}\n  \
             Approving without that check on your phone could let in someone else's device."
        ),
    }
}

fn lock_text(v: &LockView) -> String {
    let saved = match v.save {
        Some(SaveState::NotSaved) if v.saving_stopped => {
            "NOT SAVED: a restart may clear it, and nothing can be saved any more"
        }
        Some(SaveState::Unknown) if v.saving_stopped => {
            "MAY NOT BE SAVED: a restart may clear it, and nothing can be saved any more"
        }
        None => "",
        Some(SaveState::Saved) => "saved: it also applies after a restart",
        Some(SaveState::Pending) => "STILL BEING SAVED: until then, a restart may clear it",
        Some(SaveState::RollbackProtectionBehind) => "saved, but the rollback protection is behind",
        Some(SaveState::NotSaved) => "NOT SAVED: a restart may clear it. Lock again",
        Some(SaveState::Unknown) => "MAY NOT BE SAVED: a restart may clear it. Lock again",
    };
    let text = match v.save {
        None => "not locked".into(),
        Some(_) => format!("EMERGENCY LOCK #{} IS ACTIVE ({saved})", v.number),
    };
    if !v.poisoned {
        return text;
    }
    // A31: nothing above can be trusted then, not even "not locked".
    format!(
        "{text}\n  THIS STATE CANNOT BE TRUSTED: an internal error stopped a change in the middle. \
         'lock' and 'revoke' still work, and 'unlock' is refused. {NETWORK_FIRST}. See \
         docs/RECOVERY.md"
    )
}

fn item_text(item: &SaveItem) -> String {
    match item {
        SaveItem::EmergencyLock => "emergency lock".into(),
        SaveItem::Revocation { device_id } => format!("revocation of {device_id}"),
    }
}

const NETWORK_FIRST: &str = "Before you stop or restart anything, disconnect this PC from the \
     network. CLIs that are running can keep working even then";
const KEEP_FOLDER: &str = "Keep the current data directory as it is, and do not replace it with \
     an older copy";
/// In every status that says that the Bridge cannot exit by itself now. [`blockers_text`] adds
/// the whole [`CLOSE_WINDOW`].
const NO_WAY_OUT: &str = "This console cannot force an exit, and closing this window is no safe \
     way out either";
/// Wherever the owner is told that the Bridge cannot exit yet. These events start a shutdown,
/// and if it has not finished 4 s later, the Bridge ends itself with code 5 (A30-가, `exit.rs`).
/// Linux and macOS: SIGTERM and SIGHUP, with 20 s (design D5).
#[cfg(windows)]
const CLOSE_WINDOW: &str = "Closing this window, logging off or shutting down Windows is not a \
     safe way out either: the Bridge then tries to shut down, but if that has not finished \
     within 4 s, it ends itself with code 5, and unsaved locks and revocations may be lost";
#[cfg(not(windows))]
const CLOSE_WINDOW: &str = "Stopping the service, closing the terminal or shutting the system \
     down (SIGTERM or SIGHUP) is not a safe way out either: the Bridge then tries to shut down, \
     but if that has not finished within 20 s, it ends itself with code 5, and unsaved locks and \
     revocations may be lost";
/// Ending the process from outside, which runs nothing of the Bridge's.
#[cfg(windows)]
const KILL: &str = "Task Manager is not a safe way out";
#[cfg(not(windows))]
const KILL: &str = "Killing it (kill -9) is not a safe way out";

/// Everything that a restart might undo or that needs attention; empty if there is nothing.
fn unsaved_text(v: &ShutdownView) -> String {
    let mut text = String::new();
    // After a forced or abandoned shutdown, nothing may be called saved.
    let forced = matches!(v.phase, ShutdownPhase::Forced | ShutdownPhase::Abandoned);
    for (item, state) in &v.unsaved {
        let state = match state {
            SaveState::Pending => "still being saved",
            SaveState::Unknown => "MAY NOT BE SAVED",
            _ => "NOT SAVED",
        };
        text += &format!("\n  {}: {state}. A restart may undo it", item_text(item));
    }
    for item in &v.warnings {
        let item = item_text(item);
        let saved = if forced { "" } else { "saved, but " };
        text += &format!("\n  {item}: {saved}the rollback protection is behind");
    }
    text
}

/// States that apply to everything, and are not about one item. Empty if there is none. Without
/// this text, saving may still fail: see `ShutdownView::saving_stopped`.
fn state_text(v: &ShutdownView) -> String {
    let mut text = String::new();
    if v.uncertain {
        text += "\n  UNCERTAIN: either the result of a write is unknown, or the storage worker \
                 stopped unexpectedly. It is not known whether the last change is saved, or \
                 whether the store was closed. After a restart, check the devices and the lock";
    }
    let behind = v.protection_behind || !v.warnings.is_empty();
    if behind && ending(v) != Ending::ProtectionBehind {
        text += &format!(
            "\n  THE ROLLBACK PROTECTION IS BEHIND: the next start may be refused. {KEEP_FOLDER}"
        );
    }
    if v.saving_stopped {
        text += "\n  NOTHING CAN BE SAVED ANY MORE while the Bridge runs. Locks and revocations \
                 still take effect, but a restart may undo them. Trying again does not help. See \
                 docs/RECOVERY.md";
    }
    text + &missed_text(&v.missed_rejections)
}

fn operation_text(kind: OperationKind) -> &'static str {
    match kind {
        OperationKind::Approval => "pairing approval",
        OperationKind::UpdateRecord => "update record",
        OperationKind::Unlock => "unlock",
        OperationKind::LockSave => "save of the emergency lock",
        OperationKind::RevocationSave => "save of a revocation or withdrawal",
        OperationKind::ShutdownRetry => "automatic retry",
        OperationKind::RejectionRecord => "audit entry of a rejected pairing",
        OperationKind::ConfigSave => "save of an SSH/DB configuration change",
    }
}

/// What is running, by kind only, and how long the oldest of it has been waiting. Names no device
/// or request. Empty if nothing is running.
fn running_text(v: &ShutdownView) -> String {
    let mut text = String::new();
    for o in &v.operations {
        text += &format!(
            "\n  still running: {} x {}",
            o.count,
            operation_text(o.kind)
        );
    }
    if v.running_reads > 0 {
        text += &format!("\n  still running: {} x read of the store", v.running_reads);
    }
    let starts = v.operations.iter().map(|o| o.oldest).chain(v.oldest_read);
    if let Some(oldest) = starts.min() {
        let seconds = oldest.elapsed().as_secs();
        text += &format!("\n  the oldest of these has been waiting for {seconds} s");
    }
    text
}

fn blocker_text(why: ExitBlocker) -> &'static str {
    match why {
        ExitBlocker::OperationsRunning => {
            "an operation has not finished. How it will end is unknown, so the Bridge waits for \
             it, however long that takes"
        }
        ExitBlocker::Unsaved => "something is not saved, so a restart might undo it",
        ExitBlocker::SavingStopped => {
            "nothing can be saved any more, after an error that trying again cannot fix"
        }
        ExitBlocker::ShutdownFailed => {
            "the shutdown stopped because of an internal error, so it cannot finish. Nothing \
             waits for the store any more, and it is not known whether it was closed"
        }
        ExitBlocker::StoreClosing => {
            "the store has not closed yet. A read, a write or closing it may be stuck. The \
             Bridge waits for it, however long that takes"
        }
        ExitBlocker::AuditEntriesRunning => {
            "the audit entry of a rejected pairing has not been written yet"
        }
        ExitBlocker::WritesRunning => "a write to the store has not finished",
        ExitBlocker::StoreUnsettled => {
            "after a write that failed, was interrupted or is not protected, even a read may \
             still be writing"
        }
    }
}

/// Why the process cannot exit by itself. Empty if nothing prevents it.
fn blockers_text(v: &ShutdownView) -> String {
    if v.exit_blockers.is_empty() {
        return String::new();
    }
    let reasons = v.exit_blockers.iter().map(|why| blocker_text(*why));
    let reasons: String = reasons.map(|why| format!("\n  - {why}")).collect();
    format!(
        "\n  The Bridge cannot exit by itself now, because:{reasons}\n  \
         It never gives up by itself. {KILL}: the result of \
         anything that is still running is then unknown, and what is not saved may be lost. \
         {CLOSE_WINDOW}. {NETWORK_FIRST}. See docs/RECOVERY.md"
    )
}

/// Empty if there is nothing to report.
fn missed_text(m: &MissedRejections) -> String {
    let mut text = String::new();
    if m.missing > 0 {
        text += &format!(
            "\n  {} rejection(s) since the start are missing from the audit log",
            m.missing
        );
    }
    if m.uncertain > 0 {
        text += &format!(
            "\n  {} more rejection(s) may be missing from the audit log",
            m.uncertain
        );
    }
    text
}

/// 0 only if the store was closed, and everything is saved, protected and certain. A shutdown
/// that is not over has no code of its own, so it is 1. 4 is never used (see `exit.rs`).
fn exit_code(v: &ShutdownView) -> u8 {
    ending(v).exit_code().unwrap_or(exit::FAILED)
}

/// Why [`Ending::SavingFailed`] applies.
fn saving_failed_reason(v: &ShutdownView) -> &'static str {
    match (v.saving_stopped, v.missed_rejections.any()) {
        (true, true) => {
            "an error stopped all saving, and audit entries of rejected pairings are missing or \
             may be missing"
        }
        (true, false) => "an error stopped all saving",
        (false, true) => "audit entries of rejected pairings are missing or may be missing",
        (false, false) => "saving failed",
    }
}

/// For a shutdown that has closed the store. Never claims anything that [`ending`] does not say.
/// Every end with code 3, 5 or 7 says first that the network must be disconnected, before it
/// mentions starting or restarting at all, and points to docs/RECOVERY.md.
fn closed_text(v: &ShutdownView) -> String {
    match ending(v) {
        Ending::Clean => "shutdown complete: everything is saved".into(),
        Ending::SavingFailed if only_audit_entries_missing(v) => format!(
            "shutdown complete, but SOME AUDIT ENTRIES OF REJECTED PAIRINGS ARE MISSING OR MAY BE \
             MISSING. Saving never stopped: every lock, revocation and approval in effect is \
             saved. The rejections themselves took effect. Only some records of them are missing \
             or may be missing from the audit log. {NETWORK_FIRST}. See docs/RECOVERY.md"
        ),
        Ending::SavingFailed => format!(
            "shutdown complete, but SOME RECORDS OF THIS RUN MAY NOT HAVE BEEN SAVED: {}. \
             {NETWORK_FIRST}. When you start the Bridge again, keep the network disconnected, \
             and check the device list ('devices') and the emergency lock ('status') before you \
             connect this PC again. The next start may be refused. See docs/RECOVERY.md",
            saving_failed_reason(v)
        ),
        Ending::ProtectionBehind => format!(
            "shutdown complete: every lock and revocation in effect is saved in the database, \
             BUT THE ROLLBACK PROTECTION WAS NOT UPDATED for a change that was saved. The next \
             start may be refused. {KEEP_FOLDER}. See docs/RECOVERY.md"
        ),
        _ if v.unsaved.is_empty() => format!(
            "shutdown complete, but IT IS NOT CERTAIN THAT EVERYTHING IS SAVED. {NETWORK_FIRST}. \
             See docs/RECOVERY.md. In detail:"
        ),
        _ => format!(
            "shutdown complete, but what is listed below came too late to be saved. \
             {NETWORK_FIRST}. See docs/RECOVERY.md. In detail:"
        ),
    }
}

fn shutdown_text(v: &ShutdownView) -> String {
    let status = match v.phase {
        // The phase is where the shutdown stopped, and nothing moves it on any more.
        _ if v.shutdown_failed && !v.phase.is_over() => format!(
            "SHUTDOWN STOPPED BY AN INTERNAL ERROR: the network is off, but the shutdown cannot \
             continue, and the Bridge will not exit by itself. 'lock', 'revoke' and 'status' \
             still work. {NO_WAY_OUT}"
        ),
        ShutdownPhase::Running => "running".into(),
        ShutdownPhase::Draining => format!(
            "shutting down: the network is off. Waiting for {} operation(s), however long they \
             take. 'lock', 'revoke' and 'status' still work",
            v.running_operations
        ),
        ShutdownPhase::BlockedUnsaved if v.saving_stopped => format!(
            "SHUTDOWN IS WAITING: the network is off, but not everything is saved, and nothing \
             can be saved any more. Locking or revoking again does not help. {NO_WAY_OUT}. A \
             restart does not fix the cause or bring back a change, and the next start may be \
             refused. See docs/RECOVERY.md"
        ),
        ShutdownPhase::BlockedUnsaved => format!(
            "SHUTDOWN IS WAITING: the network is off, but not everything is saved. Use 'lock' or \
             'revoke <deviceId>' to save it again. {NO_WAY_OUT}"
        ),
        // The worker has ended. Only the results of late locks or revocations, and of audit
        // entries that had not reached the store, are still on their way. Whatever the store
        // took before it closed is finished.
        ShutdownPhase::Closing if v.store_closed => "shutting down: the store has closed, and \
             nothing more can be written. Waiting for the results of locks or revocations that \
             came late, and of audit entries of rejected pairings that were not written"
            .into(),
        ShutdownPhase::Closing if !v.unsaved.is_empty() => {
            "shutting down: closing the store, but not everything is saved".into()
        }
        ShutdownPhase::Closing if v.uncertain || v.protection_behind => {
            "shutting down: closing the store. No lock or revocation is unsaved, but:".into()
        }
        ShutdownPhase::Closing => {
            "shutting down: every lock and revocation is saved. Closing the store".into()
        }
        ShutdownPhase::Closed
        | ShutdownPhase::ClosedProtectionBehind
        | ShutdownPhase::ClosedSavingFailed
        | ShutdownPhase::ClosedUnsaved => closed_text(v),
        ShutdownPhase::Forced => format!(
            "SHUTDOWN WAS FORCED. Nothing here means that anything is saved. A write that was \
             still running may have been interrupted. {NETWORK_FIRST}. A restart may lift the \
             lock or bring a revoked device back. Check both before you connect this PC to the \
             network again. See docs/RECOVERY.md"
        ),
        ShutdownPhase::Abandoned => format!(
            "SHUTDOWN WAS ABANDONED: the owner ended a shutdown that could not finish, with \
             nothing listed as unsaved. The Bridge ends itself with code 5: WHETHER EVERYTHING \
             WAS SAVED IS NOT KNOWN. A write or the close of the store may have been \
             interrupted, and if the state could not be read (it could not be trusted), NOBODY \
             KNOWS WHAT WAS UNSAVED. \
             {NETWORK_FIRST}. When you start the Bridge again, check the devices and the \
             emergency lock before you connect this PC to the network again. See \
             docs/RECOVERY.md"
        ),
    };
    status + &unsaved_text(v) + &state_text(v) + &running_text(v) + &blockers_text(v)
}

/// Result of a slow command, reported back to the console loop, which does all the printing.
enum Done {
    Text(String),
    Pairing(Result<PairingSession, PairingStartError>),
}

/// A lock as the owner saw it. `number` was shown and `epoch` is what `unlock` sends. Both are
/// always stored together, from the same [`LockView`] or [`bridge_daemon::LockApplied`].
#[derive(Clone, Copy)]
struct ShownLock {
    number: LockNumber,
    epoch: LockEpoch,
}

impl From<LockView> for ShownLock {
    fn from(v: LockView) -> Self {
        Self {
            number: v.number,
            epoch: v.epoch,
        }
    }
}

/// The console never waits for an operation. It starts each one when its command is read, in
/// order, and prints the result when it arrives.
struct Console<F: FnMut(String)> {
    handle: Arc<BridgeHandle>,
    out: F,
    /// The lock the owner was last shown. `unlock` applies to this one only. Set only by output
    /// that answers a command, so a late result cannot change what an `unlock` that was already
    /// typed applies to.
    shown_lock: ShownLock,
    session: Option<Uuid>,
    slow: Arc<Semaphore>,
    results: mpsc::UnboundedSender<Done>,
    /// Results that have not arrived yet.
    waiting: usize,
    /// How often to show the help once every result has arrived.
    help_due: usize,
    stopping: bool,
    /// The shutdown status that was shown last. `None` shows it again.
    last_status: Option<Status>,
    /// Whether the owner was told that results are still on their way after the close.
    told_closed: bool,
    /// The console window is closing, or Windows logs off or shuts down: `exit.rs` ends the
    /// process 4 s after that event, so nothing here waits long any more.
    closing: bool,
    /// Whether "shutdown finished" was logged.
    finished: bool,
}

/// A forced or abandoned shutdown: only the exit thread ends the process then (A30.5, A30-가).
/// The phase never changes again once it is one of them.
fn ended_by_owner(v: &ShutdownView) -> bool {
    match v.phase {
        ShutdownPhase::Forced | ShutdownPhase::Abandoned => true,
        ShutdownPhase::Running
        | ShutdownPhase::Draining
        | ShutdownPhase::BlockedUnsaved
        | ShutdownPhase::Closing
        | ShutdownPhase::Closed
        | ShutdownPhase::ClosedProtectionBehind
        | ShutdownPhase::ClosedUnsaved
        | ShutdownPhase::ClosedSavingFailed => false,
    }
}

/// The view that the console may end with: only one that is over. Anything else means "wait
/// again" (A29 1.1), so the exit code never comes from a shutdown that has not ended.
fn final_view(last: ShutdownView) -> Option<ShutdownView> {
    last.phase.is_over().then_some(last)
}

/// What makes the console show the shutdown status again, besides the time.
type Status = (
    ShutdownPhase,
    Vec<(SaveItem, SaveState)>,
    Vec<ExitBlocker>,
    [bool; 5],
    MissedRejections,
);

impl<F: FnMut(String)> Console<F> {
    fn say(&mut self, text: impl Into<String>) {
        (self.out)(text.into());
    }

    fn report(&mut self, result: impl Future<Output = Done> + Send + 'static) {
        self.waiting += 1;
        let results = self.results.clone();
        tokio::spawn(async move {
            let done = result.await;
            let _ = results.send(done);
        });
    }

    fn slot(&mut self) -> Option<OwnedSemaphorePermit> {
        let slot = self.slow.clone().try_acquire_owned().ok();
        if slot.is_none() {
            self.say("not started: too many commands are still waiting. Try again later");
        }
        slot
    }

    fn report_slow(
        &mut self,
        slot: OwnedSemaphorePermit,
        result: impl Future<Output = Done> + Send + 'static,
    ) {
        self.report(async move {
            let _slot = slot;
            result.await
        });
    }

    fn show_lock(&mut self) {
        let view = self.handle.lock_view();
        self.shown_lock = view.into();
        self.say(lock_text(&view));
    }

    fn report_revocation(&mut self, applied: RevokeApplied, what: &'static str) {
        let id = applied.device_id.clone();
        self.say(format!("{what} {id}: access is cut off now. Saving..."));
        self.report(async move {
            Done::Text(match applied.saved().await {
                Ok(r) => format!("revoke: {r:?}\n  {id}: saved"),
                Err(e) => format!("WARNING: {what} {id}: {e}"),
            })
        });
    }

    fn quit(&mut self) {
        self.stopping = true;
        self.last_status = None;
        self.handle.begin_shutdown();
    }

    fn command(&mut self, line: &str) {
        let mut parts = line.split_whitespace();
        match (parts.next(), parts.next()) {
            (Some("pair"), None) => {
                if let Some(slot) = self.slot() {
                    let start = self.handle.start_pairing();
                    self.report_slow(slot, async move { Done::Pairing(start.await) });
                }
            }
            (Some("pending"), None) => {
                let text = self.handle.pending_pairing().as_ref().map(pending_text);
                self.say(text.unwrap_or_else(|| "no pending pairing".into()));
            }
            (Some("approve"), Some(id)) => {
                if let Some(slot) = self.slot() {
                    let approve = self.handle.approve_pairing(id, OffsetDateTime::now_utc());
                    self.say("approving: saving the registration...");
                    self.report_slow(slot, async move {
                        Done::Text(match approve.await {
                            Ok(r) => format!(
                                "approved device {}\n  Its phone can now fetch the certificate. \
                                 The bridge cannot tell whether it arrives.",
                                r.device_id
                            ),
                            Err(e) => format!("approve failed: {e}"),
                        })
                    });
                }
            }
            (Some("reject"), Some(id)) => {
                if let Some(slot) = self.slot() {
                    let reject = self.handle.reject_pairing(id);
                    self.report_slow(slot, async move {
                        Done::Text(match reject.await {
                            Ok(()) => "rejected".into(),
                            Err(e) => format!("reject failed: {e}"),
                        })
                    });
                }
            }
            (Some("cancel"), None) => {
                let Some(id) = self.session.take() else {
                    return self.say("there is no pairing session to cancel");
                };
                match self.handle.cancel_pairing(id) {
                    Ok(withdrawn) => {
                        self.say("pairing cancelled");
                        for applied in withdrawn {
                            self.report_revocation(applied, "withdrawing unused device");
                        }
                    }
                    Err(e) => self.say(format!("nothing cancelled: {e}")),
                }
            }
            (Some("devices"), None) => {
                for d in self.handle.devices() {
                    self.say(format!(
                        "{} name='{}' platform={} revoked={} notAfter={}",
                        d.device_id,
                        d.name,
                        d.platform,
                        d.revoked_at.is_some(),
                        d.not_after
                    ));
                }
            }
            (Some("revoke"), Some(id)) => match self.handle.begin_revoke(id) {
                Some(applied) => self.report_revocation(applied, "revoking"),
                None => self.say("revoke: NotFound"),
            },
            (Some("lock"), None) => {
                let applied = self.handle.lock_now();
                let (number, cut) = (applied.number, applied.connections_cut);
                self.shown_lock = ShownLock {
                    number,
                    epoch: applied.epoch,
                };
                self.say(format!(
                    "emergency lock: {cut} connection(s) cut\n  LOCKED NOW (lock #{number}). \
                     Saving..."
                ));
                self.report(async move {
                    Done::Text(match applied.saved().await {
                        Ok(_) => format!("emergency lock #{number}: saved"),
                        Err(e) => format!("WARNING: emergency lock #{number}: {e}"),
                    })
                });
            }
            (Some("unlock"), None) => {
                if let Some(slot) = self.slot() {
                    let ShownLock { number, epoch } = self.shown_lock;
                    let unlock = self.handle.emergency_unlock(epoch);
                    self.report_slow(slot, async move {
                        Done::Text(match unlock.await {
                            Ok(UnlockOutcome::Unlocked) => {
                                format!("emergency lock lifted\n  (lock #{number})")
                            }
                            Ok(e) => format!(
                                "unlock failed: {e}\n  (lock #{number}; 'status' shows the \
                                 current state)"
                            ),
                            Err(e) => format!(
                                "unlock failed: {e}\n  (lock #{number}; 'status' shows the \
                                 current state)"
                            ),
                        })
                    });
                }
            }
            (Some("status"), None) => {
                self.show_lock();
                let view = self.handle.shutdown_view();
                self.say(shutdown_text(&view));
            }
            (Some("audit"), None) => {
                if let Some(slot) = self.slot() {
                    let audit = self.handle.audit_log(50);
                    self.report_slow(slot, async move {
                        Done::Text(match audit.await {
                            Ok(log) => {
                                let lines = log.iter().map(|e| {
                                    let device = e.device_id.as_deref().unwrap_or("-");
                                    format!("#{} {} {:?} {device}", e.seq, e.at, e.event)
                                });
                                lines.collect::<Vec<_>>().join("\n")
                            }
                            Err(e) => format!("cannot read the audit log: {e}"),
                        })
                    });
                }
            }
            (Some("quit"), None) => self.quit(),
            (Some("help"), None) => self.say(HELP),
            // Scripts send an unknown command to find out when the output so far is complete,
            // so its help comes after every earlier result. `help` itself does not wait.
            _ if self.waiting > 0 => {
                self.help_due += 1;
                let n = self.waiting;
                self.say(format!(
                    "unknown command. {n} earlier result(s) come first ('help' does not wait)"
                ));
            }
            _ => self.say(HELP),
        }
    }

    fn done(&mut self, done: Done) {
        self.show_result(done);
        self.waiting -= 1;
        if self.waiting == 0 {
            for _ in 0..std::mem::take(&mut self.help_due) {
                self.say(HELP);
            }
        }
    }

    fn show_result(&mut self, done: Done) {
        match done {
            Done::Text(text) => self.say(text),
            Done::Pairing(Err(e)) => self.say(format!("cannot start pairing: {e}")),
            Done::Pairing(Ok(p)) => {
                self.session = Some(p.session_id);
                let qr = serde_json::to_string(&p.qr).unwrap_or_default();
                self.say(format!(
                    "pairing listener: {} (closes in <=120s)\n\
                     QR payload (contains a one-time secret; display only):\n{qr}\n\
                     After scanning it with your phone, run 'pending' to get the code.\n\
                     To close the listener now, run 'cancel'.",
                    p.addr
                ));
            }
        }
    }
}

/// What the console reads besides the state: its commands (only with a real console, see
/// [`console_lines`]), Ctrl-C and Ctrl-Break, and the close of its window, a logoff or a shutdown
/// of Windows (`exit::CloseEnd`).
struct Inputs {
    lines: Option<mpsc::Receiver<String>>,
    interrupts: mpsc::Receiver<()>,
    closes: mpsc::UnboundedReceiver<exit::CloseEvent>,
}

/// How long the console waits for results that are on their way after the store has closed.
const RESULTS_AFTER_CLOSE: Duration = Duration::from_secs(2);
/// The same after a close of the window, a logoff or a shutdown of Windows, which has only 4 s.
const RESULTS_WHILE_CLOSING: Duration = Duration::from_millis(300);

/// **The one routine that ends a Bridge that has started** (A30.5), whoever started its
/// shutdown: a console command, Ctrl-C or Ctrl-Break, the close of the console window, a logoff
/// or a shutdown of Windows, or the admin channel (`stopGracefully`, `shutdown`). It runs the
/// console meanwhile.
///
/// Once the phase is over: it logs "shutdown finished", closes the admin server's admission and
/// stops taking commands, so that nothing new is applied; then it reads the final view. A view
/// that is not over sends it back to waiting (A29 1.1). It prints the text of that view, logs its
/// ending and code, and reads the view **once more right before the end**: only if it is the
/// same does it call `end` with it (in the program, `exit::end` with its code). Otherwise it
/// starts over.
///
/// **It never ends a forced or abandoned shutdown** (A30.5, A30-가), not even one that the
/// console saw first, and the console never causes either: it prints the text and waits, and
/// the exit thread (`exit::ForcedEnd`) ends the process once the reply over the admin channel
/// had its time. The end of the commands' input never starts a shutdown.
///
/// Returns only in tests, whose `end` returns.
async fn run_to_end(
    handle: Arc<BridgeHandle>,
    admin: Option<&AdminServer>,
    inputs: Inputs,
    out: impl FnMut(String),
    end: impl Fn(&ShutdownView),
) -> ShutdownView {
    let Inputs {
        lines,
        mut interrupts,
        mut closes,
    } = inputs;
    let mut input_open = lines.is_some();
    // Without a console, an input that is never read.
    let mut lines = lines.unwrap_or_else(|| mpsc::channel(1).1);
    let (results, mut finished) = mpsc::unbounded_channel();
    let mut changes = handle.watch_changes();
    let mut console = Console {
        shown_lock: handle.lock_view().into(),
        handle,
        out,
        session: None,
        slow: Arc::new(Semaphore::new(MAX_SLOW_COMMANDS)),
        results,
        waiting: 0,
        help_due: 0,
        stopping: false,
        last_status: None,
        told_closed: false,
        closing: false,
        finished: false,
    };
    if console.handle.is_emergency_locked() {
        console.say(
            "EMERGENCY LOCK IS ACTIVE (kept from before the restart). Use 'unlock' to lift it.",
        );
    }
    if input_open {
        console.say(HELP);
    } else {
        console.say(NO_CONSOLE);
    }

    let mut progress = tokio::time::interval(PROGRESS_INTERVAL);
    progress.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            Some(()) = interrupts.recv() => console.quit(),
            Some(event) = closes.recv() => {
                console.closing = true;
                console.say(format!(
                    "{event:?}: shutting down. If that has not finished within {} s, the Bridge \
                     ends itself with code 5",
                    exit::CLOSE_LIMIT.as_secs()
                ));
                console.quit();
            }
            line = lines.recv(), if input_open => match line {
                Some(line) => console.command(&line),
                // Only the commands end. Ctrl-C, Ctrl-Break and the admin channel still work.
                None => {
                    input_open = false;
                    console.say(INPUT_ENDED);
                }
            },
            // `console` keeps a sender, so this never ends.
            Some(done) = finished.recv() => console.done(done),
            _ = changes.changed() => {}
            _ = progress.tick(), if console.stopping => console.last_status = None,
        }
        let view = console.handle.shutdown_view();
        if !console.stopping {
            if view.phase == ShutdownPhase::Running {
                continue;
            }
            // Started elsewhere: over the admin channel, or by the bridge itself.
            console.stopping = true;
            console.last_status = None;
        }
        if view.phase.is_over() {
            if !console.finished {
                console.finished = true;
                tracing::info!(phase = ?view.phase, "shutdown finished");
            }
            if ended_by_owner(&view) {
                console.say(shutdown_text(&view));
                // The exit thread ends the process, after the reply over the admin channel had
                // its time (A30.5). Nothing here may end it first: not a forced shutdown, and
                // not an abandoned one either, which the console never causes (A30-가).
                return std::future::pending().await;
            }
            // Nothing new is applied from here on. The admin channel answers `internal`.
            if let Some(admin) = admin {
                admin.close_admission();
            }
            if console.waiting > 0 && !console.told_closed {
                console.told_closed = true;
                let n = console.waiting;
                console.say(format!(
                    "the store has closed. Showing the results of {n} earlier command(s) that are \
                     still on their way (for up to 2 s), then the final state"
                ));
            }
            // Every save and read has ended by now. Its result may still be on its way here, so
            // show it.
            let wait = match console.closing {
                true => RESULTS_WHILE_CLOSING,
                false => RESULTS_AFTER_CLOSE,
            };
            let limit = tokio::time::Instant::now() + wait;
            while console.waiting > 0 {
                match tokio::time::timeout_at(limit, finished.recv()).await {
                    Ok(Some(done)) => console.done(done),
                    _ => break,
                }
            }
            // The final view, taken after admission was closed, and never the one above: a lock
            // could still have arrived during that wait. The text and the exit code both come
            // from it, so they always agree. If it is not over (A29 1.1), wait again instead of
            // ending with it. That cannot hang: the worker has ended, so only results that are
            // about to arrive can still be on their way, and every change wakes this loop.
            let Some(last) = final_view(console.handle.shutdown_view()) else {
                continue;
            };
            if ended_by_owner(&last) {
                continue;
            }
            console.say(shutdown_text(&last));
            let code = exit_code(&last);
            tracing::info!(ending = ?ending(&last), code, "the Bridge ends");
            // Right before the end: the same view, or start over with the new one.
            if console.handle.shutdown_view() != last {
                console.last_status = None;
                continue;
            }
            end(&last);
            return last;
        }
        let flags = [
            view.saving_stopped,
            view.protection_behind,
            view.uncertain,
            view.store_closed,
            view.shutdown_failed,
        ];
        let blockers = view.exit_blockers.clone();
        let missed = view.missed_rejections;
        let status = Some((view.phase, view.unsaved.clone(), blockers, flags, missed));
        if console.last_status != status {
            console.last_status = status;
            console.say(shutdown_text(&view));
        }
    }
}

/// Shown at the start when there is no console.
#[cfg(windows)]
const NO_CONSOLE: &str = "no console: commands are off. Ctrl-C, Ctrl-Break or the admin channel \
     shut the Bridge down";
#[cfg(not(windows))]
const NO_CONSOLE: &str = "no console: commands are off. Ctrl-C (SIGINT), SIGTERM or the admin \
     channel shut the Bridge down";
/// Shown when the commands' input ends. It shuts nothing down.
#[cfg(windows)]
const INPUT_ENDED: &str = "the input has ended, so commands are off. That does not shut the \
     Bridge down: use Ctrl-C, Ctrl-Break or the admin channel";
#[cfg(not(windows))]
const INPUT_ENDED: &str = "the input has ended, so commands are off. That does not shut the \
     Bridge down: use Ctrl-C or the admin channel";

/// The console's commands, **only if stdin is a real console** (A30.5). A daemon started without
/// one, such as by the GUI with null or piped stdin, reads no commands, so the end of that input
/// can never shut it down: it is shut down over the admin channel, with Ctrl-C or Ctrl-Break, or
/// by closing its console. With a console, the end of input (Ctrl-Z) only turns the commands off.
fn console_lines() -> Option<mpsc::Receiver<String>> {
    use std::io::IsTerminal;
    io::stdin().is_terminal().then(read_lines)
}

/// Reads on its own thread, which does not keep the process alive. (Tokio's stdin would: the
/// runtime waits for a read in progress, so after Ctrl-C the process would hang until Enter.)
fn read_lines() -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel(16);
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { return };
            if tx.blocking_send(line).is_err() {
                return;
            }
        }
    });
    rx
}

/// Ctrl-C, and Ctrl-Break on Windows. **Once this returns, neither ends the process any more**
/// (Windows would use `ExitProcess`). The signals that arrive before the console is ready are
/// kept for it. Must be called inside the runtime. The default action never comes back.
/// Linux and macOS: SIGINT only. SIGTERM and SIGHUP are close events (`exit::CloseEnd`), with a
/// limit like the console close on Windows.
fn read_interrupts() -> io::Result<mpsc::Receiver<()>> {
    #[cfg(windows)]
    let (mut interrupt, mut other) = (
        tokio::signal::windows::ctrl_c()?,
        tokio::signal::windows::ctrl_break()?,
    );
    #[cfg(not(windows))]
    let mut interrupt = {
        use tokio::signal::unix::{SignalKind, signal};
        signal(SignalKind::interrupt())?
    };
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            #[cfg(windows)]
            let received = tokio::select! {
                r = interrupt.recv() => r,
                r = other.recv() => r,
            };
            #[cfg(not(windows))]
            let received = interrupt.recv().await;
            if received.is_none() {
                return;
            }
            // A full channel already holds enough of them.
            let _ = tx.try_send(());
        }
    });
    Ok(rx)
}

/// What has to be in place before anything is opened, so that no end of the process can get
/// around `exit.rs` later. If any of it fails, nothing is opened.
struct Ends {
    forced: exit::ForcedEnd,
    close: exit::CloseEnd,
    interrupts: mpsc::Receiver<()>,
    closes: mpsc::UnboundedReceiver<exit::CloseEvent>,
}

impl Ends {
    /// The console handler comes after Ctrl-C and Ctrl-Break: Windows asks it first, and it hands
    /// those two on.
    fn prepare() -> io::Result<Self> {
        let forced = exit::ForcedEnd::prepare()?;
        let interrupts = read_interrupts()?;
        let (close, closes) = exit::CloseEnd::prepare()?;
        Ok(Self {
            forced,
            close,
            interrupts,
            closes,
        })
    }
}

/// Shown before the store is opened.
#[cfg(windows)]
const STARTING: &str = "starting: opening the data directory. Until the start has finished, \
     Ctrl-C and Ctrl-Break only take effect afterwards. If the start seems stuck, see \
     docs/RECOVERY.md";
#[cfg(not(windows))]
const STARTING: &str = "starting: opening the data directory. Until the start has finished, \
     Ctrl-C only takes effect afterwards. If the start seems stuck, see docs/RECOVERY.md";

/// What a start gives: the owner's handle, and the admin server if there is one (only tests
/// start without it).
type Started = (BridgeHandle, Option<AdminServer>);

/// Start the bridge and run it until the end, which [`run_to_end`] decides. Returns only the code
/// of a start that failed (and, in tests, the code of the end). `lines` is `None` without a
/// console. `started` is for tests: it gets the handle before anything else does. `end` ends
/// the process with the final view (see [`run_to_end`]).
async fn bridge(
    ends: Ends,
    start: impl Future<Output = Result<Started, StartError>>,
    lines: Option<mpsc::Receiver<String>>,
    started: impl FnOnce(&Arc<BridgeHandle>),
    end: impl Fn(&ShutdownView),
) -> u8 {
    // The signals are read only after the start, on purpose: see `exit.rs`.
    exit::say(STARTING);
    let (handle, admin) = match start.await {
        Ok((handle, admin)) => (Arc::new(handle), admin),
        Err(e) => {
            exit::say_error(e.to_string());
            return exit::FAILED;
        }
    };
    ends.forced.watch(handle.shutdown_watch());
    ends.close.watch(handle.shutdown_watch());
    started(&handle);
    exit::say("AGETTALK Bridge (Phase 0/G1 build — remote CLI execution is NOT enabled)");
    exit::say(format!("bridgeId:     {}", handle.bridge_id()));
    exit::say(format!(
        "service:      {} (mTLS required)",
        handle.service_addr()
    ));
    exit::say(format!("fingerprint:  {}", handle.server_fingerprint()));
    if handle.is_first_run() {
        exit::say("FIRST RUN: a new identity was created. Phones must be paired with this bridge.");
    }
    let inputs = Inputs {
        lines,
        interrupts: ends.interrupts,
        closes: ends.closes,
    };
    let last = run_to_end(handle, admin.as_ref(), inputs, exit::say, end).await;
    exit_code(&last)
}

/// Never returns: see `exit.rs`.
fn main() -> ! {
    exit::run(|| async {
        let (command, log_dir) = parse_args();
        bridge_daemon::logging::init(log_dir.as_deref());
        match command {
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
            Command::Run(mut cfg) => match Ends::prepare() {
                // The admin server is kept, so that `run_to_end` can close its admission.
                #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
                Ok(mut ends) => {
                    // L6: keep secrets out of crash dumps, before any is read (best effort,
                    // only logged). Never in a test build: the Windows step writes below HKCU.
                    #[cfg(not(feature = "test-hooks"))]
                    {
                        use bridge_daemon::rooms::harden;
                        let _ = harden::harden(
                            &harden::SystemHardening,
                            harden::current_exe_name().as_deref(),
                        );
                    }
                    // Linux: nothing is opened before the key file is unlocked.
                    #[cfg(target_os = "linux")]
                    {
                        let waits = unlock::Waits {
                            interrupts: &mut ends.interrupts,
                            closes: Some(&mut ends.closes),
                        };
                        match unlock::unlock_key(&cfg, waits, unlock::Source::TerminalOrSocket)
                            .await
                        {
                            Ok(key) => cfg.key_protector = Some(key),
                            Err(code) => return code,
                        }
                    }
                    let start = async {
                        let (handle, server) = admin::start_with_server(cfg).await?;
                        Ok((handle, Some(server)))
                    };
                    let end = |last: &ShutdownView| exit::end(exit_code(last));
                    bridge(ends, start, console_lines(), |_| {}, end).await
                }
                Err(e) => {
                    exit::say_error(format!("cannot start: {e}"));
                    exit::FAILED
                }
            },
            Command::Recover(cfg) => recover_main(cfg).await,
            #[cfg(target_os = "linux")]
            Command::InitKey => key_command(keycmd::init_key),
            #[cfg(target_os = "linux")]
            Command::ChangePassphrase => key_command(keycmd::change_passphrase),
        }
    })
}

/// `init-key` or `change-passphrase` on the key file of this account. Refuses root and setuid
/// runs (the file would belong to the wrong account) and a key file location that cannot be
/// known safely.
#[cfg(target_os = "linux")]
fn key_command(
    run: fn(&std::path::Path, keycmd::Ask<'_>, keycmd::Say<'_>, keycmd::Say<'_>) -> u8,
) -> u8 {
    if let Err(e) = bridge_os::ids::ProcessIds::current().check_unprivileged() {
        exit::say_error(format!(
            "refused: {e}. Run it as the account that runs the Bridge, without sudo"
        ));
        return exit::FAILED;
    }
    // Passphrases and the key are in memory from here on.
    if let Err(e) = bridge_os::process::keep_out_of_core_dumps() {
        exit::say_error(format!(
            "refused: core dumps could not be turned off ({e}). Nothing was written"
        ));
        return exit::FAILED;
    }
    let path = match bridge_daemon::config::default_key_file() {
        Ok(p) => p,
        Err(e) => {
            exit::say_error(format!("cannot place the key file: {e}"));
            return exit::FAILED;
        }
    };
    let mut ask = keycmd::ask_terminal;
    run(&path, &mut ask, &|l| exit::say(l), &|l| exit::say_error(l))
}

/// `recover`. Ctrl-C and Ctrl-Break are taken over before anything is opened, as for a start, so
/// that Windows never ends the process with `ExitProcess`. So are the close of the console, a
/// logoff and a shutdown of Windows (`exit::CloseEnd::prepare_for_recover`): without it, the
/// default handler would call `ExitProcess` while the store may be open. It ends the process
/// with code 9 after the same 4 s, unless `recover` has ended first; running it again settles
/// what it was doing.
#[cfg(windows)]
async fn recover_main(cfg: BridgeConfig) -> u8 {
    use std::io::IsTerminal;
    // Checked before anything else, so that piped input never reaches the question.
    let console = io::stdin().is_terminal() && io::stdout().is_terminal();
    if !console {
        exit::say_error(recover::NOT_A_CONSOLE);
        return exit::USAGE;
    }
    let ends = read_interrupts().and_then(|interrupts| {
        exit::CloseEnd::prepare_for_recover().map(|close| (interrupts, close))
    });
    match ends {
        // It never watches a bridge: there is none.
        Ok((interrupts, _close)) => {
            let read: recover::ReadLine = Box::new(recover::read_console_line);
            recover::run(cfg, console, interrupts, read, exit::say, exit::say_error).await
        }
        Err(e) => {
            exit::say_error(format!(
                "recover cannot start: {e}. Nothing was opened or changed"
            ));
            exit::FAILED
        }
    }
}

/// `recover` on Linux and macOS. Ctrl-C (SIGINT) is taken over before anything is opened, as for
/// a start, and so are SIGTERM and SIGHUP (`exit::CloseEnd::prepare_for_recover_with_events`,
/// with the same codes as on Windows after 20 s). Linux: the key file is unlocked first, with the
/// passphrase from the terminal (recover always has one); Ctrl-C, SIGTERM or SIGHUP at that
/// question end it at once with code 1, the terminal put back and nothing opened.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn recover_main(#[allow(unused_mut)] mut cfg: BridgeConfig) -> u8 {
    use std::io::IsTerminal;
    // Checked before anything else, so that piped input never reaches the question.
    let console = io::stdin().is_terminal() && io::stdout().is_terminal();
    if !console {
        exit::say_error(recover::NOT_A_CONSOLE);
        return exit::USAGE;
    }
    let ends = read_interrupts().and_then(|interrupts| {
        exit::CloseEnd::prepare_for_recover_with_events()
            .map(|(close, closes)| (interrupts, close, closes))
    });
    match ends {
        // It never watches a bridge: there is none.
        #[allow(unused_mut)]
        Ok((mut interrupts, _close, mut closes)) => {
            // Linux: SIGTERM or SIGHUP at the passphrase ends it at once (`unlock.rs`). The
            // receiver goes with this block; later events end it after the limit, as on Windows.
            #[cfg(target_os = "linux")]
            {
                let waits = unlock::Waits {
                    interrupts: &mut interrupts,
                    closes: Some(&mut closes),
                };
                match unlock::unlock_key(&cfg, waits, unlock::Source::Terminal).await {
                    Ok(key) => cfg.key_protector = Some(key),
                    Err(code) => return code,
                }
            }
            drop(closes);
            let read: recover::ReadLine = Box::new(recover::read_console_line);
            recover::run(cfg, console, interrupts, read, exit::say, exit::say_error).await
        }
        Err(e) => {
            exit::say_error(format!(
                "recover cannot start: {e}. Nothing was opened or changed"
            ));
            exit::FAILED
        }
    }
}

/// The store never opens on other platforms, so there is nothing to recover.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
async fn recover_main(_cfg: BridgeConfig) -> u8 {
    exit::say_error("recover is only available on Windows. Nothing was opened or changed");
    exit::FAILED
}

#[cfg(all(test, windows))]
mod exit_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use bridge_storage::test_support::TestRoot;

    /// [`run_to_end`] in this process, with commands, the interrupts, no close events, no admin
    /// server, and an end that only returns.
    #[cfg(windows)]
    fn console(
        handle: Arc<BridgeHandle>,
        lines: mpsc::Receiver<String>,
        interrupts: mpsc::Receiver<()>,
        out: impl FnMut(String) + Send + 'static,
    ) -> impl Future<Output = ShutdownView> + Send + 'static {
        let (no_closes, closes) = mpsc::unbounded_channel();
        let inputs = Inputs {
            lines: Some(lines),
            interrupts,
            closes,
        };
        async move {
            let _open = no_closes;
            run_to_end(handle, None, inputs, out, |_| {}).await
        }
    }

    fn view(sas: Option<&str>) -> PendingView {
        PendingView {
            pairing_id: "the-id".into(),
            device_name: "Pixel".into(),
            platform: "android".into(),
            sas: sas.map(|s| s.to_owned().into()),
            device_spki_fingerprint: "sha256:x".into(),
        }
    }

    /// F5: with the disk stuck, the console still reads and runs commands, including `lock` and
    /// Ctrl-C. It never reports a pending save as saved, it never gives up by itself, and
    /// `unlock` applies to the lock that was shown, not to a newer one.
    #[cfg(windows)]
    #[tokio::test]
    async fn console_stays_responsive_and_accurate_while_the_disk_is_stuck() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = TestRoot::new();
        let config = || BridgeConfig {
            data_dir: Some(dir.data()),
            record_root: Some(dir.record_root()),
            service_addr: "127.0.0.1:0".parse().unwrap(),
            pairing_addr: "127.0.0.1:0".parse().unwrap(),
            ..BridgeConfig::default()
        };
        let armed = Arc::new(AtomicBool::new(false));
        let arm = armed.clone();
        let (blocked_tx, mut blocked) = mpsc::unbounded_channel();
        let (release, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Mutex::new(release_rx);
        let handle = Bridge::start_with_store(config(), |o| {
            o.fault_hook = Some(Arc::new(move |p| {
                if p == bridge_storage::FaultPoint::BeforeCommit
                    && arm.swap(false, Ordering::SeqCst)
                {
                    let _ = blocked_tx.send(());
                    let _ = release_rx.lock().unwrap().recv();
                }
                Ok(())
            }));
        })
        .await;
        let handle = handle.unwrap();
        armed.store(true, Ordering::SeqCst);

        let (lines, lines_rx) = mpsc::channel(16);
        let (interrupt, interrupts) = mpsc::channel(4);
        let (out, mut output) = mpsc::unbounded_channel::<String>();
        let handle = Arc::new(handle);
        let console = tokio::spawn(console(handle, lines_rx, interrupts, move |text| {
            let _ = out.send(text);
        }));
        // Returns the output up to and including the first text that contains `wanted`.
        let mut expect = async |wanted: &str| {
            let mut seen = String::new();
            loop {
                let next = tokio::time::timeout(Duration::from_secs(10), output.recv());
                let Ok(Some(text)) = next.await else {
                    panic!("no {wanted:?} after: {seen}");
                };
                seen += &format!("{text}\n");
                if text.contains(wanted) {
                    return seen;
                }
            }
        };
        let send = async |line: &str| lines.send(line.to_string()).await.unwrap();

        send("lock").await;
        expect("emergency lock: 0 connection(s) cut\n  LOCKED NOW (lock #1)").await;
        blocked.recv().await.unwrap();
        // Waits in the storage queue behind the stuck write.
        send("audit").await;
        send("lock").await;
        expect("LOCKED NOW (lock #2)").await;
        send("unlock").await;
        // Refused before it started (slice 3): the lock is still being saved.
        let text = expect("unlock failed: not started: the lock is still being saved").await;
        assert!(text.contains("(lock #2;"), "{text}");
        send("end-of-output").await;
        let text = expect("earlier result(s) come first").await;
        assert!(!text.contains("commands: "), "the marker came too early");
        send("help").await;
        expect("commands: ").await;
        send("status").await;
        expect("STILL BEING SAVED").await;
        for _ in 0..2 {
            interrupt.send(()).await.unwrap();
            let text = expect("shutting down").await;
            assert!(text.contains("emergency lock: still being saved"), "{text}");
            assert!(!text.contains(": saved"), "{text}");
        }
        send("lock").await;
        expect("LOCKED NOW (lock #3)").await;
        assert!(!console.is_finished(), "gave up on an unsaved lock");

        release.send(()).unwrap();
        let text = expect("shutdown complete: everything is saved").await;
        for n in 1..=3 {
            assert!(
                text.contains(&format!("emergency lock #{n}: saved")),
                "{text}"
            );
        }
        let marker = text.find("commands: ").expect("the marker never came");
        assert!(!text[marker..].contains("lock #"), "{text}");
        let view = tokio::time::timeout(Duration::from_secs(10), console).await;
        assert_eq!(view.unwrap().unwrap().phase, ShutdownPhase::Closed);
        let h = Bridge::start(config()).await.unwrap();
        assert!(h.is_emergency_locked());
        h.shutdown().await;
    }

    /// The exit code and the last text come from the view taken right before the end, never from
    /// the one that first showed that the shutdown is over. Here a lock arrives in between, while
    /// the console waits for the result of an earlier command, so the end is 5 and not 0.
    #[cfg(windows)]
    #[tokio::test]
    async fn the_exit_code_comes_from_the_last_view() {
        use bridge_daemon::HookPoint;

        let dir = TestRoot::new();
        let config = BridgeConfig {
            data_dir: Some(dir.data()),
            record_root: Some(dir.record_root()),
            service_addr: "127.0.0.1:0".parse().unwrap(),
            pairing_addr: "127.0.0.1:0".parse().unwrap(),
            ..BridgeConfig::default()
        };
        let handle = Arc::new(Bridge::start(config).await.unwrap());
        // A read that does not hold up the shutdown, so its result comes after the close.
        let read = handle.hooks().pause_next(HookPoint::Read);
        let mut release = Some(read.release);
        let late = handle.clone();
        // The late lock, so that the test can wait for its answer explicitly.
        let (applied_tx, applied_rx) = std::sync::mpsc::channel();
        let (lines, lines_rx) = mpsc::channel(16);
        let (interrupt, interrupts) = mpsc::channel(4);
        let (out, mut output) = mpsc::unbounded_channel::<String>();
        let console = console(handle.clone(), lines_rx, interrupts, move |text: String| {
            // Printed only after the console has seen a view that is over.
            if text.starts_with("the store has closed. Showing the results") {
                let _ = applied_tx.send(late.lock_now());
                drop(release.take());
            }
            let _ = out.send(text);
        });
        let console = tokio::spawn(console);
        lines.send("audit".into()).await.unwrap();
        let reached = tokio::time::timeout(Duration::from_secs(10), read.reached);
        reached.await.unwrap().unwrap();
        // Ctrl-C: a normal shutdown.
        interrupt.send(()).await.unwrap();
        let view = tokio::time::timeout(Duration::from_secs(60), console).await;
        let view = view.unwrap().unwrap();
        let mut text = String::new();
        while let Ok(line) = output.try_recv() {
            text += &format!("{line}\n");
        }
        assert_eq!(view.phase, ShutdownPhase::ClosedUnsaved, "{text}");
        assert_eq!(exit_code(&view), exit::UNSAVED, "{text}");
        let ending = text.rfind("shutdown complete").unwrap();
        let ending = &text[ending..];
        assert!(ending.contains("came too late to be saved"), "{text}");
        assert!(ending.contains("emergency lock: NOT SAVED"), "{text}");
        assert!(text.contains("of 1 earlier command(s)"), "{text}");
        assert!(text.contains("cannot read the audit log"), "{text}");
        assert!(!text.contains("everything is saved"), "{text}");
        // The late lock's own answer: it came after the close, so it was not saved, and the
        // console ended only once that was settled (the final view is over).
        let applied = applied_rx.try_recv().expect("the late lock was never made");
        let answer = tokio::time::timeout(Duration::from_secs(10), applied.saved()).await;
        assert!(answer.expect("the late lock never got an answer").is_err());
    }

    /// A30.5: the end of the commands' input only turns the commands off. It never starts a
    /// shutdown; Ctrl-C still does.
    #[cfg(windows)]
    #[tokio::test]
    async fn the_end_of_input_never_shuts_down() {
        let dir = TestRoot::new();
        let config = BridgeConfig {
            data_dir: Some(dir.data()),
            record_root: Some(dir.record_root()),
            service_addr: "127.0.0.1:0".parse().unwrap(),
            pairing_addr: "127.0.0.1:0".parse().unwrap(),
            ..BridgeConfig::default()
        };
        let handle = Arc::new(Bridge::start(config).await.unwrap());
        let (lines, lines_rx) = mpsc::channel(16);
        let (interrupt, interrupts) = mpsc::channel(4);
        let (out, mut output) = mpsc::unbounded_channel::<String>();
        let run = console(handle.clone(), lines_rx, interrupts, move |text| {
            let _ = out.send(text);
        });
        let run = tokio::spawn(run);
        drop(lines);
        loop {
            let next = tokio::time::timeout(Duration::from_secs(10), output.recv());
            if next.await.unwrap().unwrap().contains("the input has ended") {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(handle.shutdown_view().phase, ShutdownPhase::Running);
        assert!(!run.is_finished());
        interrupt.send(()).await.unwrap();
        let view = tokio::time::timeout(Duration::from_secs(30), run).await;
        assert_eq!(view.unwrap().unwrap().phase, ShutdownPhase::Closed);
    }

    /// A31: a poisoned state says that it cannot be trusted, whatever else it shows.
    #[cfg(windows)]
    #[tokio::test]
    async fn the_lock_text_says_when_it_cannot_be_trusted() {
        let dir = TestRoot::new();
        let config = BridgeConfig {
            data_dir: Some(dir.data()),
            record_root: Some(dir.record_root()),
            service_addr: "127.0.0.1:0".parse().unwrap(),
            pairing_addr: "127.0.0.1:0".parse().unwrap(),
            ..BridgeConfig::default()
        };
        let handle = Bridge::start(config).await.unwrap();
        let real = handle.lock_view();
        handle.shutdown().await;
        let lock = |save: Option<SaveState>, poisoned| LockView {
            locked: save.is_some(),
            save,
            poisoned,
            ..real
        };
        let warning = "THIS STATE CANNOT BE TRUSTED";
        for save in [None, Some(SaveState::Saved), Some(SaveState::Pending)] {
            assert!(!lock_text(&lock(save, false)).contains(warning));
            let text = lock_text(&lock(save, true));
            assert!(
                text.contains(warning) && text.contains(NETWORK_FIRST),
                "{text}"
            );
        }
        assert_eq!(lock_text(&lock(None, false)), "not locked");
    }

    /// Code 7 has two texts. Only missing audit entries of rejections, with saving never stopped:
    /// the locks, revocations and devices are saved, and nothing says that the next start may be
    /// refused or that they must be checked. Saving stopped, alone or together with missing
    /// entries: the full warning. Both put the network first.
    #[test]
    fn code_7_tells_missing_audit_entries_apart_from_stopped_saving() {
        let audit_only = "SOME AUDIT ENTRIES OF REJECTED PAIRINGS ARE MISSING OR MAY BE MISSING";
        let full = "SOME RECORDS OF THIS RUN MAY NOT HAVE BEEN SAVED";
        for (stopped, missing, maybe) in [
            (false, 1, 0),
            (false, 0, 1),
            (false, 2, 3),
            (true, 0, 0),
            (true, 1, 0),
            (true, 0, 1),
        ] {
            let mut view = empty_view(ShutdownPhase::ClosedSavingFailed);
            view.saving_stopped = stopped;
            view.missed_rejections = MissedRejections {
                missing,
                uncertain: maybe,
            };
            let text = shutdown_text(&view);
            let case = format!("{stopped} {missing} {maybe}");
            assert_eq!(exit_code(&view), exit::SAVING_FAILED, "{case}");
            assert_eq!(text.contains(audit_only), !stopped, "{case}: {text}");
            assert_eq!(text.contains(full), stopped, "{case}: {text}");
            let warned = ["next start may be refused", "('devices')", "('status')"];
            for part in warned {
                assert_eq!(text.contains(part), stopped, "{case}: {part}: {text}");
            }
            let reason = match (stopped, missing + maybe > 0) {
                (true, true) => Some("an error stopped all saving, and audit entries"),
                (true, false) => Some("SAVED: an error stopped all saving. "),
                _ => None,
            };
            if let Some(reason) = reason {
                assert!(text.contains(reason), "{case}: {text}");
            } else {
                let saved = "every lock, revocation and approval in effect is saved";
                assert!(!text.contains("every approved device"), "{case}: {text}");
                assert!(text.contains(saved), "{case}: {text}");
                assert!(
                    text.contains("missing from the audit log"),
                    "{case}: {text}"
                );
            }
            let network = text.find(NETWORK_FIRST).unwrap();
            assert!(!text[..network].to_lowercase().contains("start"), "{text}");
        }
    }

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

    /// Every phase with every combination of unsaved, uncertain, unprotected, permanent, missing
    /// audit entries and a failed shutdown task, even the ones that cannot happen. Forced (3)
    /// comes first, then unsaved or uncertain (5), then failed saving (7), and only then the
    /// protection (6). The code and the text always agree, and both are clean only with nothing
    /// at all. Nothing promises that the next start works, and code 4 never comes back.
    #[test]
    fn exit_codes_and_texts_tell_the_endings_apart() {
        use ShutdownPhase::*;
        let phases = [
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
        ];
        let mut codes = std::collections::BTreeMap::new();
        for phase in phases {
            for bits in 0..256 {
                let [
                    unsaved,
                    uncertain,
                    behind,
                    warning,
                    stopped,
                    missing,
                    maybe,
                    failed,
                ] = [1, 2, 4, 8, 16, 32, 64, 128].map(|bit| bits & bit != 0);
                let mut view = empty_view(phase);
                if unsaved {
                    view.unsaved = vec![(SaveItem::EmergencyLock, SaveState::NotSaved)];
                }
                if warning {
                    let device_id = "d".into();
                    view.warnings = vec![SaveItem::Revocation { device_id }];
                }
                (view.uncertain, view.saving_stopped) = (uncertain, stopped);
                view.protection_behind = behind;
                view.missed_rejections.missing = missing.into();
                view.missed_rejections.uncertain = maybe.into();
                view.shutdown_failed = failed;
                let closed = matches!(
                    phase,
                    Closed | ClosedProtectionBehind | ClosedSavingFailed | ClosedUnsaved
                );
                let lost = uncertain || failed || phase == ClosedUnsaved;
                let saving_failed = stopped || missing || maybe || phase == ClosedSavingFailed;
                let expected = if phase == Forced {
                    exit::FORCED
                } else if phase == Abandoned || unsaved || (closed && lost) {
                    exit::UNSAVED
                } else if !closed {
                    exit::FAILED
                } else if saving_failed {
                    exit::SAVING_FAILED
                } else if behind || warning || phase == ClosedProtectionBehind {
                    exit::PROTECTION_BEHIND
                } else {
                    exit::OK
                };
                let case = format!("{phase:?} {bits:08b}");
                assert_eq!(exit_code(&view), expected, "{case}");
                *codes.entry(expected).or_insert(0) += 1;

                let text = shutdown_text(&view);
                let has = |part: &str| text.contains(part);
                let clean = expected == exit::OK;
                let claim = text.replace("not everything is saved", "");
                assert_eq!(
                    claim.contains("everything is saved"),
                    clean,
                    "{case}: {text}"
                );
                let behind_end = expected == exit::PROTECTION_BEHIND;
                let saved_but = "every lock and revocation in effect is saved in the database, \
                                 BUT THE ROLLBACK PROTECTION WAS NOT UPDATED for a change";
                assert_eq!(has(saved_but), behind_end, "{case}: {text}");
                assert!(
                    !has("the last change is saved in the database"),
                    "{case}: {text}"
                );
                let failed_end = expected == exit::SAVING_FAILED;
                // Saving never stopped, and only audit entries are missing or may be.
                let audit_only = failed_end && !stopped && (missing || maybe);
                let some = "SOME RECORDS OF THIS RUN MAY NOT HAVE BEEN SAVED";
                assert_eq!(has(some), failed_end && !audit_only, "{case}: {text}");
                let audit_head =
                    "SOME AUDIT ENTRIES OF REJECTED PAIRINGS ARE MISSING OR MAY BE MISSING";
                assert_eq!(has(audit_head), audit_only, "{case}: {text}");
                if failed_end && !audit_only {
                    for advice in [
                        "check the device list ('devices') and the emergency lock ('status')",
                        "The next start may be refused",
                    ] {
                        assert!(has(advice), "{case}: {advice}: {text}");
                    }
                }
                if audit_only {
                    let saved = "Saving never stopped: every lock, revocation and approval in \
                                 effect is saved";
                    // A29 1.4: nothing more than the conditions guarantee.
                    assert!(!has("approved device"), "{case}: {text}");
                    assert!(has(saved), "{case}: {text}");
                    for wrong in ["'devices'", "'status'", "check the device"] {
                        assert!(!has(wrong), "{case}: {wrong}: {text}");
                    }
                    // Only a protection that is behind may say that.
                    let refused = has("next start may be refused");
                    assert_eq!(refused, behind || warning, "{case}: {text}");
                }
                // Every end with 3, 5 or 7 says first that the network must go, before it
                // mentions starting or restarting at all, and points to docs/RECOVERY.md.
                let advised = [exit::FORCED, exit::UNSAVED, exit::SAVING_FAILED];
                if phase.is_over() && advised.contains(&expected) {
                    let at = text.find(NETWORK_FIRST);
                    let at = at.unwrap_or_else(|| panic!("{case}: no network advice: {text}"));
                    let before = text[..at].to_lowercase();
                    assert!(!before.contains("start"), "{case}: {text}");
                    assert!(text[at..].contains("docs/RECOVERY.md"), "{case}: {text}");
                    assert!(has("CLIs that are running can keep working"), "{case}");
                }
                assert_eq!(has("SHUTDOWN WAS FORCED"), phase == Forced, "{case}");
                assert_eq!(has("SHUTDOWN WAS ABANDONED"), phase == Abandoned, "{case}");
                assert_eq!(has("emergency lock: NOT SAVED"), unsaved, "{case}");
                assert_eq!(has("UNCERTAIN"), uncertain, "{case}: {text}");
                assert_eq!(has("NOTHING CAN BE SAVED ANY MORE"), stopped, "{case}");
                let audit = has("missing from the audit log");
                assert_eq!(audit, missing || maybe, "{case}: {text}");
                let stopped_task = has("SHUTDOWN STOPPED BY AN INTERNAL ERROR");
                assert_eq!(stopped_task, failed && !phase.is_over(), "{case}: {text}");
                if behind || warning || behind_end {
                    assert!(has("next start may be refused"), "{case}: {text}");
                    assert!(has("do not replace it with an older copy"), "{text}");
                }
                for promise in ["will start", "next start works", "EXITING WITHOUT"] {
                    assert!(!has(promise), "{case}: {text}");
                }
                if phase == Forced || phase == Abandoned {
                    // "NOT SAVED" and "BE SAVED" are no claims that something is.
                    assert!(!has(": saved") && !has("saved, but"), "{case}: {text}");
                }
            }
        }
        let expected = [0, 1, 3, 5, 6, 7];
        assert!(codes.keys().copied().eq(expected), "{codes:?}");
        let all = [
            exit::OK,
            exit::FAILED,
            exit::USAGE,
            exit::FORCED,
            exit::UNSAVED,
            exit::PROTECTION_BEHIND,
            exit::SAVING_FAILED,
            exit::NOT_CONFIRMED,
            exit::NOT_FINISHED,
            exit::NOTHING_TO_DO,
            exit::REVIEW_REQUIRED,
            exit::PANICKED,
        ];
        assert_eq!(
            all,
            [0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 101],
            "4 must never be used again, and no code has two names"
        );

        let mut missed = MissedRejections::default();
        assert_eq!(missed_text(&missed), "");
        missed.missing = 2;
        assert!(missed_text(&missed).contains("2 rejection(s)"));
    }

    /// A29 4.2: the shared table of endings (docs/design/shutdown-endings.json, made for the admin
    /// protocol). Its `about` says that `unclearRows` are states that a daemon never sends, and
    /// that this test skips them. Every other row goes through the console's real decision:
    /// `ending`, the audit-only text, `exit_code`, and `final_view`, which never ends with a view
    /// that is not over. The views are built with [`empty_view`]: most rows (every phase before
    /// the end, and every closed phase with flags that contradict it, such as `closed` with
    /// `unsaved`) cannot come from the real `Saves`, which derives the phase from the flags.
    /// `saves.rs` checks the real ends against the same table.
    #[test]
    fn every_row_of_the_shared_table_of_endings_matches_the_daemon() {
        use ShutdownPhase::*;
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/design/shutdown-endings.json"
        );
        let table: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(table["version"], 1);
        let about = table["about"].as_str().unwrap();
        assert!(
            about.contains("unclearRows") && about.contains("daemon's test skips them"),
            "{about}"
        );
        assert!(!table["unclearRows"].as_array().unwrap().is_empty());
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
            // The console ends only with a view that is over, and takes the ending and the code
            // from that view. Before the end there is neither: it waits again.
            let last = final_view(v.clone());
            let got = match last.as_ref().map(ending) {
                None => "none",
                Some(Ending::Forced) => "forced",
                Some(Ending::Abandoned) => "abandoned",
                Some(Ending::Unsaved) => "unsaved",
                Some(Ending::SavingFailed) if only_audit_entries_missing(&v) => "auditEntriesOnly",
                Some(Ending::SavingFailed) => "savingFailed",
                Some(Ending::ProtectionBehind) => "protectionBehind",
                Some(Ending::Clean) => "clean",
                Some(Ending::NotOver) => panic!("an end that is not over: {row}"),
            };
            assert_eq!(got, row["ending"].as_str().unwrap(), "{row}");
            let code = last.map(|last| u64::from(exit_code(&last)));
            assert_eq!(code, row["exitCode"].as_u64(), "{row}");
            assert_eq!(code.is_none(), got == "none", "{row}");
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

    /// A29 1.1: the console ends only with a view that is over. Any other final view sends it back
    /// to waiting. (The real `Saves` admits nothing once the store has closed, so a final view that
    /// is not over cannot be produced through it; this is the decision itself.)
    #[test]
    fn the_console_never_ends_with_a_view_that_is_not_over() {
        use ShutdownPhase::*;
        for phase in [Running, Draining, BlockedUnsaved, Closing] {
            let mut view = empty_view(phase);
            view.store_closed = true;
            assert_eq!(final_view(view), None, "{phase:?}");
        }
        for phase in [
            Closed,
            ClosedProtectionBehind,
            ClosedSavingFailed,
            ClosedUnsaved,
            Forced,
        ] {
            let view = empty_view(phase);
            assert_eq!(final_view(view.clone()), Some(view), "{phase:?}");
        }
    }

    /// What the owner is told when something cannot be saved or cannot end: the network comes
    /// before any stop or restart, running CLIs keep working, Task Manager is not a safe way
    /// out, and a restart fixes nothing. The store's own permanent errors say the same.
    #[test]
    fn the_advice_puts_the_network_first_and_never_a_restart() {
        use bridge_storage::{StoreCause, StoreError};
        let mut view = empty_view(ShutdownPhase::BlockedUnsaved);
        view.unsaved = vec![(SaveItem::EmergencyLock, SaveState::NotSaved)];
        view.exit_blockers = vec![ExitBlocker::Unsaved, ExitBlocker::SavingStopped];
        view.saving_stopped = true;
        let blocked = shutdown_text(&view);
        assert!(blocked.contains("A restart does not fix the cause"));
        #[cfg(windows)]
        assert!(blocked.contains("Task Manager is not a safe way out"));
        #[cfg(not(windows))]
        assert!(blocked.contains("Killing it (kill -9) is not a safe way out"));
        let permanent = StoreError::NotSaved(StoreCause::permanent("test")).to_string();
        assert!(permanent.contains("Trying again will not help"));
        assert!(permanent.contains("next start may be refused"));
        for text in [&blocked, &permanent] {
            let network = text.find("disconnect this PC from the network");
            let network = network.unwrap_or_else(|| panic!("{text}"));
            let stop = text.find("Before you stop or restart anything");
            assert!(stop.is_some_and(|stop| stop < network), "{text}");
            assert!(text[network..].contains("CLIs"), "{text}");
            for bad in ["stop the Bridge and", "then restart", "Restart the Bridge"] {
                assert!(!text.contains(bad), "{bad}: {text}");
            }
        }
        let temporary = StoreError::NotSaved(StoreCause::temporary("test")).to_string();
        assert!(!temporary.contains("will not help"), "{temporary}");
    }

    /// Every text that says that the Bridge cannot exit yet warns that closing the window,
    /// logging off or shutting down Windows is no way out, and none suggests it. Those start a
    /// shutdown, and if it has not finished within 4 s, the Bridge ends itself with code 5
    /// (A30-가), so what is unsaved may be lost.
    #[test]
    fn closing_the_window_is_never_offered_as_a_way_out() {
        use ExitBlocker::*;
        #[cfg(windows)]
        let warning = "Closing this window, logging off or shutting down Windows is not a safe \
                       way out either: the Bridge then tries to shut down, but if that has not \
                       finished within 4 s, it ends itself with code 5, and unsaved locks and \
                       revocations may be lost";
        #[cfg(not(windows))]
        let warning = "Stopping the service, closing the terminal or shutting the system down \
                       (SIGTERM or SIGHUP) is not a safe way out either: the Bridge then tries \
                       to shut down, but if that has not finished within 20 s, it ends itself \
                       with code 5, and unsaved locks and revocations may be lost";
        let short = "This console cannot force an exit, and closing this window is no safe way \
                     out either";
        let blockers = [
            OperationsRunning,
            Unsaved,
            SavingStopped,
            ShutdownFailed,
            StoreClosing,
            AuditEntriesRunning,
            WritesRunning,
            StoreUnsettled,
        ];
        for phase in [
            ShutdownPhase::Draining,
            ShutdownPhase::BlockedUnsaved,
            ShutdownPhase::Closing,
        ] {
            for why in blockers {
                for (stopped, failed) in [(false, false), (true, false), (false, true)] {
                    let mut view = empty_view(phase);
                    view.exit_blockers = vec![why];
                    (view.saving_stopped, view.shutdown_failed) = (stopped, failed);
                    let text = shutdown_text(&view);
                    let case = format!("{phase:?} {why:?} {stopped} {failed}");
                    assert_eq!(text.matches(warning).count(), 1, "{case}: {text}");
                    let says_so = phase == ShutdownPhase::BlockedUnsaved || failed;
                    assert_eq!(text.contains(short), says_so, "{case}: {text}");
                    let lower = text.to_lowercase();
                    for offer in ["close this window", "close the window", "log off to"] {
                        assert!(!lower.contains(offer), "{case}: {text}");
                    }
                }
            }
        }
        // The line that says that the console cannot force an exit always has the warning.
        let mut blocked = empty_view(ShutdownPhase::BlockedUnsaved);
        for stopped in [false, true] {
            blocked.saving_stopped = stopped;
            let text = shutdown_text(&blocked);
            let line = text.find("This console cannot force an exit").unwrap();
            assert!(text[line..].starts_with(short), "{text}");
        }
    }

    /// A shutdown task that stopped never looks as if the store were being waited for, and the
    /// text says what happened. Once the store has closed, the text never says that it is being
    /// closed.
    #[test]
    fn a_failed_shutdown_and_a_closed_store_are_shown_as_they_are() {
        let mut view = empty_view(ShutdownPhase::Closing);
        view.exit_blockers = vec![ExitBlocker::ShutdownFailed];
        view.shutdown_failed = true;
        let text = shutdown_text(&view);
        assert!(
            text.contains("SHUTDOWN STOPPED BY AN INTERNAL ERROR"),
            "{text}"
        );
        assert!(
            text.contains(blocker_text(ExitBlocker::ShutdownFailed)),
            "{text}"
        );
        for wrong in [
            "may be stuck",
            "closing the store",
            "Closing the store",
            "waits for it",
        ] {
            assert!(!text.contains(wrong), "{wrong}: {text}");
        }

        let mut view = empty_view(ShutdownPhase::Closing);
        view.store_closed = true;
        view.exit_blockers = vec![ExitBlocker::OperationsRunning];
        let text = shutdown_text(&view);
        assert!(text.contains("the store has closed"), "{text}");
        assert!(!text.to_lowercase().contains("closing the store"), "{text}");
    }

    /// F1 and F3: the console names each kind of operation and each reason differently, says how
    /// long the oldest one has been waiting, and what ending it in Task Manager means. With
    /// nothing running and no reason, it says nothing about any of this.
    #[test]
    fn the_console_explains_why_it_cannot_exit() {
        use ExitBlocker::*;
        let long_ago = tokio::time::Instant::now() - Duration::from_secs(90);
        let kinds = [
            OperationKind::Approval,
            OperationKind::UpdateRecord,
            OperationKind::Unlock,
            OperationKind::LockSave,
            OperationKind::RevocationSave,
            OperationKind::ShutdownRetry,
            OperationKind::RejectionRecord,
            OperationKind::ConfigSave,
        ];
        let mut view = ShutdownView {
            exit_blockers: vec![
                OperationsRunning,
                Unsaved,
                SavingStopped,
                ShutdownFailed,
                StoreClosing,
                AuditEntriesRunning,
                WritesRunning,
                StoreUnsettled,
            ],
            operations: kinds
                .map(|kind| bridge_daemon::RunningOperations {
                    kind,
                    count: 2,
                    oldest: long_ago,
                })
                .to_vec(),
            oldest_read: Some(long_ago + Duration::from_secs(5)),
            running_operations: 16,
            running_reads: 1,
            unsaved_revision: 123_456_789,
            ..empty_view(ShutdownPhase::Closing)
        };
        let text = shutdown_text(&view);
        for kind in kinds {
            assert!(
                text.contains(&format!("2 x {}\n", operation_text(kind))),
                "{text}"
            );
        }
        assert!(text.contains("1 x read of the store"), "{text}");
        assert!(text.contains("waiting for 9"), "{text}");
        for why in &view.exit_blockers {
            assert_eq!(
                text.matches(blocker_text(*why)).count(),
                1,
                "{why:?}: {text}"
            );
        }
        #[cfg(windows)]
        assert!(text.contains("Task Manager"), "{text}");
        #[cfg(not(windows))]
        assert!(text.contains("kill -9"), "{text}");
        assert!(!text.contains("123456789"), "{text}");
        assert_eq!(blockers_text(&view).matches("\n  - ").count(), 8);

        view.exit_blockers.clear();
        view.operations.clear();
        (view.oldest_read, view.running_reads) = (None, 0);
        let text = shutdown_text(&view);
        assert!(
            !text.contains("cannot exit") && !text.contains("running"),
            "{text}"
        );

        // With something unsaved, only a permanent error rules out saving it again.
        view.phase = ShutdownPhase::BlockedUnsaved;
        assert!(shutdown_text(&view).contains("to save it again"));
        view.saving_stopped = true;
        let text = shutdown_text(&view);
        assert!(
            !text.contains("to save it again") && text.contains("does not help"),
            "{text}"
        );
    }

    /// SEC-PAIR-11: the console suggests `approve` only once there is a code, and then tells the
    /// owner to check it on the phone first.
    #[test]
    fn approve_is_suggested_only_after_the_reveal() {
        assert!(!HELP.contains("approve"));
        let before = pending_text(&view(None));
        assert!(!before.to_lowercase().contains("approv"), "{before}");
        assert!(!before.contains("Code:"), "{before}");
        assert!(before.contains("reject the-id"), "{before}");

        let after = pending_text(&view(Some("012345")));
        let at = |s: &str| after.find(s).unwrap_or_else(|| panic!("{s:?} in {after}"));
        assert!(at("012345") < at("Type this code into your phone"));
        assert!(at("phone shows that the code matches") < at("approve the-id"));
        at("reject the-id");
    }
}
