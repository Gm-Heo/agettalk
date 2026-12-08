//! **The only ways this program ends.** Nothing else in the daemon may end the process, and a
//! test checks the source for that. `main` cannot return, and [`run`] catches a panic, so neither
//! can leave `main` some other way.
//!
//! Every end goes through [`terminate`], which calls `TerminateProcess` on this process. It runs
//! **no C exit handlers, no DLL detach code and no Rust destructors**. Microsoft documents that
//! it stops all threads, that a process that terminates itself does not continue, and that DLLs
//! are not notified. It recommends this instead of `ExitProcess` if the state of any thread is
//! not known. That is always so here: the thread that reads the console may be in a read.
//!
//! What the other ways would do (checked in the linked `libstd` of Rust 1.100.1 and the source of
//! the CRT; see ADR-0004 for details and what is not proven):
//! * Returning from `main`, also after a panic, calls the CRT's `exit`. It runs the `atexit`
//!   handlers. SQLCipher has registered one that frees memory that its worker may be using. A
//!   panic or a failed start used to end this way.
//! * `std::process::exit` first flushes stdout, **without a limit**, and then calls
//!   `ExitProcess`. The program links the CRT as a DLL, so that runs no `atexit` handlers, but it
//!   does run the detach code of all DLLs, after all other threads were stopped wherever they
//!   were. Microsoft warns that this can deadlock.
//! * Without a handler, Windows ends the process with `ExitProcess` on Ctrl-C and Ctrl-Break.
//!   So `main` takes both over before it opens anything.
//!
//! **What happens to the store** when the process ends:
//! * After any end that was not forced or abandoned, [`end`] is called. For `Closed`,
//!   `ClosedProtectionBehind`, `ClosedSavingFailed` and `ClosedUnsaved`, the storage worker's
//!   thread has ended before,
//!   because `StoreHandle::close` waits for it. The same goes for a failed start. So nothing is
//!   using SQLCipher. After a panic in `main`, the worker may still be running, as below.
//! * A forced shutdown may stop the worker anywhere, and so may an abandoned one (A30-가: the
//!   owner ended a shutdown that could not finish, with nothing unsaved; code 5 after
//!   [`FORCED_OUTPUT_LIMIT`], from the same exit thread). Windows first waits until its pending
//!   I/O is completed or cancelled. What is on disk then is one of the states that an interrupted
//!   process leaves, and the next start handles those: see the write order in ADR-0004. Memory
//!   that holds keys is freed, but not wiped first.
//! * **Not proven:** the end of I/O that a driver never completes. Then the process may stay, and
//!   keep `bridge.lock`, although it runs no code any more. A power loss is not covered either.
//! * Closing the console window, logging off and shutting down Windows (A30-가): [`CloseEnd`]
//!   takes these console events over before anything is opened. Each starts a graceful shutdown.
//!   If the shutdown has ended within [`CLOSE_LIMIT`] (4 s), `main` ends the process with its
//!   normal code and text, as for any other shutdown. If not, the handler ends the process itself
//!   with [`UNSAVED`] (5), or [`FORCED`] if a forced shutdown was committed meanwhile (also while
//!   its text was written: it looks again right before the end), after at most
//!   [`CLOSE_OUTPUT_LIMIT`] for its text. That is an end **without the owner's
//!   confirmation**, the one exception to A14 that the owner decided (A30-가): unsaved locks and
//!   revocations may be lost, and a write may be interrupted, as with Task Manager, but with a
//!   code and a text. Windows itself would end the process about 5 s after the event. The text
//!   may be cut off or lost: the console is going away, and nothing waits for it.
//!   **Not covered:** a GUI that started the daemon without a console sends none of these events;
//!   and Microsoft documents that logoff and shutdown events only reach services, so an
//!   interactive console process may be ended without any event at sign-out.
//! * Ctrl-C and Ctrl-Break are taken over before the store is opened, but read only once the
//!   start has returned. **While a start is stuck, they do nothing**; that is safer than
//!   `ExitProcess` in the middle of a write. A close of the window, a logoff or a shutdown of
//!   Windows still ends a stuck start: after [`CLOSE_LIMIT`], with code 5 and
//!   [`CLOSE_START_TEXT`], which says that how far the start had got is not known. Otherwise only
//!   Task Manager ends it, with an unknown result.
//! * `agettalk-bridge recover` takes the same three events over
//!   ([`CloseEnd::prepare_for_recover`]): without that, the default handler would call `ExitProcess` while its store may be open.
//!   After [`CLOSE_LIMIT`] it ends with [`NOT_CONFIRMED`] (8) and [`RECOVER_CLOSE_TEXT`] (it was
//!   inspecting or waiting at its question: not confirmed, nothing changed) or, once the answer
//!   was read, [`NOT_FINISHED`] (9) and [`RECOVER_FORGET_CLOSE_TEXT`] (FORGET may not have
//!   finished). Running `recover` again settles what it was doing.
//!
//! **Linux and macOS** (design unix-bridge.md W17, W18, D5): [`terminate`] calls `_exit`, which
//! likewise runs no `atexit` handlers and no destructors. SIGINT is an interrupt, like Ctrl-C.
//! SIGTERM and SIGHUP take the place of the three console events, with [`CLOSE_LIMIT`] of 20 s
//! and the same codes; the texts name the signals instead. While the start, or `recover` (Linux),
//! waits for the key's passphrase, nothing is open yet: an interrupt or a signal then ends it at
//! once with [`FAILED`], after the terminal's settings are put back and a half-typed passphrase is
//! discarded. Every end after [`CLOSE_LIMIT`] puts a waiting prompt's terminal back as well.

use std::io::{self, Write};
use std::mem::ManuallyDrop;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc;
use std::time::Duration;

use bridge_daemon::ShutdownWatch;

// The codes of a shutdown's end (0, 3, 5, 6 and 7) are decided in the library, together with the
// ending itself, so that the console and the admin server use the same ones. 4 is never used.
pub use bridge_daemon::ending::{FORCED, OK, UNSAVED};
// Outside the tests, only the library's `Ending::exit_code` uses these.
#[cfg(test)]
pub use bridge_daemon::ending::{PROTECTION_BEHIND, SAVING_FAILED};
/// The Bridge did not start, or its shutdown is not over.
pub const FAILED: u8 = 1;
pub const USAGE: u8 = 2;
// 8 to 11 are only for `agettalk-bridge recover`, which never starts the Bridge. 3, 5, 6 and 7 are
// endings of a running Bridge, so `recover` never uses them. It uses 0 only after `FORGET`
// finished, 1 when it could not decide or the start is refused with the same error, and 2 for a
// wrong command line or no console.
/// `recover`: `FORGET` was offered, but the owner did not type exactly its code, input ended, or
/// Ctrl-C came first. Also after a close of the console, a logoff or a shutdown of Windows while
/// `recover` was still inspecting or waiting at its question ([`recover_forget_started`] not
/// called yet). Nothing was changed.
pub const NOT_CONFIRMED: u8 = 8;
/// `recover`: `FORGET` was confirmed but did not finish. Nothing was deleted, or the outcome is
/// unknown; the text says which. Running `recover` again settles it. Also after a close of the
/// console, a logoff or a shutdown of Windows that `recover` did not finish within
/// [`CLOSE_LIMIT`], once the answer was read ([`recover_forget_started`], [`CloseEnd`]).
pub const NOT_FINISHED: u8 = 9;
/// `recover`: there is nothing to recover. A normal start does what is needed.
pub const NOTHING_TO_DO: u8 = 10;
/// `recover`: a start needs the owner's review, and `recover` cannot change that here. What can
/// help depends on the reason, and `recover` printed it: the newest copy, or only starting over
/// (move the data directory away and run `recover` again). Nothing was changed.
pub const REVIEW_REQUIRED: u8 = 11;
/// `main` panicked, so nothing is known about what was saved. Rust uses the same code.
pub const PANICKED: u8 = 101;

/// How long a forced shutdown may still take for its output, once it was decided. Less than the
/// 1.5 s that the design allows, so that its reply can still be sent. A console that is stuck
/// must not hold it up.
pub const FORCED_OUTPUT_LIMIT: Duration = Duration::from_secs(1);

/// Print a line. Unlike `println!`, this never panics: if the console is gone, the Bridge must
/// not stop because of it. But it waits for a console that is stuck.
pub fn say(text: impl AsRef<str>) {
    let _ = writeln!(io::stdout(), "{}", text.as_ref());
}

/// Like [`say`], for errors.
/// Also into the log file of a GUI-started Bridge, whose standard error goes nowhere, if the file
/// is free right now (`logging::note_error` never waits).
pub fn say_error(text: impl AsRef<str>) {
    let _ = writeln!(io::stderr(), "agettalk-bridge: {}", text.as_ref());
    bridge_daemon::logging::note_error(text.as_ref());
}

/// End the process at once with this code. Writes and cleans up nothing. Safe anywhere, even
/// while another thread is inside SQLCipher.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn terminate(code: u8) -> ! {
    use std::ffi::c_void;
    // Both are in `kernel32`, which every Rust program on Windows links.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn TerminateProcess(process: *mut c_void, code: u32) -> i32;
    }
    loop {
        // SAFETY: both take or return only plain values. The pseudo handle is always valid for
        // this process, and has the right to terminate it.
        unsafe { TerminateProcess(GetCurrentProcess(), code.into()) };
        // It is documented not to return. If it ever fails, the process must not continue. But
        // nothing else is safe either, because that would run cleanup. So only wait and try again.
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Linux and macOS: `_exit` (`bridge_os::process::exit_now`, design W17), the counterpart of
/// `TerminateProcess`: no `atexit` handlers (SQLCipher's among them), no destructors, no stdio
/// flush. The kernel closes the files, which drops `bridge.lock`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn terminate(code: u8) -> ! {
    bridge_os::process::exit_now(code.into())
}

/// The store never opens on these platforms, so its worker never runs.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn terminate(code: u8) -> ! {
    std::process::exit(code.into())
}

/// Write out what was printed so far, without a limit, and [`terminate`]. So the output is not
/// lost, and the code is the real one. After a forced shutdown, [`ForcedEnd`] ends the process if
/// this takes too long.
pub fn end(code: u8) -> ! {
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    terminate(code)
}

/// Run the program on a new runtime and end the process with its code, or with [`PANICKED`].
/// The runtime is never dropped, not even after a panic, because that would wait for its
/// blocking tasks.
pub fn run<F: Future<Output = u8>>(program: impl FnOnce() -> F) -> ! {
    let program = AssertUnwindSafe(|| {
        let mut runtime = tokio::runtime::Builder::new_multi_thread();
        match runtime.enable_all().build() {
            Ok(runtime) => ManuallyDrop::new(runtime).block_on(program()),
            Err(e) => {
                say_error(format!("cannot start: {e}"));
                FAILED
            }
        }
    });
    match catch_unwind(program) {
        Ok(code) => end(code),
        Err(panic) => {
            // Dropping it could panic again.
            std::mem::forget(panic);
            say_error(
                "stopped by an internal error. Nothing is known about what was still being \
                 saved. A lock or revocation may be lost. Disconnect this PC from the network \
                 before you start the Bridge again (running CLIs can keep working), and see \
                 docs/RECOVERY.md",
            );
            end(PANICKED)
        }
    }
}

/// How often the thread of [`ForcedEnd`] looks at the exit flag. Adds at most this much to
/// [`FORCED_OUTPUT_LIMIT`], which stays well within the 1.5 s of the design.
pub const FORCED_POLL: Duration = Duration::from_millis(20);

/// Ends the process [`FORCED_OUTPUT_LIMIT`] after a shutdown was forced, whatever the rest of the
/// program is doing. It has a thread of its own, so neither a stuck console nor blocked runtime
/// threads can delay it. Until then, the console can show the result. If that ends the process
/// first, it is with the same code. Nothing else makes this end the process.
///
/// **It must not die**, because with a stuck console nothing else would end a forced shutdown.
/// So it needs nothing that could fail or wait for long: it does not use the runtime or wait for
/// a notification, and it takes no mutex and allocates nothing. Every [`FORCED_POLL`] it reads
/// one atomic flag ([`ShutdownWatch::is_forced`]), which the commit of a forced shutdown sets.
/// Each look runs in `catch_unwind`. A panic in one is ignored, and the next look runs as usual.
/// A panic never ends the process, because only a look that has seen the flag does that. Other
/// ends are `main`'s: this thread only returns when no bridge was started. It holds a
/// [`ShutdownWatch`], not the handle, so it can still see the flag after the console has dropped
/// the handle, and it keeps neither the store nor the network open.
///
/// **Not covered:** a panic message is written to stderr by the panic hook. If stderr is stuck,
/// that write blocks this thread. A stack overflow aborts the whole process.
pub struct ForcedEnd(mpsc::Sender<ShutdownWatch>);

impl ForcedEnd {
    /// Starts the thread. **Call this before anything is opened**, because a forced shutdown must
    /// always have it.
    pub fn prepare() -> io::Result<Self> {
        let (tx, rx) = mpsc::channel::<ShutdownWatch>();
        let thread = std::thread::Builder::new().name("agettalk-exit".into());
        thread.spawn(move || {
            if let Ok(watch) = rx.recv() {
                end_when_forced(&watch);
            }
        })?;
        Ok(Self(tx))
    }

    /// Watch this bridge.
    pub fn watch(self, watch: ShutdownWatch) {
        let _ = self.0.send(watch);
    }
}

/// The code of a forced ([`FORCED`]) or abandoned ([`UNSAVED`], A30-가) shutdown, if one was
/// committed. Reads only the two atomic flags: no lock, no allocation. Neither commit can follow
/// the other, because each ends the shutdown.
fn committed_code(watch: &ShutdownWatch) -> Option<u8> {
    if watch.is_forced() {
        Some(FORCED)
    } else if watch.is_abandoned() {
        Some(UNSAVED)
    } else {
        None
    }
}

/// Never returns. A shutdown that ends in another way is ended by `main`, and a forced or
/// abandoned one never becomes anything else. An abandoned one ends in the same way as a forced
/// one, after the same [`FORCED_OUTPUT_LIMIT`], with code 5.
fn end_when_forced(watch: &ShutdownWatch) -> ! {
    loop {
        let look = catch_unwind(AssertUnwindSafe(|| {
            let code = committed_code(watch);
            #[cfg(test)]
            faults::at(code.is_some());
            code
        }));
        match look {
            Ok(Some(code)) => {
                std::thread::sleep(FORCED_OUTPUT_LIMIT);
                terminate(code);
            }
            Ok(None) => {}
            // Dropping it could panic again.
            Err(panic) => std::mem::forget(panic),
        }
        std::thread::sleep(FORCED_POLL);
    }
}

/// How long a close of the console window, a logoff or a shutdown of Windows waits for the
/// graceful shutdown to end, counted from the event (owner's decision A30-가).
#[cfg(windows)]
pub const CLOSE_LIMIT: Duration = Duration::from_secs(4);
/// Linux and macOS: how long SIGTERM or SIGHUP waits for the graceful shutdown (design D5, 20 s).
/// systemd waits 90 s and launchd 20 s before SIGKILL by default; the units of S9 set a limit
/// above this one.
#[cfg(not(windows))]
pub const CLOSE_LIMIT: Duration = Duration::from_secs(20);
/// How long the text of an end after [`CLOSE_LIMIT`] may take, at most. Together they stay below
/// the 5 s after which Windows ends a process whose console was closed.
pub const CLOSE_OUTPUT_LIMIT: Duration = Duration::from_millis(400);

#[cfg(windows)]
const _: () = assert!(CLOSE_LIMIT.as_millis() + CLOSE_OUTPUT_LIMIT.as_millis() < 5000);

/// Printed when a close, logoff or shutdown of Windows ended the process after [`CLOSE_LIMIT`],
/// once the Bridge had started.
#[cfg(not(windows))]
pub const CLOSE_TEXT: &str = "SIGTERM or SIGHUP asked the Bridge to stop (a service manager, \
     the system shutting down, or the terminal closing), and the shutdown did not finish within \
     20 s. The Bridge ended itself with code 5 (or 3, if a forced shutdown was committed at the \
     last moment), without waiting any longer. A lock or revocation that was not saved yet may \
     be lost, and a write may have been interrupted. Disconnect this computer from the network \
     before you start the Bridge again (running CLIs can keep working), then check the devices \
     and the emergency lock. See docs/RECOVERY.md";
#[cfg(windows)]
pub const CLOSE_TEXT: &str = "the console window was closed, or Windows is logging off or \
     shutting down, and the shutdown did not finish within 4 s. The Bridge ended itself with \
     code 5 (or 3, if a forced shutdown was committed at the last moment), without waiting any \
     longer. A lock or revocation that was not saved yet may be lost, and a write may have been \
     interrupted. Disconnect this PC from the network before you start the Bridge again (running \
     CLIs can keep working), then check the devices and the emergency lock. See \
     docs/RECOVERY.md";

/// The same while the start had not finished, and no shutdown had begun. Still code 5, "result
/// unknown", because what the start had done is not known. In the order of the real start
/// (`admin::start`, A30.4): the data directory is opened (and may be written to), then the
/// admin channel is bound, then **the network service starts**, and only then is the start over
/// (A33). So the network service may already be running.
#[cfg(not(windows))]
pub const CLOSE_START_TEXT: &str = "SIGTERM or SIGHUP asked the Bridge to stop while it was \
     STILL STARTING, and the start did not finish within 20 s. The Bridge ended itself with \
     code 5, without waiting any longer. No lock or revocation was made in this run, because \
     nothing is accepted before the start has finished. An emergency lock that an earlier run \
     saved STAYS SAVED, and is in effect again at the next start. What is NOT known: how far the \
     start had got. It opens the data directory first (a write of it, such as creating a new \
     identity or repairing the rollback protection, may have been interrupted), then the admin \
     channel, then the NETWORK SERVICE, which MAY ALREADY HAVE STARTED and taken connections. \
     Disconnect this computer from the network before you start the Bridge again (running CLIs \
     can keep working), then check the devices and the emergency lock. The next start handles \
     an interrupted write, or asks for a review. If the start seems stuck again, see \
     docs/RECOVERY.md";
#[cfg(windows)]
pub const CLOSE_START_TEXT: &str = "the console window was closed, or Windows is logging off or \
     shutting down, while the Bridge was STILL STARTING, and the start did not finish within \
     4 s. The Bridge ended itself with code 5, without waiting any longer. No lock or \
     revocation was made in this run, because nothing is accepted before the start has \
     finished. An emergency lock that an earlier run saved STAYS SAVED, and is in effect again \
     at the next start. What is NOT known: how far the start had got. It opens the data \
     directory first (a write of it, such as creating a new identity or repairing the rollback \
     protection, may have been interrupted), then the admin channel, then the NETWORK SERVICE, \
     which MAY ALREADY HAVE STARTED and taken connections. Disconnect this PC from the network \
     before you start the Bridge again (running CLIs can keep working), then check the devices \
     and the emergency lock. The next start handles an interrupted write, or asks for a review. \
     If the start seems stuck again, see docs/RECOVERY.md";

/// The same for `agettalk-bridge recover`, with [`NOT_CONFIRMED`], while it was not running
/// FORGET yet: it was inspecting the data directory or waiting at its question, and neither
/// changes anything (A33).
#[cfg(not(windows))]
pub const RECOVER_CLOSE_TEXT: &str = "SIGTERM or SIGHUP asked recover to stop while it was \
     inspecting the data directory or WAITING FOR YOUR ANSWER, and it did not finish within \
     20 s. It ended itself with code 8 (not confirmed), without waiting any longer. FORGET had \
     NOT started: nothing was changed. Run 'agettalk-bridge recover' again to see the options. \
     See docs/RECOVERY.md";
#[cfg(windows)]
pub const RECOVER_CLOSE_TEXT: &str = "the console window was closed, or Windows is logging off \
     or shutting down, while recover was inspecting the data directory or WAITING FOR YOUR \
     ANSWER, and it did not finish within 4 s. It ended itself with code 8 (not confirmed), \
     without waiting any longer. FORGET had NOT started: nothing was changed. Run 'agettalk-bridge recover' again to \
     see the options. See docs/RECOVERY.md";

/// The same once the owner's answer was read and FORGET may have run (A33): it may not have
/// finished.
#[cfg(not(windows))]
pub const RECOVER_FORGET_CLOSE_TEXT: &str = "SIGTERM or SIGHUP asked recover to stop while it \
     was RUNNING FORGET (checking the answer and deleting the rollback record), and it did not \
     finish within 20 s. It ended itself with code 9, without waiting any longer. FORGET MAY NOT \
     HAVE FINISHED. Run 'agettalk-bridge recover' again: it shows what is left and settles it. \
     See docs/RECOVERY.md";
#[cfg(windows)]
pub const RECOVER_FORGET_CLOSE_TEXT: &str = "the console window was closed, or Windows is \
     logging off or shutting down, while recover was RUNNING FORGET (checking the answer and \
     deleting the rollback record), and it did not finish within 4 s. It ended itself with code \
     9, without waiting any longer. FORGET MAY NOT HAVE FINISHED. Run 'agettalk-bridge recover' \
     again: it shows what is left and settles it. See docs/RECOVERY.md";

/// Whether `recover` has read the owner's answer and may be running FORGET, for the text of a
/// close ([`recover_forget_started`]). Never false again. An atomic, so the handler reads it
/// without a lock.
static RECOVER_FORGETTING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// `recover` calls this once it has read the owner's answer, right before FORGET checks and
/// runs it. A close after that ends with [`RECOVER_FORGET_CLOSE_TEXT`].
pub fn recover_forget_started() {
    RECOVER_FORGETTING.store(true, std::sync::atomic::Ordering::Release);
}

/// Which console event ends the process (`CTRL_CLOSE_EVENT`, `CTRL_LOGOFF_EVENT`,
/// `CTRL_SHUTDOWN_EVENT`), or on Linux and macOS which signal (SIGTERM, SIGHUP; SIGINT stays
/// with the interrupts, like Ctrl-C on Windows).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseEvent {
    Close,
    Logoff,
    Shutdown,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Terminate,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    HangUp,
}

impl CloseEvent {
    /// `None` for every other signal.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn from_signal(signal: i32) -> Option<Self> {
        match signal {
            bridge_os::signals::TERMINATE => Some(CloseEvent::Terminate),
            bridge_os::signals::HANG_UP => Some(CloseEvent::HangUp),
            _ => None,
        }
    }

    /// `None` for every other event, Ctrl-C and Ctrl-Break included.
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    fn from_ctrl(event: u32) -> Option<Self> {
        match event {
            2 => Some(CloseEvent::Close),
            5 => Some(CloseEvent::Logoff),
            6 => Some(CloseEvent::Shutdown),
            _ => None,
        }
    }
}

/// Whose end the handler takes over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseMode {
    /// The Bridge: its start, then its graceful shutdown.
    Bridge,
    /// `agettalk-bridge recover`, which has no shutdown to start.
    Recover,
}

/// What the handler shares with the runtime. Set once, before the handler is registered.
struct CloseState {
    mode: CloseMode,
    events: tokio::sync::mpsc::UnboundedSender<CloseEvent>,
    /// Set once the start has finished. Until then, the start is still running.
    watch: std::sync::OnceLock<ShutdownWatch>,
}

static CLOSE: std::sync::OnceLock<CloseState> = std::sync::OnceLock::new();

/// Takes over the close of the console window, a logoff and a shutdown of Windows (A30-가).
///
/// **Why not tokio's handler:** tokio 1.54.1 (`signal/windows/sys.rs`) parks the handler thread
/// of these three events forever once someone subscribed, so Windows ends the process after its
/// own limit, with no code or text of ours. Not subscribing leaves the default handler, which
/// calls `ExitProcess` (cleanup code, see the top of this file). So this registers its own
/// handler with `SetConsoleCtrlHandler`, after tokio's: Windows calls the newest first. It hands
/// Ctrl-C and Ctrl-Break on to tokio's handler unchanged, and keeps the three others.
///
/// On those, its thread (one that Windows makes for the event) tells `main` (the receiver from
/// [`CloseEnd::prepare`]), which starts the graceful shutdown and, if that ends in time, ends
/// the process with the shutdown's own code. The handler thread itself never returns: after
/// [`CLOSE_LIMIT`] it ends the process with [`FORCED`] if a forced shutdown was committed, with
/// [`UNSAVED`] at once if an abandoned one was (A30-가: the console printed its text), or else
/// with [`UNSAVED`] after writing [`CLOSE_TEXT`] (or [`CLOSE_START_TEXT`] while the start has
/// not finished) for at most [`CLOSE_OUTPUT_LIMIT`]. **Right before that end, it looks at both
/// flags again**: a forced shutdown that was committed while the text was written still ends
/// with [`FORCED`]. Like [`ForcedEnd`], it takes no mutex of the daemon and doesn't use the
/// runtime, so a stuck runtime or console can't hold it up. Every step that could panic is
/// caught: a panic unwinding out of the handler would abort the process. Two events at once each
/// get a thread that does all of this; whichever ends the process first decides.
///
/// For `recover` ([`CloseEnd::prepare_for_recover`]), there is no shutdown to start: after the
/// same limit it ends the process with [`NOT_CONFIRMED`] and [`RECOVER_CLOSE_TEXT`], or after the
/// answer was read with [`NOT_FINISHED`] and [`RECOVER_FORGET_CLOSE_TEXT`], unless `recover` has
/// ended it first.
pub struct CloseEnd(());

impl CloseEnd {
    /// Registers the handler. **Call this before anything is opened**, after the Ctrl-C and
    /// Ctrl-Break handlers. Fails if it was called before in this process.
    pub fn prepare() -> io::Result<(Self, tokio::sync::mpsc::UnboundedReceiver<CloseEvent>)> {
        Self::register(CloseMode::Bridge)
    }

    /// The same for `recover`, which reads no events: it ends when its console input does.
    /// Linux and macOS use [`Self::prepare_for_recover_with_events`].
    #[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
    pub fn prepare_for_recover() -> io::Result<Self> {
        Self::register(CloseMode::Recover).map(|(end, _)| end)
    }

    /// Linux and macOS: [`Self::prepare_for_recover`], and `recover` reads the events while it
    /// asks for the key file's passphrase (Linux, S7 review): SIGTERM or SIGHUP then ends it at
    /// once with [`FAILED`], the terminal put back and nothing opened, instead of after
    /// [`CLOSE_LIMIT`]. Once the passphrase is taken, it drops the receiver and the rest of
    /// `recover` ends as on Windows.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn prepare_for_recover_with_events()
    -> io::Result<(Self, tokio::sync::mpsc::UnboundedReceiver<CloseEvent>)> {
        Self::register(CloseMode::Recover)
    }

    fn register(
        mode: CloseMode,
    ) -> io::Result<(Self, tokio::sync::mpsc::UnboundedReceiver<CloseEvent>)> {
        let (events, rx) = tokio::sync::mpsc::unbounded_channel();
        let state = CloseState {
            mode,
            events,
            watch: std::sync::OnceLock::new(),
        };
        if CLOSE.set(state).is_err() {
            return Err(io::Error::other(
                "the console handler was registered before",
            ));
        }
        console::register()?;
        Ok((Self(()), rx))
    }

    /// Lets the handler see whether a forced or abandoned shutdown was committed, and that the
    /// start has finished.
    pub fn watch(self, watch: ShutdownWatch) {
        if let Some(state) = CLOSE.get() {
            let _ = state.watch.set(watch);
        }
    }
}

/// Runs `f`, and forgets a panic in it (dropping its payload could panic again).
fn quietly<T>(f: impl FnOnce() -> T) -> Option<T> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => Some(value),
        Err(panic) => {
            std::mem::forget(panic);
            None
        }
    }
}

/// The text and the code of an end after [`CLOSE_LIMIT`], unless a forced or abandoned shutdown
/// decides it. `forgetting`: `recover` has read the answer and may be running FORGET
/// ([`recover_forget_started`]).
fn close_end(state: Option<&CloseState>, forgetting: bool) -> (&'static str, u8) {
    match state {
        Some(s) if s.mode == CloseMode::Recover && forgetting => {
            (RECOVER_FORGET_CLOSE_TEXT, NOT_FINISHED)
        }
        Some(s) if s.mode == CloseMode::Recover => (RECOVER_CLOSE_TEXT, NOT_CONFIRMED),
        Some(s) if s.watch.get().is_none() => (CLOSE_START_TEXT, UNSAVED),
        Some(_) | None => (CLOSE_TEXT, UNSAVED),
    }
}

/// The rest of a close, logoff or shutdown, on the handler's thread. Never returns.
fn end_after_close(event: CloseEvent) -> ! {
    let start = std::time::Instant::now();
    let state = CLOSE.get();
    quietly(|| {
        if let Some(state) = state {
            let _ = state.events.send(event);
        }
    });
    // `main` ends the process before this if the shutdown ends in time.
    std::thread::sleep(CLOSE_LIMIT.saturating_sub(start.elapsed()));
    let committed = || {
        let watch = state.and_then(|s| s.watch.get());
        quietly(|| watch.and_then(committed_code)).flatten()
    };
    if let Some(code) = committed() {
        restore_terminal();
        terminate(code);
    }
    let (text, code) = quietly(|| {
        close_end(
            state,
            RECOVER_FORGETTING.load(std::sync::atomic::Ordering::Acquire),
        )
    })
    .unwrap_or((CLOSE_TEXT, UNSAVED));
    let (told, written) = mpsc::channel::<()>();
    let thread = std::thread::Builder::new().name("agettalk-close-text".into());
    let spawned = thread.spawn(move || {
        #[cfg(test)]
        faults::in_close_text();
        say_error(text);
        tracing::error!(
            ?event,
            code,
            limit_s = CLOSE_LIMIT.as_secs(),
            "the shutdown or the start did not finish within the limit after a console close, \
             logoff or system shutdown (or SIGTERM or SIGHUP); the process ended itself"
        );
        let _ = told.send(());
    });
    if spawned.is_ok() {
        let _ = written.recv_timeout(CLOSE_OUTPUT_LIMIT);
    }
    restore_terminal();
    // Right before the end: a forced shutdown that was committed meanwhile is still 3.
    terminate(committed().unwrap_or(code))
}

/// Linux and macOS: a passphrase prompt that still waits on another thread gets the terminal's
/// settings back, and what was typed into it is discarded (`bridge_os::tty::restore_now`; S7
/// review), so an end after [`CLOSE_LIMIT`] never leaves the terminal without echo. Does nothing
/// if no prompt waits. Takes only the short lock of that prompt's record, inside [`quietly`].
fn restore_terminal() {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    quietly(bridge_os::tty::restore_now);
}

/// Tests only: what the handler does for this event, on a thread of its own, as Windows would
/// call it. Real close events can't be sent safely: closing a console that a test runs in.
#[cfg(all(test, windows))]
pub fn simulate_console_event(event: u32) {
    std::thread::spawn(move || {
        if let Some(event) = CloseEvent::from_ctrl(event) {
            end_after_close(event)
        }
    });
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod console {
    use std::io;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    /// `FALSE` hands the event to the next handler: tokio's for Ctrl-C and Ctrl-Break.
    pub(super) unsafe extern "system" fn handler(event: u32) -> i32 {
        match super::CloseEvent::from_ctrl(event) {
            Some(event) => super::end_after_close(event),
            None => 0,
        }
    }

    pub(super) fn register() -> io::Result<()> {
        // SAFETY: `handler` lives as long as the process and never unwinds (see
        // `end_after_close`).
        match unsafe { SetConsoleCtrlHandler(Some(handler), 1) } {
            0 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    }
}

/// Linux and macOS: SIGTERM and SIGHUP (design W18, D5). The signal handler only writes a byte to
/// a pipe (`bridge_os::signals`); a thread of its own reads it and does all the rest of
/// [`end_after_close`], as Windows' handler thread does. Only the first signal counts: a later one
/// is written to the pipe and never read, since the end is already under way. Nothing is
/// blocked, so the children (rooms) start with the default dispositions.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod console {
    use bridge_os::signals;

    pub(super) fn register() -> std::io::Result<()> {
        let pipe = signals::watch(&[signals::TERMINATE, signals::HANG_UP])?;
        let thread = std::thread::Builder::new().name("agettalk-signals".into());
        thread.spawn(move || {
            loop {
                match pipe.wait().map(super::CloseEvent::from_signal) {
                    Ok(Some(event)) => super::end_after_close(event),
                    Ok(None) => {}
                    // The write end lives as long as the process, so this does not happen; if it
                    // did, the signals would only go unanswered (the default action is gone).
                    Err(_) => return,
                }
            }
        })?;
        Ok(())
    }
}

/// No console events on these platforms.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod console {
    pub(super) fn register() -> std::io::Result<()> {
        Ok(())
    }
}

/// Panics injected into the thread of [`ForcedEnd`], for the tests in real processes.
#[cfg(test)]
pub mod faults {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// The looks that are left to panic before `Forced` is seen.
    pub static PANICS_BEFORE: AtomicUsize = AtomicUsize::new(0);
    /// Whether the first look that sees `Forced` panics too.
    pub static PANIC_AT_FORCED: AtomicBool = AtomicBool::new(false);
    /// How many panics were injected so far.
    pub static INJECTED: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn at(forced: bool) {
        let panics = if forced {
            PANIC_AT_FORCED.swap(false, Ordering::SeqCst)
        } else {
            // Only this thread takes from it.
            let left = PANICS_BEFORE.load(Ordering::SeqCst);
            left > 0 && {
                PANICS_BEFORE.store(left - 1, Ordering::SeqCst);
                true
            }
        };
        if panics {
            INJECTED.fetch_add(1, Ordering::SeqCst);
            // The tests look for "in phase Forced".
            let phase = if forced { "Forced" } else { "NotForced" };
            panic!("injected panic in the exit thread, in phase {phase}");
        }
    }

    /// Runs once on the thread that writes the text of a close, before it writes: inside the
    /// window between the handler's first look at the flags and its last one.
    #[allow(clippy::type_complexity)]
    pub static IN_CLOSE_TEXT: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>> =
        std::sync::Mutex::new(None);

    pub(super) fn in_close_text() {
        let call = IN_CLOSE_TEXT
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(call) = call {
            call();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The handler keeps exactly the close of the window (2), a logoff (5) and a shutdown of
    /// Windows (6), and hands every other event on: Ctrl-C (0) and Ctrl-Break (1) to tokio.
    #[test]
    fn only_close_logoff_and_shutdown_are_taken_over() {
        let kept: Vec<_> = (0..=10)
            .filter_map(|e| CloseEvent::from_ctrl(e).map(|c| (e, c)))
            .collect();
        assert_eq!(
            kept,
            [
                (2, CloseEvent::Close),
                (5, CloseEvent::Logoff),
                (6, CloseEvent::Shutdown),
            ]
        );
        assert_eq!(CloseEvent::from_ctrl(u32::MAX), None);
    }

    /// Linux and macOS: SIGTERM and SIGHUP close, nothing else does (SIGINT is an interrupt), and
    /// the texts name them and the 20 s.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn only_sigterm_and_sighup_close() {
        use bridge_os::signals::{HANG_UP, TERMINATE};
        let kept: Vec<_> = (0..=64)
            .filter_map(|s| CloseEvent::from_signal(s).map(|c| (s, c)))
            .collect();
        assert_eq!(
            kept,
            [
                (HANG_UP, CloseEvent::HangUp),
                (TERMINATE, CloseEvent::Terminate)
            ]
        );
        assert_eq!(CLOSE_LIMIT, Duration::from_secs(20));
        for text in [
            CLOSE_TEXT,
            CLOSE_START_TEXT,
            RECOVER_CLOSE_TEXT,
            RECOVER_FORGET_CLOSE_TEXT,
        ] {
            assert!(
                text.contains("SIGTERM or SIGHUP") && text.contains("20 s"),
                "{text}"
            );
            assert!(
                !text.contains("Windows") && !text.contains("console"),
                "{text}"
            );
        }
    }

    fn close_state(mode: CloseMode) -> CloseState {
        CloseState {
            mode,
            events: tokio::sync::mpsc::unbounded_channel().0,
            watch: std::sync::OnceLock::new(),
        }
    }

    /// A33: the texts of a close say what is and isn't known. The start's: nothing locked or
    /// revoked in this run, an earlier lock stays saved, the network service may have started,
    /// so the network goes first. `recover`'s: nothing changed while it waited at its question,
    /// and FORGET may not have finished once the answer was read.
    #[test]
    fn the_close_texts_say_what_is_known() {
        for part in [
            "STILL STARTING",
            "STAYS SAVED",
            "MAY ALREADY HAVE STARTED",
            "Disconnect",
        ] {
            assert!(CLOSE_START_TEXT.contains(part), "{part}");
        }
        assert!(RECOVER_CLOSE_TEXT.contains("WAITING FOR YOUR ANSWER"));
        assert!(RECOVER_CLOSE_TEXT.contains("nothing was changed"));
        assert!(RECOVER_FORGET_CLOSE_TEXT.contains("FORGET MAY NOT HAVE FINISHED"));
        assert!(!RECOVER_FORGET_CLOSE_TEXT.contains("nothing was changed"));
        let (starting, recover) = (
            close_state(CloseMode::Bridge),
            close_state(CloseMode::Recover),
        );
        assert_eq!(
            close_end(Some(&starting), false),
            (CLOSE_START_TEXT, UNSAVED)
        );
        assert_eq!(
            close_end(Some(&recover), false),
            (RECOVER_CLOSE_TEXT, NOT_CONFIRMED)
        );
        assert!(RECOVER_CLOSE_TEXT.contains("code 8"));
        assert!(RECOVER_FORGET_CLOSE_TEXT.contains("code 9,"));
        let forgetting = close_end(Some(&recover), true);
        assert_eq!(forgetting, (RECOVER_FORGET_CLOSE_TEXT, NOT_FINISHED));
    }

    /// FALSE (0) for Ctrl-C, Ctrl-Break and anything else that isn't kept, so the next handler
    /// (tokio's) gets it. Only events that return at once are called here: the other three end
    /// the process.
    #[cfg(windows)]
    #[test]
    #[allow(unsafe_code)]
    fn the_handler_hands_ctrl_c_and_ctrl_break_on() {
        for event in [0, 1, 3, 4, 7, u32::MAX] {
            assert_eq!(CloseEvent::from_ctrl(event), None);
            // SAFETY: the handler takes a plain value, and for these events it only returns.
            assert_eq!(unsafe { console::handler(event) }, 0, "{event}");
        }
    }
}
