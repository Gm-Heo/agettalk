//! Every end of the process, in real child processes that run the same [`exit::run`], [`Ends`]
//! and [`bridge`] as `main`. Only the store has test hooks, and each child gets a data directory
//! and a registry key of its own. Afterwards, the same directory is opened for real.
//!
//! A detector in the child prints a line if the process runs any cleanup. The controls show that
//! it notices both kinds, so its silence means something.
//!
//! **What this cannot show:** the stuck I/O is stuck in test code, not in the kernel, so nothing
//! here says how long Windows needs to end a process with stuck I/O. A killed process is not a
//! power loss. The program that ships has no hooks, so it is not the one tested here. That no
//! failure happened in many runs proves nothing about the rest: `exit.rs` and ADR-0004 say what
//! the evidence is.

use std::ffi::c_void;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bridge_admin::proto::{
    AbandonConfirmation, AbandonRisk, AbandonShown, AbandonWarning, AbandonWarningScreen,
    AbandonWhy, Action, ClientKind, Command as AdminCommand, Empty, ErrorCode, ForceRisk,
    ForceWarningScreen, NoAbandon, OkResult, ReadResult, Refusal, RunningOperations, SavingStopped,
    ShutdownConcerns, StateLog, UnsavedCounts, UnsavedItem, UnsavedObserved,
};
use bridge_admin::transport::{
    AbandonResult, AdminTarget, ChangeResult, ForceResult, LockNowResult, Reply, Session,
};
use bridge_daemon::ForceError;
use bridge_security::registry::DeviceRecord;
use bridge_storage::test_support::TestRoot;
use bridge_storage::{FaultPoint, RecordFault};

use super::*;

const CHILD_DIR: &str = "AGETTALK_TEST_CHILD_DIR";
const CHILD_ROOT: &str = "AGETTALK_TEST_CHILD_RECORD_ROOT";
const CHILD_CASE: &str = "AGETTALK_TEST_CHILD_CASE";
/// The cases whose child starts with the admin server, as the program does.
const ADMIN_CASES: [&str; 11] = [
    "ipc stop",
    "ipc forced",
    "no console",
    "close, clean",
    "close, stuck",
    "ipc abandon",
    "ipc abandon, poisoned",
    "close, forced late",
    "logoff, clean",
    "windows shutdown, clean",
    "close twice, stuck",
];
/// Printed by a child once its store is stuck in a write that the bridge knows nothing about.
const STORE_STUCK: &str = "STORE STUCK";
/// The console event of a closed window (`CTRL_CLOSE_EVENT`).
const CTRL_CLOSE_EVENT: u32 = 2;
/// `CTRL_LOGOFF_EVENT` and `CTRL_SHUTDOWN_EVENT`.
const CTRL_LOGOFF_EVENT: u32 = 5;
const CTRL_SHUTDOWN_EVENT: u32 = 6;

// ------------------------------------------------------------------------- cleanup detector

#[allow(unsafe_code)]
mod detector {
    use super::*;

    static ON: AtomicBool = AtomicBool::new(false);

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(which: u32) -> *mut c_void;
        fn WriteFile(
            file: *mut c_void,
            data: *const u8,
            len: u32,
            written: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
        fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
    }

    unsafe extern "C" {
        fn atexit(handler: extern "C" fn()) -> i32;
        fn exit(code: i32) -> !;
    }

    /// Straight to the handle, because nothing else can be relied on during cleanup.
    pub fn report(line: &'static str) {
        let mut written = 0;
        // SAFETY: the buffer outlives the call, `written` is writable, and a bad handle only
        // makes the call fail.
        unsafe {
            let stderr = GetStdHandle(-12i32 as u32);
            let len = line.len() as u32;
            WriteFile(
                stderr,
                line.as_ptr(),
                len,
                &mut written,
                std::ptr::null_mut(),
            );
        }
    }

    extern "C" fn at_exit() {
        report("\nCLEANUP: atexit\n");
    }

    unsafe extern "system" fn on_tls(_: *mut c_void, reason: u32, _: *mut c_void) {
        const DLL_PROCESS_DETACH: u32 = 0;
        if reason == DLL_PROCESS_DETACH && ON.load(Ordering::SeqCst) {
            report("\nCLEANUP: detach\n");
        }
    }

    /// The loader calls this in the same step as the detach code of the DLLs.
    #[used]
    #[unsafe(link_section = ".CRT$XLD")]
    static CALLBACK: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) = on_tls;

    /// Like SQLCipher, this registers its handler with the CRT.
    pub fn start() {
        ON.store(true, Ordering::SeqCst);
        // SAFETY: `at_exit` lives as long as the process.
        assert_eq!(unsafe { atexit(at_exit) }, 0);
    }

    /// What returning from `main` does.
    pub fn crt_exit(code: i32) -> ! {
        // SAFETY: the process has no state that still matters.
        unsafe { exit(code) }
    }

    /// Send a real signal to this process: 0 is Ctrl-C and 1 is Ctrl-Break. It has a console of
    /// its own, so nothing else gets it.
    pub fn signal(event: u32) {
        // SAFETY: plain values. Null removes the inherited setting that ignores Ctrl-C.
        unsafe {
            SetConsoleCtrlHandler(None, 0);
            assert_ne!(GenerateConsoleCtrlEvent(event, 0), 0, "no console");
        }
    }
}

// --------------------------------------------------------------------------------- the child

/// Where the storage worker blocks in the child. Empty for nowhere.
static GATE: Mutex<String> = Mutex::new(String::new());
static REACHED: AtomicBool = AtomicBool::new(false);
static OPEN: AtomicBool = AtomicBool::new(false);

fn gate(point: &str) {
    if *GATE.lock().unwrap() != point {
        return;
    }
    REACHED.store(true, Ordering::SeqCst);
    while !OPEN.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn block_at(point: &str) {
    *GATE.lock().unwrap() = point.into();
}

fn wait_until_blocked() {
    let start = Instant::now();
    while !REACHED.load(Ordering::SeqCst) {
        assert!(start.elapsed() < Duration::from_secs(20), "never blocked");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn config(dir: std::path::PathBuf, record_root: String) -> BridgeConfig {
    BridgeConfig {
        data_dir: Some(dir),
        record_root: Some(record_root),
        service_addr: "127.0.0.1:0".parse().unwrap(),
        pairing_addr: "127.0.0.1:0".parse().unwrap(),
        ..BridgeConfig::default()
    }
}

/// Force the shutdown for the state that is there right now. The lock's save is waiting for the
/// worker, so something is always unsaved, unless it ends in between. Then this tries again.
/// Only call this while the worker is blocked, so that the shutdown cannot end before.
fn force_now(handle: &BridgeHandle) {
    handle.begin_shutdown();
    loop {
        drop(handle.lock_now());
        let revision = handle.shutdown_view().unsaved_revision;
        match handle.force_shutdown(revision) {
            Ok(()) => {
                eprintln!("\nFORCED NOW");
                return;
            }
            Err(ForceError::Changed) => {}
            // The test is wrong. Retrying would only spin.
            Err(e) => {
                detector::report("\nCANNOT FORCE\n");
                panic!("cannot force: {e}");
            }
        }
    }
}

/// Runs in a child process of its own, and does nothing otherwise. It never returns.
#[test]
#[ignore = "started by the tests of real processes"]
fn child_process() {
    let Some(dir) = std::env::var_os(CHILD_DIR) else {
        return;
    };
    let case = std::env::var(CHILD_CASE).unwrap();
    let record_root = std::env::var(CHILD_ROOT).unwrap();
    detector::start();
    match case.as_str() {
        "control: ExitProcess" => std::process::exit(7),
        "control: exit of the CRT" => detector::crt_exit(8),
        "usage" => usage(),
        // Ends only when it is killed.
        "idle" => loop {
            std::thread::sleep(Duration::from_secs(1));
        },
        _ => {}
    }
    let (case2, start_case) = (case.clone(), case.clone());
    // These run with the admin server, as the program does.
    let with_admin = ADMIN_CASES.contains(&case.as_str());
    exit::run(move || async move {
        let ends = Ends::prepare().unwrap();
        let adjust = |o: &mut bridge_storage::StoreOptions| {
            let case = start_case.clone();
            o.fault_hook = Some(Arc::new(move |p| {
                match (case.as_str(), p) {
                    ("ctrl-c while starting", FaultPoint::ChecksDone) => {
                        detector::signal(0);
                        // Far longer than Windows needs to deliver it.
                        std::thread::sleep(Duration::from_secs(1));
                    }
                    ("worker panics while starting", FaultPoint::ChecksDone) => {
                        panic!("injected panic");
                    }
                    // A start that is stuck, and a close of the console meanwhile.
                    ("close while starting", FaultPoint::ChecksDone) => {
                        eprintln!("\nCLOSE NOW");
                        exit::simulate_console_event(CTRL_CLOSE_EVENT);
                        // Far longer than the handler waits.
                        std::thread::sleep(Duration::from_secs(20));
                    }
                    ("worker dies", FaultPoint::BeforeRequest)
                        if *GATE.lock().unwrap() == "die" =>
                    {
                        panic!("injected panic");
                    }
                    // `Unsupported` there is a permanent error (see `FaultPoint`), once.
                    ("saving stops", FaultPoint::BeforeRequest) => {
                        let once = std::mem::take(&mut *GATE.lock().unwrap()) == "permanent";
                        if once {
                            return Err(std::io::ErrorKind::Unsupported.into());
                        }
                    }
                    _ => {}
                }
                gate(&format!("{p:?}"));
                Ok(())
            }));
            o.record_fault_hook = Some(Arc::new(move |p| {
                let point = match p {
                    RecordFault::Set(_) => "Set",
                    RecordFault::Flush => "Flush",
                    _ => return Ok(()),
                };
                if *GATE.lock().unwrap() == "record fails" {
                    return Err(5);
                }
                gate(point);
                Ok(())
            }));
        };
        let config = config(dir.into(), record_root);
        let start = async move {
            if with_admin {
                let (handle, server) = admin::start_with_store(config, adjust).await?;
                Ok((handle, Some(server)))
            } else {
                Ok((Bridge::start_with_store(config, adjust).await?, None))
            }
        };
        let (lines, lines_rx) = mpsc::channel(16);
        // Its stdin is null: the program's own decision, which reads nothing then.
        let lines_rx = match case.as_str() {
            "no console" => console_lines(),
            _ => Some(lines_rx),
        };
        let normal = case == "normal" || case == "exit thread panics, then normal";
        let started = move |handle: &Arc<BridgeHandle>| {
            let handle = handle.clone();
            run_case(&case2, handle, lines)
        };
        let end = move |last: &ShutdownView| {
            if normal {
                // Right before the end and without a newline, so only the end can flush it.
                let _ = write!(std::io::stdout(), "PARTIAL LINE");
            }
            exit::end(exit_code(last))
        };
        bridge(ends, start, lines_rx, started, end).await
    })
}

/// What happens in the child once the bridge has started.
fn run_case(case: &str, handle: Arc<BridgeHandle>, lines: mpsc::Sender<String>) {
    let quit = move || drop(lines.try_send("quit".into()));
    let runtime = tokio::runtime::Handle::current();
    if let Some(point) = case.strip_prefix("forced at ") {
        block_at(point);
        drop(handle.lock_now());
        // Not on this thread: the runtime has to run meanwhile.
        std::thread::spawn(move || {
            wait_until_blocked();
            quit();
            std::thread::sleep(Duration::from_millis(50));
            force_now(&handle);
        });
        return;
    }
    if let Some(delay) = case.strip_prefix("forced while busy after ") {
        let delay = delay.parse().unwrap();
        for _ in 0..4 {
            let store = handle.untracked_store();
            tokio::spawn(async move {
                loop {
                    let update = store.update_state().await.unwrap();
                    store.record_update_state(update).await.unwrap();
                }
            });
        }
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(delay));
            quit();
            force_now(&handle);
        });
        return;
    }
    match case {
        "normal" => quit(),
        "late lock" => {
            let closed = handle
                .hooks()
                .pause_next(bridge_daemon::HookPoint::StoreClosed);
            quit();
            tokio::spawn(async move {
                closed.reached.await.unwrap();
                drop(handle.lock_now());
                drop(closed.release);
            });
        }
        "protection behind" => {
            *GATE.lock().unwrap() = "record fails".into();
            let lock = handle.lock_now();
            tokio::spawn(async move {
                assert!(lock.saved().await.is_err());
                quit();
            });
        }
        "worker dies" => {
            *GATE.lock().unwrap() = "die".into();
            tokio::spawn(async move {
                let _ = handle.untracked_store().audit_log(1).await;
                let mut changed = handle.watch_changes();
                while !handle.shutdown_view().saving_stopped {
                    changed.changed().await.unwrap();
                }
                quit();
            });
        }
        "late close" | "stuck close" => {
            block_at("BeforeCommit");
            let store = handle.untracked_store();
            tokio::spawn(async move {
                store
                    .record_pairing_rejected(OffsetDateTime::now_utc())
                    .await
            });
            let release = case == "late close";
            std::thread::spawn(move || {
                wait_until_blocked();
                quit();
                if release {
                    std::thread::sleep(Duration::from_secs(12));
                    OPEN.store(true, Ordering::SeqCst);
                }
            });
        }
        "stuck output" => stuck_output(handle, runtime, false),
        // Its looks panic before the shutdown and at the first look that sees `Forced`.
        "exit thread panics, then stuck output" => stuck_output(handle, runtime, true),
        "exit thread panics, then normal" => {
            exit::faults::PANICS_BEFORE.store(3, Ordering::SeqCst);
            std::thread::spawn(move || {
                wait_for_panics(3);
                quit();
            });
        }
        "saving stops" => {
            *GATE.lock().unwrap() = "permanent".into();
            tokio::spawn(async move {
                assert!(handle.audit_log(1).await.is_err());
                let mut changed = handle.watch_changes();
                while !handle.shutdown_view().saving_stopped {
                    changed.changed().await.unwrap();
                }
                quit();
            });
        }
        "panic in main" => {
            block_at("BeforeCommit");
            drop(handle.lock_now());
            wait_until_blocked();
            panic!("injected panic");
        }
        "panic in a task" => {
            let task = tokio::spawn(async { panic!("injected panic") });
            tokio::spawn(async move {
                assert!(task.await.unwrap_err().is_panic());
                quit();
            });
        }
        "ctrl-c" => detector::signal(0),
        "ctrl-break" => detector::signal(1),
        // It shuts down because of the signal from before the start.
        "ctrl-c while starting" => {}
        // The parent shuts these down over the admin channel.
        "ipc stop" | "no console" => {}
        // The lock's save waits, so a forced shutdown has something to give up.
        "ipc forced" => {
            block_at("BeforeCommit");
            drop(handle.lock_now());
        }
        // What the console handler does for a close of the window, on its own thread.
        "close, clean" => {
            eprintln!("\nCLOSE NOW");
            exit::simulate_console_event(CTRL_CLOSE_EVENT);
        }
        // The same while the shutdown cannot end, because a save is stuck.
        "close, stuck" => {
            block_at("BeforeCommit");
            drop(handle.lock_now());
            std::thread::spawn(|| {
                wait_until_blocked();
                eprintln!("\nCLOSE NOW");
                exit::simulate_console_event(CTRL_CLOSE_EVENT);
            });
        }
        // A logoff and a shutdown of Windows take the same path as a close.
        "logoff, clean" => {
            eprintln!("\nCLOSE NOW");
            exit::simulate_console_event(CTRL_LOGOFF_EVENT);
        }
        "windows shutdown, clean" => {
            eprintln!("\nCLOSE NOW");
            exit::simulate_console_event(CTRL_SHUTDOWN_EVENT);
        }
        // Two events at once, while the shutdown cannot end: each has its handler thread.
        "close twice, stuck" => {
            block_at("BeforeCommit");
            drop(handle.lock_now());
            std::thread::spawn(|| {
                wait_until_blocked();
                eprintln!("\nCLOSE NOW");
                exit::simulate_console_event(CTRL_CLOSE_EVENT);
                exit::simulate_console_event(CTRL_CLOSE_EVENT);
            });
        }
        // A stuck save, and a forced shutdown that is committed while the handler writes its
        // text: after its first look at the flags, before its last one.
        "close, forced late" => {
            block_at("BeforeCommit");
            drop(handle.lock_now());
            let late = handle.clone();
            *exit::faults::IN_CLOSE_TEXT.lock().unwrap() = Some(Box::new(move || force_now(&late)));
            std::thread::spawn(|| {
                wait_until_blocked();
                eprintln!("\nCLOSE NOW");
                exit::simulate_console_event(CTRL_CLOSE_EVENT);
            });
        }
        // The store is stuck in a write that the bridge knows nothing about, so its close never
        // ends. Nothing is unsaved. The child starts the shutdown itself once it is stuck.
        "ipc abandon" => {
            stuck_store(&handle);
            std::thread::spawn(move || {
                wait_until_blocked();
                exit::say(STORE_STUCK);
                quit();
                // A33: the close counts as stuck only after 30 s. Move the daemon's clock on
                // once it has begun, instead of waiting. A shutdown that never gets there (with
                // something unsaved) is left as it is.
                let start = std::time::Instant::now();
                while start.elapsed() < Duration::from_secs(20) {
                    if handle.shutdown_view().phase == ShutdownPhase::Closing {
                        handle.advance_clock_for_test(bridge_admin::proto::STORE_CLOSE_STUCK_AFTER);
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            });
        }
        // The same with a poisoned state, and the parent starts the shutdown over the admin
        // channel, after it tried to abandon while running.
        "ipc abandon, poisoned" => {
            handle.poison_for_test();
            stuck_store(&handle);
            std::thread::spawn(move || {
                wait_until_blocked();
                exit::say(STORE_STUCK);
            });
        }
        other => panic!("no such case: {other}"),
    }
}

/// Blocks the store in a write that the bridge does not track, so that it never closes.
fn stuck_store(handle: &BridgeHandle) {
    block_at("BeforeCommit");
    let store = handle.untracked_store();
    tokio::spawn(async move {
        let _ = store
            .record_pairing_rejected(OffsetDateTime::now_utc())
            .await;
    });
}

/// Wait until the exit thread has panicked this often.
fn wait_for_panics(n: usize) {
    let start = Instant::now();
    while exit::faults::INJECTED.load(Ordering::SeqCst) < n {
        assert!(start.elapsed() < Duration::from_secs(20), "no panics");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Nobody reads the output, and then every thread of the runtime gets stuck in it, the console
/// included. Then the shutdown is forced. With `dying`, the exit thread panics first.
fn stuck_output(handle: Arc<BridgeHandle>, runtime: tokio::runtime::Handle, dying: bool) {
    if dying {
        exit::faults::PANICS_BEFORE.store(3, Ordering::SeqCst);
        exit::faults::PANIC_AT_FORCED.store(true, Ordering::SeqCst);
    }
    // So that the shutdown cannot end before it is forced.
    block_at("BeforeCommit");
    drop(handle.lock_now());
    // This thread holds the lock of stdout, in a write that never ends. The pipe may already be
    // full, so even its first write may block. It counts from 1 once it holds the lock.
    let written = Arc::new(AtomicUsize::new(0));
    let count = written.clone();
    std::thread::spawn(move || {
        let mut out = std::io::stdout().lock();
        count.store(1, Ordering::SeqCst);
        loop {
            let _ = out.write_all(&[b'x'; 512]);
            let _ = out.flush();
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    std::thread::spawn(move || {
        wait_until_blocked();
        if dying {
            // One is enough: a thread that died of it would never see `Forced`.
            wait_for_panics(1);
        }
        let mut last = 0;
        loop {
            std::thread::sleep(Duration::from_millis(300));
            let now = written.load(Ordering::SeqCst);
            if now > 0 && now == last {
                break;
            }
            last = now;
        }
        // Now every thread of the runtime gets stuck there as well, the console included.
        for _ in 0..256 {
            runtime.spawn(async { exit::say("stuck") });
        }
        std::thread::sleep(Duration::from_millis(300));
        force_now(&handle);
    });
}

// -------------------------------------------------------------------------------- the parent

/// A15: from the decision to force to the end of the process, at most 1.5 s. Of that, `exit.rs`
/// uses at most [`exit::FORCED_OUTPUT_LIMIT`] and one [`exit::FORCED_POLL`]. There is no slack
/// for load on top: a forced end that takes longer here is a failure, not noise.
///
/// The measure starts when the parent reads the line `FORCED NOW`, which the child prints right
/// after the decision, and ends when the parent sees that the child has ended, which it checks
/// every 2 ms. It can come out shorter than the real time, by as long as that line took to arrive.
/// Measured on Windows 11 (2026-12-02): 1.02 to 1.11 s where the exit thread waits its full
/// second, and below 0.1 s where the console ends the process first.
const A15_LIMIT: Duration = Duration::from_millis(1500);

const _: () = assert!(
    exit::FORCED_OUTPUT_LIMIT.as_millis() + exit::FORCED_POLL.as_millis() < A15_LIMIT.as_millis()
);

/// A forced end took no longer than A15 allows.
#[track_caller]
fn within_a15(after: Duration, case: &str) {
    assert!(
        after < A15_LIMIT,
        "{case}: the forced end took {after:?}, more than the {A15_LIMIT:?} of A15"
    );
}

struct Ended {
    case: String,
    code: Option<i32>,
    stdout: String,
    stderr: String,
    /// From the line `FORCED NOW` to the end of the process.
    after_forced: Option<Duration>,
}

impl Ended {
    #[track_caller]
    fn check(&self, code: u8, stdout: &str) {
        let shown = format!("{}:\n{}\n---\n{}", self.case, self.stdout, self.stderr);
        assert_eq!(self.code, Some(code.into()), "{shown}");
        assert!(self.stdout.contains(stdout), "{shown}");
        assert!(!self.stderr.contains("CLEANUP"), "{shown}");
        let clean = self.stdout.contains("complete: everything is saved");
        assert_eq!(clean, code == 0, "{shown}");
        let forced = self.stdout.contains("SHUTDOWN WAS FORCED");
        assert!(code == exit::FORCED || !forced, "{shown}");
    }
}

fn spawn(root: &TestRoot, case: &str) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "exit_tests::child_process",
            "--ignored",
            "--nocapture",
        ])
        .env(CHILD_DIR, root.data())
        .env(CHILD_ROOT, root.record_root())
        .env(CHILD_CASE, case)
        // Already unused, because the data directory is set. A second safeguard.
        .env("LOCALAPPDATA", root.join("localappdata"))
        // A hidden console of its own, which its signals stay in.
        .creation_flags(0x0800_0000)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Kills its child when it is dropped, unless it has ended, and waits for it. So a test that
/// fails at any point leaves no process behind, and none that still uses its directory.
struct Reaped<'a>(&'a mut Child);

impl Drop for Reaped<'_> {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

/// Wait for exactly this child. If it does not end in time, only this one is ended.
fn wait_or_kill(child: &mut Child, limit: Duration) -> Option<i32> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        if start.elapsed() > limit {
            child.kill().unwrap();
            child.wait().unwrap();
            return None;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn run_child(root: &TestRoot, case: &str) -> Ended {
    let mut child = spawn(root, case);
    let child = Reaped(&mut child);
    let mut out = child.0.stdout.take().unwrap();
    let stderr = BufReader::new(child.0.stderr.take().unwrap());
    let forced = Arc::new(Mutex::new(None));
    let seen = forced.clone();
    let err = std::thread::spawn(move || {
        let mut text = String::new();
        for line in stderr.lines().map_while(Result::ok) {
            if line == "FORCED NOW" {
                *seen.lock().unwrap() = Some(Instant::now());
            }
            text += &format!("{line}\n");
        }
        text
    });
    // With stuck output, nothing reads it until the process has ended.
    let read_at_once = !case.contains("stuck output");
    let read = move || {
        let mut bytes = Vec::new();
        let _ = out.read_to_end(&mut bytes);
        String::from_utf8_lossy(&bytes).replace("\r\n", "\n")
    };
    let (reader, later) = if read_at_once {
        (Some(std::thread::spawn(read)), None)
    } else {
        (None, Some(read))
    };
    let code = wait_or_kill(&mut *child.0, Duration::from_secs(90));
    let ended = Instant::now();
    let after_forced = forced.lock().unwrap().map(|at| ended.duration_since(at));
    Ended {
        case: case.into(),
        code,
        stdout: match (reader, later) {
            (Some(reader), _) => reader.join().unwrap(),
            (_, Some(mut read)) => read(),
            _ => unreachable!(),
        },
        stderr: err.join().unwrap(),
        after_forced,
    }
}

/// Open the directory with the real store again. It must open, with the same identity and
/// device, and neither may have been lost. Returns whether it is locked.
async fn reopen(root: &TestRoot) -> bool {
    let start = Bridge::start(config(root.data(), root.record_root()));
    let h = start.await.expect("the store does not open");
    assert!(!h.is_first_run());
    let ids: Vec<_> = h.devices().into_iter().map(|d| d.device_id).collect();
    assert_eq!(ids, ["dev-a"]);
    let locked = h.is_emergency_locked();
    let view = h.shutdown().await;
    assert_eq!(view.phase, ShutdownPhase::Closed);
    locked
}

/// A new store with one device, which is not revoked.
async fn new_store() -> TestRoot {
    let root = TestRoot::new();
    let h = Bridge::start(config(root.data(), root.record_root()));
    let h = h.await.unwrap();
    let now = OffsetDateTime::now_utc();
    let device = DeviceRecord {
        device_id: "dev-a".into(),
        name: "phone".into(),
        platform: "android".into(),
        cert_serial_hex: "0a".into(),
        not_after: now + time::Duration::days(1),
        registered_at: now,
        revoked_at: None,
        permissions: Default::default(),
        device_spki_fingerprint: None,
    };
    h.seed_device(device).await.unwrap();
    assert_eq!(h.shutdown().await.phase, ShutdownPhase::Closed);
    root
}

async fn case(name: &str) -> (TestRoot, Ended) {
    let root = new_store().await;
    let name = name.to_string();
    tokio::task::spawn_blocking(move || {
        let ended = run_child(&root, &name);
        (root, ended)
    })
    .await
    .unwrap()
}

/// The detector notices what the two ways of ending a process that we do not use would run.
/// Without this, its silence everywhere else would prove nothing.
#[tokio::test]
async fn the_cleanup_detector_notices_both_kinds_of_cleanup() {
    let (_root, ended) = case("control: ExitProcess").await;
    assert_eq!(ended.code, Some(7), "{}", ended.stderr);
    assert!(ended.stderr.contains("CLEANUP: detach"), "{}", ended.stderr);
    // It links the CRT as a DLL, so this runs no exit handlers. See `exit.rs`.
    assert!(
        !ended.stderr.contains("CLEANUP: atexit"),
        "{}",
        ended.stderr
    );

    let (_root, ended) = case("control: exit of the CRT").await;
    assert_eq!(ended.code, Some(8), "{}", ended.stderr);
    assert!(ended.stderr.contains("CLEANUP: atexit"), "{}", ended.stderr);
}

/// Everything that ends without being forced: the code fits the text, nothing that was printed
/// is lost, not even an unfinished line, and no cleanup runs. The store opens again afterwards.
#[tokio::test]
async fn real_processes_end_normally_with_the_right_code_and_output() {
    let (root, ended) = case("normal").await;
    ended.check(exit::OK, "shutdown complete: everything is saved\n");
    assert!(ended.stdout.contains("PARTIAL LINE"), "{}", ended.stdout);
    assert!(!reopen(&root).await);

    let (root, ended) = case("late lock").await;
    let text = "came too late to be saved. Before you stop or restart anything, disconnect";
    ended.check(exit::UNSAVED, text);
    let item = "In detail:\n  emergency lock: NOT SAVED";
    assert!(ended.stdout.contains(item), "{}", ended.stdout);
    assert!(!reopen(&root).await);

    let (root, ended) = case("protection behind").await;
    ended.check(
        exit::PROTECTION_BEHIND,
        "PROTECTION WAS NOT UPDATED for a change that was saved. The next start may be",
    );
    assert!(
        !ended.stdout.contains("everything is saved"),
        "{}",
        ended.stdout
    );
    // Here it can be repaired. That is never promised.
    assert!(reopen(&root).await);

    let (root, ended) = case("worker dies").await;
    ended.check(exit::UNSAVED, "IT IS NOT CERTAIN THAT EVERYTHING IS SAVED");
    assert!(!reopen(&root).await);

    // A permanent error with nothing unsaved used to end with 0 and "everything is saved".
    let (root, ended) = case("saving stops").await;
    ended.check(
        exit::SAVING_FAILED,
        "shutdown complete, but SOME RECORDS OF THIS RUN MAY NOT HAVE BEEN SAVED: an error \
         stopped all saving. Before you stop or restart anything, disconnect this PC",
    );
    assert!(ended.stdout.contains("NOTHING CAN BE SAVED ANY MORE"));
    assert!(!reopen(&root).await);

    let (root, ended) = case("panic in a task").await;
    ended.check(exit::OK, "shutdown complete: everything is saved\n");
    assert!(!reopen(&root).await);

    let (_root, ended) = case("usage").await;
    ended.check(exit::USAGE, "");
    assert!(ended.stderr.contains("usage: agettalk-bridge"));
}

/// The old 10 s limit has no effect any more. A store that closes after 12 s ends normally, with
/// code 0, after showing why it was waiting. One that never closes keeps the process running
/// until the test ends it, and the store still opens afterwards.
#[tokio::test]
async fn a_real_process_never_exits_while_its_store_is_not_closed() {
    let start = Instant::now();
    let (root, ended) = case("late close").await;
    ended.check(exit::OK, "shutdown complete: everything is saved\n");
    assert!(start.elapsed() >= Duration::from_secs(12));
    let reason = blocker_text(ExitBlocker::StoreClosing);
    let before_end = ended.stdout.split("shutdown complete").next().unwrap();
    assert!(before_end.matches(reason).count() >= 2, "{}", ended.stdout);
    assert!(!reopen(&root).await);

    let root = new_store().await;
    let (root, waited, stdout) = tokio::task::spawn_blocking(move || {
        let mut child = spawn(&root, "stuck close");
        // Whatever fails below, the child never outlives this, or `root`.
        let child = Reaped(&mut child);
        let mut out = BufReader::new(child.0.stdout.take().unwrap());
        let mut text = String::new();
        // From the moment the store is closing.
        while !text.contains(reason) {
            assert_ne!(out.read_line(&mut text).unwrap(), 0, "{text}");
        }
        let closing = Instant::now();
        let reader = std::thread::spawn(move || {
            let _ = out.read_to_string(&mut text);
            text
        });
        let limit = Duration::from_secs(13);
        let code = wait_or_kill(&mut *child.0, limit);
        assert_eq!(code, None, "it ended by itself with code {code:?}");
        (root, closing.elapsed(), reader.join().unwrap())
    })
    .await
    .unwrap();
    assert!(waited >= Duration::from_secs(13));
    assert!(stdout.matches(reason).count() >= 2, "{stdout}");
    assert!(
        !stdout.contains("complete") && !stdout.contains("EXITING"),
        "{stdout}"
    );
    assert!(!reopen(&root).await);
}

/// A forced shutdown while the worker is in each step of a real commit: the open transaction, the
/// commit, the anchor, and setting and flushing the record. It has the right code, shows nothing
/// as saved, and runs no cleanup. Then the store opens, and the lock is there exactly if its
/// transaction was committed.
#[tokio::test]
async fn real_processes_are_forced_during_every_step_of_a_commit() {
    for (point, committed) in [
        ("BeforeCommit", false),
        ("AfterCommit", true),
        ("BeforeAnchor", true),
        ("AfterAnchor", true),
        ("Set", true),
        ("Flush", true),
        ("AfterRecord", true),
    ] {
        let (root, ended) = case(&format!("forced at {point}")).await;
        ended.check(exit::FORCED, "SHUTDOWN WAS FORCED");
        assert!(!ended.stdout.contains(": saved"), "{}", ended.stdout);
        let after = ended.after_forced.unwrap();
        within_a15(after, point);
        assert_eq!(reopen(&root).await, committed, "{point}");
    }
}

/// The same while the worker is doing real work all the time, so without any pause in test code.
/// Whatever it was doing, nothing cleans up meanwhile, and the store opens again.
#[tokio::test]
async fn real_processes_are_forced_while_sqlcipher_is_busy() {
    for delay in [0, 37, 111, 180, 263, 420] {
        let (root, ended) = case(&format!("forced while busy after {delay}")).await;
        ended.check(exit::FORCED, "SHUTDOWN WAS FORCED");
        // It may or may not be locked.
        reopen(&root).await;
    }
}

/// Nobody reads the output, and the console and every thread of the runtime are stuck in it. A
/// forced shutdown still ends within its limit, with its code. Its output may be lost.
#[tokio::test]
async fn stuck_output_never_holds_up_a_forced_shutdown() {
    let (root, ended) = case("stuck output").await;
    assert_eq!(ended.code, Some(exit::FORCED.into()), "{}", ended.stderr);
    assert!(!ended.stderr.contains("CLEANUP"), "{}", ended.stderr);
    let after = ended.after_forced.unwrap();
    assert!(after >= exit::FORCED_OUTPUT_LIMIT / 2, "{after:?}");
    within_a15(after, ended.case.as_str());
    reopen(&root).await;
}

/// The exit thread panics, before the shutdown and in the very look that first sees `Forced`.
/// With the console and the runtime stuck, nothing else could end a forced shutdown, and it
/// still ends within its limit. A panic never ends the process by itself: after the same panics,
/// a normal shutdown ends with 0, not 3.
#[tokio::test]
async fn an_exit_thread_that_panics_still_ends_only_a_forced_shutdown() {
    let at_forced = "injected panic in the exit thread, in phase Forced";
    let before = |stderr: &str| {
        let all = stderr.matches("injected panic in the exit thread, in phase ");
        all.count() - stderr.matches(at_forced).count()
    };
    let (root, ended) = case("exit thread panics, then stuck output").await;
    let shown = format!("{:?}\n{}", ended.code, ended.stderr);
    assert!(
        ended.stderr.contains("FORCED NOW"),
        "it ended before: {shown}"
    );
    assert_eq!(
        ended.code,
        Some(exit::FORCED.into()),
        "never ended: {shown}"
    );
    assert!(!ended.stderr.contains("CLEANUP"), "{shown}");
    assert_eq!(ended.stderr.matches(at_forced).count(), 1, "{shown}");
    assert!(before(&ended.stderr) >= 1, "{shown}");
    let after = ended.after_forced.unwrap();
    assert!(after >= exit::FORCED_OUTPUT_LIMIT / 2, "{after:?}");
    within_a15(after, ended.case.as_str());
    reopen(&root).await;

    let (root, ended) = case("exit thread panics, then normal").await;
    ended.check(exit::OK, "shutdown complete: everything is saved\n");
    assert!(ended.stdout.contains("PARTIAL LINE"), "{}", ended.stdout);
    assert_eq!(before(&ended.stderr), 3, "{}", ended.stderr);
    assert!(!ended.stderr.contains(at_forced), "{}", ended.stderr);
    assert!(!reopen(&root).await);
}

/// A test that fails while its child runs leaves no process behind.
#[test]
fn a_failing_test_leaves_no_child_running() {
    let root = TestRoot::new();
    let mut child = spawn(&root, "idle");
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _child = Reaped(&mut child);
        std::thread::sleep(Duration::from_millis(200));
        panic!("a test fails here");
    }));
    assert!(failed.is_err());
    let ended = child.try_wait().unwrap().is_some();
    if !ended {
        // Not even a failure of this test may leave it running.
        let _ = child.kill();
        let _ = child.wait();
    }
    assert!(ended, "the child was left running");
}

/// A panic in `main` while the worker is in a write, and every kind of failed start, never run
/// any cleanup either. Nothing is shown as saved, and the store opens again.
#[tokio::test]
async fn panics_and_failed_starts_run_no_cleanup() {
    let (root, ended) = case("panic in main").await;
    ended.check(exit::PANICKED, "");
    assert!(ended.stderr.contains("stopped by an internal error"));
    assert!(!ended.stdout.contains("saved"), "{}", ended.stdout);
    assert!(!reopen(&root).await);

    let (root, ended) = case("worker panics while starting").await;
    ended.check(exit::FAILED, "");
    assert!(ended.stderr.contains("the storage worker could not start"));
    assert!(!reopen(&root).await);

    // The directory is already in use.
    let root = new_store().await;
    let h = Bridge::start(config(root.data(), root.record_root()));
    let h = h.await.unwrap();
    let (root, ended) = tokio::task::spawn_blocking(move || {
        let ended = run_child(&root, "normal");
        (root, ended)
    })
    .await
    .unwrap();
    ended.check(exit::FAILED, "");
    assert!(
        ended.stderr.contains("another AGETTALK Bridge"),
        "{}",
        ended.stderr
    );
    h.shutdown().await;
    assert!(!reopen(&root).await);
}

/// Real signals from Windows: each one shuts down normally. That includes Ctrl-C while the store
/// is being opened, where Windows would end the process with `ExitProcess` by default.
#[tokio::test]
async fn real_ctrl_c_and_ctrl_break_shut_down_normally() {
    for name in ["ctrl-c", "ctrl-break", "ctrl-c while starting"] {
        let (root, ended) = case(name).await;
        ended.check(exit::OK, "shutdown complete: everything is saved\n");
        assert!(!reopen(&root).await, "{name}");
    }
}

// ------------------------------------------------- the admin channel, no console, closing (S4)

/// The pipe of a child that runs with the admin server: named after its data directory.
fn target(root: &TestRoot) -> AdminTarget {
    let process = bridge_admin::process_token::check_current_process().unwrap();
    AdminTarget::for_existing_dir(&root.data(), &process).unwrap()
}

/// A child of one of the [`ADMIN_CASES`]. Once it has started (its pipe exists then), `act` runs
/// on this runtime with its pipe and its process, and returns when its measure starts, if it
/// has one. The child must end within `limit`. The duration is from `act`'s instant, or else
/// from the child's line `CLOSE NOW`, to the end of the process.
fn run_started(
    root: &TestRoot,
    case: &str,
    limit: Duration,
    act: impl AsyncFnOnce(AdminTarget, &mut Child, Seen) -> Option<Instant>,
) -> (Ended, Option<Duration>) {
    let runtime = tokio::runtime::Handle::current();
    let mut child = spawn(root, case);
    let child = Reaped(&mut child);
    let out = BufReader::new(child.0.stdout.take().unwrap());
    let stderr = BufReader::new(child.0.stderr.take().unwrap());
    let (started_tx, started) = std::sync::mpsc::channel();
    let lines = Seen::default();
    let stdout_lines = lines.clone();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        for line in out.lines().map_while(Result::ok) {
            if line.starts_with("fingerprint:") {
                let _ = started_tx.send(());
            }
            stdout_lines.0.lock().unwrap().push(line.clone());
            text += &format!("{line}\n");
        }
        text
    });
    let close = Arc::new(Mutex::new(None));
    let seen = close.clone();
    let err = std::thread::spawn(move || {
        let mut text = String::new();
        for line in stderr.lines().map_while(Result::ok) {
            if line == "CLOSE NOW" {
                *seen.lock().unwrap() = Some(Instant::now());
            }
            text += &format!("{line}\n");
        }
        text
    });
    let ready = started.recv_timeout(Duration::from_secs(60));
    let mark = match ready {
        Ok(()) => runtime.block_on(act(target(root), &mut *child.0, lines)),
        Err(_) => None,
    };
    let code = wait_or_kill(&mut *child.0, limit);
    let end = Instant::now();
    let from = mark.or(*close.lock().unwrap());
    let ended = Ended {
        case: case.into(),
        code,
        stdout: reader.join().unwrap(),
        stderr: err.join().unwrap(),
        after_forced: None,
    };
    (ended, from.map(|at| end.duration_since(at)))
}

/// [`run_started`] for a new store, on a blocking thread.
async fn started_case(
    name: &str,
    limit: Duration,
    act: impl AsyncFnOnce(AdminTarget, &mut Child, Seen) -> Option<Instant> + Send + 'static,
) -> (TestRoot, Ended, Option<Duration>) {
    let root = new_store().await;
    let name = name.to_string();
    tokio::task::spawn_blocking(move || {
        let (ended, after) = run_started(&root, &name, limit, act);
        (root, ended, after)
    })
    .await
    .unwrap()
}

const T: Duration = Duration::from_secs(10);

/// The child's stdout lines so far, for an `act` that waits for one of them.
#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<String>>>);

impl Seen {
    /// Waits, for at most 30 s, until the child has printed this line.
    async fn line(&self, line: &str) {
        let start = Instant::now();
        while !self.0.lock().unwrap().iter().any(|l| l == line) {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "never printed {line}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

async fn admin_session(target: &AdminTarget, log: &StateLog) -> Session {
    let client = ClientKind::new("test").unwrap();
    let version = bridge_admin::proto::Version::new("0.1.0").unwrap();
    Session::open(target, log, client, version, T)
        .await
        .unwrap()
}

/// `shutdown` over the admin channel, answered with the shutdown's state.
async fn ipc_shutdown(s: &mut Session) {
    let cmd = AdminCommand::Shutdown(Empty {});
    let mut action = Action::new(&cmd);
    let prepared = s.change(cmd, &mut action).unwrap();
    let ChangeResult::Answered(answer) = prepared.send(T).await else {
        panic!("shutdown was not answered");
    };
    assert!(matches!(answer.into_answer(), Some(OkResult::Shutdown(_))));
}

/// Shows everything, and accepts.
struct Screen;

impl ForceWarningScreen for Screen {
    type Error = std::convert::Infallible;
    fn risk(&mut self, _: ForceRisk) -> Result<(), Self::Error> {
        Ok(())
    }
    fn counts(&mut self, _: &UnsavedCounts) -> Result<(), Self::Error> {
        Ok(())
    }
    fn items(&mut self, _: &[UnsavedItem], _: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn running(&mut self, _: &[RunningOperations]) -> Result<(), Self::Error> {
        Ok(())
    }
    fn saving(&mut self, _: SavingStopped) -> Result<(), Self::Error> {
        Ok(())
    }
    fn concerns(&mut self, _: &ShutdownConcerns) -> Result<(), Self::Error> {
        Ok(())
    }
    fn observed(&mut self, _: Option<&UnsavedObserved>, _: Instant) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// A32, A30.5: a graceful shutdown that came over the admin channel ends the process, with the
/// code and the text of the final view, like any other.
#[tokio::test]
async fn a_shutdown_over_the_admin_channel_ends_the_process() {
    let (root, ended, _) = started_case("ipc stop", Duration::from_secs(30), async |pipe, _, _| {
        let log = StateLog::new();
        ipc_shutdown(&mut admin_session(&pipe, &log).await).await;
        None
    })
    .await;
    ended.check(exit::OK, "shutdown complete: everything is saved\n");
    assert!(!reopen(&root).await);
}

/// A30.5: a forced shutdown over the admin channel is still ended by the exit thread, after its
/// reply (the client has it here) and after [`exit::FORCED_OUTPUT_LIMIT`]: the console that
/// saw `Forced` first does not end it.
#[tokio::test]
async fn a_forced_shutdown_over_the_admin_channel_ends_through_the_exit_thread() {
    let act = async |pipe: AdminTarget, _: &mut Child, _: Seen| {
        let log = StateLog::new();
        let mut s = admin_session(&pipe, &log).await;
        ipc_shutdown(&mut s).await;
        let reply = s
            .request(AdminCommand::Snapshot(Empty {}))
            .unwrap()
            .send(T)
            .await;
        let shown = reply
            .unwrap()
            .force_warning()
            .unwrap()
            .show(&mut Screen)
            .unwrap();
        let confirmation = shown.check(&log).unwrap().confirm();
        let mut action = Action::force_shutdown();
        let result = s.force_shutdown(confirmation, &log, &mut action, T).await;
        assert!(matches!(result, ForceResult::Committed(_)), "{result:?}");
        Some(Instant::now())
    };
    let (root, ended, after) = started_case("ipc forced", Duration::from_secs(30), act).await;
    ended.check(exit::FORCED, "SHUTDOWN WAS FORCED");
    let after = after.unwrap();
    assert!(
        after >= exit::FORCED_OUTPUT_LIMIT / 2,
        "ended first: {after:?}"
    );
    within_a15(after, &ended.case);
    reopen(&root).await;
}

/// A30.5: a daemon with null stdin has no console. Nothing reads it, so its end shuts nothing
/// down; the admin channel does.
#[tokio::test]
async fn a_daemon_without_a_console_is_not_shut_down_by_the_end_of_its_input() {
    let act = async |pipe: AdminTarget, child: &mut Child, _: Seen| {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let running = child.try_wait().unwrap().is_none();
        assert!(running, "it ended without being asked to");
        let log = StateLog::new();
        ipc_shutdown(&mut admin_session(&pipe, &log).await).await;
        None
    };
    let (root, ended, _) = started_case("no console", Duration::from_secs(30), act).await;
    ended.check(exit::OK, "shutdown complete: everything is saved\n");
    assert!(ended.stdout.contains(NO_CONSOLE), "{}", ended.stdout);
    assert!(!reopen(&root).await);
}

/// A30-가, with the console handler's own code on a thread of its own (a real close of the
/// window can't be made safely here). A shutdown that can end does, with its own code, well
/// within the 4 s. One that can't is ended by the handler with code 5 and its text, after 4 s and
/// before Windows' 5 s.
#[tokio::test]
async fn a_closed_console_ends_within_the_limit_with_0_or_5() {
    let none = async |_: AdminTarget, _: &mut Child, _: Seen| None;
    let (root, ended, after) = started_case("close, clean", Duration::from_secs(30), none).await;
    ended.check(exit::OK, "shutdown complete: everything is saved\n");
    let after = after.unwrap();
    assert!(after < exit::CLOSE_LIMIT, "{after:?}");
    assert!(!reopen(&root).await);

    let (root, ended, after) = started_case("close, stuck", Duration::from_secs(30), none).await;
    ended.check(exit::UNSAVED, "");
    assert!(ended.stderr.contains(exit::CLOSE_TEXT), "{}", ended.stderr);
    let after = after.unwrap();
    let windows = Duration::from_secs(5);
    assert!(
        after >= exit::CLOSE_LIMIT - Duration::from_millis(100),
        "{after:?}"
    );
    assert!(after < windows - Duration::from_millis(300), "{after:?}");
    assert!(!reopen(&root).await);
}

// ------------------------------------------- abandoned shutdowns and close events (A30-가, slice 5)

/// Shows everything of an abandon warning, and accepts.
struct AbandonScreen;

impl AbandonWarningScreen for AbandonScreen {
    type Error = std::convert::Infallible;
    fn risk(&mut self, _: AbandonRisk) -> Result<(), Self::Error> {
        Ok(())
    }
    fn why(&mut self, _: AbandonWhy) -> Result<(), Self::Error> {
        Ok(())
    }
    fn observed(&mut self, _: Option<&UnsavedObserved>, _: Instant) -> Result<(), Self::Error> {
        Ok(())
    }
}

async fn snapshot(s: &mut Session) -> Reply {
    let request = s.request(AdminCommand::Snapshot(Empty {})).unwrap();
    request.send(T).await.unwrap()
}

/// Reads states until one can be abandoned: closing, stuck, nothing unsaved.
async fn stuck_warning(s: &mut Session) -> AbandonWarning {
    let start = Instant::now();
    loop {
        if let Ok(warning) = snapshot(s).await.abandon_warning() {
            return warning;
        }
        assert!(start.elapsed() < Duration::from_secs(30), "never stuck");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Shows it, confirms it, and sends it once.
async fn abandon(s: &mut Session, log: &StateLog, warning: AbandonWarning) -> AbandonResult {
    let shown = warning.show(&mut AbandonScreen).unwrap();
    let confirmation = shown.check(log).unwrap().confirm();
    let mut action = Action::abandon_shutdown();
    s.abandon_shutdown(confirmation, log, &mut action, T).await
}

/// A30-가: a shutdown whose store does not close, with nothing unsaved, is ended by the owner's
/// confirmation over the admin channel. The gate commits, the client gets the reply, and the
/// exit thread ends the process with code 5 and its text, after the reply had its time.
#[tokio::test]
async fn a_stuck_shutdown_with_nothing_unsaved_is_abandoned_with_code_5() {
    let act = async |pipe: AdminTarget, _: &mut Child, seen: Seen| {
        seen.line(STORE_STUCK).await;
        let log = StateLog::new();
        let mut s = admin_session(&pipe, &log).await;
        let warning = stuck_warning(&mut s).await;
        let result = abandon(&mut s, &log, warning).await;
        assert!(matches!(result, AbandonResult::Committed(_)), "{result:?}");
        Some(Instant::now())
    };
    let (root, ended, after) = started_case("ipc abandon", Duration::from_secs(30), act).await;
    ended.check(exit::UNSAVED, "SHUTDOWN WAS ABANDONED");
    let after = after.unwrap();
    assert!(
        after >= exit::FORCED_OUTPUT_LIMIT / 2,
        "ended first: {after:?}"
    );
    within_a15(after, &ended.case);
    reopen(&root).await;
}

/// A30-가: an abandon never gives up on anything unsaved. A lock whose save waits behind the
/// stuck store is unsaved: the client offers no abandon, and one that confirms exactly the
/// state as it is now is refused by the gate and ends nothing. Only a forced shutdown gives it
/// up (code 3).
#[tokio::test]
async fn an_abandon_is_refused_with_something_unsaved() {
    let act = async |pipe: AdminTarget, child: &mut Child, seen: Seen| {
        seen.line(STORE_STUCK).await;
        let log = StateLog::new();
        let mut s = admin_session(&pipe, &log).await;
        drop(stuck_warning(&mut s).await);
        let locked = bridge_admin::transport::lock_now(&pipe, T).await;
        assert!(matches!(locked, LockNowResult::Confirmed(_)), "{locked:?}");
        let reply = snapshot(&mut s).await;
        let offered = reply.abandon_warning().err();
        assert_eq!(offered, Some(NoAbandon::SomethingUnsaved));
        let ReadResult::Answered(OkResult::Snapshot(state)) = reply.into_result() else {
            panic!("no state");
        };
        let unsaved = &state.unsaved;
        let blockers = unsaved.observed().unwrap().exit_blockers();
        let shown = AbandonShown::for_test(
            state.lifecycle.known().unwrap(),
            blockers.map(Option::unwrap).collect(),
            unsaved.revision(),
            unsaved.concerns(),
        );
        // As if a client had offered it anyway: exactly this state, from a session whose log
        // has seen nothing newer.
        let other_log = StateLog::new();
        let mut other = admin_session(&pipe, &other_log).await;
        let instance = other.hello().instance_id;
        let confirmation = AbandonConfirmation::for_test(instance, Some(shown));
        let mut action = Action::abandon_shutdown();
        let result = other
            .abandon_shutdown(confirmation, &other_log, &mut action, T)
            .await;
        let AbandonResult::Refused(refused) = result else {
            panic!("{result:?}");
        };
        assert_eq!(refused.refusal(), Refusal::Error(ErrorCode::UnsavedChanged));
        tokio::time::sleep(exit::FORCED_OUTPUT_LIMIT * 2).await;
        assert!(child.try_wait().unwrap().is_none(), "it ended");
        let reply = snapshot(&mut s).await;
        let shown = reply.force_warning().unwrap().show(&mut Screen).unwrap();
        let confirmation = shown.check(&log).unwrap().confirm();
        let mut action = Action::force_shutdown();
        let result = s.force_shutdown(confirmation, &log, &mut action, T).await;
        assert!(matches!(result, ForceResult::Committed(_)), "{result:?}");
        None
    };
    let (root, ended, _) = started_case("ipc abandon", Duration::from_secs(30), act).await;
    ended.check(exit::FORCED, "SHUTDOWN WAS FORCED");
    assert!(
        !ended.stdout.contains("SHUTDOWN WAS ABANDONED"),
        "{}",
        ended.stdout
    );
    reopen(&root).await;
}

/// A31: a poisoned state can be abandoned, as unreadable (its states are `internal`), but only
/// once a shutdown has begun: while running, nothing shows that it is stuck, and the gate
/// refuses. Then the shutdown starts over the admin channel, and the same is committed (5).
#[tokio::test]
async fn a_poisoned_state_is_abandoned_only_once_its_shutdown_has_begun() {
    let act = async |pipe: AdminTarget, child: &mut Child, seen: Seen| {
        seen.line(STORE_STUCK).await;
        let log = StateLog::new();
        let mut s = admin_session(&pipe, &log).await;
        let warning = snapshot(&mut s).await.abandon_warning().unwrap();
        let result = abandon(&mut s, &log, warning).await;
        let AbandonResult::Refused(refused) = result else {
            panic!("{result:?}");
        };
        assert_eq!(
            refused.refusal(),
            Refusal::Error(ErrorCode::NotShuttingDown)
        );
        tokio::time::sleep(exit::FORCED_OUTPUT_LIMIT * 2).await;
        assert!(
            child.try_wait().unwrap().is_none(),
            "it ended while running"
        );
        // Its answer is `internal`, as for every state now; the shutdown starts all the same.
        let cmd = AdminCommand::Shutdown(Empty {});
        let mut action = Action::new(&cmd);
        let _ = s.change(cmd, &mut action).unwrap().send(T).await;
        let warning = snapshot(&mut s).await.abandon_warning().unwrap();
        let result = abandon(&mut s, &log, warning).await;
        assert!(matches!(result, AbandonResult::Committed(_)), "{result:?}");
        Some(Instant::now())
    };
    let case = "ipc abandon, poisoned";
    let (root, ended, after) = started_case(case, Duration::from_secs(30), act).await;
    ended.check(exit::UNSAVED, "SHUTDOWN WAS ABANDONED");
    within_a15(after.unwrap(), &ended.case);
    reopen(&root).await;
}

/// The slice 5 review: a forced shutdown that is committed while the close handler writes its
/// text (after its first look at the flags) still ends with 3, not 5.
#[tokio::test]
async fn a_force_inside_the_close_window_ends_with_3() {
    let none = async |_: AdminTarget, _: &mut Child, _: Seen| None;
    let case = "close, forced late";
    let (root, ended, after) = started_case(case, Duration::from_secs(30), none).await;
    ended.check(exit::FORCED, "");
    assert!(ended.stderr.contains("FORCED NOW"), "{}", ended.stderr);
    assert!(ended.stderr.contains(exit::CLOSE_TEXT), "{}", ended.stderr);
    let after = after.unwrap();
    assert!(
        after >= exit::CLOSE_LIMIT - Duration::from_millis(100),
        "{after:?}"
    );
    assert!(after < Duration::from_millis(4700), "{after:?}");
    reopen(&root).await;
}

/// A logoff and a shutdown of Windows take the same path as a close; two closes at once end
/// the process once, with 5, within the limit.
#[tokio::test]
async fn logoff_shutdown_and_two_closes_take_the_same_path() {
    let none = async |_: AdminTarget, _: &mut Child, _: Seen| None;
    for case in ["logoff, clean", "windows shutdown, clean"] {
        let (root, ended, after) = started_case(case, Duration::from_secs(30), none).await;
        ended.check(exit::OK, "shutdown complete: everything is saved\n");
        let after = after.unwrap();
        assert!(after < exit::CLOSE_LIMIT, "{case}: {after:?}");
        assert!(!reopen(&root).await);
    }
    let case = "close twice, stuck";
    let (root, ended, after) = started_case(case, Duration::from_secs(30), none).await;
    ended.check(exit::UNSAVED, "");
    assert!(ended.stderr.contains(exit::CLOSE_TEXT), "{}", ended.stderr);
    let after = after.unwrap();
    assert!(
        after >= exit::CLOSE_LIMIT - Duration::from_millis(100),
        "{after:?}"
    );
    assert!(after < Duration::from_millis(4700), "{after:?}");
    assert!(!reopen(&root).await);
}

/// The slice 5 review: a close while the start is stuck ends with 5 and its own text, which
/// says that the start had not finished and what is not known, not the shutdown's text.
#[tokio::test]
async fn a_close_during_a_stuck_start_says_that_the_start_had_not_finished() {
    let none = async |_: AdminTarget, _: &mut Child, _: Seen| None;
    let case = "close while starting";
    let (_root, ended, after) = started_case(case, Duration::from_secs(30), none).await;
    ended.check(exit::UNSAVED, "");
    assert!(
        ended.stderr.contains(exit::CLOSE_START_TEXT),
        "{}",
        ended.stderr
    );
    assert!(!ended.stderr.contains(exit::CLOSE_TEXT), "{}", ended.stderr);
    let after = after.unwrap();
    assert!(
        after >= exit::CLOSE_LIMIT - Duration::from_millis(100),
        "{after:?}"
    );
    assert!(after < Duration::from_millis(4700), "{after:?}");
}

// ------------------------------------------------------------------------------ source scan

/// Finds every way to end the process in Rust source, by its tokens, so comments and strings
/// can neither cause a match nor hide one.
mod scan {
    /// Always a way to end a process or thread, wherever the name comes up.
    const ALWAYS: [&str; 10] = [
        "ExitProcess",
        "FatalExit",
        "ExitThread",
        "TerminateProcess",
        "NtTerminateProcess",
        "RtlExitUserProcess",
        "ExitCode",
        "_exit",
        "_Exit",
        "quick_exit",
    ];
    /// Only as a function: `std::process::exit`, `libc::abort`, or either after a `use`. A
    /// method (`.abort()` of a task) or a module (`exit::end`) is something else.
    const CALLS: [&str; 2] = ["exit", "abort"];

    /// The tokens that matter here: identifiers, `::` and single punctuation characters, without
    /// comments, string and character literals, and numbers. Fails on anything left open at the
    /// end, so that a lexer error cannot hide the rest of a file.
    pub fn tokens(src: &str) -> Result<Vec<String>, String> {
        let c: Vec<char> = src.chars().collect();
        let at = |i: usize| c.get(i).copied().unwrap_or('\0');
        let ident = |ch: char| ch == '_' || ch.is_alphanumeric();
        // Returns the index after the closing quote of a string whose content starts at `i`.
        let string_end = |mut i: usize| -> Result<usize, String> {
            loop {
                match c.get(i) {
                    None => return Err("a string is not closed".into()),
                    Some('\\') => i += 2,
                    Some('"') => return Ok(i + 1),
                    Some(_) => i += 1,
                }
            }
        };
        let mut out = Vec::new();
        let mut i = 0;
        while i < c.len() {
            let ch = c[i];
            if ch.is_whitespace() {
                i += 1;
            } else if ch == '/' && at(i + 1) == '/' {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            } else if ch == '/' && at(i + 1) == '*' {
                let mut depth = 1;
                i += 2;
                while depth > 0 {
                    match (c.get(i), at(i + 1)) {
                        (None, _) => return Err("a comment is not closed".into()),
                        (Some('/'), '*') => (depth, i) = (depth + 1, i + 2),
                        (Some('*'), '/') => (depth, i) = (depth - 1, i + 2),
                        _ => i += 1,
                    }
                }
            } else if ch == '"' {
                i = string_end(i + 1)?;
            } else if ch == '\'' {
                if at(i + 1) == '\\' {
                    // An escaped character, such as '\'' or '\u{41}'.
                    i += 3;
                    while i < c.len() && c[i] != '\'' {
                        i += 1;
                    }
                    if i >= c.len() {
                        return Err("a character is not closed".into());
                    }
                    i += 1;
                } else if at(i + 2) == '\'' {
                    i += 3;
                } else {
                    // A lifetime or a label. Its name follows as an identifier.
                    i += 1;
                }
            } else if ch.is_ascii_digit() {
                while i < c.len() && ident(c[i]) {
                    i += 1;
                }
            } else if ident(ch) {
                let start = i;
                while i < c.len() && ident(c[i]) {
                    i += 1;
                }
                let word: String = c[start..i].iter().collect();
                let raw = matches!(word.as_str(), "r" | "br" | "cr");
                if raw && matches!(at(i), '"' | '#') {
                    let hashes = c[i..].iter().take_while(|h| **h == '#').count();
                    let quote = i + hashes;
                    if at(quote) == '"' {
                        let closing: String = std::iter::once('"')
                            .chain(std::iter::repeat_n('#', hashes))
                            .collect();
                        let rest: String = c[quote + 1..].iter().collect();
                        let Some(end) = rest.find(&closing) else {
                            return Err("a raw string is not closed".into());
                        };
                        i = quote + 1 + rest[..end].chars().count() + closing.chars().count();
                        continue;
                    }
                    if word == "r" && hashes == 1 && ident(at(quote)) {
                        // A raw identifier: `r#exit` is `exit`.
                        let start = quote;
                        i = quote;
                        while i < c.len() && ident(c[i]) {
                            i += 1;
                        }
                        out.push(c[start..i].iter().collect());
                        continue;
                    }
                }
                if matches!(word.as_str(), "b" | "c") && at(i) == '"' {
                    i = string_end(i + 1)?;
                    continue;
                }
                out.push(word);
            } else if ch == ':' && at(i + 1) == ':' {
                out.push("::".into());
                i += 2;
            } else {
                out.push(ch.to_string());
                i += 1;
            }
        }
        Ok(out)
    }

    /// Every way to end the process in this source, one entry per use, by name.
    pub fn ends(src: &str) -> Result<Vec<String>, String> {
        let t = tokens(src)?;
        let get = |k: Option<usize>| k.and_then(|k| t.get(k)).map_or("", String::as_str);
        let mut found = Vec::new();
        let mut in_use = false;
        for (k, word) in t.iter().enumerate() {
            let (before, after) = (get(k.checked_sub(1)), get(Some(k + 1)));
            match word.as_str() {
                "use" => in_use = true,
                ";" => in_use = false,
                _ => {}
            }
            // `JoinHandle::abort(&task)` / `AbortHandle::abort(&h)`: a task's method called by
            // its path (cancels the task), not `process::abort`.
            let task_method = word == "abort"
                && before == "::"
                && matches!(get(k.checked_sub(2)), "JoinHandle" | "AbortHandle");
            let call = CALLS.contains(&word.as_str())
                && !task_method
                && after != "::"
                && (before == "::" || in_use || (after == "(" && before != "."));
            let main = word == "main" && before == "::" && get(k.checked_sub(2)) == "tokio";
            if ALWAYS.contains(&word.as_str()) || call || main {
                found.push(word.clone());
            }
        }
        Ok(found)
    }

    /// Whether a Cargo manifest or config sets `panic = "abort"` anywhere, also as a flag.
    pub fn sets_panic_abort(toml: &str) -> bool {
        toml.lines().any(|line| {
            let mut quote = None;
            let code: String = line
                .chars()
                .take_while(|ch| {
                    match (quote, *ch) {
                        (None, '#') => return false,
                        (None, '"' | '\'') => quote = Some(*ch),
                        (Some(q), ch) if q == ch => quote = None,
                        _ => {}
                    }
                    true
                })
                .filter(|ch| !ch.is_whitespace() && !matches!(ch, '"' | '\''))
                .collect();
            code.contains("panic=abort")
        })
    }
}

/// The only places that may end a process, by file (from the workspace root), name and exact
/// count, each with its reason. Fewer is an error too, so that the list stays true.
const ALLOWED_ENDS: [(&str, &str, usize, &str); 11] = [
    (
        "apps/desktop/src/main.rs",
        "ExitCode",
        5,
        "the desktop GUI's own exit status from `main` (import, return type and three values). \
         It is a separate process from the daemon and never opens the store (admin-gui.md §5)",
    ),
    (
        "crates/bridge-admin-cli/src/main.rs",
        "exit",
        1,
        "admin CLI's own exit codes, a separate process from the daemon (A30.2, A30.6). It never \
         opens the store",
    ),
    (
        "crates/bridge-admin/src/transport/windows.rs",
        "abort",
        1,
        "`Impersonation::drop`: if `RevertToSelf` fails, the thread would go on running as the \
         client, a possibly other user, and nothing can safely undo that, so the process ends \
         at once (appendix A30.2). The exit code is 0xC0000409 or similar, not one of ours",
    ),
    (
        "crates/bridge-admin/src/transport/windows_tests.rs",
        "exit",
        1,
        "the watchdog of the transport tests: it ends the test process when a test hangs",
    ),
    (
        "crates/bridge-admin/src/transport/windows_identity_tests.rs",
        "TerminateProcess",
        2,
        "test code that kills its own child process through the child's handle (the import \
         and the call)",
    ),
    (
        "crates/bridge-daemon/src/exit.rs",
        "TerminateProcess",
        2,
        "the one way this program ends: declared and called in `terminate`",
    ),
    (
        "crates/bridge-daemon/src/exit.rs",
        "exit",
        1,
        "`terminate` on platforms other than Windows, Linux and macOS, where the store never \
         opens, so its worker never runs",
    ),
    (
        "crates/bridge-daemon/src/exit_tests.rs",
        "exit",
        3,
        "controls of the cleanup detector, only in child processes of these tests: the CRT's \
         `exit` (declared and called) and `std::process::exit`",
    ),
    (
        "crates/bridge-os/src/process.rs",
        "_exit",
        1,
        "`exit_now`, the Unix counterpart of `TerminateProcess` for `terminate` in exit.rs: `_exit` \
         skips SQLCipher's `atexit` handlers (unix-bridge.md W17). Linux and macOS only, where \
         `terminate` calls it (S7)",
    ),
    (
        "crates/bridge-os/tests/exit.rs",
        "exit",
        1,
        "the control of the `exit_now` test, only in a child process of that test: \
         `std::process::exit` must run the `atexit` handler that `exit_now` skips",
    ),
    (
        "crates/bridge-pty/src/bin/pty_fixture.rs",
        "exit",
        1,
        "a fixture program that the PTY tests run as a child process; never part of the daemon",
    ),
];

/// The scan itself finds what it must, and nothing in comments or strings, also after the
/// literals that a naive scan gets wrong.
#[test]
fn the_source_scan_finds_every_way_to_end_and_nothing_else() {
    let found = [
        // Both the `use` and the bare call after it.
        "use std::process::exit; fn f() { exit(1) }",
        "fn g() { exit(1) }",
        "use std::process::exit as quit;",
        "use libc::{abort, getpid};",
        "fn f() { std::process::exit(3) }",
        "fn f() { std::process::abort() }",
        // A local helper named `abort` is still found (the scan does not resolve names).
        "fn f(st: &mut S) { abort(st) }",
        "fn f() { libc::abort() }",
        "fn f() { unsafe { libc::_exit(0) } }",
        "fn f() { unsafe { ExitProcess(0) } }",
        "fn f() { unsafe { FatalExit(1) } }",
        "fn f() { unsafe { ExitThread(0) } }",
        "fn f() -> std::process::ExitCode { todo!() }",
        "unsafe extern \"C\" { fn exit(code: i32) -> !; }",
        "#[tokio::main] async fn main() {}",
        "fn f() { let f = std::process::exit; }",
        "fn f() { r#exit(1) }",
        // Literals and comments that must not swallow the code after them.
        "fn f() { let c = '\"'; exit(1) }",
        "fn f() { let c = '\\''; exit(1) }",
        "fn f() { let s = \"//\"; exit(1) }",
        "fn f() { let s = \"\\\"\"; exit(1) }",
        "fn f() { let s = r#\"\"quoted\"\"#; exit(1) }",
        "fn f() { let s = b\"x\"; let c = b'\"'; exit(1) }",
        "/* a /* nested */ comment */ fn f() { exit(1) }",
        "fn f<'a>(s: &'a str) { exit(1) }",
        "fn f() { 'outer: loop { break 'outer; } exit(1) }",
    ];
    for src in found {
        let ends = scan::ends(src).unwrap();
        let expected = if src.starts_with("use std::process::exit;") {
            2
        } else {
            1
        };
        assert_eq!(ends.len(), expected, "{src}: {ends:?}");
    }
    let nothing = [
        "// std::process::exit(1)",
        "/// ExitProcess(0)",
        "/* abort() */",
        "fn f() { let s = \"std::process::exit(1)\"; }",
        "fn f() { let s = r#\"ExitProcess(\"x\")\"#; }",
        "fn f(task: JoinHandle<()>) { task.abort(); }",
        "fn f(t: JoinHandle<()>) { JoinHandle::abort(&t); }",
        "fn f(h: AbortHandle) { tokio::task::AbortHandle::abort(&h); }",
        "mod exit; fn f() { exit::end(0) }",
        "fn f() { exit_code(&v); is_exit(); }",
        "fn f() { let c = 'x'; let e = '\\u{41}'; }",
    ];
    for src in nothing {
        assert_eq!(scan::ends(src).unwrap(), Vec::<String>::new(), "{src}");
    }
    for open in ["fn f() { \"", "/* never closed", "let c = '\\", "r#\"x\""] {
        assert!(scan::tokens(open).is_err(), "{open}");
    }
    for set in [
        "[profile.release]\npanic = \"abort\"",
        "[profile.dev]\npanic='abort' # no",
        "profile.bench = { panic = \"abort\" }",
        "rustflags = [\"-C\", \"panic=abort\"]",
    ] {
        assert!(scan::sets_panic_abort(set), "{set}");
    }
    for unset in [
        "[profile.release]\npanic = \"unwind\"",
        "# panic = \"abort\"",
        "name = \"x\" # panic = \"abort\"",
    ] {
        assert!(!scan::sets_panic_abort(unset), "{unset}");
    }
}

/// Nothing in any crate of the workspace may end the process in any other way, tests included,
/// except the places in [`ALLOWED_ENDS`]. Only test code may kill its own child processes, and
/// only `exit.rs` may end this process. No profile may turn a panic into an abort, which would
/// end the process without `exit.rs`.
#[test]
fn nothing_else_ends_the_process() {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = here.parent().unwrap().parent().unwrap();
    let manifest = std::fs::read_to_string(workspace.join("Cargo.toml")).unwrap();
    // The members, from `members = [ ... ]`.
    let list = manifest.split("members = [").nth(1).unwrap();
    let list = list.split(']').next().unwrap();
    let members: Vec<&str> = list.split('"').skip(1).step_by(2).collect();
    for needed in [
        "bridge-daemon",
        "bridge-storage",
        "bridge-security",
        "bridge-pty",
        "bridge-admin",
    ] {
        assert!(members.iter().any(|m| m.ends_with(needed)), "{members:?}");
    }
    assert!(members.iter().any(|m| m.ends_with("bridge-protocol")));

    fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy();
            if path.is_dir() && name != "target" && !name.starts_with('.') {
                rust_files(&path, found);
            } else if name.ends_with(".rs") {
                found.push(path);
            }
        }
    }
    let mut manifests = vec![workspace.join("Cargo.toml")];
    for config in [".cargo/config.toml", ".cargo/config"] {
        if workspace.join(config).exists() {
            manifests.push(workspace.join(config));
        }
    }
    let mut found: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut tests_files = 0;
    let mut scanned = Vec::new();
    for member in &members {
        let dir = workspace.join(member);
        manifests.push(dir.join("Cargo.toml"));
        let mut files = Vec::new();
        rust_files(&dir, &mut files);
        assert!(!files.is_empty(), "nothing in {member}");
        for file in files {
            let src = std::fs::read_to_string(&file).unwrap();
            let rel = file.strip_prefix(workspace).unwrap();
            let rel = rel.to_string_lossy().replace('\\', "/");
            tests_files += usize::from(rel.ends_with("/tests.rs"));
            let ends = scan::ends(&src).unwrap_or_else(|e| panic!("{rel}: {e}"));
            for word in ends {
                *found.entry((rel.clone(), word)).or_insert(0) += 1;
            }
            scanned.push(rel);
        }
    }
    assert!(
        tests_files >= 2,
        "the files named tests.rs were not scanned"
    );
    // `recover` runs as its own command of the binary, so it must be covered by name.
    for needed in [
        "crates/bridge-daemon/src/recover.rs",
        "crates/bridge-daemon/src/recover_tests.rs",
        "crates/bridge-daemon/src/main.rs",
    ] {
        assert!(
            scanned.iter().any(|f| f == needed),
            "{needed} was not scanned"
        );
    }
    let allowed: BTreeMap<(String, String), usize> = ALLOWED_ENDS
        .iter()
        .map(|(file, word, n, _why)| (((*file).into(), (*word).into()), *n))
        .collect();
    assert_eq!(
        found, allowed,
        "ways to end the process outside the allowed places"
    );

    for file in &manifests {
        let toml = std::fs::read_to_string(file).unwrap();
        let shown = file.display();
        assert!(
            !scan::sets_panic_abort(&toml),
            "panic = \"abort\" in {shown}"
        );
    }
    assert!(manifests.len() > members.len());
    // `main` cannot return.
    let main = std::fs::read_to_string(here.join("src/main.rs")).unwrap();
    assert!(main.contains("\nfn main() -> ! {"));
}
