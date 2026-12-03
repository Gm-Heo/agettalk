//! Tests on real pipes, as the current user. They only use unique pipe names
//! and new directories below `AGETTALK_ADMIN_TEST_ROOT`, which must be set (see
//! `tests/common/test_dir.rs`), and change no system settings.
//!
//! Low-integrity, restricted and shared-handle clients are simulated by a thread that
//! impersonates a changed copy of this process's own token. They are substitutes, not proof
//! about other accounts or real sandboxes.
//!
//! A check whose setup isn't possible prints one line starting with `SKIPPED (not passed):` to
//! stderr, even without `--nocapture`. libtest can't skip a test at run time, so it still
//! counts it as passed. **It isn't.** When reporting results, count those lines and take them
//! off libtest's number.
//!
//! - `AGETTALK_REQUIRE_ALL=1`: every skip fails its test.
//! - `AGETTALK_REQUIRE_LOCAL=1`: the same, except for the tests in [`NEEDS_ANOTHER_PC`]. Those
//!   are printed by name as `SKIPPED (not passed)` **and** as `WAIVED (not passed)`. They must
//!   be done before G4. If both are set, every skip fails.
//! - `AGETTALK_TEST_APP_CONTAINER=1`: runs the real AppContainer test. It is off by default,
//!   because Windows briefly writes a profile folder under `%LOCALAPPDATA%\Packages`. Without
//!   it, that test is skipped, also with the two settings above, which then make it fail.
//!
//! **Nothing here tests another account or another PC.** The tests that do are listed in the
//! design (G4).

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
use tokio::time::timeout;
use windows_sys::Win32::Foundation::{
    ERROR_CANT_OPEN_ANONYMOUS, ERROR_FILE_NOT_FOUND, GetHandleInformation, HANDLE_FLAG_INHERIT,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateRestrictedToken, DuplicateTokenEx, SID_AND_ATTRIBUTES,
    SecurityImpersonation, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_DUPLICATE,
    TOKEN_IMPERSONATE, TOKEN_MANDATORY_LABEL, TokenIntegrityLevel,
};
use windows_sys::Win32::Storage::FileSystem::{SECURITY_ANONYMOUS, SECURITY_CONTEXT_TRACKING};
use windows_sys::Win32::System::Pipes::{GetNamedPipeInfo, PeekNamedPipe};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken, SetThreadToken};
use zeroize::Zeroizing;

use super::super::{
    CLOSE_WAIT, LOW_LISTENING, MAX_CONTROL_CONNECTIONS, PreparedRequest, Recovery, ServerSession,
    Session,
};
use super::*;
use crate::frame::{FrameError, TimeoutKind};
use crate::process_token::check_current_process;

#[path = "windows_cleanup_tests.rs"]
mod cleanup;
#[path = "windows_identity_tests.rs"]
mod identity;
#[path = "windows_op_tests.rs"]
mod ops;
#[path = "../../tests/common/test_dir.rs"]
mod test_dir;
#[path = "windows_thread_tests.rs"]
mod threads;
#[path = "windows_worker_tests.rs"]
mod workers;

const LIMIT: Duration = Duration::from_secs(30);
const LOCK_NOW: &[u8] =
    br#"{"lockNow":{"magic":"agettalk-admin","requestId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}}"#;
const HELPER_PIPE: &str = "AGETTALK_TEST_HELPER_PIPE";
const HELPER_SKIP: &str = "AGETTALK_TEST_HELPER_SKIP";
/// Set to `1` to make every skip fail.
const REQUIRE_ALL: &str = "AGETTALK_REQUIRE_ALL";
/// Set to `1` to make every skip fail, except for [`NEEDS_ANOTHER_PC`].
const REQUIRE_LOCAL: &str = "AGETTALK_REQUIRE_LOCAL";
/// Set to `1` to run the real AppContainer test.
const APP_CONTAINER: &str = "AGETTALK_TEST_APP_CONTAINER";

/// The only tests that the local mode waives. Each can skip only because its check needs a real
/// second PC. They belong to G4, and they haven't passed until then.
const NEEDS_ANOTHER_PC: &[&str] = &[NETWORK_DENY_TEST];
const NETWORK_DENY_TEST: &str = "SMB loopback, NETWORK deny without the reject flag";
/// Only for the test of these rules.
const WAIVED_HELPER: &str = "helper that needs another PC";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Runs a test on a one-thread runtime, so "the thread token" is unambiguous. A watchdog also
/// covers blocking calls, which a Tokio timeout can't interrupt.
fn run(test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    run_on(runtime, test);
}

fn run_on(runtime: tokio::runtime::Runtime, test: impl Future<Output = ()>) {
    run_watched(runtime, LIMIT + Duration::from_secs(15), test);
}

/// The exit code of a test process that the watchdog ended.
const WATCHDOG_EXIT: i32 = 102;

/// [`run_on`] with the watchdog's limit as a parameter, only so that its test can use a short
/// one. libtest captures what a test prints, also from threads that it starts, and throws that
/// away when the process exits. So the watchdog writes straight to stderr, as [`skipped`] does,
/// and names the test: libtest names each test's thread after it.
fn run_watched(runtime: tokio::runtime::Runtime, limit: Duration, test: impl Future<Output = ()>) {
    let current = std::thread::current();
    let test_name = current
        .name()
        .unwrap_or("(a test on an unnamed thread)")
        .to_owned();
    let (done, finished) = mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        if let Err(mpsc::RecvTimeoutError::Timeout) = finished.recv_timeout(limit) {
            let _ = writeln!(
                std::io::stderr(),
                "\nSTUCK (failed): {test_name}: still in a blocking call after {limit:?}, so the \
                 whole test process ends with exit code {WATCHDOG_EXIT}"
            );
            // Not `abort`: a crash makes Windows Error Reporting write a dump wherever this PC's
            // settings say, which can be drive C. Ending the process fails the run as well.
            std::process::exit(WATCHDOG_EXIT);
        }
    });
    runtime.block_on(async { timeout(LIMIT, test).await.expect("test time limit") });
    drop(done);
    watchdog.join().unwrap();
}

/// Not captured by libtest, so a skip is always visible.
fn skipped(test: &str, reason: &str) {
    let _ = writeln!(
        std::io::stderr(),
        "\nSKIPPED (not passed): {test}: {reason}"
    );
    let on = |name| std::env::var_os(name).is_some_and(|v| v == "1");
    if on(REQUIRE_ALL) {
        panic!("{REQUIRE_ALL}=1, but this was skipped: {test}: {reason}");
    }
    if !on(REQUIRE_LOCAL) {
        return;
    }
    if NEEDS_ANOTHER_PC.contains(&test) || test == WAIVED_HELPER {
        let _ = writeln!(
            std::io::stderr(),
            "WAIVED (not passed): {test}: needs another PC (G4): {reason}"
        );
    } else {
        panic!("{REQUIRE_LOCAL}=1, but this was skipped: {test}: {reason}");
    }
}

/// Runs a process that this test starts, with a time limit. Returns its exit code and output.
fn run_process(command: &mut Command) -> (Option<i32>, String) {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut streams: Vec<Box<dyn io::Read + Send>> = vec![
        Box::new(child.stdout.take().unwrap()),
        Box::new(child.stderr.take().unwrap()),
    ];
    let readers: Vec<_> = streams
        .drain(..)
        .map(|mut stream| {
            std::thread::spawn(move || {
                let mut bytes = Vec::new();
                let _ = stream.read_to_end(&mut bytes);
                String::from_utf8_lossy(&bytes).into_owned()
            })
        })
        .collect();
    let end = std::time::Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait().unwrap() {
            Some(status) => break status,
            None if std::time::Instant::now() > end => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the process took too long");
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    let output = readers.into_iter().map(|r| r.join().unwrap()).collect();
    (status.code(), output)
}

/// Not a test: skips on purpose, for the test below.
#[test]
#[ignore = "helper process for another test"]
fn helper_skip() {
    if let Ok(test) = std::env::var(HELPER_SKIP) {
        skipped(&test, "on purpose");
    }
}

#[test]
fn skips_are_printed_and_fail_when_required() {
    let local = "helper";
    for (test, all, require_local, fails, waived) in [
        (local, None, None, false, 0),
        (local, Some("0"), Some("0"), false, 0),
        (local, Some("1"), None, true, 0),
        (local, None, Some("1"), true, 0),
        // Only the local mode waives a test, and only one that needs another PC.
        (WAIVED_HELPER, None, None, false, 0),
        (WAIVED_HELPER, None, Some("1"), false, 1),
        (WAIVED_HELPER, Some("1"), None, true, 0),
        (WAIVED_HELPER, Some("1"), Some("1"), true, 0),
    ] {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["transport::windows::tests::helper_skip"])
            .args(["--exact", "--ignored", "--test-threads=1"])
            .env(HELPER_SKIP, test);
        for (name, value) in [(REQUIRE_ALL, all), (REQUIRE_LOCAL, require_local)] {
            match value {
                Some(value) => command.env(name, value),
                None => command.env_remove(name),
            };
        }
        let (code, output) = run_process(&mut command);
        let what = format!("{test}, {all:?}, {require_local:?}: {output}");
        assert!(output.contains("running 1 test"), "{what}");
        let count = |start: &str| {
            let line = format!("{start} (not passed): {test}: ");
            output.lines().filter(|l| l.starts_with(&line)).count()
        };
        assert_eq!(count("SKIPPED"), 1, "{what}");
        assert_eq!(count("WAIVED"), waived, "{what}");
        assert_eq!(code != Some(0), fails, "{what}");
        assert_eq!(output.contains("1 failed"), fails, "{what}");
    }
    assert_eq!(NEEDS_ANOTHER_PC, [NETWORK_DENY_TEST]);
}

/// Set to `1` only by the test below, so that running every ignored test doesn't end the run.
const HELPER_WATCHDOG: &str = "AGETTALK_TEST_HELPER_WATCHDOG";

/// Not a test: blocks its runtime for 3 s, longer than its watchdog's limit, so that the watchdog
/// ends this process. Nothing hangs: without the watchdog, it passes after 3 s.
#[test]
#[ignore = "helper process for another test"]
fn helper_watchdog() {
    if std::env::var_os(HELPER_WATCHDOG).is_none_or(|v| v != "1") {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    run_watched(runtime, Duration::from_millis(200), async {
        std::thread::sleep(Duration::from_secs(3));
    });
}

/// The watchdog's message reaches stderr although libtest captures the test's output (the child
/// runs without `--nocapture`), it names the test, and the process exits with its code instead
/// of aborting (which could write a crash dump to drive C).
#[test]
fn the_watchdog_names_the_stuck_test_and_is_not_captured() {
    let test = "transport::windows::tests::helper_watchdog";
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([test, "--exact", "--ignored", "--test-threads=1"])
        .env(HELPER_WATCHDOG, "1");
    let (code, output) = run_process(&mut command);
    assert!(output.contains("running 1 test"), "{output}");
    assert_eq!(code, Some(WATCHDOG_EXIT), "{output}");
    let line = format!("STUCK (failed): {test}: ");
    let found = output.lines().filter(|l| l.starts_with(&line)).count();
    assert_eq!(
        found, 1,
        "the message was lost or doesn't name the test: {output}"
    );
    assert!(!output.contains("test result"), "it wasn't ended: {output}");
}

fn unique(tag: &str) -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("agettalk-admin-test-{}-{n}-{t:x}-{tag}", std::process::id())
}

fn unique_pipe() -> String {
    format!(r"\\.\pipe\{}", unique("pipe"))
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        TempDir(test_dir::create(&unique("dir")))
    }
}

impl Drop for TempDir {
    /// A listener keeps its directory in place until its workers have closed everything,
    /// which is a moment after the listener and its connections are dropped.
    fn drop(&mut self) {
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while let Err(e) = std::fs::remove_dir_all(&self.0) {
            if e.kind() == io::ErrorKind::NotFound {
                return;
            }
            if std::time::Instant::now() > end {
                let dir = self.0.display();
                let _ = writeln!(std::io::stderr(), "\nCLEANUP FAILED: {dir}: {e}");
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

fn process() -> AllowedProcess {
    check_current_process().expect("run these tests from a normal, unelevated process")
}

fn me() -> Sid {
    process().user().clone()
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

/// Waits until this is true. Cleanup runs on its own thread, so its effects take a moment.
async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let end = soon();
    while !done() {
        assert!(Instant::now() < end, "this never happened: {what}");
        sleep(Duration::from_millis(2)).await;
    }
}

/// Every used instance comes back. Without waiting for cleanup, a check could be too early to
/// see an instance that gets lost. (Returned instances count, whether or not `accept` has
/// collected them.)
fn none_lost(listener: &AdminListener) -> impl Future<Output = ()> + Send + use<> {
    let workers = listener.shared.workers.clone();
    async move {
        let busy = [Phase::Cleaning, Phase::Retrying, Phase::Unanswered];
        eventually("cleanup is done", || {
            let desk = workers.desk();
            !desk.phases.iter().any(|phase| busy.contains(phase))
        })
        .await;
        let desk = workers.desk();
        assert_eq!(workers.lost(&desk), 0, "{:?}", desk.phases);
    }
}

/// The server cuts this client off (from a worker, so it may take a moment).
fn cut_off(client: &mut File) {
    let end = std::time::Instant::now() + Duration::from_secs(5);
    while client.write_all(b"x").is_ok() {
        assert!(std::time::Instant::now() < end, "it wasn't cut off");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Raw frames, for tests that need other bytes than the typed calls send.
trait RawFrames: Sized {
    async fn write_request(&mut self, frame: &Frame) -> Result<(), ConnError>;
    async fn read_reply(&mut self, by: ReadDeadline) -> Result<Option<Frame>, ConnError>;
    async fn read_request(&mut self, by: ReadDeadline) -> Result<Option<Frame>, ConnError>;
    async fn write_reply(&mut self, frame: &Frame) -> Result<(), ConnError>;
    async fn finish(self);
}

impl RawFrames for Conn {
    async fn write_request(&mut self, frame: &Frame) -> Result<(), ConnError> {
        self.write(frame, Direction::Request, soon()).await
    }
    async fn read_reply(&mut self, by: ReadDeadline) -> Result<Option<Frame>, ConnError> {
        self.read(Direction::Response, by).await
    }
    async fn read_request(&mut self, by: ReadDeadline) -> Result<Option<Frame>, ConnError> {
        self.read(Direction::Request, by).await
    }
    async fn write_reply(&mut self, frame: &Frame) -> Result<(), ConnError> {
        self.write(frame, Direction::Response, soon()).await
    }
    async fn finish(self) {
        self.close_after_peer(CLOSE_WAIT).await;
    }
}

/// For all tests together, because they run in parallel. The real limits are for the process.
static TEST_OPENS: OpenLimit = OpenLimit::new(1000);

/// The real client code, without its process-wide limit. These hide the functions with the same
/// names in `windows.rs`.
async fn connect(target: &AdminTarget, end: Instant) -> Result<Conn, ConnectError> {
    connect_to(&target.name, &target.user, end).await
}

async fn connect_to(name: &str, owner: &Sid, end: Instant) -> Result<Conn, ConnectError> {
    let open = UnverifiedPipe::open;
    let pipe = super::connect_to(name, owner, &TEST_OPENS, end, open).await?;
    Ok(FramedIo::new(pipe).boxed())
}

/// Tokio's own client, without our checks.
fn tokio_client(name: &str) -> NamedPipeClient {
    ClientOptions::new()
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(name)
        .unwrap()
}

fn frame(body: &[u8]) -> Frame {
    Frame::from_vec(Zeroizing::new(body.to_vec()))
}

fn wire(body: &[u8]) -> Vec<u8> {
    let mut b = (body.len() as u32).to_le_bytes().to_vec();
    b.extend(body);
    b
}

/// The real listener in a new directory.
fn bound() -> (TempDir, AdminTarget, AdminListener) {
    let dir = TempDir::new();
    let process = process();
    let listener = AdminListener::bind(&dir.0, &process).unwrap();
    let target = AdminTarget::for_existing_dir(&dir.0, &process).unwrap();
    (dir, target, listener)
}

/// A listener that lets changed tokens connect, so that the peer check has to refuse them.
/// Apart from the descriptor, this is the real server code.
fn open_to_all() -> (String, AdminListener) {
    let name = unique_pipe();
    let me = me();
    let sddl = format!("O:{me}D:P(A;;GA;;;WD)(A;;GA;;;{me})S:(ML;;NW;;;LW)");
    let listener = listening(&name, &sddl);
    (name, listener)
}

/// The real listener code with another descriptor, so without `bind`'s checks.
fn listening(name: &str, sddl: &str) -> AdminListener {
    listening_with(name, sddl, SYSTEM_CALLS).unwrap()
}

fn listening_with(name: &str, sddl: &str, calls: Calls) -> Result<AdminListener, BindError> {
    AdminListener::listen(create_instances(name, sddl)?, &me(), None, calls)
}

type CreatedHook = Box<dyn FnMut(&str)>;

thread_local! {
    static CREATED: std::cell::RefCell<Option<CreatedHook>> = const { std::cell::RefCell::new(None) };
}

/// Called after each instance is created, before its first disconnect. Only acts on the thread
/// that set `CREATED`.
pub(super) fn instance_created(name: &str) {
    CREATED.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook(name);
        }
    });
}

/// One of our instances, but used by Tokio. Only for controls.
fn tokio_instance(name: &str, sddl: &str) -> NamedPipeServer {
    let pipe = create_instance(name, &build_descriptor(sddl).unwrap(), true).unwrap();
    // SAFETY: it is an overlapped named pipe without a port, and only we own it.
    unsafe { NamedPipeServer::from_raw_handle(pipe.into_raw_handle()) }.unwrap()
}

/// One unprotected instance without any of our server code.
fn raw_server(name: &str) -> NamedPipeServer {
    ServerOptions::new()
        .max_instances(PIPE_INSTANCES)
        .create(name)
        .unwrap()
}

fn try_extra_instance(name: &str) -> io::Result<OwnedHandle> {
    let descriptor = build_descriptor(&pipe_sddl(&me())).unwrap();
    create_instance(name, &descriptor, false)
}

/// A blocking client, which can write while its thread impersonates.
fn raw_client(name: &str, qos: u32) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(SECURITY_SQOS_PRESENT | qos)
        .open(name)
}

fn identified(name: &str) -> File {
    open_client(name, SECURITY_IDENTIFICATION)
}

/// Must get in. Only waits while every instance is busy, because cleanup may just be about to
/// free one. To check that an instance *is* busy, use [`raw_client`], which tries once.
fn open_client(name: &str, qos: u32) -> File {
    let end = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match raw_client(name, qos) {
            Err(e) if os_code(&e) == ERROR_PIPE_BUSY && std::time::Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(2));
            }
            opened => return opened.unwrap(),
        }
    }
}

/// Connects clients until one instance is left, so that the next clients all get that one.
async fn leave_one_free(name: &str, listener: &mut AdminListener) -> Vec<(File, PendingConn)> {
    let mut held = Vec::new();
    for _ in 0..PIPE_INSTANCES - 1 {
        let client = identified(name);
        held.push((client, listener.accept().await.unwrap()));
    }
    held
}

/// Reports whether the thread still has an impersonation token.
fn impersonating() -> bool {
    token::thread_is_impersonating().unwrap()
}

fn own_token(access: u32) -> OwnedHandle {
    let mut raw = null_mut();
    // SAFETY: the process pseudo-handle is valid and `raw` is writable.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut raw) };
    assert_ne!(ok, 0);
    // SAFETY: the call succeeded and only we own `raw`.
    unsafe { OwnedHandle::from_raw_handle(raw) }
}

/// An impersonation-level copy of `source`.
fn impersonation_copy(source: &OwnedHandle) -> OwnedHandle {
    let mut raw = null_mut();
    // SAFETY: `source` is open, default attributes are allowed, and `raw` is writable.
    let ok = unsafe {
        DuplicateTokenEx(
            source.as_raw_handle(),
            TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_ADJUST_DEFAULT,
            null(),
            SecurityImpersonation,
            TokenImpersonation,
            &mut raw,
        )
    };
    assert_ne!(ok, 0, "DuplicateTokenEx: {}", last_error());
    // SAFETY: the call succeeded and only we own `raw`.
    unsafe { OwnedHandle::from_raw_handle(raw) }
}

/// An aligned copy of a SID for calls that take a pointer.
fn aligned(sid: &Sid) -> Vec<u32> {
    sid.as_bytes()
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_ne_bytes(*c))
        .collect()
}

fn normal_token() -> OwnedHandle {
    impersonation_copy(&own_token(TOKEN_QUERY | TOKEN_DUPLICATE))
}

fn low_token() -> OwnedHandle {
    let copy = normal_token();
    let mut sid = aligned(&Sid::new(16, &[0x1000]).unwrap());
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: sid.as_mut_ptr().cast(),
            Attributes: 0x20, // SE_GROUP_INTEGRITY
        },
    };
    // SAFETY: `copy` is open with TOKEN_ADJUST_DEFAULT. `label` and the SID it points to are
    // valid for the call, which reads only `label`'s size and the SID.
    let ok = unsafe {
        SetTokenInformation(
            copy.as_raw_handle(),
            TokenIntegrityLevel,
            (&raw const label).cast(),
            size_of::<TOKEN_MANDATORY_LABEL>() as u32,
        )
    };
    assert_ne!(ok, 0, "SetTokenInformation: {}", last_error());
    assert_eq!(token::integrity(copy.as_handle()).unwrap(), 0x1000);
    copy
}

/// A copy of our token in which our user SID can only deny access.
fn restricted_token() -> OwnedHandle {
    filtered_token(0, &[me()], &[])
}

/// `CreateRestrictedToken` with these flags, deny-only SIDs and restricting SIDs.
fn filtered_token(flags: u32, deny_only: &[Sid], restricting: &[Sid]) -> OwnedHandle {
    let source = own_token(TOKEN_QUERY | TOKEN_DUPLICATE);
    let mut deny_sids: Vec<_> = deny_only.iter().map(aligned).collect();
    let mut restricting_sids: Vec<_> = restricting.iter().map(aligned).collect();
    let entries = |sids: &mut Vec<Vec<u32>>| -> Vec<SID_AND_ATTRIBUTES> {
        sids.iter_mut()
            .map(|sid| SID_AND_ATTRIBUTES {
                Sid: sid.as_mut_ptr().cast(),
                Attributes: 0,
            })
            .collect()
    };
    let (deny, restrict) = (entries(&mut deny_sids), entries(&mut restricting_sids));
    let mut raw = null_mut();
    // SAFETY: `source` is open, both lists have the given lengths and point to valid SIDs that
    // outlive the call, no privileges are listed, and `raw` is writable.
    let ok = unsafe {
        CreateRestrictedToken(
            source.as_raw_handle(),
            flags,
            deny.len() as u32,
            deny.as_ptr(),
            0,
            null(),
            restrict.len() as u32,
            restrict.as_ptr(),
            &mut raw,
        )
    };
    assert_ne!(ok, 0, "CreateRestrictedToken: {}", last_error());
    // SAFETY: the call succeeded and only we own `raw`.
    impersonation_copy(&unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// Runs `f` while this thread impersonates `token`, and always reverts.
fn acting_as<T>(token: &OwnedHandle, f: impl FnOnce() -> T) -> T {
    // SAFETY: null means this thread, and `token` is an open impersonation token.
    let ok = unsafe { SetThreadToken(null(), token.as_raw_handle()) };
    assert_ne!(ok, 0, "SetThreadToken: {}", last_error());
    let _revert = Impersonation(());
    f()
}

fn inheritable(handle: BorrowedHandle<'_>) -> bool {
    let mut flags = 0;
    // SAFETY: `handle` is open and `flags` is writable.
    assert_ne!(
        unsafe { GetHandleInformation(handle.as_raw_handle(), &mut flags) },
        0
    );
    flags & HANDLE_FLAG_INHERIT != 0
}

// ---------------------------------------------------------------------------
// Name and directory
// ---------------------------------------------------------------------------

/// Calculated separately with `sha256sum`.
#[test]
fn pipe_name_matches_the_fixed_vector() {
    let id: [u8; 16] = std::array::from_fn(|i| i as u8);
    let name = pipe_name("S-1-5-21-1-2-3-1001", 0x0123_4567_89ab_cdef, &id).unwrap();
    assert_eq!(
        name,
        r"\\.\pipe\agettalk-admin-30a5ae495047177fc93affe5554e33be"
    );
    // Every input counts.
    let mut other = id;
    other[15] ^= 1;
    for changed in [
        pipe_name("S-1-5-21-1-2-3-1002", 0x0123_4567_89ab_cdef, &id),
        pipe_name("S-1-5-21-1-2-3-1001", 0x0123_4567_89ab_cdee, &id),
        pipe_name("S-1-5-21-1-2-3-1001", 0x0123_4567_89ab_cdef, &other),
    ] {
        assert_ne!(changed.unwrap(), name);
    }
}

#[test]
fn aliases_share_a_name_and_directories_do_not() {
    run(async {
        let process = process();
        let name = |p: &Path| {
            AdminTarget::for_existing_dir(p, &process)
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
                .name
        };
        let root = TempDir::new();
        let dir = root.0.join("data");
        std::fs::create_dir(&dir).unwrap();
        std::fs::create_dir(dir.join("sub")).unwrap();
        let expected = name(&dir);

        let text = dir.to_str().unwrap();
        for alias in [
            format!("{text}\\"),
            format!("{text}\\."),
            format!("{text}\\sub\\.."),
            text.to_uppercase(),
            text.replace('\\', "/"),
            format!(r"\\?\{text}"),
        ] {
            assert_eq!(name(Path::new(&alias)), expected, "{alias}");
        }
        assert_ne!(name(&dir.join("sub")), expected);
        assert_ne!(name(&root.0), expected);
    });
}

/// Its own test, so that a skip here can't hide behind the checks above.
#[test]
fn a_junction_shares_the_name_of_its_target() {
    run(async {
        let process = process();
        let name = |p: &Path| AdminTarget::for_existing_dir(p, &process).unwrap().name;
        let root = TempDir::new();
        let dir = root.0.join("data");
        std::fs::create_dir(&dir).unwrap();
        // Junctions need no privilege, but not every file system has them.
        let junction = root.0.join("junction");
        let mut mklink = Command::new("cmd");
        mklink
            .args(["/d", "/c", "mklink", "/J"])
            .args([&junction, &dir]);
        let (code, output) = run_process(&mut mklink);
        if code != Some(0) {
            return skipped("junction alias", &format!("mklink /J: {code:?}, {output}"));
        }
        assert_ne!(name(&root.0), name(&dir));
        assert_eq!(name(&junction), name(&dir));
        std::fs::remove_dir(&junction).unwrap();
    });
}

/// 0 isn't documented as invalid, so it must work like any other serial number.
#[test]
fn a_volume_serial_of_zero_is_allowed_but_a_missing_file_id_is_not() {
    let user = Sid::new(5, &[21, 1, 2, 3, 1001]).unwrap();
    let name = |serial, id| {
        let mut info = FILE_ID_INFO {
            VolumeSerialNumber: serial,
            ..FILE_ID_INFO::default()
        };
        info.FileId.Identifier = id;
        name_from_id(&info, &user)
    };
    let zero = name(0, [1; 16]).unwrap();
    assert_eq!(zero, pipe_name(&user.to_string(), 0, &[1; 16]).unwrap());
    assert_ne!(zero, name(1, [1; 16]).unwrap());
    assert_ne!(zero, name(0, [2; 16]).unwrap());
    for id in [[0; 16], [0xff; 16]] {
        assert_eq!(name(0, id), Err(TargetError::DirectoryId(0)));
        assert_eq!(name(1, id), Err(TargetError::DirectoryId(0)));
    }
}

#[test]
fn a_missing_directory_is_refused_and_not_created() {
    run(async {
        let process = process();
        let root = TempDir::new();
        let missing = root.0.join("missing");
        let not_found = TargetError::Directory(ERROR_FILE_NOT_FOUND);
        assert_eq!(
            AdminTarget::for_existing_dir(&missing, &process).unwrap_err(),
            not_found
        );
        assert_eq!(
            AdminListener::bind(&missing, &process).err(),
            Some(BindError::Target(not_found))
        );
        assert!(!missing.exists());

        let file = root.0.join("file");
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(
            AdminTarget::for_existing_dir(&file, &process).unwrap_err(),
            TargetError::Directory(0)
        );
    });
}

#[test]
fn the_directory_cannot_be_replaced_while_the_listener_runs() {
    run(async {
        let root = TempDir::new();
        let dir = root.0.join("data");
        let moved = root.0.join("moved");
        std::fs::create_dir(&dir).unwrap();
        let process = process();
        let mut listener = AdminListener::bind(&dir, &process).unwrap();

        std::fs::rename(&dir, &moved).unwrap_err();
        std::fs::remove_dir(&dir).unwrap_err();
        // Ordinary work inside it still works, including renames over existing files.
        for file in ["a", "b"] {
            std::fs::write(dir.join(file), b"x").unwrap();
        }
        std::fs::rename(dir.join("a"), dir.join("b")).unwrap();
        std::fs::remove_file(dir.join("b")).unwrap();

        // A connection that outlives the listener still keeps the directory in place.
        let target = AdminTarget::for_existing_dir(&dir, &process).unwrap();
        let client = connect(&target, soon()).await.unwrap();
        let conn = listener.accept().await.unwrap();
        drop(listener);
        std::fs::rename(&dir, &moved).unwrap_err();
        drop((client, conn));
        // Control: it was the listener that held it. The last worker closes it last.
        eventually("the directory is free", || {
            std::fs::rename(&dir, &moved).is_ok()
        })
        .await;

        // The directory's ID moves with it. A new directory at the old path gets a new name.
        std::fs::create_dir(&dir).unwrap();
        let new = AdminTarget::for_existing_dir(&dir, &process).unwrap();
        assert_ne!(new.name, target.name);
    });
}

// ---------------------------------------------------------------------------
// Descriptor
// ---------------------------------------------------------------------------

#[test]
fn every_instance_has_the_exact_owner_dacl_and_label() {
    run(async {
        let (_dir, target, listener) = bound();
        let me = me();
        assert_eq!(listener.idle.len(), PIPE_INSTANCES);
        for Waiting {
            instance: Instance { pipe, .. },
            ..
        } in &listener.idle
        {
            let sd = read_descriptor(
                pipe.as_handle(),
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            )
            .unwrap();
            assert_eq!(sd.owner.as_ref(), Some(&me));
            assert_ne!(sd.control & SE_DACL_PROTECTED, 0);
            let dacl: Vec<_> = sd
                .dacl
                .unwrap()
                .into_iter()
                .map(|a| (a.kind, a.flags, a.mask, a.sid.to_string()))
                .collect();
            assert_eq!(
                dacl,
                [
                    (1, 0, 0x001f_01ff, "S-1-5-2".to_owned()),
                    (0, 0, 0x0012_019f, me.to_string()),
                ]
            );
            assert!(!inheritable(pipe.as_handle()));
            let mut max = 0;
            // SAFETY: the pipe is open, `max` is writable, and the rest is optional.
            let ok = unsafe {
                GetNamedPipeInfo(
                    pipe.as_raw_handle(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    &mut max,
                )
            };
            assert_ne!(ok, 0, "{}", last_error());
            assert_eq!(max, PIPE_INSTANCES as u32);
        }
        let client = UnverifiedPipe::open(&target.name).unwrap();
        assert!(!inheritable(client.0.as_handle()));
    });
}

#[test]
fn every_instance_has_the_exact_integrity_label() {
    run(async {
        let (_dir, _target, listener) = bound();
        for Waiting {
            instance: Instance { pipe, .. },
            ..
        } in &listener.idle
        {
            let sd = read_descriptor(pipe.as_handle(), LABEL_SECURITY_INFORMATION).unwrap();
            let label: Vec<_> = sd
                .sacl
                .unwrap()
                .into_iter()
                .map(|a| (a.kind, a.flags, a.mask, a.sid.to_string()))
                .collect();
            assert_eq!(label, [(17, 0, 3, "S-1-16-8192".to_owned())]);
        }
    });
}

#[test]
fn a_wrong_owner_dacl_or_label_is_refused() {
    run(async {
        let me = me();
        let other = Sid::new(5, &[21, 1, 2, 3, 1001]).unwrap();
        let make = |sddl: &str| {
            let descriptor = build_descriptor(sddl).unwrap();
            create_instance(&unique_pipe(), &descriptor, true).unwrap()
        };
        let label = "S:(ML;;NWNR;;;ME)";
        let deny = "(D;;GA;;;NU)";
        let allow = format!("(A;;0x0012019f;;;{me})");

        // Control.
        let good = make(&pipe_sddl(&me));
        assert_eq!(check_owner_and_dacl(good.as_handle(), &me), Ok(()));
        assert_eq!(check_label(good.as_handle()), Ok(()));

        // Exactly the DACL expected for `other`, so only the owner is wrong.
        let pipe = make(&format!("O:{me}D:P{deny}(A;;0x0012019f;;;{other}){label}"));
        assert_eq!(
            check_owner_and_dacl(pipe.as_handle(), &other),
            Err(BindError::WrongDescriptor)
        );

        for dacl in [
            format!("P{allow}"),
            format!("P{allow}{deny}"),
            format!("P{deny}{allow}(A;;GR;;;WD)"),
            format!("P{deny}(A;;GA;;;{me})"),
            format!("P{deny}(A;;0x0012019b;;;{me})"),
            format!("P(D;;GW;;;NU){allow}"),
            format!("{deny}{allow}"),
            "P".to_owned(),
        ] {
            let pipe = make(&format!("O:{me}D:{dacl}{label}"));
            assert_eq!(
                check_owner_and_dacl(pipe.as_handle(), &me),
                Err(BindError::WrongDescriptor),
                "{dacl}"
            );
        }

        for label in ["", "S:(ML;;NW;;;ME)", "S:(ML;;NWNR;;;LW)"] {
            let pipe = make(&format!("O:{me}D:P{deny}{allow}{label}"));
            assert_eq!(
                check_label(pipe.as_handle()),
                Err(BindError::WrongLabel),
                "{label:?}"
            );
        }
    });
}

#[test]
fn malformed_descriptors_do_not_parse() {
    run(async {
        let dir = TempDir::new();
        let mut raw: PSECURITY_DESCRIPTOR = null_mut();
        let sddl = wide(&pipe_sddl(&me()));
        let mut len = 0;
        // SAFETY: as in `build_descriptor`; `len` is writable.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut raw,
                &mut len,
            )
        };
        assert_ne!(ok, 0);
        let sd = LocalMemory(raw);
        // SAFETY: Windows returned `len` bytes at this address. They are copied here.
        let bytes = unsafe { std::slice::from_raw_parts(sd.0.cast::<u8>(), len as usize) }.to_vec();
        assert!(Descriptor::parse(&bytes).is_some());
        // Never panics, and every cut that removes something is an error.
        for end in 0..bytes.len() {
            assert!(Descriptor::parse(&bytes[..end]).is_none(), "{end}");
        }
        for i in 0..bytes.len() {
            for value in [0, 1, 0x7f, 0xff] {
                let mut changed = bytes.clone();
                changed[i] = value;
                let _ = Descriptor::parse(&changed);
            }
        }
        // A handle that isn't a pipe gives an error or another owner, never a panic.
        assert!(check_label(open_dir(&dir.0, false).unwrap().as_handle()).is_err());
    });
}

// ---------------------------------------------------------------------------
// Instances
// ---------------------------------------------------------------------------

/// Not a test: the body of the child process in `another_process_squatting...`. It does
/// nothing without the environment variable.
#[test]
#[ignore = "helper process for another test"]
fn helper_squat_on_the_name() {
    let Ok(name) = std::env::var(HELPER_PIPE) else {
        return;
    };
    run(async move {
        let _pipe = raw_server(&name);
        println!("\nHELPER READY");
        std::io::stdout().flush().unwrap();
        // Ends when the parent closes our stdin. `run` limits the time either way.
        let (done, ended) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let _ = std::io::stdin().read_line(&mut String::new());
            let _ = done.send(());
        });
        let _ = ended.await;
    });
}

/// Stops only the process it started.
struct Helper(Child);

impl Helper {
    fn squat(name: &str) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["transport::windows::tests::helper_squat_on_the_name"])
            .args(["--exact", "--ignored", "--nocapture", "--test-threads=1"])
            .env(HELPER_PIPE, name)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let helper = Helper(child);
        let (ready, is_ready) = mpsc::channel();
        std::thread::spawn(move || {
            // Keep reading after the line, so the child can't block on a full pipe.
            for line in stdout.lines().map_while(Result::ok) {
                if line.contains("HELPER READY") {
                    let _ = ready.send(());
                }
            }
        });
        is_ready
            .recv_timeout(Duration::from_secs(10))
            .expect("the helper did not start");
        helper
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        for _ in 0..100 {
            if let Ok(Some(_)) = self.0.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn another_process_squatting_on_the_name_stops_bind() {
    run(async {
        let dir = TempDir::new();
        let process = process();
        let name = AdminTarget::for_existing_dir(&dir.0, &process)
            .unwrap()
            .name;
        let helper = Helper::squat(&name);

        // Control: without the flag, joining the squatter's pipe works. So only the flag can
        // cause the error below. (Without it, bind would also fail, but only at the last
        // instance, with ERROR_PIPE_BUSY.)
        let descriptor = build_descriptor(&pipe_sddl(&me())).unwrap();
        drop(create_instance(&name, &descriptor, false).unwrap());

        assert_eq!(
            AdminListener::bind(&dir.0, &process).err(),
            Some(BindError::NameInUse(ERROR_ACCESS_DENIED))
        );
        // Nothing was left behind, and binding works once the squatter is gone.
        drop(helper);
        drop(AdminListener::bind(&dir.0, &process).unwrap());
    });
}

#[test]
fn a_second_listener_is_refused() {
    run(async {
        let (dir, _target, _listener) = bound();
        assert_eq!(
            AdminListener::bind(&dir.0, &process()).err(),
            Some(BindError::NameInUse(ERROR_ACCESS_DENIED))
        );
    });
}

#[test]
fn one_instance_too_many_is_refused() {
    run(async {
        let (_dir, target, listener) = bound();
        let e = try_extra_instance(&target.name).unwrap_err();
        assert_eq!(os_code(&e), ERROR_PIPE_BUSY);
        drop(listener);
        // Control: only the listener's instances were in the way.
        eventually("the name is free", || {
            try_extra_instance(&target.name).is_ok()
        })
        .await;
    });
}

#[test]
fn no_slot_is_free_while_instances_are_reused() {
    run(async {
        let (_dir, target, mut listener) = bound();
        let stop = Arc::new(AtomicBool::new(false));
        let attempts = Arc::new(AtomicUsize::new(0));
        let taken = Arc::new(AtomicUsize::new(0));
        let attacker = {
            let (stop, attempts, taken) = (stop.clone(), attempts.clone(), taken.clone());
            let (name, runtime) = (target.name.clone(), tokio::runtime::Handle::current());
            std::thread::spawn(move || {
                let _runtime = runtime.enter();
                while !stop.load(Ordering::Relaxed) {
                    if try_extra_instance(&name).is_ok() {
                        taken.fetch_add(1, Ordering::Relaxed);
                    }
                    attempts.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        for _ in 0..100 {
            let (client, conn) = tokio::join!(connect(&target, soon()), listener.accept());
            drop(conn.unwrap());
            drop(client.unwrap());
        }
        while attempts.load(Ordering::Relaxed) < 200 {
            sleep(Duration::from_millis(5)).await;
        }
        stop.store(true, Ordering::Relaxed);
        attacker.join().unwrap();
        assert_eq!(taken.load(Ordering::Relaxed), 0);
        none_lost(&listener).await;
    });
}

#[test]
fn busy_connect_ends_at_its_deadline_and_works_once_a_slot_is_free() {
    run(async {
        let (_dir, target, mut listener) = bound();
        let mut held = leave_one_free(&target.name, &mut listener).await;
        let last = identified(&target.name);
        held.push((last, listener.accept().await.unwrap()));

        let start = Instant::now();
        let wait = Duration::from_millis(300);
        let result = connect(&target, start + wait).await;
        assert_eq!(result.err(), Some(ConnectError::Busy));
        let took = start.elapsed();
        assert!(
            took >= wait && took < wait + Duration::from_secs(2),
            "{took:?}"
        );

        // The waiting client gets in as soon as `accept` reuses an instance.
        drop(held.remove(0));
        let (client, conn) = tokio::join!(connect(&target, soon()), listener.accept());
        client.unwrap();
        drop(conn.unwrap());
    });
}

#[test]
fn leftover_bytes_do_not_reach_the_next_client() {
    run(async {
        let (_dir, target, mut listener) = bound();
        let _held = leave_one_free(&target.name, &mut listener).await;

        // The first client leaves unread data in both directions: requests (some already in
        // mio's buffer, some still in the pipe) and a reply.
        let mut first = identified(&target.name);
        first.write_all(&wire(b"first")).unwrap();
        let pending = listener.accept().await.unwrap();
        let (mut conn, frame_1, _) = pending.verify_raw().await.unwrap();
        assert_eq!(frame_1.as_bytes(), b"first");
        for _ in 0..3 {
            first.write_all(&wire(&[b'L'; 3000])).unwrap();
        }
        let next = ReadDeadline::idle_from_now();
        assert!(conn.read_request(next).await.unwrap().is_some());
        conn.write_reply(&frame(b"reply for first")).await.unwrap();
        drop(conn);

        // Nobody new has connected, so `accept` must wait. If it doesn't, show what the next
        // connection would have received.
        if let Ok(stale) = timeout(Duration::from_millis(100), listener.accept()).await {
            let mut stale = stale.unwrap();
            let mut got = [0u8; 16];
            let read = stale.io.stream_mut().unwrap().read(&mut got).await;
            let leaked = matches!(read, Ok(n) if got[..n].contains(&b'L'));
            panic!("the instance still has its old client; leaked its bytes: {leaked}");
        }

        // The next client must get this instance, while the first handle is still open.
        let (second, pending) = timeout(Duration::from_secs(5), async {
            tokio::join!(connect(&target, soon()), listener.accept())
        })
        .await
        .unwrap();
        let mut second = second.expect("the used instance takes a new client");
        second.write_request(&frame(b"second")).await.unwrap();
        let (mut conn, frame_2, _) = pending.unwrap().verify_raw().await.unwrap();
        assert_eq!(frame_2.as_bytes(), b"second");
        conn.write_reply(&frame(b"reply for second")).await.unwrap();
        let reply = second.read_reply(next).await.unwrap().unwrap();
        assert_eq!(reply.as_bytes(), b"reply for second");
        // The first client has been cut off.
        cut_off(&mut first);
    });
}

/// Appendix A3: cancelling the first read partway closes the connection, and its instance is
/// disconnected before the next client gets it.
#[test]
fn cancelling_the_first_read_partway_disconnects_before_reuse() {
    run(async {
        let (_dir, target, mut listener) = bound();
        let _held = leave_one_free(&target.name, &mut listener).await;
        let whole = wire(LOCK_NOW);
        // Nothing yet, inside the header, at its end, and inside the body.
        for sent in [0, 2, 4, 20] {
            let mut first = identified(&target.name);
            first.write_all(&whole[..sent]).unwrap();
            let pending = listener.accept().await.unwrap();
            let read = timeout(Duration::from_millis(100), pending.verify_raw());
            assert!(read.await.is_err(), "{sent}");

            // Disconnected before any `accept`. The rest of its frame must not go anywhere.
            let _ = first.write_all(&whole[sent..]);
            cut_off(&mut first);
            // The next client gets the same instance, and none of the first one's bytes.
            let (second, pending) = tokio::join!(connect(&target, soon()), listener.accept());
            let mut second = second.unwrap();
            second.write_request(&frame(b"second")).await.unwrap();
            let (_conn, got, _) = pending.unwrap().verify_raw().await.unwrap();
            assert_eq!(got.as_bytes(), b"second", "{sent}");
        }
        none_lost(&listener).await;
    });
}

#[test]
fn cancelling_a_later_frame_closes_the_connection() {
    run(async {
        let (_dir, target, mut listener) = bound();
        let mut client = identified(&target.name);
        client.write_all(&wire(b"first")).unwrap();
        let pending = listener.accept().await.unwrap();
        let (mut conn, _, _) = pending.verify_raw().await.unwrap();
        let next = ReadDeadline::idle_from_now();

        // Waiting for the first byte can be cancelled safely.
        let idle = timeout(Duration::from_millis(100), conn.read_request(next));
        assert!(idle.await.is_err());
        client.write_all(&wire(b"second")).unwrap();
        let got = conn.read_request(next).await.unwrap().unwrap();
        assert_eq!(got.as_bytes(), b"second");

        client.write_all(&[5, 0]).unwrap();
        let partway = timeout(Duration::from_millis(100), conn.read_request(next));
        assert!(partway.await.is_err());
        // Disconnected, although `conn` still exists.
        cut_off(&mut client);
        assert_eq!(
            conn.read_request(next).await.unwrap_err(),
            ConnError::Closed
        );
    });
}

#[test]
fn cancelling_accept_loses_nothing() {
    run(async {
        let (_dir, target, mut listener) = bound();
        for _ in 0..20 {
            let idle = timeout(Duration::from_millis(5), listener.accept());
            assert!(idle.await.is_err());
        }
        let mut clients = Vec::new();
        for _ in 0..PIPE_INSTANCES {
            clients.push(identified(&target.name));
        }
        // Kept, so that no client is counted twice.
        let mut accepted = Vec::new();
        for _ in 0..PIPE_INSTANCES {
            let conn = timeout(Duration::from_secs(5), listener.accept()).await;
            accepted.push(conn.unwrap().unwrap());
        }
        none_lost(&listener).await;
    });
}

/// Clients can't break instances by closing at a bad moment.
#[test]
fn clients_that_close_at_once_break_nothing() {
    run(async {
        let (_dir, target, mut listener) = bound();
        for i in 0..100 {
            let client = identified(&target.name);
            if i % 2 == 0 {
                tokio::task::yield_now().await;
            }
            drop(client);
            let pending = listener.accept().await.unwrap();
            let result = pending.verify_raw().await;
            assert_eq!(result.err(), Some(PeerError::Closed));
        }
        none_lost(&listener).await;
    });
}

#[test]
fn a_broken_instance_is_kept_but_never_used_again() {
    run(async {
        let (_dir, target, mut listener) = bound();
        for broken in 1..=PIPE_INSTANCES {
            let _client = identified(&target.name);
            let mut pending = listener.accept().await.unwrap();
            // As if one of its operations could still be running.
            let lease = pending.io.stream_mut().unwrap();
            let instance = lease.instance.as_ref().unwrap();
            instance.unconfirmed.store(true, Ordering::SeqCst);
            drop(pending);

            let left = PIPE_INSTANCES - broken;
            eventually("it is broken", || listener.usable_instances() == left).await;
            // Its slot isn't free.
            let e = try_extra_instance(&target.name).unwrap_err();
            assert_eq!(os_code(&e), ERROR_PIPE_BUSY);
            if broken < PIPE_INSTANCES {
                // The others still work.
                let mut client = connect(&target, soon()).await.unwrap();
                client.write_request(&frame(b"ok")).await.unwrap();
                let pending = listener.accept().await.unwrap();
                pending.verify_raw().await.unwrap();
            }
        }
        assert_eq!(
            listener.accept().await.err(),
            Some(AcceptError::AllInstancesBroken)
        );
        let result = connect(&target, Instant::now() + Duration::from_millis(100)).await;
        assert_eq!(result.err(), Some(ConnectError::Busy));
    });
}

#[test]
fn slots_stay_taken_until_the_last_connection_ends() {
    run(async {
        let (_dir, target, mut listener) = bound();
        let client = identified(&target.name);
        let conn = listener.accept().await.unwrap();
        let mut waiting = identified(&target.name);
        drop(listener);
        // A waiting client is cut off instead of left hanging.
        cut_off(&mut waiting);
        let e = try_extra_instance(&target.name).unwrap_err();
        assert_eq!(os_code(&e), ERROR_PIPE_BUSY);
        drop((client, waiting, conn));
        let gone = || {
            let opened = raw_client(&target.name, SECURITY_IDENTIFICATION);
            opened.is_err_and(|e| os_code(&e) == ERROR_FILE_NOT_FOUND)
        };
        eventually("the name is gone", gone).await;
        assert_eq!(
            connect(&target, soon()).await.err(),
            Some(ConnectError::Unreachable(ERROR_FILE_NOT_FOUND))
        );
    });
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

#[test]
fn connect_errors_are_distinct() {
    run(async {
        let me = me();
        let name = unique_pipe();
        assert_eq!(
            connect_to(&name, &me, soon()).await.err(),
            Some(ConnectError::Unreachable(ERROR_FILE_NOT_FOUND))
        );
        let _server = raw_server(&name);
        assert_eq!(
            connect_to(&name, &me, Instant::now()).await.err(),
            Some(ConnectError::DeadlinePassed)
        );

        let name = unique_pipe();
        let descriptor = build_descriptor(&format!("O:{me}D:P(D;;GA;;;WD)")).unwrap();
        let _server = create_instance(&name, &descriptor, true).unwrap();
        assert_eq!(
            connect_to(&name, &me, soon()).await.err(),
            Some(ConnectError::UntrustedServer(UntrustedReason::AccessDenied))
        );
    });
}

/// Bytes a server receives until the client closes.
async fn received(server: &mut NamedPipeServer) -> usize {
    let mut all = Vec::new();
    server.connect().await.unwrap();
    server.read_to_end(&mut all).await.unwrap();
    all.len()
}

/// The owner is injected: an unelevated user can't give a pipe another owner.
#[test]
fn an_untrusted_owner_gets_zero_bytes() {
    run(async {
        let me = me();
        let system = Sid::new(5, &[18]).unwrap();

        let name = unique_pipe();
        let mut server = raw_server(&name);
        let result = connect_to(&name, &system, soon()).await;
        assert_eq!(
            result.err(),
            Some(ConnectError::UntrustedServer(UntrustedReason::WrongOwner))
        );
        let count = timeout(Duration::from_secs(5), received(&mut server)).await;
        assert_eq!(count.unwrap(), 0);

        // Control: with the right owner, the same kind of server does receive bytes.
        let name = unique_pipe();
        let mut server = raw_server(&name);
        let mut client = connect_to(&name, &me, soon()).await.unwrap();
        client.write_request(&frame(LOCK_NOW)).await.unwrap();
        drop(client);
        let count = timeout(Duration::from_secs(5), received(&mut server)).await;
        assert_eq!(count.unwrap(), wire(LOCK_NOW).len());
    });
}

#[test]
fn the_client_lets_the_server_identify_it_but_not_act_as_it() {
    run(async {
        let name = unique_pipe();
        let mut server = raw_server(&name);
        let mut client = connect_to(&name, &me(), soon()).await.unwrap();
        server.connect().await.unwrap();
        client.write_request(&frame(b"x")).await.unwrap();
        server.read_exact(&mut [0u8; 5]).await.unwrap();
        let token = open_client_token(server.as_handle()).unwrap();
        let level = token::read_u32(token.as_handle(), TokenImpersonationLevel, "level");
        assert_eq!(level.unwrap() as i32, SecurityIdentification);
    });
}

// ---------------------------------------------------------------------------
// Peer check
// ---------------------------------------------------------------------------

#[test]
fn peer_policy_table() {
    let me = Sid::new(5, &[21, 1, 2, 3, 1001]).unwrap();
    let good = PeerFacts {
        impersonation: true,
        level: SecurityIdentification,
        user: me.clone(),
        user_deny_only: false,
        integrity: INTEGRITY_MEDIUM,
        app_container: false,
        restricting_sids: false,
    };
    type Change = fn(&mut PeerFacts);
    let table: &[(&str, Change, Result<(), PeerRefusal>)] = &[
        ("normal client", |_| {}, Ok(())),
        (
            "Impersonation level",
            |p| p.level = SecurityImpersonation,
            Ok(()),
        ),
        ("medium plus", |p| p.integrity = 0x2100, Ok(())),
        // The design only sets a minimum. Our own clients refuse to run elevated.
        ("high", |p| p.integrity = 0x3000, Ok(())),
        (
            "Anonymous level",
            |p| p.level = SecurityIdentification - 1,
            Err(PeerRefusal::ImpersonationLevel),
        ),
        (
            "primary token",
            |p| p.impersonation = false,
            Err(PeerRefusal::ImpersonationLevel),
        ),
        (
            "another user",
            |p| p.user = Sid::new(5, &[21, 1, 2, 3, 1002]).unwrap(),
            Err(PeerRefusal::WrongUser),
        ),
        (
            "SYSTEM",
            |p| p.user = Sid::new(5, &[18]).unwrap(),
            Err(PeerRefusal::WrongUser),
        ),
        (
            "disabled user",
            |p| p.user_deny_only = true,
            Err(PeerRefusal::UserDisabled),
        ),
        (
            "just below medium",
            |p| p.integrity = 0x1fff,
            Err(PeerRefusal::IntegrityTooLow),
        ),
        (
            "AppContainer",
            |p| p.app_container = true,
            Err(PeerRefusal::AppContainer),
        ),
        (
            "restricting SIDs",
            |p| p.restricting_sids = true,
            Err(PeerRefusal::RestrictedToken),
        ),
    ];
    for (name, change, expected) in table {
        let mut facts = good.clone();
        change(&mut facts);
        assert_eq!(evaluate_peer(&facts, &me), *expected, "{name}");
    }
}

#[test]
fn a_normal_client_is_accepted_whatever_its_frame_says() {
    run(async {
        let (_dir, target, mut listener) = bound();
        let own = own_token(TOKEN_QUERY);
        let session = token::read_u32(own.as_handle(), TokenSessionId, "session").unwrap();
        for body in [LOCK_NOW, b"{}", b"not json", &[0xff; 4096]] {
            let mut client = connect(&target, soon()).await.unwrap();
            client.write_request(&frame(body)).await.unwrap();
            let pending = listener.accept().await.unwrap();
            let (mut conn, first, peer) = pending.verify_raw().await.unwrap();
            assert!(!impersonating());
            assert_eq!(first.as_bytes(), body);
            assert_eq!(peer.session_id, Some(session));

            // The connection goes on after the check.
            for _ in 0..3 {
                conn.write_reply(&frame(b"reply")).await.unwrap();
                let next = ReadDeadline::idle_from_now();
                let reply = client.read_reply(next).await.unwrap().unwrap();
                assert_eq!(reply.as_bytes(), b"reply");
                client.write_request(&frame(b"again")).await.unwrap();
                let again = conn.read_request(next).await.unwrap().unwrap();
                assert_eq!(again.as_bytes(), b"again");
            }
        }
    });
}

#[test]
fn an_anonymous_client_is_refused() {
    run(async {
        let (_dir, target, mut listener) = bound();
        let mut client = open_client(&target.name, SECURITY_ANONYMOUS);
        client.write_all(&wire(LOCK_NOW)).unwrap();
        let pending = listener.accept().await.unwrap();
        let result = pending.verify_raw().await;
        assert_eq!(
            result.err(),
            Some(PeerError::IdentityUnreadable {
                what: "the client token",
                code: ERROR_CANT_OPEN_ANONYMOUS,
            })
        );
        assert!(!impersonating());
        // It is disconnected without a reply.
        cut_off(&mut client);
    });
}

#[test]
fn a_low_integrity_client_is_refused_even_for_lock_now() {
    run(async {
        let (name, mut listener) = open_to_all();
        let low = low_token();
        let mut client = acting_as(&low, || identified(&name));
        client.write_all(&wire(LOCK_NOW)).unwrap();
        let pending = listener.accept().await.unwrap();
        let result = pending.verify_raw().await;
        assert_eq!(
            result.err(),
            Some(PeerError::Refused(PeerRefusal::IntegrityTooLow))
        );
        assert!(!impersonating());
        cut_off(&mut client);
    });
}

#[test]
fn a_restricted_token_client_is_refused() {
    run(async {
        let (name, mut listener) = open_to_all();
        let restricted = restricted_token();
        let mut client = acting_as(&restricted, || identified(&name));
        client.write_all(&wire(LOCK_NOW)).unwrap();
        let pending = listener.accept().await.unwrap();
        let result = pending.verify_raw().await;
        assert_eq!(
            result.err(),
            Some(PeerError::Refused(PeerRefusal::UserDisabled))
        );
    });
}

/// The same tokens can't even open the real pipe. The controls are the two tests above,
/// where they open a less strict pipe.
#[test]
fn restricted_and_low_integrity_tokens_cannot_open_the_real_pipe() {
    run(async {
        let (_dir, target, _listener) = bound();
        drop(identified(&target.name));
        for (kind, token) in [("low", low_token()), ("restricted", restricted_token())] {
            for (read, write) in [(true, true), (true, false), (false, true)] {
                let mut options = OpenOptions::new();
                options.read(read).write(write);
                let e = acting_as(&token, || options.open(&target.name)).unwrap_err();
                assert_eq!(os_code(&e), ERROR_ACCESS_DENIED, "{kind} {read} {write}");
            }
        }
    });
}

#[test]
fn identities_are_not_mixed_up_when_an_instance_is_reused() {
    run(async {
        let (name, mut listener) = open_to_all();
        let _held = leave_one_free(&name, &mut listener).await;
        let low = low_token();
        for qos in [0, SECURITY_CONTEXT_TRACKING] {
            let open = || open_client(&name, SECURITY_IDENTIFICATION | qos);
            for is_low in [false, true, false, true] {
                let send = || {
                    let mut client = open();
                    client.write_all(&wire(LOCK_NOW)).unwrap();
                    client
                };
                let _client = if is_low {
                    acting_as(&low, send)
                } else {
                    send()
                };
                let pending = listener.accept().await.unwrap();
                let result = pending.verify_raw().await;
                if is_low {
                    assert_eq!(
                        result.err(),
                        Some(PeerError::Refused(PeerRefusal::IntegrityTooLow))
                    );
                } else {
                    assert!(result.is_ok());
                }
                assert!(!impersonating());
            }
        }
    });
}

/// Opens a pipe with dynamic tracking at low integrity and sends a frame.
fn low_frame(name: &str, low: &OwnedHandle) -> File {
    acting_as(low, || {
        let qos = SECURITY_IDENTIFICATION | SECURITY_CONTEXT_TRACKING;
        let mut client = open_client(name, qos);
        client.write_all(&wire(LOCK_NOW)).unwrap();
        client
    })
}

/// Shows why nothing may be read ahead before the check: mio's read-ahead lets a later writer
/// replace the sender's identity. Our server doesn't use mio. This doesn't use the real check.
#[test]
fn control_read_ahead_replaces_the_identity_of_the_frames_sender() {
    run(async {
        let name = unique_pipe();
        let sddl = format!("O:{}D:P(A;;GA;;;WD)S:(ML;;NW;;;LW)", me());
        let mut server = tokio_instance(&name, &sddl);
        let integrity = |server: &NamedPipeServer| {
            let token = open_client_token(server.as_handle()).unwrap();
            token::integrity(token.as_handle()).unwrap()
        };
        let mut client = low_frame(&name, &low_token());
        server.connect().await.unwrap();
        let mut reader = crate::frame::FrameReader::new();
        let first = ReadDeadline::Until(soon());
        let read = reader.read(&mut server, Direction::Request, first);
        assert_eq!(read.await.unwrap().unwrap().as_bytes(), LOCK_NOW);
        assert_eq!(integrity(&server), 0x1000);

        client.write_all(b"x").unwrap(); // as ourselves, at medium integrity
        assert_eq!(integrity(&server), INTEGRITY_MEDIUM);
    });
}

#[test]
fn another_writer_cannot_lend_its_identity_to_the_first_frame() {
    run(async {
        let (name, mut listener) = open_to_all();
        let low = low_token();

        // The other write is already there when the frame is read.
        let mut client = low_frame(&name, &low);
        client.write_all(b"x").unwrap();
        let pending = listener.accept().await.unwrap();
        let low_refused = PeerError::Refused(PeerRefusal::IntegrityTooLow);
        let result = pending.verify_raw().await;
        assert_eq!(result.err(), Some(low_refused));
        drop(client);

        // It arrives at about the same time as the check. Never accepted, whatever the order.
        let written = Arc::new(AtomicUsize::new(0));
        for i in 0..2000u32 {
            let mut client = low_frame(&name, &low);
            let pending = listener.accept().await.unwrap();
            // The writer is already running and only waits for `go`.
            let state = Arc::new(AtomicU32::new(0));
            let shared = state.clone();
            let count = written.clone();
            let writer = std::thread::spawn(move || {
                shared.store(1, Ordering::SeqCst);
                while shared.load(Ordering::SeqCst) != 2 {
                    std::hint::spin_loop();
                }
                for _ in 0..(i % 400) * 20 {
                    std::hint::spin_loop();
                }
                // Fails if the server has already refused the client.
                if client.write_all(b"x").is_ok() {
                    count.fetch_add(1, Ordering::Relaxed);
                }
                client
            });
            while state.load(Ordering::SeqCst) != 1 {
                std::hint::spin_loop();
            }
            state.store(2, Ordering::SeqCst);
            let result = pending.verify_raw().await;
            assert_eq!(result.err(), Some(low_refused), "round {i}");
            drop(writer.join().unwrap());
        }
        // The race really happened: some writes landed before the refusal, and some didn't.
        let written = written.load(Ordering::Relaxed);
        println!("writes before the refusal: {written} of 2000");
        assert!(written > 0 && written < 2000, "{written}");
    });
}

#[test]
fn data_after_the_first_frame_stays_in_order() {
    run(async {
        let (_dir, target, mut listener) = bound();
        let mut client = identified(&target.name);
        // Two frames in one write, then one more. The first read takes only part of a write.
        let mut two = wire(LOCK_NOW);
        two.extend(wire(b"second"));
        client.write_all(&two).unwrap();
        client.write_all(&wire(b"third")).unwrap();
        let pending = listener.accept().await.unwrap();
        let (mut conn, first, _) = pending.verify_raw().await.unwrap();
        assert_eq!(first.as_bytes(), LOCK_NOW);
        for expected in [b"second".as_slice(), b"third"] {
            let next = ReadDeadline::idle_from_now();
            let got = conn.read_request(next).await.unwrap().unwrap();
            assert_eq!(got.as_bytes(), expected);
        }
    });
}

/// Before the check, the connection reads only what it is asked for, can't write, and refuses
/// to be checked if more than the frame was read.
#[test]
fn an_unchecked_connection_never_reads_ahead_or_writes() {
    run(async {
        let (_dir, target, mut listener) = bound();
        let mut client = identified(&target.name);
        client.write_all(b"abcdef").unwrap();
        let mut pending = listener.accept().await.unwrap();
        let lease = pending.io.stream_mut().unwrap();
        let mut got = [0u8; 2];
        lease.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ab");
        assert!(lease.read.is_none());
        let mut available = 0u32;
        let pipe = lease.instance.as_ref().unwrap().pipe.as_raw_handle();
        // SAFETY: the pipe is open, `available` is writable, and nothing else is requested.
        let ok =
            unsafe { PeekNamedPipe(pipe, null_mut(), 0, null_mut(), &mut available, null_mut()) };
        assert_ne!(ok, 0);
        assert_eq!(available, 4, "the rest must still be in the pipe");

        let e = lease.write_all(b"x").await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotConnected);
        assert_eq!(
            lease.check_peer(1, soon()).await.err(),
            Some(PeerError::ReadTooFar)
        );
        assert!(lease.check_peer(2, soon()).await.is_ok());
    });
}

/// Dropping operations that are pending, finished or racing with a write neither hangs nor
/// crashes, and the pipe still works with Tokio afterwards.
#[test]
fn direct_operations_can_be_dropped_at_any_time() {
    run(async {
        let (_dir, target, mut listener) = bound();
        let _held = leave_one_free(&target.name, &mut listener).await;
        for i in 0..200u32 {
            let mut client = identified(&target.name);
            let mut pending = listener.accept().await.unwrap();
            let lease = pending.io.stream_mut().unwrap();
            let mut first = [0u8; 1];
            if i % 2 == 0 {
                let mut read = std::pin::pin!(lease.read(&mut first));
                let pending_now = std::future::poll_fn(|cx| {
                    Poll::Ready(std::future::Future::poll(read.as_mut(), cx).is_pending())
                });
                assert!(pending_now.await);
            }
            let writer = std::thread::spawn(move || {
                for _ in 0..(i % 50) * 20 {
                    std::hint::spin_loop();
                }
                let _ = client.write_all(b"x");
                client
            });
            drop(pending);
            drop(writer.join().unwrap());
        }
        let (client, pending) = tokio::join!(connect(&target, soon()), listener.accept());
        client.unwrap().write_request(&frame(b"ok")).await.unwrap();
        let (_, got, _) = pending.unwrap().verify_raw().await.unwrap();
        assert_eq!(got.as_bytes(), b"ok");
        none_lost(&listener).await;
    });
}

/// A lock request still counts if its sender closes at once.
#[test]
fn a_frame_whose_sender_already_closed_is_checked_and_returned() {
    run(async {
        let (_dir, target, mut listener) = bound();
        let mut client = identified(&target.name);
        client.write_all(&wire(LOCK_NOW)).unwrap();
        drop(client);
        let pending = listener.accept().await.unwrap();
        let (_conn, first, _) = pending.verify_raw().await.unwrap();
        assert_eq!(first.as_bytes(), LOCK_NOW);

        // The check still applies.
        let (name, mut listener) = open_to_all();
        drop(low_frame(&name, &low_token()));
        let pending = listener.accept().await.unwrap();
        let result = pending.verify_raw().await;
        assert_eq!(
            result.err(),
            Some(PeerError::Refused(PeerRefusal::IntegrityTooLow))
        );
    });
}

#[test]
fn the_first_frame_deadline_starts_at_accept() {
    run(async {
        let late = PeerError::Frame(FrameError::TimedOut(TimeoutKind::WholeFrame));
        let (_dir, target, mut listener) = bound();
        let mut client = identified(&target.name);
        let pending = listener.accept().await.unwrap();
        let start = Instant::now();
        sleep(Duration::from_millis(1500)).await;
        let result = pending.verify_raw().await;
        assert_eq!(result.err(), Some(late));
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(1900) && took < Duration::from_millis(3500),
            "{took:?}"
        );
        cut_off(&mut client);

        // Called too late: even a frame that is already there isn't used.
        let mut client = identified(&target.name);
        client.write_all(&wire(LOCK_NOW)).unwrap();
        let mut pending = listener.accept().await.unwrap();
        pending.deadline = Instant::now();
        let result = pending.verify_raw().await;
        assert_eq!(result.err(), Some(late));
    });
}

#[test]
fn the_thread_token_is_restored_on_every_path() {
    run(async {
        let name = unique_pipe();
        let server = raw_server(&name);
        assert!(!impersonating());

        // Error: nobody is connected, so impersonation itself fails.
        assert!(open_client_token(server.as_handle()).is_err());
        assert!(!impersonating());

        // Success.
        let mut client = identified(&name);
        server.connect().await.unwrap();
        client.write_all(b"x").unwrap();
        server.readable().await.unwrap();
        drop(open_client_token(server.as_handle()).unwrap());
        assert!(!impersonating());

        // Early return. The inner check shows that it really was impersonating.
        fn returns_early(pipe: BorrowedHandle<'_>) -> Result<(), bool> {
            let _guard = Impersonation::start(pipe).unwrap();
            if impersonating() {
                return Err(true);
            }
            Ok(())
        }
        assert_eq!(returns_early(server.as_handle()), Err(true));
        assert!(!impersonating());

        // Error while impersonating: an anonymous token can't be opened.
        let name = unique_pipe();
        let server = raw_server(&name);
        let mut client = open_client(&name, SECURITY_ANONYMOUS);
        server.connect().await.unwrap();
        client.write_all(b"x").unwrap();
        server.readable().await.unwrap();
        assert!(open_client_token(server.as_handle()).is_err());
        assert!(!impersonating());
    });
}

#[test]
fn a_thread_that_already_impersonates_is_refused_and_left_alone() {
    run(async {
        let name = unique_pipe();
        let server = raw_server(&name);
        let mut client = identified(&name);
        server.connect().await.unwrap();
        client.write_all(b"x").unwrap();
        server.readable().await.unwrap();
        acting_as(&normal_token(), || {
            assert_eq!(
                open_client_token(server.as_handle()).err(),
                Some(PeerError::AlreadyImpersonating)
            );
            assert!(impersonating(), "the caller's impersonation must not end");
            assert_eq!(
                check_current_process().err(),
                Some(crate::process_token::ProcessRefused::Impersonating)
            );
        });
        assert!(!impersonating());
        assert!(open_client_token(server.as_handle()).is_ok());
    });
}

// ---------------------------------------------------------------------------
// How a close looks
// ---------------------------------------------------------------------------

#[test]
fn a_client_that_closes_reads_as_end_of_stream() {
    run(async {
        // Straight from Tokio: before any byte, partway through a frame, and before the
        // server calls `connect`.
        for (bytes, connect_first) in [(0, true), (3, true), (0, false), (3, false)] {
            let name = unique_pipe();
            let mut server = raw_server(&name);
            let mut client = identified(&name);
            if connect_first {
                server.connect().await.unwrap();
            }
            client.write_all(&[9, 0, 0][..bytes]).unwrap();
            drop(client);
            if !connect_first {
                server.connect().await.unwrap();
            }
            let mut got = Vec::new();
            let end = server.read_to_end(&mut got).await;
            // `Ok` means `Ok(0)`, not BrokenPipe: mio turns ERROR_BROKEN_PIPE into it.
            assert_eq!(end.unwrap(), bytes);
            // Again gives the same result. A write gives BrokenPipe.
            assert_eq!(server.read(&mut [0u8; 4]).await.unwrap(), 0);
            let write = async {
                loop {
                    // mio accepts a write and only reports its failure at the next one.
                    if let Err(e) = server.write_all(b"x").await {
                        return e.kind();
                    }
                }
            };
            assert_eq!(write.await, io::ErrorKind::BrokenPipe);
        }

        // Through our types.
        let (_dir, target, mut listener) = bound();
        for (bytes, expected) in [
            (0, PeerError::Closed),
            (3, PeerError::Frame(FrameError::Truncated)),
            (4, PeerError::Frame(FrameError::Truncated)),
            (6, PeerError::Frame(FrameError::Truncated)),
        ] {
            let mut client = identified(&target.name);
            client
                .write_all(&[9, 0, 0, 0, b'{', b'}'][..bytes])
                .unwrap();
            drop(client);
            let pending = listener.accept().await.unwrap();
            let result = pending.verify_raw().await;
            assert_eq!(result.err(), Some(expected), "{bytes}");
        }
    });
}

/// The client side differs: a server that disconnects gives error 233 instead of an end of
/// stream. Our types turn it into one, and go by the error code: the kind can't tell it from
/// other errors (appendix A6).
#[test]
fn a_server_that_disconnects_reads_as_the_end() {
    const ERROR_PIPE_NOT_CONNECTED: i32 = 233;
    run(async {
        // Straight from Tokio. A server that closes its handle gives a normal end.
        for close in [false, true] {
            let name = unique_pipe();
            let server = raw_server(&name);
            let mut client = tokio_client(&name);
            server.connect().await.unwrap();
            if close {
                drop(server);
                assert_eq!(client.read(&mut [0u8; 4]).await.unwrap(), 0);
            } else {
                server.disconnect().unwrap();
                let e = client.read(&mut [0u8; 4]).await.unwrap_err();
                assert_eq!(e.raw_os_error(), Some(ERROR_PIPE_NOT_CONNECTED), "{e:?}");
                let same_kind = io::Error::from_raw_os_error(1450); // ERROR_NO_SYSTEM_RESOURCES
                assert_eq!(e.kind(), same_kind.kind());
            }
        }

        // Through our types, with the read already waiting or started only afterwards. The
        // frame is cut off before its first byte, in its header, at its end, and in its body.
        let next = ReadDeadline::idle_from_now();
        for sent in [0, 1, 3, 4, 6] {
            for close in [false, true] {
                let name = unique_pipe();
                let mut server = raw_server(&name);
                let client = connect_to(&name, &me(), soon()).await;
                let mut client = client.unwrap();
                server.connect().await.unwrap();
                let end = async {
                    // The read must take these bytes first: disconnecting discards the rest.
                    server.write_all(&wire(b"reply")[..sent]).await.unwrap();
                    sleep(Duration::from_millis(100)).await;
                    if close {
                        drop(server);
                    } else {
                        server.disconnect().unwrap();
                    }
                };
                let (result, ()) = tokio::join!(client.read_reply(next), end);
                let what = format!("{sent} bytes, close {close}: {result:?}");
                if sent == 0 {
                    assert!(matches!(result, Ok(None)), "{what}");
                } else {
                    let truncated = Err(ConnError::Frame(FrameError::Truncated));
                    assert_eq!(result.map(drop), truncated, "{what}");
                }
                // Closed for good, in both directions.
                let again = client.read_reply(next).await;
                assert_eq!(again.unwrap_err(), ConnError::Closed, "{what}");
                let again = client.write_request(&frame(b"x")).await;
                assert_eq!(again, Err(ConnError::Closed), "{what}");
            }
        }
        let (_dir, target, mut listener) = bound();
        let mut client = connect(&target, soon()).await.unwrap();
        drop(listener.accept().await.unwrap());
        assert!(matches!(client.read_reply(next).await, Ok(None)));
    });
}

/// The real listener and the whole public client call: a LockNow whose reply never comes is
/// never "failed", "not sent" or "confirmed".
#[test]
fn a_lock_now_whose_server_disconnects_is_unconfirmed() {
    use crate::transport::{LOCK_NOW_TOTAL, LockNowResult, Unconfirmed, lock_now};

    run(async {
        let (_dir, target, mut listener) = bound();
        for answer in [false, true] {
            let server = async {
                let pending = listener.accept().await.unwrap();
                let request = pending.verify_after_first_read().await.unwrap();
                if answer {
                    let reply = lock_reply(&request); // the lock would be applied here
                    request.reply_as(server_run(), &reply).await.unwrap();
                } else {
                    // The client is already waiting for its reply.
                    sleep(Duration::from_millis(100)).await;
                    drop(request);
                }
            };
            let (result, ()) = tokio::join!(lock_now(&target, LOCK_NOW_TOTAL), server);
            if answer {
                // The same steps with an answer, so the case above isn't a setup error.
                assert!(matches!(result, LockNowResult::Confirmed(_)), "{result:?}");
            } else {
                let no_reply = LockNowResult::Unconfirmed(Unconfirmed::NoReply);
                assert_eq!(result, no_reply);
            }
        }
    });
}

/// The ID of the daemon run that these tests' servers pretend to be.
fn server_run() -> crate::proto::InstanceId {
    crate::proto::InstanceId::parse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb").unwrap()
}

/// `lockApplied` for this LockNow, as the admin server would build it.
fn lock_reply(request: &FirstRequest) -> crate::proto::FirstReply {
    use crate::proto::*;
    let Ok(FirstFrame::LockNow(lock)) = request.frame() else {
        panic!("not a LockNow");
    };
    FirstReply::LockApplied(LockAppliedFrame {
        request_id: lock.request_id,
        instance_id: server_run(),
        seq: SafeU64::new(13).unwrap(),
        lock_epoch: LockEpoch::from_daemon(4),
        connections_cut: 2,
        persistence: FrozenPersistence::Pending,
    })
}

/// So `Ok(0)` from a read always means that the other side closed.
#[test]
fn a_zero_byte_write_does_not_complete_a_read() {
    run(async {
        let name = unique_pipe();
        let mut server = raw_server(&name);
        let mut client = identified(&name);
        server.connect().await.unwrap();
        for _ in 0..3 {
            assert_eq!(client.write(b"").unwrap(), 0);
            let read = timeout(Duration::from_millis(100), server.read_u8());
            assert!(read.await.is_err());
        }
        client.write_all(b"x").unwrap();
        assert_eq!(server.read_u8().await.unwrap(), b'x');
    });
}

#[test]
fn finish_lets_a_slow_client_read_its_reply_and_has_a_limit() {
    run(async {
        let (_dir, target, mut listener) = bound();
        for closes in [true, false] {
            let mut client = connect(&target, soon()).await.unwrap();
            client.write_request(&frame(b"x")).await.unwrap();
            let pending = listener.accept().await.unwrap();
            let (mut conn, _, _) = pending.verify_raw().await.unwrap();
            conn.write_reply(&frame(b"reply")).await.unwrap();
            let start = Instant::now();
            let read = async {
                sleep(Duration::from_millis(200)).await;
                let next = ReadDeadline::idle_from_now();
                let reply = client.read_reply(next).await.unwrap().unwrap();
                assert_eq!(reply.as_bytes(), b"reply");
                (!closes).then_some(client)
            };
            let (_client, ()) = tokio::join!(read, conn.finish());
            let took = start.elapsed();
            if closes {
                assert!(took < CLOSE_WAIT, "{took:?}");
            } else {
                assert!(
                    took >= CLOSE_WAIT && took < CLOSE_WAIT + Duration::from_secs(2),
                    "{took:?}"
                );
            }
        }
        none_lost(&listener).await;
    });
}

// ---------------------------------------------------------------------------
// SMB loopback. This isn't a test from another PC.
// ---------------------------------------------------------------------------

/// Opens a pipe through `\\localhost` in its own thread, because SMB can block.
fn open_over_smb(name: &str) -> Result<File, String> {
    let remote = name.replacen(r"\\.\", r"\\localhost\", 1);
    let (send, result) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = send.send(raw_client(&remote, SECURITY_IDENTIFICATION));
    });
    match result.recv_timeout(Duration::from_secs(10)) {
        Ok(opened) => opened.map_err(|e| format!("Windows error {}", os_code(&e))),
        Err(_) => Err("no answer within 10 s".to_owned()),
    }
}

/// One instance with the given descriptor. Like the real one, except that remote clients
/// aren't rejected.
fn accepts_remote(name: &str, sddl: &str) -> NamedPipeServer {
    let descriptor = build_descriptor(sddl).unwrap();
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: as in `create_instance`.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(false)
            .max_instances(PIPE_INSTANCES)
            .create_with_security_attributes_raw(name, (&raw mut attributes).cast())
            .unwrap()
    }
}

/// The real descriptor without the NETWORK deny.
fn sddl_without_network_deny() -> String {
    let full = pipe_sddl(&me());
    let without = full.replace("(D;;GA;;;NU)", "");
    assert_ne!(full, without);
    without
}

#[test]
fn smb_loopback_is_rejected_by_the_flag_alone() {
    run(async {
        const TEST: &str = "SMB loopback, reject flag without the NETWORK deny";
        let sddl = sddl_without_network_deny();

        // Control: the same descriptor without the flag accepts the connection.
        let name = unique_pipe();
        let control = accepts_remote(&name, &sddl);
        if let Err(e) = open_over_smb(&name) {
            return skipped(TEST, &format!("the control connection failed: {e}"));
        }
        drop(control);

        let name = unique_pipe();
        let _listener = listening(&name, &sddl);
        // It does accept local clients.
        drop(identified(&name));
        let e = open_over_smb(&name).err();
        assert_eq!(e.as_deref(), Some("Windows error 5"));
    });
}

#[test]
fn smb_loopback_is_rejected_by_the_network_deny_alone() {
    run(async {
        const TEST: &str = NETWORK_DENY_TEST;
        // Control: it must connect, and its token must contain NETWORK. Otherwise the deny
        // can't apply, and the result would say nothing about it.
        let name = unique_pipe();
        let mut control = accepts_remote(&name, &sddl_without_network_deny());
        let mut client = match open_over_smb(&name) {
            Ok(client) => client,
            Err(e) => return skipped(TEST, &format!("the control connection failed: {e}")),
        };
        control.connect().await.unwrap();
        client.write_all(b"x").unwrap();
        control.read_u8().await.unwrap();
        let token = open_client_token(control.as_handle()).unwrap();
        let mut network = aligned(&Sid::new(5, &[2]).unwrap());
        let mut member = 0;
        // SAFETY: `token` is an open impersonation token, `network` is a valid, aligned SID
        // and `member` is writable.
        let ok = unsafe {
            CheckTokenMembership(
                token.as_raw_handle(),
                network.as_mut_ptr().cast(),
                &mut member,
            )
        };
        assert_ne!(ok, 0, "CheckTokenMembership: {}", last_error());
        if member == 0 {
            return skipped(
                TEST,
                "the loopback client's token has no NETWORK group, so the deny can't apply",
            );
        }

        let name = unique_pipe();
        let _server = accepts_remote(&name, &pipe_sddl(&me()));
        drop(identified(&name));
        let e = open_over_smb(&name).err();
        assert_eq!(e.as_deref(), Some("Windows error 5"));
    });
}

#[test]
fn smb_loopback_is_rejected_by_the_real_listener() {
    run(async {
        let name = unique_pipe();
        let _control = accepts_remote(&name, &sddl_without_network_deny());
        if let Err(e) = open_over_smb(&name) {
            return skipped(
                "SMB loopback, real listener",
                &format!("the control connection failed: {e}"),
            );
        }
        let (_dir, target, _listener) = bound();
        drop(identified(&target.name));
        let e = open_over_smb(&target.name).err();
        assert_eq!(e.as_deref(), Some("Windows error 5"));
    });
}

// ---------------------------------------------------------------------------
// Types: what connections must NOT implement
// ---------------------------------------------------------------------------

/// Compiles only if the type does **not** implement the trait: if it does, `check` matches
/// both impls and is ambiguous. The doc tests cover the private fields, the single-use steps,
/// and what is missing from the public API.
macro_rules! assert_not_impl {
    ($type:ty: $($bound:path),+) => {$(
        const _: () = {
            trait Ambiguous<A> { fn check() {} }
            impl<T: ?Sized> Ambiguous<()> for T {}
            struct Implemented;
            impl<T: ?Sized + $bound> Ambiguous<Implemented> for T {}
            let _ = <$type as Ambiguous<_>>::check;
        };
    )+};
}

assert_not_impl!(PendingConn: AsyncRead, AsyncWrite, AsHandle, AsRawHandle, Clone);
assert_not_impl!(FirstRequest: AsyncRead, AsyncWrite, AsHandle, AsRawHandle, Clone);
assert_not_impl!(ServerSession: AsyncRead, AsyncWrite, AsHandle, AsRawHandle, Clone);
assert_not_impl!(Session: AsyncRead, AsyncWrite, AsHandle, AsRawHandle, Clone);
assert_not_impl!(PreparedRequest<'static>: AsyncRead, AsyncWrite, AsHandle, Clone);
assert_not_impl!(UnverifiedPipe: AsyncRead, AsyncWrite, AsHandle, AsRawHandle, Clone);
assert_not_impl!(VerifiedPipe: AsyncRead, AsyncWrite, AsHandle, AsRawHandle, Clone);
assert_not_impl!(AdminListener: AsHandle, AsRawHandle, Clone);

/// The daemon and the GUI can run these on a multi-threaded runtime, in any task. Never called:
/// compiling is the test.
#[allow(dead_code, clippy::too_many_arguments)]
fn the_futures_can_move_between_threads(
    listener: &mut AdminListener,
    monitor: &HealthMonitor,
    pending: PendingConn,
    first: (FirstRequest, &crate::proto::FirstReply),
    (hello, hello_ok): (FirstRequest, crate::proto::HelloOk),
    session: &mut ServerSession,
    target: &AdminTarget,
    client: (crate::proto::ClientKind, crate::proto::Version),
    request: PreparedRequest<'static>,
    states: &crate::proto::StateLog,
) {
    fn is_send(_: impl Send) {}
    let total = Duration::from_secs(1);
    let instance = hello_ok.instance_id;
    is_send(listener.accept());
    is_send(monitor.health());
    is_send(pending.verify_after_first_read());
    is_send(first.0.reply_as(instance, first.1));
    is_send(hello.start_session(hello_ok));
    is_send(session.next_request());
    is_send(crate::transport::lock_now(target, total));
    is_send(crate::transport::stop_gracefully(target, instance, total));
    is_send(Session::open(target, states, client.0, client.1, total));
    is_send(request.send(total));
}
