//! Starting the Bridge from the GUI (design section 5, option B, slice G6).
//!
//! # Rules
//! - Only `agettalk-bridge.exe` from **this GUI exe's own canonical folder** is started: no
//!   PATH search, no shell, the arguments passed one by one. It gets `--data-dir` with the
//!   folder that this GUI uses, so both always meet at the same admin pipe, and `--log-dir` with
//!   [`log_dir`] (B3): its standard streams go nowhere, so it logs to `bridge.log` there, with
//!   size rotation, in a folder only this user can open. Never inside the data folder, which the
//!   store's checks keep to its own files.
//! - Detached (`DETACHED_PROCESS`, a process group of its own), stdin, stdout and stderr null,
//!   and out of the GUI's job (`CREATE_BREAKAWAY_FROM_JOB`). If the job refuses the breakaway,
//!   it is tried once more without it, and the owner is warned. Error 740 (elevation required)
//!   is a failure: nothing is ever started elevated.
//! - **Never a second daemon while the child started here is alive.** The folder lock
//!   (`DirLock`) keeps one daemon per folder anyway: a start refused because another one has it
//!   ends with code 1, and the GUI connects to the running one as it always does.
//! - Nothing here ends the child: no `TerminateProcess`, and dropping a `std::process::Child`
//!   doesn't end it either. Closing the GUI leaves the Bridge running.
//! - The UI thread does no I/O: the spawn and the polling of the child's exit code run on a
//!   thread of their own ([`Launcher`]).
//!
//! Waiting for the connection (15 s) is only shown ([`lines`]): the control worker reconnects
//! as it always does, and nothing is started again because of a timeout.
//!
//! # macOS (design W26, S10)
//! - The daemon is `agettalk-bridge` in the same `AGETTALK.app/Contents/MacOS` folder.
//! - Detached as far as Unix goes without `unsafe`: a process group of its own
//!   (`process_group(0)`), so Ctrl-C in a terminal that started the GUI never reaches it, and
//!   null stdio. There are no jobs to break away from, so `breakaway` means nothing and no start
//!   is ever retried. Quitting the GUI leaves the Bridge running, as on Windows.
//! - The daemon reads its key from the login Keychain itself (design 2.1); the GUI passes nothing
//!   but `--data-dir` and `--log-dir`. macOS may ask the owner to allow `agettalk-bridge` to use
//!   the Keychain.
//! - A daemon ended by a signal reports `128 + signal`, as shells do (`admin_view::exit`).

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use admin_view::actions::ConnState;
use admin_view::text;
use bridge_admin::proto::ShutdownMeaning;

use crate::worker::Wake;

/// The daemon's file name, next to the GUI's.
#[cfg(windows)]
pub const BRIDGE_EXE: &str = "agettalk-bridge.exe";
/// The daemon's file name, next to the GUI's (macOS: in `AGETTALK.app/Contents/MacOS`).
#[cfg(not(windows))]
pub const BRIDGE_EXE: &str = "agettalk-bridge";
/// How long a start waits for the connection before it says "still starting" (section 5).
pub const CONNECT_WAIT: Duration = Duration::from_secs(15);
/// How often the launcher thread looks at the child's exit code.
const POLL: Duration = Duration::from_millis(250);

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_ELEVATION_REQUIRED: i32 = 740;

/// Where the daemon must be: the folder of this exe's canonical path. `None` if the exe's own
/// path can't be read.
pub fn bridge_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe = std::fs::canonicalize(exe).ok()?;
    Some(plain(&exe.parent()?.join(BRIDGE_EXE)))
}

/// Where a Bridge started here writes its log: next to the data folder, with `-logs` added to its
/// name (`%LOCALAPPDATA%\AGETTALK-logs` for the default one). `None` for a folder without a name
/// (a drive root): then the Bridge is started without `--log-dir`, as before.
pub fn log_dir(data_dir: &Path) -> Option<PathBuf> {
    let name = data_dir.file_name()?;
    let mut logs = name.to_os_string();
    logs.push("-logs");
    Some(data_dir.with_file_name(logs))
}

/// `\\?\D:\…` as `D:\…`, so that the child's own path (and what it prints) reads normally.
/// Any other verbatim form (UNC, a device) is kept as it is.
fn plain(path: &Path) -> PathBuf {
    let s = path.as_os_str().to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest)
            if rest.len() >= 3
                && rest.as_bytes()[0].is_ascii_alphabetic()
                && &rest[1..3] == ":\\" =>
        {
            PathBuf::from(rest)
        }
        _ => path.to_path_buf(),
    }
}

// ------------------------------------------------------------------ the process seam

/// A started process. Only its exit code is ever looked at.
pub trait ChildProcess: Send {
    /// `Ok(None)` while it runs. The code as Windows reports it.
    fn try_wait(&mut self) -> io::Result<Option<Option<u32>>>;
}

/// Starts processes. Real in the app, fake in the tests.
pub trait Spawner: Send + 'static {
    type Child: ChildProcess;
    fn is_file(&self, path: &Path) -> bool;
    /// Detached, null stdio, the arguments one by one. `breakaway`: out of the caller's job.
    fn spawn(&self, exe: &Path, args: &[OsString], breakaway: bool) -> io::Result<Self::Child>;
}

pub struct RealSpawner;

impl ChildProcess for std::process::Child {
    fn try_wait(&mut self) -> io::Result<Option<Option<u32>>> {
        // `code() as u32`: an NTSTATUS such as 0xC0000409 comes back negative.
        Ok(std::process::Child::try_wait(self)?
            .map(|s| s.code().map(|c| c as u32).or_else(|| signal(s))))
    }
}

/// Unix: a process ended by a signal has no code; it is reported as `128 + signal`.
#[cfg(unix)]
fn signal(status: std::process::ExitStatus) -> Option<u32> {
    use std::os::unix::process::ExitStatusExt;
    status
        .signal()
        .and_then(|n| u32::try_from(n).ok())
        .map(|n| 128 + n)
}

#[cfg(not(unix))]
fn signal(_: std::process::ExitStatus) -> Option<u32> {
    None
}

impl Spawner for RealSpawner {
    type Child = std::process::Child;

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn spawn(&self, exe: &Path, args: &[OsString], breakaway: bool) -> io::Result<Self::Child> {
        use std::process::{Command, Stdio};
        let mut command = Command::new(exe);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(dir) = exe.parent() {
            command.current_dir(dir);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
            let mut flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
            if breakaway {
                flags |= CREATE_BREAKAWAY_FROM_JOB;
            }
            command.creation_flags(flags);
        }
        #[cfg(unix)]
        {
            // A group of its own: a Ctrl-C in the terminal that started the GUI goes to the
            // terminal's foreground group only. There are no jobs to break away from.
            use std::os::unix::process::CommandExt;
            command.process_group(0);
            let _ = breakaway;
        }
        command.spawn()
    }
}

// ------------------------------------------------------------------ the rules

/// Why nothing was started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartFailure {
    /// The daemon isn't next to the GUI (or the GUI's own path is unknown).
    NotFound(Option<PathBuf>),
    /// Error 740.
    Elevation,
    /// Any other error of the start, with Windows' code if there is one.
    Os(Option<i32>),
    /// The child started here earlier is still alive: never a second one.
    ChildAlive,
}

/// What the launcher reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchEvent {
    Started {
        /// `false`: started inside the GUI's job after a refused breakaway (warned).
        breakaway: bool,
    },
    NotStarted(StartFailure),
    /// The child started here has ended. `None`: no code.
    Exited(Option<u32>),
}

/// The rules of a start, apart from threads, so that the tests can drive them.
pub struct Supervisor<S: Spawner> {
    spawner: S,
    exe: Option<PathBuf>,
    data_dir: PathBuf,
    child: Option<S::Child>,
}

impl<S: Spawner> Supervisor<S> {
    pub fn new(spawner: S, exe: Option<PathBuf>, data_dir: PathBuf) -> Self {
        Supervisor {
            spawner,
            exe,
            data_dir,
            child: None,
        }
    }

    /// The owner pressed "Bridge 시작". An exit of the earlier child is reported first.
    pub fn start(&mut self) -> Vec<LaunchEvent> {
        let mut out: Vec<LaunchEvent> = self.poll().into_iter().collect();
        if self.child.is_some() {
            out.push(LaunchEvent::NotStarted(StartFailure::ChildAlive));
            return out;
        }
        let exe = match &self.exe {
            Some(exe) if self.spawner.is_file(exe) => exe.clone(),
            other => {
                out.push(LaunchEvent::NotStarted(StartFailure::NotFound(
                    other.clone(),
                )));
                return out;
            }
        };
        let mut args = vec![OsString::from("--data-dir"), self.data_dir.clone().into()];
        if let Some(logs) = log_dir(&self.data_dir) {
            args.extend([OsString::from("--log-dir"), logs.into()]);
        }
        // Windows error numbers. On Unix 5 is EIO and nothing is 740: neither means a job or
        // elevation there, so neither is looked at.
        let failure = |e: &io::Error| match e.raw_os_error() {
            Some(ERROR_ELEVATION_REQUIRED) if cfg!(windows) => StartFailure::Elevation,
            code => StartFailure::Os(code),
        };
        let started = match self.spawner.spawn(&exe, &args, true) {
            Ok(child) => Ok((child, true)),
            // The job doesn't allow a breakaway: once more, inside it, and say so.
            Err(e) if cfg!(windows) && e.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
                match self.spawner.spawn(&exe, &args, false) {
                    Ok(child) => Ok((child, false)),
                    Err(e) => Err(failure(&e)),
                }
            }
            Err(e) => Err(failure(&e)),
        };
        out.push(match started {
            Ok((child, breakaway)) => {
                self.child = Some(child);
                LaunchEvent::Started { breakaway }
            }
            Err(why) => LaunchEvent::NotStarted(why),
        });
        out
    }

    /// The child's exit, once. Nothing while it runs or when its state can't be read.
    pub fn poll(&mut self) -> Option<LaunchEvent> {
        let code = match self.child.as_mut()?.try_wait() {
            Ok(Some(code)) => code,
            Ok(None) | Err(_) => return None,
        };
        self.child = None;
        Some(LaunchEvent::Exited(code))
    }

    pub fn has_child(&self) -> bool {
        self.child.is_some()
    }
}

// ------------------------------------------------------------------ the thread

/// The launcher thread, as the UI thread holds it. Dropping it ends the thread; the child, if
/// any, keeps running.
pub struct Launcher {
    starts: mpsc::Sender<()>,
    events: mpsc::Receiver<LaunchEvent>,
}

impl Launcher {
    pub fn spawn<S: Spawner>(mut supervisor: Supervisor<S>, wake: Wake) -> io::Result<Self> {
        let (starts, requests) = mpsc::channel::<()>();
        let (tx, events) = mpsc::channel();
        std::thread::Builder::new()
            .name("agettalk-launcher".into())
            .spawn(move || {
                let send = |event| {
                    let _ = tx.send(event);
                    wake();
                };
                loop {
                    let wait = if supervisor.has_child() {
                        POLL
                    } else {
                        Duration::from_secs(3600)
                    };
                    match requests.recv_timeout(wait) {
                        Ok(()) => supervisor.start().into_iter().for_each(send),
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if let Some(event) = supervisor.poll() {
                                send(event);
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })?;
        Ok(Launcher { starts, events })
    }

    pub fn start(&self) {
        let _ = self.starts.send(());
    }

    pub fn drain(&self) -> Vec<LaunchEvent> {
        self.events.try_iter().collect()
    }
}

// ------------------------------------------------------------------ what the UI shows

/// What the UI knows of the start, from the launcher's events.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum LaunchState {
    #[default]
    Idle,
    /// Sent to the launcher, no answer yet.
    Requested,
    NotStarted(StartFailure),
    /// The child runs.
    Running {
        since: Instant,
        breakaway: bool,
    },
    Exited(Option<u32>),
}

impl LaunchState {
    pub fn apply(&mut self, event: LaunchEvent, now: Instant) {
        *self = match event {
            LaunchEvent::Started { breakaway } => LaunchState::Running {
                since: now,
                breakaway,
            },
            // The child that was there keeps running: so does its state.
            LaunchEvent::NotStarted(StartFailure::ChildAlive) => match self {
                LaunchState::Running { .. } => return,
                _ => LaunchState::NotStarted(StartFailure::ChildAlive),
            },
            LaunchEvent::NotStarted(why) => LaunchState::NotStarted(why),
            LaunchEvent::Exited(code) => LaunchState::Exited(code),
        };
    }

    /// Whether "Bridge 시작" may be pressed (besides the connection state's own rule).
    pub fn can_start(&self) -> bool {
        !matches!(self, LaunchState::Requested | LaunchState::Running { .. })
    }

    /// A Bridge answers now. "Did not start" would be wrong while one runs, so a refused start
    /// is forgotten, and so is an exit that asks nothing more of the owner (0, 1, 6). An exit
    /// that may have lost changes (3, 5, 7, an internal error, an unknown code) stays until
    /// the owner dismisses it ([`LaunchState::dismiss`]).
    pub fn on_connected(&mut self) {
        let clear = match self {
            LaunchState::NotStarted(_) => true,
            LaunchState::Exited(code) => !sticky(*code),
            LaunchState::Idle | LaunchState::Requested | LaunchState::Running { .. } => false,
        };
        if clear {
            *self = LaunchState::Idle;
        }
    }

    /// Whether the banner offers "닫기" for the start's result.
    pub fn dismissable(&self) -> bool {
        matches!(self, LaunchState::NotStarted(_) | LaunchState::Exited(_))
    }

    /// The owner closed the start's result.
    pub fn dismiss(&mut self) {
        if self.dismissable() {
            *self = LaunchState::Idle;
        }
    }
}

/// An exit that stays on screen until dismissed, even once a Bridge answers again.
fn sticky(code: Option<u32>) -> bool {
    !matches!(code, Some(0 | 1 | 6))
}

/// The lines about the start for the banner: (text, needs attention).
pub fn lines(
    state: &LaunchState,
    conn: ConnState,
    last: Option<ShutdownMeaning>,
    now: Instant,
) -> Vec<(String, bool)> {
    let waiting = matches!(conn, ConnState::DisconnectedOrStale | ConnState::Stopped);
    match state {
        LaunchState::Idle => Vec::new(),
        LaunchState::Requested => vec![(text::START_REQUESTED.to_owned(), false)],
        // Never "did not start" while a Bridge answers.
        LaunchState::NotStarted(_) if conn == ConnState::Connected => Vec::new(),
        LaunchState::NotStarted(why) => vec![(
            match why {
                StartFailure::NotFound(path) => text::start_not_found(
                    &path
                        .as_ref()
                        .map_or_else(|| BRIDGE_EXE.to_owned(), |p| p.display().to_string()),
                ),
                StartFailure::Elevation => text::START_ELEVATION.to_owned(),
                StartFailure::Os(code) => text::start_failed(*code),
                StartFailure::ChildAlive => text::START_CHILD_ALIVE.to_owned(),
            },
            true,
        )],
        LaunchState::Running { since, breakaway } => {
            let mut out = Vec::new();
            if !breakaway {
                out.push((text::START_NO_BREAKAWAY.to_owned(), true));
            }
            if waiting {
                if now.saturating_duration_since(*since) < CONNECT_WAIT {
                    out.push((text::STARTING.to_owned(), false));
                } else {
                    out.push((text::STILL_STARTING.to_owned(), true));
                }
            }
            out
        }
        LaunchState::Exited(code) => {
            let mut out = vec![(text::start_exited(*code, last), true)];
            if *code == Some(1) {
                out.push((text::START_HOW_TO_SEE_WHY.to_owned(), false));
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use super::*;

    /// One spawn as the fake saw it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Call {
        exe: PathBuf,
        args: Vec<OsString>,
        breakaway: bool,
    }

    #[derive(Default)]
    struct Script {
        calls: Vec<Call>,
        /// The results of the next spawns, in order. `Ok` makes a child.
        results: VecDeque<Result<(), i32>>,
        /// What every child's `try_wait` says next (shared: one child at a time here).
        exit: Option<Option<u32>>,
    }

    #[derive(Clone, Default)]
    struct Fake {
        script: Arc<Mutex<Script>>,
        exists: bool,
    }

    struct FakeChild(Arc<Mutex<Script>>);

    impl ChildProcess for FakeChild {
        fn try_wait(&mut self) -> io::Result<Option<Option<u32>>> {
            Ok(self.0.lock().unwrap().exit)
        }
    }

    impl Spawner for Fake {
        type Child = FakeChild;
        fn is_file(&self, _: &Path) -> bool {
            self.exists
        }
        fn spawn(&self, exe: &Path, args: &[OsString], breakaway: bool) -> io::Result<FakeChild> {
            let mut s = self.script.lock().unwrap();
            s.calls.push(Call {
                exe: exe.to_path_buf(),
                args: args.to_vec(),
                breakaway,
            });
            match s.results.pop_front().unwrap_or(Ok(())) {
                Ok(()) => Ok(FakeChild(Arc::clone(&self.script))),
                Err(code) => Err(io::Error::from_raw_os_error(code)),
            }
        }
    }

    fn exe() -> PathBuf {
        PathBuf::from(r"C:\Program Files\agettalk\agettalk-bridge.exe")
    }

    fn data() -> PathBuf {
        PathBuf::from(r"D:\agettalk-data")
    }

    fn supervisor(fake: &Fake) -> Supervisor<Fake> {
        Supervisor::new(fake.clone(), Some(exe()), data())
    }

    fn calls(fake: &Fake) -> Vec<Call> {
        fake.script.lock().unwrap().calls.clone()
    }

    #[test]
    fn starts_the_exe_next_to_the_gui_with_the_same_folder_detached() {
        let fake = Fake {
            exists: true,
            ..Fake::default()
        };
        let mut s = supervisor(&fake);
        assert_eq!(s.start(), vec![LaunchEvent::Started { breakaway: true }]);
        let call = &calls(&fake)[0];
        assert_eq!(call.exe, exe());
        assert_eq!(
            call.args,
            vec![
                OsString::from("--data-dir"),
                data().into_os_string(),
                OsString::from("--log-dir"),
                PathBuf::from(r"D:\agettalk-data-logs").into_os_string(),
            ]
        );
        assert!(call.breakaway);
    }

    /// B3: the log folder sits next to the data folder, never inside it; a drive root has no
    /// name to go by, and then there is no `--log-dir`.
    #[cfg(windows)]
    #[test]
    fn the_log_folder_is_next_to_the_data_folder() {
        assert_eq!(
            log_dir(Path::new(r"C:\Users\me\AppData\Local\AGETTALK")),
            Some(PathBuf::from(r"C:\Users\me\AppData\Local\AGETTALK-logs"))
        );
        assert_eq!(log_dir(Path::new(r"D:\")), None);
        let fake = Fake {
            exists: true,
            ..Fake::default()
        };
        let mut s = Supervisor::new(fake.clone(), Some(exe()), PathBuf::from(r"D:\"));
        s.start();
        assert_eq!(
            calls(&fake)[0].args,
            vec![OsString::from("--data-dir"), OsString::from(r"D:\")]
        );
    }

    #[test]
    fn never_a_second_daemon_while_the_child_is_alive() {
        let fake = Fake {
            exists: true,
            ..Fake::default()
        };
        let mut s = supervisor(&fake);
        s.start();
        for _ in 0..3 {
            assert_eq!(
                s.start(),
                vec![LaunchEvent::NotStarted(StartFailure::ChildAlive)]
            );
        }
        assert_eq!(calls(&fake).len(), 1);
        // Once it has ended, its code first, then a new start.
        fake.script.lock().unwrap().exit = Some(Some(1));
        assert_eq!(
            s.start(),
            vec![
                LaunchEvent::Exited(Some(1)),
                LaunchEvent::Started { breakaway: true }
            ]
        );
        assert_eq!(calls(&fake).len(), 2);
    }

    #[cfg(windows)]
    #[test]
    fn a_refused_breakaway_is_tried_once_more_without_it() {
        let fake = Fake {
            exists: true,
            ..Fake::default()
        };
        fake.script.lock().unwrap().results = [Err(ERROR_ACCESS_DENIED), Ok(())].into();
        let mut s = supervisor(&fake);
        assert_eq!(s.start(), vec![LaunchEvent::Started { breakaway: false }]);
        let calls = calls(&fake);
        assert_eq!(
            calls.iter().map(|c| c.breakaway).collect::<Vec<_>>(),
            [true, false]
        );

        // Refused twice: one retry only, and nothing runs.
        let fake = Fake {
            exists: true,
            ..Fake::default()
        };
        fake.script.lock().unwrap().results =
            [Err(ERROR_ACCESS_DENIED), Err(ERROR_ACCESS_DENIED)].into();
        let mut s = supervisor(&fake);
        assert_eq!(
            s.start(),
            vec![LaunchEvent::NotStarted(StartFailure::Os(Some(
                ERROR_ACCESS_DENIED
            )))]
        );
        assert_eq!(super::tests::calls(&fake).len(), 2);
        assert!(!s.has_child());
    }

    #[cfg(windows)]
    #[test]
    fn elevation_required_is_a_failure_without_a_retry() {
        let fake = Fake {
            exists: true,
            ..Fake::default()
        };
        fake.script.lock().unwrap().results = [Err(ERROR_ELEVATION_REQUIRED)].into();
        let mut s = supervisor(&fake);
        assert_eq!(
            s.start(),
            vec![LaunchEvent::NotStarted(StartFailure::Elevation)]
        );
        assert_eq!(calls(&fake).len(), 1);
        assert!(!s.has_child());
    }

    #[test]
    fn a_missing_exe_starts_nothing() {
        let fake = Fake::default();
        let mut s = supervisor(&fake);
        assert_eq!(
            s.start(),
            vec![LaunchEvent::NotStarted(StartFailure::NotFound(Some(exe())))]
        );
        let mut s = Supervisor::new(fake.clone(), None, data());
        assert_eq!(
            s.start(),
            vec![LaunchEvent::NotStarted(StartFailure::NotFound(None))]
        );
        assert!(calls(&fake).is_empty());
    }

    #[test]
    fn the_exit_code_is_reported_once() {
        let fake = Fake {
            exists: true,
            ..Fake::default()
        };
        let mut s = supervisor(&fake);
        s.start();
        assert_eq!(s.poll(), None);
        fake.script.lock().unwrap().exit = Some(Some(0));
        assert_eq!(s.poll(), Some(LaunchEvent::Exited(Some(0))));
        assert_eq!(s.poll(), None);
    }

    #[test]
    fn the_thread_reports_the_start_and_the_exit() {
        let fake = Fake {
            exists: true,
            ..Fake::default()
        };
        let woken = Arc::new(Mutex::new(0));
        let w = Arc::clone(&woken);
        let launcher =
            Launcher::spawn(supervisor(&fake), Arc::new(move || *w.lock().unwrap() += 1)).unwrap();
        launcher.start();
        let seen = RefCell::new(Vec::new());
        let wait_for = |n: usize| {
            let start = Instant::now();
            while seen.borrow().len() < n {
                assert!(
                    start.elapsed() < Duration::from_secs(5),
                    "{:?}",
                    seen.borrow()
                );
                seen.borrow_mut().extend(launcher.drain());
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        wait_for(1);
        fake.script.lock().unwrap().exit = Some(Some(3));
        wait_for(2);
        assert_eq!(
            *seen.borrow(),
            vec![
                LaunchEvent::Started { breakaway: true },
                LaunchEvent::Exited(Some(3))
            ]
        );
        assert!(*woken.lock().unwrap() >= 2);
    }

    #[test]
    fn the_banner_says_starting_then_still_starting_and_never_while_connected() {
        let t0 = Instant::now();
        let mut state = LaunchState::Idle;
        state.apply(LaunchEvent::Started { breakaway: true }, t0);
        assert!(!state.can_start());
        let at = |s: u64| t0 + Duration::from_secs(s);
        let only = |l: Vec<(String, bool)>| l.into_iter().map(|(t, _)| t).collect::<Vec<_>>();
        assert_eq!(
            only(lines(&state, ConnState::DisconnectedOrStale, None, at(1))),
            [text::STARTING]
        );
        assert_eq!(
            only(lines(&state, ConnState::DisconnectedOrStale, None, at(15))),
            [text::STILL_STARTING]
        );
        assert!(lines(&state, ConnState::Connected, None, at(20)).is_empty());
        // A second press while it runs keeps the running state.
        state.apply(LaunchEvent::NotStarted(StartFailure::ChildAlive), at(2));
        assert!(matches!(state, LaunchState::Running { .. }));
        // A refused breakaway is always said.
        let mut inside = LaunchState::Idle;
        inside.apply(LaunchEvent::Started { breakaway: false }, t0);
        assert_eq!(
            only(lines(&inside, ConnState::Connected, None, at(1))),
            [text::START_NO_BREAKAWAY]
        );
    }

    #[test]
    fn an_exit_shows_its_code_and_meaning() {
        let now = Instant::now();
        let mut state = LaunchState::Running {
            since: now,
            breakaway: true,
        };
        state.apply(LaunchEvent::Exited(Some(1)), now);
        assert!(state.can_start());
        let l = lines(&state, ConnState::DisconnectedOrStale, None, now);
        assert!(l[0].0.contains("종료 코드 1"), "{l:?}");
        assert_eq!(l[1].0, text::START_HOW_TO_SEE_WHY);
        let l = lines(
            &LaunchState::Exited(Some(0xC000_0409)),
            ConnState::DisconnectedOrStale,
            None,
            now,
        );
        assert!(l[0].0.contains("내부 오류"), "{l:?}");
        for failure in [
            StartFailure::NotFound(Some(exe())),
            StartFailure::Elevation,
            StartFailure::Os(Some(2)),
            StartFailure::ChildAlive,
        ] {
            let l = lines(
                &LaunchState::NotStarted(failure),
                ConnState::DisconnectedOrStale,
                None,
                now,
            );
            assert_eq!(l.len(), 1);
            assert!(!l[0].0.contains("실패"), "{l:?}");
        }
    }

    #[test]
    fn a_start_result_clears_once_a_bridge_answers_unless_it_may_have_lost_changes() {
        let now = Instant::now();
        // A refused start: never said while connected, and forgotten once connected.
        let mut s = LaunchState::NotStarted(StartFailure::Elevation);
        assert!(lines(&s, ConnState::Connected, None, now).is_empty());
        assert!(s.dismissable());
        s.on_connected();
        assert_eq!(s, LaunchState::Idle);
        // Exits that ask nothing more go; 3, 5, 7, internal and unknown stay until dismissed.
        for code in [0, 1, 6] {
            let mut s = LaunchState::Exited(Some(code));
            s.on_connected();
            assert_eq!(s, LaunchState::Idle, "{code}");
        }
        for code in [
            Some(3),
            Some(5),
            Some(7),
            Some(101),
            Some(0xC000_0409),
            Some(42),
            None,
        ] {
            let mut s = LaunchState::Exited(code);
            s.on_connected();
            assert_eq!(s, LaunchState::Exited(code));
            assert!(!lines(&s, ConnState::Connected, None, now).is_empty());
            s.dismiss();
            assert_eq!(s, LaunchState::Idle);
        }
        // Nothing to dismiss while a start is on its way or the child runs.
        let mut running = LaunchState::Running {
            since: now,
            breakaway: true,
        };
        running.dismiss();
        running.on_connected();
        assert!(matches!(running, LaunchState::Running { .. }));
    }

    /// The real spawner: detached, null stdio, separate arguments, and the child's code read
    /// back. With `cmd.exe` from System32 as the child (tests only), so that no Bridge runs.
    #[cfg(windows)]
    #[test]
    fn the_real_spawner_starts_detached_and_reads_the_exit_code() {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from);
        let Some(cmd) = root.map(|r| r.join("System32").join("cmd.exe")) else {
            return;
        };
        let args = [OsString::from("/d"), "/c".into(), "exit 7".into()];
        let mut child = match RealSpawner.spawn(&cmd, &args, true) {
            Ok(child) => child,
            // A job that refuses a breakaway: the same as the retry does.
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
                RealSpawner.spawn(&cmd, &args, false).unwrap()
            }
            Err(e) => panic!("{e}"),
        };
        let start = Instant::now();
        let code = loop {
            if let Some(code) = ChildProcess::try_wait(&mut child).unwrap() {
                break code;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "never ended");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(code, Some(7));
        assert!(RealSpawner.is_file(&cmd));
        assert!(!RealSpawner.is_file(&cmd.with_file_name("no-such-agettalk.exe")));
    }

    /// Unix (macOS): 5 is EIO and 740 is nothing. Neither is a refused breakaway or elevation, so
    /// there is no second try and no warning about a job.
    #[cfg(unix)]
    #[test]
    fn unix_errors_are_plain_errors_without_a_retry() {
        for code in [ERROR_ACCESS_DENIED, ERROR_ELEVATION_REQUIRED] {
            let fake = Fake {
                exists: true,
                ..Fake::default()
            };
            fake.script.lock().unwrap().results = [Err(code), Ok(())].into();
            let mut s = supervisor(&fake);
            assert_eq!(
                s.start(),
                vec![LaunchEvent::NotStarted(StartFailure::Os(Some(code)))]
            );
            assert_eq!(calls(&fake).len(), 1);
            assert!(!s.has_child());
        }
    }

    #[cfg(unix)]
    fn wait_for_code(child: &mut std::process::Child) -> Option<u32> {
        let start = Instant::now();
        loop {
            if let Some(code) = ChildProcess::try_wait(child).unwrap() {
                return code;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "never ended");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The real spawner on Unix (run by the owner on the Mac): the exit code, a signal as
    /// `128 + signal`, and a process group of the child's own. With `/bin/sh` as the child (tests
    /// only), so that no Bridge runs.
    #[cfg(unix)]
    #[test]
    fn the_real_spawner_on_unix_reads_codes_and_signals_and_starts_a_group() {
        let sh = PathBuf::from("/bin/sh");
        let run = |script: &str| {
            let args = [OsString::from("-c"), script.into()];
            RealSpawner.spawn(&sh, &args, true).unwrap()
        };
        assert_eq!(wait_for_code(&mut run("exit 7")), Some(7));
        assert_eq!(wait_for_code(&mut run("kill -TERM $$")), Some(128 + 15));

        let mut sleeper = run("sleep 30");
        let pid = sleeper.id();
        let group = std::process::Command::new("ps")
            .args(["-o", "pgid=", "-p", &pid.to_string()])
            .output()
            .unwrap();
        let group = String::from_utf8_lossy(&group.stdout).trim().to_owned();
        let _ = sleeper.kill();
        assert_eq!(wait_for_code(&mut sleeper), Some(128 + 9));
        assert_eq!(group, pid.to_string(), "the child leads a group of its own");
        assert!(RealSpawner.is_file(&sh));
        assert!(!RealSpawner.is_file(Path::new("/bin/no-such-agettalk")));
    }

    #[test]
    fn a_verbatim_drive_path_reads_plainly() {
        assert_eq!(
            plain(Path::new(
                r"\\?\C:\Program Files\agettalk\agettalk-bridge.exe"
            )),
            PathBuf::from(r"C:\Program Files\agettalk\agettalk-bridge.exe")
        );
        let unc = Path::new(r"\\?\UNC\server\share\agettalk-bridge.exe");
        assert_eq!(plain(unc), unc.to_path_buf());
    }
}
