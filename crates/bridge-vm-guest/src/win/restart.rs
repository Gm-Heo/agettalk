//! The restart after a self-update. The program cannot start its own logon task while it is that
//! task's running instance, so it starts the new exe as a "restarter" (`--restart-after <pid>`)
//! and ends once the restarter reports it is running (else it puts its own version back); the
//! restarter waits for it to end, runs the logon task (which starts the new version
//! with the task's rights), and serves itself if the task's instance does not take the socket.
#![allow(unsafe_code)]

use std::os::windows::io::{FromRawHandle as _, OwnedHandle};
use std::os::windows::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NO_WINDOW, OpenProcess, PROCESS_SYNCHRONIZE,
    WaitForSingleObject,
};

use super::process::system_dir;

/// Waits up to `wait` for the process `pid` to end (at once if it already has).
pub fn wait_for_exit(pid: u32, wait: Duration) {
    // SAFETY: plain arguments.
    let Ok(h) = (unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }) else {
        return;
    };
    // SAFETY: a handle just opened, owned here.
    let h = unsafe { OwnedHandle::from_raw_handle(h.0) };
    let ms = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX);
    // SAFETY: an open process handle.
    unsafe {
        WaitForSingleObject(
            HANDLE(std::os::windows::io::AsRawHandle::as_raw_handle(&h)),
            ms,
        )
    };
}

/// Runs the logon task `name` now (`schtasks /Run`); whether it was started.
pub fn run_task(name: &str) -> bool {
    let Ok(system) = system_dir() else {
        return false;
    };
    Command::new(format!(r"{system}\schtasks.exe"))
        .args(["/Run", "/TN", name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW.0)
        .status()
        .is_ok_and(|s| s.success())
}

/// The line the restarter writes to its standard output once it has started.
pub const READY_LINE: &str = "agettalk-vm-guest restarter ready";

/// The restarter's side: tells the program that started it that it is running.
pub fn signal_ready() {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{READY_LINE}");
    let _ = out.flush();
}

/// Starts `exe --restart-after <this pid>`, out of the task's job if the job allows it, and
/// waits up to `wait` for it to write [`READY_LINE`]. A restarter that ends first or does not
/// write it in time is ended and the start fails (the caller then goes back to its own version).
pub fn spawn_restarter(exe: &Path, wait: Duration) -> std::io::Result<()> {
    let start = |flags: u32| {
        Command::new(exe)
            .arg("--restart-after")
            .arg(std::process::id().to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(flags)
            .spawn()
    };
    let mut child = start(CREATE_NO_WINDOW.0 | CREATE_BREAKAWAY_FROM_JOB.0)
        .or_else(|_| start(CREATE_NO_WINDOW.0))?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(std::io::Error::other("the restarter has no output pipe"));
    };
    wait_ready(&mut child, stdout, wait)
}

/// Waits for [`READY_LINE`] on `stdout` (see [`spawn_restarter`]); on anything else `child` is
/// ended.
pub fn wait_ready(
    child: &mut std::process::Child,
    stdout: impl std::io::Read + Send + 'static,
    wait: Duration,
) -> std::io::Result<()> {
    use std::io::{BufRead as _, Read as _};
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let r = std::io::BufReader::new(stdout)
            .take(256)
            .read_line(&mut line)
            .map(|_| line);
        let _ = tx.send(r);
    });
    let fail = |child: &mut std::process::Child, why: &str| {
        let _ = child.kill();
        let _ = child.wait();
        Err(std::io::Error::other(why.to_owned()))
    };
    match rx.recv_timeout(wait) {
        Ok(Ok(line)) if line.trim_end() == READY_LINE => Ok(()),
        Ok(_) => fail(child, "the restarter ended before it was ready"),
        Err(_) => fail(child, "the restarter was not ready in time"),
    }
}
