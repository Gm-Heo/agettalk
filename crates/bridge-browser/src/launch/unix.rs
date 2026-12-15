//! Linux and macOS start of the browser: the CDP pipe as file descriptors 3 (browser reads) and
//! 4 (browser writes), which is what `--remote-debugging-pipe` uses there; a process group of its
//! own so the whole tree can be killed; on Linux `PR_SET_PDEATHSIG`.
//!
//! **Not compiled or run on this project's Windows machine** (no Unix target installed): written
//! against `std` and `libc` only and to be checked on a Mac or Linux host before the gate opens.
//!
//! The only `unsafe` of this crate on Unix is here: `fcntl`, `dup2` and `kill`, each with a
//! `SAFETY` comment. All descriptors are close-on-exec except 3 and 4 in the child.
#![allow(unsafe_code)]

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

use super::{LaunchError, Spawned};

pub(crate) struct BrowserProcess {
    child: Mutex<Child>,
    pid: u32,
}

impl BrowserProcess {
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn has_exited(&self) -> bool {
        self.child
            .lock()
            .map_or(true, |mut c| !matches!(c.try_wait(), Ok(None)))
    }

    /// `SIGKILL` to the browser's process group (the browser and every helper it started).
    pub(crate) fn kill(&self) {
        let Ok(pgid) = libc::pid_t::try_from(self.pid) else {
            return;
        };
        // SAFETY: plain system call; a negative pid names the process group the child leads
        // (`process_group(0)` below). The group cannot be reused while the child is unreaped.
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
    }
}

impl Drop for BrowserProcess {
    fn drop(&mut self) {
        self.kill();
        if let Ok(mut c) = self.child.lock() {
            let _ = c.wait();
        }
    }
}

/// A close-on-exec duplicate at descriptor 10 or above, so that `dup2` onto 3 and 4 in the
/// child can never overwrite the other source descriptor.
fn dup_high(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `fd` is open for the call; `F_DUPFD_CLOEXEC` returns a new descriptor or -1.
    let new = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) };
    if new < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `new` is a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(new) })
}

pub(crate) fn spawn(
    exe: &Path,
    args: &[OsString],
    cwd: &Path,
    verify: impl FnOnce(u32) -> Result<(), LaunchError>,
) -> Result<Spawned, LaunchError> {
    let (child_in, to_browser) = io::pipe()?;
    let (from_browser, child_out) = io::pipe()?;
    let child_in = dup_high(child_in.as_raw_fd())?;
    let child_out = dup_high(child_out.as_raw_fd())?;
    let (rfd, wfd) = (child_in.as_raw_fd(), child_out.as_raw_fd());
    #[cfg(target_os = "linux")]
    let parent = libc::pid_t::try_from(std::process::id()).map_err(|_| LaunchError::BadArgument)?;

    let mut cmd = Command::new(exe);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    // SAFETY: the closure runs in the child between fork and exec. It calls only
    // async-signal-safe functions (`dup2`, and `prctl`/`getppid` on Linux) and allocates nothing.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(rfd, 3) < 0 || libc::dup2(wfd, 4) < 0 {
                return Err(io::Error::last_os_error());
            }
            #[cfg(target_os = "linux")]
            bridge_os::parent_death::kill_on_parent_death(parent)?;
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    drop(child_in);
    drop(child_out);
    let pid = child.id();
    let process = BrowserProcess {
        child: Mutex::new(child),
        pid,
    };
    // On failure `process` is dropped, which kills and reaps the child.
    verify(pid)?;
    Ok(Spawned {
        process,
        from_browser: File::from(OwnedFd::from(from_browser)),
        to_browser: File::from(OwnedFd::from(to_browser)),
    })
}
