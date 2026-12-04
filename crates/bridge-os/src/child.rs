//! The terminal sessions of rooms (bridge-pty, design S11): waiting for output with a time limit,
//! and ending a child process and its process group.
//!
//! - [`wait_readable`]: `poll` on Linux. **macOS `poll` does not work on terminal devices** (its
//!   manual: "does not support devices"), so there it is `select`, which only takes descriptors
//!   below `FD_SETSIZE` (1024): a higher one is refused and the caller falls back to a read
//!   without a time limit.
//! - [`has_ended`] tells whether a child ended without reaping it, so that its group can still be
//!   ended safely after it.
//! - [`hang_up`] and [`kill_group`] take the process id of a child **that the caller has not
//!   reaped yet**. Only then the id (and the process group id of a session leader, which equals
//!   its process id) cannot belong to another process. The caller must make sure of that, for
//!   example by sending from the one thread that also waits for the child.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::time::Duration;

use crate::sys::check;

/// Waits until `fd` has something to read (or reports end of file, an error or a hang-up), for at
/// most `timeout`. `Ok(false)` after the time ran out or when a signal interrupted the wait.
pub fn wait_readable(fd: BorrowedFd<'_>, timeout: Duration) -> io::Result<bool> {
    if cfg!(target_os = "macos") {
        wait_select(fd, timeout)
    } else {
        wait_poll(fd, timeout)
    }
}

#[allow(unsafe_code)]
fn wait_poll(fd: BorrowedFd<'_>, timeout: Duration) -> io::Result<bool> {
    let mut entry = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = libc::c_int::try_from(timeout.as_millis()).unwrap_or(libc::c_int::MAX);
    // SAFETY: `entry` is one valid, writable `pollfd`, and the count passed is 1.
    match check(unsafe { libc::poll(&mut entry, 1, ms) }) {
        Ok(n) => Ok(n > 0),
        Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(false),
        Err(e) => Err(e),
    }
}

/// `select` for one descriptor. Used on macOS; compiled and tested on Linux too.
#[allow(unsafe_code)]
fn wait_select(fd: BorrowedFd<'_>, timeout: Duration) -> io::Result<bool> {
    let raw = fd.as_raw_fd();
    // `FD_SET` with a descriptor at or above `FD_SETSIZE` would write outside the set.
    if !usize::try_from(raw).is_ok_and(|n| n < libc::FD_SETSIZE) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut set = std::mem::MaybeUninit::<libc::fd_set>::zeroed();
    // SAFETY: `set` is a writable `fd_set` (zeroed, then cleared by `FD_ZERO`), and `raw` was
    // checked to be below `FD_SETSIZE` above.
    let mut set = unsafe {
        libc::FD_ZERO(set.as_mut_ptr());
        libc::FD_SET(raw, set.as_mut_ptr());
        set.assume_init()
    };
    let mut limit = libc::timeval {
        tv_sec: libc::time_t::try_from(timeout.as_secs()).unwrap_or(libc::time_t::MAX),
        tv_usec: timeout.subsec_micros() as _,
    };
    // SAFETY: `set` and `limit` are valid and writable for the call; the other sets are null,
    // which `select` allows; `raw + 1` is the number of descriptors to look at.
    let rc = unsafe {
        libc::select(
            raw + 1,
            &mut set,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut limit,
        )
    };
    match check(rc) {
        Ok(n) => Ok(n > 0),
        Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(false),
        Err(e) => Err(e),
    }
}

/// The process id as a `pid_t`, refusing 0 and 1: `kill` with 0 or -1 (and so `-1` as a group)
/// would reach every process of the group or of the account, and 1 is `init`.
fn leader(pid: u32) -> io::Result<libc::pid_t> {
    match libc::pid_t::try_from(pid) {
        Ok(p) if p > 1 => Ok(p),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

/// Sends `SIGHUP` to the process `pid` only (what a terminal does when it goes away), so that it
/// can end in an orderly way. It must not be reaped yet (module text).
#[allow(unsafe_code)]
pub fn hang_up(pid: u32) -> io::Result<()> {
    let p = leader(pid)?;
    // SAFETY: `kill` takes plain integers; `p` is above 1, so exactly one process is meant.
    check(unsafe { libc::kill(p, libc::SIGHUP) }).map(drop)
}

/// Whether the child `pid` has ended, **without reaping it** (`waitid` with `WNOWAIT`; on Linux
/// and macOS alike). While it stays unreaped its id, and so the id of its process group, cannot be
/// reused: the caller can still end the rest of the group with [`kill_group`], then reap it.
/// `pid` must be a child of this process that nobody else reaps (module text).
#[allow(unsafe_code)]
pub fn has_ended(pid: u32) -> io::Result<bool> {
    let p = leader(pid)?;
    let id = libc::id_t::try_from(p).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    loop {
        // Zeroed: with `WNOHANG` and no ended child, `si_pid` stays 0 (POSIX leaves the rest
        // unspecified, and older macOS does not clear it).
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: `info` is a writable `siginfo_t` for the call; the other arguments are plain
        // integers.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                id,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        match check(rc) {
            // SAFETY: zeroed above, and `waitid` only writes a valid `siginfo_t` into it.
            Ok(_) => return Ok(unsafe { info.assume_init().si_pid() } != 0),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Sends `SIGKILL` to the process group whose id is `pid`: the child, which leads its own session
/// and group, and every process of that group (children of a script that ignore `SIGHUP`, for
/// example). Processes that moved to another group (the jobs of an interactive shell, anything
/// that called `setsid`) are not reached. The child must not be reaped yet (module text).
#[allow(unsafe_code)]
pub fn kill_group(pid: u32) -> io::Result<()> {
    let p = leader(pid)?;
    // SAFETY: `kill` takes plain integers; `-p` is below -1, so it names the one group `p`.
    check(unsafe { libc::kill(-p, libc::SIGKILL) }).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    #[test]
    fn pids_that_would_reach_more_than_one_process_are_refused() {
        for pid in [0, 1, u32::MAX, 1 << 31] {
            assert_eq!(
                hang_up(pid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{pid}"
            );
            assert_eq!(
                kill_group(pid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{pid}"
            );
            assert_eq!(
                has_ended(pid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{pid}"
            );
        }
    }

    /// `has_ended` sees a running child as running and an ended one as ended, and leaves it to
    /// be reaped (its status is still there for `wait`).
    #[test]
    fn has_ended_does_not_reap() {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "read _; exit 3"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(!has_ended(pid).unwrap());
        drop(child.stdin.take());
        let end = Instant::now() + Duration::from_secs(10);
        while !has_ended(pid).unwrap() {
            assert!(Instant::now() < end, "the child did not end");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(has_ended(pid).unwrap());
        assert_eq!(child.wait().unwrap().code(), Some(3));
    }

    /// Both ways of waiting (the macOS one runs here on Linux too) time out, see data, and see
    /// the other end going away.
    #[test]
    fn waiting_times_out_sees_data_and_sees_the_end() {
        for wait in [wait_poll, wait_select] {
            let (a, mut b) = UnixStream::pair().unwrap();
            let t0 = Instant::now();
            assert!(!wait(a.as_fd(), Duration::from_millis(150)).unwrap());
            assert!(t0.elapsed() >= Duration::from_millis(100));
            b.write_all(b"x").unwrap();
            assert!(wait(a.as_fd(), Duration::from_secs(5)).unwrap());
            let (c, d) = UnixStream::pair().unwrap();
            drop(d);
            assert!(wait(c.as_fd(), Duration::from_secs(5)).unwrap());
        }
    }
}
