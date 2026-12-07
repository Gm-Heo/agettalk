//! Linux and macOS parts of the session (docs/design/unix-bridge.md S11).
//!
//! Two things a Unix terminal does differently from ConPTY:
//!
//! - **The end of the output.** The reader sees the end of file only when no process has the
//!   terminal open any more. A process that the child left behind (a shell's background job, a
//!   daemon it started) keeps it open after the child is gone, so a plain blocking read would
//!   wait for that process and `Exited` would never come. [`Reader`] therefore waits for output
//!   with a time limit, and once the child has been reaped it stops after it waited a short spell
//!   for output that did not come (or after a cap of its own waiting time, or of bytes) even
//!   without an end of file. Time it spends handing output to a slow consumer counts for neither,
//!   so the end of the output is not lost to back-pressure. Output that such a process writes later
//!   is not delivered, as on Windows, where closing the pseudo console ends the output. Closing
//!   the reader then closes the last master handle, which hangs the terminal up.
//! - **Ending the child.** portable-pty's killer sends one `SIGHUP`, from any thread. A child
//!   that ignores `SIGHUP` would then keep running although the session was killed or dropped.
//!   [`wait`] sends `SIGHUP` first and `SIGKILL` to the child's process group after
//!   [`KILL_GRACE`]. If the child obeys the `SIGHUP` and ends sooner, the group gets `SIGKILL`
//!   as soon as the child is seen gone and before it is reaped (`waitid` with `WNOWAIT`,
//!   [`bridge_os::child::has_ended`]), so that members ignoring `SIGHUP` do not outlive a kill.
//!   [`wait`] is also the only thread that reaps the child, so no signal can reach a process id
//!   that was reused by then. A child that ends without a kill request leaves its group alone.
//!
//! **Not covered:** processes that left the child's process group (jobs of an interactive shell,
//! anything that called `setsid`) are not ended when the child ends or is killed; they only lose
//! the terminal (it is hung up). Input is locked for good either way.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use portable_pty::{Child, ExitStatus, MasterPty};

use super::PtyError;

/// Time a killed child has to end after `SIGHUP` before its process group gets `SIGKILL`.
pub const KILL_GRACE: Duration = Duration::from_secs(3);

/// How often the waiter looks at the child (it cannot block in `waitpid`: it must also be able
/// to send the signals of a kill, and only this thread may do that).
const WAIT_TICK: Duration = Duration::from_millis(50);

/// How long the reader waits for output at a time before it looks at the child again.
const READ_TICK: Duration = Duration::from_millis(100);

/// After the child was reaped: the reader stops once it waited this long for output that did not
/// come ...
const QUIET_AFTER_EXIT: Duration = Duration::from_millis(250);
/// ... or once it spent this long waiting for output and reading it, even while output keeps
/// coming ...
const LIMIT_AFTER_EXIT: Duration = Duration::from_secs(10);
/// ... or after this many bytes since then. A terminal buffers far less than this, so only a
/// process left behind that keeps writing reaches it.
const BYTES_AFTER_EXIT: usize = 1 << 20;

/// The working directory for a child that is to start in the open directory `dir`, and the
/// descriptor that must stay open until the spawn is over (a duplicate of `dir`, numbered 3 or
/// higher so that the child's stdio setup cannot overwrite it).
///
/// Neither OS lets portable-pty run `fchdir` in the child, so the path that is handed over names
/// the descriptor and not a place in the tree:
///
/// - Linux: `/proc/self/fd/<n>`. std changes directory in the child before `exec`, so `self` is
///   the child and `<n>` is the descriptor it inherited. Without `/proc` the spawn fails.
/// - macOS: there is no such name. `path` is required and must be the same directory as `dir`
///   (device and inode), and the child changes to it by that path; a swap between this check and
///   the `chdir` is caught only by the caller's check of the child's cwd after the spawn
///   (docs/design/ai-cli-rooms.md 3.5 step 5).
pub(super) fn cwd_for_dir(
    dir: &OwnedFd,
    path: Option<&Path>,
) -> Result<(PathBuf, OwnedFd), PtyError> {
    let keep = dir
        .try_clone()
        .map_err(|e| PtyError::Cwd(format!("cannot duplicate the directory handle: {e}")))?;
    let file = File::from(keep);
    let meta = file
        .metadata()
        .map_err(|e| PtyError::Cwd(format!("cannot examine the directory handle: {e}")))?;
    if !meta.is_dir() {
        return Err(PtyError::Cwd("the handle is not a directory".into()));
    }
    let keep = OwnedFd::from(file);
    if cfg!(target_os = "linux") {
        // `path` is not used: the descriptor is the directory.
        let _ = path;
        return Ok((
            PathBuf::from(format!("/proc/self/fd/{}", keep.as_raw_fd())),
            keep,
        ));
    }
    let path = path.ok_or_else(|| PtyError::Cwd("a path is needed with the handle".into()))?;
    let by_path = std::fs::metadata(path).map_err(|e| PtyError::Cwd(e.to_string()))?;
    if by_path.dev() != meta.dev() || by_path.ino() != meta.ino() {
        return Err(PtyError::Cwd(
            "the path is not the directory that is open".into(),
        ));
    }
    Ok((path.to_path_buf(), keep))
}

/// Waits for the child and sends the signals of [`super::PtySession::kill`] (module text).
pub(super) fn wait(
    child: &mut (dyn Child + Send + Sync),
    pid: Option<u32>,
    kill_requests: &Receiver<()>,
) -> io::Result<ExitStatus> {
    let mut force_at: Option<Instant> = None;
    let mut forced = false;
    loop {
        // After a kill request, look before reaping: if the child is gone, its group may still
        // hold processes that ignored the `SIGHUP` it obeyed. While the child is not reaped its id
        // still names that group only. Without a request the child is just reaped, as before (an
        // ordinary exit leaves the group alone; module text). Not reaped in a turn where it was
        // seen running, or it could end between the look and the reap.
        let may_reap = match pid {
            Some(pid) if force_at.is_some() && !forced => {
                match bridge_os::child::has_ended(pid) {
                    Ok(true) => {
                        forced = true;
                        let _ = bridge_os::child::kill_group(pid);
                        true
                    }
                    Ok(false) => false,
                    // Cannot look: reap as before.
                    Err(_) => true,
                }
            }
            _ => true,
        };
        if may_reap && let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        // Not reaped yet: `pid` is still this child's (and its group's) id.
        match kill_requests.recv_timeout(WAIT_TICK) {
            Ok(()) => {
                if force_at.is_none() {
                    if let Some(pid) = pid {
                        let _ = bridge_os::child::hang_up(pid);
                    }
                    force_at = Some(Instant::now() + KILL_GRACE);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            // The session is gone (a drop sends its request first). Keep waiting.
            Err(RecvTimeoutError::Disconnected) => std::thread::sleep(WAIT_TICK),
        }
        if !forced && force_at.is_some_and(|at| Instant::now() >= at) {
            forced = true;
            if let Some(pid) = pid {
                let _ = bridge_os::child::kill_group(pid);
            }
        }
    }
}

/// When the reader stops after the child was reaped (module text). Pure, for the tests.
///
/// Only the reader's own time counts: the time it spent waiting for output and reading it. The
/// time it was held up elsewhere (handing a chunk to a slow consumer over the full channel) is
/// not quiet, since output may have been waiting in the terminal all along; counting it would
/// drop the end of the output.
#[derive(Debug, Default)]
struct AfterExit {
    /// The reader has seen the child gone.
    seen: bool,
    /// Since then: time spent waiting for output and reading it.
    spent: Duration,
    /// Since then, or since the last output if later: time spent waiting with nothing to read.
    quiet: Duration,
    /// Since then: bytes read.
    bytes: usize,
}

impl AfterExit {
    /// The reader waited (or read) for `took`; `ready` is false if the wait ran out with nothing
    /// to read.
    fn waited(&mut self, took: Duration, ready: bool) {
        if self.seen {
            self.spent = self.spent.saturating_add(took);
            if !ready {
                self.quiet = self.quiet.saturating_add(took);
            }
        }
    }

    fn output(&mut self, n: usize) {
        self.quiet = Duration::ZERO;
        if self.seen {
            self.bytes = self.bytes.saturating_add(n);
        }
    }

    fn finished(&mut self, exited: bool) -> bool {
        if !exited {
            return false;
        }
        self.seen = true;
        self.quiet >= QUIET_AFTER_EXIT
            || self.spent >= LIMIT_AFTER_EXIT
            || self.bytes >= BYTES_AFTER_EXIT
    }
}

/// The reading end: its own duplicate of the master descriptor (close-on-exec).
pub(super) struct Reader {
    file: File,
    exited: Arc<AtomicBool>,
    after_exit: AfterExit,
    /// False after the descriptor could not be waited on (macOS `select` and a descriptor at or
    /// above `FD_SETSIZE`): plain blocking reads from then on, as before S11.
    timed: bool,
}

impl Reader {
    pub(super) fn new(
        master: &(dyn MasterPty + Send),
        exited: Arc<AtomicBool>,
    ) -> Result<Self, PtyError> {
        let raw = master
            .as_raw_fd()
            .ok_or_else(|| PtyError::Open("the pty has no descriptor".into()))?;
        #[allow(unsafe_code)]
        // SAFETY: `raw` is the descriptor of `master`, which is borrowed for this whole function,
        // so it stays open while it is duplicated.
        let fd = unsafe { BorrowedFd::borrow_raw(raw) }.try_clone_to_owned()?;
        Ok(Self {
            file: File::from(fd),
            exited,
            after_exit: AfterExit::default(),
            timed: true,
        })
    }
}

impl Read for Reader {
    /// `Ok(0)` at the end of file and when the reader stops after the child (module text).
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.after_exit.finished(self.exited.load(Ordering::SeqCst)) {
                return Ok(0);
            }
            if self.timed {
                let start = Instant::now();
                let ready = match bridge_os::child::wait_readable(self.file.as_fd(), READ_TICK) {
                    Ok(ready) => ready,
                    Err(_) => {
                        self.timed = false;
                        true
                    }
                };
                self.after_exit.waited(start.elapsed(), ready);
                if !ready {
                    continue;
                }
            }
            // Without a time limit the read itself is the wait: it counts towards the cap.
            let start = Instant::now();
            let n = (&self.file).read(buf)?;
            self.after_exit.waited(start.elapsed(), true);
            self.after_exit.output(n);
            return Ok(n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn nothing_stops_while_the_child_runs() {
        let mut a = AfterExit::default();
        a.waited(LIMIT_AFTER_EXIT * 2, false);
        a.output(BYTES_AFTER_EXIT * 2);
        assert!(!a.finished(false));
        // Nor does anything from before the exit count after it.
        assert!(!a.finished(true));
    }

    #[test]
    fn a_quiet_spell_after_the_exit_stops() {
        let mut a = AfterExit::default();
        assert!(!a.finished(true));
        a.waited(MS * 100, false);
        a.waited(MS * 100, false);
        assert!(!a.finished(true));
        // Output starts the quiet spell again.
        a.waited(MS * 30, true);
        a.output(10);
        a.waited(MS * 100, false);
        a.waited(MS * 100, false);
        assert!(!a.finished(true));
        a.waited(MS * 50, false);
        assert!(a.finished(true));
    }

    /// Time the reader spends outside its waits (held up by a slow consumer) is neither quiet nor
    /// part of the cap: only waits count, so the output still in the terminal is read.
    #[test]
    fn time_held_up_by_a_slow_consumer_is_not_quiet() {
        let mut a = AfterExit::default();
        assert!(!a.finished(true));
        // 200 chunks: below the cap of bytes.
        for _ in 0..200 {
            // Output was there at once each time; seconds passed between the reads.
            a.waited(Duration::ZERO, true);
            a.output(4095);
            assert!(!a.finished(true));
        }
        assert_eq!(a.quiet, Duration::ZERO);
        assert_eq!(a.spent, Duration::ZERO);
    }

    #[test]
    fn steady_output_after_the_exit_stops_at_the_limit_of_time_or_bytes() {
        let mut a = AfterExit::default();
        assert!(!a.finished(true));
        let mut spent = Duration::ZERO;
        while spent + MS * 100 < LIMIT_AFTER_EXIT {
            a.waited(MS * 99, false);
            a.waited(MS, true);
            a.output(1);
            spent += MS * 100;
            assert!(!a.finished(true));
        }
        a.waited(MS * 100, true);
        a.output(1);
        assert!(a.finished(true));

        let mut b = AfterExit::default();
        assert!(!b.finished(true));
        b.output(BYTES_AFTER_EXIT - 1);
        assert!(!b.finished(true));
        b.output(1);
        assert!(b.finished(true));
    }
}
