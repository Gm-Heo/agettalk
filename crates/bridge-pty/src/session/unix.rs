//! Linux and macOS parts of the session (docs/design/unix-bridge.md S11).
//!
//! Two things a Unix terminal does differently from ConPTY:
//!
//! - **The end of the output.** The reader sees the end of file only when no process has the
//!   terminal open any more. A process that the child left behind (a shell's background job, a
//!   daemon it started) keeps it open after the child is gone, so a plain blocking read would
//!   wait for that process and `Exited` would never come. [`Reader`] therefore waits for output
//!   with a time limit, and once the child has been reaped it stops after a short quiet spell (or
//!   a cap of time or bytes) even without an end of file. Output that such a process writes later
//!   is not delivered, as on Windows, where closing the pseudo console ends the output. Closing
//!   the reader then closes the last master handle, which hangs the terminal up.
//! - **Ending the child.** portable-pty's killer sends one `SIGHUP`, from any thread. A child
//!   that ignores `SIGHUP` would then keep running although the session was killed or dropped.
//!   [`wait`] sends `SIGHUP` first and `SIGKILL` to the child's process group after
//!   [`KILL_GRACE`]. It is also the only thread that reaps the child, so no signal can reach a
//!   process id that was reused by then.
//!
//! **Not covered:** processes that left the child's process group (jobs of an interactive shell,
//! anything that called `setsid`) are not ended when the child ends or is killed; they only lose
//! the terminal (it is hung up). Input is locked for good either way.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd};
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

/// After the child was reaped: the reader stops once nothing came for this long ...
const QUIET_AFTER_EXIT: Duration = Duration::from_millis(250);
/// ... or this long after it saw the child gone, even while output keeps coming ...
const LIMIT_AFTER_EXIT: Duration = Duration::from_secs(10);
/// ... or after this many bytes since then. A terminal buffers far less than this, so only a
/// process left behind that keeps writing reaches it.
const BYTES_AFTER_EXIT: usize = 1 << 20;

/// Waits for the child and sends the signals of [`super::PtySession::kill`] (module text).
pub(super) fn wait(
    child: &mut (dyn Child + Send + Sync),
    pid: Option<u32>,
    kill_requests: &Receiver<()>,
) -> io::Result<ExitStatus> {
    let mut force_at: Option<Instant> = None;
    let mut forced = false;
    loop {
        if let Some(status) = child.try_wait()? {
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
#[derive(Debug, Default)]
struct AfterExit {
    seen: Option<Instant>,
    last_output: Option<Instant>,
    bytes: usize,
}

impl AfterExit {
    fn output(&mut self, n: usize, now: Instant) {
        self.last_output = Some(now);
        if self.seen.is_some() {
            self.bytes = self.bytes.saturating_add(n);
        }
    }

    fn finished(&mut self, exited: bool, now: Instant) -> bool {
        if !exited {
            return false;
        }
        let seen = *self.seen.get_or_insert(now);
        let quiet_since = self.last_output.map_or(seen, |t| t.max(seen));
        now.duration_since(quiet_since) >= QUIET_AFTER_EXIT
            || now.duration_since(seen) >= LIMIT_AFTER_EXIT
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
            if self
                .after_exit
                .finished(self.exited.load(Ordering::SeqCst), Instant::now())
            {
                return Ok(0);
            }
            let ready = !self.timed
                || match bridge_os::child::wait_readable(self.file.as_fd(), READ_TICK) {
                    Ok(ready) => ready,
                    Err(_) => {
                        self.timed = false;
                        true
                    }
                };
            if ready {
                let n = (&self.file).read(buf)?;
                self.after_exit.output(n, Instant::now());
                return Ok(n);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_stops_while_the_child_runs() {
        let t0 = Instant::now();
        let mut a = AfterExit::default();
        a.output(BYTES_AFTER_EXIT * 2, t0);
        assert!(!a.finished(false, t0 + LIMIT_AFTER_EXIT * 2));
    }

    #[test]
    fn a_quiet_spell_after_the_exit_stops() {
        let t0 = Instant::now();
        let mut a = AfterExit::default();
        a.output(10, t0);
        assert!(!a.finished(true, t0 + Duration::from_millis(1)));
        // Output just after the exit was seen starts the quiet spell again.
        a.output(10, t0 + Duration::from_millis(200));
        assert!(!a.finished(true, t0 + Duration::from_millis(300)));
        assert!(a.finished(true, t0 + Duration::from_millis(451)));
    }

    #[test]
    fn steady_output_after_the_exit_stops_at_the_limit_of_time_or_bytes() {
        let t0 = Instant::now();
        let mut a = AfterExit::default();
        assert!(!a.finished(true, t0));
        let mut t = t0;
        while t < t0 + LIMIT_AFTER_EXIT {
            a.output(1, t);
            assert!(!a.finished(true, t));
            t += Duration::from_millis(100);
        }
        a.output(1, t);
        assert!(a.finished(true, t));

        let mut b = AfterExit::default();
        assert!(!b.finished(true, t0));
        b.output(BYTES_AFTER_EXIT - 1, t0);
        assert!(!b.finished(true, t0));
        b.output(1, t0);
        assert!(b.finished(true, t0));
    }
}
