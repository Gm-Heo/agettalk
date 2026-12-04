//! Signals that ask the process to stop (design W18): `SIGTERM` (the service manager, a shutdown of
//! the system, `kill`) and `SIGHUP` (the terminal went away). Each one is handed to an ordinary
//! thread through a self-pipe, so that it is seen even while every runtime thread is stuck.
//!
//! - The handler (registered through `signal-hook-registry`, which keeps `errno` intact and chains
//!   to handlers registered before) only writes the signal's number as one byte to a pipe whose
//!   writing end does not block. A full pipe drops the byte: one waiting byte is enough.
//! - **No signal is ever blocked.** A blocked mask is inherited by every child process (a CLI run
//!   in a terminal of the Bridge would then ignore `SIGTERM`), so this never uses `sigprocmask`
//!   or `pthread_sigmask`. A handler is reset to the default action in a child at `exec`.
//! - Both ends of the pipe are close-on-exec. They stay open for the life of the process.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{FromRawFd, RawFd};
use std::sync::atomic::{AtomicI32, Ordering};

use crate::sys::{check, retry};

/// `SIGTERM`.
pub const TERMINATE: i32 = libc::SIGTERM;
/// `SIGHUP`.
pub const HANG_UP: i32 = libc::SIGHUP;
/// `SIGINT` (Ctrl-C). The daemon reads it through Tokio; `agettalk-admin unlock-keys` watches it
/// here to put the terminal back before it ends.
pub const INTERRUPT: i32 = libc::SIGINT;

/// The writing end of the pipe, for the handler. -1 until [`watch`] made it.
static WRITE_END: AtomicI32 = AtomicI32::new(-1);

/// The reading end: [`SignalPipe::wait`] returns the next signal that arrived.
#[derive(Debug)]
pub struct SignalPipe {
    read: File,
}

impl SignalPipe {
    /// Blocks until a watched signal arrives, and returns its number. Signals that arrived before
    /// are returned first, in order (at most one pipe's worth).
    pub fn wait(&self) -> io::Result<i32> {
        let mut byte = [0u8; 1];
        match retry(|| (&self.read).read(&mut byte))? {
            1 => Ok(i32::from(byte[0])),
            // Only the handler writes, and the writing end is never closed: no end of file.
            _ => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }
}

/// Takes `signals` over for the rest of the process (see the module text). Call it once, before
/// any other thread that could start a child process exists. Fails if it was called before, for a
/// signal that cannot be caught, or for a number above 255.
pub fn watch(signals: &[i32]) -> io::Result<SignalPipe> {
    if signals.iter().any(|s| !(1..=255).contains(s)) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let (read, write) = pipe()?;
    if WRITE_END
        .compare_exchange(-1, write, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        close(write);
        return Err(io::Error::other("the signals are watched already"));
    }
    for &signal in signals {
        register(signal)?;
    }
    Ok(SignalPipe { read })
}

#[allow(unsafe_code)]
fn register(signal: i32) -> io::Result<()> {
    let byte = signal as u8;
    let action = move || {
        let fd = WRITE_END.load(Ordering::Relaxed);
        if fd >= 0 {
            // SAFETY: `write` is async-signal-safe; `byte` is one readable byte. A full pipe
            // (`EAGAIN`) or any other failure is ignored: nothing else may be done here.
            unsafe { libc::write(fd, (&raw const byte).cast(), 1) };
        }
    };
    // SAFETY: the action only loads an atomic and calls `write`, both async-signal-safe; it
    // allocates nothing, takes no lock and does not panic.
    unsafe { signal_hook_registry::register(signal, action) }.map(drop)
}

/// A new pipe: both ends close-on-exec, the writing end non-blocking.
#[allow(unsafe_code)]
fn pipe() -> io::Result<(File, RawFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: `fds` is writable for two descriptors.
    check(unsafe { libc::pipe(fds.as_mut_ptr()) })?;
    // SAFETY: `pipe` succeeded: `fds[0]` is a new descriptor that only this owns.
    let read = unsafe { File::from_raw_fd(fds[0]) };
    let write = fds[1];
    let set = || -> io::Result<()> {
        for fd in fds {
            // SAFETY: plain calls on descriptors made above.
            check(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) })?;
        }
        // SAFETY: as above.
        let flags = check(unsafe { libc::fcntl(write, libc::F_GETFL) })?;
        // SAFETY: as above.
        check(unsafe { libc::fcntl(write, libc::F_SETFL, flags | libc::O_NONBLOCK) })?;
        Ok(())
    };
    if let Err(e) = set() {
        close(write);
        return Err(e);
    }
    Ok((read, write))
}

#[allow(unsafe_code)]
fn close(fd: RawFd) {
    // SAFETY: `fd` was made here and is not used again.
    unsafe { libc::close(fd) };
}
