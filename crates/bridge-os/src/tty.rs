//! Reading a secret (a passphrase) from the terminal without echo (design 2.1, "termios").
//!
//! A program that ends itself while a prompt waits on another thread (the daemon after Ctrl-C or
//! `SIGTERM`, design S7) calls [`restore_now`] first, which puts the terminal's settings back.
//! Limitation: if the process is killed without that (`SIGKILL`, or a program that does not call
//! it), the terminal stays without echo until `stty sane`/`reset`.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

use zeroize::{Zeroize, Zeroizing};

use crate::sys::{check, retry};

/// Secret bytes, wiped from memory on drop. `Debug` shows only the length.
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TtyError {
    /// No controlling terminal (a service, a pipe), or the handle is not a terminal.
    #[error("no terminal to read from")]
    NoTerminal,
    /// The line was longer than allowed. The rest of the line was read and discarded.
    #[error("input too long")]
    TooLong,
    /// End of input before a complete line.
    #[error("input ended before a complete line")]
    Ended,
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// Write `prompt` to the controlling terminal (`/dev/tty`, not stdin/stdout, which may be
/// redirected) and read one line without echo. At most `max_len` bytes, without the line end.
pub fn read_secret(prompt: &str, max_len: usize) -> Result<Secret, TtyError> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
        .open("/dev/tty")
        .map_err(|_| TtyError::NoTerminal)?;
    read_secret_from(&tty, prompt, max_len)
}

/// [`read_secret`] on a given terminal handle (opened for reading and writing).
pub fn read_secret_from(tty: &File, prompt: &str, max_len: usize) -> Result<Secret, TtyError> {
    let saved = get_attr(tty).map_err(|e| {
        if crate::sys::errno_is(&e, libc::ENOTTY) {
            TtyError::NoTerminal
        } else {
            TtyError::Io(e)
        }
    })?;
    let mut quiet = saved;
    // No echo of the characters, but echo the final newline so the next output starts on a new
    // line. Line editing (ICANON) on, whatever the terminal was left in, so the kernel hands over
    // whole lines and erase/kill work; Enter (CR) arrives as NL (ICRNL; INLCR and IGNCR off, which
    // would turn NL into CR or drop CR, so a line might never end). Signals (ISIG) stay as they
    // are.
    quiet.c_lflag &= !(libc::ECHO | libc::ECHOE | libc::ECHOK);
    quiet.c_lflag |= libc::ECHONL | libc::ICANON;
    quiet.c_iflag |= libc::ICRNL;
    quiet.c_iflag &= !(libc::INLCR | libc::IGNCR);
    // Settings first (no echo from now on), then drop anything typed before the prompt so it
    // cannot end up in the secret. Not `TCSAFLUSH`: on macOS a pty makes it wait until the
    // master side has read all output, which hangs when nobody reads it.
    set_attr(tty, libc::TCSANOW, &quiet)?;
    flush_input(tty)?;
    *active() = Some((tty.as_raw_fd(), saved));
    let restore = Restore { tty, saved };
    (&*restore.tty).write_all(prompt.as_bytes())?;
    (&*restore.tty).flush()?;
    let r = read_line(restore.tty, max_len);
    drop(restore);
    r
}

/// Discard whatever was typed on the terminal of standard input and not read yet
/// (`tcflush(TCIFLUSH)`), so that a line typed before a question cannot answer it (`recover`).
/// `false` if standard input is not a terminal or the call fails.
#[allow(unsafe_code)]
pub fn discard_typed_ahead() -> bool {
    // SAFETY: plain calls on a descriptor number; neither takes ownership of it.
    unsafe {
        libc::isatty(libc::STDIN_FILENO) == 1
            && libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH) == 0
    }
}

/// Puts the saved settings back, also when reading fails. Input typed after the line (or the
/// rest of a line that was too long) is dropped (`tcflush(TCIFLUSH)`, then `TCSANOW`) rather than
/// echoed by the restored settings or read by the next program as a command. Not `TCSAFLUSH`,
/// which also waits for the output to drain (macOS pty: forever, if nobody reads the master).
struct Restore<'a> {
    tty: &'a File,
    saved: libc::termios,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        let _ = flush_input(self.tty);
        let _ = set_attr(self.tty, libc::TCSANOW, &self.saved);
        *active() = None;
    }
}

/// The terminal and its saved settings while a prompt waits, for [`restore_now`].
fn active() -> std::sync::MutexGuard<'static, Option<(std::os::fd::RawFd, libc::termios)>> {
    static ACTIVE: std::sync::Mutex<Option<(std::os::fd::RawFd, libc::termios)>> =
        std::sync::Mutex::new(None);
    ACTIVE.lock().unwrap_or_else(|p| p.into_inner())
}

/// Puts the settings of a terminal whose prompt is waiting on another thread back now (echo on
/// again), for a program that is about to end itself. Does nothing if no prompt waits. The
/// prompt's descriptor stays open while it waits, so the saved descriptor is still that terminal.
///
/// First it discards what was typed and not read yet (`tcflush(TCIFLUSH)`, S7 review): a
/// half-typed passphrase must not be left in the input queue, where the shell would read it as a
/// command and echo it. Not `TCSAFLUSH`, which would also wait for the output to drain: a
/// terminal stopped with Ctrl-S could hold the end up.
#[allow(unsafe_code)]
pub fn restore_now() {
    if let Some((fd, saved)) = *active() {
        // SAFETY: `fd` is the open terminal of the waiting prompt; `saved` came from `tcgetattr`.
        unsafe {
            libc::tcflush(fd, libc::TCIFLUSH);
            libc::tcsetattr(fd, libc::TCSANOW, &saved);
        }
    }
}

fn read_line(mut tty: &File, max_len: usize) -> Result<Secret, TtyError> {
    // Room for the whole line up front: the buffer never reallocates, so no copy of the secret
    // is left behind in freed memory.
    let mut line = Zeroizing::new(Vec::with_capacity(max_len.saturating_add(1)));
    let mut too_long = false;
    let mut byte = [0u8; 1];
    loop {
        let n = retry(|| tty.read(&mut byte))?;
        if n == 0 {
            byte.zeroize();
            return Err(TtyError::Ended);
        }
        if byte[0] == b'\n' {
            break;
        }
        if line.len() < max_len.saturating_add(1) {
            line.push(byte[0]);
        } else {
            too_long = true;
        }
    }
    byte.zeroize();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if too_long || line.len() > max_len {
        return Err(TtyError::TooLong);
    }
    Ok(Secret(line))
}

#[allow(unsafe_code)]
fn get_attr(tty: &File) -> io::Result<libc::termios> {
    let mut t = MaybeUninit::<libc::termios>::uninit();
    // SAFETY: valid descriptor; `t` is writable memory of the size `tcgetattr` fills.
    check(unsafe { libc::tcgetattr(tty.as_raw_fd(), t.as_mut_ptr()) })?;
    // SAFETY: `tcgetattr` succeeded, so it filled the whole structure.
    Ok(unsafe { t.assume_init() })
}

#[allow(unsafe_code)]
/// Drop what was typed and not read yet, without waiting for output to drain.
fn flush_input(tty: &File) -> io::Result<()> {
    // SAFETY: valid descriptor.
    retry(|| check(unsafe { libc::tcflush(tty.as_raw_fd(), libc::TCIFLUSH) })).map(drop)
}

#[allow(unsafe_code)]
fn set_attr(tty: &File, when: libc::c_int, t: &libc::termios) -> io::Result<()> {
    // SAFETY: valid descriptor; `t` points to a complete `termios` from `tcgetattr`.
    retry(|| check(unsafe { libc::tcsetattr(tty.as_raw_fd(), when, t) })).map(drop)
}
