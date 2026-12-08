//! Reading a secret line from the Windows console without echo (the backup passphrase of
//! `agettalk-admin backup`). The Linux and macOS terminal version is `bridge_os::tty`.
//!
//! The one place with `unsafe` for it: four calls on the process's own console input handle.
//! The echo is switched off for one line and switched back on, also when reading ends early.

#![cfg(windows)]
#![allow(unsafe_code)]

use std::io::{BufRead, Write};

use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
};
use zeroize::{Zeroize, Zeroizing};

/// The longest line read (a passphrase is at most 1024 bytes; the rest is dropped).
const MAX_LINE: usize = 4096;

/// Puts the console mode back when dropped.
struct Restore {
    handle: windows_sys::Win32::Foundation::HANDLE,
    mode: CONSOLE_MODE,
}

impl Drop for Restore {
    fn drop(&mut self) {
        // SAFETY: the handle is the process's standard input, valid for the process's life.
        unsafe {
            SetConsoleMode(self.handle, self.mode);
        }
    }
}

/// Writes `prompt`, reads one line without echo and returns it without its line end. `None`:
/// standard input is not a console, the mode can't be changed, the input ended or the line is
/// too long. The text lives in a buffer that is wiped on drop (the standard library's own read
/// buffer is not wiped: a limit of this version).
pub fn read_hidden_line(prompt: &str) -> Option<Zeroizing<String>> {
    // SAFETY: GetStdHandle takes a constant and returns the process's own handle.
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null() || handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return None;
    }
    let mut mode: CONSOLE_MODE = 0;
    // SAFETY: `mode` is a valid out pointer for the call.
    if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
        return None;
    }
    // SAFETY: as above; the handle was just read as a console input handle.
    if unsafe { SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) } == 0 {
        return None;
    }
    let _restore = Restore { handle, mode };
    {
        let mut out = std::io::stdout().lock();
        let _ = write!(out, "{prompt} ");
        let _ = out.flush();
    }
    let read = read_line_bounded(&mut std::io::stdin().lock(), MAX_LINE);
    // The Enter key was not echoed: end the line on screen.
    println!();
    match read {
        Ok(Line::Text(text)) => Some(text),
        Ok(Line::TooLong | Line::End) | Err(_) => None,
    }
}

/// What [`read_line_bounded`] read.
enum Line {
    /// The line, without its line end, in a buffer that is wiped on drop.
    Text(Zeroizing<String>),
    /// Longer than allowed (or not UTF-8): nothing of it was kept past the limit, and what was
    /// kept is wiped.
    TooLong,
    /// The input ended before anything was read.
    End,
}

/// Read one line from `r`, keeping at most `max` bytes of it (plus its line end) in a buffer
/// reserved up front and wiped on drop, so it never moves to a new, unwiped allocation. A longer
/// line is not kept: the rest of it is read and dropped as it comes (review B8), so the next
/// read starts after it.
fn read_line_bounded(r: &mut impl BufRead, max: usize) -> std::io::Result<Line> {
    let cap = max + 2;
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    let (mut any, mut too_long) = (false, false);
    loop {
        let chunk = r.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        any = true;
        let (len, done) = match chunk.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if !too_long {
            if buf.len() + len > cap {
                too_long = true;
                buf.zeroize();
                buf.clear();
            } else {
                buf.extend_from_slice(&chunk[..len]);
            }
        }
        r.consume(len);
        if done {
            break;
        }
    }
    if !any {
        return Ok(Line::End);
    }
    if too_long {
        return Ok(Line::TooLong);
    }
    while buf.last().is_some_and(|b| matches!(b, b'\n' | b'\r')) {
        buf.pop();
    }
    if buf.len() > max {
        return Ok(Line::TooLong);
    }
    // Moved, not copied: the String takes over the wiped-on-drop allocation.
    match String::from_utf8(std::mem::take(&mut *buf)) {
        Ok(text) => Ok(Line::Text(Zeroizing::new(text))),
        Err(e) => {
            drop(Zeroizing::new(e.into_bytes()));
            Ok(Line::TooLong)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(input: &[u8], max: usize) -> Line {
        read_line_bounded(&mut std::io::BufReader::with_capacity(4, input), max).unwrap()
    }

    fn text(l: Line) -> String {
        match l {
            Line::Text(t) => t.to_string(),
            Line::TooLong => "<too long>".into(),
            Line::End => "<end>".into(),
        }
    }

    /// Review B8: the read stops keeping text at the limit, and drops the rest of the line.
    #[test]
    fn a_line_is_read_up_to_its_limit_only() {
        assert_eq!(text(read(b"secret\r\nnext\n", 8)), "secret");
        assert_eq!(text(read(b"12345678\n", 8)), "12345678");
        assert_eq!(text(read(b"last line", 16)), "last line");
        assert_eq!(text(read(b"", 8)), "<end>");
        assert_eq!(text(read(b"\n", 8)), "");
        assert_eq!(text(read(b"123456789\n", 8)), "<too long>");
        assert_eq!(text(read(&[b'x'; 10_000], 8)), "<too long>");
        assert_eq!(text(read(b"\xff\xfe\n", 8)), "<too long>");
        // The rest of a long line is read and dropped: the next read starts after it.
        let mut r = std::io::BufReader::with_capacity(4, &b"0123456789abcdef\nok\n"[..]);
        assert!(matches!(
            read_line_bounded(&mut r, 8).unwrap(),
            Line::TooLong
        ));
        assert_eq!(text(read_line_bounded(&mut r, 8).unwrap()), "ok");
    }
}
