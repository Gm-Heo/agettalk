//! Echo-less secret input, on a real pseudo-terminal.
#![cfg(any(target_os = "linux", target_os = "macos"))]
#![allow(unsafe_code)]

use std::ffi::CStr;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

use bridge_os::tty::{TtyError, read_secret_from};

/// (master, slave) of a new pseudo-terminal. The slave is not our controlling terminal.
fn open_pty() -> (File, File) {
    // SAFETY: plain calls; the master descriptor is checked before use and owned by the File.
    unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(m >= 0, "posix_openpt: {}", std::io::Error::last_os_error());
        let master = File::from_raw_fd(m);
        assert_eq!(libc::grantpt(m), 0);
        assert_eq!(libc::unlockpt(m), 0);
        let name = libc::ptsname(m);
        assert!(!name.is_null());
        let name = CStr::from_ptr(name).to_str().unwrap().to_owned();
        let slave = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(name)
            .unwrap();
        (master, slave)
    }
}

fn lflag(f: &File) -> libc::tcflag_t {
    let mut t = MaybeUninit::<libc::termios>::uninit();
    // SAFETY: valid descriptor and a writable termios.
    unsafe {
        assert_eq!(libc::tcgetattr(f.as_raw_fd(), t.as_mut_ptr()), 0);
        t.assume_init().c_lflag
    }
}

/// Read from the master until `want` has been seen (or panic after a while).
fn read_until(master: &mut File, want: &str) -> String {
    let start = Instant::now();
    let mut seen = Vec::new();
    let mut buf = [0u8; 256];
    while !String::from_utf8_lossy(&seen).contains(want) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timeout, saw {seen:?}"
        );
        let left = Duration::from_secs(10).saturating_sub(start.elapsed());
        let mut p = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd. A blocking read would ignore the time limit.
        let ready = unsafe { libc::poll(&mut p, 1, left.as_millis().min(1000) as libc::c_int) };
        if ready <= 0 {
            continue;
        }
        let n = master.read(&mut buf).unwrap();
        seen.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&seen).into_owned()
}

/// Everything the master can read right now.
fn drain(master: &File) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        let mut p = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&mut p, 1, 300) } <= 0 {
            break;
        }
        match (&*master).read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn secret_is_read_without_echo_and_echo_comes_back() {
    let (mut master, slave) = open_pty();
    assert_ne!(lflag(&slave) & libc::ECHO, 0, "a new terminal echoes");
    let reader = std::thread::spawn(move || {
        let r = read_secret_from(&slave, "Passphrase: ", 64);
        (r, slave)
    });
    read_until(&mut master, "Passphrase: ");
    master.write_all(b"correct horse battery\n").unwrap();
    let (r, slave) = reader.join().unwrap();
    let secret = r.unwrap();
    assert_eq!(secret.as_bytes(), b"correct horse battery");
    assert_eq!(format!("{secret:?}"), "Secret(21 bytes)");
    // nothing of the secret came back on the terminal, only the line end
    let echoed = drain(&master);
    assert!(!echoed.contains("correct"), "echoed: {echoed:?}");
    assert!(echoed.contains('\n'), "the newline is echoed: {echoed:?}");
    // echo is on again
    assert_ne!(lflag(&slave) & libc::ECHO, 0);
}

#[test]
fn too_long_input_is_refused_and_discarded() {
    let (mut master, slave) = open_pty();
    let reader = std::thread::spawn(move || {
        let first = read_secret_from(&slave, "A: ", 8);
        let second = read_secret_from(&slave, "B: ", 8);
        (first, second, slave)
    });
    read_until(&mut master, "A: ");
    master.write_all(b"0123456789abcdef\n").unwrap();
    read_until(&mut master, "B: ");
    master.write_all(b"12345678\n").unwrap();
    let (first, second, slave) = reader.join().unwrap();
    assert!(matches!(first, Err(TtyError::TooLong)), "{first:?}");
    assert_eq!(second.unwrap().as_bytes(), b"12345678");
    assert_ne!(lflag(&slave) & libc::ECHO, 0);
}

/// A terminal left in raw-like mode (no line editing, CR not mapped): the prompt still reads a
/// whole line ended by Enter (CR), and the settings are put back afterwards.
#[test]
fn raw_terminal_still_reads_a_line() {
    let (mut master, slave) = open_pty();
    // SAFETY: valid descriptor and a termios filled by `tcgetattr`.
    unsafe {
        let mut t = MaybeUninit::<libc::termios>::uninit();
        assert_eq!(libc::tcgetattr(slave.as_raw_fd(), t.as_mut_ptr()), 0);
        let mut t = t.assume_init();
        t.c_lflag &= !libc::ICANON;
        t.c_iflag &= !libc::ICRNL;
        t.c_iflag |= libc::IGNCR;
        assert_eq!(libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &t), 0);
    }
    let reader = std::thread::spawn(move || {
        let r = read_secret_from(&slave, "P: ", 64);
        (r, slave)
    });
    read_until(&mut master, "P: ");
    master.write_all(b"pass word\x7fd\r").unwrap();
    let (r, slave) = reader.join().unwrap();
    // line editing is on: DEL (the erase character) removed the 'd' that was then typed again
    assert_eq!(r.unwrap().as_bytes(), b"pass word");
    assert_eq!(lflag(&slave) & libc::ICANON, 0, "settings restored");
}

#[test]
fn not_a_terminal() {
    let p = std::env::temp_dir().join(format!("bridge-os-tty-{}", std::process::id()));
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&p)
        .unwrap();
    let r = read_secret_from(&f, "x", 8);
    std::fs::remove_file(&p).unwrap();
    assert!(matches!(r, Err(TtyError::NoTerminal)), "{r:?}");
}
