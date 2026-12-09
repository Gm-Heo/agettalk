//! `tty::restore_now` while a prompt waits on another thread (S7 review): echo comes back and a
//! half-typed secret is discarded, not left in the input queue. A test binary of its own:
//! `restore_now` acts on whichever prompt of the process waits, so no other prompt may run.

#![cfg(any(target_os = "linux", target_os = "macos"))]
#![allow(unsafe_code)]

use std::ffi::CStr;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

use bridge_os::tty::{read_secret_from, restore_now};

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

fn read_until(master: &mut File, want: &str) {
    let start = Instant::now();
    let mut seen = Vec::new();
    let mut buf = [0u8; 256];
    while !String::from_utf8_lossy(&seen).contains(want) {
        assert!(start.elapsed() < Duration::from_secs(10), "saw {seen:?}");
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
}

#[test]
fn restore_now_brings_echo_back_and_drops_the_half_typed_secret() {
    let (mut master, slave) = open_pty();
    let watch = slave.try_clone().unwrap();
    let reader = std::thread::spawn(move || {
        let r = read_secret_from(&slave, "Passphrase: ", 64);
        (r, slave)
    });
    read_until(&mut master, "Passphrase: ");
    master.write_all(b"half typed secr").unwrap();
    // In line mode the kernel counts no incomplete line as readable (`FIONREAD` is 0), so give
    // the bytes a moment to reach the line buffer instead.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        lflag(&watch) & libc::ECHO,
        0,
        "no echo while the prompt waits"
    );
    restore_now();
    assert_ne!(lflag(&watch) & libc::ECHO, 0, "echo is back");
    // The prompt still waits; if the half-typed bytes had stayed, they would start its line.
    master.write_all(b"rest\n").unwrap();
    let (r, _slave) = reader.join().unwrap();
    assert_eq!(
        r.unwrap().as_bytes(),
        b"rest",
        "the half-typed secret was discarded"
    );
}
