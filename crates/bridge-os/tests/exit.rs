//! `exit_now` ends the process without running `atexit` handlers (design W17).
#![cfg(any(target_os = "linux", target_os = "macos"))]
#![allow(unsafe_code)]

mod common;

use std::path::Path;

use common::{child, child_role};

const MARK: &[u8] = b"ATEXIT-HANDLER-RAN\n";

extern "C" fn on_exit() {
    // SAFETY: writes a static buffer to fd 1.
    unsafe { libc::write(1, MARK.as_ptr().cast(), MARK.len()) };
}

#[test]
fn child_entry() {
    let Some((role, _)) = child_role() else {
        return;
    };
    // SAFETY: registers a plain extern "C" function.
    assert_eq!(unsafe { libc::atexit(on_exit) }, 0);
    match role.as_str() {
        "exit_now" => bridge_os::process::exit_now(7),
        // the control: proves the test would see the handler
        "std_exit" => std::process::exit(7),
        other => panic!("unknown role {other}"),
    }
}

fn run(role: &str) -> (Option<i32>, String) {
    let out = child("child_entry", role, Path::new("-")).output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn exit_now_skips_atexit_handlers() {
    let (code, out) = run("exit_now");
    assert_eq!(code, Some(7), "{out}");
    assert!(!out.contains("ATEXIT-HANDLER-RAN"), "{out}");

    let (code, out) = run("std_exit");
    assert_eq!(code, Some(7), "{out}");
    assert!(out.contains("ATEXIT-HANDLER-RAN"), "control failed: {out}");
}
