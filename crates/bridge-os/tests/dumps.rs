//! `process::keep_out_of_core_dumps` in a process of its own (it changes the whole process for
//! the rest of its life, so this test binary has one test only).

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::process::Command;

use bridge_os::process::{keep_out_of_core_dumps, kept_out_of_core_dumps};

/// After the call the soft core limit is 0 and (Linux) the process is not dumpable; a second call
/// is harmless; the process still reads its own `/proc` entries; and a child starts with a core
/// limit of 0 that it may raise again up to the hard limit, which is unchanged.
#[test]
fn core_dumps_are_off_and_children_inherit_only_the_soft_limit() {
    let hard_before = ulimit("-Hc");
    keep_out_of_core_dumps().unwrap();
    assert!(kept_out_of_core_dumps().unwrap());
    keep_out_of_core_dumps().unwrap();
    assert!(kept_out_of_core_dumps().unwrap());
    assert_eq!(ulimit("-Sc"), "0");
    assert_eq!(ulimit("-Hc"), hard_before, "the hard limit is unchanged");
    #[cfg(target_os = "linux")]
    {
        // Not dumpable: `/proc/self` belongs to root now, but this process still reads its own.
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        assert!(status.contains("Pid:"), "{status}");
        assert!(std::fs::read_dir("/proc/self/fd").unwrap().count() > 0);
    }
}

/// The core limit as a child shell sees it (`ulimit -Sc` or `-Hc`).
fn ulimit(which: &str) -> String {
    let out = Command::new("sh")
        .args(["-c", &format!("ulimit {which}")])
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}
