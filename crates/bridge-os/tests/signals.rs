//! `signals::watch` in a process of its own (this test binary has one test only, because the
//! signals stay taken over for the life of the process).

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::process::Command;

use bridge_os::signals::{self, HANG_UP, TERMINATE};

fn send(signal: &str) {
    let pid = std::process::id().to_string();
    let status = Command::new("kill").args([signal, &pid]).status().unwrap();
    assert!(status.success(), "kill {signal}");
}

/// Both signals arrive through the pipe instead of ending the process, in order, and a second
/// `watch` is refused. Nothing is blocked: a child process starts with an empty signal mask and
/// ignores neither signal, so a CLI started by the Bridge can still be stopped.
#[test]
fn termination_signals_arrive_through_the_pipe_and_nothing_is_blocked() {
    let pipe = signals::watch(&[TERMINATE, HANG_UP]).unwrap();
    send("-TERM");
    assert_eq!(pipe.wait().unwrap(), TERMINATE);
    send("-HUP");
    assert_eq!(pipe.wait().unwrap(), HANG_UP);
    assert!(signals::watch(&[TERMINATE]).is_err());
    assert!(signals::watch(&[0]).is_err());

    #[cfg(target_os = "linux")]
    {
        let out = Command::new("sh")
            .args(["-c", "grep -E '^Sig(Blk|Ign):' /proc/self/status"])
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let mask = |name: &str| -> u64 {
            let line = text.lines().find(|l| l.starts_with(name)).unwrap();
            u64::from_str_radix(line.split_whitespace().nth(1).unwrap(), 16).unwrap()
        };
        assert_eq!(mask("SigBlk:"), 0, "{text}");
        let bit = |s: i32| 1u64 << (s - 1);
        assert_eq!(
            mask("SigIgn:") & (bit(TERMINATE) | bit(HANG_UP)),
            0,
            "{text}"
        );
    }
}
