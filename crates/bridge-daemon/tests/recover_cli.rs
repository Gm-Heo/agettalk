//! `agettalk-bridge recover` as a real process: what can be checked without a real console.
//! (Typing the confirmation, Ctrl-C at the console and closing its window are manual checks.)

#![cfg(windows)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use bridge_storage::test_support::TestRoot;

/// Run the program with these arguments, with pipes for input and output (no console), and wait
/// at most a minute.
fn run(args: &[&str]) -> (Option<i32>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_agettalk-bridge"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let out = child.wait_with_output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
            return (status.code(), text.into_owned());
        }
        if start.elapsed() > Duration::from_secs(60) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("recover did not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Input from a pipe is refused before anything is opened: the data directory is not even
/// created, and no question is asked.
#[test]
fn recover_refuses_input_that_is_not_a_console() {
    let root = TestRoot::new();
    let data = root.data();
    let (code, text) = run(&["recover", "--data-dir", data.to_str().unwrap()]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("interactive console"), "{text}");
    assert!(!text.contains("FORGET"), "{text}");
    assert!(!data.exists(), "recover created {}", data.display());
}

/// `recover` takes no address, and only comes first.
#[test]
fn recover_takes_only_a_data_directory() {
    let root = TestRoot::new();
    let data = root.data();
    let data = data.to_str().unwrap();
    for args in [
        &["recover", "--service-addr", "127.0.0.1:1"][..],
        &["recover", "--pairing-addr", "127.0.0.1:1"],
        &[
            "recover",
            "--data-dir",
            data,
            "--service-addr",
            "127.0.0.1:1",
        ],
        &["recover", "recover"],
        &["--data-dir", data, "recover"],
        &["recover", "--data-dir"],
    ] {
        let (code, text) = run(args);
        assert_eq!(code, Some(2), "{args:?}: {text}");
        assert!(text.contains("usage: "), "{args:?}: {text}");
        assert!(
            text.contains("agettalk-bridge recover [--data-dir"),
            "{text}"
        );
    }
    assert!(!root.data().exists());
}
