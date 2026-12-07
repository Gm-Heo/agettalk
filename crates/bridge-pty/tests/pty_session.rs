//! Real PTY tests. On Windows these exercise ConPTY; on Unix a real pty (not run on the
//! Windows development machine).

use std::path::PathBuf;
use std::time::Duration;

use bridge_pty::{PtyError, PtyEvent, PtySession, SpawnOptions, SpawnSpec, TerminalConverter};
use tokio::sync::mpsc::Receiver;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agettalk-pty-fixture"))
}

fn spec(exe: PathBuf, args: &[&str]) -> SpawnSpec {
    SpawnSpec {
        executable: exe,
        args: args.iter().map(|s| s.into()).collect(),
        cwd: None,
        env: bridge_pty::base_environment(),
        rows: 30,
        cols: 120,
    }
}

/// Collect output until `Exited` (or until `until` matches the converter text, if given).
async fn pump(
    rx: &mut Receiver<PtyEvent>,
    conv: &mut TerminalConverter,
    until: Option<&str>,
) -> Option<(u32, bool)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(u) = until
            && conv.snapshot_text().contains(u)
        {
            return None;
        }
        let ev = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timeout; screen so far:\n{}", conv.snapshot_text()));
        match ev {
            Some(PtyEvent::Output(b)) => conv.feed(&b),
            Some(PtyEvent::Exited { code, success }) => return Some((code, success)),
            None => panic!("channel closed without Exited"),
        }
    }
}

#[cfg(windows)]
#[tokio::test]
async fn conpty_cmd_echo_korean_then_input_locked() {
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let cmd = PathBuf::from(sysroot).join("System32").join("cmd.exe");
    let (s, mut rx) =
        PtySession::spawn(spec(cmd, &["/d", "/c", "echo", "한글 출력 테스트"]), 16).unwrap();
    let mut conv = TerminalConverter::new(30, 120);
    let (code, ok) = pump(&mut rx, &mut conv, None).await.unwrap();
    assert!(ok, "exit code {code}");
    assert!(
        conv.snapshot_text().contains("한글 출력 테스트"),
        "{:?}",
        conv.snapshot_text()
    );
    // SEC-PROC-02: after exit, input is refused (no leftover shell can receive it).
    assert!(s.is_input_locked());
    assert!(matches!(
        s.write_input(b"del /q *\r"),
        Err(PtyError::InputLocked)
    ));
}

/// SEC-PROC-01: arguments are passed as discrete argv entries; metacharacters are not
/// interpreted by any shell.
#[tokio::test]
async fn argv_is_not_shell_interpreted() {
    let args = [
        "argv",
        "a b",
        "x&echo INJECTED",
        "$(whoami);|",
        "\"q\"",
        "한글",
    ];
    let (_s, mut rx) = PtySession::spawn(spec(fixture(), &args), 16).unwrap();
    let mut conv = TerminalConverter::new(30, 120);
    let (_, ok) = pump(&mut rx, &mut conv, None).await.unwrap();
    assert!(ok);
    let text = conv.snapshot_text();
    for a in &args[1..] {
        assert!(
            text.contains(&format!("[{a}]")),
            "missing [{a}] in {text:?}"
        );
    }
    assert!(!text.lines().any(|l| l.trim() == "INJECTED"), "{text:?}");
}

#[tokio::test]
async fn interactive_input_then_exit_locks_input() {
    let (s, mut rx) = PtySession::spawn(spec(fixture(), &["echo-stdin"]), 16).unwrap();
    let mut conv = TerminalConverter::new(30, 120);
    assert!(pump(&mut rx, &mut conv, Some("ready")).await.is_none());
    s.write_input("안녕 hello\r".as_bytes()).unwrap();
    assert!(
        pump(&mut rx, &mut conv, Some("got:안녕 hello"))
            .await
            .is_none()
    );
    s.write_input(b"quit\r").unwrap();
    let (_, ok) = pump(&mut rx, &mut conv, None).await.unwrap();
    assert!(ok);
    assert!(matches!(
        s.write_input(b"late\r"),
        Err(PtyError::InputLocked)
    ));
}

#[tokio::test]
async fn kill_locks_input_and_reports_exit() {
    let (s, mut rx) = PtySession::spawn(spec(fixture(), &["echo-stdin"]), 16).unwrap();
    let mut conv = TerminalConverter::new(30, 120);
    assert!(pump(&mut rx, &mut conv, Some("ready")).await.is_none());
    s.kill();
    assert!(matches!(s.write_input(b"x\r"), Err(PtyError::InputLocked)));
    let (_, ok) = pump(&mut rx, &mut conv, None).await.unwrap();
    assert!(!ok);
}

/// SEC-CONV-01 end-to-end: OSC 52 from a real child process never reaches the text output,
/// and CLI-printed protocol JSON stays inert text.
#[tokio::test]
async fn real_process_osc52_is_stripped() {
    let (_s, mut rx) = PtySession::spawn(spec(fixture(), &["osc52"]), 16).unwrap();
    let mut conv = TerminalConverter::new(30, 120);
    pump(&mut rx, &mut conv, None).await.unwrap();
    let text = conv.snapshot_text();
    assert!(text.contains("visible"), "{text:?}");
    assert!(!text.contains("U0VDUkVU"));
    assert!(conv.blocked().clipboard_writes >= 1 || !text.contains("52;"));
}

#[test]
fn relative_executable_rejected() {
    let r = PtySession::spawn(spec(PathBuf::from("cmd.exe"), &[]), 4);
    assert!(matches!(r, Err(PtyError::NotAbsolute)));
}

/// Bounded channel: a consumer that never reads cannot make the reader buffer unboundedly.
#[tokio::test]
async fn bounded_channel_applies_backpressure() {
    let (s, mut rx) = PtySession::spawn(spec(fixture(), &["echo-stdin"]), 1).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    // At most `capacity` events queued; the reader thread is blocked, not accumulating.
    let mut n = 0;
    while let Ok(ev) = rx.try_recv() {
        n += 1;
        if matches!(ev, PtyEvent::Exited { .. }) {
            break;
        }
    }
    assert!(n <= 2, "{n}");
    s.kill();
}

/// M4: cursor position requests printed by the child are untrusted output. The bridge must not
/// answer them (only ConPTY's own startup query, Windows only), and a flood of them must not
/// stall the reader thread or the input path.
#[tokio::test]
async fn child_cursor_queries_are_not_answered() {
    let (s, mut rx) = PtySession::spawn(spec(fixture(), &["dsr-flood"]), 16).unwrap();
    let mut conv = TerminalConverter::new(30, 120);
    assert!(pump(&mut rx, &mut conv, Some("flood-done")).await.is_none());
    let max_replies = u32::from(cfg!(windows)); // the ConPTY startup handshake
    assert!(
        s.cursor_replies_sent() <= max_replies,
        "bridge answered {} cursor queries from child output",
        s.cursor_replies_sent()
    );
    // Input still flows, and the child received no bridge-generated `ESC[1;1R` replies.
    s.write_input(b"ping\r").unwrap();
    assert!(pump(&mut rx, &mut conv, Some("got:ping")).await.is_none());
    let text = conv.snapshot_text();
    assert!(text.contains("got:ping cpr11=0"), "{text:?}");
    s.write_input(b"quit\r").unwrap();
    let (_, ok) = pump(&mut rx, &mut conv, None).await.unwrap();
    assert!(ok);
    assert!(s.cursor_replies_sent() <= max_replies);
}

/// Dropping a session terminates its child instead of orphaning it.
#[tokio::test]
async fn drop_kills_child() {
    let (s, mut rx) = PtySession::spawn(spec(fixture(), &["echo-stdin"]), 16).unwrap();
    let mut conv = TerminalConverter::new(30, 120);
    assert!(pump(&mut rx, &mut conv, Some("ready")).await.is_none());
    drop(s);
    // `echo-stdin` would wait for input forever; it only exits if the drop killed it.
    let (_, ok) = pump(&mut rx, &mut conv, None).await.unwrap();
    assert!(!ok);
}

/// What the converter shows for `args`, until the child exits.
async fn run_fixture(spec: SpawnSpec) -> String {
    let (_s, mut rx) = PtySession::spawn(spec, 16).unwrap();
    let mut conv = TerminalConverter::new(30, 400);
    pump(&mut rx, &mut conv, None).await.unwrap();
    conv.snapshot_text()
}

fn spec400(args: &[&str]) -> SpawnSpec {
    SpawnSpec {
        cols: 400,
        ..spec(fixture(), args)
    }
}

/// SEC-PROF-09 (N3): the child sees the declared environment and nothing of the Bridge's own.
#[tokio::test]
async fn sec_prof_09_child_environment_is_only_what_is_declared() {
    // Set in this process by cargo, so it is surely "in the Bridge's environment".
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    let mut s = spec400(&["env-names"]);
    s.env = vec![
        ("FOO".into(), "bar".into()),
        ("TERM".into(), "xterm-256color".into()),
    ];
    if cfg!(windows) {
        // Without it a Windows process may not start at all.
        s.env.push((
            "SystemRoot".into(),
            std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()),
        ));
    }
    let text = run_fixture(s).await;
    let mut names: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("E:"))
        .map(|l| l.split('=').next().unwrap())
        .collect();
    assert!(text.contains("env-done"), "{text:?}");
    assert!(text.contains("E:FOO=bar"), "{text:?}");
    assert!(text.contains("E:TERM=xterm-256color"), "{text:?}");
    names.retain(|n| !["FOO", "TERM"].contains(n));
    // Unix: portable-pty always sets SHELL. Windows: SystemRoot is the one declared above.
    let allowed: &[&str] = if cfg!(windows) {
        &["SystemRoot"]
    } else {
        &["SHELL"]
    };
    assert!(names.iter().all(|n| allowed.contains(n)), "{names:?}");
    assert!(
        !text.contains("CARGO_MANIFEST_DIR") && !text.contains("AGETTALK_"),
        "{text:?}"
    );
}

/// SEC-PROF-09: an empty declaration means an empty environment, not the Bridge's.
#[tokio::test]
async fn sec_prof_09_empty_declaration_inherits_nothing() {
    if cfg!(windows) {
        // The fixture still needs to start; see the test above for the Windows case.
        return;
    }
    let mut s = spec400(&["env-names"]);
    s.env = vec![];
    let text = run_fixture(s).await;
    assert!(
        !text.contains("CARGO_MANIFEST_DIR") && !text.contains("PATH="),
        "{text:?}"
    );
}

/// The Bridge's internal names are never passed on, even when a caller asks for them.
#[test]
fn bridge_internal_names_are_refused() {
    for name in ["AGETTALK_TOKEN", "agettalk_x", "BAD=NAME", ""] {
        let mut s = spec(fixture(), &["env-names"]);
        s.env.push((name.into(), "x".into()));
        assert!(
            matches!(PtySession::spawn(s, 4), Err(PtyError::Env(_))),
            "{name:?}"
        );
    }
}

/// SEC-PROF-10 (N1): a missing directory, or a file, is a failure and never the home directory.
#[test]
fn sec_prof_10_missing_cwd_is_refused() {
    let missing = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("no-such-dir-for-pty");
    let mut s = spec(fixture(), &["cwd"]);
    s.cwd = Some(missing);
    assert!(matches!(PtySession::spawn(s, 4), Err(PtyError::Cwd(_))));
    let mut s = spec(fixture(), &["cwd"]);
    s.cwd = Some(fixture());
    assert!(matches!(PtySession::spawn(s, 4), Err(PtyError::Cwd(_))));
}

#[tokio::test]
async fn an_existing_cwd_is_used() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut s = spec400(&["cwd"]);
    s.cwd = Some(dir.clone());
    let text = run_fixture(s).await;
    assert!(text.contains("cwd-done"), "{text:?}");
    let line = text
        .lines()
        .find_map(|l| l.strip_prefix("CWD:"))
        .unwrap_or_default();
    assert!(
        std::fs::canonicalize(line).ok() == std::fs::canonicalize(&dir).ok(),
        "{line:?} vs {dir:?}"
    );
}

// On Windows `identity` is the only field, so the struct update has no effect there.
#[allow(clippy::needless_update)]
fn options_with(check: bridge_pty::IdentityCheck) -> SpawnOptions {
    SpawnOptions {
        identity: Some(check),
        ..SpawnOptions::default()
    }
}

/// SEC-PROF-04: a failed identity check ends the child at once and no session (so no input) is
/// handed out. The child would write a marker file after 1.5 s; the kill means it never does.
#[test]
fn sec_prof_04_failed_identity_kills_the_child() {
    let marker = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("pty-identity-marker");
    let _ = std::fs::remove_file(&marker);
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let seen_pid = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let (c, p) = (calls.clone(), seen_pid.clone());
    let marker_arg = marker.to_string_lossy().into_owned();
    let r = PtySession::spawn_with(
        spec(fixture(), &["mark-later", &marker_arg]),
        4,
        options_with(Box::new(move |pid| {
            c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            p.store(pid, std::sync::atomic::Ordering::SeqCst);
            Err("image path differs".into())
        })),
    );
    match r {
        Err(PtyError::Identity(why)) => assert!(why.contains("image path differs"), "{why}"),
        Err(e) => panic!("wrong error: {e}"),
        Ok(_) => panic!("a session was handed out"),
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(seen_pid.load(std::sync::atomic::Ordering::SeqCst) > 1);
    std::thread::sleep(Duration::from_millis(2500));
    assert!(!marker.exists(), "the child was not killed");
}

/// The same child, when the check passes, runs and gets the process id the session reports.
#[tokio::test]
async fn passing_identity_check_runs_the_child() {
    let seen_pid = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let p = seen_pid.clone();
    let (s, mut rx) = PtySession::spawn_with(
        spec(fixture(), &["echo-stdin"]),
        16,
        options_with(Box::new(move |pid| {
            p.store(pid, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })),
    )
    .unwrap();
    assert_eq!(
        Some(seen_pid.load(std::sync::atomic::Ordering::SeqCst)),
        s.pid()
    );
    let mut conv = TerminalConverter::new(30, 120);
    assert!(pump(&mut rx, &mut conv, Some("ready")).await.is_none());
    s.write_input(b"quit\r").unwrap();
    let (_, ok) = pump(&mut rx, &mut conv, None).await.unwrap();
    assert!(ok);
}
