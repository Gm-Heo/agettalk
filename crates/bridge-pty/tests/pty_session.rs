//! Real PTY tests. On Windows these exercise ConPTY; on Unix a real pty (not run on the
//! Windows development machine).

use std::path::PathBuf;
use std::time::Duration;

use bridge_pty::{PtyError, PtyEvent, PtySession, SpawnSpec, TerminalConverter};
use tokio::sync::mpsc::Receiver;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agettalk-pty-fixture"))
}

fn spec(exe: PathBuf, args: &[&str]) -> SpawnSpec {
    SpawnSpec {
        executable: exe,
        args: args.iter().map(|s| s.into()).collect(),
        cwd: None,
        env: vec![],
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
