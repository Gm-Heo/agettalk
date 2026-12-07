//! Real shells in a real pty on Linux and macOS (docs/design/unix-bridge.md S11): bash and zsh,
//! interactive, without their start-up files. Not on Windows (ConPTY has `pty_session.rs`).
//!
//! bash must be there. zsh must be there on macOS (it is the login shell); on Linux a missing zsh
//! is reported as skipped, unless `AGETTALK_PTY_REQUIRE_ZSH=1`.
//!
//! What is checked, for each shell: commands and Korean text, the exit code and the locked input
//! after `exit`, a resize reaching the shell, `kill` and dropping the session ending an idle shell
//! and a foreground program, `kill` ending a shell that ignores `SIGHUP`, and the `Exited` event
//! arriving although a process left behind still holds the terminal open. With bash only: `kill`
//! ending a group member that ignores `SIGHUP` when the shell itself obeys it, a slow consumer
//! getting the end of the output, and `Exited` arriving while a write to the input is blocked.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use bridge_pty::{PtyError, PtyEvent, PtySession, SpawnSpec, TerminalConverter};
use tokio::sync::mpsc::Receiver;

const ROWS: u16 = 30;
const COLS: u16 = 120;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Bash,
    Zsh,
}

#[derive(Debug)]
struct Shell {
    kind: Kind,
    path: PathBuf,
}

fn find(candidates: &[&str]) -> Option<PathBuf> {
    candidates.iter().map(PathBuf::from).find(|p| p.is_file())
}

fn bash() -> Shell {
    let path = find(&["/bin/bash", "/usr/bin/bash", "/usr/local/bin/bash"])
        .expect("bash is needed for these tests");
    Shell {
        kind: Kind::Bash,
        path,
    }
}

/// `None` (with a note on stderr) when zsh is missing on Linux and not required.
fn zsh() -> Option<Shell> {
    let found = find(&["/bin/zsh", "/usr/bin/zsh", "/usr/local/bin/zsh"]);
    let required = cfg!(target_os = "macos")
        || std::env::var_os("AGETTALK_PTY_REQUIRE_ZSH").is_some_and(|v| v == "1");
    match found {
        Some(path) => Some(Shell {
            kind: Kind::Zsh,
            path,
        }),
        None if required => panic!("zsh is needed for these tests"),
        None => {
            eprintln!("SKIPPED: zsh is not installed");
            None
        }
    }
}

/// Every test runs with bash, then with zsh.
fn shells() -> Vec<Shell> {
    let mut all = vec![bash()];
    all.extend(zsh());
    all
}

/// A UTF-8 character type, so that the line editors take Korean as text.
fn utf8_locale() -> &'static str {
    if cfg!(target_os = "macos") {
        "en_US.UTF-8"
    } else {
        "C.UTF-8"
    }
}

fn spec(sh: &Shell, args: &[&str]) -> SpawnSpec {
    // The whole environment of the child: the base list (PATH, HOME, ...) with the test's own
    // values on top of it.
    let extra: [(&str, &str); 4] = [
        ("TERM", "xterm-256color"),
        ("LC_ALL", utf8_locale()),
        ("PS1", "$ "),
        ("HISTFILE", "/dev/null"),
    ];
    let mut env: Vec<(OsString, OsString)> = bridge_pty::base_environment()
        .into_iter()
        .filter(|(k, _)| !extra.iter().any(|(n, _)| k.to_str() == Some(*n)))
        .collect();
    env.extend(
        extra
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v))),
    );
    SpawnSpec {
        executable: sh.path.clone(),
        args: args.iter().map(OsString::from).collect(),
        cwd: None,
        env,
        rows: ROWS,
        cols: COLS,
    }
}

/// The shell, interactive, without start-up files.
fn interactive(sh: &Shell) -> SpawnSpec {
    match sh.kind {
        Kind::Bash => spec(sh, &["--norc", "--noprofile", "-i"]),
        Kind::Zsh => spec(sh, &["-f", "-i"]),
    }
}

/// The shell running `script` (not interactive).
fn script(sh: &Shell, script: &str) -> SpawnSpec {
    match sh.kind {
        Kind::Bash => spec(sh, &["--norc", "--noprofile", "-c", script]),
        Kind::Zsh => spec(sh, &["-f", "-c", script]),
    }
}

/// Collect output until `Exited` (or until `until` matches the converter text, if given).
async fn pump(
    rx: &mut Receiver<PtyEvent>,
    conv: &mut TerminalConverter,
    until: Option<&str>,
    what: &str,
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
            .unwrap_or_else(|_| {
                panic!(
                    "{what}: timeout waiting for {until:?}; screen so far:\n{}",
                    conv.snapshot_text()
                )
            });
        match ev {
            Some(PtyEvent::Output(b)) => conv.feed(&b),
            Some(PtyEvent::Exited { code, success }) => return Some((code, success)),
            None => panic!("{what}: channel closed without Exited"),
        }
    }
}

async fn until(rx: &mut Receiver<PtyEvent>, conv: &mut TerminalConverter, text: &str, what: &str) {
    if let Some(ended) = pump(rx, conv, Some(text), what).await {
        panic!(
            "{what}: ended {ended:?} before {text:?}; screen:\n{}",
            conv.snapshot_text()
        );
    }
}

async fn exited(
    rx: &mut Receiver<PtyEvent>,
    conv: &mut TerminalConverter,
    what: &str,
) -> (u32, bool) {
    pump(rx, conv, None, what).await.expect("Exited")
}

/// The number after `prefix` on the screen, e.g. the pid in `PID:1234`.
fn number_after(text: &str, prefix: &str) -> u32 {
    let at = text
        .rfind(prefix)
        .unwrap_or_else(|| panic!("{prefix} in {text:?}"));
    text[at + prefix.len()..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap_or_else(|_| panic!("number after {prefix} in {text:?}"))
}

/// Whether `pid` is a running process (not gone, not a zombie that nobody reaped yet: in a
/// container the orphans go to a first process that may never reap them).
fn running(pid: u32) -> bool {
    let out = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .expect("ps");
    let stat = String::from_utf8_lossy(&out.stdout);
    out.status.success() && !stat.trim().is_empty() && !stat.trim_start().starts_with('Z')
}

/// Waits up to 10 s for `pid` to stop running.
fn gone_soon(pid: u32) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if !running(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// Cleans up a process a test left behind on purpose.
fn kill_hard(pid: u32) {
    let _ = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status();
}

#[tokio::test]
async fn shells_run_commands_with_korean_and_report_the_exit_code() {
    for sh in shells() {
        let what = format!("{:?}", sh.kind);
        let (s, mut rx) = PtySession::spawn(interactive(&sh), 16).unwrap();
        let mut conv = TerminalConverter::new(ROWS, COLS);
        // The typed line shows `$((6*7))`; only the output has `42`.
        s.write_input("echo \"K$((6*7))K:한글 출력\"\r".as_bytes())
            .unwrap();
        until(&mut rx, &mut conv, "K42K:한글 출력", &what).await;
        s.write_input(b"exit 7\r").unwrap();
        let (code, ok) = exited(&mut rx, &mut conv, &what).await;
        assert_eq!((code, ok), (7, false), "{what}");
        // SEC-PROC-02: nothing typed later can reach a shell.
        assert!(s.is_input_locked(), "{what}");
        assert!(
            matches!(s.write_input(b"rm -rf ~\r"), Err(PtyError::InputLocked)),
            "{what}"
        );
    }
}

#[tokio::test]
async fn a_clean_exit_is_a_success() {
    for sh in shells() {
        let what = format!("{:?}", sh.kind);
        let (_s, mut rx) = PtySession::spawn(script(&sh, "echo done-$((1+1))"), 16).unwrap();
        let mut conv = TerminalConverter::new(ROWS, COLS);
        let (code, ok) = exited(&mut rx, &mut conv, &what).await;
        assert_eq!((code, ok), (0, true), "{what}");
        assert!(conv.snapshot_text().contains("done-2"), "{what}");
    }
}

/// The size given at the start and a later resize both reach the shell (`TIOCSWINSZ` on the
/// controlling terminal).
#[tokio::test]
async fn the_terminal_size_reaches_the_shell() {
    for sh in shells() {
        let what = format!("{:?}", sh.kind);
        let (s, mut rx) = PtySession::spawn(interactive(&sh), 16).unwrap();
        let mut conv = TerminalConverter::new(ROWS, COLS);
        s.write_input(b"echo \"S1:$(stty size)\"\r").unwrap();
        until(&mut rx, &mut conv, "S1:30 120", &what).await;
        s.resize(40, 100).unwrap();
        s.write_input(b"echo \"S2:$(stty size)\"\r").unwrap();
        until(&mut rx, &mut conv, "S2:40 100", &what).await;
        s.write_input(b"exit\r").unwrap();
        let (_, ok) = exited(&mut rx, &mut conv, &what).await;
        assert!(ok, "{what}");
    }
}

#[tokio::test]
async fn kill_ends_an_idle_shell() {
    for sh in shells() {
        let what = format!("{:?}", sh.kind);
        let (s, mut rx) = PtySession::spawn(interactive(&sh), 16).unwrap();
        let mut conv = TerminalConverter::new(ROWS, COLS);
        s.write_input(b"echo \"P\"\"ID:$$\"\r").unwrap();
        until(&mut rx, &mut conv, "PID:", &what).await;
        let pid = number_after(&conv.snapshot_text(), "PID:");
        s.kill();
        assert!(matches!(s.write_input(b"x\r"), Err(PtyError::InputLocked)));
        let (_, ok) = exited(&mut rx, &mut conv, &what).await;
        assert!(!ok, "{what}");
        assert!(gone_soon(pid), "{what}: shell {pid} still runs");
    }
}

/// Dropping the session while the shell runs a program in the foreground ends both.
#[tokio::test]
async fn dropping_the_session_ends_the_shell_and_its_foreground_program() {
    for sh in shells() {
        let what = format!("{:?}", sh.kind);
        let (s, mut rx) = PtySession::spawn(interactive(&sh), 16).unwrap();
        let mut conv = TerminalConverter::new(ROWS, COLS);
        // `exec` keeps the pid that `sh` printed for the program.
        s.write_input(b"sh -c 'echo \"F\"\"G:$$\"; exec sleep 300'\r")
            .unwrap();
        until(&mut rx, &mut conv, "FG:", &what).await;
        let program = number_after(&conv.snapshot_text(), "FG:");
        drop(s);
        let (_, ok) = exited(&mut rx, &mut conv, &what).await;
        assert!(!ok, "{what}");
        assert!(gone_soon(program), "{what}: program {program} still runs");
    }
}

/// A child that ignores `SIGHUP` (the polite signal that `kill` sends first) is still ended, with
/// the helper programs of its process group.
#[tokio::test]
async fn kill_ends_a_shell_that_ignores_hang_up() {
    for sh in shells() {
        let what = format!("{:?}", sh.kind);
        let body = "trap '' HUP; sh -c 'echo \"HELPER:$$\"; exec sleep 300' & \
                    echo \"IGN:$$\"; wait";
        let (s, mut rx) = PtySession::spawn(script(&sh, body), 16).unwrap();
        let mut conv = TerminalConverter::new(ROWS, COLS);
        until(&mut rx, &mut conv, "IGN:", &what).await;
        until(&mut rx, &mut conv, "HELPER:", &what).await;
        let text = conv.snapshot_text();
        let (pid, helper) = (number_after(&text, "IGN:"), number_after(&text, "HELPER:"));
        let t0 = Instant::now();
        s.kill();
        let (_, ok) = exited(&mut rx, &mut conv, &what).await;
        assert!(!ok, "{what}");
        assert!(t0.elapsed() < Duration::from_secs(15), "{what}");
        assert!(gone_soon(pid), "{what}: shell {pid} still runs");
        assert!(gone_soon(helper), "{what}: helper {helper} still runs");
    }
}

/// A background job that outlives the shell keeps the terminal open, so its end of file never
/// comes. `Exited` must arrive anyway (the session is over when the child is), and input stays
/// locked. The job itself is not ended (it left the child's process group): a documented limit.
#[tokio::test]
async fn exited_arrives_although_a_job_left_behind_holds_the_terminal() {
    for sh in shells() {
        let what = format!("{:?}", sh.kind);
        let (s, mut rx) = PtySession::spawn(interactive(&sh), 16).unwrap();
        let mut conv = TerminalConverter::new(ROWS, COLS);
        // bash does not hang up its jobs when it exits; zsh does unless `no_hup` is set.
        let start: &[u8] = match sh.kind {
            // `!` before a quote would start zsh's history expansion, so `$!` stays unquoted.
            Kind::Bash => b"sleep 300 & echo B\"\"G:$!\r",
            Kind::Zsh => b"setopt no_hup no_check_jobs; sleep 300 & echo B\"\"G:$!\r",
        };
        s.write_input(start).unwrap();
        until(&mut rx, &mut conv, "BG:", &what).await;
        let job = number_after(&conv.snapshot_text(), "BG:");
        s.write_input(b"exit 3\r").unwrap();
        let t0 = Instant::now();
        let ended = pump(&mut rx, &mut conv, None, &what).await;
        // The job really held the terminal: it still runs now.
        let job_was_running = running(job);
        kill_hard(job);
        assert!(
            job_was_running,
            "{what}: job {job} did not outlive the shell"
        );
        let (code, ok) = ended.expect("Exited");
        assert_eq!((code, ok), (3, false), "{what}");
        assert!(t0.elapsed() < Duration::from_secs(10), "{what}");
        assert!(s.is_input_locked(), "{what}");
    }
}

/// A process group member that ignores `SIGHUP` is ended by `kill` even when the child itself
/// obeys the `SIGHUP` and ends at once: the group is ended before the child is reaped.
#[tokio::test]
async fn kill_ends_a_group_member_that_ignores_hang_up_when_the_child_obeys() {
    let sh = bash();
    let body = "sh -c 'trap \"\" HUP; echo \"HELPER:$$\"; exec sleep 300' & \
                echo \"LEAD:$$\"; wait";
    let (s, mut rx) = PtySession::spawn(script(&sh, body), 16).unwrap();
    let mut conv = TerminalConverter::new(ROWS, COLS);
    until(&mut rx, &mut conv, "LEAD:", "leader").await;
    until(&mut rx, &mut conv, "HELPER:", "leader").await;
    let helper = number_after(&conv.snapshot_text(), "HELPER:");
    s.kill();
    let (_, ok) = exited(&mut rx, &mut conv, "leader").await;
    let helper_gone = gone_soon(helper);
    kill_hard(helper);
    assert!(!ok);
    assert!(helper_gone, "helper {helper} still runs");
}

/// A slow consumer gets the whole output, also the part still in the terminal when the child
/// ended: the reader stops only after it really waited for output that did not come, not because
/// it was held up by the full channel.
#[tokio::test]
async fn a_slow_consumer_gets_the_end_of_the_output() {
    const N: usize = 60_000;
    let sh = bash();
    let body = format!("head -c {N} /dev/zero | tr '\\000' x; printf END");
    let (_s, mut rx) = PtySession::spawn(script(&sh, &body), 1).unwrap();
    // Nothing is taken for a while: the child writes what the terminal holds. Then every chunk is
    // taken slowly, so the child ends while the reader is held up with a part still to read.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut out = Vec::new();
    let ended = loop {
        let ev = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .expect("timeout")
            .expect("channel closed without Exited");
        match ev {
            PtyEvent::Output(b) => {
                out.extend_from_slice(&b);
                // Slower than the quiet spell after the exit (250 ms).
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            PtyEvent::Exited { code, success } => break (code, success),
        }
    };
    let xs = out.iter().filter(|&&b| b == b'x').count();
    assert_eq!(ended, (0, true));
    assert_eq!(xs, N, "{} bytes in all", out.len());
    // A line end may follow: the echo of the newline that closing the writer types (portable-pty).
    let text = String::from_utf8_lossy(&out);
    assert!(
        text.trim_end().ends_with("xEND"),
        "{:?}",
        &out[out.len().saturating_sub(20)..]
    );
}

/// `Exited` does not wait for a write that is blocked because nobody reads the terminal's input
/// (here a process left behind holds the terminal open, so the write does not fail either).
#[tokio::test]
async fn exited_arrives_while_a_write_is_blocked() {
    let sh = bash();
    // The helper ignores SIGHUP, so it outlives the shell (which is not killed here).
    let body = "sh -c 'trap \"\" HUP; echo \"HELPER:$$\"; exec sleep 300' & sleep 2; exit 4";
    let (s, mut rx) = PtySession::spawn(script(&sh, body), 16).unwrap();
    let s = std::sync::Arc::new(s);
    let mut conv = TerminalConverter::new(ROWS, COLS);
    until(&mut rx, &mut conv, "HELPER:", "writer").await;
    let helper = number_after(&conv.snapshot_text(), "HELPER:");
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let writer = s.clone();
    std::thread::spawn(move || {
        let r = writer.write_input(&b"x\n".repeat(1 << 20));
        let _ = done_tx.send(r.is_ok());
    });
    std::thread::sleep(Duration::from_millis(500));
    let blocked = done_rx.try_recv().is_err();
    let ended = tokio::time::timeout(
        Duration::from_secs(10),
        pump(&mut rx, &mut conv, None, "writer"),
    )
    .await;
    kill_hard(helper);
    // Not checked: that the write ends once the helper is gone. Linux leaves a write to the
    // master blocked even after the last holder of the terminal closed it (seen in the container),
    // so that thread stays blocked until the test process ends.
    // Linux blocks a writer once the input queue is full. Should a macOS terminal drop the input
    // instead, the test shows nothing there, but the rest must still hold.
    if !blocked && cfg!(target_os = "macos") {
        eprintln!("SKIPPED: the write did not block on this system");
    } else {
        assert!(
            blocked,
            "the write did not block, so this test shows nothing"
        );
    }
    let (code, ok) = ended
        .expect("no Exited while the write was blocked")
        .expect("Exited");
    assert_eq!((code, ok), (4, false));
    assert!(s.is_input_locked());
    assert!(matches!(s.write_input(b"x"), Err(PtyError::InputLocked)));
    // The resize after the exit is refused, as before: the master was taken first.
    assert!(matches!(s.resize(20, 80), Err(PtyError::InputLocked)));
}
