//! Linux and macOS: the child starts in the directory it is given as an open handle, and the
//! environment is only what was declared (docs/design/ai-cli-rooms.md 3.5, S3). Not on Windows.
//! Not run on the Windows development machine ("Unix not checked" until run on Linux or macOS).

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs::File;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::time::Duration;

use bridge_pty::{PtyError, PtyEvent, PtySession, SpawnOptions, SpawnSpec, TerminalConverter};

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agettalk-pty-fixture"))
}

fn spec(args: &[&str]) -> SpawnSpec {
    SpawnSpec {
        executable: fixture(),
        args: args.iter().map(|s| (*s).into()).collect(),
        cwd: None,
        env: bridge_pty::base_environment(),
        rows: 30,
        cols: 400,
    }
}

/// A fresh empty directory under the test target directory.
fn fresh_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::canonicalize(dir).unwrap()
}

fn open_dir(path: &std::path::Path) -> OwnedFd {
    OwnedFd::from(File::open(path).unwrap())
}

/// The text the fixture printed until it exited.
async fn output_of(spec: SpawnSpec, options: SpawnOptions) -> String {
    let (_s, mut rx) = PtySession::spawn_with(spec, 16, options).unwrap();
    let mut conv = TerminalConverter::new(30, 400);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(PtyEvent::Output(b))) => conv.feed(&b),
            Ok(Some(PtyEvent::Exited { .. })) => return conv.snapshot_text(),
            other => panic!("unexpected {other:?}; screen:\n{}", conv.snapshot_text()),
        }
    }
}

fn cwd_line(text: &str) -> PathBuf {
    PathBuf::from(
        text.lines()
            .find_map(|l| l.strip_prefix("CWD:"))
            .unwrap_or_else(|| panic!("no CWD line in {text:?}")),
    )
}

/// The child starts in the open directory.
#[tokio::test]
async fn child_starts_in_the_open_directory() {
    let dir = fresh_dir("pty-cwd-fd");
    let mut s = spec(&["cwd"]);
    s.cwd = Some(dir.clone()); // macOS needs the path too; Linux ignores it
    let text = output_of(
        s,
        SpawnOptions {
            cwd_dir: Some(open_dir(&dir)),
            ..SpawnOptions::default()
        },
    )
    .await;
    assert_eq!(
        std::fs::canonicalize(cwd_line(&text)).unwrap(),
        dir,
        "{text:?}"
    );
}

/// Linux (SEC-PROF-04 / review point 4): the directory is renamed after it was opened. The child
/// is in the directory that is open (under its new name), not in whatever the old path names.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn open_directory_wins_over_a_swapped_path() {
    let dir = fresh_dir("pty-cwd-swap");
    let moved = dir.with_file_name("pty-cwd-swap-moved");
    let _ = std::fs::remove_dir_all(&moved);
    let handle = open_dir(&dir);
    std::fs::rename(&dir, &moved).unwrap();
    // A different directory now sits at the old path.
    std::fs::create_dir(&dir).unwrap();
    let mut s = spec(&["cwd"]);
    s.cwd = Some(dir.clone());
    let text = output_of(
        s,
        SpawnOptions {
            cwd_dir: Some(handle),
            ..SpawnOptions::default()
        },
    )
    .await;
    assert_eq!(
        std::fs::canonicalize(cwd_line(&text)).unwrap(),
        moved,
        "{text:?}"
    );
}

/// A handle that is not a directory is refused, and so is (macOS) a path of another directory.
#[test]
fn bad_handles_are_refused() {
    let dir = fresh_dir("pty-cwd-bad");
    let file = dir.join("f");
    std::fs::write(&file, b"x").unwrap();
    let r = PtySession::spawn_with(
        spec(&["cwd"]),
        4,
        SpawnOptions {
            cwd_dir: Some(open_dir(&file)),
            ..SpawnOptions::default()
        },
    );
    assert!(matches!(r, Err(PtyError::Cwd(_))));

    if cfg!(target_os = "macos") {
        let other = fresh_dir("pty-cwd-bad-other");
        let mut s = spec(&["cwd"]);
        s.cwd = Some(other);
        let r = PtySession::spawn_with(
            s,
            4,
            SpawnOptions {
                cwd_dir: Some(open_dir(&dir)),
                ..SpawnOptions::default()
            },
        );
        assert!(matches!(r, Err(PtyError::Cwd(_))));
        let r = PtySession::spawn_with(
            spec(&["cwd"]),
            4,
            SpawnOptions {
                cwd_dir: Some(open_dir(&dir)),
                ..SpawnOptions::default()
            },
        );
        assert!(matches!(r, Err(PtyError::Cwd(_))));
    }
}

/// SEC-PROF-10 with a path: a missing directory is refused, not replaced by the home directory.
#[test]
fn a_missing_path_is_refused() {
    let mut s = spec(&["cwd"]);
    s.cwd = Some(PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("pty-no-such-dir"));
    assert!(matches!(PtySession::spawn(s, 4), Err(PtyError::Cwd(_))));
}

/// SEC-PROF-09: only the declared names, plus the `SHELL` that portable-pty always sets.
#[tokio::test]
async fn environment_is_only_what_is_declared() {
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    let mut s = spec(&["env-names"]);
    s.env = vec![
        ("FOO".into(), "bar".into()),
        ("TERM".into(), "xterm-256color".into()),
    ];
    let text = output_of(s, SpawnOptions::default()).await;
    let names: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("E:"))
        .map(|l| l.split('=').next().unwrap())
        .collect();
    assert!(text.contains("E:FOO=bar"), "{text:?}");
    assert!(
        names.iter().all(|n| ["FOO", "TERM", "SHELL"].contains(n)),
        "{names:?}"
    );
}

/// SEC-PROF-04: a failed identity check ends the child (its group) and hands out no session.
#[test]
fn a_failed_identity_check_kills_the_child() {
    let marker = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("pty-identity-marker-unix");
    let _ = std::fs::remove_file(&marker);
    let marker_arg = marker.to_string_lossy().into_owned();
    let r = PtySession::spawn_with(
        spec(&["mark-later", &marker_arg]),
        4,
        SpawnOptions {
            identity: Some(Box::new(|_| Err("mismatch".into()))),
            ..SpawnOptions::default()
        },
    );
    assert!(matches!(r, Err(PtyError::Identity(_))));
    std::thread::sleep(Duration::from_millis(2500));
    assert!(!marker.exists(), "the child was not killed");
}
