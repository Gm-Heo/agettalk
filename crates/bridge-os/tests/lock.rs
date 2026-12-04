//! `flock` single-instance lock across processes (design 2.2 "단일 인스턴스").
#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::io::{BufReader, Read};
use std::path::Path;
use std::process::Child;

use bridge_os::meta::check_private_file;
use bridge_os::{Dir, LockError, Meta};
use common::{Temp, answer, child, child_role, me, os, read_answer};

const LOCK: &str = "bridge.lock";

fn dir(p: &Path) -> Dir {
    Dir::open_checked(p, me()).unwrap()
}

fn try_lock(p: &Path) -> &'static str {
    match dir(p).lock_file(os(LOCK)) {
        Ok(_) => "locked",
        Err(LockError::InUse) => "in-use",
        Err(e @ (LockError::Other(_) | LockError::Replaced)) => panic!("lock failed: {e}"),
    }
}

/// Child side of the tests below. Does nothing in the normal test run.
#[test]
fn child_entry() {
    let Some((role, arg)) = child_role() else {
        return;
    };
    match role.as_str() {
        "try" => answer(try_lock(&arg)),
        "hold" => {
            let _held = dir(&arg).lock_file(os(LOCK)).unwrap();
            answer("locked");
            // until the parent closes stdin (or kills us)
            let _ = std::io::stdin().read_to_end(&mut Vec::new());
        }
        "wait" => {
            answer("started");
            let _ = std::io::stdin().read_to_end(&mut Vec::new());
        }
        other => panic!("unknown role {other}"),
    }
}

fn spawn(role: &str, p: &Path) -> (Child, BufReader<std::process::ChildStdout>) {
    let mut c = child("child_entry", role, p).spawn().unwrap();
    let out = BufReader::new(c.stdout.take().unwrap());
    (c, out)
}

fn line(out: &mut BufReader<std::process::ChildStdout>) -> String {
    read_answer(out)
}

fn run_try(p: &Path) -> String {
    let (mut c, mut out) = spawn("try", p);
    let s = line(&mut out);
    drop(c.stdin.take());
    assert!(c.wait().unwrap().success());
    s
}

/// Tests run in parallel threads that start child processes. A child forked by another thread
/// holds copies of all our descriptors, a lock too, until its `exec` closes them (they are
/// close-on-exec). So "the lock is free again" is retried for a moment; a lock that a running
/// process really inherited would stay held for the whole time.
const FREE_WITHIN: std::time::Duration = std::time::Duration::from_secs(3);

fn lock_until_free(p: &Path) -> Result<bridge_os::LockFile, LockError> {
    let start = std::time::Instant::now();
    loop {
        match dir(p).lock_file(os(LOCK)) {
            Err(LockError::InUse) if start.elapsed() < FREE_WITHIN => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => return r,
        }
    }
}

fn try_until_free(p: &Path) -> String {
    let start = std::time::Instant::now();
    loop {
        let s = run_try(p);
        if s != "in-use" || start.elapsed() >= FREE_WITHIN {
            return s;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn another_process_gets_in_use() {
    let t = Temp::new("lock-proc");
    let held = dir(t.path()).lock_file(os(LOCK)).unwrap();
    assert_eq!(run_try(t.path()), "in-use");
    drop(held);
    assert_eq!(try_until_free(t.path()), "locked");
}

#[test]
fn a_second_open_in_the_same_process_gets_in_use() {
    let t = Temp::new("lock-same");
    let d = dir(t.path());
    let held = d.lock_file(os(LOCK)).unwrap();
    assert!(matches!(d.lock_file(os(LOCK)), Err(LockError::InUse)));
    assert!(matches!(
        dir(t.path()).lock_file(os(LOCK)),
        Err(LockError::InUse)
    ));
    // the lock file is a private file of ours
    let m = Meta::of(held.file()).unwrap();
    assert_eq!(m.perm(), 0o600);
    assert_eq!(check_private_file(&m, me()), Ok(()));
    assert!(m.same_object(&d.stat_at(os(LOCK)).unwrap()));
    drop(held);
    lock_until_free(t.path()).unwrap();
}

/// The kernel releases the lock when the holder ends, also when it is killed.
#[test]
fn lock_is_released_when_the_holder_dies() {
    let t = Temp::new("lock-kill");
    let (mut c, mut out) = spawn("hold", t.path());
    assert_eq!(line(&mut out), "locked");
    assert!(matches!(
        dir(t.path()).lock_file(os(LOCK)),
        Err(LockError::InUse)
    ));
    c.kill().unwrap(); // SIGKILL
    c.wait().unwrap();
    lock_until_free(t.path()).unwrap();

    // and on a normal exit
    let (mut c, mut out) = spawn("hold", t.path());
    assert_eq!(line(&mut out), "locked");
    assert_eq!(run_try(t.path()), "in-use");
    drop(c.stdin.take());
    assert!(c.wait().unwrap().success());
    assert_eq!(try_until_free(t.path()), "locked");
}

/// The lock descriptor is close-on-exec: a child process (a PTY shell, for the Bridge) started
/// while the lock is held does not keep it alive after the Bridge lets go.
#[test]
fn lock_is_not_inherited_by_children() {
    let t = Temp::new("lock-exec");
    let held = dir(t.path()).lock_file(os(LOCK)).unwrap();
    let (mut c, mut out) = spawn("wait", t.path());
    assert_eq!(line(&mut out), "started");
    drop(held);
    // the child is still running
    assert!(c.try_wait().unwrap().is_none());
    let again = lock_until_free(t.path());
    drop(c.stdin.take());
    c.wait().unwrap();
    assert!(
        again.is_ok(),
        "the child inherited the lock: {:?}",
        again.err()
    );
}

/// An existing lock file is used as it is (not truncated, mode not changed).
#[test]
fn existing_lock_file_is_kept() {
    let t = Temp::new("lock-keep");
    std::fs::write(t.join(LOCK), b"content").unwrap();
    std::fs::set_permissions(
        t.join(LOCK),
        std::os::unix::fs::PermissionsExt::from_mode(0o640),
    )
    .unwrap();
    let held = dir(t.path()).lock_file(os(LOCK)).unwrap();
    let m = Meta::of(held.file()).unwrap();
    assert_eq!(m.perm(), 0o640); // the caller refuses it; the lock does not repair it
    assert_eq!(m.size, 7);
}
