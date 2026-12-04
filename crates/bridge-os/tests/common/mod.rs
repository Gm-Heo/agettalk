//! Shared test helpers: private temporary folders, the second-uid fixtures, child processes.
#![allow(dead_code)]

use std::ffi::OsStr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

/// A fresh 0700 folder under the (canonical) temporary folder, removed on drop. Canonical,
/// because the walk refuses links (macOS `/var` -> `/private/var`).
pub struct Temp(pub PathBuf);

impl Temp {
    pub fn new(tag: &str) -> Temp {
        static N: AtomicU32 = AtomicU32::new(0);
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let p = base.join(format!(
            "bridge-os-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        Temp(p)
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
    pub fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        // Loosened modes in a test must not stop the cleanup.
        let _ = Command::new("chmod")
            .arg("-R")
            .arg("u+rwx")
            .arg(&self.0)
            .status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn os(s: &str) -> &OsStr {
    OsStr::new(s)
}

pub fn me() -> u32 {
    bridge_os::ids::current_uid()
}

/// The fixture tree made by root in scripts/linux-check/Dockerfile, with entries owned by a
/// second account. Tests that need it are `#[ignore]`d and run with `--include-ignored` in the
/// container; there, a missing tree is a failure, never a silent pass.
pub fn fixtures() -> PathBuf {
    let p = PathBuf::from(
        std::env::var_os("AGETTALK_OS_FIXTURES")
            .expect("AGETTALK_OS_FIXTURES is not set: run in the scripts/linux-check.sh container"),
    );
    let m = std::fs::metadata(&p).expect("fixture tree missing");
    assert_eq!(m.uid(), 0, "fixture tree must be root's");
    assert_ne!(me(), 0, "fixture tests must not run as root");
    assert_ne!(me(), other_uid());
    p
}

/// The second account of the fixtures.
pub fn other_uid() -> u32 {
    std::env::var("AGETTALK_OS_OTHER_UID")
        .expect("AGETTALK_OS_OTHER_UID is not set")
        .parse()
        .unwrap()
}

/// Run the test `entry` of this test binary as a child process with `role` and `arg`.
pub fn child(entry: &str, role: &str, arg: &Path) -> Command {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args(["--exact", entry, "--nocapture", "--test-threads", "1"])
        .env("BRIDGE_OS_CHILD", role)
        .env("BRIDGE_OS_ARG", arg)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    c
}

const ANSWER: &str = "BRIDGE-OS-ANSWER:";

/// In a child: write an answer straight to fd 1 (the test harness may capture
/// `std::io::stdout()`), marked so [`read_answer`] finds it among the harness output, which can
/// share its line.
pub fn answer(text: &str) {
    use std::io::Write;
    use std::os::fd::AsFd;
    let fd = std::io::stdout().as_fd().try_clone_to_owned().unwrap();
    let mut f = std::fs::File::from(fd);
    writeln!(f, "{ANSWER}{text}").unwrap();
    f.flush().unwrap();
}

/// The next answer of a child (see [`answer`]).
pub fn read_answer(out: &mut impl std::io::BufRead) -> String {
    loop {
        let mut s = String::new();
        assert_ne!(
            out.read_line(&mut s).unwrap(),
            0,
            "child ended without an answer"
        );
        if let Some((_, a)) = s.split_once(ANSWER) {
            return a.trim().to_owned();
        }
    }
}

/// In a child started by [`child`]: its role and argument. `None` in the normal test run.
pub fn child_role() -> Option<(String, PathBuf)> {
    let role = std::env::var("BRIDGE_OS_CHILD").ok()?;
    let arg = PathBuf::from(std::env::var_os("BRIDGE_OS_ARG").unwrap());
    Some((role, arg))
}
