//! Linux and macOS tests of this crate: a private folder of their own below `AGETTALK_TEST_ROOT`.
//! **There is no default** (the Windows `test_support` rule): the store's checks refuse a folder
//! that others may write to, so the shared temporary folder is never used, and a missing variable
//! fails the test instead of falling back to anything.
//!
//! The variable must name an existing folder, owned by this account or root and writable by
//! nobody else, on a path without links (scripts/linux-check sets `/work/agettalk-tests`).

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use bridge_security::rng::random_bytes;

pub(crate) const ROOT_VARIABLE: &str = "AGETTALK_TEST_ROOT";

/// A new 0700 folder with a random name below the test root. Removed with everything in it on
/// drop, after giving the owner back full access to whatever a test made read-only.
#[derive(Debug)]
pub(crate) struct TestDir(PathBuf);

impl TestDir {
    pub(crate) fn new() -> TestDir {
        bridge_os::test_hooks::private_umask();
        let base = std::env::var_os(ROOT_VARIABLE)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| {
                panic!(
                    "{ROOT_VARIABLE} is not set to an absolute path. There is no default on \
                     purpose: set it to a private folder (0700, no links on its path)"
                )
            });
        let name: String = random_bytes::<16>()
            .expect("the OS RNG failed")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let p = base.join(name);
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        TestDir(p)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    pub(crate) fn join(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        // `chmod -R` ignores links met during the walk, so nothing outside this folder changes.
        let _ = std::process::Command::new("chmod")
            .arg("-R")
            .arg("u+rwx")
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}
