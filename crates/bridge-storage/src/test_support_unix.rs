//! Linux and macOS: the one place where tests of this crate and of the daemon get a data
//! directory and a record root, with the same API as the Windows `test_support`. Only compiled
//! with `test-hooks`, which no release build can have.
//!
//! * The directory is below `AGETTALK_TEST_ROOT`. **There is no default.** Without it, or if it is
//!   not safe (owned by root or this account, writable by nobody else, no links on its path), the
//!   test fails: the store refuses a loose place such as `/tmp` itself.
//! * The record root is `<test folder>/AGETTALK-Test-<32 hex digits>/Rollback`, next to the data
//!   directory and outside it. Nothing here can name the real record folder: a test build accepts
//!   only roots with a name that starts with `AGETTALK-Test-` (`RecordRoot::is_for_tests`).
//!
//! Dropping the [`TestRoot`] deletes its folder, the records included. What a killed test leaves
//! behind is never guessed or cleaned up by another one.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bridge_security::rng::random_bytes;
use zeroize::Zeroizing;

use crate::acl_unix::CheckedDir;
use crate::protect::{KEK_LEN, KeyProtector, WrappedKek};
use crate::record::files::{self, Value};
use crate::record::{RecordRoot, SlotBackend, SlotName};

/// The variable that names the folder for all test directories.
pub const ROOT_VARIABLE: &str = "AGETTALK_TEST_ROOT";
pub(crate) const KEY_PREFIX: &str = "AGETTALK-Test-";

/// The key protector of tests: a fixed key-encryption key, the same in every process, so that a
/// child process can open what its parent made. Never in a build that ships (`test-hooks`).
pub fn protector() -> Arc<dyn KeyProtector> {
    Arc::new(WrappedKek::new(Zeroizing::new([0x5a; KEK_LEN])))
}

/// A private directory, made by the production code, and the name of a record root, which does
/// not exist yet. Both are deleted when this is dropped, so it must outlive every store in it.
#[derive(Debug)]
pub struct TestRoot {
    base: PathBuf,
    /// 32 lowercase hex digits.
    name: String,
}

/// Where the test directories go. `variable` is the value of [`ROOT_VARIABLE`].
fn base(variable: Option<OsString>) -> Result<PathBuf, String> {
    let base = variable.filter(|v| !v.is_empty()).ok_or(format!(
        "{ROOT_VARIABLE} is not set. There is no default on purpose. Set it to a private folder \
         (owned by you or root, writable by nobody else, no links on its path), for example \
         export AGETTALK_TEST_ROOT=/work/agettalk-tests"
    ))?;
    let base = PathBuf::from(base);
    let real = |c: std::path::Component| {
        c.as_os_str()
            .to_str()
            .is_some_and(|n| n.eq_ignore_ascii_case("agettalk"))
    };
    if !base.is_absolute() || base.components().any(real) {
        return Err(format!(
            "{ROOT_VARIABLE} must be an absolute path without a folder named agettalk"
        ));
    }
    Ok(base)
}

fn is_name(name: &str) -> bool {
    name.len() == 32 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The record root of the test folder `root` (`<base>/<32 hex digits>`).
fn record_root_in(root: &Path) -> String {
    let name = root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| is_name(n))
        .unwrap_or("00000000000000000000000000000000");
    root.join(format!("{KEY_PREFIX}{name}"))
        .join("Rollback")
        .to_string_lossy()
        .into_owned()
}

/// The record root of the [`TestRoot`] that `dir` is in, found by its 32 hex digits. For a path
/// outside every test root, a root of tests that does not exist (only for paths that are refused
/// before the record is used).
pub fn record_root_of(dir: &Path) -> String {
    let named = |p: &&Path| p.file_name().and_then(|n| n.to_str()).is_some_and(is_name);
    match dir.ancestors().find(named) {
        Some(root) => record_root_in(root),
        None => record_root_in(Path::new("/nonexistent-agettalk-test-root")),
    }
}

impl TestRoot {
    #[expect(
        clippy::new_without_default,
        reason = "it creates a directory, so it must be explicit"
    )]
    pub fn new() -> Self {
        bridge_os::test_hooks::private_umask();
        let base = base(std::env::var_os(ROOT_VARIABLE)).unwrap_or_else(|e| panic!("{e}"));
        let name = random_bytes::<16>().expect("the OS RNG failed");
        let name = name.iter().map(|b| format!("{b:02x}")).collect();
        let root = Self { base, name };
        if let Err(e) = CheckedDir::prepare(&root.path()) {
            panic!("{ROOT_VARIABLE} is not a safe folder; choose another one: {e}");
        }
        root
    }

    /// The private directory. It exists and is empty.
    pub fn path(&self) -> PathBuf {
        self.base.join(&self.name)
    }

    /// Where a test should put its store. It does not exist yet.
    pub fn data(&self) -> PathBuf {
        self.path().join("data")
    }

    /// The name of this test's own folder in the record root path.
    pub fn key_name(&self) -> String {
        format!("{KEY_PREFIX}{}", self.name)
    }

    /// A record root of this test only, outside the data directory. Give it to child processes
    /// explicitly, along with the data directory.
    pub fn record_root(&self) -> String {
        record_root_in(&self.path())
    }

    pub fn join(&self, rel: &str) -> PathBuf {
        self.path().join(rel)
    }

    /// Delete exactly this directory, after giving the owner back full access to whatever a test
    /// made read-only. Does not follow links inside it.
    fn delete_directory(&self) -> Result<(), String> {
        let path = self.path();
        let ours = is_name(&self.name)
            && path.file_name() == Some(self.name.as_ref())
            && path.parent() == Some(self.base.as_path());
        if !ours {
            return Err("it is not the directory of this test".into());
        }
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() && !m.is_symlink() => {
                // `chmod -R` ignores links met during the walk, so nothing outside changes.
                let _ = std::process::Command::new("chmod")
                    .arg("-R")
                    .arg("u+rwx")
                    .arg(&path)
                    .status();
                fs::remove_dir_all(&path).map_err(|e| e.to_string())
            }
            Ok(_) => Err("it is not a directory any more".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let thread = std::thread::current();
        let test = thread.name().unwrap_or("?");
        if let Err(e) = self.delete_directory() {
            eprintln!("LEFT BEHIND by {test}: {}: {e}", self.path().display());
        }
    }
}

/// Everything stored for one data directory, exactly as it was.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SavedRecord([Option<Vec<u8>>; 2]);

impl SavedRecord {
    pub fn is_empty(&self) -> bool {
        self.0 == [None, None]
    }

    /// The stored bytes of slot `A` (0) or `B` (1), if there were any.
    pub fn slot(&self, slot: usize) -> Option<&[u8]> {
        self.0[slot].as_deref()
    }
}

const SLOTS: [SlotName; 2] = [SlotName::A, SlotName::B];

/// The record folder of one data directory, below the root of a test only. `data` must exist.
fn record_dir(data: &Path, record_root: &str, create: bool) -> Option<files::SlotDir> {
    let root = RecordRoot::parse(record_root).unwrap();
    assert!(root.is_for_tests(), "only roots of tests");
    let id = CheckedDir::prepare(data).unwrap().path_id();
    let me = bridge_os::ids::current_uid();
    files::locate(&root, &id, me, create).unwrap()
}

/// Read the record of `data`, for example to put it back later, as a restored backup would.
pub fn save_record(data: &Path, record_root: &str) -> SavedRecord {
    let Some(dir) = record_dir(data, record_root, false) else {
        return SavedRecord([None, None]);
    };
    SavedRecord(SLOTS.map(|slot| match dir.read(slot, 64 * 1024) {
        Ok(Value::Data(data)) => Some(data),
        Ok(Value::Absent) => None,
        other => panic!("cannot read the record of a test: {other:?}"),
    }))
}

/// Put exactly this back, and flush it. An absent value is deleted.
pub fn restore_record(data: &Path, record_root: &str, saved: &SavedRecord) {
    let dir = record_dir(data, record_root, true).unwrap();
    for (slot, value) in SLOTS.iter().zip(&saved.0) {
        match value {
            Some(value) => dir.write(*slot, value).unwrap(),
            None => dir.remove(*slot).unwrap(),
        }
    }
    dir.flush_slots().unwrap();
}

/// Replace one stored value of the record with these bytes.
pub fn plant_record(data: &Path, record_root: &str, slot: usize, value: &[u8]) {
    let dir = record_dir(data, record_root, true).unwrap();
    dir.write(SLOTS[slot], value).unwrap();
}

/// Every Rust file below `dir`.
pub fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(rust_files(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A missing variable never falls back to anything, and neither does one that could name the
    /// real directory.
    #[test]
    fn a_missing_or_wrong_test_root_is_never_replaced_by_a_default() {
        for missing in [None, Some(OsString::new())] {
            let e = base(missing).unwrap_err();
            assert!(e.contains(ROOT_VARIABLE) && e.contains("no default"), "{e}");
        }
        for bad in ["relative", "/home/x/.local/share/agettalk", "/x/AGETTALK/y"] {
            assert!(base(Some(bad.into())).is_err(), "{bad}");
        }
        let good = "/work/agettalk-tests";
        assert_eq!(base(Some(good.into())), Ok(PathBuf::from(good)));
    }

    /// Each test has names of its own, and a record root that only a test build accepts. Only
    /// its own folder is deleted.
    #[test]
    fn each_test_root_is_unique_and_removes_only_its_own_names() {
        let (a, b) = (TestRoot::new(), TestRoot::new());
        assert_ne!(a.name, b.name);
        assert!(a.path().is_dir() && !a.data().exists());
        for root in [&a, &b] {
            let record = root.record_root();
            assert!(
                record.starts_with(&*root.path().to_string_lossy()),
                "{record}"
            );
            assert!(record.contains(&root.key_name()), "{record}");
            assert!(!record.starts_with(&*root.data().to_string_lossy()));
            assert!(RecordRoot::parse(&record).unwrap().is_for_tests());
            assert_eq!(record_root_of(&root.data().join("store")), record);
        }
        let (gone, kept) = (a.path(), b.path());
        drop(a);
        assert!(!gone.exists() && kept.is_dir());

        let keep = kept.join("keep");
        fs::create_dir(&keep).unwrap();
        for name in ["", ".", "..", "keep", "0123", &"A".repeat(32)] {
            let wrong = TestRoot {
                base: kept.clone(),
                name: name.into(),
            };
            assert!(wrong.delete_directory().is_err(), "{name}");
            std::mem::forget(wrong);
        }
        assert!(keep.is_dir());
    }
}
