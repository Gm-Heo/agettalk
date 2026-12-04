//! The one place where tests of this crate and of the daemon get a data directory and a registry
//! key. Only compiled with `test-hooks`, which no release build can have.
//!
//! * The directory is below `AGETTALK_TEST_ROOT`. **There is no default.** Without it, or if it is
//!   not safe, the test fails: the store refuses a loose place such as the temp directory, and
//!   nothing may fall back to the system drive.
//! * **It must not be on the system drive.** That is checked before anything is created. It
//!   compares the volumes too, so it also refuses another letter for the system volume and a
//!   `subst` of a folder on it. The checks of the store refuse every other `subst`, and links and
//!   mounted folders in the path, also before anything is created behind them. **Not detected:**
//!   another partition of the same disk, and a virtual disk whose file is on the system drive.
//! * The registry key is `HKCU\Software\AGETTALK-Test-<32 hex digits>`, and each [`TestRoot`] has
//!   its own. Nothing here can name the real `Software\AGETTALK`.
//!
//! Both have the same random name, and dropping the [`TestRoot`] deletes exactly these two. What
//! a killed test leaves behind is never guessed or cleaned up by another one.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bridge_security::rng::random_bytes;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteTreeW};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

use crate::acl::{self, CheckedDir};
use crate::record::{RecordRoot, reg};

/// The variable that names the folder for all test directories.
pub const ROOT_VARIABLE: &str = "AGETTALK_TEST_ROOT";
pub(crate) const KEY_PREFIX: &str = "AGETTALK-Test-";

/// The key protector of tests, the same as on Linux and macOS (`test_support_unix`): here the
/// real DPAPI of this user.
pub fn protector() -> std::sync::Arc<dyn crate::protect::KeyProtector> {
    crate::protect::platform_protector().expect("DPAPI is always there on Windows")
}

/// A private directory, made by the production code, and the name of a registry key, which does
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
        "{ROOT_VARIABLE} is not set. There is no default on purpose. {HOW_TO_SET}"
    ))?;
    let base = PathBuf::from(base);
    let real = |c: std::path::Component| c.as_os_str().eq_ignore_ascii_case("AGETTALK");
    if !base.is_absolute() || base.components().any(real) {
        return Err(format!(
            "{ROOT_VARIABLE} must be an absolute path without a folder named AGETTALK"
        ));
    }
    Ok(base)
}

const HOW_TO_SET: &str = "Set it to a folder at the root of a local NTFS drive that is not the \
                          system drive, and that other users cannot change. For example, in Git \
                          Bash: export AGETTALK_TEST_ROOT='D:\\agettalk-tests', or in \
                          PowerShell: $env:AGETTALK_TEST_ROOT='D:\\agettalk-tests' (see \
                          docs/INSTALL.md)";

/// Refuse a base on the system drive. See the module docs for what this does not detect.
/// `root` returns the real path of a drive's root. Creates nothing.
fn check_drive(
    base: &Path,
    system: char,
    root: impl Fn(char) -> io::Result<Vec<u16>>,
) -> Result<(), String> {
    let text = base.to_string_lossy();
    let mut chars = text.chars();
    let drive = chars.next().filter(char::is_ascii_alphabetic);
    let Some(drive) = drive.filter(|_| chars.as_str().starts_with(r":\")) else {
        return Err(format!(
            "{ROOT_VARIABLE} must look like X:\\folder. {HOW_TO_SET}"
        ));
    };
    let refused = || {
        format!("{ROOT_VARIABLE} is on the system drive, which tests must never use. {HOW_TO_SET}")
    };
    if drive.eq_ignore_ascii_case(&system) {
        return Err(refused());
    }
    let real = |drive| {
        let failed = |e| format!("cannot check drive {drive}: for {ROOT_VARIABLE}: {e}");
        root(drive).map_err(failed)
    };
    if real(drive)?.starts_with(&real(system)?) {
        return Err(refused());
    }
    Ok(())
}

/// The drive that Windows itself is on. Asks Windows, because a variable could be wrong.
#[allow(unsafe_code)]
fn system_drive() -> Result<char, String> {
    let mut buf = [0u16; 261];
    // SAFETY: `buf` is writable for the given number of UTF-16 units.
    let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    let drive = u8::try_from(buf[0]).ok().map(char::from);
    drive
        .filter(|d| (1..buf.len()).contains(&(len as usize)) && d.is_ascii_alphabetic())
        .ok_or("cannot find the system drive".into())
}

fn is_name(name: &str) -> bool {
    name.len() == 32 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl TestRoot {
    #[expect(
        clippy::new_without_default,
        reason = "it creates a directory, so it must be explicit"
    )]
    pub fn new() -> Self {
        // Everything here is checked before anything is created.
        let base = base(std::env::var_os(ROOT_VARIABLE))
            .and_then(|base| {
                check_drive(&base, system_drive()?, acl::real_drive_root)?;
                Ok(base)
            })
            .unwrap_or_else(|e| panic!("{e}"));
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

    /// The name of this test's key below `HKCU\Software`.
    pub fn key_name(&self) -> String {
        format!("{KEY_PREFIX}{}", self.name)
    }

    /// A record root below this test's own key. Give it to child processes explicitly, along with
    /// the data directory.
    pub fn record_root(&self) -> String {
        format!(r"Software\{}\Bridge\Rollback", self.key_name())
    }

    pub fn join(&self, rel: &str) -> PathBuf {
        self.path().join(rel)
    }

    /// Delete exactly this directory. Does not follow links inside it. A storage worker releases
    /// its files shortly after its handle was dropped, so this tries again for a while.
    fn delete_directory(&self) -> Result<(), String> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match self.try_delete_directory() {
                Err(_) if is_name(&self.name) && attempt < 200 => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                result => return result,
            }
        }
    }

    fn try_delete_directory(&self) -> Result<(), String> {
        let path = self.path();
        let ours = is_name(&self.name)
            && path.file_name() == Some(self.name.as_ref())
            && path.parent() == Some(self.base.as_path());
        if !ours {
            return Err("it is not the directory of this test".into());
        }
        // A link that took its place is not this directory either.
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() && !m.is_symlink() => {
                fs::remove_dir_all(&path).map_err(|e| e.to_string())
            }
            Ok(_) => Err("it is not a directory any more".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Delete exactly this key and everything below it, if it exists.
    #[allow(unsafe_code)]
    fn delete_key(&self) -> Result<(), String> {
        let name = self.key_name();
        if !name.strip_prefix(KEY_PREFIX).is_some_and(is_name) {
            return Err("it is not the key of this test".into());
        }
        let path = format!(r"Software\{name}");
        let path: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
        // SAFETY: the path is NUL-terminated and outlives the call, and the parent is predefined.
        match unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, path.as_ptr()) } {
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
            code => Err(format!("error {code}")),
        }
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        // The name of the test, unless it uses other threads.
        let thread = std::thread::current();
        let test = thread.name().unwrap_or("?");
        // The directory first: once it is gone, no store that could write the key is open.
        if let Err(e) = self.delete_directory() {
            eprintln!("LEFT BEHIND by {test}: {}: {e}", self.path().display());
        }
        if let Err(e) = self.delete_key() {
            let key = self.key_name();
            eprintln!(r"LEFT BEHIND by {test}: HKCU\Software\{key}: {e}");
        }
    }
}

/// Everything stored for one data directory in the registry, exactly as it was.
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

const SLOTS: [&str; 2] = ["A", "B"];

/// The record of one data directory, below the key of a test only. `data` must exist.
fn record_key(data: &Path, record_root: &str, create: bool) -> Option<reg::Key> {
    let root = RecordRoot::parse(record_root).unwrap();
    assert!(root.is_for_tests(), "only keys of tests");
    let id = CheckedDir::prepare(data).unwrap().path_id();
    reg::walk(&root, &id, &acl::current_user().unwrap(), create).unwrap()
}

/// Read the record of `data`, for example to put it back later, as a restored registry would.
pub fn save_record(data: &Path, record_root: &str) -> SavedRecord {
    let Some(key) = record_key(data, record_root, false) else {
        return SavedRecord([None, None]);
    };
    SavedRecord(SLOTS.map(|name| match key.value(name, 64 * 1024) {
        Ok(reg::Value::Data { data, .. }) => Some(data),
        Ok(reg::Value::Absent) => None,
        _ => panic!("cannot read the record of a test"),
    }))
}

/// Put exactly this back. An absent value is deleted.
pub fn restore_record(data: &Path, record_root: &str, saved: &SavedRecord) {
    let key = record_key(data, record_root, true).unwrap();
    for (name, value) in SLOTS.iter().zip(&saved.0) {
        match value {
            Some(value) => key.set_value(name, value).unwrap(),
            None => key.delete_value(name).unwrap(),
        }
    }
    key.flush().unwrap();
}

/// Replace one stored value of the record with these bytes.
pub fn plant_record(data: &Path, record_root: &str, slot: usize, value: &[u8]) {
    let key = record_key(data, record_root, true).unwrap();
    key.set_value(SLOTS[slot], value).unwrap();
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
    use crate::record::RecordRoot;

    /// A missing variable never falls back to anything, and neither does one that could name the
    /// real directory. The message says what to set.
    #[test]
    fn a_missing_or_wrong_test_root_is_never_replaced_by_a_default() {
        for missing in [None, Some(OsString::new())] {
            let e = base(missing).unwrap_err();
            assert!(e.contains(ROOT_VARIABLE) && e.contains("no default"), "{e}");
        }
        for bad in [
            "relative",
            r"C:\Users\x\AppData\Local\AGETTALK",
            r"D:\agettalk\x",
        ] {
            assert!(base(Some(bad.into())).is_err(), "{bad}");
        }
        let good = r"D:\agettalk-tests";
        assert_eq!(base(Some(good.into())), Ok(PathBuf::from(good)));
        let missing = base(None).unwrap_err();
        assert!(missing.contains(r"export AGETTALK_TEST_ROOT='D:\agettalk-tests'"));
    }

    /// Nothing on the system drive is ever accepted, also not through another letter that only
    /// looks like another drive. The message says what to set instead.
    #[test]
    fn a_test_root_on_the_system_drive_is_refused_before_anything_is_created() {
        let volume = |id: u8, rest: &str| -> Vec<u16> {
            let path = format!(r"\\?\Volume{{0000000{id}-0000-0000-0000-000000000000}}\{rest}");
            path.encode_utf16().collect()
        };
        // D is another volume, E another letter for the system volume, F a `subst` of a folder
        // on it, and G a drive that cannot be checked.
        let root = |drive| match drive {
            'C' | 'E' => Ok(volume(1, "")),
            'D' => Ok(volume(2, "")),
            'F' => Ok(volume(1, "folder")),
            _ => Err(io::ErrorKind::NotFound.into()),
        };
        let check = |path: &str| check_drive(Path::new(path), 'C', root);
        assert_eq!(check(r"D:\tests"), Ok(()));
        for system in [r"C:\agettalk-tests", r"c:\x\y", r"E:\x", r"F:\x"] {
            let e = check(system).unwrap_err();
            assert!(
                e.contains("system drive") && e.contains(r"='D:\agettalk-tests'"),
                "{e}"
            );
        }
        for bad in [r"G:\x", r"\\?\C:\x", r"\\server\share\x", "C:x"] {
            assert!(check(bad).is_err(), "{bad}");
        }

        // The real one, with the real system drive. Nothing is created: this only checks a path.
        let system = system_drive().unwrap();
        let name = random_bytes::<16>().unwrap();
        let name: String = name.iter().map(|b| format!("{b:02x}")).collect();
        let path = PathBuf::from(format!(r"{system}:\{name}"));
        let real = acl::real_drive_root;
        assert!(check_drive(&path, system, real).is_err());
        assert!(!path.exists());
        // With a wrong letter for the system drive, the volumes alone refuse it.
        let same_volume = |_| real(system);
        assert!(check_drive(Path::new(r"D:\x"), system, same_volume).is_err());
        let this = base(std::env::var_os(ROOT_VARIABLE)).unwrap();
        assert_eq!(check_drive(&this, system, real), Ok(()));
    }

    /// Each test has names of its own, below its own test key. Only these are deleted.
    #[test]
    fn each_test_root_is_unique_and_removes_only_its_own_names() {
        let (a, b) = (TestRoot::new(), TestRoot::new());
        assert_ne!(a.name, b.name);
        assert!(a.path().is_dir() && !a.data().exists());
        for root in [&a, &b] {
            assert!(is_name(&root.name));
            let record = root.record_root();
            assert!(record.starts_with(r"Software\AGETTALK-Test-"), "{record}");
            assert!(record.contains(&root.name));
            RecordRoot::parse(&record).unwrap();
        }
        let (gone, kept) = (a.path(), b.path());
        drop(a);
        assert!(!gone.exists() && kept.is_dir());

        // A name that is not exactly ours is refused before anything is deleted.
        let keep = kept.join("keep");
        fs::create_dir(&keep).unwrap();
        for name in ["", ".", "..", "keep", "0123", &"A".repeat(32)] {
            let wrong = TestRoot {
                base: kept.clone(),
                name: name.into(),
            };
            assert!(wrong.delete_directory().is_err(), "{name}");
            assert!(wrong.delete_key().is_err(), "{name}");
            std::mem::forget(wrong);
        }
        assert!(keep.is_dir());
    }

    /// No test of these two crates may use the old places again by mistake: the temp directory
    /// (the store will refuse it) and a default on the system drive.
    #[test]
    fn no_fixture_uses_the_temp_directory_or_the_old_default() {
        let here = Path::new(env!("CARGO_MANIFEST_DIR"));
        let crates = here.parent().unwrap();
        // Written in parts, so that this file does not match.
        let banned = [concat!("temp", "_dir("), concat!("agettalk", "-tests\")")];
        let mut seen = 0;
        for dir in [
            "bridge-storage/src",
            "bridge-daemon/src",
            "bridge-daemon/tests",
        ] {
            for file in rust_files(&crates.join(dir)) {
                let text = fs::read_to_string(&file).unwrap();
                for word in banned {
                    assert!(!text.contains(word), "{word:?} in {}", file.display());
                }
                seen += 1;
            }
        }
        assert!(seen >= 15, "only {seen} files were checked");
    }
}
