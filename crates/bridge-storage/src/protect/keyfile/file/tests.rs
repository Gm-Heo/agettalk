//! The key file on disk (Linux). Run in the container (scripts/linux-check.sh) as an ordinary
//! user; the second-account case needs the root-made fixtures and is `#[ignore]`d outside it.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use bridge_os::meta::{Kind, Violation};

use super::*;
use crate::protect::{KeyProtector, KeyPurpose};

/// A fresh 0700 folder below `AGETTALK_TEST_ROOT` (no default, see `crate::test_dir_unix`),
/// removed on drop.
struct Temp(PathBuf);

impl Temp {
    fn new() -> Temp {
        static N: AtomicU32 = AtomicU32::new(0);
        let base = PathBuf::from(
            std::env::var_os(crate::test_dir_unix::ROOT_VARIABLE)
                .expect("AGETTALK_TEST_ROOT is not set; there is no default"),
        );
        let p = base.join(format!(
            "keyfile-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Temp(p)
    }
    /// `<temp>/state/agettalk/bridge-key`, nothing of it created.
    fn key(&self) -> PathBuf {
        self.0.join("state/agettalk/bridge-key")
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::process::Command::new("chmod")
            .arg("-R")
            .arg("u+rwx")
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pass(s: &str) -> Passphrase {
    Passphrase::new(s.as_bytes()).unwrap()
}

const PASS: &str = "correct horse battery";
const NEW_PASS: &str = "another long passphrase";

fn mode(p: &Path) -> u32 {
    fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

fn chmod(p: &Path, m: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
}

fn tmp_of(key: &Path) -> PathBuf {
    key.with_file_name("bridge-key.new")
}

fn violation(e: &KeyFileError) -> Option<Violation> {
    match e {
        KeyFileError::Unsafe {
            error: DirError::Unsafe(v),
            ..
        } => Some(*v),
        _ => None,
    }
}

#[test]
fn init_creates_private_folders_and_file_that_unlock() {
    let t = Temp::new();
    let key = t.key();
    check_absent(&key).unwrap();
    // Checking creates nothing.
    assert!(!t.0.join("state").exists());
    create(&key, &pass(PASS)).unwrap();
    assert_eq!(mode(&t.0.join("state")), 0o700);
    assert_eq!(mode(key.parent().unwrap()), 0o700);
    assert_eq!(mode(&key), 0o600);
    let m = fs::symlink_metadata(&key).unwrap();
    assert_eq!(m.len(), FILE_LEN as u64);
    assert_eq!(m.nlink(), 1);
    assert!(!tmp_of(&key).exists());

    let file = KeyFile::open(&key).unwrap();
    let kek = file.unlock(&pass(PASS)).unwrap();
    let blob = kek.protect(KeyPurpose::Database, b"secret").unwrap();
    assert_eq!(
        KeyFile::open(&key)
            .unwrap()
            .unlock(&pass(PASS))
            .unwrap()
            .unprotect(KeyPurpose::Database, &blob)
            .unwrap()
            .as_slice(),
        b"secret"
    );
    let wrong = file
        .unlock(&Passphrase::existing(b"wrong passphrase").unwrap())
        .unwrap_err();
    assert!(wrong.is_rejected(), "{wrong}");
}

#[test]
fn an_existing_key_file_is_never_replaced() {
    let t = Temp::new();
    let key = t.key();
    create(&key, &pass(PASS)).unwrap();
    let before = fs::read(&key).unwrap();
    assert!(matches!(check_absent(&key), Err(KeyFileError::Exists(_))));
    assert!(matches!(
        create(&key, &pass(NEW_PASS)),
        Err(KeyFileError::Exists(_))
    ));
    assert_eq!(fs::read(&key).unwrap(), before);
    assert!(!tmp_of(&key).exists());
    // Not even by a link or a folder of that name.
    let t2 = Temp::new();
    let key2 = t2.key();
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(key2.parent().unwrap())
        .unwrap();
    symlink("/nonexistent", &key2).unwrap();
    assert!(matches!(
        create(&key2, &pass(PASS)),
        Err(KeyFileError::Exists(_))
    ));
}

#[test]
fn a_leftover_new_file_stops_both_writers_and_is_kept() {
    let t = Temp::new();
    let key = t.key();
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(key.parent().unwrap())
        .unwrap();
    fs::write(tmp_of(&key), b"left").unwrap();
    assert!(matches!(check_absent(&key), Err(KeyFileError::Leftover(_))));
    assert!(matches!(
        create(&key, &pass(PASS)),
        Err(KeyFileError::Leftover(_))
    ));
    assert!(!key.exists());
    assert_eq!(fs::read(tmp_of(&key)).unwrap(), b"left");

    fs::remove_file(tmp_of(&key)).unwrap();
    create(&key, &pass(PASS)).unwrap();
    fs::write(tmp_of(&key), b"left").unwrap();
    let before = fs::read(&key).unwrap();
    let file = KeyFile::open(&key).unwrap();
    // Found before any passphrase is asked for.
    assert!(matches!(
        file.check_no_leftover(),
        Err(KeyFileError::Leftover(_))
    ));
    let r = file.change_passphrase(&pass(PASS), &pass(NEW_PASS));
    assert!(matches!(r, Err(KeyFileError::Leftover(_))), "{r:?}");
    assert_eq!(fs::read(&key).unwrap(), before);
    assert_eq!(fs::read(tmp_of(&key)).unwrap(), b"left");
    fs::remove_file(tmp_of(&key)).unwrap();
    file.check_no_leftover().unwrap();
}

/// The file was written over in place (same inode) after it was read: not replaced either.
#[test]
fn a_file_rewritten_in_place_meanwhile_is_not_overwritten() {
    let t = Temp::new();
    let key = t.key();
    create(&key, &pass(PASS)).unwrap();
    let file = KeyFile::open(&key).unwrap();
    let ino = fs::metadata(&key).unwrap().ino();
    let other = Temp::new();
    create(&other.key(), &pass(PASS)).unwrap();
    let rewritten = fs::read(other.key()).unwrap();
    // `fs::write` truncates and writes the same file.
    fs::write(&key, &rewritten).unwrap();
    assert_eq!(fs::metadata(&key).unwrap().ino(), ino);
    let e = file
        .change_passphrase(&pass(PASS), &pass(NEW_PASS))
        .unwrap_err();
    assert!(matches!(e, KeyFileError::Changed(_)), "{e}");
    assert_eq!(fs::read(&key).unwrap(), rewritten);
    assert!(!tmp_of(&key).exists());
}

/// Removed and a new file made under the name after it was read: the old inode is held open, so
/// the new file cannot get it, and the change is refused.
#[test]
fn a_file_removed_and_made_again_meanwhile_is_not_overwritten() {
    let t = Temp::new();
    let key = t.key();
    create(&key, &pass(PASS)).unwrap();
    let file = KeyFile::open(&key).unwrap();
    let held = fs::metadata(&key).unwrap().ino();
    fs::remove_file(&key).unwrap();
    create(&key, &pass(PASS)).unwrap();
    assert_ne!(fs::metadata(&key).unwrap().ino(), held);
    let replaced = fs::read(&key).unwrap();
    let e = file
        .change_passphrase(&pass(PASS), &pass(NEW_PASS))
        .unwrap_err();
    assert!(matches!(e, KeyFileError::Changed(_)), "{e}");
    assert_eq!(fs::read(&key).unwrap(), replaced);
}

/// The daemon must never make a key file on its own (design 2.1).
#[test]
fn opening_creates_nothing() {
    let t = Temp::new();
    let key = t.key();
    assert!(matches!(
        KeyFile::open(&key),
        Err(KeyFileError::NotFound(_))
    ));
    assert!(!t.0.join("state").exists());
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(key.parent().unwrap())
        .unwrap();
    let e = KeyFile::open(&key).unwrap_err();
    assert!(matches!(e, KeyFileError::NotFound(_)), "{e}");
    assert!(e.to_string().contains("init-key"), "{e}");
    assert_eq!(fs::read_dir(key.parent().unwrap()).unwrap().count(), 0);
}

#[test]
fn changing_the_passphrase_keeps_the_kek() {
    let t = Temp::new();
    let key = t.key();
    create(&key, &pass(PASS)).unwrap();
    let blob = KeyFile::open(&key)
        .unwrap()
        .unlock(&pass(PASS))
        .unwrap()
        .protect(KeyPurpose::DeviceCa, b"device ca key")
        .unwrap();
    let ino = fs::metadata(&key).unwrap().ino();
    KeyFile::open(&key)
        .unwrap()
        .change_passphrase(&pass(PASS), &pass(NEW_PASS))
        .unwrap();
    assert_ne!(fs::metadata(&key).unwrap().ino(), ino, "replaced by rename");
    assert_eq!(mode(&key), 0o600);
    assert!(!tmp_of(&key).exists());
    let file = KeyFile::open(&key).unwrap();
    assert!(file.unlock(&pass(PASS)).unwrap_err().is_rejected());
    assert_eq!(
        file.unlock(&pass(NEW_PASS))
            .unwrap()
            .unprotect(KeyPurpose::DeviceCa, &blob)
            .unwrap()
            .as_slice(),
        b"device ca key"
    );
}

#[test]
fn a_wrong_old_passphrase_changes_nothing() {
    let t = Temp::new();
    let key = t.key();
    create(&key, &pass(PASS)).unwrap();
    let before = fs::read(&key).unwrap();
    let e = KeyFile::open(&key)
        .unwrap()
        .change_passphrase(&pass(NEW_PASS), &pass(NEW_PASS))
        .unwrap_err();
    assert!(e.is_rejected(), "{e}");
    assert_eq!(fs::read(&key).unwrap(), before);
    assert!(!tmp_of(&key).exists());
}

#[test]
fn a_file_replaced_meanwhile_is_not_overwritten() {
    let t = Temp::new();
    let key = t.key();
    create(&key, &pass(PASS)).unwrap();
    let file = KeyFile::open(&key).unwrap();
    // Another key file put in its place after it was read.
    let other = Temp::new();
    create(&other.key(), &pass(PASS)).unwrap();
    fs::rename(other.key(), &key).unwrap();
    let replaced = fs::read(&key).unwrap();
    let e = file
        .change_passphrase(&pass(PASS), &pass(NEW_PASS))
        .unwrap_err();
    assert!(matches!(e, KeyFileError::Changed(_)), "{e}");
    assert_eq!(fs::read(&key).unwrap(), replaced);
    assert!(!tmp_of(&key).exists());
}

/// Loose modes, links and wrong types are refused, and nothing is repaired.
#[test]
fn unsafe_files_are_refused_and_left_alone() {
    for m in [0o640, 0o604, 0o620, 0o602, 0o660, 0o644, 0o666] {
        let t = Temp::new();
        let key = t.key();
        create(&key, &pass(PASS)).unwrap();
        chmod(&key, m);
        let e = KeyFile::open(&key).unwrap_err();
        assert_eq!(
            violation(&e),
            Some(Violation::AccessibleByOthers { mode: m }),
            "{m:o}: {e}"
        );
        assert_eq!(mode(&key), m);
    }
    // A second name for the file.
    let t = Temp::new();
    let key = t.key();
    create(&key, &pass(PASS)).unwrap();
    fs::hard_link(&key, t.0.join("copy")).unwrap();
    let e = KeyFile::open(&key).unwrap_err();
    assert_eq!(
        violation(&e),
        Some(Violation::HardLinked { links: 2 }),
        "{e}"
    );
    // The file is a link to a valid key file.
    let t = Temp::new();
    let real = Temp::new();
    create(&real.key(), &pass(PASS)).unwrap();
    let key = t.key();
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(key.parent().unwrap())
        .unwrap();
    symlink(real.key(), &key).unwrap();
    let e = KeyFile::open(&key).unwrap_err();
    assert_eq!(
        violation(&e),
        Some(Violation::WrongKind {
            expected: Kind::File,
            found: Kind::Symlink
        }),
        "{e}"
    );
    // A FIFO (must not hang) and a folder in its place.
    fs::remove_file(&key).unwrap();
    let status = std::process::Command::new("mkfifo")
        .arg(&key)
        .status()
        .unwrap();
    assert!(status.success());
    let e = KeyFile::open(&key).unwrap_err();
    assert!(
        matches!(violation(&e), Some(Violation::WrongKind { .. })),
        "{e}"
    );
    fs::remove_file(&key).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&key).unwrap();
    let e = KeyFile::open(&key).unwrap_err();
    assert!(
        matches!(violation(&e), Some(Violation::WrongKind { .. })),
        "{e}"
    );
    // Wrong size.
    let t = Temp::new();
    let key = t.key();
    create(&key, &pass(PASS)).unwrap();
    let mut bytes = fs::read(&key).unwrap();
    bytes.push(0);
    fs::write(&key, &bytes).unwrap();
    assert!(matches!(
        KeyFile::open(&key),
        Err(KeyFileError::Format(_, FormatError::Length(98)))
    ));
}

#[test]
fn unsafe_folders_are_refused_and_left_alone() {
    // The key folder itself must be private.
    // (Group or other write is caught earlier, by the rule for every folder on the way.)
    for m in [0o750, 0o705, 0o710, 0o701, 0o755] {
        let t = Temp::new();
        let key = t.key();
        create(&key, &pass(PASS)).unwrap();
        let folder = key.parent().unwrap();
        chmod(folder, m);
        let e = KeyFile::open(&key).unwrap_err();
        assert_eq!(
            violation(&e),
            Some(Violation::AccessibleByOthers { mode: m }),
            "{m:o}: {e}"
        );
        assert!(matches!(
            check_absent(&key),
            Err(KeyFileError::Unsafe { .. })
        ));
        assert_eq!(mode(folder), m);
    }
    // A folder above it that others may write to.
    for m in [0o777, 0o775, 0o757] {
        let t = Temp::new();
        let key = t.key();
        create(&key, &pass(PASS)).unwrap();
        let above = t.0.join("state");
        chmod(&above, m);
        let e = KeyFile::open(&key).unwrap_err();
        assert_eq!(
            violation(&e),
            Some(Violation::WritableByOthers { mode: m }),
            "{m:o}: {e}"
        );
        // init-key does not write into it either.
        fs::remove_file(&key).unwrap();
        assert!(matches!(
            create(&key, &pass(PASS)),
            Err(KeyFileError::Unsafe { .. })
        ));
        assert!(!key.exists());
        assert_eq!(mode(&above), m);
    }
    // An existing, loose key folder is refused by init-key, not tightened.
    let t = Temp::new();
    let key = t.key();
    fs::DirBuilder::new()
        .mode(0o755)
        .recursive(true)
        .create(key.parent().unwrap())
        .unwrap();
    chmod(key.parent().unwrap(), 0o755);
    assert!(matches!(
        create(&key, &pass(PASS)),
        Err(KeyFileError::Unsafe { .. })
    ));
    assert!(!key.exists());
    assert_eq!(mode(key.parent().unwrap()), 0o755);
}

#[test]
fn links_in_the_path_are_refused() {
    let real = Temp::new();
    create(&real.key(), &pass(PASS)).unwrap();
    let t = Temp::new();
    // `<t>/state` -> `<real>/state`: the key would be found through the link.
    symlink(real.0.join("state"), t.0.join("state")).unwrap();
    let key = t.key();
    assert!(key.exists());
    let e = KeyFile::open(&key).unwrap_err();
    assert!(
        matches!(
            e,
            KeyFileError::Unsafe {
                error: DirError::Link,
                ..
            }
        ),
        "{e}"
    );
    assert!(matches!(
        create(&key, &pass(NEW_PASS)),
        Err(KeyFileError::Unsafe {
            error: DirError::Link,
            ..
        })
    ));
}

#[test]
fn only_absolute_plain_paths() {
    for bad in [
        "bridge-key",
        "state/agettalk/bridge-key",
        "/bridge-key",
        "/",
        "/tmp/../tmp/agettalk/bridge-key",
        "/tmp/./agettalk/bridge-key",
        "/tmp/agettalk/bridge-key/",
        "/tmp/agettalk/.",
    ] {
        let p = Path::new(bad);
        assert!(
            matches!(KeyFile::open(p), Err(KeyFileError::BadPath(_))),
            "{bad}"
        );
        assert!(
            matches!(create(p, &pass(PASS)), Err(KeyFileError::BadPath(_))),
            "{bad}"
        );
    }
}

/// A key file owned by another account, in a folder of ours (the fixtures of
/// scripts/linux-check/Dockerfile).
#[test]
#[ignore = "needs the second-account fixtures of the linux-check container"]
fn another_accounts_file_is_refused() {
    let fixtures = PathBuf::from(
        std::env::var_os("AGETTALK_OS_FIXTURES").expect("AGETTALK_OS_FIXTURES is not set"),
    );
    let other: u32 = std::env::var("AGETTALK_OS_OTHER_UID")
        .expect("AGETTALK_OS_OTHER_UID is not set")
        .parse()
        .unwrap();
    let mixed = fixtures.join("mine-mixed");
    for (name, uid) in [("foreign-file", other), ("root-file", 0)] {
        let e = KeyFile::open(&mixed.join(name)).unwrap_err();
        assert_eq!(violation(&e), Some(Violation::Owner { uid }), "{name}: {e}");
    }
    // A key folder owned by another account (even if we could reach it).
    let e = KeyFile::open(&fixtures.join("foreign-0755/bridge-key")).unwrap_err();
    assert_eq!(violation(&e), Some(Violation::Owner { uid: other }), "{e}");
}

/// A failed folder flush is never a success: after the rename it is `NotConfirmed` (the new file
/// is in place, nothing is left behind), and a new folder whose parent was not flushed is removed
/// again, so that the next attempt makes and flushes it anew (S3 review 4 and 7).
#[test]
fn failed_folder_flushes_are_not_confirmed() {
    use bridge_os::test_hooks::{clear, fail_sync_after};
    let t = Temp::new();
    let key = t.key();
    create(&key, &pass(PASS)).unwrap();
    let file = KeyFile::open(&key).unwrap();
    fail_sync_after(0);
    let e = file
        .change_passphrase(&pass(PASS), &pass(NEW_PASS))
        .unwrap_err();
    assert!(!clear());
    assert!(
        matches!(
            e,
            KeyFileError::NotConfirmed {
                error: DirError::NotFlushed(_),
                ..
            }
        ),
        "{e}"
    );
    KeyFile::open(&key)
        .unwrap()
        .unlock(&pass(NEW_PASS))
        .unwrap();
    assert!(!tmp_of(&key).exists());

    let t = Temp::new();
    let key = t.key();
    fail_sync_after(0);
    assert!(create(&key, &pass(PASS)).is_err());
    assert!(!clear());
    assert!(!t.0.join("state").exists(), "an unflushed folder was kept");
    create(&key, &pass(PASS)).unwrap();
}
