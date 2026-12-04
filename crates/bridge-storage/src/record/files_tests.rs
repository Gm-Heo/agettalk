//! The Linux and macOS slot files (design unix-bridge.md 2.3), on real folders below
//! `AGETTALK_TEST_ROOT`. The rules of the record itself are tested through the store and `recover`
//! (`store::tests`, `store::recovery::tests`), which run here too.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use bridge_os::test_hooks;

use super::*;
use crate::acl_unix::CheckedDir;
use crate::test_dir_unix::TestDir;

struct Place {
    t: TestDir,
    root: RecordRoot,
    id: PathId,
}

impl Place {
    fn new() -> Place {
        let t = TestDir::new();
        let id = CheckedDir::prepare(&t.join("data")).unwrap().path_id();
        let root = t.join("AGETTALK-Test-files/Rollback");
        let root = RecordRoot::parse(root.to_str().unwrap()).unwrap();
        Place { t, root, id }
    }

    fn locate(&self, create: bool) -> Result<Option<SlotDir>, RecordError> {
        locate(&self.root, &self.id, bridge_os::ids::current_uid(), create)
    }

    fn open(&self) -> SlotDir {
        self.locate(true).unwrap().unwrap()
    }

    /// The record folder of this place.
    fn folder(&self) -> PathBuf {
        self.root.path().join(self.id.to_string())
    }

    fn slot(&self, name: &str) -> PathBuf {
        self.folder().join(name)
    }
}

fn mode(p: &Path) -> u32 {
    fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

fn chmod(p: &Path, m: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
}

fn data(v: Value) -> Vec<u8> {
    match v {
        Value::Data(d) => d,
        other => panic!("{other:?}"),
    }
}

const EPERM: u32 = errno::EPERM as u32;

/// Nothing exists until the first write, which makes private folders and files. A value replaces
/// the old one whole, and the folder holds nothing else afterwards.
#[test]
fn slots_are_private_files_that_are_replaced_whole() {
    let p = Place::new();
    assert!(p.locate(false).unwrap().is_none());
    assert!(
        !p.t.join("AGETTALK-Test-files").exists(),
        "looking created something"
    );

    let s = p.open();
    for dir in [
        p.t.join("AGETTALK-Test-files"),
        p.root.path().into(),
        p.folder(),
    ] {
        assert_eq!(mode(&dir), 0o700, "{}", dir.display());
    }
    assert_eq!(s.read(SlotName::A, 64).unwrap(), Value::Absent);
    s.write(SlotName::A, b"first").unwrap();
    s.write(SlotName::A, b"second value").unwrap();
    s.write(SlotName::B, b"b").unwrap();
    s.flush_slots().unwrap();
    assert_eq!(data(s.read(SlotName::A, 64).unwrap()), b"second value");
    assert_eq!(data(s.read(SlotName::B, 64).unwrap()), b"b");
    assert_eq!(mode(&p.slot("A")), 0o600);
    assert!(!p.slot("A.tmp").exists() && !p.slot("B.tmp").exists());
    assert!(s.holds_only_slots().unwrap());
    // At the limit, and above it, which is never read.
    assert_eq!(data(s.read(SlotName::A, 12).unwrap()), b"second value");
    assert_eq!(s.read(SlotName::A, 11).unwrap(), Value::TooLarge);

    // Found again from the top.
    let again = p.locate(false).unwrap().unwrap();
    assert_eq!(data(again.read(SlotName::B, 64).unwrap()), b"b");
    s.remove(SlotName::B).unwrap();
    s.remove(SlotName::B).unwrap();
    s.flush_slots().unwrap();
    assert_eq!(again.read(SlotName::B, 64).unwrap(), Value::Absent);
    assert_eq!(
        SlotDir::display_name(&p.root, &p.id),
        p.folder().to_string_lossy()
    );
}

/// A leftover `<slot>.tmp` is never read, and the next write replaces it. Any other name makes
/// the folder one that `FORGET` does not delete.
#[test]
fn leftovers_are_never_read_and_strangers_are_noticed() {
    let p = Place::new();
    let s = p.open();
    fs::write(p.slot("A.tmp"), b"half").unwrap();
    assert_eq!(s.read(SlotName::A, 64).unwrap(), Value::Absent);
    assert!(s.holds_only_slots().unwrap());
    s.write(SlotName::A, b"whole").unwrap();
    assert_eq!(data(s.read(SlotName::A, 64).unwrap()), b"whole");
    assert!(!p.slot("A.tmp").exists());
    fs::write(p.slot("C"), b"").unwrap();
    assert!(!s.holds_only_slots().unwrap());
}

/// A slot that is a link, a loose file, a file with a second name, or a file of someone else's
/// rules is an error, never a value or "absent". A slot of another kind is kept and read as such.
#[test]
fn unsafe_slots_are_errors_and_other_kinds_are_kept() {
    let p = Place::new();
    let s = p.open();
    s.write(SlotName::A, b"value").unwrap();
    let outside = p.t.join("outside");
    fs::write(&outside, b"value").unwrap();
    chmod(&outside, 0o600);

    // A link, found from the top and through the open folder.
    symlink(&outside, p.slot("B")).unwrap();
    assert!(matches!(p.locate(false), Err(RecordError::Link(_))));
    assert_eq!(s.read(SlotName::B, 64), Err(errno::ELOOP as u32));
    fs::remove_file(p.slot("B")).unwrap();

    // Readable by others.
    chmod(&p.slot("A"), 0o640);
    let e = p.locate(false).unwrap_err();
    assert!(matches!(e, RecordError::Permissions { .. }), "{e}");
    assert_eq!(s.read(SlotName::A, 64), Err(EPERM));
    chmod(&p.slot("A"), 0o600);

    // A second name.
    let other = p.t.join("second-name");
    fs::hard_link(p.slot("A"), &other).unwrap();
    assert!(matches!(
        p.locate(false),
        Err(RecordError::Permissions { .. })
    ));
    assert_eq!(s.read(SlotName::A, 64), Err(EPERM));
    fs::remove_file(&other).unwrap();
    assert_eq!(data(s.read(SlotName::A, 64).unwrap()), b"value");

    // A folder in place of a slot: kept, and read as a value of another type.
    fs::create_dir(p.slot("B")).unwrap();
    let again = p.locate(false).unwrap().unwrap();
    assert_eq!(again.read(SlotName::B, 64).unwrap(), Value::OtherType);
    again.flush_slots().unwrap();
    assert!(p.slot("B").is_dir());
}

/// The folders on the way are checked like the data directory's: no link, nobody else may write
/// them, and the record folders themselves are private.
#[test]
fn unsafe_folders_are_refused_and_left_alone() {
    let p = Place::new();
    drop(p.open());
    let top = p.t.join("AGETTALK-Test-files");

    // The record root and the record folder must be private.
    for dir in [p.root.path().to_path_buf(), p.folder()] {
        chmod(&dir, 0o750);
        let e = p.locate(false).unwrap_err();
        assert!(matches!(e, RecordError::Permissions { .. }), "{e}");
        assert_eq!(mode(&dir), 0o750);
        chmod(&dir, 0o700);
    }
    // A folder above it may be readable, but not writable by others.
    chmod(&top, 0o755);
    assert!(p.locate(false).unwrap().is_some());
    chmod(&top, 0o777);
    let e = p.locate(true).unwrap_err();
    assert!(matches!(e, RecordError::Permissions { .. }), "{e}");
    chmod(&top, 0o700);

    // A link in place of a folder on the way, and of the record folder.
    let aside = p.t.join("aside");
    fs::rename(&top, &aside).unwrap();
    symlink(&aside, &top).unwrap();
    assert!(matches!(p.locate(true), Err(RecordError::Link(_))));
    fs::remove_file(&top).unwrap();
    fs::rename(&aside, &top).unwrap();
    let folder = p.folder();
    fs::rename(&folder, &aside).unwrap();
    symlink(&aside, &folder).unwrap();
    assert!(matches!(p.locate(true), Err(RecordError::Link(_))));
    assert!(fs::symlink_metadata(&folder).unwrap().is_symlink());
}

/// Once the held folder is deleted, every call fails for good (`GONE`), also a read: it is never
/// "absent", even if the folder is made again.
#[test]
fn a_deleted_folder_is_gone_for_good() {
    let p = Place::new();
    let s = p.open();
    s.write(SlotName::A, b"value").unwrap();
    fs::remove_dir_all(p.folder()).unwrap();
    let gone = SlotDir::GONE;
    assert_eq!(s.read(SlotName::A, 64), Err(gone));
    assert_eq!(s.flush_slots(), Err(gone));
    assert_eq!(s.write(SlotName::B, b"x"), Err(gone));
    assert_eq!(s.remove(SlotName::B), Err(gone));
    assert_eq!(s.holds_only_slots(), Err(gone));
    drop(p.open());
    assert_eq!(s.read(SlotName::A, 64), Err(gone));
}

/// A failed folder flush is an error of the write that needed it, and a new folder whose parent
/// could not be flushed is removed again, so that the next attempt makes and flushes it again
/// (`Error::NotFlushed`, S3 review 4 and 7).
#[test]
fn failed_flushes_are_errors_and_are_done_again() {
    let p = Place::new();
    // The first folder of the root is made, and its parent's flush fails.
    test_hooks::fail_sync_after(0);
    let e = p.locate(true).unwrap_err();
    assert!(!test_hooks::clear());
    assert!(
        matches!(e, RecordError::Access { code, .. } if code == errno::EIO as u32),
        "{e}"
    );
    assert!(!p.t.join("AGETTALK-Test-files").exists(), "kept unflushed");
    let s = p.open();

    // The rename of a write flushes the folder.
    test_hooks::fail_sync_after(0);
    assert_eq!(s.write(SlotName::A, b"value"), Err(errno::EIO as u32));
    assert!(!test_hooks::clear());
    // The value may be there; only a later flush confirms it.
    test_hooks::fail_sync_after(0);
    assert_eq!(s.flush_slots(), Err(errno::EIO as u32));
    assert!(!test_hooks::clear());
    s.flush_slots().unwrap();
    assert_eq!(data(s.read(SlotName::A, 64).unwrap()), b"value");
}

/// S5 review c: a write finds folders that exist already, possibly from a creation that was
/// interrupted before its parent was flushed. So locating for a write flushes the record root and
/// the folder above it every time (two flushes; a failure of either is an error), and locating
/// only to read flushes neither.
#[test]
fn locating_for_a_write_flushes_the_root_and_its_parent_again() {
    let p = Place::new();
    drop(p.open());
    for skip in [0, 1] {
        test_hooks::fail_sync_after(skip);
        let e = p.locate(true).unwrap_err();
        assert!(!test_hooks::clear(), "flush {skip} was not done");
        assert!(
            matches!(e, RecordError::Access { code, .. } if code == errno::EIO as u32),
            "{e}"
        );
    }
    test_hooks::fail_sync_after(2);
    assert!(p.locate(true).unwrap().is_some());
    assert!(test_hooks::clear(), "more than two flushes");
    test_hooks::fail_sync_after(0);
    assert!(p.locate(false).unwrap().is_some());
    assert!(test_hooks::clear(), "a read flushed a folder");
}
