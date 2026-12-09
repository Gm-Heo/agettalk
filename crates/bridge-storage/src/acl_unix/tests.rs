//! Permission tests on Linux (run in the container of scripts/linux-check.sh as an ordinary user)
//! and macOS. Real folders are made only below a fresh [`TestDir`]. The tests with another account
//! need the root-made fixtures of the container and are `#[ignore]`d outside it.

use std::cell::RefCell;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::process::Command;
use std::time::Duration;

use super::*;
use crate::store::{MARKER_FILE, STAGING_DIR, STORE_DIR};
use crate::test_dir_unix::TestDir;

// ------------------------------------------------------------------ helpers

type CreateHook = Box<dyn FnOnce(&Path)>;

thread_local! {
    static BEFORE_CREATE: RefCell<Option<CreateHook>> = const { RefCell::new(None) };
}

/// Called when a folder was found missing, just before it is created.
pub(super) fn before_create(path: &Path) {
    if let Some(f) = BEFORE_CREATE.with(|h| h.borrow_mut().take()) {
        f(path);
    }
}

fn mode(p: &Path) -> u32 {
    fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

fn chmod(p: &Path, m: u32) {
    fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
}

fn mkdir(p: &Path) {
    fs::DirBuilder::new().mode(0o700).create(p).unwrap();
    chmod(p, 0o700);
}

fn mkfile(p: &Path) {
    fs::write(p, b"x").unwrap();
    chmod(p, 0o600);
}

fn mkfifo(p: &Path) {
    let status = Command::new("mkfifo").arg(p).status().unwrap();
    assert!(status.success());
}

fn prepare_err(path: &Path) -> DirError {
    CheckedDir::prepare(path).expect_err("must be refused")
}

/// Locks the data directory. A child process that another test spawns at that moment holds a copy
/// of every open descriptor until its `exec`, which on macOS keeps a just released `flock` held for
/// a short while; so `InUse` is tried again for a few seconds (every test has its own folder).
fn locked(data: &Path) -> LockedDir {
    let start = std::time::Instant::now();
    loop {
        match CheckedDir::prepare(data).unwrap().lock() {
            Ok(l) => return l,
            Err(DirError::InUse { .. }) if start.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => panic!("lock: {e}"),
        }
    }
}

/// A data directory with a store, a marker and the lock, checked; the lock is released again.
fn filled(t: &TestDir) -> PathBuf {
    let data = t.join("data");
    drop(locked(&data).check_contents().unwrap());
    mkdir(&data.join(STORE_DIR));
    for f in ["bridge.db", "anchor", "db.key"] {
        mkfile(&data.join(STORE_DIR).join(f));
    }
    mkfile(&data.join(MARKER_FILE));
    assert_eq!(
        locked(&data).check_contents().unwrap().layout(),
        Layout::Store
    );
    data
}

#[track_caller]
fn assert_kind(e: &DirError, path: &Path, want: KindProblem) {
    match e {
        DirError::Kind { path: got, problem } if *problem == want && *got == show(path) => {}
        _ => panic!("expected {want:?} at {}, got {e:?}", path.display()),
    }
}

#[track_caller]
fn assert_mode(e: &DirError, path: &Path, want: Violation) {
    match e {
        DirError::Permissions {
            path: got,
            rule: Rule::Mode(v),
        } if *v == want && *got == show(path) => {}
        _ => panic!("expected {want:?} at {}, got {e:?}", path.display()),
    }
}

// ------------------------------------------------------------------ path

#[test]
fn only_absolute_plain_paths() {
    for (bad, why) in [
        ("relative/data", "absolute"),
        ("", "absolute"),
        ("/", "root"),
        ("//", "root"),
        ("/a/../b", "'..'"),
        ("/a/./b", "'.'"),
        ("/a/.", "'.'"),
        ("//a/b", "repeated"),
        ("/a//b", "repeated"),
        ("/a/b//", "repeated"),
    ] {
        let e = parse(Path::new(bad)).expect_err(bad);
        assert!(e.contains(why), "{bad}: {e}");
    }
    fn names(p: &str) -> Vec<&OsStr> {
        parse(Path::new(p)).unwrap()
    }
    assert_eq!(names("/a"), [OsStr::new("a")]);
    assert_eq!(names("/a/b c/d"), ["a", "b c", "d"].map(OsStr::new));
    assert_eq!(names("/a/b/"), ["a", "b"].map(OsStr::new));
}

/// Nothing is created for a refused path, also not the parts before the refused one.
#[test]
fn a_refused_path_creates_nothing() {
    let t = TestDir::new();
    for rel in ["x/../y", "x/./y", "x//y"] {
        let p = PathBuf::from(format!("{}/{rel}", t.path().display()));
        assert!(matches!(prepare_err(&p), DirError::Path { .. }), "{rel}");
    }
    assert_eq!(fs::read_dir(t.path()).unwrap().count(), 0);
}

#[test]
fn messages_cannot_inject_control_characters() {
    let shown = show(Path::new("/a/\u{1b}[2J\u{202e}b/'c'"));
    assert!(
        !shown.contains('\u{1b}') && !shown.contains('\u{202e}'),
        "{shown}"
    );
    assert!(
        shown.starts_with("/a/") && shown.ends_with("'c'"),
        "{shown}"
    );
}

// ------------------------------------------------------------------ prepare

#[test]
fn missing_folders_are_created_private_and_checked() {
    let t = TestDir::new();
    let data = t.join("a/b/data");
    let dir = CheckedDir::prepare(&data).unwrap();
    for p in ["a", "a/b", "a/b/data"] {
        assert_eq!(mode(&t.join(p)), 0o700, "{p}");
    }
    // Nothing inside yet, not even the lock file.
    assert_eq!(fs::read_dir(&data).unwrap().count(), 0);
    let verified = dir.lock().unwrap().check_contents().unwrap();
    assert_eq!(verified.layout(), Layout::Empty);
    assert_eq!(mode(&data.join(LOCK_FILE)), 0o600);
    assert_eq!(fs::read_dir(&data).unwrap().count(), 1);
}

#[test]
fn links_on_the_path_are_refused_not_followed() {
    let t = TestDir::new();
    mkdir(&t.join("real"));
    symlink(t.join("real"), t.join("link")).unwrap();
    // A link above the data directory: nothing is made behind it.
    let e = prepare_err(&t.join("link/data"));
    assert_kind(&e, &t.join("link"), KindProblem::Link);
    assert_eq!(fs::read_dir(t.join("real")).unwrap().count(), 0);
    // The data directory itself is a link.
    let e = prepare_err(&t.join("link"));
    assert_kind(&e, &t.join("link"), KindProblem::Link);
    // A dangling link is not created through either.
    symlink(t.join("nowhere"), t.join("dangling")).unwrap();
    let e = prepare_err(&t.join("dangling"));
    assert_kind(&e, &t.join("dangling"), KindProblem::Link);
    assert!(!t.join("nowhere").exists());
    // Not a folder at all.
    mkfile(&t.join("file"));
    assert_kind(
        &prepare_err(&t.join("file")),
        &t.join("file"),
        KindProblem::NotADirectory,
    );
    assert_kind(
        &prepare_err(&t.join("file/data")),
        &t.join("file"),
        KindProblem::NotADirectory,
    );
}

#[test]
fn a_loose_data_directory_is_refused_and_left_alone() {
    for m in [
        0o750,
        0o705,
        0o710,
        0o701,
        0o755,
        0o770,
        0o707,
        0o2700 | 0o010,
    ] {
        let t = TestDir::new();
        let data = t.join("data");
        mkdir(&data);
        chmod(&data, m);
        let e = prepare_err(&data);
        assert_mode(&e, &data, Violation::AccessibleByOthers { mode: m });
        assert_eq!(mode(&data), m, "{m:o}");
        assert_eq!(fs::read_dir(&data).unwrap().count(), 0, "{m:o}");
    }
}

#[test]
fn a_folder_above_that_others_may_write_to_is_refused_and_left_alone() {
    // 01777 owned by this account: sticky, but not root's.
    for m in [0o777, 0o775, 0o757, 0o770, 0o1777] {
        let t = TestDir::new();
        let parent = t.join("parent");
        mkdir(&parent);
        chmod(&parent, m);
        let e = prepare_err(&parent.join("data"));
        assert_mode(&e, &parent, Violation::WritableByOthers { mode: m });
        assert!(!parent.join("data").exists(), "{m:o}");
        assert_eq!(mode(&parent), m);
    }
    // Readable and searchable by others is fine above the data directory.
    let t = TestDir::new();
    let parent = t.join("parent");
    mkdir(&parent);
    chmod(&parent, 0o755);
    CheckedDir::prepare(&parent.join("data")).unwrap();
}

/// Another process creates the folder between our check and our attempt to create it. **It runs
/// as the same account**, so this only shows that losing the race is handled and the result is
/// checked like any other folder; another account is covered by the fixture tests.
#[test]
fn a_folder_created_by_someone_else_at_the_same_moment_is_checked() {
    for (made_mode, safe) in [(0o700, true), (0o755, false)] {
        let t = TestDir::new();
        let data = t.join("data");
        let plant = data.clone();
        BEFORE_CREATE.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |path| {
                assert_eq!(path, plant.as_path());
                let out = Command::new("mkdir")
                    .arg("-m")
                    .arg(format!("{made_mode:o}"))
                    .arg(&plant)
                    .output()
                    .unwrap();
                assert!(out.status.success(), "{out:?}");
            }));
        });
        let result = CheckedDir::prepare(&data);
        assert!(
            BEFORE_CREATE.with(|h| h.borrow().is_none()),
            "the hook did not run"
        );
        if safe {
            result.unwrap();
        } else {
            let e = result.expect_err("the loose folder must be refused");
            assert_mode(&e, &data, Violation::AccessibleByOthers { mode: made_mode });
            assert_eq!(mode(&data), made_mode);
        }
    }
}

// ------------------------------------------------------------------ contents

/// Plant one bad entry in a checked data directory while it is locked, then check its contents:
/// refused as `expect` says, nothing repaired, and the lock released.
fn refused_entry(what: &str, plant: impl Fn(&Path) -> PathBuf, expect: impl Fn(&DirError, &Path)) {
    let t = TestDir::new();
    let data = filled(&t);
    let dir = locked(&data);
    let path = plant(&data);
    let before = fs::symlink_metadata(&path).unwrap();
    let e = dir.check_contents().expect_err(what);
    expect(&e, &path);
    let after = fs::symlink_metadata(&path).unwrap();
    assert_eq!(
        (before.mode(), before.uid(), before.ino()),
        (after.mode(), after.uid(), after.ino()),
        "{what}: changed"
    );
    // The failed check released the lock (taken here without any of the checks).
    let again = Dir::open_checked(&data, current_uid()).unwrap();
    // (tried again for a few seconds, see `locked`)
    let start = std::time::Instant::now();
    let lock = loop {
        match again.lock_file(OsStr::new(LOCK_FILE)) {
            Err(bridge_os::dir::LockError::InUse) if start.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(25));
            }
            other => break other,
        }
    };
    assert!(lock.is_ok(), "{what}: the lock was not released");
}

fn loose(m: u32) -> impl Fn(&DirError, &Path) {
    move |e, p| assert_mode(e, p, Violation::AccessibleByOthers { mode: m })
}

fn kind(k: KindProblem) -> impl Fn(&DirError, &Path) {
    move |e, p| assert_kind(e, p, k)
}

/// Every entry is checked, known or not, and nothing is repaired.
#[test]
fn every_entry_of_the_data_directory_is_checked() {
    let make = |rel: &'static str, m: u32| {
        move |d: &Path| {
            let p = d.join(rel);
            mkfile(&p);
            chmod(&p, m);
            p
        }
    };
    let loosen = |rel: &'static str, m: u32| {
        move |d: &Path| {
            let p = d.join(rel);
            chmod(&p, m);
            p
        }
    };
    refused_entry("a loose unknown file", make("other", 0o644), loose(0o644));
    refused_entry("a loose marker", loosen(MARKER_FILE, 0o640), loose(0o640));
    refused_entry(
        "a loose file in the store",
        loosen("store/db.key", 0o604),
        loose(0o604),
    );
    refused_entry(
        "a loose store folder",
        loosen(STORE_DIR, 0o750),
        loose(0o750),
    );
    refused_entry("a loose lock file", loosen(LOCK_FILE, 0o644), loose(0o644));
    refused_entry(
        "the data directory loosened after it was locked",
        |d| {
            chmod(d, 0o710);
            d.to_path_buf()
        },
        loose(0o710),
    );
    for rel in ["store/anchor", LOCK_FILE] {
        refused_entry(
            "a second name",
            |d| {
                let p = d.join(rel);
                fs::hard_link(&p, d.parent().unwrap().join("second-name")).unwrap();
                p
            },
            kind(KindProblem::HardLinks(2)),
        );
    }
    refused_entry(
        "a link in the store",
        |d| {
            let p = d.join("store/link");
            symlink(d.join("store/anchor"), &p).unwrap();
            p
        },
        kind(KindProblem::Link),
    );
    refused_entry(
        "a FIFO as the marker",
        |d| {
            let p = d.join(MARKER_FILE);
            fs::remove_file(&p).unwrap();
            mkfifo(&p);
            p
        },
        kind(KindProblem::NotAFile),
    );
    for rel in ["deep", "store/sub"] {
        refused_entry(
            "a folder where none is allowed",
            |d| {
                let p = d.join(rel);
                mkdir(&p);
                p
            },
            kind(KindProblem::UnexpectedDirectory),
        );
    }
    refused_entry(
        "a staging folder that is a link",
        |d| {
            let p = d.join(STAGING_DIR);
            symlink(d.join(STORE_DIR), &p).unwrap();
            p
        },
        kind(KindProblem::Link),
    );
    refused_entry(
        "a staging entry that is a file",
        make(STAGING_DIR, 0o600),
        kind(KindProblem::NotADirectory),
    );
}

/// The handle that holds the lock must be the file listed as `bridge.lock`.
#[test]
fn the_lock_must_be_on_the_listed_file() {
    let t = TestDir::new();
    let data = t.join("data");
    let dir = locked(&data);
    // Swapped: another file now has the name.
    fs::rename(data.join(LOCK_FILE), t.join("moved")).unwrap();
    mkfile(&data.join(LOCK_FILE));
    let e = dir.check_contents().unwrap_err();
    assert_kind(&e, &data.join(LOCK_FILE), KindProblem::LockNotListed);
    // Removed.
    let dir = locked(&data);
    fs::remove_file(data.join(LOCK_FILE)).unwrap();
    let e = dir.check_contents().unwrap_err();
    assert_kind(&e, &data.join(LOCK_FILE), KindProblem::LockNotListed);
}

/// A link, a folder or a FIFO named `bridge.lock` is never followed or locked.
#[test]
fn a_lock_file_that_is_not_a_file_is_refused() {
    let t = TestDir::new();
    let data = t.join("data");
    CheckedDir::prepare(&data).unwrap();
    symlink(t.join("target"), data.join(LOCK_FILE)).unwrap();
    let e = CheckedDir::prepare(&data).unwrap().lock().unwrap_err();
    assert_kind(&e, &data.join(LOCK_FILE), KindProblem::Link);
    assert!(!t.join("target").exists());

    fs::remove_file(data.join(LOCK_FILE)).unwrap();
    mkfifo(&data.join(LOCK_FILE));
    let e = CheckedDir::prepare(&data).unwrap().lock().unwrap_err();
    assert_kind(&e, &data.join(LOCK_FILE), KindProblem::NotAFile);

    fs::remove_file(data.join(LOCK_FILE)).unwrap();
    mkdir(&data.join(LOCK_FILE));
    assert!(CheckedDir::prepare(&data).unwrap().lock().is_err());
}

/// The lock lasts exactly as long as what owns it, at each step.
#[test]
fn the_lock_lives_as_long_as_the_verified_directory() {
    let t = TestDir::new();
    let data = t.join("data");
    let prepare = || CheckedDir::prepare(&data).unwrap();
    let in_use = || {
        let e = prepare().lock().expect_err("the directory must be in use");
        assert!(matches!(&e, DirError::InUse { .. }), "{e:?}");
        assert!(e.to_string().contains(&show(&data)), "{e}");
    };
    let dir = prepare().lock().unwrap();
    in_use();
    let mut dir = dir.check_contents().unwrap();
    in_use();
    assert_eq!(dir.recheck().unwrap(), Layout::Empty);
    assert_eq!(dir.path_id(), prepare().path_id());
    in_use();
    drop(dir);
    drop(prepare().lock().unwrap());
    // A failed check of the contents releases it as well.
    mkdir(&data.join("unexpected"));
    assert!(locked(&data).check_contents().is_err());
    locked(&data);
}

#[test]
fn the_layout_comes_from_the_checked_listing() {
    use Layout::{Empty, StagingOnly, Store, StoreMissing, Unexpected};
    for (names, want) in [
        (&[][..], Empty),
        (&["store/"], Store),
        (&["store/", "initialized"], Store),
        (&["store/", "store.init/"], Unexpected),
        (&["initialized"], StoreMissing),
        (&["store.init/"], StagingOnly),
        (&["other"], Unexpected),
        (&["Initialized"], Unexpected),
    ] {
        let t = TestDir::new();
        let data = t.join("data");
        let mut dir = locked(&data).check_contents().unwrap();
        assert_eq!(dir.layout(), Empty);
        for name in names {
            match name.strip_suffix('/') {
                Some(name) => mkdir(&data.join(name)),
                None => mkfile(&data.join(name)),
            }
        }
        assert_eq!(dir.layout(), Empty, "only a check may change it");
        assert_eq!(dir.recheck().unwrap(), want, "{names:?}");
        drop(dir);
        let dir = locked(&data).check_contents().unwrap();
        assert_eq!(dir.layout(), want, "{names:?}");
    }
    // After a failed check, an older layout must not count any more.
    let t = TestDir::new();
    let data = t.join("data");
    let mut dir = locked(&data).check_contents().unwrap();
    mkdir(&data.join("deep"));
    dir.recheck().unwrap_err();
    assert_eq!(dir.layout(), Unexpected);
    fs::remove_dir(data.join("deep")).unwrap();
    assert_eq!(dir.recheck().unwrap(), Empty);
}

/// The path must still lead to the held directory when the contents are checked.
#[test]
fn a_directory_moved_away_after_the_check_is_refused() {
    let t = TestDir::new();
    let data = t.join("data");
    let dir = locked(&data);
    fs::rename(&data, t.join("moved")).unwrap();
    mkdir(&data);
    let e = dir.check_contents().unwrap_err();
    assert_kind(&e, &data, KindProblem::Elsewhere);
    // Moved away and replaced by a link to it.
    let t = TestDir::new();
    let data = t.join("data");
    let dir = locked(&data);
    fs::rename(&data, t.join("moved")).unwrap();
    symlink(t.join("moved"), &data).unwrap();
    let e = dir.check_contents().unwrap_err();
    assert_kind(&e, &data, KindProblem::Link);
}

#[test]
fn path_id_is_the_documented_hash() {
    let t = TestDir::new();
    let data = t.join("data");
    let first = CheckedDir::prepare(&data).unwrap();
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"agettalk-data-dir-unix-v1\0");
    // Linux: the checked path itself. macOS: the real path (`real_paths_on_this_mac`).
    #[cfg(target_os = "linux")]
    assert_eq!(first.real, data.as_os_str().as_bytes());
    ctx.update(&first.real);
    assert_eq!(first.path_id().0, ctx.finish().as_ref());
    assert_eq!(first.path_id().to_string().len(), 64);
    // The same directory, also written with a trailing '/'.
    let again = format!("{}/", data.display());
    assert_eq!(
        CheckedDir::prepare(Path::new(&again)).unwrap().path_id(),
        first.path_id()
    );
    let other = CheckedDir::prepare(&t.join("other")).unwrap();
    assert_ne!(other.path_id(), first.path_id());
}

/// Refusals say what is wrong and never suggest loosening anything.
#[test]
fn refusals_explain_unsupported_places() {
    let t = TestDir::new();
    mkdir(&t.join("real"));
    symlink(t.join("real"), t.join("link")).unwrap();
    let link = prepare_err(&t.join("link/data")).to_string();
    let remote = DirError::Volume {
        path: "/mnt/share".into(),
        file_system: "nfs".into(),
    }
    .to_string();
    let acl = DirError::Permissions {
        path: "/x".into(),
        rule: Rule::ExtendedAcl,
    }
    .to_string();
    for (text, words) in [
        (&link, &["symbolic link", "no links", "real path"][..]),
        (&remote, &["nfs", "local disk"]),
        (&acl, &["access control list"]),
    ] {
        for word in words {
            assert!(text.contains(word), "{word}: {text}");
        }
        for unsafe_advice in ["delete", "chmod", "chown", "sudo", "disable"] {
            assert!(!text.to_lowercase().contains(unsafe_advice), "{text}");
        }
    }
}

// ------------------------------------------------------------------ another account

fn fixtures() -> (PathBuf, u32) {
    let dir = PathBuf::from(
        std::env::var_os("AGETTALK_OS_FIXTURES").expect("AGETTALK_OS_FIXTURES is not set"),
    );
    let other = std::env::var("AGETTALK_OS_OTHER_UID")
        .expect("AGETTALK_OS_OTHER_UID is not set")
        .parse()
        .unwrap();
    (dir, other)
}

/// Entries that another account or root owns, in a data directory of ours (the fixtures of
/// scripts/linux-check/Dockerfile, made by root).
#[test]
#[ignore = "needs the second-account fixtures of the linux-check container"]
fn entries_of_another_account_are_refused() {
    let (fixtures, other) = fixtures();
    let mixed = fixtures.join("mine-mixed");
    let dir = CheckedDir::prepare(&mixed).unwrap();
    let me = current_uid();
    let dev = dir.meta.dev;
    let check = |name: &str| check_file(&dir.dir, OsStr::new(name), &mixed.join(name), me, dev);
    check("mine-file").unwrap();
    for (name, uid) in [
        ("foreign-file", other),
        ("foreign-readable", other),
        ("root-file", 0),
    ] {
        assert_mode(
            &check(name).unwrap_err(),
            &mixed.join(name),
            Violation::Owner { uid },
        );
    }
    assert_kind(
        &check("foreign-dir").unwrap_err(),
        &mixed.join("foreign-dir"),
        KindProblem::UnexpectedDirectory,
    );
    assert_kind(
        &check("foreign-link").unwrap_err(),
        &mixed.join("foreign-link"),
        KindProblem::Link,
    );
    // And the whole directory is refused.
    assert!(dir.lock().unwrap().check_contents().is_err());
}

/// The folders above: root's are fine (a sticky one too), another account's never, a folder that
/// others may write to never; a folder of another account as the data directory never.
#[test]
#[ignore = "needs the second-account fixtures of the linux-check container"]
fn folders_of_another_account_are_refused() {
    let (fixtures, other) = fixtures();
    for ok in ["root-0755", "root-sticky", "root-0711"] {
        CheckedDir::prepare(&fixtures.join(ok).join("mine")).unwrap();
    }
    for (parent, want) in [
        ("foreign-0755", Violation::Owner { uid: other }),
        ("foreign-sticky", Violation::Owner { uid: other }),
        ("root-group-w", Violation::WritableByOthers { mode: 0o775 }),
        ("root-other-w", Violation::WritableByOthers { mode: 0o777 }),
    ] {
        let p = fixtures.join(parent);
        assert_mode(&prepare_err(&p.join("mine")), &p, want);
    }
    let foreign = fixtures.join("foreign-private");
    let e = prepare_err(&foreign);
    assert_mode(&e, &foreign, Violation::Owner { uid: other });
    // Below it, nothing can even be opened, so nothing is created.
    assert!(CheckedDir::prepare(&foreign.join("data")).is_err());
}

/// How a lock that was not taken is reported: another instance, a lock file replaced meanwhile,
/// and any other error, each as itself.
#[test]
fn lock_failures_are_reported_as_they_are() {
    let (dir, lock) = (Path::new("/x/data"), Path::new("/x/data/bridge.lock"));
    let e = lock_error(LockError::InUse, dir, lock);
    assert!(
        matches!(&e, DirError::InUse { path } if *path == show(dir)),
        "{e:?}"
    );
    assert_kind(
        &lock_error(LockError::Replaced, dir, lock),
        lock,
        KindProblem::LockReplaced,
    );
    let other = lock_error(LockError::Os(OsError::Link), dir, lock);
    assert_kind(&other, lock, KindProblem::Link);
}

/// Checking the directory again opens and closes every file in it, which would drop SQLite's
/// `fcntl` locks on its database. So once the database may be open, it is refused.
#[test]
fn no_check_again_while_the_database_is_open() {
    let t = TestDir::new();
    let data = filled(&t);
    let mut verified = locked(&data).check_contents().unwrap();
    assert_eq!(verified.recheck().unwrap(), Layout::Store);
    verified.note_database();
    assert_kind(
        &verified.recheck().unwrap_err(),
        &data,
        KindProblem::DatabaseOpen,
    );
}

/// macOS, for the owner to run on a Mac (S5 review a; not run here):
/// `cargo test -p bridge-storage --lib real_paths_on_this_mac -- --nocapture`. Prints the real
/// path of a test data directory, and checks that every spelling of it that names the same folder
/// (with and without `/System/Volumes/Data`, and another letter case on a case-insensitive volume)
/// gives the same `PathId`, and that the real path itself leads to the folder: a mount point must
/// keep its own name, not the volume's.
#[cfg(target_os = "macos")]
#[test]
fn real_paths_on_this_mac() {
    use std::os::unix::ffi::OsStrExt;
    let t = TestDir::new();
    let data = t.join("data");
    let first = CheckedDir::prepare(&data).unwrap();
    let real = PathBuf::from(OsStr::from_bytes(&first.real));
    eprintln!("data directory: {}", data.display());
    eprintln!(
        "kernel path:    {}",
        first.dir.kernel_path().unwrap().display()
    );
    eprintln!("real path:      {}", real.display());
    eprintln!("path id:        {}", first.path_id());
    let at_real = Dir::open_checked(&real, current_uid()).unwrap();
    assert!(
        at_real.meta().unwrap().same_object(&first.meta),
        "{}",
        real.display()
    );
    let data_volume = Path::new("/System/Volumes/Data");
    let mut spellings = vec![real.clone()];
    match data.strip_prefix(data_volume) {
        Ok(rest) => spellings.push(Path::new("/").join(rest)),
        Err(_) => spellings.push(data_volume.join(data.strip_prefix("/").unwrap())),
    }
    let upper = data.with_file_name("DATA");
    let same =
        |p: &Path| fs::metadata(p).is_ok_and(|m| m.ino() == fs::metadata(&data).unwrap().ino());
    if same(&upper) {
        spellings.push(upper);
    } else {
        eprintln!("this volume is case-sensitive: no other letter case to try");
    }
    for s in spellings {
        if !same(&s) {
            eprintln!("{}: not the same folder here, skipped", s.display());
            continue;
        }
        let d = CheckedDir::prepare(&s).unwrap();
        eprintln!("{} -> {}", s.display(), d.path_id());
        assert_eq!(d.path_id(), first.path_id(), "{}", s.display());
    }
}
