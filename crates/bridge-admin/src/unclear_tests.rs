//! The CLI's note of unclear results, in folders below `AGETTALK_TEST_ROOT`.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use super::*;
use crate::process_token::check_current_process;
use crate::transport::unix::tests::test_dir;

const RUN: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const OTHER_RUN: &str = "11111111-2222-4333-8444-555555555555";
const DEVICE: &str = "0b7f1c2a-3d4e-4f50-8a6b-7c8d9e0f1a2b";

fn run() -> InstanceId {
    InstanceId::parse(RUN).unwrap()
}

fn device() -> Setting {
    Setting::Permission(DeviceId::parse(DEVICE).unwrap())
}

/// A data folder and a private runtime folder with its `agettalk` folder, deleted afterwards.
struct Place {
    root: PathBuf,
    target: AdminTarget,
}

impl Place {
    fn new(tag: &str) -> Self {
        let root = test_dir::create(&format!("unc-{tag}-{}", std::process::id()));
        let (data, base) = (root.join("data"), root.join("run"));
        for dir in [&data, &base, &base.join(FOLDER)] {
            fs::create_dir(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let process = check_current_process().unwrap();
        let target = AdminTarget::in_base(&data, &process, base).unwrap();
        Place { root, target }
    }

    fn note(&self) -> PathBuf {
        note_path(&self.target)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn the_form_is_strict() {
    let text = format(run(), &[Setting::Network, device()]);
    assert_eq!(
        text,
        format!("AGTUNC01 {RUN}\nnetwork\npermission {DEVICE}\n")
    );
    assert_eq!(
        parse(&text),
        Some((run(), vec![Setting::Network, device()]))
    );
    assert_eq!(parse(&format(run(), &[])), Some((run(), vec![])));
    for bad in [
        "",
        "AGTUNC02 aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\n",
        "AGTUNC01\n",
        "AGTUNC01 not-a-run\n",
        "AGTUNC01 aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\nnetwork on\n",
        "AGTUNC01 aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\npermission\n",
        "AGTUNC01 aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\npermission ABC\n",
        "AGTUNC01 aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\n\n",
    ] {
        assert_eq!(parse(bad), None, "{bad:?}");
    }
}

/// Marks and clears per run; the note is 0600 and goes when nothing is left; another run's note
/// counts for nothing and is replaced.
#[test]
fn marks_are_per_run_and_cleared_one_by_one() {
    let place = Place::new("mk");
    let t = &place.target;
    assert_eq!(read(t, run()).unwrap(), vec![]);
    mark(t, run(), Setting::Network).unwrap();
    mark(t, run(), device()).unwrap();
    mark(t, run(), Setting::Network).unwrap();
    assert_eq!(read(t, run()).unwrap(), vec![Setting::Network, device()]);
    let mode = fs::symlink_metadata(place.note())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o600);
    let other = InstanceId::parse(OTHER_RUN).unwrap();
    assert_eq!(read(t, other).unwrap(), vec![]);
    // A clear for another run changes nothing.
    clear(t, other, Setting::Network).unwrap();
    assert_eq!(read(t, run()).unwrap(), vec![Setting::Network, device()]);

    clear(t, run(), Setting::Network).unwrap();
    assert_eq!(read(t, run()).unwrap(), vec![device()]);
    clear(t, run(), device()).unwrap();
    assert!(!place.note().exists());
    clear(t, run(), device()).unwrap();

    mark(t, run(), device()).unwrap();
    mark(t, other, Setting::Network).unwrap();
    assert_eq!(read(t, run()).unwrap(), vec![]);
    assert_eq!(read(t, other).unwrap(), vec![Setting::Network]);
    let mut tmp = place.note().into_os_string();
    tmp.push(".tmp");
    assert!(!Path::new(&tmp).exists());
}

/// A note that is not a private regular file of this account, or not in its form, is never
/// ignored or replaced: reading and marking fail until the owner removes it.
#[test]
fn a_damaged_or_loose_note_is_refused_and_kept() {
    let place = Place::new("dm");
    let t = &place.target;
    fs::write(place.note(), b"garbage").unwrap();
    fs::set_permissions(place.note(), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(read(t, run()), Err(NoteError::Damaged)));
    assert!(matches!(
        mark(t, run(), Setting::Network),
        Err(NoteError::Damaged)
    ));
    assert!(matches!(
        clear(t, run(), Setting::Network),
        Err(NoteError::Damaged)
    ));
    assert_eq!(fs::read(place.note()).unwrap(), b"garbage");

    fs::write(place.note(), format(run(), &[Setting::Network])).unwrap();
    assert_eq!(read(t, run()).unwrap(), vec![Setting::Network]);
    fs::set_permissions(place.note(), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(read(t, run()), Err(NoteError::Damaged)));
    fs::remove_file(place.note()).unwrap();

    // A link at the name is not followed.
    let elsewhere = place.root.join("elsewhere");
    fs::write(&elsewhere, format(run(), &[])).unwrap();
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&elsewhere, place.note()).unwrap();
    assert!(matches!(read(t, run()), Err(NoteError::Damaged)));
    assert!(matches!(
        mark(t, run(), Setting::Network),
        Err(NoteError::Damaged)
    ));
    assert_eq!(fs::read(&elsewhere).unwrap(), format(run(), &[]).as_bytes());
    fs::remove_file(place.note()).unwrap();

    // Too large.
    let mut big = format(run(), &[]);
    big.push_str(&"network\n".repeat(10_000));
    fs::write(place.note(), big).unwrap();
    assert!(matches!(read(t, run()), Err(NoteError::Damaged)));
}

/// The folder is judged as for the admin socket: a loose one is refused.
#[test]
fn the_folder_must_be_private() {
    let place = Place::new("fp");
    let folder = place.target.base.join(FOLDER);
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        read(&place.target, run()),
        Err(NoteError::Folder(FolderProblem::NotPrivate(0o750)))
    ));
    assert!(matches!(
        mark(&place.target, run(), Setting::Network),
        Err(NoteError::Folder(_))
    ));
    assert!(!place.note().exists());
}

/// One run at a time changes the note: a second lock waits, then gives up with `Busy`; the lock
/// file is private and stays; a mark says whether it was there already, so a mark made before a
/// transmission that was not sent can be taken back without taking back an older one.
#[test]
fn the_note_is_changed_under_one_lock() {
    use std::time::{Duration, Instant};

    let place = Place::new("lk");
    let t = &place.target;
    let held = lock(t, Duration::ZERO).unwrap();
    let mut lock_path = place.note().into_os_string();
    lock_path.push(".lock");
    let mode = fs::symlink_metadata(&lock_path)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o600);
    let started = Instant::now();
    assert!(matches!(
        lock(t, Duration::from_millis(300)),
        Err(NoteError::Busy)
    ));
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert!(matches!(
        clear(t, run(), Setting::Network),
        Err(NoteError::Busy)
    ));

    // A new mark, then taken back (the transmission was not sent): nothing is left.
    assert!(!held.mark(run(), Setting::Network).unwrap());
    assert_eq!(held.read(run()).unwrap(), vec![Setting::Network]);
    held.clear(run(), Setting::Network).unwrap();
    assert!(!place.note().exists());

    // An older mark of the same run: the new mark finds it, and is not taken back.
    assert!(!held.mark(run(), device()).unwrap());
    assert!(held.mark(run(), device()).unwrap());
    assert_eq!(held.read(run()).unwrap(), vec![device()]);
    // A mark of another run replaces the note and counts as new.
    let other = InstanceId::parse(OTHER_RUN).unwrap();
    assert!(!held.mark(other, device()).unwrap());
    assert_eq!(held.read(run()).unwrap(), vec![]);
    drop(held);

    // Free again; the lock file stays, and only the note's own files are there.
    assert!(Path::new(&lock_path).exists());
    let again = lock(t, Duration::ZERO).unwrap();
    assert_eq!(again.read(other).unwrap(), vec![device()]);
    drop(again);
    assert!(mark(t, other, device()).unwrap());
    let mut tmp = place.note().into_os_string();
    tmp.push(".tmp");
    assert!(!Path::new(&tmp).exists());
}

/// A lock file that is not private to this account is refused and kept, as a loose note is.
#[test]
fn a_loose_lock_file_is_refused() {
    use std::time::Duration;

    let place = Place::new("ll");
    let mut lock_path = place.note().into_os_string();
    lock_path.push(".lock");
    fs::write(&lock_path, b"").unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        lock(&place.target, Duration::ZERO),
        Err(NoteError::Damaged)
    ));
    assert!(matches!(
        mark(&place.target, run(), Setting::Network),
        Err(NoteError::Damaged)
    ));
    assert!(!place.note().exists());
    assert!(Path::new(&lock_path).exists());
}
