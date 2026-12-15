//! Store tests. They use real DPAPI, real files and (for crashes) real process termination, and
//! only ever touch fresh, private directories (see [`TestRoot`]).

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::test_support::{SavedRecord, TestRoot, plant_record, restore_record, save_record};

/// Windows: the real DPAPI. Linux and macOS: the fixed test key of `test_support` (the Keychain
/// and the key file need a person).
#[cfg(windows)]
use crate::protect::platform_protector;
#[cfg(not(windows))]
fn platform_protector() -> Result<Arc<dyn KeyProtector>, ProtectError> {
    Ok(crate::test_support::protector())
}
use rusqlite::params;
use time::Duration as TDuration;

const NAME_MARKER: &str = "ZQXMARKER-Device-Name-7431";
/// Device ids are row keys, so this also checks that row keys are hidden.
const ID_MARKER: &str = "ZQXMARKER-Row-Key-5527-9c41";
const V: Version = Version(0, 1, 0);

/// The data directory, which does not exist yet, and its private parent. A path next to it, such
/// as `d.0.with_extension(..)`, is inside that parent too, and is deleted with it.
pub(super) struct TestDir(
    pub(super) PathBuf,
    #[expect(dead_code, reason = "deletes both")] Option<TestRoot>,
);

impl TestDir {
    pub(super) fn new() -> Self {
        let root = TestRoot::new();
        Self(root.data(), Some(root))
    }
    /// Another data directory next to `other`, which must outlive it.
    pub(super) fn at(other: &Self, name: &str) -> Self {
        Self(other.0.with_file_name(name), None)
    }
    pub(super) fn store(&self) -> PathBuf {
        self.0.join(STORE_DIR)
    }
    pub(super) fn db(&self) -> PathBuf {
        self.store().join(DB_FILE)
    }
    pub(super) fn anchor(&self) -> PathBuf {
        self.store().join(ANCHOR_FILE)
    }
    /// Both halves of `db.key`: record sealing key, SQLCipher key.
    fn db_secret(&self) -> Zeroizing<Vec<u8>> {
        let file = fs::read(self.store().join("db.key")).unwrap();
        let protector = platform_protector().unwrap();
        unwrap_key(&*protector, KeyPurpose::Database, "db.key", &file)
            .unwrap()
            .1
    }
    /// Open a copy of this store's database with its real key, bypassing all our checks.
    fn unlocked(&self, path: &Path) -> Connection {
        let c = Connection::open(path).unwrap();
        let secret = self.db_secret();
        db::unlock(&c, &split_db_key(&secret).unwrap().1).unwrap();
        c
    }
    /// Edit the closed database behind the store's back, as an attacker who has the SQLCipher
    /// key could. This shows that the inner checks do not rely on SQLCipher.
    pub(super) fn raw<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        let c = self.unlocked(&self.db());
        let r = f(&c);
        c.close().map_err(|(_, e)| e).unwrap();
        r
    }
}

/// The record root of the [`TestRoot`] that `dir` is in, from the 32 digits in its path.
#[cfg(not(windows))]
pub(super) fn record_root(dir: &Path) -> String {
    crate::test_support::record_root_of(dir)
}

/// The record root of the [`TestRoot`] that `dir` is in, from the 32 digits in its path.
#[cfg(windows)]
pub(super) fn record_root(dir: &Path) -> String {
    let is_name = |n: &String| n.len() == 32 && n.bytes().all(|b| b.is_ascii_hexdigit());
    let mut names = dir.components().map(|c| c.as_os_str().to_string_lossy());
    let name = names.find_map(|n| Some(n.to_lowercase()).filter(is_name));
    // Only for paths that are refused before the registry is used.
    let name = name.unwrap_or_else(|| "0".repeat(32));
    format!(r"Software\AGETTALK-Test-{name}\Bridge\Rollback")
}

fn opts_with(dir: &Path, protector: Arc<dyn KeyProtector>) -> StoreOptions {
    StoreOptions::new(dir.to_path_buf(), protector, vec![], V, record_root(dir))
}

pub(super) fn opts(dir: &Path) -> StoreOptions {
    opts_with(dir, platform_protector().unwrap())
}

/// The database and anchor of a closed store, and its record in the registry.
#[derive(Clone)]
pub(super) struct Copy {
    files: [Vec<u8>; 2],
    record: SavedRecord,
}

impl TestDir {
    pub(super) fn save(&self) -> Copy {
        Copy {
            files: [
                fs::read(self.db()).unwrap(),
                fs::read(self.anchor()).unwrap(),
            ],
            record: self.record(),
        }
    }

    /// Put only the files back, like a restored backup of the directory.
    pub(super) fn put_files(&self, copy: &Copy) {
        fs::write(self.db(), &copy.files[0]).unwrap();
        fs::write(self.anchor(), &copy.files[1]).unwrap();
    }

    /// Put the files and the registry back, like a restored image of the whole disk.
    pub(super) fn put_everything(&self, copy: &Copy) {
        self.put_files(copy);
        restore_record(&self.0, &record_root(&self.0), &copy.record);
    }

    pub(super) fn record(&self) -> SavedRecord {
        save_record(&self.0, &record_root(&self.0))
    }
}

pub(super) fn opts_fault(
    dir: &Path,
    hook: impl Fn(FaultPoint) -> io::Result<()> + Send + Sync + 'static,
) -> StoreOptions {
    let mut o = opts(dir);
    o.fault_hook = Some(Arc::new(hook));
    o
}

/// A hook that fails at `point` while the returned switch is on.
fn switch(point: FaultPoint) -> (Arc<AtomicBool>, FaultHook) {
    let on = Arc::new(AtomicBool::new(false));
    let o = on.clone();
    let hook: FaultHook = Arc::new(move |p| {
        if p == point && o.load(Ordering::SeqCst) {
            Err(io::Error::other("injected"))
        } else {
            Ok(())
        }
    });
    (on, hook)
}

/// Opens the store. The folder of a test is its own, so another instance cannot hold its lock;
/// but a child process that another test spawns at that moment (fork or `posix_spawn`) holds a
/// copy of every open descriptor until its `exec`, and on macOS that keeps a just released `flock`
/// held for a short while. So `InUse` is tried again for a few seconds; a real conflict still ends
/// as the failure it is (`open_err` is for tests that expect one).
pub(super) fn open(dir: &Path) -> (Store, Loaded) {
    let start = std::time::Instant::now();
    loop {
        match Store::open(opts(dir)) {
            Err(OpenError::InUse(_)) if start.elapsed() < std::time::Duration::from_secs(10) => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            other => return other.unwrap(),
        }
    }
}

pub(super) fn open_err(dir: &Path) -> OpenError {
    match Store::open(opts(dir)) {
        Ok(_) => panic!("the store opened but had to be refused"),
        Err(e) => e,
    }
}

pub(super) fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

pub(super) fn device(id: &str) -> DeviceRecord {
    DeviceRecord {
        device_id: id.into(),
        name: NAME_MARKER.into(),
        platform: "android".into(),
        cert_serial_hex: "0a1b2c".into(),
        not_after: now() + TDuration::days(90),
        registered_at: now(),
        revoked_at: None,
        permissions: ["room.read".to_string()].into(),
        device_spki_fingerprint: None,
    }
}

fn find<'a>(l: &'a Loaded, id: &str) -> Option<&'a DeviceRecord> {
    l.devices.iter().find(|d| d.device_id == id)
}

pub(super) fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            fs::copy(e.path(), target).unwrap();
        }
    }
}

// ------------------------------------------------------------------ restart

#[test]
fn restart_restores_everything() {
    let d = TestDir::new();
    let (mut s, first) = open(&d.0);
    assert!(first.first_run);
    let (a, b) = (device("dev-a"), device("dev-b"));
    s.register_device(a.clone()).unwrap();
    s.register_device(b.clone()).unwrap();
    let at = now();
    assert_eq!(s.revoke_device("dev-b", at), Ok(RevokeResult::Revoked));
    s.set_emergency(true, at).unwrap();
    let update = UpdateState {
        installed_version: Version(0, 2, 0),
        highest_counter: 9,
        floor_version: Version(0, 1, 5),
    };
    s.record_update_state(update).unwrap();
    drop(s);

    let (mut s, l) = open(&d.0);
    assert!(!l.first_run);
    assert_eq!(l.identity.bridge_id, first.identity.bridge_id);
    assert_eq!(
        l.identity.server_fingerprint(),
        first.identity.server_fingerprint()
    );
    assert_eq!(
        l.identity.device_ca().cert_der(),
        first.identity.device_ca().cert_der()
    );
    assert_eq!(find(&l, "dev-a"), Some(&a));
    let revoked = DeviceRecord {
        revoked_at: Some(at),
        ..b
    };
    assert_eq!(find(&l, "dev-b"), Some(&revoked));
    assert!(l.emergency_locked);
    assert_eq!(s.update_state(), update);
    // Revoking is idempotent; a revoked id can never be registered again.
    assert_eq!(
        s.revoke_device("dev-b", now()),
        Ok(RevokeResult::AlreadyRevoked)
    );
    assert_eq!(s.revoke_device("nope", now()), Ok(RevokeResult::NotFound));
    assert!(matches!(
        s.register_device(device("dev-b")),
        Err(StoreError::Refused(_))
    ));
}

#[test]
fn update_state_never_goes_backwards() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    let good = UpdateState {
        installed_version: Version(1, 0, 0),
        highest_counter: 5,
        floor_version: Version(0, 5, 0),
    };
    s.record_update_state(good).unwrap();
    for bad in [
        UpdateState {
            installed_version: Version(0, 9, 0),
            ..good
        },
        UpdateState {
            highest_counter: 4,
            ..good
        },
        UpdateState {
            floor_version: Version(0, 4, 0),
            ..good
        },
    ] {
        assert!(matches!(
            s.record_update_state(bad),
            Err(StoreError::Refused(_))
        ));
    }
    drop(s);
    // Starting an older build does not lower the recorded version either.
    assert_eq!(open(&d.0).0.update_state(), good);
}

// ------------------------------------------------------------------ tampering and rollback

/// The central one: putting back the old, not-yet-revoked body of a revoked device. The body is
/// authentic for that row, so only the root detects it.
#[test]
fn replayed_row_cannot_resurrect_revoked_device() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    drop(s);
    let old: Vec<u8> = d.raw(|c| {
        c.query_row("SELECT body FROM device WHERE id = 'dev-a'", [], |r| {
            r.get(0)
        })
        .unwrap()
    });
    let (mut s, _) = open(&d.0);
    s.revoke_device("dev-a", now()).unwrap();
    drop(s);
    d.raw(|c| {
        assert_eq!(
            c.execute("UPDATE device SET body = ?1 WHERE id = 'dev-a'", [&old])
                .unwrap(),
            1
        )
    });
    let e = open_err(&d.0);
    assert!(
        matches!(&e, OpenError::Corrupt(m) if m.contains("root mismatch")),
        "{e}"
    );
}

#[test]
fn edited_database_is_refused() {
    let edits: &[(&str, &str)] = &[
        ("device removed", "DELETE FROM device WHERE id = 'dev-b'"),
        (
            "bodies swapped",
            "UPDATE device SET body = (SELECT d.body FROM device d WHERE d.id <> device.id)",
        ),
        (
            "row renamed",
            "UPDATE device SET id = 'dev-c' WHERE id = 'dev-a'",
        ),
        (
            "lock row removed",
            "DELETE FROM state WHERE id = 'emergency'",
        ),
        (
            "foreign body in another table",
            "UPDATE state SET body = (SELECT body FROM device LIMIT 1) WHERE id = 'emergency'",
        ),
        (
            "audit tail removed",
            "DELETE FROM audit WHERE seq = (SELECT max(seq) FROM audit)",
        ),
        (
            "audit head removed",
            "DELETE FROM audit WHERE seq = (SELECT min(seq) FROM audit)",
        ),
        ("manifest removed", "DELETE FROM manifest"),
        ("empty body", "UPDATE manifest SET body = x''"),
        ("wrong type", "UPDATE manifest SET body = 'text'"),
        (
            "trigger added",
            "CREATE TRIGGER t AFTER UPDATE ON device BEGIN DELETE FROM audit; END",
        ),
        ("schema version reset", "PRAGMA user_version = 0"),
    ];
    for (what, sql) in edits {
        let d = TestDir::new();
        let (mut s, _) = open(&d.0);
        s.register_device(device("dev-a")).unwrap();
        s.register_device(device("dev-b")).unwrap();
        drop(s);
        d.raw(|c| c.execute_batch(sql).unwrap());
        let e = open_err(&d.0);
        assert!(matches!(e, OpenError::Corrupt(_)), "{what}: {e}");
    }
}

#[test]
fn flipped_ciphertext_bit_and_damaged_files_are_refused() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    drop(s);
    let good = fs::read(d.db()).unwrap();
    // One flipped bit in every page, at varying offsets: each must be caught. The first 16 bytes
    // are the key salt.
    let mut damaged = vec![Vec::new(), b"not a database".to_vec(), vec![0; 8192]];
    for (n, page) in (0..good.len()).step_by(4096).enumerate() {
        let mut bad = good.clone();
        bad[page + 100 + (n * 733) % 3900] ^= 1;
        damaged.push(bad);
    }
    let mut bad = good.clone();
    bad[3] ^= 1;
    damaged.push(bad);
    for content in damaged {
        fs::write(d.db(), &content).unwrap();
        let e = open_err(&d.0);
        assert!(matches!(e, OpenError::Corrupt(_)), "{e}");
    }
    fs::write(d.db(), &good).unwrap();
    open(&d.0);
}

/// SQLite must never get to read a planted WAL: it is refused before the database is opened,
/// and left as it was.
#[test]
fn planted_wal_is_refused_before_sqlite_reads_it() {
    let d = TestDir::new();
    drop(open(&d.0));
    let before = fs::read(d.db()).unwrap();
    for suffix in ["-wal", "-shm"] {
        let side = d.store().join(format!("{DB_FILE}{suffix}"));
        fs::write(&side, b"planted").unwrap();
        let e = open_err(&d.0);
        assert!(
            matches!(&e, OpenError::Corrupt(m) if m.contains(suffix)),
            "{e}"
        );
        assert_eq!(fs::read(&side).unwrap(), b"planted");
        assert_eq!(fs::read(d.db()).unwrap(), before);
        fs::remove_file(&side).unwrap();
    }
    open(&d.0);
}

#[test]
fn older_database_or_mismatched_anchor_is_refused() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    drop(s);
    let (old_db, old_anchor) = (fs::read(d.db()).unwrap(), fs::read(d.anchor()).unwrap());
    let (mut s, _) = open(&d.0);
    s.revoke_device("dev-a", now()).unwrap();
    drop(s);
    let (new_db, new_anchor) = (fs::read(d.db()).unwrap(), fs::read(d.anchor()).unwrap());

    // The consistent older database, in which dev-a is still active.
    fs::write(d.db(), &old_db).unwrap();
    let e = open_err(&d.0);
    assert!(matches!(e, OpenError::RolledBack { .. }), "{e}");
    fs::write(d.db(), &new_db).unwrap();

    // Exactly one generation behind is the normal crash window: accepted and repaired.
    fs::write(d.anchor(), &old_anchor).unwrap();
    let (mut s, l) = open(&d.0);
    assert!(find(&l, "dev-a").unwrap().revoked_at.is_some());
    assert_ne!(fs::read(d.anchor()).unwrap(), old_anchor, "anchor repaired");
    s.set_emergency(true, now()).unwrap();
    drop(s);

    // Two behind is not.
    let current = fs::read(d.anchor()).unwrap();
    fs::write(d.anchor(), &old_anchor).unwrap();
    assert!(matches!(open_err(&d.0), OpenError::RolledBack { .. }));
    // Right generation distance, different history: not linked by prev_root.
    let other = TestDir::new();
    open(&other.0);
    fs::copy(other.anchor(), d.anchor()).unwrap();
    assert!(matches!(open_err(&d.0), OpenError::Corrupt(_)));
    fs::write(d.anchor(), b"short").unwrap();
    assert!(matches!(open_err(&d.0), OpenError::Corrupt(_)));
    fs::write(d.anchor(), &new_anchor).unwrap();
    open(&d.0); // one behind again
    fs::write(d.anchor(), &current).unwrap();
    open(&d.0);
}

/// Same generation number but a different history (a fork) is refused as well.
#[test]
fn forked_database_is_refused() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    drop(s);
    let base = d.save();
    let (mut s, _) = open(&d.0);
    s.set_emergency(true, now()).unwrap();
    drop(s);
    let fork = d.save();
    d.put_everything(&base);
    let (mut s, _) = open(&d.0);
    s.revoke_device("dev-a", now()).unwrap();
    drop(s);
    fs::write(d.db(), &fork.files[0]).unwrap();
    assert!(matches!(
        open_err(&d.0),
        OpenError::RolledBack { database, anchor } if database == anchor
    ));
    // With its own anchor, only the record can tell.
    d.put_files(&fork);
    let e = assert_refused_unchanged(&d, is_review);
    assert!(e.to_string().contains("does not match"), "{e}");
}

// ------------------------------------------------------------------ rollback detection

/// The directory and the record must be exactly as before.
#[track_caller]
fn assert_refused_unchanged(d: &TestDir, want: fn(&OpenError) -> bool) -> OpenError {
    let before = (tree(&d.0), d.record());
    let mut last = None;
    for _ in 0..2 {
        let e = open_err(&d.0);
        assert!(want(&e), "{e}");
        assert_eq!((tree(&d.0), d.record()), before, "changed by: {e}");
        let text = e.to_string();
        // There is no such command yet, and no error may suggest to edit the registry.
        assert!(!text.contains("--recover"), "{text}");
        for (at, _) in text.match_indices("delete the re") {
            let start = text[..at].rfind(". ").map_or(0, |i| i + 2);
            assert!(text[start..at].starts_with("Do not "), "{text}");
        }
        last = Some(e);
    }
    last.unwrap()
}

pub(super) fn is_review(e: &OpenError) -> bool {
    let text = e.to_string();
    matches!(e, OpenError::ReviewRequired(_))
        && text.contains("neither the service nor pairing has started")
        && text.contains("agettalk-bridge recover")
        && text.contains("which options apply here")
        && !text.contains("newest copy")
}

/// Putting back an older database with its anchor, or the whole older directory, brings back
/// nothing: not a revoked device, and not an unlocked bridge. It is refused every time, and
/// nothing is changed. So putting the newest copy back still works, without a review.
#[test]
fn restoring_an_older_copy_is_refused_and_the_newest_copy_still_works() {
    for whole_directory in [false, true] {
        for commits in [1, 3] {
            let d = TestDir::new();
            let (mut s, _) = open(&d.0);
            s.register_device(device("dev-a")).unwrap();
            drop(s);
            let (old, newest) = (d.0.with_extension("old"), d.0.with_extension("newest"));
            copy_dir(&d.0, &old);
            let (mut s, _) = open(&d.0);
            s.revoke_device("dev-a", now()).unwrap();
            for _ in 1..commits {
                s.set_emergency(true, now()).unwrap();
            }
            drop(s);
            copy_dir(&d.0, &newest);
            let put_back = |from: &Path| {
                if whole_directory {
                    fs::remove_dir_all(&d.0).unwrap();
                    copy_dir(from, &d.0);
                } else {
                    for file in [DB_FILE, ANCHOR_FILE] {
                        let from = from.join(STORE_DIR).join(file);
                        fs::copy(from, d.store().join(file)).unwrap();
                    }
                }
            };
            put_back(&old);
            assert_refused_unchanged(&d, is_review);
            put_back(&newest);
            let (_s, l) = open(&d.0);
            assert!(find(&l, "dev-a").unwrap().revoked_at.is_some());
            assert_eq!(l.emergency_locked, commits > 1);
        }
    }
}

/// **Known limit**: if HKCU goes back to the same point as well, for example with an image of the
/// whole disk, nothing on this PC can tell, and a revoked device comes back. If this test ever
/// fails, update ADR-0004 and docs/RECOVERY.md.
#[test]
fn known_limit_restoring_the_registry_as_well_is_not_detected() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    drop(s);
    let old = d.save();
    let (mut s, _) = open(&d.0);
    s.revoke_device("dev-a", now()).unwrap();
    drop(s);
    d.put_files(&old);
    assert_refused_unchanged(&d, is_review);
    d.put_everything(&old);
    let (_s, l) = open(&d.0);
    assert!(find(&l, "dev-a").unwrap().revoked_at.is_none());
}

/// A store without a record gets one at generation 1 only. After that, it may be an old copy from
/// before its record existed, so it needs a review. Linux and macOS: not even at generation 1 once
/// the marker shows that its record was confirmed (`no_second_first_record`), and a store that
/// lost only the marker still gets its record.
#[test]
fn a_store_without_a_record_is_accepted_only_at_generation_1() {
    let none = |d: &TestDir| {
        let mut nothing = d.save();
        nothing.record = SavedRecord::default();
        d.put_everything(&nothing);
        assert!(d.record().is_empty());
    };
    let d = TestDir::new();
    drop(open(&d.0));
    none(&d);
    #[cfg(not(windows))]
    {
        let e = assert_refused_unchanged(&d, is_review);
        assert!(e.to_string().contains("no rollback record"), "{e}");
        fs::remove_file(d.0.join(MARKER_FILE)).unwrap();
    }
    let (mut s, l) = open(&d.0);
    assert!(!l.first_run && !d.record().is_empty());
    assert!(d.0.join(MARKER_FILE).exists());
    s.register_device(device("dev-a")).unwrap();
    drop(s);
    none(&d);
    assert_refused_unchanged(&d, is_review);
}

/// Linux and macOS (`no_second_first_record`, S5 review f): a generation 1 store with the marker
/// whose record is there but unreadable is a review too (`NoReadableRecord`), never a new record
/// over the damaged one. Without the marker it gets its record, as on Windows.
#[cfg(not(windows))]
#[test]
fn a_damaged_record_at_generation_1_is_a_review_once_the_marker_is_there() {
    let d = TestDir::new();
    drop(open(&d.0));
    plant_record(&d.0, &record_root(&d.0), 0, b"torn");
    let e = assert_refused_unchanged(&d, is_review);
    let reason = crate::record::ReviewReason::NoReadableRecord.to_string();
    assert!(e.to_string().contains(&reason), "{e}");
    fs::remove_file(d.0.join(MARKER_FILE)).unwrap();
    let (_s, l) = open(&d.0);
    assert!(!l.first_run && d.0.join(MARKER_FILE).exists());
}

/// A copied or moved directory has no record at its new path, and one that was deleted has a
/// record but no store. Neither may be used, and a first run needs a place that has neither.
#[test]
fn copied_moved_and_removed_stores_are_refused() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    drop(s);
    let at = |name: &str| TestDir::at(&d, name);
    let copied = at("copied");
    copy_dir(&d.0, &copied.0);
    assert_refused_unchanged(&copied, is_review);
    assert!(copied.record().is_empty());
    // The original still works.
    drop(open(&d.0));
    // A different letter case is the same directory here, but not a different path either.
    let moved = at("moved");
    fs::rename(&d.0, &moved.0).unwrap();
    assert_refused_unchanged(&moved, is_review);

    // Nothing is left but the record. Not even an identity may be created there.
    let removed = |e: &OpenError| {
        let text = e.to_string();
        matches!(e, OpenError::StoreRemoved(_))
            && text.contains("does not create a new identity")
            && text.contains("agettalk-bridge recover")
            && text.contains("paired again")
    };
    let e = open_err(&d.0);
    assert!(removed(&e), "{e}");
    assert_refused_unchanged(&d, removed);
    assert!(!d.store().exists() && !d.0.join(STAGING_DIR).exists());
    // The newest copy still works there.
    fs::remove_dir_all(&d.0).unwrap();
    fs::rename(&moved.0, &d.0).unwrap();
    let (_s, l) = open(&d.0);
    assert!(find(&l, "dev-a").is_some());
}

/// Several stores under one record root have separate records. Swapping them is detected.
#[test]
fn several_stores_have_separate_records() {
    let a = TestDir::new();
    let b = TestDir::at(&a, "other");
    for (d, id) in [(&a, "dev-a"), (&b, "dev-b")] {
        let (mut s, l) = open(&d.0);
        assert!(l.first_run);
        s.register_device(device(id)).unwrap();
    }
    assert_ne!(a.record(), b.record());
    let aside = a.0.with_extension("aside");
    let swap = || {
        fs::rename(&a.0, &aside).unwrap();
        fs::rename(&b.0, &a.0).unwrap();
        fs::rename(&aside, &b.0).unwrap();
    };
    swap();
    for d in [&a, &b] {
        let e = assert_refused_unchanged(d, is_review);
        assert!(e.to_string().contains("belongs to another store"), "{e}");
    }
    swap();
    assert!(find(&open(&a.0).1, "dev-a").is_some());
    assert!(find(&open(&b.0).1, "dev-b").is_some());
}

/// A damaged slot could have been newer, so a store that matches the other one needs a review. A
/// value that a newer version may have written refuses, and is never called damaged. Neither
/// becomes a first run, also not in an empty directory.
#[test]
fn damaged_and_newer_records_are_refused_and_kept() {
    let newer = |e: &OpenError| {
        matches!(e, OpenError::RecordRefused(m) if m.contains("newer"))
            && e.to_string().contains("Do not delete the record")
    };
    for (value, want) in [
        (&b"torn"[..], is_review as fn(&OpenError) -> bool),
        (b"AGTREC02 something new", newer),
    ] {
        for slot in [0, 1] {
            let d = TestDir::new();
            let (mut s, _) = open(&d.0);
            s.register_device(device("dev-a")).unwrap();
            drop(s);
            // Generation 1 is in the first slot and generation 2, the newest, in the second one.
            // Without the newest, the store would be one linked commit ahead, which is normal.
            if slot == 1 && value == b"torn" {
                continue;
            }
            plant_record(&d.0, &record_root(&d.0), slot, value);
            assert_refused_unchanged(&d, want);
            if value != b"torn" {
                fs::remove_dir_all(d.store()).unwrap();
                fs::remove_file(d.0.join(MARKER_FILE)).unwrap();
                assert_refused_unchanged(&d, want);
            }
        }
    }
}

/// If DPAPI cannot decrypt the record, the start is refused as that. It is never a review, a
/// removed store or a first run, also for an empty directory. Nothing is changed, and once DPAPI
/// works again, the store opens as before.
#[test]
fn a_dpapi_failure_is_never_a_review_or_a_first_run() {
    struct NoRecord(Arc<dyn KeyProtector>);
    impl KeyProtector for NoRecord {
        fn protect(&self, p: KeyPurpose, secret: &[u8]) -> Result<Vec<u8>, ProtectError> {
            self.0.protect(p, secret)
        }
        fn unprotect(
            &self,
            p: KeyPurpose,
            blob: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, ProtectError> {
            match p {
                KeyPurpose::RollbackRecord => Err(ProtectError::Os(13)),
                p => self.0.unprotect(p, blob),
            }
        }
    }
    let broken = |d: &TestDir| {
        let options = opts_with(&d.0, Arc::new(NoRecord(platform_protector().unwrap())));
        Store::open(options).err().unwrap()
    };
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    drop(s);
    let before = (tree(&d.0), d.record());
    let e = broken(&d);
    assert!(matches!(e, OpenError::Record(_)), "{e}");
    assert_eq!((tree(&d.0), d.record()), before);
    assert!(find(&open(&d.0).1, "dev-a").is_some());
    let aside = d.0.with_extension("aside");
    fs::rename(&d.0, &aside).unwrap();
    let e = broken(&d);
    assert!(matches!(e, OpenError::Record(_)), "{e}");
    assert!(!d.store().exists() && !d.0.join(STAGING_DIR).exists());
    assert_eq!(d.record(), before.1);
}

/// Only a fault that is certain takes part in the decision as a damaged or mismatched store. An
/// error of the key store, a file, the database or the record says nothing about the store.
#[test]
fn only_certain_faults_count_as_a_damaged_store() {
    let io = || io::Error::other("test");
    for e in [
        OpenError::KeyLocked {
            part: "db.key",
            source: ProtectError::Os(0x8009_000b),
        },
        OpenError::Io {
            what: "test",
            source: io(),
        },
        OpenError::Database("test".into()),
        OpenError::Record("test".into()),
        OpenError::Create,
    ] {
        assert!(e.store_check().is_none(), "{e}");
    }
    for e in [
        OpenError::MissingPart("anchor"),
        OpenError::KeyMismatch("db.key"),
        OpenError::Corrupt("test".into()),
    ] {
        assert!(matches!(e.store_check(), Some(StoreCheck::Invalid)), "{e}");
    }
    let e = OpenError::NewerSchema {
        found: 2,
        supported: 1,
    };
    assert!(
        matches!(e.store_check(), Some(StoreCheck::NewerSchema)),
        "{e}"
    );
    let e = OpenError::RolledBack {
        database: 1,
        anchor: 2,
    };
    let check = e.store_check();
    assert!(matches!(check, Some(StoreCheck::AnchorMismatch)), "{e}");
}

/// The registry can fail at a start: reading and flushing first, then writing. It never continues
/// without the record, and a retry works.
#[test]
fn record_errors_stop_a_start() {
    use crate::record::{Fault, SlotName};
    let faulty = |d: &TestDir, at: Fault| {
        let mut o = opts(&d.0);
        o.record_fault_hook = Some(Arc::new(move |p| if p == at { Err(1016) } else { Ok(()) }));
        Store::open(o).err()
    };
    let d = TestDir::new();
    // In a first run, the store is complete, but the marker is not written before the record.
    for at in [Fault::Set(SlotName::A), Fault::Flush] {
        let e = faulty(&d, at).unwrap();
        assert!(matches!(e, OpenError::Record(_)), "{e}");
        assert!(
            d.store().exists() && !d.0.join(MARKER_FILE).exists(),
            "{at:?}"
        );
    }
    drop(open(&d.0));
    assert!(d.0.join(MARKER_FILE).exists());
    let before = (tree(&d.0), d.record());
    for at in [
        Fault::OpenFlush,
        Fault::Read(SlotName::A),
        Fault::Read(SlotName::B),
    ] {
        let e = faulty(&d, at).unwrap();
        assert!(matches!(e, OpenError::Record(_)), "{at:?}: {e}");
        assert_eq!((tree(&d.0), d.record()), before, "{at:?}");
    }
}

// ------------------------------------------------------------------ unsafe directories (F2)

/// Everything that another account could use against the store is refused before anything in it
/// is opened, also the lock file, and nothing is changed.
/// Windows ACLs and junctions; Linux and macOS have their own in `acl_unix` and `unix_tests`.
#[cfg(windows)]
#[test]
fn unsafe_directories_are_refused_and_not_changed() {
    use crate::acl::tests::{junction, loose, private_dacl, set_dacl};
    let unsafe_dir = |e: &OpenError| matches!(e, OpenError::UnsafeDirectory(_));
    // The record cannot be looked up while the directory is not safe, so it is compared later.
    let refused = |d: &TestDir| {
        let before = tree(&d.0);
        for _ in 0..2 {
            let e = open_err(&d.0);
            assert!(unsafe_dir(&e), "{e}");
            assert_eq!(tree(&d.0), before, "changed by: {e}");
        }
    };
    let store = || {
        let d = TestDir::new();
        let (mut s, _) = open(&d.0);
        s.register_device(device("dev-a")).unwrap();
        drop(s);
        d
    };
    // Loose ACLs, also if others can only read.
    for target in [
        PathBuf::new(),
        STORE_DIR.into(),
        Path::new(STORE_DIR).join(DB_FILE),
    ] {
        let d = store();
        let record = d.record();
        let target = d.0.join(&target);
        set_dacl(&target, &loose("", "FR"));
        refused(&d);
        // Safe again: it opens, and the record is the same.
        set_dacl(&target, &private_dacl());
        assert_eq!(d.record(), record);
        drop(open(&d.0));
    }
    // A planted file with a loose ACL, whatever its name.
    let d = store();
    let planted = d.store().join("anchor.tmp");
    fs::write(&planted, b"planted").unwrap();
    set_dacl(&planted, &loose("", "FA"));
    refused(&d);
    assert_eq!(fs::read(&planted).unwrap(), b"planted");
    // A safe leftover of an interrupted replacement still works.
    let d = store();
    fs::copy(d.anchor(), d.store().join("anchor.tmp")).unwrap();
    drop(open(&d.0));

    let d = store();
    fs::hard_link(d.anchor(), d.0.with_extension("link")).unwrap();
    refused(&d);

    // A junction instead of the store, and instead of the data directory.
    let d = store();
    let aside = d.0.with_extension("aside");
    fs::rename(d.store(), &aside).unwrap();
    junction(&d.store(), &aside);
    let e = open_err(&d.0);
    assert!(unsafe_dir(&e) && e.to_string().contains("junction"), "{e}");
    fs::remove_dir(d.store()).unwrap();
    fs::rename(&aside, d.store()).unwrap();
    drop(open(&d.0));
    fs::rename(&d.0, &aside).unwrap();
    junction(&d.0, &aside);
    let e = open_err(&d.0);
    assert!(unsafe_dir(&e) && e.to_string().contains("junction"), "{e}");
    fs::remove_dir(&d.0).unwrap();
}

// ------------------------------------------------------------------ order of writes

/// Everything that a start may have to write is due: the anchor, the record, two migrations, the
/// marker and the version. None of it is written before every check and the decision are done.
#[test]
fn nothing_is_written_before_every_check_is_done() {
    let d = TestDir::new();
    let (on, hook) = switch(FaultPoint::BeforeAnchor);
    let (mut s, _) = Store::open(opts_fault(&d.0, move |p| hook(p))).unwrap();
    on.store(true, Ordering::SeqCst);
    s.register_device(device("dev-a")).unwrap_err();
    drop(s);
    fs::remove_file(d.0.join(MARKER_FILE)).unwrap();
    let before = (tree(&d.0), d.record());
    let mut o = opts_fault(&d.0, |p| match p {
        FaultPoint::ChecksDone => Err(io::Error::other("stopped")),
        _ => Ok(()),
    });
    o.installed_version = Version(0, 2, 0);
    let e = Store::open_with_schema(o, TEST_SCHEMA_2).err().unwrap();
    assert!(matches!(e, OpenError::Io { .. }), "{e}");
    assert_eq!((tree(&d.0), d.record()), before);

    let mut o = opts(&d.0);
    o.installed_version = Version(0, 2, 0);
    let (s, l) = Store::open_with_schema(o, TEST_SCHEMA_2).unwrap();
    assert!(find(&l, "dev-a").is_some());
    assert_eq!(s.update_state().installed_version, Version(0, 2, 0));
    assert_eq!(s.current.index.generation, 4);
    assert!(d.0.join(MARKER_FILE).exists());
}

/// The marker is written only after the record, in a first run and at any other start.
#[test]
fn the_marker_comes_after_the_record() {
    for first_run in [true, false] {
        let d = TestDir::new();
        if !first_run {
            drop(open(&d.0));
            fs::remove_file(d.0.join(MARKER_FILE)).unwrap();
            let mut nothing = d.save();
            nothing.record = SavedRecord::default();
            d.put_everything(&nothing);
        }
        let (data, seen) = (d.0.clone(), Arc::new(AtomicBool::new(false)));
        let reached = seen.clone();
        let mut o = opts_fault(&d.0, move |p| {
            if p == FaultPoint::BeforeMarker {
                assert!(!save_record(&data, &record_root(&data)).is_empty());
                reached.store(true, Ordering::SeqCst);
            }
            Ok(())
        });
        let data = d.0.clone();
        o.record_fault_hook = Some(Arc::new(move |_| {
            assert!(!data.join(MARKER_FILE).exists(), "the marker came first");
            Ok(())
        }));
        // Only until the marker is there: no commit follows.
        drop(Store::open(o).unwrap());
        assert!(seen.load(Ordering::SeqCst) && d.0.join(MARKER_FILE).exists());
    }
}

/// What a commit reports if the anchor or any step of the record fails. Each one is "saved, but
/// not protected", with the change in the database. Nothing more is written until both are
/// current, not even a request that would change nothing. Then that returns `Ok`, and the copy
/// from before is refused.
#[test]
fn a_commit_succeeds_only_when_the_database_anchor_and_record_are_current() {
    use crate::record::Fault;
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Fails {
        Anchor,
        AfterAnchor,
        Set,
        Flush,
    }
    for fails in [Fails::Anchor, Fails::AfterAnchor, Fails::Set, Fails::Flush] {
        let d = TestDir::new();
        let on = Arc::new(AtomicBool::new(false));
        let switch = on.clone();
        let mut o = opts_fault(&d.0, move |p| {
            let here = match fails {
                Fails::Anchor => p == FaultPoint::BeforeAnchor,
                Fails::AfterAnchor => p == FaultPoint::AfterAnchor,
                Fails::Set | Fails::Flush => false,
            };
            if here && switch.load(Ordering::SeqCst) {
                return Err(io::Error::other("injected"));
            }
            Ok(())
        });
        let switch = on.clone();
        o.record_fault_hook = Some(Arc::new(move |p| {
            let here = match p {
                Fault::Set(_) => fails == Fails::Set,
                Fault::Flush => fails == Fails::Flush,
                _ => false,
            };
            if here && switch.load(Ordering::SeqCst) {
                return Err(1016);
            }
            Ok(())
        }));
        let (mut s, _) = Store::open(o).unwrap();
        s.register_device(device("dev-a")).unwrap();
        let generation = s.current.index.generation;
        on.store(true, Ordering::SeqCst);
        let e = s.revoke_device("dev-a", now()).unwrap_err();
        assert!(matches!(e, StoreError::AnchorBehind(_)), "{fails:?}: {e}");
        assert!(!e.nothing_written() && !e.is_permanent(), "{fails:?}: {e}");
        assert_eq!(s.current.index.generation, generation + 1, "{fails:?}");
        // After `AfterAnchor`, only the record is behind, so nothing fails any more.
        if fails != Fails::AfterAnchor {
            for result in [
                s.set_emergency(true, now()),
                // It would change nothing, but the protection is not current.
                s.revoke_device("dev-a", now()).map(|_| ()),
                s.audit_log(5).map(|_| ()),
            ] {
                let e = result.unwrap_err();
                assert!(matches!(e, StoreError::NotSaved(_)), "{fails:?}: {e}");
                assert_eq!(s.current.index.generation, generation + 1, "{fails:?}");
            }
        }
        on.store(false, Ordering::SeqCst);
        let again = s.revoke_device("dev-a", now());
        assert_eq!(again, Ok(RevokeResult::AlreadyRevoked), "{fails:?}");
        let newest = d.record();
        s.set_emergency(true, now()).unwrap();
        assert_ne!(d.record(), newest, "{fails:?}: the commit was not recorded");
        drop(s);
        let (_s, l) = open(&d.0);
        assert!(l.emergency_locked && find(&l, "dev-a").unwrap().revoked_at.is_some());
    }
}

/// `Ok` proves that the store is settled: no later read touches the anchor or the registry, or
/// reopens the database. After a commit that is not protected, a read repairs that, so it can
/// write. The daemon relies on both when it leaves a store that does not close.
#[test]
fn after_a_success_reading_the_audit_log_never_writes() {
    let d = TestDir::new();
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let failing = Arc::new(AtomicBool::new(false));
    let (count, fail) = (writes.clone(), failing.clone());
    let mut o = opts_fault(&d.0, move |p| {
        match p {
            FaultPoint::BeforeRequest => {}
            FaultPoint::BeforeAnchor if fail.load(Ordering::SeqCst) => {
                return Err(io::Error::other("injected"));
            }
            _ => {
                count.fetch_add(1, Ordering::SeqCst);
            }
        }
        Ok(())
    });
    let count = writes.clone();
    o.record_fault_hook = Some(Arc::new(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    let (mut s, _) = Store::open(o).unwrap();
    let files = || (tree(&d.0.join(STORE_DIR)), d.record());
    let quiet = |s: &mut Store| {
        let before = files();
        writes.store(0, Ordering::SeqCst);
        for _ in 0..3 {
            s.audit_log(5).unwrap();
            let _ = s.update_state();
        }
        let same = files() == before;
        (writes.load(Ordering::SeqCst), same)
    };
    assert_eq!(quiet(&mut s), (0, true), "after opening");
    s.register_device(device("dev-a")).unwrap();
    assert_eq!(quiet(&mut s), (0, true), "after a commit");
    let refused = s.register_device(device("dev-a"));
    assert!(matches!(refused, Err(StoreError::Refused(_))));
    assert_eq!(quiet(&mut s), (0, true), "after a refused request");
    failing.store(true, Ordering::SeqCst);
    s.set_emergency(true, now()).unwrap_err();
    failing.store(false, Ordering::SeqCst);
    let (wrote, same) = quiet(&mut s);
    assert!(
        wrote > 0 && !same,
        "a read must repair the protection first"
    );
    assert_eq!(quiet(&mut s), (0, true), "after the repair");
}

/// When the store is dropped, also on an error during the start, its database is already closed
/// when the record is, and the lock is released last. The protector is the last thing that the
/// record drops before its lock. Windows only: it needs a sharing mode to see an open file.
#[cfg(windows)]
#[test]
fn the_database_closes_before_the_record_and_the_lock() {
    use std::os::windows::fs::OpenOptionsExt;
    #[derive(Debug, Default, PartialEq, Eq)]
    struct Seen(Option<(bool, bool)>);
    struct Probe {
        inner: Arc<dyn KeyProtector>,
        data: PathBuf,
        seen: Arc<Mutex<Seen>>,
    }
    impl KeyProtector for Probe {
        fn protect(&self, p: KeyPurpose, secret: &[u8]) -> Result<Vec<u8>, ProtectError> {
            self.inner.protect(p, secret)
        }
        fn unprotect(
            &self,
            p: KeyPurpose,
            blob: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, ProtectError> {
            self.inner.unprotect(p, blob)
        }
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            let exclusive = |path: PathBuf| {
                let file = fs::OpenOptions::new().read(true).share_mode(0).open(path);
                file.is_ok()
            };
            let db_closed = exclusive(self.data.join(STORE_DIR).join(DB_FILE));
            let lock_held = !exclusive(self.data.join(LOCK_FILE));
            self.seen.lock().unwrap().0 = Some((db_closed, lock_held));
        }
    }
    for stop in [
        None,
        Some(FaultPoint::ChecksDone),
        Some(FaultPoint::BeforeMigration),
        Some(FaultPoint::AfterMigration),
        Some(FaultPoint::BeforeMarker),
        Some(FaultPoint::AfterMarker),
    ] {
        let d = TestDir::new();
        drop(open(&d.0));
        let seen = Arc::new(Mutex::new(Seen::default()));
        let probe = Probe {
            inner: platform_protector().unwrap(),
            data: d.0.clone(),
            seen: seen.clone(),
        };
        let mut o = opts_with(&d.0, Arc::new(probe));
        o.fault_hook = Some(Arc::new(move |p| {
            if Some(p) == stop {
                return Err(io::Error::other("stopped"));
            }
            Ok(())
        }));
        let opened = Store::open_with_schema(o, TEST_SCHEMA_2);
        assert_eq!(opened.is_ok(), stop.is_none(), "{stop:?}");
        drop(opened);
        let want = Seen(Some((true, true)));
        assert_eq!(*seen.lock().unwrap(), want, "{stop:?}: (closed, lock held)");
    }
}

/// Each way to lose the record while running is permanent: the commit stays saved but unprotected,
/// and nothing is written after that. A restart refuses.
#[test]
fn a_newer_record_that_appears_while_running_stops_the_store_for_good() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    plant_record(&d.0, &record_root(&d.0), 0, b"AGTREC02 something new");
    let planted = d.record();
    let e = s.revoke_device("dev-a", now()).unwrap_err();
    assert!(matches!(e, StoreError::AnchorBehind(_)), "{e}");
    assert!(e.is_permanent(), "{e}");
    let before = tree(&d.store());
    for _ in 0..2 {
        let e = s.set_emergency(true, now()).unwrap_err();
        assert!(matches!(e, StoreError::NotSaved(_)), "{e}");
        assert!(e.is_permanent(), "{e}");
    }
    assert_eq!((tree(&d.store()), d.record()), (before, planted));
    drop(s);
    assert_refused_unchanged(&d, |e| matches!(e, OpenError::RecordRefused(_)));
}

// ------------------------------------------------------------------ kills during commits

/// Everything that commits, and how to tell whether it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Register,
    Revoke,
    Lock,
    Unlock,
    Reject,
    Update,
    /// `raise_installed_version`, during a start.
    Raise,
}

const OPS: [Op; 7] = [
    Op::Register,
    Op::Revoke,
    Op::Lock,
    Op::Unlock,
    Op::Reject,
    Op::Update,
    Op::Raise,
];

/// In this order. A commit at `AfterCommit` or later is in the database.
const COMMIT_STOPS: [&str; 9] = [
    "BeforeCommit",
    "AfterCommit",
    "BeforeAnchor",
    "AfterAnchor",
    "Set",
    "Flush",
    "Flushed",
    "AfterRecord",
    "Reported",
];
const IN_DATABASE: usize = 1;
const NEWER: Version = Version(0, 2, 0);

impl Op {
    fn prepare(self, dir: &Path) {
        let (mut s, _) = open(dir);
        s.register_device(device("dev-a")).unwrap();
        if self == Self::Unlock {
            s.set_emergency(true, now()).unwrap();
        }
    }

    fn run(self, s: &mut Store) -> Result<(), StoreError> {
        match self {
            Self::Register => s.register_device(device("dev-new")),
            Self::Revoke => s.revoke_device("dev-a", now()).map(|_| ()),
            Self::Lock => s.set_emergency(true, now()),
            Self::Unlock => s.set_emergency(false, now()),
            Self::Reject => s.record_pairing_rejected(now()),
            Self::Update => {
                let mut update = s.update_state();
                update.highest_counter = 7;
                s.record_update_state(update)
            }
            Self::Raise => Ok(()),
        }
    }

    fn happened(self, s: &mut Store, l: &Loaded) -> bool {
        match self {
            Self::Register => find(l, "dev-new").is_some(),
            Self::Revoke => find(l, "dev-a").unwrap().revoked_at.is_some(),
            Self::Lock => l.emergency_locked,
            Self::Unlock => !l.emergency_locked,
            Self::Reject => {
                let log = s.audit_log(1).unwrap();
                log[0].event == AuditEvent::PairRejected
            }
            Self::Update => s.update_state().highest_counter == 7,
            Self::Raise => s.update_state().installed_version == NEWER,
        }
    }
}

const COMMIT_OP: &str = "AGETTALK_TEST_COMMIT_OP";
const REPAIR: &str = "Repair";

/// A revocation is saved but its flush fails, which is reported. Then the next request first
/// repairs the record, and the process stops there.
fn repair_child(dir: &Path, stop: String) {
    use crate::record::Fault;
    let step = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let now_at = step.clone();
    let mut o = opts(dir);
    o.record_root = std::env::var(CHILD_ROOT).unwrap();
    o.record_fault_hook = Some(Arc::new(move |p| {
        let name = match p {
            Fault::Set(_) => "Set",
            Fault::Flush => "Flush",
            _ => return Ok(()),
        };
        match now_at.load(Ordering::SeqCst) {
            1 if name == "Flush" => Err(1016),
            2 if name == stop => {
                println!("\nCHILD-READY");
                loop {
                    std::thread::park();
                }
            }
            _ => Ok(()),
        }
    }));
    let (mut s, _) = Store::open(o).unwrap();
    step.store(1, Ordering::SeqCst);
    let e = s.revoke_device("dev-a", now()).unwrap_err();
    assert!(matches!(e, StoreError::AnchorBehind(_)), "{e}");
    step.store(2, Ordering::SeqCst);
    let _ = s.set_emergency(true, now());
    panic!("the requested point was never reached");
}

/// Killed inside `ready`, while it repairs the record for a request that has not written anything
/// yet. The earlier commit, which was reported as saved but unprotected, is still there. The new
/// one is not, and it was not reported.
#[test]
fn a_process_killed_while_repairing_the_record_keeps_the_saved_commit() {
    for stop in ["Set", "Flush"] {
        let d = TestDir::new();
        Op::Revoke.prepare(&d.0);
        let before = d.save();
        kill(commit_child(&d, REPAIR, stop).0);
        let (s, l) = open(&d.0);
        let revoked = find(&l, "dev-a").unwrap().revoked_at.is_some();
        assert_eq!((revoked, l.emergency_locked), (true, false), "{stop}");
        drop((s, l));
        d.put_files(&before);
        assert_refused_unchanged(&d, is_review);
    }
}

/// Start the helper and wait until it has stopped. Also returns whether it reported a success.
fn commit_child(d: &TestDir, op: &str, stop: &str) -> (Child, bool) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "store::tests::commit_child_helper",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(COMMIT_OP, op)
        .env(CHILD_POINT, stop)
        .env(CHILD_DIR, &d.0)
        .env(CHILD_ROOT, record_root(&d.0))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reported = false;
    let out = BufReader::new(child.stdout.take().unwrap());
    let ready = out.lines().map_while(Result::ok).any(|line| {
        reported |= line.contains("RESULT Ok");
        line.contains("CHILD-READY")
    });
    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        panic!("{op}: never reached {stop}");
    }
    (child, reported)
}

/// How long each part of a commit takes, with real files and the real registry. Run it alone:
/// `cargo test -p bridge-storage --lib -- --ignored --nocapture measure_commits`. Nothing is
/// checked: the times depend on the PC.
#[test]
#[ignore = "a measurement, not a check; run it alone with --nocapture"]
fn measure_commits() {
    use crate::record::Fault;
    use std::time::Instant;
    let d = TestDir::new();
    let marks: Arc<Mutex<Vec<(&'static str, Instant)>>> = Arc::default();
    let mark = marks.clone();
    let mut o = opts_fault(&d.0, move |p| {
        let name = match p {
            FaultPoint::BeforeRequest => "start",
            FaultPoint::AfterCommit => "committed",
            FaultPoint::AfterAnchor => "anchor",
            FaultPoint::AfterRecord => "flushed",
            _ => return Ok(()),
        };
        mark.lock().unwrap().push((name, Instant::now()));
        Ok(())
    });
    let mark = marks.clone();
    o.record_fault_hook = Some(Arc::new(move |p| {
        if p == Fault::Flush {
            mark.lock().unwrap().push(("set", Instant::now()));
        }
        Ok(())
    }));
    let (mut s, _) = Store::open(o).unwrap();
    const N: usize = 300;
    let mut parts: std::collections::BTreeMap<&str, Vec<f64>> = Default::default();
    for _ in 0..N {
        marks.lock().unwrap().clear();
        s.record_pairing_rejected(now()).unwrap();
        let marks = marks.lock().unwrap().clone();
        let at = |name| marks.iter().find(|m| m.0 == name).unwrap().1;
        for (part, from, to) in [
            ("1 database", "start", "committed"),
            ("2 anchor", "committed", "anchor"),
            ("3 protect, check and set the record", "anchor", "set"),
            ("4 flush HKCU", "set", "flushed"),
            ("5 whole commit", "start", "flushed"),
        ] {
            let ms = (at(to) - at(from)).as_secs_f64() * 1000.0;
            parts.entry(part).or_default().push(ms);
        }
    }
    println!("{N} commits, in ms:");
    for (part, mut ms) in parts {
        ms.sort_by(f64::total_cmp);
        let pick = |q: f64| ms[((ms.len() - 1) as f64 * q) as usize];
        println!(
            "{part}: median {:.1}, p95 {:.1}, p99 {:.1}, max {:.1}",
            pick(0.5),
            pick(0.95),
            pick(0.99),
            pick(1.0)
        );
    }
}

/// Not a test of its own: the other half of the next one. It does nothing unless started by it.
#[test]
fn commit_child_helper() {
    let Ok(op) = std::env::var(COMMIT_OP) else {
        return;
    };
    let stop = std::env::var(CHILD_POINT).unwrap();
    let dir = PathBuf::from(std::env::var_os(CHILD_DIR).unwrap());
    if op == REPAIR {
        return repair_child(&dir, stop);
    }
    let op = OPS.into_iter().find(|o| format!("{o:?}") == op).unwrap();
    let armed = Arc::new(AtomicBool::new(op == Op::Raise));
    let park = move |stop: &str, at: &str| {
        if stop == at {
            println!("\nCHILD-READY");
            loop {
                std::thread::park();
            }
        }
    };
    let (arm, want) = (armed.clone(), stop.clone());
    let mut o = opts_fault(&dir, move |p| {
        if arm.load(Ordering::SeqCst) {
            park(&want, &format!("{p:?}"));
        }
        Ok(())
    });
    o.record_root = std::env::var(CHILD_ROOT).unwrap();
    if op == Op::Raise {
        o.installed_version = NEWER;
    }
    let (arm, want) = (armed.clone(), stop.clone());
    let protect = Arc::new(AtomicBool::new(false));
    let set = protect.clone();
    o.record_fault_hook = Some(Arc::new(move |p| {
        use crate::record::Fault;
        if arm.load(Ordering::SeqCst) {
            match p {
                Fault::Set(_) => {
                    park(&want, "Set");
                    set.store(true, Ordering::SeqCst);
                }
                Fault::Flush => park(&want, "Flush"),
                _ => {}
            }
        }
        Ok(())
    }));
    let (mut s, _) = Store::open(o).unwrap();
    armed.store(true, Ordering::SeqCst);
    let result = op.run(&mut s);
    println!("RESULT {result:?}");
    result.unwrap();
    assert!(protect.load(Ordering::SeqCst), "the record was not written");
    // The result is out. Then everything must survive, whatever happens now.
    park(&stop, "Reported");
    panic!("the requested point was never reached");
}

/// Kill a real process at each boundary of each commit, and check what is on disk, what the owner
/// was told, and that a normal start needs no review. **This does not test power loss**: Windows
/// keeps what it was given, whether or not that was flushed.
///
/// * Before the commit: nothing of it is there, and nothing was reported.
/// * After it: the change is there, also if only the database has it, and whether or not it was
///   reported. The next start brings the anchor and record up to date. After that, the copy from
///   before is refused.
/// * Success is reported only after the record was flushed. So what was reported is never lost.
#[test]
fn a_process_killed_at_any_commit_boundary_loses_nothing_that_was_reported() {
    let mut checked = 0;
    for op in OPS {
        for (n, stop) in COMMIT_STOPS.into_iter().enumerate() {
            // This is the same moment as `AfterRecord`: the flush returned, and nothing else ran.
            if stop == "Flushed" {
                continue;
            }
            let d = TestDir::new();
            op.prepare(&d.0);
            let before = d.save();
            let (child, reported) = commit_child(&d, &format!("{op:?}"), stop);
            kill(child);
            let told = stop == "Reported" && op != Op::Raise;
            assert_eq!(reported, stop == "Reported", "{op:?} at {stop}");

            // A normal start, with the newer version already there for `Raise`.
            let (mut s, l) = open(&d.0);
            let happened = op.happened(&mut s, &l);
            assert_eq!(happened, n >= IN_DATABASE, "{op:?} at {stop}");
            assert!(happened || !told, "{op:?} at {stop}: reported, but lost");
            drop((s, l));
            let newest = d.save();
            // Everything is current after the start: another one changes nothing.
            drop(open(&d.0));
            let again = d.save();
            assert_eq!(again.files, newest.files, "{op:?} at {stop}");
            assert_eq!(again.record, newest.record, "{op:?} at {stop}");
            d.put_files(&before);
            if happened {
                assert_refused_unchanged(&d, is_review);
                d.put_files(&newest);
            }
            drop(open(&d.0));
            checked += 1;
        }
    }
    println!("KILLED: {checked} times");
    assert_eq!(checked, OPS.len() * (COMMIT_STOPS.len() - 1));
}

// ------------------------------------------------------------------ keys and missing parts

#[test]
fn missing_parts_are_refused_and_nothing_is_recreated() {
    let d = TestDir::new();
    let (s, first) = open(&d.0);
    drop(s);
    let parts = KEYS.iter().map(|k| k.1).chain([DB_FILE, ANCHOR_FILE]);
    for part in parts {
        let path = d.store().join(part);
        let aside = d.0.with_extension("aside");
        fs::rename(&path, &aside).unwrap();
        assert!(matches!(open_err(&d.0), OpenError::MissingPart(p) if p == part));
        assert!(!path.exists(), "{part} was recreated");
        fs::rename(&aside, &path).unwrap();
    }
    let (s, l) = open(&d.0);
    assert_eq!(l.identity.bridge_id, first.identity.bridge_id);
    drop(s);

    // The whole store gone, marker still there: not a first run.
    let aside = d.0.with_extension("store-aside");
    fs::rename(d.store(), &aside).unwrap();
    assert!(matches!(open_err(&d.0), OpenError::StoreMissing(_)));
    assert!(!d.store().exists() && !d.0.join(STAGING_DIR).exists());
    fs::rename(&aside, d.store()).unwrap();
    // All keys gone, database left.
    for (_, part) in KEYS {
        fs::remove_file(d.store().join(part)).unwrap();
    }
    assert!(matches!(open_err(&d.0), OpenError::MissingPart(_)));
}

#[test]
fn swapped_or_tampered_keys_are_refused() {
    let (d, other) = (TestDir::new(), TestDir::new());
    drop(open(&d.0));
    drop(open(&other.0));
    let path = |t: &TestDir, part: &str| t.store().join(part);
    let backup: Vec<_> = KEYS
        .iter()
        .map(|(_, p)| (*p, fs::read(path(&d, p)).unwrap()))
        .collect();
    let restore = || {
        for (p, data) in &backup {
            fs::write(path(&d, p), data).unwrap();
        }
    };
    // Swapped with another key of the same store.
    for (a, b) in [(0, 1), (1, 2), (0, 2)] {
        fs::write(path(&d, backup[a].0), &backup[b].1).unwrap();
        fs::write(path(&d, backup[b].0), &backup[a].1).unwrap();
        let e = open_err(&d.0);
        assert!(matches!(e, OpenError::KeyLocked { .. }), "{e}");
        restore();
    }
    for (part, data) in &backup {
        // Same key slot of another store of the same Windows user: DPAPI accepts it, we do not.
        fs::copy(path(&other, part), path(&d, part)).unwrap();
        let e = open_err(&d.0);
        assert!(matches!(e, OpenError::KeyMismatch(_)), "{part}: {e}");
        // Bit flip, truncation, plaintext.
        let mut flipped = data.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 1;
        for bad in [flipped, data[..data.len() - 1].to_vec(), KEY_MAGIC.to_vec()] {
            fs::write(path(&d, part), bad).unwrap();
            let e = open_err(&d.0);
            assert!(matches!(e, OpenError::KeyLocked { .. }), "{part}: {e}");
        }
        fs::write(path(&d, part), b"plain").unwrap();
        assert!(matches!(open_err(&d.0), OpenError::KeyMismatch(_)));
        restore();
    }
    // The complete key set of another store, with our database.
    for (_, part) in KEYS {
        fs::copy(path(&other, part), path(&d, part)).unwrap();
    }
    assert!(matches!(open_err(&d.0), OpenError::Corrupt(_)));
    restore();
    open(&d.0);
}

/// Everything in a directory, with its contents. The lock file is always empty, and cannot be
/// read while a store is open.
pub(super) fn tree(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut paths = Vec::new();
    files(dir, &mut paths);
    paths.sort();
    let read = |p: PathBuf| {
        let data = fs::read(&p).unwrap();
        (p, data)
    };
    paths.into_iter().map(read).collect()
}

/// Decrypts the rollback record, but none of the keys of the store.
struct LockedKeys(Arc<dyn KeyProtector>);

impl KeyProtector for LockedKeys {
    fn protect(&self, p: KeyPurpose, secret: &[u8]) -> Result<Vec<u8>, ProtectError> {
        self.0.protect(p, secret)
    }

    fn unprotect(&self, p: KeyPurpose, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, ProtectError> {
        match p {
            KeyPurpose::RollbackRecord => self.0.unprotect(p, blob),
            KeyPurpose::Database | KeyPurpose::ServerTls | KeyPurpose::DeviceCa => {
                Err(ProtectError::Os(0x8009_000b))
            }
        }
    }
}

/// A key store that refuses (locked profile, unsupported platform) stops a start. It never
/// leads to a plaintext fallback or to new keys.
#[test]
fn unavailable_key_store_fails_closed() {
    struct Locked;
    impl KeyProtector for Locked {
        fn protect(&self, _: KeyPurpose, _: &[u8]) -> Result<Vec<u8>, ProtectError> {
            Err(ProtectError::Unsupported("test"))
        }
        fn unprotect(&self, _: KeyPurpose, _: &[u8]) -> Result<Zeroizing<Vec<u8>>, ProtectError> {
            Err(ProtectError::Os(0x8009_000b))
        }
    }
    let locked = |dir: &Path| opts_with(dir, Arc::new(Locked));
    let fresh = TestDir::new();
    assert!(matches!(
        Store::open(locked(&fresh.0)),
        Err(OpenError::KeyLocked { .. })
    ));
    assert!(!fresh.store().exists());

    let d = TestDir::new();
    let (s, first) = open(&d.0);
    drop(s);
    // The record comes first. Not being able to decrypt it is not a missing or damaged record.
    let before = (tree(&d.0), d.record());
    let e = Store::open(locked(&d.0)).err().unwrap();
    assert!(matches!(e, OpenError::Record(_)), "{e}");
    // If only the keys of the store are unavailable, that says nothing about the store either.
    let only_keys = opts_with(&d.0, Arc::new(LockedKeys(platform_protector().unwrap())));
    let e = Store::open(only_keys).err().unwrap();
    assert!(matches!(e, OpenError::KeyLocked { .. }), "{e}");
    assert_eq!((tree(&d.0), d.record()), before, "something was changed");
    assert_eq!(open(&d.0).1.identity.bridge_id, first.identity.bridge_id);
}

/// The database really is SQLCipher, not plain SQLite that ignored the key: no header, and it
/// cannot be read without the key or with the record sealing key.
#[test]
fn database_is_sqlcipher_and_needs_its_own_key() {
    let d = TestDir::new();
    drop(open(&d.0));
    assert!(!fs::read(d.db()).unwrap().starts_with(b"SQLite format 3"));
    let count = |c: &Connection| {
        c.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'table'",
            [],
            |r| r.get::<_, i64>(0),
        )
    };
    let plain = Connection::open(d.db()).unwrap();
    assert!(count(&plain).is_err(), "readable without a key");
    drop(plain);
    let secret = d.db_secret();
    let (seal, cipher) = split_db_key(&secret).unwrap();
    assert_ne!(*seal, *cipher);
    let wrong = Connection::open(d.db()).unwrap();
    db::unlock(&wrong, seal).unwrap();
    assert!(
        count(&wrong).is_err(),
        "readable with the record sealing key"
    );
    drop(wrong);
    let right = d.unlocked(&d.db());
    // 4 base tables (audit, device, manifest, state) + 5 room tables from schema 3
    // (approval_key, host_key, profile, room, ssh_key) + exec_profile, ai_participant,
    // agent_icon, schedule, standing_approval, mcp_registration and cli_verified_version from
    // schema 5, browser_site and browser_approval from schema 6.
    assert_eq!(count(&right).unwrap(), 18);
    let version: String = right
        .query_row("PRAGMA cipher_version", [], |r| r.get(0))
        .unwrap();
    assert!(version.starts_with("4."), "{version}");
    let provider: String = right
        .query_row("PRAGMA cipher_provider", [], |r| r.get(0))
        .unwrap();
    assert_eq!(provider, "libtomcrypt");
}

// ------------------------------------------------------------------ schema

const EXTRA: Step = &[("extra", "CREATE TABLE extra (id INTEGER PRIMARY KEY)")];
/// One migration more than the real schema. (The name is older than the real schema 2.)
const TEST_SCHEMA_2: &[Step] = &[db::V1, db::V2, db::V3, db::V4, db::V5, db::V6, EXTRA];

#[test]
fn newer_schema_is_refused_and_untouched() {
    // A genuine newer store, not just an edited number.
    let d = TestDir::new();
    drop(Store::open_with_schema(opts(&d.0), TEST_SCHEMA_2).unwrap());
    let before = fs::read(d.db()).unwrap();
    assert!(matches!(
        open_err(&d.0),
        OpenError::NewerSchema {
            found: 7,
            supported: 6
        }
    ));
    assert_eq!(before, fs::read(d.db()).unwrap());
    // A33: a real schema 2 store, with a device key fingerprint, and a schema 1 build: refused
    // as newer, never read as damage, and untouched.
    let d = TestDir::new();
    let (mut s, _) = Store::open_with_schema(opts(&d.0), &db::SCHEMA[..2]).unwrap();
    s.register_device(with_fingerprint("dev-a")).unwrap();
    drop(s);
    // The whole directory (database, anchor, marker, ...) and the registry record.
    let before = (tree(&d.0), d.record());
    let e = Store::open_with_schema(opts(&d.0), &db::SCHEMA[..1])
        .err()
        .unwrap();
    assert!(
        matches!(
            e,
            OpenError::NewerSchema {
                found: 2,
                supported: 1
            }
        ),
        "{e}"
    );
    assert_eq!((tree(&d.0), d.record()), before);

    // S5-1: a real store (schema 6 now) with room records, and a schema 2 build: refused as
    // newer, never read as damage, and untouched.
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    save_every_room_record(&mut s);
    drop(s);
    let before = (tree(&d.0), d.record());
    let e = Store::open_with_schema(opts(&d.0), &db::SCHEMA[..2])
        .err()
        .unwrap();
    assert!(
        matches!(
            e,
            OpenError::NewerSchema {
                found: 6,
                supported: 2
            }
        ),
        "{e}"
    );
    assert_eq!((tree(&d.0), d.record()), before);

    // S4a: a real schema 5 store with an execution profile and an AI room, and a schema 4
    // build: refused as newer, never read as damage, and untouched.
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    save_every_room_record(&mut s);
    save_ai_records(&mut s);
    drop(s);
    let before = (tree(&d.0), d.record());
    let e = Store::open_with_schema(opts(&d.0), &db::SCHEMA[..4])
        .err()
        .unwrap();
    assert!(
        matches!(
            e,
            OpenError::NewerSchema {
                found: 6,
                supported: 4
            }
        ),
        "{e}"
    );
    assert_eq!((tree(&d.0), d.record()), before);

    // A version 1 store with an edited number.
    let d = TestDir::new();
    drop(open(&d.0));
    d.raw(|c| c.execute_batch("PRAGMA user_version = 99").unwrap());
    assert!(matches!(
        open_err(&d.0),
        OpenError::NewerSchema { found: 99, .. }
    ));
}

/// A device as a schema 2 build registers it: with the fingerprint of its key.
fn with_fingerprint(id: &str) -> DeviceRecord {
    DeviceRecord {
        device_spki_fingerprint: Some(format!("sha256:{}", "A".repeat(43))),
        ..device(id)
    }
}

/// A33: a store of a schema 1 build migrates to schema 2 when it is opened. Every device is
/// kept, with no fingerprint (unknown, never made up), and the rest of the state too; it opens
/// again as schema 2. A device registered after that keeps its fingerprint across a restart,
/// and the revocation of an old one keeps its unknown fingerprint.
#[test]
fn a_schema_1_store_migrates_to_2_and_keeps_its_devices_without_a_fingerprint() {
    let d = TestDir::new();
    let (mut s, first) = Store::open_with_schema(opts(&d.0), &db::SCHEMA[..1]).unwrap();
    assert!(first.first_run);
    s.register_device(device("dev-a")).unwrap();
    s.set_emergency(true, now()).unwrap();
    // A schema 1 store has no place for a fingerprint: it is refused, not dropped.
    let refused = s.register_device(with_fingerprint("dev-x"));
    assert!(refused.is_err(), "{refused:?}");
    let generation = s.current.index.generation;
    drop(s);

    let (mut s, l) = open(&d.0);
    // To 2, on to 3 (S5-1), on to 4 (network settings), on to 5 (S4a, AI rooms), and on to 6
    // (agent browser saved logins).
    assert_eq!(
        s.current.index.generation,
        generation + 5,
        "five migrations"
    );
    assert_eq!(l.identity.bridge_id, first.identity.bridge_id);
    let a = find(&l, "dev-a").unwrap();
    assert_eq!(
        (a.name.as_str(), a.platform.as_str()),
        (NAME_MARKER, "android")
    );
    assert_eq!(a.device_spki_fingerprint, None);
    assert!(find(&l, "dev-x").is_none());
    assert!(l.emergency_locked);
    let b = with_fingerprint("dev-b");
    s.register_device(b.clone()).unwrap();
    assert_eq!(s.revoke_device("dev-a", now()), Ok(RevokeResult::Revoked));
    drop(s);

    let (_, l) = open(&d.0);
    assert_eq!(find(&l, "dev-b"), Some(&b));
    let a = find(&l, "dev-a").unwrap();
    assert!(a.revoked_at.is_some() && a.device_spki_fingerprint.is_none());
}

#[test]
fn migration_reseals_everything_and_keeps_state() {
    let d = TestDir::new();
    let (mut s, first) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    s.revoke_device("dev-a", now()).unwrap();
    s.set_emergency(true, now()).unwrap();
    let log = s.audit_log(100).unwrap();
    drop(s);
    let v1_db = fs::read(d.db()).unwrap();

    let (mut s, l) = Store::open_with_schema(opts(&d.0), TEST_SCHEMA_2).unwrap();
    assert_eq!(l.identity.bridge_id, first.identity.bridge_id);
    assert!(find(&l, "dev-a").unwrap().revoked_at.is_some());
    assert!(l.emergency_locked);
    assert_eq!(s.audit_log(100).unwrap(), log);
    s.set_emergency(false, now()).unwrap();
    drop(s);
    let (_, l) = Store::open_with_schema(opts(&d.0), TEST_SCHEMA_2).unwrap();
    assert!(!l.emergency_locked);
    // Putting the pre-migration database back is a rollback.
    fs::write(d.db(), v1_db).unwrap();
    assert!(matches!(
        Store::open_with_schema(opts(&d.0), TEST_SCHEMA_2),
        Err(OpenError::RolledBack { .. })
    ));
}

// ------------------------------------------------------------------ room records (schema 3, S5-1)

use crate::rooms::{
    ApprovalKeyRecord, ApprovalKeyState, DbTlsRecord, HostKeyRecord, ProfileRecord, RoomRecord,
    RoomsKind, RoomsOp, RoomsRecord, SshKeyRecord, TunnelRecord,
};

/// In the host name of the profile, so a plain copy of it would be found.
const HOST_MARKER: &str = "zqxmarker-profile-host-8814.example";

fn profile_record() -> ProfileRecord {
    ProfileRecord {
        profile_id: "prof-0123456789abcdef0123456789abcdef".into(),
        kind: "db".into(),
        env_label: "prod".into(),
        user: "ro".into(),
        host: HOST_MARKER.into(),
        port: 3306,
        database: Some("shop".into()),
        tunnel: Some(TunnelRecord {
            user: "jump".into(),
            host: "10.0.0.1".into(),
            port: 22,
            auth_method: "key".into(),
            key_id: Some("key-1".into()),
        }),
        auth_method: "password".into(),
        key_id: None,
        read_only: true,
        registered_logs: vec![],
        db_tls: Some(DbTlsRecord {
            anchor_der: vec![0x30, 0x03, 1, 2, 3],
            server_name: Some("db.lan".into()),
        }),
        dialect: Some("postgres".into()),
        db_channel_binding: None,
        sensitive_columns: None,
        enabled: true,
        digest: [7; 32],
    }
}

fn host_key(trusted: bool) -> HostKeyRecord {
    HostKeyRecord {
        host: "host.example".into(),
        port: 22,
        algorithm: "ssh-ed25519".into(),
        fingerprint: format!("SHA256:{}", "A".repeat(43)),
        trusted,
    }
}

fn ssh_key() -> SshKeyRecord {
    SshKeyRecord {
        key_id: "key-1".into(),
        name: "ops key".into(),
        algorithm: "ssh-ed25519".into(),
        fingerprint: format!("SHA256:{}", "B".repeat(43)),
        cipher: "aes256-ctr".into(),
        imported_at: "2026-12-03T00:00:00Z".into(),
        blob: b"-----BEGIN OPENSSH PRIVATE KEY-----\nnot really\n".to_vec(),
    }
}

fn approval_key(device: &str, state: ApprovalKeyState) -> ApprovalKeyRecord {
    ApprovalKeyRecord {
        device_id: device.into(),
        spki: vec![4; 91],
        state,
        code_nonce: [9; 32],
        enrolled_at: "2026-12-03T00:00:00Z".into(),
    }
}

fn room_record() -> RoomRecord {
    RoomRecord {
        room_id: "room-1".into(),
        profile_id: profile_record().profile_id,
        kind: "db".into(),
        creator_device_id: "dev-a".into(),
        name: "shop db".into(),
        strict: true,
        acl: [("dev-a".to_string(), vec!["view".into(), "exec".into()])].into(),
        cwd_index: None,
        cwd_canonical: None,
        group_id: None,
        folder: None,
    }
}

/// Registers the devices of the approval keys (if they aren't), then saves
/// [`every_room_record`].
fn save_every_room_record(s: &mut Store) {
    for id in ["dev-a", "dev-b"] {
        if !s.current.state.devices.contains_key(id) {
            s.register_device(device(id)).unwrap();
        }
    }
    s.save_rooms(every_room_record()).unwrap();
}

/// One record of each kind, and a pending host key next to the trusted one.
fn every_room_record() -> Vec<RoomsOp> {
    vec![
        RoomsOp::Put(RoomsRecord::Profile(profile_record())),
        RoomsOp::Put(RoomsRecord::HostKey(host_key(true))),
        RoomsOp::Put(RoomsRecord::HostKey(HostKeyRecord {
            host: "other.example".into(),
            ..host_key(false)
        })),
        RoomsOp::Put(RoomsRecord::SshKey(ssh_key())),
        RoomsOp::Put(RoomsRecord::ApprovalKey(approval_key(
            "dev-a",
            ApprovalKeyState::Approved,
        ))),
        RoomsOp::Put(RoomsRecord::ApprovalKey(approval_key(
            "dev-b",
            ApprovalKeyState::Pending,
        ))),
        RoomsOp::Put(RoomsRecord::Room(room_record())),
    ]
}

/// Every kind of room record survives a restart exactly, and a removal does too.
#[test]
fn room_records_round_trip_through_a_restart() {
    let d = TestDir::new();
    let (mut s, first) = open(&d.0);
    assert!(first.rooms.is_empty());
    save_every_room_record(&mut s);
    let saved = s.current.state.rooms.clone();
    let counts = |r: &crate::rooms::RoomsRecords| {
        (
            r.profiles.len(),
            r.host_keys.len(),
            r.ssh_keys.len(),
            r.approval_keys.len(),
            r.rooms.len(),
        )
    };
    assert_eq!(counts(&saved), (1, 2, 1, 2, 1));
    drop(s);
    let (mut s, l) = open(&d.0);
    assert_eq!(l.rooms, saved);
    assert_eq!(
        l.rooms.ssh_keys["key-1"].blob,
        ssh_key().blob,
        "the blob as it was"
    );
    assert_eq!(
        l.rooms.profiles[&profile_record().profile_id],
        profile_record()
    );
    // Remove one of each kind but the profile, and change the profile.
    let disabled = ProfileRecord {
        enabled: false,
        ..profile_record()
    };
    s.save_rooms(vec![
        RoomsOp::Put(RoomsRecord::Profile(disabled.clone())),
        RoomsOp::Remove(RoomsKind::HostKey, host_key(true).row_id()),
        RoomsOp::Remove(RoomsKind::SshKey, "key-1".into()),
        RoomsOp::Remove(
            RoomsKind::ApprovalKey,
            approval_key("dev-b", ApprovalKeyState::Pending).row_id(),
        ),
        RoomsOp::Remove(RoomsKind::Room, "room-1".into()),
    ])
    .unwrap();
    // Removing what is not there is refused, and writes nothing.
    let generation = s.current.index.generation;
    let refused = s.save_rooms(vec![RoomsOp::Remove(RoomsKind::SshKey, "key-1".into())]);
    assert_eq!(refused, Err(StoreError::Refused("no such room record")));
    assert_eq!(s.current.index.generation, generation);
    drop(s);
    let (_, l) = open(&d.0);
    assert_eq!(counts(&l.rooms), (1, 1, 0, 1, 0));
    assert_eq!(l.rooms.profiles[&disabled.profile_id], disabled);
    assert!(!l.rooms.host_keys.values().any(|k| k.trusted));
}

/// Room records are sealed rows covered by the root, like devices: no plain copy of a profile is
/// in the database, and putting back an older row or removing one is refused at the next start.
#[test]
fn room_records_are_sealed_and_covered_by_the_root() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    save_every_room_record(&mut s);
    drop(s);
    let id = profile_record().profile_id;
    let enabled_body: Vec<u8> = d.raw(|c| {
        c.query_row("SELECT body FROM profile WHERE id = ?1", [&id], |r| {
            r.get(0)
        })
        .unwrap()
    });
    let marker = HOST_MARKER.as_bytes();
    assert!(
        !enabled_body.windows(marker.len()).any(|w| w == marker),
        "the profile is stored in plain text"
    );
    // Disable it, then put back the enabled row.
    let (mut s, _) = open(&d.0);
    let disabled = ProfileRecord {
        enabled: false,
        ..profile_record()
    };
    s.save_rooms(vec![RoomsOp::Put(RoomsRecord::Profile(disabled))])
        .unwrap();
    drop(s);
    let copy = d.0.with_extension("copy");
    copy_dir(&d.0, &copy);
    d.raw(|c| {
        c.execute(
            "UPDATE profile SET body = ?1 WHERE id = ?2",
            params![enabled_body, id],
        )
        .unwrap()
    });
    assert!(
        matches!(open_err(&d.0), OpenError::Corrupt(_)),
        "replayed row"
    );
    // A removed row is refused too.
    fs::remove_dir_all(&d.0).unwrap();
    fs::rename(&copy, &d.0).unwrap();
    d.raw(|c| {
        c.execute("DELETE FROM profile WHERE id = ?1", [&id])
            .unwrap()
    });
    assert!(
        matches!(open_err(&d.0), OpenError::Corrupt(_)),
        "removed row"
    );
}

/// Revoking a device removes its approval keys in the same commit; other devices keep theirs.
#[test]
fn revoking_a_device_removes_its_approval_keys() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    save_every_room_record(&mut s);
    let generation = s.current.index.generation;
    assert_eq!(s.revoke_device("dev-a", now()), Ok(RevokeResult::Revoked));
    assert_eq!(s.current.index.generation, generation + 1, "one commit");
    drop(s);
    let (_, l) = open(&d.0);
    let left: Vec<&str> = l
        .rooms
        .approval_keys
        .values()
        .map(|k| k.device_id.as_str())
        .collect();
    assert_eq!(left, ["dev-b"]);
    // And none can be saved for it any more, nor for a device that isn't registered.
    let (mut s, _) = open(&d.0);
    for device in ["dev-a", "dev-x"] {
        let put = RoomsOp::Put(RoomsRecord::ApprovalKey(approval_key(
            device,
            ApprovalKeyState::Approved,
        )));
        assert_eq!(
            s.save_rooms(vec![put]),
            Err(StoreError::Refused(
                "an approval key of a revoked or unknown device"
            )),
            "{device}"
        );
    }
}

// ------------------------------------------------------------------ AI rooms (schema 5, S4a)

use crate::exec_profiles::tests::exec_profile;
use crate::exec_profiles::{ExecProfileRecord, ExecStateRecord};

/// In the canonical path of the profiles, so a plain copy of one would be found.
const PATH_MARKER: &str = "zqxmarker-exec-path-5521";

pub(super) fn exec_record(id: &str) -> ExecProfileRecord {
    ExecProfileRecord {
        canonical_path: format!(r"C:\Tools\{PATH_MARKER}\codex.exe"),
        ..exec_profile(id)
    }
}

pub(super) fn note(event: AuditEvent, detail: &str) -> AuditNote {
    AuditNote {
        at: now(),
        event,
        device_id: None,
        detail: Some(detail.into()),
    }
}

fn ai_room_record(id: &str, profile: &str, cwd: u8) -> RoomRecord {
    RoomRecord {
        room_id: id.into(),
        profile_id: profile.into(),
        kind: crate::rooms::ROOM_KIND_AI.into(),
        creator_device_id: "dev-a".into(),
        name: format!("ai {id}"),
        strict: false,
        acl: [(
            "dev-a".to_string(),
            vec!["view".into(), "connect".into(), "exec".into()],
        )]
        .into(),
        cwd_index: Some(cwd),
        cwd_canonical: Some(exec_record(profile).cwd_choices[usize::from(cwd)].clone()),
        group_id: None,
        folder: None,
    }
}

/// Two execution profiles and an AI room of the first, each with its audit entry.
fn save_ai_records(s: &mut Store) {
    for id in ["exec-1", "exec-2"] {
        let created = note(
            AuditEvent::ExecProfileCreated,
            &format!("profile={id} class=cli"),
        );
        s.create_exec_profile(exec_record(id), created).unwrap();
    }
    let room = RoomsOp::Put(RoomsRecord::Room(ai_room_record("room-ai", "exec-1", 1)));
    let created = note(
        AuditEvent::AiRoomCreated,
        "room=room-ai profile=exec-1 cwd=1",
    );
    s.save_rooms_audited(vec![room], created).unwrap();
}

/// S4a: a schema 4 store with several profiles and rooms migrates to schema 5 when it is opened,
/// in one commit. Every record is kept, every room gets `null` folder fields, the audit log is
/// the same, and the anchor holds the root of the migrated generation. A schema 4 store has no
/// place for an execution profile or an AI room: they are refused, never dropped.
#[test]
fn a_schema_4_store_with_profiles_and_rooms_migrates_to_5() {
    let d = TestDir::new();
    let (mut s, _) = Store::open_with_schema(opts(&d.0), &db::SCHEMA[..4]).unwrap();
    save_every_room_record(&mut s);
    let p2 = ProfileRecord {
        profile_id: "prof-fedcba9876543210fedcba9876543210".into(),
        ..profile_record()
    };
    s.save_rooms(vec![
        RoomsOp::Put(RoomsRecord::Profile(p2.clone())),
        RoomsOp::Put(RoomsRecord::Room(RoomRecord {
            room_id: "room-2".into(),
            profile_id: p2.profile_id.clone(),
            ..room_record()
        })),
        RoomsOp::Put(RoomsRecord::Room(RoomRecord {
            room_id: "room-3".into(),
            kind: "ssh".into(),
            strict: false,
            ..room_record()
        })),
    ])
    .unwrap();
    s.set_emergency(true, now()).unwrap();
    let generation = s.current.index.generation;
    let created = note(AuditEvent::ExecProfileCreated, "profile=exec-1 class=cli");
    assert_eq!(
        s.create_exec_profile(exec_record("exec-1"), created),
        Err(StoreError::Refused("execution profiles need schema 5"))
    );
    let ai = RoomsOp::Put(RoomsRecord::Room(ai_room_record("room-ai", "exec-1", 0)));
    let refused = s.save_rooms(vec![ai]);
    assert!(
        matches!(refused, Err(StoreError::NotSaved(_))),
        "{refused:?}"
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");
    let rooms = s.current.state.rooms.clone();
    assert_eq!((rooms.profiles.len(), rooms.rooms.len()), (2, 3));
    let log = s.audit_log(100).unwrap();
    drop(s);
    let schema_4_db = fs::read(d.db()).unwrap();

    // A schema 5 build (the step to 6 has its own test in `browser_tests`).
    let open5 = |dir: &Path| Store::open_with_schema(opts(dir), &db::SCHEMA[..5]).unwrap();
    let (mut s, l) = open5(&d.0);
    assert_eq!(s.current.index.generation, generation + 1, "one migration");
    assert_eq!(l.rooms, rooms);
    assert!(
        l.rooms
            .rooms
            .values()
            .all(|r| r.cwd_index.is_none() && r.cwd_canonical.is_none())
    );
    assert!(l.exec_profiles.is_empty());
    assert!(l.emergency_locked);
    assert_eq!(s.audit_log(100).unwrap(), log);
    assert_eq!(
        read_anchor(&s.sealer, &s.dir).unwrap(),
        (s.current.index.generation, s.current.index.root()),
        "the anchor is current"
    );
    // Re-sealed as schema 5, in the schema 5 form.
    let body: Vec<u8> = s
        .conn
        .as_ref()
        .unwrap()
        .query_row("SELECT body FROM room WHERE id = 'room-3'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(s.sealer.open(4, "room", "room-3", &body).is_err());
    let plain = s.sealer.open(5, "room", "room-3", &body).unwrap();
    let plain = String::from_utf8_lossy(&plain);
    assert!(
        plain.contains(r#""cwd_index":null,"cwd_canonical":null"#),
        "{plain}"
    );
    let root = s.current.index.root();
    drop(s);
    // It opens again as it is: no second migration, the same root.
    let (mut s, _) = open5(&d.0);
    assert_eq!(s.current.index.root(), root);
    // Now schema 5 records fit.
    save_ai_records(&mut s);
    drop(s);
    let (_, l) = open5(&d.0);
    assert_eq!(l.exec_profiles.len(), 2);
    assert_eq!(l.exec_profiles["exec-1"], exec_record("exec-1"));
    assert_eq!(
        l.rooms.rooms["room-ai"],
        ai_room_record("room-ai", "exec-1", 1)
    );
    assert_eq!(l.rooms.rooms.len(), 4);
    // Putting the schema 4 database back is a rollback.
    fs::write(d.db(), schema_4_db).unwrap();
    assert!(matches!(open_err(&d.0), OpenError::RolledBack { .. }));
}

/// S4a: execution profiles survive a restart exactly, with their audit entries. Ids are unique
/// across execution and connection profiles; a change needs the digest the caller saw; disabled
/// is final. Every refusal writes nothing.
#[test]
fn exec_profiles_round_trip_and_refuse_what_they_must() {
    let d = TestDir::new();
    let (mut s, first) = open(&d.0);
    assert!(first.exec_profiles.is_empty());
    s.register_device(device("dev-a")).unwrap();
    save_ai_records(&mut s);
    s.save_rooms(vec![RoomsOp::Put(RoomsRecord::Profile(profile_record()))])
        .unwrap();
    let generation = s.current.index.generation;
    let in_use = Err(StoreError::Refused("the profile id is already in use"));
    let created = || note(AuditEvent::ExecProfileCreated, "profile=x class=cli");
    assert_eq!(
        s.create_exec_profile(exec_record("exec-1"), created()),
        in_use
    );
    let conn_id = profile_record().profile_id;
    assert_eq!(
        s.create_exec_profile(exec_record(&conn_id), created()),
        in_use
    );
    let clash = || {
        vec![RoomsOp::Put(RoomsRecord::Profile(ProfileRecord {
            profile_id: "exec-1".into(),
            ..profile_record()
        }))]
    };
    assert_eq!(s.save_rooms(clash()), in_use);
    let changed = note(AuditEvent::ConfigChanged, "profile=exec-1");
    assert_eq!(s.save_rooms_audited(clash(), changed), in_use);
    let mut malformed = exec_record("exec-3");
    malformed.cwd_choices = vec![String::new()];
    assert_eq!(
        s.create_exec_profile(malformed, created()),
        Err(StoreError::Refused(
            "an execution profile record is malformed"
        ))
    );
    let digest = exec_record("exec-2").digest;
    let mismatch = || {
        note(
            AuditEvent::ExecIdentityMismatch,
            "profile=exec-2 reason=file_hash reason=canonical_path",
        )
    };
    let needs = ExecStateRecord::NeedsReapproval;
    let reasons = || vec!["file_hash".to_string(), "canonical_path".to_string()];
    assert_eq!(
        s.set_exec_profile_state("exec-2", [0x99; 32], needs, reasons(), mismatch()),
        Err(StoreError::Refused("the execution profile has changed"))
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");

    s.set_exec_profile_state("exec-2", digest, needs, reasons(), mismatch())
        .unwrap();
    let reapproved = ExecProfileRecord {
        args: vec!["--new".into()],
        digest: [0x22; 32],
        ..exec_record("exec-2")
    };
    let approved = note(AuditEvent::ExecProfileApproved, "profile=exec-2");
    s.update_exec_profile(digest, reapproved.clone(), approved)
        .unwrap();
    let disabled = || note(AuditEvent::ExecProfileDisabled, "profile=exec-1");
    let off = ExecStateRecord::Disabled;
    s.set_exec_profile_state("exec-1", digest, off, vec![], disabled())
        .unwrap();
    drop(s);

    let (mut s, l) = open(&d.0);
    assert_eq!(l.exec_profiles["exec-2"], reapproved);
    assert_eq!(l.exec_profiles["exec-1"].state, ExecStateRecord::Disabled);
    assert_eq!(s.exec_profiles(), l.exec_profiles);
    assert_eq!(
        l.rooms.rooms["room-ai"],
        ai_room_record("room-ai", "exec-1", 1)
    );
    // Final: disabling again only writes its entry; nothing else is allowed.
    s.set_exec_profile_state("exec-1", digest, off, vec![], disabled())
        .unwrap();
    let approved = note(AuditEvent::ExecProfileApproved, "profile=exec-1");
    assert_eq!(
        s.set_exec_profile_state(
            "exec-1",
            digest,
            ExecStateRecord::Approved,
            vec![],
            approved
        ),
        Err(StoreError::Refused("the execution profile is disabled"))
    );
    let events: Vec<AuditEvent> = s.audit_log(100).unwrap().iter().map(|e| e.event).collect();
    assert_eq!(
        events[events.len() - 6..],
        [
            AuditEvent::ExecProfileCreated,
            AuditEvent::AiRoomCreated,
            AuditEvent::ExecIdentityMismatch,
            AuditEvent::ExecProfileApproved,
            AuditEvent::ExecProfileDisabled,
            AuditEvent::ExecProfileDisabled,
        ]
    );
    let entry = s.audit_log(1).unwrap().pop().unwrap();
    assert_eq!(entry.detail.as_deref(), Some("profile=exec-1"));
}

/// Folder labels are saved like any update, under the digest the caller saw, which they do not
/// change (they are outside it): the same digest is expected again afterwards. They survive a
/// restart; a record saved without them still has none.
#[test]
fn exec_profile_cwd_labels_are_saved_under_the_same_digest() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    save_ai_records(&mut s);
    let digest = exec_record("exec-1").digest;
    let labelled = ExecProfileRecord {
        cwd_labels: vec!["앱".into()],
        ..exec_record("exec-1")
    };
    let note_labels = || note(AuditEvent::ExecProfileUpdated, "profile=exec-1 cwdLabels=1");
    s.update_exec_profile(digest, labelled.clone(), note_labels())
        .unwrap();
    let relabelled = ExecProfileRecord {
        cwd_labels: vec![String::new(), "라이브러리".into()],
        ..labelled.clone()
    };
    s.update_exec_profile(digest, relabelled.clone(), note_labels())
        .unwrap();
    let too_many = ExecProfileRecord {
        cwd_labels: vec!["a".into(), "b".into(), "c".into()],
        ..labelled
    };
    assert_eq!(
        s.update_exec_profile(digest, too_many, note_labels()),
        Err(StoreError::Refused(
            "an execution profile record is malformed"
        ))
    );
    drop(s);

    let (mut s, l) = open(&d.0);
    assert_eq!(l.exec_profiles["exec-1"], relabelled);
    assert!(l.exec_profiles["exec-2"].cwd_labels.is_empty());
    let entry = s.audit_log(1).unwrap().pop().unwrap();
    assert_eq!(entry.event, AuditEvent::ExecProfileUpdated);
    assert_eq!(entry.detail.as_deref(), Some("profile=exec-1 cwdLabels=1"));
}

/// T43, S4a: execution profiles are sealed rows covered by the root, like devices. No plain copy
/// is in the database, and putting back an older row, swapping two rows, copying a row under
/// another id or removing one is refused at the next start.
#[test]
fn exec_profiles_are_sealed_and_covered_by_the_root() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    save_ai_records(&mut s);
    drop(s);
    let body = |id: &str| -> Vec<u8> {
        d.raw(|c| {
            c.query_row("SELECT body FROM exec_profile WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .unwrap()
        })
    };
    let approved = body("exec-1");
    let marker = PATH_MARKER.as_bytes();
    let whole = fs::read(d.db()).unwrap();
    for bytes in [&approved, &whole] {
        assert!(
            !bytes.windows(marker.len()).any(|w| w == marker),
            "the profile is stored in plain text"
        );
    }
    // Disable it; then try each change on a copy of that store.
    let (mut s, _) = open(&d.0);
    let digest = exec_record("exec-1").digest;
    let off = ExecStateRecord::Disabled;
    let disabled = note(AuditEvent::ExecProfileDisabled, "profile=exec-1");
    s.set_exec_profile_state("exec-1", digest, off, vec![], disabled)
        .unwrap();
    drop(s);
    let copy = d.0.with_extension("copy");
    copy_dir(&d.0, &copy);
    let other = body("exec-2");
    let disabled_body = body("exec-1");
    type Change<'a> = Box<dyn Fn(&Connection) + 'a>;
    let tamper: [(&str, Change); 4] = [
        (
            "replayed row",
            Box::new(|c| {
                c.execute(
                    "UPDATE exec_profile SET body = ?1 WHERE id = 'exec-1'",
                    params![approved],
                )
                .unwrap();
            }),
        ),
        (
            "swapped rows",
            Box::new(|c| {
                c.execute(
                    "UPDATE exec_profile SET body = ?1 WHERE id = 'exec-1'",
                    params![other],
                )
                .unwrap();
                c.execute(
                    "UPDATE exec_profile SET body = ?1 WHERE id = 'exec-2'",
                    params![disabled_body],
                )
                .unwrap();
            }),
        ),
        (
            "row copied under another id",
            Box::new(|c| {
                c.execute(
                    "INSERT INTO exec_profile (id, body) VALUES ('exec-3', ?1)",
                    params![other],
                )
                .unwrap();
            }),
        ),
        (
            "removed row",
            Box::new(|c| {
                c.execute("DELETE FROM exec_profile WHERE id = 'exec-2'", [])
                    .unwrap();
            }),
        ),
    ];
    for (what, change) in tamper {
        fs::remove_dir_all(&d.0).unwrap();
        copy_dir(&copy, &d.0);
        d.raw(|c| change(c));
        assert!(matches!(open_err(&d.0), OpenError::Corrupt(_)), "{what}");
    }
    // The control: the copy itself opens, with the profile disabled.
    fs::remove_dir_all(&d.0).unwrap();
    copy_dir(&copy, &d.0);
    let (_, l) = open(&d.0);
    assert_eq!(l.exec_profiles["exec-1"].state, ExecStateRecord::Disabled);
}

/// M1: an AI event is written only with a `detail` of its grammar, by every way in. The earlier
/// events keep their free (printable ASCII) detail. A refusal writes nothing.
#[test]
fn ai_audit_details_follow_their_grammar() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    save_ai_records(&mut s);
    let generation = s.current.index.generation;
    let refused = Err(StoreError::Refused(
        "audit detail does not fit the form of this event",
    ));
    for (event, detail) in [
        (AuditEvent::AiApproval, "allow rm -rf /x"),
        (
            AuditEvent::AiApproval,
            "request=r option=allow rm -rf /x result=s",
        ),
        (AuditEvent::AiApproval, "profile=exec-1"),
        (AuditEvent::ExecIdentityMismatch, r"path=C:\Tools\codex.exe"),
        (AuditEvent::ExecIdentityMismatch, "path=/usr/bin/codex"),
        (AuditEvent::AiRoomStarted, "room=r1 note='x'"),
        (AuditEvent::LeaseTakeover, "device dev-a took it"),
        (AuditEvent::AiRoomEnded, "room=r1  code=0"),
    ] {
        assert_eq!(s.record_audit(note(event, detail)), refused, "{detail}");
    }
    let none = AuditNote {
        detail: None,
        ..note(AuditEvent::AiApproval, "")
    };
    assert_eq!(s.record_audit(none), refused);
    // Every other way in is judged the same.
    let record = ai_room_record("room-x", "exec-1", 0);
    let ops = || vec![RoomsOp::Put(RoomsRecord::Room(record.clone()))];
    let bad = note(AuditEvent::AiRoomCreated, "room=room-x cwd=C:/x");
    assert_eq!(s.save_rooms_audited(ops(), bad), refused);
    let bad = note(AuditEvent::ExecProfileCreated, "profile=exec-9 class=cli x");
    assert_eq!(s.create_exec_profile(exec_record("exec-9"), bad), refused);
    assert_eq!(s.current.index.generation, generation, "nothing written");
    assert!(!s.exec_profiles().contains_key("exec-9"));

    let ok = [
        (
            AuditEvent::AiApproval,
            "request=req-1 option=opt_2 result=sent",
        ),
        (AuditEvent::LeaseTakeover, "room=room-ai from=dev-b"),
        (
            AuditEvent::AiRoomStarted,
            "room=room-ai generation=1 resume=0",
        ),
    ];
    for (event, detail) in ok {
        s.record_audit(note(event, detail)).unwrap();
    }
    // Earlier events are not touched by the grammar.
    s.record_audit(note(AuditEvent::RemoteDenied, "bad signature 'x' /a/b"))
        .unwrap();
    let entry = s.audit_log(1).unwrap().pop().unwrap();
    assert_eq!(entry.detail.as_deref(), Some("bad signature 'x' /a/b"));
}

/// L9: a room that names an id as its profile blocks an execution profile of that id, and a
/// store with one id in both kinds of profile does not open.
#[test]
fn an_exec_profile_id_a_room_already_uses_is_refused() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    // An SSH/DB room whose profile is not (yet) registered.
    s.save_rooms(vec![RoomsOp::Put(RoomsRecord::Room(RoomRecord {
        profile_id: "exec-late".into(),
        ..room_record()
    }))])
    .unwrap();
    let generation = s.current.index.generation;
    let created = note(
        AuditEvent::ExecProfileCreated,
        "profile=exec-late class=cli",
    );
    assert_eq!(
        s.create_exec_profile(exec_record("exec-late"), created),
        Err(StoreError::Refused("the profile id is already in use"))
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");
    assert!(s.exec_profiles().is_empty());
    // Another id is fine.
    let created = note(AuditEvent::ExecProfileCreated, "profile=exec-1 class=cli");
    s.create_exec_profile(exec_record("exec-1"), created)
        .unwrap();
    drop(s);
    let (_, l) = open(&d.0);
    assert_eq!(l.exec_profiles.len(), 1);
}

// ------------------------------------------------------------------ AI talk group (schema 5)

use crate::ai_group::{ManualLimit, ParticipantRecord};
use crate::exec_profiles::ExecAgentRecord;

fn group_record(id: &str) -> RoomRecord {
    RoomRecord {
        room_id: id.into(),
        profile_id: String::new(),
        kind: crate::rooms::ROOM_KIND_AI_GROUP.into(),
        creator_device_id: "dev-a".into(),
        name: "AI".into(),
        strict: false,
        acl: [(
            "dev-a".to_string(),
            vec!["view".into(), "exec".into(), "manage".into()],
        )]
        .into(),
        cwd_index: None,
        cwd_canonical: None,
        group_id: None,
        folder: Some(folder_record(id)),
    }
}

/// A room folder named after the room id's letters (`room-g` → `chat-roomgaaaaa`).
fn folder_record(id: &str) -> crate::rooms::ChatFolderRecord {
    let mut tail: String = id
        .chars()
        .filter(char::is_ascii_lowercase)
        .take(10)
        .collect();
    while tail.len() < 10 {
        tail.push('a');
    }
    crate::rooms::ChatFolderRecord {
        name: format!("chat-{tail}"),
        file_id: crate::exec_profiles::FileIdRecord::Unix { dev: 1, ino: 5 },
    }
}

fn lane_record(id: &str, group: &str, profile: &str) -> RoomRecord {
    RoomRecord {
        acl: Default::default(),
        group_id: Some(group.into()),
        ..ai_room_record(id, profile, 0)
    }
}

fn put_room(r: RoomRecord) -> RoomsOp {
    RoomsOp::Put(RoomsRecord::Room(r))
}

fn agent(handle: &str) -> ExecAgentRecord {
    ExecAgentRecord {
        handle: Some(handle.into()),
        ..ExecAgentRecord::default()
    }
}

fn participant(profile: &str) -> ParticipantRecord {
    ParticipantRecord {
        group_id: "room-g".into(),
        profile_id: profile.into(),
        invited_by: "dev-a".into(),
        invited_at: 1_765_000_000,
        enabled: true,
        manual_limited: None,
    }
}

fn changed(profile: &str, change: &str) -> AuditNote {
    note(
        AuditEvent::AiGroupParticipantChanged,
        &format!("group=room-g profile={profile} change={change}"),
    )
}

fn agent_note(profile: &str) -> AuditNote {
    note(
        AuditEvent::ExecProfileUpdated,
        &format!("profile={profile} agent=1"),
    )
}

/// Execution profiles `exec-0..n`, each with the handle `h<i>`, and the AI group `room-g`.
fn save_group_with_agents(s: &mut Store, n: usize) {
    if !s.current.state.devices.contains_key("dev-a") {
        s.register_device(device("dev-a")).unwrap();
    }
    for i in 0..n {
        let id = format!("exec-{i}");
        let created = note(
            AuditEvent::ExecProfileCreated,
            &format!("profile={id} class=cli"),
        );
        s.create_exec_profile(exec_record(&id), created).unwrap();
        let digest = exec_record(&id).digest;
        s.set_exec_profile_agent(&id, digest, agent(&format!("h{i}")), agent_note(&id))
            .unwrap();
    }
    s.save_rooms(vec![put_room(group_record("room-g"))])
        .unwrap();
}

/// A new store has no AI group records, and opens again without them: they are optional.
#[test]
fn a_store_without_ai_group_records_opens() {
    let d = TestDir::new();
    let (mut s, l) = open(&d.0);
    assert!(l.ai_group.is_empty());
    assert!(s.ai_settings().is_none() && s.ai_participants().is_empty());
    s.register_device(device("dev-a")).unwrap();
    save_ai_records(&mut s);
    drop(s);
    let (mut s, l) = open(&d.0);
    assert!(l.ai_group.is_empty());
    assert_eq!(s.gc_agent_icons(), Ok(0));
}

/// Owner decision 2026-12-10: several chat rooms, each with its own folder and participants;
/// one folder name is never two rooms'; a room without its folder is not written.
#[test]
fn group_rooms_coexist_with_their_own_folders() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    save_group_with_agents(&mut s, 1);
    s.save_rooms(vec![put_room(group_record("room-h"))])
        .unwrap();
    s.put_ai_participant(participant("exec-0"), changed("exec-0", "invited"))
        .unwrap();
    let in_h = ParticipantRecord {
        group_id: "room-h".into(),
        ..participant("exec-0")
    };
    s.put_ai_participant(in_h, changed("exec-0", "invited"))
        .unwrap();
    s.save_rooms(vec![
        put_room(lane_record("lane-1", "room-g", "exec-0")),
        put_room(lane_record("lane-2", "room-h", "exec-0")),
    ])
    .unwrap();
    let generation = s.current.index.generation;
    let same_folder = RoomRecord {
        room_id: "room-k".into(),
        ..group_record("room-g")
    };
    assert_eq!(
        s.save_rooms(vec![put_room(same_folder)]),
        Err(StoreError::Refused("an AI chat folder is already used"))
    );
    let no_folder = RoomRecord {
        folder: None,
        ..group_record("room-z")
    };
    assert_eq!(
        s.save_rooms(vec![put_room(no_folder)]),
        Err(StoreError::Refused("a room record is malformed"))
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");
    drop(s);
    let (mut s, l) = open(&d.0);
    assert_eq!(l.rooms.ai_groups().count(), 2);
    assert_eq!(l.ai_group.participants.len(), 2);
    // Removing one room takes its own lane and participant only.
    s.save_rooms(vec![RoomsOp::Remove(RoomsKind::Room, "room-g".into())])
        .unwrap();
    let st = &s.current.state;
    assert!(st.rooms.rooms.contains_key("lane-2") && !st.rooms.rooms.contains_key("lane-1"));
    assert_eq!(st.ai.participants.len(), 1);
}

/// The lane cap (`MAX_LANES_PER_GROUP`) is per room: a full room does not stop another's lane.
#[test]
fn group_lane_limit_is_per_group() {
    use crate::ai_group::MAX_LANES_PER_GROUP;
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    save_group_with_agents(&mut s, 1);
    s.save_rooms(vec![put_room(group_record("room-h"))])
        .unwrap();
    s.put_ai_participant(participant("exec-0"), changed("exec-0", "invited"))
        .unwrap();
    let in_h = ParticipantRecord {
        group_id: "room-h".into(),
        ..participant("exec-0")
    };
    s.put_ai_participant(in_h, changed("exec-0", "invited"))
        .unwrap();
    let full: Vec<RoomsOp> = (0..MAX_LANES_PER_GROUP)
        .map(|i| put_room(lane_record(&format!("lane-g{i}"), "room-g", "exec-0")))
        .collect();
    s.save_rooms(full).unwrap();
    assert_eq!(
        s.save_rooms(vec![put_room(lane_record("lane-gx", "room-g", "exec-0"))]),
        Err(StoreError::Refused("too many AI lanes"))
    );
    s.save_rooms(vec![put_room(lane_record("lane-h0", "room-h", "exec-0"))])
        .unwrap();
}

/// SEC-TALK-11, T70: the store refuses a lane without its group or with an ACL of its own,
/// resolves a lane's ACL from its group, and removes the lanes and participants of a removed
/// group in the same commit.
#[test]
fn sec_talk_11_group_rules_enforced_by_store() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    save_group_with_agents(&mut s, 1);
    let generation = s.current.index.generation;
    assert_eq!(
        s.save_rooms(vec![put_room(lane_record("lane-x", "room-x", "exec-0"))]),
        Err(StoreError::Refused("an AI lane names no AI group"))
    );
    let own_acl = RoomRecord {
        acl: [("dev-b".to_string(), vec!["view".into()])].into(),
        ..lane_record("lane-1", "room-g", "exec-0")
    };
    assert_eq!(
        s.save_rooms(vec![put_room(own_acl)]),
        Err(StoreError::Refused("a room record is malformed"))
    );
    // A lane names an execution profile that is a participant of its group.
    assert_eq!(
        s.save_rooms(vec![put_room(lane_record("lane-1", "room-g", "exec-0"))]),
        Err(StoreError::Refused(
            "an AI lane's agent is not a participant"
        ))
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");

    s.put_ai_participant(participant("exec-0"), changed("exec-0", "invited"))
        .unwrap();
    s.save_rooms(vec![put_room(lane_record("lane-1", "room-g", "exec-0"))])
        .unwrap();
    let rooms = &s.current.state.rooms;
    let lane = rooms.rooms["lane-1"].clone();
    assert_eq!(
        rooms.group_acl_for(&lane),
        Some(&group_record("room-g").acl)
    );
    drop(s);

    let (mut s, l) = open(&d.0);
    assert_eq!(l.rooms.ai_group("room-g").unwrap().room_id, "room-g");
    assert_eq!(l.rooms.lanes_of("room-g").count(), 1);
    assert_eq!(l.ai_group.participants.len(), 1);
    // Taking `view` from the group takes it from the lane, with no lane record written.
    let mut narrowed = group_record("room-g");
    narrowed.acl.clear();
    s.save_rooms(vec![put_room(narrowed)]).unwrap();
    let lane = s.current.state.rooms.rooms["lane-1"].clone();
    assert!(
        s.current
            .state
            .rooms
            .group_acl_for(&lane)
            .unwrap()
            .is_empty()
    );
    // Removing the group: its lane and participant go in the same commit.
    let generation = s.current.index.generation;
    s.save_rooms(vec![RoomsOp::Remove(RoomsKind::Room, "room-g".into())])
        .unwrap();
    assert_eq!(s.current.index.generation, generation + 1, "one commit");
    drop(s);
    let (_, l) = open(&d.0);
    assert!(l.rooms.rooms.is_empty(), "the group and its lane");
    assert!(l.ai_group.participants.is_empty());
}

/// A lane belongs to a participant: removing the participant, or disabling its profile, takes
/// its lanes along in the same commit; the other lanes stay.
#[test]
fn a_participants_lanes_go_with_it() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    save_group_with_agents(&mut s, 2);
    for id in ["exec-0", "exec-1"] {
        s.put_ai_participant(participant(id), changed(id, "invited"))
            .unwrap();
    }
    s.save_rooms(vec![
        put_room(lane_record("lane-0", "room-g", "exec-0")),
        put_room(lane_record("lane-1", "room-g", "exec-1")),
    ])
    .unwrap();
    let generation = s.current.index.generation;
    s.remove_ai_participant("room-g:exec-0", changed("exec-0", "removed"))
        .unwrap();
    assert_eq!(s.current.index.generation, generation + 1, "one commit");
    assert!(!s.current.state.rooms.rooms.contains_key("lane-0"));
    assert!(s.current.state.rooms.rooms.contains_key("lane-1"));
    let digest = exec_record("exec-1").digest;
    let off = note(AuditEvent::ExecProfileDisabled, "profile=exec-1");
    s.set_exec_profile_state("exec-1", digest, ExecStateRecord::Disabled, vec![], off)
        .unwrap();
    assert_eq!(s.current.state.rooms.lanes_of("room-g").count(), 0);
    drop(s);
    let (_, l) = open(&d.0);
    assert_eq!(l.rooms.lanes_of("room-g").count(), 0);
    assert!(l.ai_group.participants.is_empty());
}

/// A lane's remembered CLI conversation (`ai_lane_sessions`) survives a reopen, is written
/// without an audit entry, refuses a malformed record or a room that is no lane, and goes with
/// its lane.
#[test]
fn lane_sessions_survive_a_reopen_and_go_with_their_lane() {
    use crate::ai_group::LaneSessionRecord;
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    save_group_with_agents(&mut s, 2);
    for id in ["exec-0", "exec-1"] {
        s.put_ai_participant(participant(id), changed(id, "invited"))
            .unwrap();
    }
    s.save_rooms(vec![
        put_room(lane_record("lane-0", "room-g", "exec-0")),
        put_room(lane_record("lane-1", "room-g", "exec-1")),
    ])
    .unwrap();
    let claude = LaneSessionRecord {
        adapter_kind: "claude".into(),
        session: Some("0f8e2c4a-1b2d-4c3e-8f9a-0123456789ab".into()),
        log: None,
    };
    let codex = LaneSessionRecord {
        adapter_kind: "codex".into(),
        session: Some("11111111-2222-4333-8444-555555555555".into()),
        log: Some(
            "2026/12/11/rollout-2026-12-11T10-00-00-11111111-2222-4333-8444-555555555555.jsonl"
                .into(),
        ),
    };
    let audits = s.audit_log(100).unwrap();
    s.set_ai_lane_session("lane-0", Some(claude.clone()))
        .unwrap();
    s.set_ai_lane_session("lane-1", Some(codex.clone()))
        .unwrap();
    assert_eq!(s.audit_log(100).unwrap(), audits, "no audit entry");
    let generation = s.current.index.generation;
    s.set_ai_lane_session("lane-0", Some(claude.clone()))
        .unwrap();
    assert_eq!(
        s.current.index.generation, generation,
        "the same again: nothing"
    );
    for (room, bad) in [
        (
            "lane-0",
            LaneSessionRecord {
                session: Some("0F8E2C4A-1B2D-4C3E-8F9A-0123456789AB".into()),
                ..claude.clone()
            },
        ),
        (
            "lane-0",
            LaneSessionRecord {
                log: Some("../x.jsonl".into()),
                ..codex.clone()
            },
        ),
        (
            "lane-0",
            LaneSessionRecord {
                adapter_kind: "other".into(),
                ..claude.clone()
            },
        ),
        ("room-g", claude.clone()),
        ("lane-9", claude.clone()),
    ] {
        assert!(
            matches!(
                s.set_ai_lane_session(room, Some(bad)),
                Err(StoreError::Refused(_))
            ),
            "{room}"
        );
    }
    assert_eq!(s.current.index.generation, generation, "nothing written");
    drop(s);

    let (mut s, l) = open(&d.0);
    assert_eq!(l.ai_group.lane_sessions["lane-0"], claude);
    assert_eq!(s.ai_lane_sessions()["lane-1"], codex);
    // Forgotten on request, and gone with its lane.
    s.set_ai_lane_session("lane-1", None).unwrap();
    assert!(!s.ai_lane_sessions().contains_key("lane-1"));
    s.remove_ai_participant("room-g:exec-0", changed("exec-0", "removed"))
        .unwrap();
    assert!(s.ai_lane_sessions().is_empty());
    drop(s);
    let (_, l) = open(&d.0);
    assert!(l.ai_group.lane_sessions.is_empty());
}

/// SEC-TALK-11, T73: at most six participants; a profile is in the group once; an unknown,
/// disabled or handle-less profile is refused; disabling a profile removes it from the group in
/// the same commit, and a participant's handle can't be taken away.
#[test]
fn sec_talk_11_participant_cap() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    save_group_with_agents(&mut s, 7);
    for i in 0..6 {
        let id = format!("exec-{i}");
        s.put_ai_participant(participant(&id), changed(&id, "invited"))
            .unwrap();
    }
    let generation = s.current.index.generation;
    assert_eq!(
        s.put_ai_participant(participant("exec-6"), changed("exec-6", "invited")),
        Err(StoreError::Refused("too many AI participants"))
    );
    assert_eq!(
        s.put_ai_participant(participant("exec-9"), changed("exec-9", "invited")),
        Err(StoreError::Refused(
            "an AI participant names no execution profile"
        ))
    );
    let elsewhere = ParticipantRecord {
        group_id: "room-x".into(),
        ..participant("exec-6")
    };
    assert_eq!(
        s.put_ai_participant(elsewhere, changed("exec-6", "invited")),
        Err(StoreError::Refused("an AI participant names no AI group"))
    );
    // Its handle can't be taken away while it is a participant.
    let digest = exec_record("exec-1").digest;
    assert_eq!(
        s.set_exec_profile_agent(
            "exec-1",
            digest,
            ExecAgentRecord::default(),
            agent_note("exec-1")
        ),
        Err(StoreError::Refused(
            "an AI participant's profile has no handle"
        ))
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");

    // The same profile again changes its record, it is not a second participant.
    let limited = ParticipantRecord {
        enabled: false,
        manual_limited: Some(ManualLimit {
            until: Some(1_765_100_000),
        }),
        ..participant("exec-1")
    };
    s.put_ai_participant(limited.clone(), changed("exec-1", "limited"))
        .unwrap();
    assert_eq!(s.ai_participants().len(), 6);
    // Disabling a profile removes it from the group in one commit; then there is room.
    let generation = s.current.index.generation;
    let off = note(AuditEvent::ExecProfileDisabled, "profile=exec-0");
    s.set_exec_profile_state("exec-0", digest, ExecStateRecord::Disabled, vec![], off)
        .unwrap();
    assert_eq!(s.current.index.generation, generation + 1);
    assert!(!s.ai_participants().contains_key("room-g:exec-0"));
    assert_eq!(
        s.put_ai_participant(participant("exec-0"), changed("exec-0", "invited")),
        Err(StoreError::Refused(
            "an AI participant's profile is disabled"
        ))
    );
    s.put_ai_participant(participant("exec-6"), changed("exec-6", "invited"))
        .unwrap();
    s.remove_ai_participant("room-g:exec-2", changed("exec-2", "removed"))
        .unwrap();
    assert_eq!(
        s.remove_ai_participant("room-g:exec-2", changed("exec-2", "removed")),
        Err(StoreError::Refused("no such AI participant"))
    );
    let want = s.ai_participants();
    drop(s);
    let (mut s, l) = open(&d.0);
    assert_eq!(l.ai_group.participants, want);
    assert_eq!(l.ai_group.participants["room-g:exec-1"], limited);
    assert_eq!(want.len(), 5);
    let last = s.audit_log(1).unwrap().pop().unwrap();
    assert_eq!(last.event, AuditEvent::AiGroupParticipantChanged);
    assert_eq!(
        last.detail.as_deref(),
        Some("group=room-g profile=exec-2 change=removed")
    );
}

/// SEC-TALK-12: handles are unique among the profiles that are not disabled and never `all`;
/// handle, adapter kind and icon are set under the digest the caller saw and leave it as it is
/// (the same digest is expected again); `cwd_policy` changes only with an update (new digest),
/// which keeps the agent fields.
#[test]
fn sec_talk_12_digest_membership() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    save_ai_records(&mut s);
    let digest = exec_record("exec-1").digest;
    let codex = ExecAgentRecord {
        handle: Some("codex".into()),
        adapter_kind: "codex".into(),
        icon: Some("preset:codex".into()),
    };
    s.set_exec_profile_agent("exec-1", digest, codex.clone(), agent_note("exec-1"))
        .unwrap();
    assert_eq!(
        s.exec_profiles()["exec-1"].digest,
        digest,
        "outside the digest"
    );
    let renamed = ExecAgentRecord {
        handle: Some("codex2".into()),
        adapter_kind: "generic".into(),
        icon: None,
    };
    s.set_exec_profile_agent("exec-1", digest, renamed.clone(), agent_note("exec-1"))
        .unwrap();
    assert_eq!(s.exec_profiles()["exec-1"].digest, digest);
    let generation = s.current.index.generation;
    assert_eq!(
        s.set_exec_profile_agent("exec-2", digest, agent("codex2"), agent_note("exec-2")),
        Err(StoreError::Refused("the agent handle is already in use"))
    );
    assert_eq!(
        s.set_exec_profile_agent("exec-2", digest, agent("all"), agent_note("exec-2")),
        Err(StoreError::Refused("the agent metadata is malformed"))
    );
    assert_eq!(
        s.set_exec_profile_agent("exec-2", [0x99; 32], agent("x"), agent_note("exec-2")),
        Err(StoreError::Refused("the execution profile has changed"))
    );
    let dup = ExecProfileRecord {
        handle: Some("codex2".into()),
        ..exec_record("exec-3")
    };
    let created = note(AuditEvent::ExecProfileCreated, "profile=exec-3 class=cli");
    assert_eq!(
        s.create_exec_profile(dup, created),
        Err(StoreError::Refused("the agent handle is already in use"))
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");

    // The policy is content: an update with the new digest, which keeps the agent fields.
    let root = ExecProfileRecord {
        cwd_policy: "root".into(),
        model: Some("model-x".into()),
        model_args: Some(vec!["--model".into(), "{model}".into()]),
        digest: [0x44; 32],
        ..exec_record("exec-1")
    };
    s.update_exec_profile(
        digest,
        root,
        note(AuditEvent::ExecProfileApproved, "profile=exec-1"),
    )
    .unwrap();
    let all = s.exec_profiles();
    let stored = &all["exec-1"];
    assert_eq!(
        (stored.cwd_policy.as_str(), stored.digest),
        ("root", [0x44; 32])
    );
    assert_eq!(stored.agent(), renamed);
    // Disabled, its handle is free again.
    let off = note(AuditEvent::ExecProfileDisabled, "profile=exec-1");
    s.set_exec_profile_state("exec-1", [0x44; 32], ExecStateRecord::Disabled, vec![], off)
        .unwrap();
    s.set_exec_profile_agent("exec-2", digest, agent("codex2"), agent_note("exec-2"))
        .unwrap();
    drop(s);
    let (_, l) = open(&d.0);
    assert_eq!(l.exec_profiles["exec-2"].handle.as_deref(), Some("codex2"));
    assert_eq!(l.exec_profiles["exec-1"].model.as_deref(), Some("model-x"));
}

/// The root folder: compare and set on the revision, which goes up only for a new root; the
/// same root again writes only the audit entry. It is a sealed state row covered by the root:
/// putting back the older row or the older database is refused at the next start.
#[test]
fn ai_settings_compare_and_set_and_rollback() {
    use crate::exec_profiles::FileIdRecord;
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    let id = |n| FileIdRecord::Windows {
        volume_serial: 7,
        file_id: [n; 16],
    };
    let set_note = |rev: u64, ch: u8| {
        note(
            AuditEvent::AiSettingsChanged,
            &format!("revision={rev} changed={ch} by=pc"),
        )
    };
    let generation = s.current.index.generation;
    assert_eq!(
        s.set_ai_settings(1, r"D:\agents".into(), id(1), set_note(1, 1)),
        Err(StoreError::Refused("the AI settings have changed"))
    );
    assert_eq!(
        s.set_ai_settings(0, String::new(), id(1), set_note(1, 1)),
        Err(StoreError::Refused("malformed AI settings"))
    );
    assert_eq!(s.current.index.generation, generation, "nothing written");
    let first = s
        .set_ai_settings(0, r"D:\agents".into(), id(1), set_note(1, 1))
        .unwrap();
    assert!(first.root_changed && first.previous.is_none());
    assert_eq!(first.current.revision, 1);
    let again = s
        .set_ai_settings(1, r"D:\agents".into(), id(1), set_note(1, 0))
        .unwrap();
    assert!(!again.root_changed);
    assert_eq!(again.current, first.current);
    drop(s);
    let old_row: Vec<u8> = d.raw(|c| {
        c.query_row("SELECT body FROM state WHERE id = 'ai_settings'", [], |r| {
            r.get(0)
        })
        .unwrap()
    });
    let old_db = fs::read(d.db()).unwrap();

    let (mut s, l) = open(&d.0);
    assert_eq!(l.ai_group.settings, Some(first.current.clone()));
    // Same folder, another identity (it was replaced): a new root.
    let moved = s
        .set_ai_settings(1, r"D:\agents".into(), id(2), set_note(2, 1))
        .unwrap();
    assert!(moved.root_changed);
    assert_eq!(moved.current.revision, 2);
    assert_eq!(moved.previous, Some(first.current.clone()));
    assert_eq!(
        s.set_ai_settings(1, r"D:\other".into(), id(3), set_note(3, 1)),
        Err(StoreError::Refused("the AI settings have changed"))
    );
    let entry = s.audit_log(1).unwrap().pop().unwrap();
    assert_eq!(entry.event, AuditEvent::AiSettingsChanged);
    assert_eq!(entry.detail.as_deref(), Some("revision=2 changed=1 by=pc"));
    drop(s);
    let (_, l) = open(&d.0);
    assert_eq!(l.ai_group.settings.as_ref().map(|s| s.revision), Some(2));

    let copy = d.0.with_extension("copy");
    copy_dir(&d.0, &copy);
    d.raw(|c| {
        c.execute(
            "UPDATE state SET body = ?1 WHERE id = 'ai_settings'",
            params![old_row],
        )
        .unwrap()
    });
    assert!(
        matches!(open_err(&d.0), OpenError::Corrupt(_)),
        "replayed row"
    );
    fs::remove_dir_all(&d.0).unwrap();
    copy_dir(&copy, &d.0);
    d.raw(|c| {
        c.execute("DELETE FROM state WHERE id = 'ai_settings'", [])
            .unwrap()
    });
    assert!(
        matches!(open_err(&d.0), OpenError::Corrupt(_)),
        "removed row"
    );
    fs::remove_dir_all(&d.0).unwrap();
    copy_dir(&copy, &d.0);
    fs::write(d.db(), old_db).unwrap();
    assert!(matches!(open_err(&d.0), OpenError::RolledBack { .. }));
}

/// In the bytes of the test icons, so a plain copy of one would be found.
const ICON_MARKER: &[u8] = b"zqxmarker-agent-icon-7731";

fn icon_png(extra: usize) -> Vec<u8> {
    // A valid PNG whose IDAT holds the marker (the check never decompresses it).
    let mut idat = ICON_MARKER.to_vec();
    idat.resize(ICON_MARKER.len() + 20 + extra, 0);
    crate::ai_group::tests::png_data(64, 64, &idat)
}

/// SEC-TALK-13: an icon is checked without decoding, stored once under its SHA-256, used by a
/// profile as `custom:<id>`, dropped in the commit where its last user moves away, never stored
/// in plain text, and at most 24 are kept; unused ones go with `gc_agent_icons`.
#[test]
fn sec_talk_13_agent_icons_are_checked_kept_and_collected() {
    use crate::ai_group::tests::png;
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    save_ai_records(&mut s);
    let generation = s.current.index.generation;
    let mut bad_magic = icon_png(0);
    bad_magic[0] = 0;
    for (bytes, why) in [
        (bad_magic, "the icon is not a PNG file"),
        (png(64, 32, 100), "the icon is not square"),
        (png(16, 16, 100), "the icon must be 32 to 256 pixels wide"),
        (png(300, 300, 100), "the icon must be 32 to 256 pixels wide"),
        (png(64, 64, 32 * 1024 + 1), "the icon is larger than 32 KiB"),
    ] {
        assert_eq!(s.put_agent_icon(bytes), Err(StoreError::Refused(why)));
    }
    assert_eq!(s.current.index.generation, generation, "nothing written");
    let id = s.put_agent_icon(icon_png(0)).unwrap();
    assert_eq!(id, crate::ai_group::icon_id(&icon_png(0)));
    let generation = s.current.index.generation;
    assert_eq!(s.put_agent_icon(icon_png(0)).unwrap(), id);
    assert_eq!(
        s.current.index.generation, generation,
        "the same bytes: nothing"
    );

    let digest = exec_record("exec-1").digest;
    let unknown = ExecAgentRecord {
        icon: Some(format!("custom:{}", "ab".repeat(32))),
        ..agent("codex")
    };
    assert_eq!(
        s.set_exec_profile_agent("exec-1", digest, unknown, agent_note("exec-1")),
        Err(StoreError::Refused("no such agent icon"))
    );
    let with_icon = ExecAgentRecord {
        icon: Some(format!("custom:{id}")),
        ..agent("codex")
    };
    s.set_exec_profile_agent("exec-1", digest, with_icon, agent_note("exec-1"))
        .unwrap();
    drop(s);
    let whole = fs::read(d.db()).unwrap();
    assert!(
        !whole.windows(ICON_MARKER.len()).any(|w| w == ICON_MARKER),
        "the icon is stored in plain text"
    );
    let (mut s, l) = open(&d.0);
    assert_eq!(l.ai_group.icons[&id].png, icon_png(0));
    assert_eq!(s.agent_icon(&id), Some(icon_png(0)));
    // A preset instead: the custom icon goes in the same commit.
    let preset = ExecAgentRecord {
        icon: Some("preset:robot".into()),
        ..agent("codex")
    };
    s.set_exec_profile_agent("exec-1", digest, preset, agent_note("exec-1"))
        .unwrap();
    assert_eq!(s.agent_icon(&id), None);

    // At most 24, used or not; unused ones are collected.
    for i in 0..crate::ai_group::MAX_CUSTOM_ICONS {
        s.put_agent_icon(icon_png(i + 1)).unwrap();
    }
    assert_eq!(
        s.put_agent_icon(icon_png(99)),
        Err(StoreError::Refused("too many agent icons"))
    );
    let keep = crate::ai_group::icon_id(&icon_png(1));
    let uses = ExecAgentRecord {
        icon: Some(format!("custom:{keep}")),
        ..agent("other")
    };
    s.set_exec_profile_agent("exec-2", digest, uses, agent_note("exec-2"))
        .unwrap();
    assert_eq!(
        s.gc_agent_icons().unwrap(),
        crate::ai_group::MAX_CUSTOM_ICONS - 1
    );
    assert_eq!(s.gc_agent_icons().unwrap(), 0);
    drop(s);
    let (_, l) = open(&d.0);
    assert_eq!(l.ai_group.icons.keys().collect::<Vec<_>>(), [&keep]);
}

/// T43-like for the new tables: participants and icons are sealed rows covered by the root.
/// Removing one, copying one under another id or swapping in another's body is refused at the
/// next start.
#[test]
fn ai_group_records_are_sealed_and_covered_by_the_root() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    save_group_with_agents(&mut s, 2);
    for id in ["exec-0", "exec-1"] {
        s.put_ai_participant(participant(id), changed(id, "invited"))
            .unwrap();
    }
    let a = s.put_agent_icon(icon_png(0)).unwrap();
    let b = s.put_agent_icon(icon_png(1)).unwrap();
    drop(s);
    let copy = d.0.with_extension("copy");
    copy_dir(&d.0, &copy);
    let body = |table: &str, id: &str| -> Vec<u8> {
        d.raw(|c| {
            c.query_row(
                &format!("SELECT body FROM {table} WHERE id = ?1"),
                [id],
                |r| r.get(0),
            )
            .unwrap()
        })
    };
    let p1 = body("ai_participant", "room-g:exec-1");
    let icon_b = body("agent_icon", &b);
    type Change<'a> = Box<dyn Fn(&Connection) + 'a>;
    let tamper: [(&str, Change); 4] = [
        (
            "removed participant",
            Box::new(|c| {
                c.execute("DELETE FROM ai_participant WHERE id = 'room-g:exec-0'", [])
                    .unwrap();
            }),
        ),
        (
            "participant copied under another id",
            Box::new(|c| {
                c.execute(
                    "INSERT INTO ai_participant (id, body) VALUES ('room-g:exec-9', ?1)",
                    params![p1],
                )
                .unwrap();
            }),
        ),
        (
            "icon body swapped",
            Box::new(|c| {
                c.execute(
                    "UPDATE agent_icon SET body = ?1 WHERE id = ?2",
                    params![icon_b, a],
                )
                .unwrap();
            }),
        ),
        (
            "removed icon",
            Box::new(|c| {
                c.execute("DELETE FROM agent_icon WHERE id = ?1", params![b])
                    .unwrap();
            }),
        ),
    ];
    for (what, change) in tamper {
        fs::remove_dir_all(&d.0).unwrap();
        copy_dir(&copy, &d.0);
        d.raw(|c| change(c));
        assert!(matches!(open_err(&d.0), OpenError::Corrupt(_)), "{what}");
    }
    fs::remove_dir_all(&d.0).unwrap();
    copy_dir(&copy, &d.0);
    let (_, l) = open(&d.0);
    assert_eq!(l.ai_group.participants.len(), 2);
    assert_eq!(l.ai_group.icons.len(), 2);
}

// ------------------------------------------------------------------ audit log

#[test]
fn audit_log_records_events_and_is_bounded() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    s.record_pairing_rejected(now()).unwrap();
    s.revoke_device("dev-a", now()).unwrap();
    s.set_emergency(true, now()).unwrap();
    s.set_emergency(false, now()).unwrap();
    let log = s.audit_log(100).unwrap();
    let got: Vec<_> = log
        .iter()
        .map(|e| (e.seq, e.event, e.device_id.as_deref()))
        .collect();
    assert_eq!(
        got,
        [
            (1, AuditEvent::PairApproved, Some("dev-a")),
            (2, AuditEvent::PairRejected, None),
            (3, AuditEvent::DeviceRevoked, Some("dev-a")),
            (4, AuditEvent::EmergencyLocked, None),
            (5, AuditEvent::EmergencyUnlocked, None),
        ]
    );
    assert_eq!(s.audit_log(2).unwrap(), log[3..]);
    for _ in 0..db::AUDIT_MAX_ROWS {
        s.record_pairing_rejected(now()).unwrap();
    }
    let full = s.audit_log(1000).unwrap();
    assert_eq!(full.len(), db::AUDIT_MAX_ROWS);
    assert_eq!(full[0].seq, 6);
    drop(s);
    // The pruned log still verifies after a restart.
    let (mut s, _) = open(&d.0);
    assert_eq!(s.audit_log(1000).unwrap(), full);
}

// ------------------------------------------------------------------ write failures

#[test]
fn failed_commit_leaves_no_trace_and_can_be_retried() {
    let d = TestDir::new();
    let (on, hook) = switch(FaultPoint::BeforeCommit);
    let (mut s, _) = Store::open(opts_fault(&d.0, move |p| hook(p))).unwrap();
    s.register_device(device("dev-a")).unwrap();
    on.store(true, Ordering::SeqCst);
    let e = s.register_device(device("dev-b")).unwrap_err();
    assert!(e.nothing_written(), "{e}");
    assert!(matches!(
        s.revoke_device("dev-a", now()),
        Err(StoreError::NotSaved(_))
    ));
    on.store(false, Ordering::SeqCst);
    drop(s);
    let (s, l) = open(&d.0);
    assert!(find(&l, "dev-b").is_none());
    assert!(find(&l, "dev-a").unwrap().revoked_at.is_none());
    drop(s);

    // Same handle: the failure does not poison later writes.
    let (on, hook) = switch(FaultPoint::BeforeCommit);
    let (mut s, _) = Store::open(opts_fault(&d.0, move |p| hook(p))).unwrap();
    on.store(true, Ordering::SeqCst);
    s.revoke_device("dev-a", now()).unwrap_err();
    on.store(false, Ordering::SeqCst);
    assert_eq!(s.revoke_device("dev-a", now()), Ok(RevokeResult::Revoked));
    drop(s);
    assert!(find(&open(&d.0).1, "dev-a").unwrap().revoked_at.is_some());
}

/// The commit reached the disk but reported an error: the store checks what is really there.
#[test]
fn commit_reported_as_failed_but_applied_is_resolved() {
    let d = TestDir::new();
    let (on, hook) = switch(FaultPoint::AfterCommit);
    let (mut s, _) = Store::open(opts_fault(&d.0, move |p| hook(p))).unwrap();
    on.store(true, Ordering::SeqCst);
    s.register_device(device("dev-a")).unwrap();
    s.revoke_device("dev-a", now()).unwrap();
    drop(s);
    assert!(find(&open(&d.0).1, "dev-a").unwrap().revoked_at.is_some());
}

/// Neither the commit nor the check afterwards works: reported as unknown, not as success or
/// "nothing written". Once the disk is back, retrying settles it.
#[test]
fn unknown_outcome_is_reported_and_settled_by_retry() {
    let d = TestDir::new();
    let down = Arc::new(AtomicBool::new(false));
    let flag = down.clone();
    let (mut s, _) = Store::open(opts_fault(&d.0, move |p| {
        let affected = matches!(p, FaultPoint::AfterCommit | FaultPoint::Reopen);
        if affected && flag.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected"));
        }
        Ok(())
    }))
    .unwrap();
    s.register_device(device("dev-a")).unwrap();
    down.store(true, Ordering::SeqCst);
    let e = s.revoke_device("dev-a", now()).unwrap_err();
    assert!(matches!(e, StoreError::Unknown(_)), "{e}");
    assert!(!e.nothing_written());
    let e = s.register_device(device("dev-b")).unwrap_err();
    assert!(matches!(e, StoreError::NotSaved(_)), "{e}");
    down.store(false, Ordering::SeqCst);
    // The revocation had in fact been committed.
    assert_eq!(
        s.revoke_device("dev-a", now()),
        Ok(RevokeResult::AlreadyRevoked)
    );
    s.register_device(device("dev-b")).unwrap();
    drop(s);
    let (_s, l) = open(&d.0);
    assert!(find(&l, "dev-a").unwrap().revoked_at.is_some());
    assert!(find(&l, "dev-b").is_some());
}

#[test]
fn failed_anchor_update_is_reported_and_gap_never_grows() {
    let d = TestDir::new();
    let (on, hook) = switch(FaultPoint::BeforeAnchor);
    let (mut s, _) = Store::open(opts_fault(&d.0, move |p| hook(p))).unwrap();
    s.register_device(device("dev-a")).unwrap();
    on.store(true, Ordering::SeqCst);
    let e = s.revoke_device("dev-a", now()).unwrap_err();
    assert!(matches!(e, StoreError::AnchorBehind(_)), "{e}");
    assert!(!e.nothing_written());
    // No further commit until the anchor is repaired, so a restart stays possible.
    for _ in 0..3 {
        assert!(matches!(
            s.set_emergency(true, now()),
            Err(StoreError::NotSaved(_))
        ));
        assert!(matches!(
            s.revoke_device("dev-a", now()),
            Err(StoreError::NotSaved(_))
        ));
    }
    drop(s);
    let (s, l) = open(&d.0);
    assert!(find(&l, "dev-a").unwrap().revoked_at.is_some());
    assert!(!l.emergency_locked);
    drop(s);
}

/// After a permanent error, nothing is written any more, even if the cause is gone. That holds in
/// each variant, also if the permanent part came second. The result of the failed request itself
/// says what is on disk. A temporary error at the same points stops nothing.
#[test]
fn a_permanent_error_stops_every_later_write() {
    use FaultPoint::*;
    let permanent = || io::Error::from(io::ErrorKind::Unsupported);
    for (points, want) in [
        (&[BeforeRequest][..], "not saved"),
        (&[BeforeAnchor], "saved, but"),
        (&[AfterCommit, Reopen], "it is unknown"),
        // The first part is temporary.
        (&[BeforeCommit, Reopen], "it is unknown"),
    ] {
        for forever in [true, false] {
            let d = TestDir::new();
            let failing = Arc::new(AtomicBool::new(false));
            let (on, at) = (failing.clone(), points.to_vec());
            let (mut s, _) = Store::open(opts_fault(&d.0, move |p| {
                if !on.load(Ordering::SeqCst) || !at.contains(&p) {
                    return Ok(());
                }
                // In the last case, only reopening is permanent.
                let temporary = !forever || p == BeforeCommit;
                Err(if temporary {
                    io::Error::other("injected")
                } else {
                    permanent()
                })
            }))
            .unwrap();
            s.register_device(device("dev-a")).unwrap();
            failing.store(true, Ordering::SeqCst);
            let e = s.revoke_device("dev-a", now()).unwrap_err();
            let case = format!("{points:?}, permanent {forever}: {e}");
            assert!(e.to_string().starts_with(want), "{case}");
            assert_eq!(e.is_permanent(), forever, "{case}");
            assert_eq!(e.to_string().contains("will not help"), forever, "{case}");
            failing.store(false, Ordering::SeqCst);
            if !forever {
                s.set_emergency(true, now()).unwrap();
                assert!(s.revoke_device("dev-a", now()).is_ok(), "{case}");
                continue;
            }
            let files = || (fs::read(d.anchor()).unwrap(), fs::read(d.db()).unwrap());
            let before = files();
            let update = s.update_state();
            for result in [
                s.set_emergency(true, now()),
                s.revoke_device("dev-a", now()).map(|_| ()),
                s.register_device(device("dev-b")),
                s.record_pairing_rejected(now()),
                s.record_update_state(update),
            ] {
                let e = result.unwrap_err();
                assert!(matches!(e, StoreError::NotSaved(_)), "{case}: {e}");
                assert!(e.is_permanent() && e.nothing_written(), "{case}: {e}");
            }
            // Reading writes nothing either. It works if the database is open.
            assert_eq!(s.audit_log(5).is_ok(), !points.contains(&Reopen), "{case}");
            assert_eq!(files(), before, "{case}: something was written");
        }
    }
}

/// The database was replaced by another valid one while the store was open. Nothing may ever be
/// built on it, so this is permanent. It is still reported as unknown.
#[test]
fn an_unexpected_database_is_a_permanent_error() {
    let d = TestDir::new();
    let failing = Arc::new(AtomicBool::new(false));
    let on = failing.clone();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    drop(s);
    let base = d.save();
    let (mut s, _) = open(&d.0);
    s.set_emergency(true, now()).unwrap();
    drop(s);
    let (other, to) = (d.save().files[0].clone(), d.db());
    d.put_everything(&base);
    let (mut s, _) = Store::open(opts_fault(&d.0, move |p| {
        if !on.load(Ordering::SeqCst) {
            return Ok(());
        }
        match p {
            FaultPoint::BeforeCommit => Err(io::Error::other("injected")),
            // The connection is closed here.
            FaultPoint::Reopen => fs::write(&to, &other),
            _ => Ok(()),
        }
    }))
    .unwrap();
    failing.store(true, Ordering::SeqCst);
    let e = s.revoke_device("dev-a", now()).unwrap_err();
    assert!(
        matches!(e, StoreError::Unknown(_)) && e.is_permanent(),
        "{e}"
    );
    let e = s.set_emergency(true, now()).unwrap_err();
    assert!(e.is_permanent() && e.nothing_written(), "{e}");
}

/// A worker that dies is not a normal close: that is permanent, for the call it died in and for
/// every later one. After a requested close, the answer is still `Closed`.
#[tokio::test]
async fn a_dead_worker_is_a_permanent_error() {
    let d = TestDir::new();
    let armed = Arc::new(AtomicBool::new(false));
    let on = armed.clone();
    let options = opts_fault(&d.0, move |p| {
        assert!(
            p != FaultPoint::BeforeRequest || !on.load(Ordering::SeqCst),
            "injected panic"
        );
        Ok(())
    });
    let (h, _) = crate::StoreHandle::open(options).await.unwrap();
    armed.store(true, Ordering::SeqCst);
    let e = h.set_emergency(true, now()).await.unwrap_err();
    assert!(
        matches!(e, StoreError::Unknown(_)) && e.is_permanent(),
        "{e}"
    );
    // Until the dying worker has dropped its queue, a call can still get in. Nobody knows then
    // whether it ran, so that is `Unknown`. Afterwards, it is certain that nothing was written.
    loop {
        let e = h.revoke_device("dev-a", now()).await.unwrap_err();
        assert!(e.is_permanent(), "{e}");
        match e {
            StoreError::Unknown(_) => std::thread::yield_now(),
            StoreError::NotSaved(_) => break,
            e => panic!("{e}"),
        }
    }
    // Its death is reported without any call, and closing does not hide it either.
    let died = tokio::time::timeout(std::time::Duration::from_secs(10), h.died());
    let died = died.await.expect("the death was never noticed").unwrap();
    assert!(died.is_permanent(), "{died}");
    assert_eq!(h.close().await, Err(died));
    drop(h);
    let (h, _) = crate::StoreHandle::open(opts(&d.0)).await.unwrap();
    assert_eq!(h.close().await, Ok(()));
    let e = h.set_emergency(true, now()).await;
    assert_eq!(e, Err(StoreError::Closed));
    assert_eq!(h.died().await, None, "a normal close counts as a death");
}

/// `close` returns only once the worker's thread has ended, even for a second call that only
/// finds its queue closed while the worker still runs a job. Otherwise, the process could end
/// while SQLCipher is in use.
#[tokio::test]
async fn a_close_waits_for_the_thread_and_not_only_for_the_queue() {
    let d = TestDir::new();
    let (entered_tx, mut entered) = tokio::sync::mpsc::unbounded_channel();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let armed = Arc::new(AtomicBool::new(false));
    let block = armed.clone();
    let options = opts_fault(&d.0, move |p| {
        if p == FaultPoint::BeforeRequest && block.load(Ordering::SeqCst) {
            let _ = entered_tx.send(());
            let _ = wait.lock().unwrap().recv();
        }
        Ok(())
    });
    let (h, _) = crate::StoreHandle::open(options).await.unwrap();
    armed.store(true, Ordering::SeqCst);
    let job = |h: crate::StoreHandle| async move { h.set_emergency(true, now()).await };
    // The first job is stuck, then comes the close, and then another job that got in before it.
    let first = tokio::spawn(job(h.clone()));
    entered.recv().await.unwrap();
    let closing = h.clone();
    let mut close = Box::pin(async move { closing.close().await });
    assert!(is_pending(&mut close).await, "closed while a job is stuck");
    let second = tokio::spawn(job(h.clone()));
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    release.send(()).unwrap();
    entered.recv().await.unwrap();
    // The queue is closed now, but the second job is still inside the store.
    let mut again = Box::pin(h.close());
    for _ in 0..20 {
        assert!(is_pending(&mut again).await, "the store is still in use");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(is_pending(&mut close).await, "the store is still in use");
    release.send(()).unwrap();
    assert_eq!((again.await, close.await), (Ok(()), Ok(())));
    assert_eq!(first.await.unwrap(), Ok(()));
    assert_eq!(second.await.unwrap(), Ok(()));
}

/// Polls once. Returns whether it is still pending.
async fn is_pending<F: Future + Unpin>(f: &mut F) -> bool {
    std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::pin::Pin::new(&mut *f).poll(cx).is_pending())
    })
    .await
}

// ------------------------------------------------------------------ first run, crashes, instances

const INIT_POINTS: [FaultPoint; 6] = [
    FaultPoint::InitStagingCreated,
    FaultPoint::InitKeyWritten,
    FaultPoint::InitKeysDone,
    FaultPoint::InitDatabaseDone,
    FaultPoint::InitBeforeRename,
    FaultPoint::InitAfterRename,
];

fn assert_after_interrupted_first_run(d: &TestDir, point: FaultPoint) {
    if point == FaultPoint::InitAfterRename {
        let (s, a) = open(&d.0);
        drop(s);
        let (_s, b) = open(&d.0);
        assert!(!a.first_run && !b.first_run);
        assert_eq!(a.identity.bridge_id, b.identity.bridge_id);
        return;
    }
    // Refused every time, nothing replaced, until the owner removes the staging directory.
    for _ in 0..2 {
        let e = open_err(&d.0);
        assert!(
            matches!(e, OpenError::InterruptedFirstRun(_)),
            "{point:?}: {e}"
        );
        assert!(!d.store().exists());
    }
    fs::remove_dir_all(d.0.join(STAGING_DIR)).unwrap();
    assert!(open(&d.0).1.first_run);
}

#[test]
fn failed_first_run_is_never_silently_restarted() {
    for point in INIT_POINTS {
        let d = TestDir::new();
        let o = opts_fault(&d.0, move |p| {
            if p == point {
                return Err(io::Error::other("injected"));
            }
            Ok(())
        });
        assert!(matches!(Store::open(o), Err(OpenError::Io { .. })));
        assert_after_interrupted_first_run(&d, point);
    }
}

#[test]
fn only_an_empty_directory_is_a_first_run() {
    let d = TestDir::new();
    fs::create_dir_all(&d.0).unwrap();
    fs::write(d.0.join("holiday.jpg"), b"x").unwrap();
    assert!(matches!(
        open_err(&d.0),
        OpenError::UnexpectedContents { found, .. } if found == "holiday.jpg"
    ));
    assert!(!d.store().exists());
    // An empty store directory is an incomplete store, not a first run.
    let d = TestDir::new();
    fs::create_dir_all(d.store()).unwrap();
    assert!(matches!(open_err(&d.0), OpenError::MissingPart(_)));
    assert!(matches!(
        Store::open(opts(Path::new("relative"))),
        Err(OpenError::NotAbsolute(_))
    ));
}

const CHILD_POINT: &str = "AGETTALK_TEST_CHILD_POINT";
const CHILD_DIR: &str = "AGETTALK_TEST_CHILD_DIR";
const CHILD_ROOT: &str = "AGETTALK_TEST_CHILD_RECORD_ROOT";
const CHILD_OPEN: &str = "Open";

/// Not a test of its own: the other half of the process tests below. It does nothing unless
/// they start it. It opens the store, runs one revocation, and parks at the requested point.
#[test]
fn child_process_helper() {
    let (Ok(point), Ok(dir)) = (std::env::var(CHILD_POINT), std::env::var(CHILD_DIR)) else {
        return;
    };
    let park = || -> ! {
        println!("\nCHILD-READY");
        loop {
            std::thread::park();
        }
    };
    let armed = Arc::new(AtomicBool::new(point.starts_with("Init")));
    let (arm, want) = (armed.clone(), point.clone());
    let mut o = opts_fault(Path::new(&dir), move |p| {
        if arm.load(Ordering::SeqCst) && format!("{p:?}") == want {
            park();
        }
        Ok(())
    });
    o.record_root = std::env::var(CHILD_ROOT).unwrap();
    let (mut s, _) = Store::open(o).unwrap();
    if point == CHILD_OPEN {
        park();
    }
    armed.store(true, Ordering::SeqCst);
    s.revoke_device("dev-a", now()).unwrap();
    panic!("the requested point was never reached");
}

/// Start the helper and wait until it is parked.
fn parked_child(dir: &Path, point: &str) -> Child {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "store::tests::child_process_helper",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_POINT, point)
        .env(CHILD_DIR, dir)
        .env(CHILD_ROOT, record_root(dir))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
    let ready = out.any(|l| l.is_ok_and(|l| l.contains("CHILD-READY")));
    if !ready {
        let _ = child.kill();
        panic!("the child never reached {point}");
    }
    child
}

fn kill(mut child: Child) {
    child.kill().unwrap(); // TerminateProcess: no destructors, no SQLite shutdown
    child.wait().unwrap();
}

/// Kill the process at each commit boundary. Before the commit the old state must come back;
/// after it the revocation must hold, even though the anchor was never updated.
#[test]
fn process_killed_around_commit_recovers() {
    for (point, revoked) in [
        (FaultPoint::BeforeCommit, false),
        (FaultPoint::AfterCommit, true),
        (FaultPoint::BeforeAnchor, true),
    ] {
        let d = TestDir::new();
        let (mut s, first) = open(&d.0);
        s.register_device(device("dev-a")).unwrap();
        drop(s);
        kill(parked_child(&d.0, &format!("{point:?}")));
        let (_s, l) = open(&d.0);
        assert_eq!(l.identity.bridge_id, first.identity.bridge_id);
        assert_eq!(
            find(&l, "dev-a").unwrap().revoked_at.is_some(),
            revoked,
            "{point:?}"
        );
    }
}

#[test]
fn process_killed_during_first_run_is_never_silently_restarted() {
    for point in INIT_POINTS {
        let d = TestDir::new();
        kill(parked_child(&d.0, &format!("{point:?}")));
        assert_after_interrupted_first_run(&d, point);
    }
}

/// Refused while another process (and another handle in this one) has the store open, and
/// allowed again once that process has been killed.
#[test]
fn second_instance_is_refused() {
    let d = TestDir::new();
    let (s, first) = open(&d.0);
    assert!(matches!(open_err(&d.0), OpenError::InUse(_)));
    // Another spelling of the same directory does not help. (Linux names are case-sensitive, so
    // there the other letter case is another, missing directory.)
    #[cfg(not(target_os = "linux"))]
    let alias = {
        let alias = PathBuf::from(d.0.to_string_lossy().to_uppercase());
        assert!(matches!(open_err(&alias), OpenError::InUse(_)));
        alias
    };
    #[cfg(target_os = "linux")]
    let alias = d.0.clone();
    let dotted = alias.join("..").join("data");
    let e = open_err(&dotted);
    assert!(matches!(e, OpenError::UnsafeDirectory(_)), "{e}");
    drop(s);

    let child = parked_child(&d.0, CHILD_OPEN);
    assert!(matches!(open_err(&d.0), OpenError::InUse(_)));
    kill(child);
    assert_eq!(open(&d.0).1.identity.bridge_id, first.identity.bridge_id);
}

// ------------------------------------------------------------------ plaintext scan

/// Marker in the encodings it could plausibly be stored in.
fn encodings(marker: &[u8]) -> Vec<Vec<u8>> {
    let hex: String = marker.iter().map(|b| format!("{b:02x}")).collect();
    let mut all = vec![
        marker.to_vec(),
        hex.to_uppercase().into_bytes(),
        hex.into_bytes(),
        marker.iter().flat_map(|b| [*b, 0]).collect(),
    ];
    // Base64 depends on alignment: encode at each of the three offsets and keep the stable core.
    for pad in 0..3 {
        let mut shifted = vec![0u8; pad];
        shifted.extend_from_slice(marker);
        let text = bridge_security::rng::b64std(&shifted).into_bytes();
        all.push(text[4..text.len() - 4].to_vec());
    }
    all
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files(&p, out);
        } else if p.file_name().unwrap() != LOCK_FILE {
            out.push(p);
        }
    }
}

/// Names of scanned files, and those that contain any marker in any encoding.
fn scan(dir: &Path, markers: &[Vec<u8>]) -> (Vec<String>, Vec<String>) {
    let needles: Vec<Vec<u8>> = markers.iter().flat_map(|m| encodings(m)).collect();
    let (mut paths, mut names, mut hits) = (Vec::new(), Vec::new(), Vec::new());
    files(dir, &mut paths);
    for p in paths {
        let data = fs::read(&p).unwrap();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if needles
            .iter()
            .any(|n| data.windows(n.len()).any(|w| w == n.as_slice()))
        {
            hits.push(name.clone());
        }
        names.push(name);
    }
    (names, hits)
}

/// The 32-byte secret scalar inside a ring-generated P-256 PKCS#8 document.
fn p256_scalar(pkcs8: &[u8]) -> Vec<u8> {
    let at = pkcs8
        .windows(5)
        .position(|w| w == [0x02, 0x01, 0x01, 0x04, 0x20])
        .expect("ECPrivateKey header");
    pkcs8[at + 5..at + 37].to_vec()
}

#[test]
fn no_plaintext_in_any_file() {
    let d = TestDir::new();
    let mid_write = d.0.with_extension("midwrite");
    let captured = Arc::new(Mutex::new(false));
    // Copy the whole directory, rollback journal included, in the middle of a transaction.
    let (src, dst, cap) = (d.store(), mid_write.clone(), captured.clone());
    let (mut s, l) = Store::open(opts_fault(&d.0, move |p| {
        let mut done = cap.lock().unwrap();
        if p == FaultPoint::BeforeCommit && !*done {
            copy_dir(&src, &dst);
            *done = true;
        }
        Ok(())
    }))
    .unwrap();
    let keys = l.identity.export();
    let db_secret = d.db_secret();
    let markers = vec![
        NAME_MARKER.as_bytes().to_vec(),
        p256_scalar(&keys.server_key_der),
        p256_scalar(&keys.device_ca_key_der),
        db_secret[..KEY_LEN].to_vec(),
        db_secret[KEY_LEN..].to_vec(),
        // Nothing of the SQLite structure is readable either.
        b"SQLite format 3".to_vec(),
        b"CREATE TABLE".to_vec(),
        ID_MARKER.as_bytes().to_vec(),
    ];
    s.register_device(device(ID_MARKER)).unwrap();
    s.register_device(device("dev-b")).unwrap();
    s.revoke_device(ID_MARKER, now()).unwrap();
    drop(s);
    assert!(*captured.lock().unwrap());

    // Backup through SQLite itself, and a WAL-mode copy whose rows are all still in the WAL.
    let backup = d.0.join("backup.db");
    d.raw(|c| {
        c.execute("VACUUM INTO ?1", params![backup.to_str().unwrap()])
            .unwrap()
    });
    let wal = d.0.join("wal-copy.db");
    fs::copy(d.db(), &wal).unwrap();
    let wal_conn = d.unlocked(&wal);
    let mode: String = wal_conn
        .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    wal_conn
        .execute_batch(
            "PRAGMA wal_autocheckpoint = 0;
             UPDATE device SET body = body || x'00'; UPDATE state SET body = body || x'00';",
        )
        .unwrap();
    // Interrupted replacement and interrupted first run.
    fs::copy(d.anchor(), d.store().join("anchor.tmp")).unwrap();
    let staged = TestDir::new();
    let staged_keys: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    struct Recorder(Arc<dyn KeyProtector>, Arc<Mutex<Vec<Vec<u8>>>>);
    impl KeyProtector for Recorder {
        fn protect(&self, p: KeyPurpose, secret: &[u8]) -> Result<Vec<u8>, ProtectError> {
            self.1.lock().unwrap().push(secret.to_vec());
            self.0.protect(p, secret)
        }
        fn unprotect(
            &self,
            p: KeyPurpose,
            blob: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, ProtectError> {
            self.0.unprotect(p, blob)
        }
    }
    let mut o = opts_fault(&staged.0, |p| {
        if p == FaultPoint::InitBeforeRename {
            return Err(io::Error::other("injected"));
        }
        Ok(())
    });
    o.protector = Arc::new(Recorder(platform_protector().unwrap(), staged_keys.clone()));
    assert!(Store::open(o).is_err());

    let (mut names, hits) = scan(&d.0, &markers);
    assert_eq!(hits, Vec::<String>::new());
    let (mid_names, hits) = scan(&mid_write, &markers);
    assert_eq!(hits, Vec::<String>::new());
    let staged_secrets: Vec<Vec<u8>> = staged_keys
        .lock()
        .unwrap()
        .iter()
        .map(|payload| {
            // The payload ends with both database keys; the others hold a PKCS#8 key.
            if payload.starts_with(b"database\0") {
                payload[payload.len() - 2 * KEY_LEN..].to_vec()
            } else {
                p256_scalar(payload)
            }
        })
        .collect();
    assert_eq!(staged_secrets.len(), 3);
    let (staged_names, hits) = scan(&staged.0, &staged_secrets);
    assert_eq!(hits, Vec::<String>::new());
    assert!(staged_names.contains(&"device-ca.key".to_string()));

    // Make sure the interesting files really existed when they were scanned.
    names.extend(mid_names);
    for want in [
        "bridge.db",
        "bridge.db-journal",
        "backup.db",
        "wal-copy.db-wal",
        "wal-copy.db-shm",
        "anchor",
        "anchor.tmp",
        "db.key",
        "server-tls.key",
        "device-ca.key",
        "initialized",
    ] {
        assert!(names.contains(&want.to_string()), "{want} was not scanned");
    }
    let wal_len = fs::metadata(d.0.join("wal-copy.db-wal")).unwrap().len();
    assert!(wal_len > 0, "the WAL was empty");
    drop(wal_conn);

    // Prove the scanner finds what it is looking for: every marker in every encoding in a plain
    // file, and a marker stored as an ordinary value in a real SQLite file and its WAL.
    let planted = TestDir::new();
    fs::create_dir_all(&planted.0).unwrap();
    for (i, marker) in markers.iter().enumerate() {
        for (j, enc) in encodings(marker).into_iter().enumerate() {
            let f = planted.0.join(format!("planted-{i}-{j}"));
            fs::write(&f, [b"junk".as_slice(), &enc, b"junk"].concat()).unwrap();
            assert_eq!(scan(&planted.0, &markers).1.len(), 1, "{i}/{j}");
            fs::remove_file(&f).unwrap();
        }
    }
    let c = Connection::open(planted.0.join("plain.db")).unwrap();
    c.execute_batch("CREATE TABLE t (v TEXT)").unwrap();
    c.execute("INSERT INTO t VALUES (?1)", [NAME_MARKER])
        .unwrap();
    assert_eq!(scan(&planted.0, &markers).1, ["plain.db"]);
    let _: String = c
        .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
        .unwrap();
    c.execute("INSERT INTO t VALUES (?1)", [NAME_MARKER])
        .unwrap();
    assert!(
        scan(&planted.0, &markers)
            .1
            .contains(&"plain.db-wal".to_string())
    );
    drop(c);
}

/// No refusal may claim more than is true. Folders, the lock file, the flush of the record and
/// SQLite's own recovery can all come before it. It must not suggest to start again either.
#[test]
fn a_review_never_claims_that_nothing_was_changed() {
    let text = OpenError::ReviewRequired("test".into()).to_string();
    assert!(!text.contains("nothing was changed"), "{text}");
    for part in [
        "lock file",
        "flushed",
        "SQLite",
        "Keep this folder",
        "'agettalk-bridge recover'",
        "starting again does not help",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    // R5: neither text says any more that there is no way to continue.
    let removed = OpenError::StoreRemoved("x".into()).to_string();
    for text in [&text, &removed] {
        assert!(
            !text.contains("no recovery") && text.contains("recover"),
            "{text}"
        );
    }
}

/// The text of a start names no option, for any reason: for `NoReadableRecord`,
/// `RecoveryUnfinished` and `ImpossibleSlots` no copy can pass, so "put the newest copy back"
/// would be wrong there. Only `recover` shows what applies (`review_action`).
#[test]
fn a_review_at_start_names_no_option() {
    use crate::record::{Decision, ReviewReason as Why};
    for why in [
        Why::NoRecord,
        Why::NoReadableRecord,
        Why::RecoveryUnfinished,
        Why::DifferentStore,
        Why::DamagedSlot,
        Why::Mismatch,
        Why::ImpossibleSlots,
    ] {
        let e = refused(Decision::Review(why), Path::new(r"C:\x"), None);
        let text = e.to_string();
        assert!(is_review(&e), "{why:?}: {text}");
        assert!(text.contains(&why.to_string()), "{why:?}: {text}");
        for wrong in [
            "newest copy",
            "start over",
            "new identity",
            "same path",
            "FORGET",
        ] {
            assert!(!text.contains(wrong), "{why:?} says '{wrong}': {text}");
        }
    }
}

// ------------------------------------------------------------------ network settings, permissions

fn config_note(detail: &str) -> AuditNote {
    AuditNote {
        at: now(),
        event: AuditEvent::ConfigChanged,
        device_id: None,
        detail: Some(detail.into()),
    }
}

/// Schema 4: a new store has the defaults (same-network access off). Saved settings and a
/// changed permission come back after a restart, each with its audit entry; a malformed record
/// and an unknown or revoked device write nothing.
#[test]
fn network_settings_and_permissions_are_saved_with_an_audit_entry() {
    use crate::network::NetworkSettings;
    let d = TestDir::new();
    let (mut s, first) = open(&d.0);
    assert_eq!(first.network, NetworkSettings::default());
    s.register_device(device("dev-a")).unwrap();
    s.register_device(device("dev-b")).unwrap();
    s.revoke_device("dev-b", now()).unwrap();
    let lan = NetworkSettings {
        server_name: Some("Home PC".into()),
        lan_access: true,
        lan_address: Some("192.168.0.10".into()),
        service_port: 18443,
        pairing_port: 18444,
        // Internet access survives a reopen too.
        external_access: true,
        external_host: Some("home.example.net".into()),
    };
    let before = s.audit_log(100).unwrap().len();
    s.save_network(lan.clone(), config_note("network lan=on"))
        .unwrap();
    let bad = NetworkSettings {
        lan_address: None,
        ..lan.clone()
    };
    assert!(matches!(
        s.save_network(bad, config_note("x")),
        Err(StoreError::Refused(_))
    ));
    s.set_device_permission("dev-a", "room.create", true, config_note("perm on"))
        .unwrap();
    for id in ["dev-b", "dev-x"] {
        assert!(matches!(
            s.set_device_permission(id, "room.create", true, config_note("perm on")),
            Err(StoreError::Refused(_))
        ));
    }
    assert_eq!(s.audit_log(100).unwrap().len(), before + 2);
    drop(s);
    let (mut s, loaded) = open(&d.0);
    assert_eq!(loaded.network, lan);
    let a = loaded
        .devices
        .iter()
        .find(|d| d.device_id == "dev-a")
        .unwrap();
    assert!(a.permissions.contains("room.create"));
    s.set_device_permission("dev-a", "room.create", false, config_note("perm off"))
        .unwrap();
    drop(s);
    let (_, loaded) = open(&d.0);
    let a = loaded
        .devices
        .iter()
        .find(|d| d.device_id == "dev-a")
        .unwrap();
    assert!(!a.permissions.contains("room.create"));
}

/// J1, H4: last-seen times and the retention periods are optional state rows. A new store has
/// neither; saved ones come back after a restart; unknown devices are left out; a time never
/// goes back; a period out of range writes nothing.
#[test]
fn last_seen_and_retention_are_saved_and_come_back() {
    use crate::retention::{LastSeen, MAX_DAYS, Retention};
    let d = TestDir::new();
    let (mut s, first) = open(&d.0);
    assert!(first.last_seen.is_empty());
    assert_eq!(first.retention, Retention::default());
    s.register_device(device("dev-a")).unwrap();
    let seen: LastSeen = [("dev-a".to_string(), 2_000), ("dev-x".to_string(), 5)].into();
    s.save_last_seen(seen).unwrap();
    // Older than the stored one: kept as it was, and nothing is written.
    s.save_last_seen([("dev-a".to_string(), 1_000)].into())
        .unwrap();
    let before = s.audit_log(100).unwrap().len();
    let r = Retention {
        history_days: Some(30),
        audit_days: Some(365),
    };
    s.save_retention(r, config_note("retention historyDays=30 auditDays=365"))
        .unwrap();
    let bad = Retention {
        history_days: Some(MAX_DAYS + 1),
        audit_days: None,
    };
    assert!(matches!(
        s.save_retention(bad, config_note("x")),
        Err(StoreError::Refused(_))
    ));
    assert_eq!(s.audit_log(100).unwrap().len(), before + 1);
    drop(s);
    let (_, loaded) = open(&d.0);
    assert_eq!(
        loaded.last_seen,
        LastSeen::from([("dev-a".to_string(), 2_000)])
    );
    assert_eq!(loaded.retention, r);
}

/// H4: setting the retention periods back to the default removes the optional `retention` row.
/// That must work (the owner clears both periods), and it comes back as the default after a
/// restart. Nothing else may be removed by it.
#[test]
fn retention_back_to_the_default_removes_its_row() {
    use crate::retention::Retention;
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    let r = Retention {
        history_days: Some(30),
        audit_days: None,
    };
    s.save_retention(r, config_note("retention set")).unwrap();
    let before = s.audit_log(100).unwrap().len();
    s.save_retention(Retention::default(), config_note("retention cleared"))
        .unwrap();
    assert_eq!(s.audit_log(100).unwrap().len(), before + 1);
    drop(s);
    let (mut s, loaded) = open(&d.0);
    assert_eq!(loaded.retention, Retention::default());
    // And it can be set again.
    s.save_retention(r, config_note("retention set again"))
        .unwrap();
    drop(s);
    let (_, loaded) = open(&d.0);
    assert_eq!(loaded.retention, r);
}

/// The audit entries of the whole log, oldest first, without the row limit of `audit_log`.
fn all_audit(s: &mut Store) -> Vec<AuditEntry> {
    let mut v = s.audit_log(100).unwrap();
    v.sort_by_key(|e| e.seq);
    v
}

/// H4: audit entries older than the cutoff go, oldest first, the log still verifies, and every
/// pass that deletes something writes one `retention_pruned` entry (review B5).
#[test]
fn old_audit_entries_are_pruned_by_age() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    let old = now() - time::Duration::days(40);
    let cutoff = now() - time::Duration::days(30);
    // Within the test row limit (8): three old and four new.
    for at in [old, old, old, now(), now(), now(), now()] {
        s.record_audit(AuditNote {
            at,
            ..config_note("x")
        })
        .unwrap();
    }
    let before = all_audit(&mut s);
    let older = before.iter().take_while(|e| e.at < cutoff).count();
    assert!(older >= 3);
    assert_eq!(s.prune_audit_before(cutoff, 1).unwrap(), 1);
    let log = all_audit(&mut s);
    let last = log.last().unwrap();
    assert_eq!(last.event, AuditEvent::RetentionPruned);
    assert_eq!(
        last.detail.as_deref(),
        Some(format!("count=1 cutoff={}", cutoff.unix_timestamp()).as_str())
    );
    assert_eq!(s.prune_audit_before(cutoff, 100).unwrap(), older - 1);
    // Nothing left to delete: nothing written, no entry.
    let len = all_audit(&mut s).len();
    assert_eq!(s.prune_audit_before(cutoff, 100).unwrap(), 0);
    let after = all_audit(&mut s);
    assert_eq!(after.len(), len);
    assert_eq!(after.len(), before.len() - older + 2);
    assert!(after.iter().all(|e| e.at >= cutoff));
    assert_eq!(
        after
            .iter()
            .filter(|e| e.event == AuditEvent::RetentionPruned)
            .count(),
        2
    );
    drop(s);
    let (mut s, _) = open(&d.0);
    assert_eq!(all_audit(&mut s).len(), after.len());
}

/// Review B5: a period shorter than the newest entries' age never empties the log: the newest
/// `AUDIT_KEEP_NEWEST` (3 in tests, 200 in the Bridge) stay, and once only that floor holds the
/// pass back, it deletes only a batch (`AUDIT_FLOOR_BATCH`) at a time, so its own entries never
/// replace the kept ones pass after pass.
#[test]
fn the_newest_audit_entries_are_kept_whatever_the_period() {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    let old = now() - time::Duration::days(40);
    // Within the test row limit (8).
    for _ in 0..7 {
        s.record_audit(AuditNote {
            at: old,
            ..config_note("x")
        })
        .unwrap();
    }
    // Everything is older than this cutoff.
    let cutoff = now() + time::Duration::days(1);
    let total = all_audit(&mut s).len();
    assert!(
        total > db::AUDIT_KEEP_NEWEST + db::AUDIT_FLOOR_BATCH,
        "{total}"
    );
    let n = s.prune_audit_before(cutoff, 100).unwrap();
    assert_eq!(n, total - db::AUDIT_KEEP_NEWEST);
    let log = all_audit(&mut s);
    // The kept ones and the pass's own entry.
    assert_eq!(log.len(), db::AUDIT_KEEP_NEWEST + 1);
    assert_eq!(log.last().unwrap().event, AuditEvent::RetentionPruned);
    // Held back by the floor, fewer than a batch could go: nothing, no new entry.
    assert_eq!(s.prune_audit_before(cutoff, 100).unwrap(), 0);
    assert_eq!(all_audit(&mut s).len(), db::AUDIT_KEEP_NEWEST + 1);
}
