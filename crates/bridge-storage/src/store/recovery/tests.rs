//! Every row of the table in appendix 7-가 and 7-나, with real stores, real DPAPI and the real
//! registry, through the same `Store::inspect` that a start uses. Each review reason is also
//! produced from an **older copy**, which is why none of them may accept the store. Inspecting
//! never changes the directory or the record, and a normal start still gives the same result as
//! before. `FORGET` is tested through [`Recovery::forget`], including processes that are killed
//! between its steps.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::*;
#[cfg(windows)]
use crate::acl::CheckedDir;
#[cfg(not(windows))]
use crate::acl_unix::CheckedDir;
use crate::record::{Fault, RefuseReason, ReviewReason};
use crate::store::tests::{
    TestDir, copy_dir, device, is_review, now, open, open_err, opts, opts_fault, record_root, tree,
};
use crate::store::{FaultPoint, MARKER_FILE, Opened, STAGING_DIR, STORE_DIR};
use crate::test_support::{SavedRecord, plant_record, restore_record};

use ReviewReason as Why;

/// An offer without its permits, so that tests can compare it.
#[derive(Debug, PartialEq, Eq)]
enum Got {
    NewestCopyOnly(Why),
    ForgetOnly(Why),
    Forget(String),
    Nothing(NothingToDo),
    Refuse(RefuseReason),
}

fn summary(offer: &Offer) -> Got {
    match offer {
        Offer::NewestCopyOnly(why) => Got::NewestCopyOnly(*why),
        Offer::ForgetOnly(why) => Got::ForgetOnly(*why),
        Offer::NewestCopyOrForget(r) => Got::Forget(r.code()),
        Offer::NothingToDo(n) => Got::Nothing(*n),
        Offer::Refuse(why) => Got::Refuse(*why),
    }
}

/// The report must say the same as the offer.
#[track_caller]
fn check_report(r: &Recovery) {
    let report = r.report();
    let action = match &report.action {
        RecoveryAction::NothingToDo(n) => Got::Nothing(*n),
        RecoveryAction::NewestCopyOnly { reason } => {
            let Got::NewestCopyOnly(why) = summary(r.offer()) else {
                panic!("{report:?}")
            };
            assert_eq!(*reason, why.to_string());
            Got::NewestCopyOnly(why)
        }
        RecoveryAction::ForgetOnly { reason } => {
            let Got::ForgetOnly(why) = summary(r.offer()) else {
                panic!("{report:?}")
            };
            assert_eq!(*reason, why.to_string());
            Got::ForgetOnly(why)
        }
        RecoveryAction::NewestCopyOrForget { code } => Got::Forget(code.clone()),
        RecoveryAction::Refuse { error, .. } => {
            assert!(!error.is_empty());
            summary(r.offer())
        }
    };
    assert_eq!(action, summary(r.offer()), "{report:?}");
    assert_eq!(report.path_id.len(), 8);
    #[cfg(windows)]
    assert!(
        report
            .record_key
            .starts_with(r"HKCU\Software\AGETTALK-Test-")
    );
    #[cfg(not(windows))]
    assert!(
        report.record_key.starts_with('/') && report.record_key.contains("/AGETTALK-Test-"),
        "{}",
        report.record_key
    );
    assert!(report.record_key.contains(&report.path_id));
}

/// How long [`inspect_when_free`] waits for the directory lock to be free again.
const LOCK_FREE_LIMIT: Duration = Duration::from_secs(10);

/// [`Recovery::inspect`], tried again while the directory lock is still held, for at most
/// [`LOCK_FREE_LIMIT`]. Only for a directory that nothing of this test holds any more. On Linux the
/// lock is a `flock`: a process that another test of this binary spawns at the same moment holds
/// a copy of the descriptor from its fork until its exec, so the lock can outlive our own close
/// (or the end of a killed child) for a short while. Any other error is returned at once.
#[track_caller]
fn inspect_when_free(dir: &Path) -> Recovery {
    let until = std::time::Instant::now() + LOCK_FREE_LIMIT;
    loop {
        match Recovery::inspect(opts(dir)) {
            Err(OpenError::InUse(_)) if std::time::Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(20));
            }
            result => return result.unwrap(),
        }
    }
}

/// Inspect for `recover`, twice. Neither may change the directory or the record. (The lock file can
/// only be compared once the lock is released.)
#[track_caller]
fn inspected(d: &TestDir) -> Got {
    let before = (tree(&d.0), d.record());
    let mut last = None;
    for _ in 0..2 {
        let r = inspect_when_free(&d.0);
        check_report(&r);
        let got = summary(r.offer());
        drop(r);
        assert_eq!((tree(&d.0), d.record()), before, "changed by: {got:?}");
        assert!(last.is_none_or(|l| l == got));
        last = Some(got);
    }
    last.unwrap()
}

/// A started store with one device, after `commits` more changes.
fn store_with(commits: usize) -> TestDir {
    let d = TestDir::new();
    let (mut s, _) = open(&d.0);
    s.register_device(device("dev-a")).unwrap();
    for _ in 0..commits {
        s.set_emergency(true, now()).unwrap();
    }
    d
}

/// One more commit, in a start of its own.
fn commit(d: &TestDir) {
    let (mut s, _) = open(&d.0);
    s.revoke_device("dev-a", now()).unwrap();
}

fn remove_record(d: &TestDir) {
    restore_record(&d.0, &record_root(&d.0), &SavedRecord::default());
    assert!(d.record().is_empty());
}

/// A start is refused with a review for exactly this reason, as before.
#[track_caller]
fn start_reviews(d: &TestDir, why: Why) {
    let e = open_err(&d.0);
    assert!(is_review(&e), "{e}");
    assert!(e.to_string().contains(&why.to_string()), "{e}");
}

/// `FORGET` is refused for every offer but one, and changes nothing then.
#[track_caller]
fn forget_is_not_offered(d: &TestDir) {
    let before = (tree(&d.0), d.record());
    let r = Recovery::inspect(opts(&d.0)).unwrap();
    let code = format!("FORGET {}", r.report().path_id);
    let got = r.forget(&code);
    assert!(matches!(got, Err(ForgetError::NotOffered)), "{got:?}");
    assert_eq!((tree(&d.0), d.record()), before);
}

// ------------------------------------------------------------------ nothing wrong

/// R4: `recover` never creates a store, not even where a start would.
#[test]
fn a_first_run_creates_nothing() {
    let d = TestDir::new();
    let got = Recovery::inspect(opts(&d.0));
    // Checked before the result, so that a store made by mistake is named as such.
    for made in [d.store(), d.0.join(STAGING_DIR), d.0.join(MARKER_FILE)] {
        assert!(!made.exists(), "recover created {}", made.display());
    }
    let got = got.unwrap();
    check_report(&got);
    assert_eq!(got.report().store, StoreView::None);
    assert_eq!(got.report().slots, [SlotView::Absent, SlotView::Absent]);
    assert_eq!(summary(got.offer()), Got::Nothing(NothingToDo::FirstRun));
    drop(got);
    let names: Vec<_> = fs::read_dir(&d.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["bridge.lock"]);
    assert!(d.record().is_empty());
    forget_is_not_offered(&d);
    // A start still makes it a first run.
    assert!(open(&d.0).1.first_run);
}

#[test]
fn generation_1_without_a_record_has_nothing_to_do() {
    let d = TestDir::new();
    drop(open(&d.0));
    remove_record(&d);
    // Linux and macOS: the marker shows that a record was confirmed, so it was lost, or this path
    // is not the one it was made for. Only without the marker is it made again.
    #[cfg(not(windows))]
    {
        let got = inspected(&d);
        let review = matches!(got, Got::NewestCopyOnly(Why::NoRecord))
            || matches!(got, Got::ForgetOnly(Why::NoRecord));
        assert!(review, "{got:?}");
        start_reviews(&d, Why::NoRecord);
        fs::remove_file(d.0.join(MARKER_FILE)).unwrap();
    }
    assert_eq!(inspected(&d), Got::Nothing(NothingToDo::CreateRecord));
    assert!(d.record().is_empty(), "recover must not create the record");
    let (_s, l) = open(&d.0);
    assert!(!l.first_run && !d.record().is_empty());
}

/// Serving, and exactly one linked commit ahead of the record: nothing to do, and nothing is
/// offered (appendix 7-나 removed the voluntary `REVOKE ALL`).
#[test]
fn a_matching_record_has_nothing_to_do() {
    let d = store_with(0);
    assert_eq!(inspected(&d), Got::Nothing(NothingToDo::Matches));
    let r = Recovery::inspect(opts(&d.0)).unwrap();
    let StoreView::Checked {
        generation,
        active_devices,
        devices,
        emergency_locked,
        anchor_behind,
        ..
    } = r.report().store.clone()
    else {
        panic!("{:?}", r.report());
    };
    assert_eq!((generation, active_devices, devices), (2, 1, 1));
    assert!(!emergency_locked && !anchor_behind);
    let [a, b] = r.report().slots.clone();
    assert!(matches!(a, SlotView::Active { generation: 1, .. }), "{a:?}");
    assert!(matches!(b, SlotView::Active { generation: 2, .. }), "{b:?}");
    drop(r);
    forget_is_not_offered(&d);
    let behind = d.record();
    commit(&d);
    restore_record(&d.0, &record_root(&d.0), &behind);
    assert_eq!(inspected(&d), Got::Nothing(NothingToDo::RecordBehind));
    forget_is_not_offered(&d);
    // A start accepts both, as before.
    let (_s, l) = open(&d.0);
    assert!(l.devices[0].revoked_at.is_some());
}

// ------------------------------------------------------------------ reviews: never accepted

/// An older copy at a new path, and a store whose record is gone.
#[test]
fn no_record_offers_only_the_newest_copy() {
    let d = store_with(0);
    let old = TestDir::at(&d, "older-copy");
    copy_dir(&d.0, &old.0);
    commit(&d);
    assert_eq!(inspected(&old), Got::NewestCopyOnly(Why::NoRecord));
    start_reviews(&old, Why::NoRecord);
    forget_is_not_offered(&old);
    remove_record(&d);
    assert_eq!(inspected(&d), Got::NewestCopyOnly(Why::NoRecord));
    start_reviews(&d, Why::NoRecord);
}

/// No copy past generation 1 can pass an unreadable record, the newest one neither.
#[test]
fn an_unreadable_record_offers_only_forget() {
    let d = store_with(0);
    let old = d.save();
    commit(&d);
    for slot in [0, 1] {
        plant_record(&d.0, &record_root(&d.0), slot, b"torn");
    }
    assert_eq!(inspected(&d), Got::ForgetOnly(Why::NoReadableRecord));
    start_reviews(&d, Why::NoReadableRecord);
    // The store is still there, so `FORGET` is not offered yet: it must be moved away first.
    forget_is_not_offered(&d);
    d.put_files(&old);
    assert_eq!(inspected(&d), Got::ForgetOnly(Why::NoReadableRecord));
}

/// A recovery that an older development build began and never finished. The pending record stays
/// the newest whatever is put back, an older copy or the newest one.
#[test]
fn an_unfinished_recovery_offers_only_forget() {
    let d = store_with(0);
    let old = d.save();
    commit(&d);
    let newest = d.save();
    let store_id = Opened::new(&d.0, SCHEMA).store_id;
    let mut r = Recovery::inspect(opts(&d.0)).unwrap();
    r.record.write_pending_for_tests(store_id);
    drop(r);
    assert_eq!(inspected(&d), Got::ForgetOnly(Why::RecoveryUnfinished));
    start_reviews(&d, Why::RecoveryUnfinished);
    let r = Recovery::inspect(opts(&d.0)).unwrap();
    assert!(
        r.report()
            .slots
            .iter()
            .any(|s| matches!(s, SlotView::Pending { .. })),
        "{:?}",
        r.report()
    );
    drop(r);
    for copy in [&old, &newest] {
        d.put_files(copy);
        assert_eq!(inspected(&d), Got::ForgetOnly(Why::RecoveryUnfinished));
    }
}

/// Two stores swapped, one of them an older copy.
#[test]
fn another_store_offers_only_the_newest_copy() {
    let a = store_with(0);
    let b = TestDir::at(&a, "other");
    let (mut s, _) = open(&b.0);
    s.register_device(device("dev-b")).unwrap();
    drop(s);
    let old_b = b.0.with_extension("old");
    copy_dir(&b.0, &old_b);
    commit(&a);
    fs::remove_dir_all(&a.0).unwrap();
    fs::rename(&old_b, &a.0).unwrap();
    assert_eq!(inspected(&a), Got::NewestCopyOnly(Why::DifferentStore));
    start_reviews(&a, Why::DifferentStore);
}

/// The newer slot is damaged and an older copy is put back: it matches the slot that is left.
/// Putting the newest copy back works, as before.
#[test]
fn a_damaged_slot_offers_only_the_newest_copy() {
    let d = store_with(0);
    let old = d.save();
    commit(&d);
    let newest = d.save();
    // Generation 3 went to slot A (generation 1 there before, 2 in B).
    plant_record(&d.0, &record_root(&d.0), 0, b"torn");
    d.put_files(&old);
    assert_eq!(inspected(&d), Got::NewestCopyOnly(Why::DamagedSlot));
    start_reviews(&d, Why::DamagedSlot);
    d.put_files(&newest);
    drop(open(&d.0));
}

/// An older copy, and a fork.
#[test]
fn an_older_copy_or_a_fork_offers_only_the_newest_copy() {
    let d = store_with(0);
    let base = d.save();
    commit(&d);
    let newest = d.save();
    d.put_files(&base);
    assert_eq!(inspected(&d), Got::NewestCopyOnly(Why::Mismatch));
    start_reviews(&d, Why::Mismatch);
    // A fork: the same generation as the newest, with another history.
    d.put_everything(&base);
    let (mut s, _) = open(&d.0);
    s.set_emergency(false, now()).unwrap();
    drop(s);
    let fork = d.save();
    d.put_everything(&newest);
    d.put_files(&fork);
    assert_eq!(inspected(&d), Got::NewestCopyOnly(Why::Mismatch));
    d.put_files(&newest);
    drop(open(&d.0));
}

/// An old value in one slot, which this program never writes next to the newest. Not even the
/// newest copy passes.
#[test]
fn contradicting_slots_offer_only_forget() {
    let d = store_with(0);
    let early = d.record();
    commit(&d);
    commit_lock(&d);
    // Now A holds generation 3 and B generation 4; generation 1 goes back into A.
    plant_record(&d.0, &record_root(&d.0), 0, early.slot(0).unwrap());
    assert_eq!(inspected(&d), Got::ForgetOnly(Why::ImpossibleSlots));
    start_reviews(&d, Why::ImpossibleSlots);
}

fn commit_lock(d: &TestDir) {
    let (mut s, _) = open(&d.0);
    s.set_emergency(true, now()).unwrap();
}

// ------------------------------------------------------------------ removed store, refusals

/// Move the whole data directory away, as the owner must before `FORGET`. Returns where it is.
fn move_away(d: &TestDir, name: &str) -> PathBuf {
    let moved = d.0.with_extension(name);
    fs::rename(&d.0, &moved).unwrap();
    moved
}

/// The code that `recover` shows for this directory.
fn forget_code(d: &TestDir) -> String {
    let id = CheckedDir::prepare(&d.0).unwrap().path_id().to_string();
    format!("FORGET {}", &id[..8])
}

#[test]
fn a_removed_store_offers_forget_for_its_path() {
    let d = store_with(0);
    fs::remove_dir_all(d.store()).unwrap();
    fs::remove_file(d.0.join(MARKER_FILE)).unwrap();
    assert_eq!(inspected(&d), Got::Forget(forget_code(&d)));
    assert!(matches!(open_err(&d.0), OpenError::StoreRemoved(_)));
}

/// The whole flow of starting over: the folder is moved away, `FORGET` deletes exactly the two
/// values, and a start then creates a new identity. **Putting the old folder back afterwards is
/// still refused**, before and after the new first run.
#[test]
fn forget_deletes_only_the_record_and_a_restore_afterwards_is_refused() {
    let d = store_with(1);
    let old_id = Opened::new(&d.0, SCHEMA).current.state.identity.bridge_id;
    let moved = move_away(&d, "moved");
    let r = Recovery::inspect(opts(&d.0)).unwrap();
    check_report(&r);
    let code = forget_code(&d);
    assert_eq!(summary(r.offer()), Got::Forget(code.clone()));
    let before_files = tree(&moved);
    r.forget(&code).unwrap();
    assert!(d.record().is_empty(), "both values must be gone");
    // The key of the record itself stays, empty. The directory keeps only its lock file, and the
    // moved folder, with its key files, is untouched.
    let names: Vec<_> = fs::read_dir(&d.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["bridge.lock"]);
    assert_eq!(tree(&moved), before_files);
    assert_eq!(inspected(&d), Got::Nothing(NothingToDo::FirstRun));

    // The old folder put back before any new start: no record, so a review.
    fs::remove_dir_all(&d.0).unwrap();
    fs::rename(&moved, &d.0).unwrap();
    start_reviews(&d, Why::NoRecord);
    assert_eq!(inspected(&d), Got::NewestCopyOnly(Why::NoRecord));
    // Moved away again, the start creates a new identity.
    let moved = move_away(&d, "moved");
    let (s, l) = open(&d.0);
    assert!(l.first_run);
    assert_ne!(l.identity.bridge_id, old_id);
    drop(s);
    // The old folder put back after that: another store than the record.
    let _new = move_away(&d, "new");
    fs::rename(&moved, &d.0).unwrap();
    start_reviews(&d, Why::DifferentStore);
}

/// Only the exact code, from the inspection that offered it. A wrong one changes nothing and
/// uses the inspection up.
#[test]
fn forget_needs_the_exact_code() {
    let d = store_with(0);
    let _moved = move_away(&d, "moved");
    let code = forget_code(&d);
    let before = d.record();
    for typed in [
        String::new(),
        format!("{code} "),
        format!(" {code}"),
        format!("{code}\n"),
        format!("{code}\r\n"),
        code.to_lowercase(),
        code.replace("FORGET", "Forget"),
        format!("FORGET  {}", &code[7..]),
        code[..code.len() - 1].to_string(),
        format!("REVOKE ALL {}", &code[7..]),
    ] {
        let r = Recovery::inspect(opts(&d.0)).unwrap();
        let got = r.forget(&typed);
        assert!(
            matches!(got, Err(ForgetError::NotConfirmed)),
            "{typed:?}: {got:?}"
        );
        assert_eq!(d.record(), before, "{typed:?}");
    }
    Recovery::inspect(opts(&d.0))
        .unwrap()
        .forget(&code)
        .unwrap();
    assert!(d.record().is_empty());
}

/// Everything is checked again before anything is deleted: values that changed after the
/// inspection, a store that was put back, and a running Bridge (the lock).
#[test]
fn forget_refuses_changes_after_the_inspection_and_a_running_bridge() {
    // The record changed.
    let d = store_with(0);
    let moved = move_away(&d, "moved");
    let r = Recovery::inspect(opts(&d.0)).unwrap();
    let code = forget_code(&d);
    let saved = d.record();
    plant_record(&d.0, &record_root(&d.0), 0, saved.slot(1).unwrap());
    let changed = d.record();
    let got = r.forget(&code);
    assert!(
        matches!(&got, Err(ForgetError::Refused(e)) if e.contains("changed")),
        "{got:?}"
    );
    assert_eq!(d.record(), changed);

    // The store was put back after the inspection. The lock does not keep other programs out,
    // but the directory is checked again.
    restore_record(&d.0, &record_root(&d.0), &saved);
    let r = Recovery::inspect(opts(&d.0)).unwrap();
    // Not the lock file, which the inspection holds.
    copy_dir(&moved.join(STORE_DIR), &d.store());
    fs::copy(moved.join(MARKER_FILE), d.0.join(MARKER_FILE)).unwrap();
    let got = r.forget(&code);
    assert!(
        matches!(&got, Err(ForgetError::Refused(e)) if e.contains("not empty")),
        "{got:?}"
    );
    assert_eq!(d.record(), saved);
    // It is the newest copy, with its record, so it opens again.
    drop(open(&d.0));

    // A running Bridge holds the lock: `recover` cannot even inspect, and while `recover` holds
    // it, no Bridge starts.
    let (running, _) = open(&d.0);
    let e = Recovery::inspect(opts(&d.0)).unwrap_err();
    assert!(matches!(e, OpenError::InUse(_)), "{e}");
    drop(running);
    let r = Recovery::inspect(opts(&d.0)).unwrap();
    assert!(matches!(open_err(&d.0), OpenError::InUse(_)));
    drop(r);
    assert_eq!(d.record(), saved);
}

/// Every refusal that a real directory can produce. `recover` refuses as a start does.
#[test]
fn what_a_start_refuses_recover_refuses_too() {
    type Start = fn(&OpenError) -> bool;
    let cases: [(&str, RefuseReason, Start); 8] = [
        ("marker only", RefuseReason::StoreMissing, |e| {
            matches!(e, OpenError::StoreMissing(_))
        }),
        ("unexpected", RefuseReason::UnexpectedContents, |e| {
            matches!(e, OpenError::UnexpectedContents { .. })
        }),
        ("missing part", RefuseReason::InvalidStore, |e| {
            matches!(e, OpenError::MissingPart(_))
        }),
        ("newer schema", RefuseReason::NewerSchema, |e| {
            matches!(e, OpenError::NewerSchema { .. })
        }),
        ("old database", RefuseReason::AnchorMismatch, |e| {
            matches!(e, OpenError::RolledBack { .. })
        }),
        (
            "newer version",
            RefuseReason::NewerRecordVersion(*b"02"),
            |e| matches!(e, OpenError::RecordRefused(_)),
        ),
        ("too large", RefuseReason::UnknownRecord("too large"), |e| {
            matches!(e, OpenError::RecordRefused(_))
        }),
        ("staging", RefuseReason::InterruptedFirstRun, |e| {
            matches!(e, OpenError::InterruptedFirstRun(_))
        }),
    ];
    for (what, why, start) in cases {
        let d = TestDir::new();
        if what == "staging" {
            let o = opts_fault(&d.0, |p| match p {
                FaultPoint::InitBeforeRename => Err(std::io::Error::other("injected")),
                _ => Ok(()),
            });
            assert!(Store::open(o).is_err());
        } else {
            let (mut s, _) = open(&d.0);
            s.register_device(device("dev-a")).unwrap();
        }
        let old_db = fs::read(d.db()).ok();
        let root = record_root(&d.0);
        match what {
            "marker only" => fs::remove_dir_all(d.store()).unwrap(),
            // Other files next to a store are allowed; a staging directory is not.
            "unexpected" => fs::create_dir(d.0.join(STAGING_DIR)).unwrap(),
            "missing part" => fs::remove_file(d.store().join("device-ca.key")).unwrap(),
            // A store that a newer build migrated: not damage, and not to be restored over.
            "newer schema" => d.raw(|c| c.execute_batch("PRAGMA user_version = 99").unwrap()),
            "old database" => {
                commit(&d);
                fs::write(d.db(), old_db.unwrap()).unwrap();
            }
            "newer version" => plant_record(&d.0, &root, 0, b"AGTREC02 something new"),
            "too large" => plant_record(&d.0, &root, 1, &[0x5a; 5000]),
            "staging" => {}
            _ => unreachable!(),
        }
        assert_eq!(inspected(&d), Got::Refuse(why), "{what}");
        // The same text as a start, and only the newer record asks for a newer Bridge.
        let e = open_err(&d.0);
        assert!(start(&e), "{what}: {e}");
        let r = Recovery::inspect(opts(&d.0)).unwrap();
        let RecoveryAction::Refuse {
            error,
            newer_bridge,
        } = &r.report().action
        else {
            panic!("{what}: {:?}", r.report());
        };
        assert_eq!(*error, e.to_string(), "{what}");
        let newer = matches!(
            why,
            RefuseReason::NewerRecordVersion(_)
                | RefuseReason::UnknownRecord(_)
                | RefuseReason::NewerSchema
        );
        assert_eq!(*newer_bridge, newer, "{what}");
        drop(r);
        forget_is_not_offered(&d);
    }
}

/// The rows that no real directory reaches, and every reason to refuse once more: none continues.
#[test]
fn every_reason_to_refuse_refuses() {
    for why in [
        RefuseReason::NewerRecordFormat(2),
        RefuseReason::UnknownRecord("x"),
        RefuseReason::NewerRecordVersion(*b"02"),
        RefuseReason::StoreMissing,
        RefuseReason::InterruptedFirstRun,
        RefuseReason::UnexpectedContents,
        RefuseReason::InvalidStore,
        RefuseReason::NewerSchema,
        RefuseReason::AnchorMismatch,
        RefuseReason::ImpossibleStore,
        RefuseReason::OutOfDate,
    ] {
        assert_eq!(offer(Decision::Refuse(why)), Offer::Refuse(why));
    }
    // And every review reason maps to one of the two review rows, never to anything that
    // continues.
    for why in [
        Why::NoRecord,
        Why::NoReadableRecord,
        Why::RecoveryUnfinished,
        Why::DifferentStore,
        Why::DamagedSlot,
        Why::Mismatch,
        Why::ImpossibleSlots,
    ] {
        let got = offer(Decision::Review(why));
        let ok = matches!(got, Offer::NewestCopyOnly(w) | Offer::ForgetOnly(w) if w == why);
        assert!(ok, "{why:?}: {got:?}");
    }
    assert_eq!(
        offer(Decision::Serve),
        Offer::NothingToDo(NothingToDo::Matches)
    );
    assert_eq!(
        offer(Decision::FirstRun),
        Offer::NothingToDo(NothingToDo::FirstRun)
    );
}

/// Errors before any decision end `recover` as they end a start.
#[test]
fn errors_before_the_decision_end_recover() {
    let d = store_with(0);
    let (_running, _) = open(&d.0);
    let e = Recovery::inspect(opts(&d.0)).unwrap_err();
    assert!(matches!(e, OpenError::InUse(_)), "{e}");
    let e = Recovery::inspect(opts(Path::new("relative"))).unwrap_err();
    assert!(matches!(e, OpenError::NotAbsolute(_)), "{e}");
}

// ------------------------------------------------------------------ FORGET killed at every step

const CHILD_DATA: &str = "AGETTALK_TEST_FORGET_DATA";
/// How many deletion steps the child passes before it waits to be killed.
const CHILD_STOP: &str = "AGETTALK_TEST_FORGET_STOP";
const READY: &str = "FORGET-CHILD-READY";
const DONE: &str = "FORGET-CHILD-DONE";
/// Far more than a few registry calls need, even on a busy PC.
const CHILD_LIMIT: Duration = Duration::from_secs(120);

/// The points of `FORGET` that the child counts, and may stop at.
fn is_step(point: Fault) -> bool {
    matches!(
        point,
        Fault::Delete(_) | Fault::DeleteFlushFirst | Fault::DeleteFlush
    )
}

/// Not a test of its own: the other half of the `forget_stopped_*` tests. It does nothing unless
/// started by one of them. It stops at the step with the index `CHILD_STOP` and says which.
#[test]
fn forget_child_process() {
    let (Some(data), Ok(stop)) = (std::env::var_os(CHILD_DATA), std::env::var(CHILD_STOP)) else {
        return;
    };
    let stop: usize = stop.parse().unwrap();
    let data = PathBuf::from(data);
    let mut o = opts(&data);
    let passed = Arc::new(AtomicUsize::new(0));
    o.record_fault_hook = Some(Arc::new(move |p| {
        if is_step(p) && passed.fetch_add(1, Ordering::SeqCst) == stop {
            println!("\n{READY} {p:?}");
            loop {
                std::thread::park();
            }
        }
        Ok(())
    }));
    let r = Recovery::inspect(o).unwrap();
    let RecoveryAction::NewestCopyOrForget { code } = r.report().action.clone() else {
        panic!("{:?}", r.report());
    };
    r.forget(&code).unwrap();
    println!("\n{DONE}");
}

/// Killed when dropped (`TerminateProcess`: no destructors), so a failed test leaves no process.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Run the child until it reports, then kill it. Returns its line.
fn run_child(data: &Path, stop: usize) -> String {
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "store::recovery::tests::forget_child_process",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_DATA, data)
        .env(CHILD_STOP, stop.to_string())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = KillOnDrop(child);
    let out = BufReader::new(child.0.stdout.take().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in out.lines().map_while(Result::ok) {
            if line.starts_with(READY) || line.starts_with(DONE) {
                let _ = tx.send(line);
            }
        }
    });
    let line = rx.recv_timeout(CHILD_LIMIT);
    drop(child);
    line.unwrap_or_else(|e| panic!("the child did not report: {e}"))
}

/// What `recover` says about one copy of the store, put back into the directory, in each state
/// that a stopped `FORGET` can leave: both values, what the first deletion leaves, nothing.
struct CopyCase {
    name: &'static str,
    copy: StoreCopy,
    want: [Got; 3],
    /// An older copy than the newest one that the record describes. It must be refused in every
    /// state.
    older: bool,
}

/// One pair of slots, with its store moved away as the owner must before `FORGET`.
struct Pair {
    d: TestDir,
    moved: PathBuf,
    record: SavedRecord,
    /// The slot that `FORGET` must delete first: 0 for `A`, 1 for `B`.
    first: usize,
    copies: Vec<CopyCase>,
}

impl Pair {
    fn new(d: TestDir, first: usize, copies: Vec<CopyCase>) -> Self {
        let record = d.record();
        let moved = move_away(&d, "moved");
        Self {
            d,
            moved,
            record,
            first,
            copies,
        }
    }
}

fn case(name: &'static str, copy: &StoreCopy, want: [Got; 3], older: bool) -> CopyCase {
    CopyCase {
        name,
        copy: copy.clone(),
        want,
        older,
    }
}

/// Only the lock file in the directory: `recover` creates it like a start would.
fn make_empty(d: &TestDir) {
    if d.0.exists() {
        fs::remove_dir_all(&d.0).unwrap();
    }
    drop(inspect_when_free(&d.0));
    let names: Vec<_> = fs::read_dir(&d.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["bridge.lock"]);
}

/// The whole moved store back at its path, with the database and anchor of `copy`.
fn put_copy(d: &TestDir, moved: &Path, copy: &StoreCopy) {
    fs::remove_dir_all(&d.0).unwrap();
    copy_dir(moved, &d.0);
    d.put_files(copy);
}

fn slots_of(r: &SavedRecord) -> [Option<Vec<u8>>; 2] {
    [r.slot(0).map(<[u8]>::to_vec), r.slot(1).map(<[u8]>::to_vec)]
}

/// A process killed before each step of `FORGET`, and after the last one, so also between the two
/// deletions and after each flush. The steps come in the order of `forget_order`. What is left is
/// both values, what the first deletion leaves, or nothing, and a start and `recover` handle each.
/// Every copy put back then meets what the table at `forget_order` says, and an older copy is
/// refused in every state. **This is no power-loss test**: a killed process leaves what Windows
/// holds in memory.
fn forget_stopped_at_every_step(pair: Pair) {
    let Pair {
        d,
        moved,
        record,
        first,
        copies,
    } = pair;
    let slot = |i: usize| [SlotName::A, SlotName::B][i];
    let steps = [
        Fault::Delete(slot(first)),
        Fault::DeleteFlushFirst,
        Fault::Delete(slot(1 - first)),
        Fault::DeleteFlush,
    ];
    let both = slots_of(&record);
    let mut after_first = both.clone();
    after_first[first] = None;
    let mut wrong = Vec::new();
    for stop in 0..=steps.len() {
        make_empty(&d);
        restore_record(&d.0, &record_root(&d.0), &record);
        let line = run_child(&d.0, stop);
        let (state, want) = match stop {
            0 => (0, &both),
            1 | 2 => (1, &after_first),
            _ => (2, &[None, None]),
        };
        let left = d.record();
        // What a start and `recover` see in the empty directory.
        if left.is_empty() {
            assert_eq!(inspected(&d), Got::Nothing(NothingToDo::FirstRun));
        } else {
            assert!(matches!(open_err(&d.0), OpenError::StoreRemoved(_)));
            assert_eq!(inspected(&d), Got::Forget(forget_code(&d)));
        }
        // Every copy put back. The safety property first: no older copy passes, whatever is left.
        for c in &copies {
            put_copy(&d, &moved, &c.copy);
            let got = inspected(&d);
            if matches!(got, Got::Nothing(_)) {
                assert!(
                    !c.older,
                    "the older copy {} was accepted after stop {stop} ({line}): {got:?}",
                    c.name
                );
            }
            assert_eq!(got, c.want[state], "{} after stop {stop}", c.name);
            if let Got::NewestCopyOnly(why) | Got::ForgetOnly(why) = got {
                start_reviews(&d, why);
            }
        }
        // Exactly what is left, and the order of the steps: checked after every stop, so that a
        // wrong order shows first what it lets through.
        let expected_line = steps
            .get(stop)
            .map_or_else(|| DONE.to_owned(), |step| format!("{READY} {step:?}"));
        if &slots_of(&left) != want || line != expected_line {
            wrong.push(format!(
                "stop {stop}: left {:?}, said '{line}', expected '{expected_line}'",
                slots_of(&left).map(|s| s.is_some())
            ));
        }
        // `FORGET` again finishes what is left.
        make_empty(&d);
        if !left.is_empty() {
            let code = forget_code(&d);
            inspect_when_free(&d.0).forget(&code).unwrap();
        }
        assert!(d.record().is_empty());
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

use crate::record::SlotName;
use crate::store::tests::Copy as StoreCopy;
use Got::{ForgetOnly as OnlyForget, NewestCopyOnly as Newest, Nothing};
use NothingToDo::{Matches, RecordBehind};

/// Valid generation 2 in `B`, the newest (3) in `A`: `B` goes first.
#[test]
fn forget_stopped_with_two_valid_values_newest_in_a() {
    let d = store_with(0);
    let c2 = d.save();
    commit_lock(&d);
    let c3 = d.save();
    let copies = vec![
        case(
            "2",
            &c2,
            [
                Newest(Why::Mismatch),
                Newest(Why::Mismatch),
                Newest(Why::NoRecord),
            ],
            true,
        ),
        case(
            "3",
            &c3,
            [Nothing(Matches), Nothing(Matches), Newest(Why::NoRecord)],
            false,
        ),
    ];
    forget_stopped_at_every_step(Pair::new(d, 1, copies));
}

/// Valid generation 3 in `A`, the newest (4) in `B`: `A` goes first.
#[test]
fn forget_stopped_with_two_valid_values_newest_in_b() {
    let d = store_with(1);
    let c3 = d.save();
    commit(&d);
    let c4 = d.save();
    let copies = vec![
        case(
            "3",
            &c3,
            [
                Newest(Why::Mismatch),
                Newest(Why::Mismatch),
                Newest(Why::NoRecord),
            ],
            true,
        ),
        case(
            "4",
            &c4,
            [Nothing(Matches), Nothing(Matches), Newest(Why::NoRecord)],
            false,
        ),
    ];
    forget_stopped_at_every_step(Pair::new(d, 0, copies));
}

/// Generation 3 valid in `A`; the write of generation 4 into `B` was torn. The valid value goes
/// first, so the copy of generation 3 never meets it alone (it would be served).
#[test]
fn forget_stopped_with_a_valid_value_and_a_damaged_newer_one_in_b() {
    let d = store_with(1);
    let c3 = d.save();
    commit(&d);
    let c4 = d.save();
    plant_record(&d.0, &record_root(&d.0), 1, b"torn");
    let unreadable = || OnlyForget(Why::NoReadableRecord);
    let copies = vec![
        case(
            "3",
            &c3,
            [
                Newest(Why::DamagedSlot),
                unreadable(),
                Newest(Why::NoRecord),
            ],
            true,
        ),
        case(
            "4",
            &c4,
            [Nothing(RecordBehind), unreadable(), Newest(Why::NoRecord)],
            false,
        ),
    ];
    forget_stopped_at_every_step(Pair::new(d, 0, copies));
}

/// The same the other way round: generation 2 valid in `B`, generation 3 torn in `A`.
#[test]
fn forget_stopped_with_a_valid_value_and_a_damaged_newer_one_in_a() {
    let d = store_with(0);
    let c2 = d.save();
    commit_lock(&d);
    let c3 = d.save();
    plant_record(&d.0, &record_root(&d.0), 0, b"torn");
    let unreadable = || OnlyForget(Why::NoReadableRecord);
    let copies = vec![
        case(
            "2",
            &c2,
            [
                Newest(Why::DamagedSlot),
                unreadable(),
                Newest(Why::NoRecord),
            ],
            true,
        ),
        case(
            "3",
            &c3,
            [Nothing(RecordBehind), unreadable(), Newest(Why::NoRecord)],
            false,
        ),
    ];
    forget_stopped_at_every_step(Pair::new(d, 1, copies));
}

/// Both values damaged: no copy past generation 1 passes, in any state.
#[test]
fn forget_stopped_with_two_damaged_values() {
    let d = store_with(1);
    let c3 = d.save();
    for slot in [0, 1] {
        plant_record(&d.0, &record_root(&d.0), slot, b"torn");
    }
    let unreadable = || OnlyForget(Why::NoReadableRecord);
    let copies = vec![case(
        "3",
        &c3,
        [unreadable(), unreadable(), Newest(Why::NoRecord)],
        true,
    )];
    forget_stopped_at_every_step(Pair::new(d, 0, copies));
}

/// One valid value (generation 3 in `A`) and nothing in `B`.
#[test]
fn forget_stopped_with_a_valid_value_alone() {
    let d = store_with(0);
    let c2 = d.save();
    commit_lock(&d);
    let c3 = d.save();
    let a = d.record().slot(0).unwrap().to_vec();
    remove_record(&d);
    plant_record(&d.0, &record_root(&d.0), 0, &a);
    let copies = vec![
        case(
            "2",
            &c2,
            [
                Newest(Why::Mismatch),
                Newest(Why::NoRecord),
                Newest(Why::NoRecord),
            ],
            true,
        ),
        case(
            "3",
            &c3,
            [
                Nothing(Matches),
                Newest(Why::NoRecord),
                Newest(Why::NoRecord),
            ],
            false,
        ),
    ];
    forget_stopped_at_every_step(Pair::new(d, 0, copies));
}

/// One damaged value in `A` and nothing in `B`: the absent `B` goes first, which changes nothing.
#[test]
fn forget_stopped_with_a_damaged_value_alone() {
    let d = store_with(1);
    let c3 = d.save();
    remove_record(&d);
    plant_record(&d.0, &record_root(&d.0), 0, b"torn");
    let unreadable = || OnlyForget(Why::NoReadableRecord);
    let copies = vec![case(
        "3",
        &c3,
        [unreadable(), unreadable(), Newest(Why::NoRecord)],
        true,
    )];
    forget_stopped_at_every_step(Pair::new(d, 1, copies));
}

/// Generation 3 in `A`, and a newer unfinished recovery of an older build in `B`. The active
/// value goes first, so the pending one stays the newest until the end.
#[test]
fn forget_stopped_with_an_unfinished_recovery() {
    let d = store_with(0);
    let c2 = d.save();
    commit_lock(&d);
    let c3 = d.save();
    let store_id = Opened::new(&d.0, SCHEMA).store_id;
    let mut r = Recovery::inspect(opts(&d.0)).unwrap();
    r.record.write_pending_for_tests(store_id);
    drop(r);
    let pending = || OnlyForget(Why::RecoveryUnfinished);
    let copies = vec![
        case(
            "2",
            &c2,
            [pending(), pending(), Newest(Why::NoRecord)],
            true,
        ),
        case(
            "3",
            &c3,
            [pending(), pending(), Newest(Why::NoRecord)],
            true,
        ),
    ];
    forget_stopped_at_every_step(Pair::new(d, 0, copies));
}

/// Generation 1 planted back into `A` next to generation 4 in `B`: a pair that this program never
/// writes. Generation 1 sorts older and goes first. After that, the copy of generation 4 is
/// served although the pair refused it. This is the one case in the table at `forget_order`
/// where a stop lets a copy pass; an older copy is still refused.
#[test]
fn forget_stopped_with_contradicting_values() {
    let d = store_with(0);
    let early = d.record();
    commit(&d);
    let c3 = d.save();
    commit_lock(&d);
    let c4 = d.save();
    plant_record(&d.0, &record_root(&d.0), 0, early.slot(0).unwrap());
    let impossible = || OnlyForget(Why::ImpossibleSlots);
    let copies = vec![
        case(
            "3",
            &c3,
            [impossible(), Newest(Why::Mismatch), Newest(Why::NoRecord)],
            true,
        ),
        case(
            "4",
            &c4,
            [impossible(), Nothing(Matches), Newest(Why::NoRecord)],
            false,
        ),
    ];
    forget_stopped_at_every_step(Pair::new(d, 0, copies));
}
