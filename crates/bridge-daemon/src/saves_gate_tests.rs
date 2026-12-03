//! The force gate, the one state read and the exit flag (A30 slice 2), on the real `Saves`.
//! Each test is short: no kill matrix, no long race.

use std::sync::atomic::{AtomicU8, AtomicUsize};
use std::sync::{Barrier, mpsc};
use std::time::Duration;

use bridge_admin::proto::{
    ForceExpectation, ForceGate, ForcePermit, ForceRecord, ForceRefusal, InstanceId, LockInput,
    RequestId, ShutdownConcerns, ShutdownForced, UnsavedInput, UnsavedState as WireUnsaved,
};
use serde_json::json;

use super::*;

fn record(id: &str) -> DeviceRecord {
    let now = OffsetDateTime::now_utc();
    DeviceRecord {
        device_id: id.into(),
        name: "phone".into(),
        platform: "android".into(),
        cert_serial_hex: "0a".into(),
        not_after: now + time::Duration::days(1),
        registered_at: now,
        revoked_at: None,
        permissions: Default::default(),
        device_spki_fingerprint: None,
    }
}

fn saves() -> Arc<Saves> {
    let start = StartValues::new(bridge_security::rng::random_bytes).unwrap();
    Saves::new(vec![record("d")], false, start).0
}

/// What keeps the items below unsaved and their saves running. Dropping it would make them
/// `Unknown`, which is a new revision.
#[allow(dead_code)]
struct Keep(Vec<LockSave>, Vec<RevocationSave>);

/// Draining, with a pending lock and three revocations: `r1` pending, `r2` not saved and `r3`
/// pending. Their saves are running operations.
fn draining() -> (Arc<Saves>, Keep) {
    let s = saves();
    s.begin_drain();
    let (_, cut, _, lock) = s.apply_lock();
    cut.cut();
    let mut revocations = Vec::new();
    for id in ["r1", "r2", "r3"] {
        let applied = s.apply_revocation(id, OffsetDateTime::now_utc(), None, None);
        applied.cut.cut();
        revocations.push(applied.save.unwrap());
    }
    let r2 = revocations.remove(1);
    r2.finish(Err(StoreError::NotSaved("test".into())));
    (s, Keep(lock.into_iter().collect(), revocations))
}

fn wire_concerns(v: &ShutdownView) -> ShutdownConcerns {
    ShutdownConcerns {
        uncertain: v.uncertain,
        protection_behind: v.protection_behind,
        missed_rejections: bridge_admin::proto::MissedRejections::new(
            v.missed_rejections.missing,
            v.missed_rejections.uncertain,
        ),
        shutdown_failed: v.shutdown_failed,
    }
}

fn kind_name(kind: OperationKind) -> &'static str {
    match kind {
        OperationKind::Approval => "approval",
        OperationKind::UpdateRecord => "updateRecord",
        OperationKind::Unlock => "unlock",
        OperationKind::LockSave => "lockSave",
        OperationKind::RevocationSave => "revocationSave",
        OperationKind::ShutdownRetry => "shutdownRetry",
        OperationKind::RejectionRecord => "rejectionRecord",
        OperationKind::ConfigSave => "configSave",
    }
}

fn unsaved_name(state: WireUnsaved) -> &'static str {
    match state {
        WireUnsaved::Pending => "pending",
        WireUnsaved::NotSaved => "notSaved",
        WireUnsaved::Unknown => "unknown",
    }
}

/// What the owner was shown, as the admin server would prepare it from `av`: the reply that it
/// would send and the values that it relies on. The revocations are listed in reverse order, so
/// every check below also shows that their order does not matter. `tweak` changes what was
/// shown before the reply is built from it; `tweak_reply` changes only the reply.
fn shown(
    av: &AdminView,
    tweak: impl FnOnce(&mut UnsavedInput<'_>),
    tweak_reply: impl FnOnce(&mut serde_json::Value),
) -> ForceExpectation {
    let v = &av.view;
    let mut revocations: Vec<_> = v
        .unsaved
        .iter()
        .filter_map(|(item, state)| match item {
            SaveItem::Revocation { device_id } => {
                Some((device_id.as_str(), wire::unsaved(*state).unwrap()))
            }
            SaveItem::EmergencyLock => None,
        })
        .collect();
    revocations.reverse();
    let mut input = UnsavedInput {
        revision: v.unsaved_revision,
        lock: LockInput {
            epoch: av.lock.epoch.to_wire(),
            number: av.lock.number.for_display(),
            save: av.lock.save.map(wire::save),
        },
        revocations,
        running: v
            .operations
            .iter()
            .map(|o| (wire::kind(o.kind), o.count))
            .collect(),
        saving_stopped: v.saving_stopped,
        concerns: wire_concerns(v),
        store_closed: v.store_closed,
        oldest_operation: None,
        oldest_read: None,
        exit_blockers: vec![],
        store_closing_for: None,
    };
    // What the reply counts: taken from what was shown, before `tweak`.
    let lock = input.lock.save.and_then(|s| s.as_unsaved());
    let states: Vec<_> = lock
        .into_iter()
        .chain(input.revocations.iter().map(|(_, s)| *s))
        .collect();
    let count = |name: &str| states.iter().filter(|s| unsaved_name(**s) == name).count();
    let running: Vec<_> = v
        .operations
        .iter()
        .map(|o| json!({"kind": kind_name(o.kind), "count": o.count}))
        .collect();
    let concerns = input.concerns;
    let mut reply = json!({
        "unsavedRevision": v.unsaved_revision,
        "uncertain": concerns.uncertain,
        "protectionBehind": concerns.protection_behind,
        "missedRejections": {
            "missing": concerns.missed_rejections.missing(),
            "maybeMissing": concerns.missed_rejections.maybe_missing(),
        },
        "shutdownFailed": concerns.shutdown_failed,
        "abandoned": {
            "locks": usize::from(lock.is_some()),
            "revocations": input.revocations.len(),
            "count": states.len(),
            "pending": count("pending"),
            "notSaved": count("notSaved"),
            "unknown": count("unknown"),
        },
        "runningOperations": running,
    });
    tweak(&mut input);
    tweak_reply(&mut reply);
    let reply: ShutdownForced = serde_json::from_value(reply).unwrap();
    ForceExpectation::for_test(reply, &input)
}

fn as_shown(av: &AdminView) -> ForceExpectation {
    shown(av, |_| {}, |_| {})
}

fn force_record(expected: &ForceExpectation) -> ForceRecord {
    ForceRecord::for_test(
        RequestId::from_uuid(uuid::Uuid::new_v4()),
        InstanceId::from_uuid(uuid::Uuid::new_v4()),
        expected.reply().clone(),
    )
}

/// The result of a check, with the permit dropped: nothing is committed.
fn check(s: &Saves, expected: &ForceExpectation) -> Result<(), ForceRefusal> {
    SavesGate(s).check(expected).map(drop)
}

/// The state that was shown is committed, with its record in the end, and the exit flag set.
/// Three revocations in another order than the daemon's still match.
#[test]
fn gate_commits_exactly_the_shown_state() {
    let (s, _held) = draining();
    let av = s.admin_view();
    assert_eq!(av.view.unsaved.len(), 4, "{:?}", av.view.unsaved);
    let expected = as_shown(&av);
    let record = force_record(&expected);
    assert!(!s.is_forced() && s.force_record().is_none());
    SavesGate(&s).check(&expected).unwrap().commit(record);
    assert!(s.is_forced());
    assert!(s.force_record().is_some());
    assert_eq!(s.view().phase, ShutdownPhase::Forced);
    // Once over, nothing more is committed.
    assert_eq!(
        check(&s, &as_shown(&s.admin_view())),
        Err(ForceRefusal::ShutdownFinished)
    );
}

/// Every value that the confirmation relies on is compared on its own: a confirmation that
/// differs in only one of them, with the same revision, commits nothing. So does a change of a
/// concern in the daemon, which changes no revision.
#[test]
fn gate_refuses_each_changed_value() {
    type Tweak = Box<dyn Fn(&mut UnsavedInput<'_>)>;
    type TweakReply = Box<dyn Fn(&mut serde_json::Value)>;
    let none: fn(&mut UnsavedInput<'_>) = |_| {};
    let no_reply: fn(&mut serde_json::Value) = |_| {};
    let inputs: Vec<(&str, Tweak)> = vec![
        ("lock epoch", Box::new(|i| i.lock.epoch += 1)),
        (
            "lock state",
            Box::new(|i| i.lock.save = Some(bridge_admin::proto::SaveState::NotSaved)),
        ),
        ("revocation id", Box::new(|i| i.revocations[0].0 = "other")),
        (
            "revocation state",
            Box::new(|i| i.revocations[0].1 = WireUnsaved::Unknown),
        ),
        (
            "a revocation less",
            Box::new(|i| {
                i.revocations.pop();
            }),
        ),
        (
            "a revocation more",
            Box::new(|i| i.revocations.push(("r9", WireUnsaved::Pending))),
        ),
        (
            "the same revocation twice",
            Box::new(|i| i.revocations[0] = i.revocations[1]),
        ),
        ("saving stopped", Box::new(|i| i.saving_stopped = true)),
    ];
    let replies: Vec<(&str, TweakReply)> = vec![
        (
            "revision",
            Box::new(|r| r["unsavedRevision"] = json!(r["unsavedRevision"].as_u64().unwrap() - 1)),
        ),
        ("uncertain", Box::new(|r| r["uncertain"] = json!(true))),
        (
            "protection behind",
            Box::new(|r| r["protectionBehind"] = json!(true)),
        ),
        (
            "missing",
            Box::new(|r| r["missedRejections"]["missing"] = json!(1)),
        ),
        (
            "maybe missing",
            Box::new(|r| r["missedRejections"]["maybeMissing"] = json!(1)),
        ),
        (
            "shutdown failed",
            Box::new(|r| r["shutdownFailed"] = json!(true)),
        ),
        (
            "running count",
            Box::new(|r| r["runningOperations"][0]["count"] = json!(9)),
        ),
        (
            "running kind",
            Box::new(|r| r["runningOperations"][0]["kind"] = json!("approval")),
        ),
    ];
    let (s, _held) = draining();
    let av = s.admin_view();
    assert_eq!(check(&s, &as_shown(&av)), Ok(()), "the base case");
    for (what, tweak) in &inputs {
        let refused = check(&s, &shown(&av, tweak, no_reply));
        assert_eq!(refused, Err(ForceRefusal::UnsavedChanged), "{what}");
    }
    for (what, tweak) in &replies {
        let refused = check(&s, &shown(&av, none, tweak));
        assert_eq!(refused, Err(ForceRefusal::UnsavedChanged), "{what}");
    }

    // In the daemon: each concern on its own, which changes no revision.
    type Change = fn(&Arc<Saves>);
    let concerns: [(&str, Change); 5] = [
        ("uncertain", |s| {
            let write = s.begin_write().unwrap();
            write.finish::<()>(&Err(StoreError::Unknown("test".into())));
        }),
        ("protection behind", |s| {
            let write = s.begin_write().unwrap();
            write.finish::<()>(&Err(StoreError::AnchorBehind("test".into())));
        }),
        ("missing", |s| assert!(s.record_rejection().is_none())),
        ("maybe missing", |s| s.count_missed(|m| &mut m.uncertain)),
        ("shutdown failed", |s| s.shutdown_task_failed()),
    ];
    for (what, change) in concerns {
        let (s, _held) = draining();
        let av = s.admin_view();
        let before = as_shown(&av);
        change(&s);
        let now = s.admin_view();
        assert_eq!(
            now.view.unsaved_revision, av.view.unsaved_revision,
            "{what}"
        );
        assert_ne!(wire_concerns(&now.view), wire_concerns(&av.view), "{what}");
        assert_eq!(
            check(&s, &before),
            Err(ForceRefusal::UnsavedChanged),
            "{what}"
        );
        // Shown again, it can be confirmed.
        assert_eq!(check(&s, &as_shown(&now)), Ok(()), "{what}");
    }

    // A new lock is a new revision.
    let (s, _held) = draining();
    let before = as_shown(&s.admin_view());
    let (_, cut, _, _joined) = s.apply_lock();
    cut.cut();
    assert_eq!(check(&s, &before), Err(ForceRefusal::UnsavedChanged));

    // Not shutting down, and nothing unsaved.
    let s = saves();
    let (_, cut, _, _lock) = s.apply_lock();
    cut.cut();
    let before = as_shown(&s.admin_view());
    assert_eq!(check(&s, &before), Err(ForceRefusal::NotShuttingDown));
    let s = saves();
    s.begin_drain();
    let refused = check(&s, &shown(&s.admin_view(), none, no_reply));
    assert_eq!(refused, Err(ForceRefusal::NothingUnsaved));
}

/// Poisons the `Saves` mutex: a thread panics while it holds it.
fn poison(s: &Arc<Saves>) {
    let s = s.clone();
    let died = std::thread::spawn(move || {
        let _g = s.inner.lock().unwrap();
        panic!("injected panic that poisons the Saves mutex");
    })
    .join();
    assert!(died.is_err());
}

/// After a panic under the mutex, nothing new is committed, whatever the state looks like. A
/// record that was committed before can still be read to answer repeats.
#[test]
fn gate_refuses_a_poisoned_mutex() {
    let (s, _held) = draining();
    let expected = as_shown(&s.admin_view());
    poison(&s);
    assert_eq!(check(&s, &expected), Err(ForceRefusal::StateUnclear));
    assert!(!s.is_forced() && s.force_record().is_none());
    assert!(s.admin_view().poisoned);

    let (s, _held) = draining();
    let expected = as_shown(&s.admin_view());
    assert!(!s.admin_view().poisoned);
    let record = force_record(&expected);
    SavesGate(&s).check(&expected).unwrap().commit(record);
    poison(&s);
    assert!(s.force_record().is_some(), "the record is whole");
    assert!(s.is_forced());
}

/// The commit drops the old phase only after it has released the mutex, and after it has set the
/// exit flag. A probe in the old phase looks at both when it is dropped.
#[test]
fn commit_drops_the_old_phase_after_the_guard() {
    const NOT_DROPPED: u8 = 0;
    const UNDER_THE_GUARD: u8 = 1;
    const AFTER_THE_GUARD: u8 = 2;
    let (s, _held) = draining();
    let seen = Arc::new(AtomicU8::new(NOT_DROPPED));
    let forced_then = Arc::new(AtomicBool::new(false));
    let probe = {
        let (weak, seen, forced_then) = (Arc::downgrade(&s), seen.clone(), forced_then.clone());
        move || {
            let s = weak.upgrade().unwrap();
            let free = !matches!(s.inner.try_lock(), Err(std::sync::TryLockError::WouldBlock));
            seen.store(
                if free {
                    AFTER_THE_GUARD
                } else {
                    UNDER_THE_GUARD
                },
                Ordering::SeqCst,
            );
            forced_then.store(s.is_forced(), Ordering::SeqCst);
        }
    };
    match &mut s.inner.lock().unwrap().phase {
        Phase::Draining(held) => held.probe = Some(Box::new(probe)),
        other => panic!("{other:?}"),
    }
    let expected = as_shown(&s.admin_view());
    let record = force_record(&expected);
    SavesGate(&s).check(&expected).unwrap().commit(record);
    assert_eq!(seen.load(Ordering::SeqCst), AFTER_THE_GUARD);
    assert!(forced_then.load(Ordering::SeqCst), "the flag came later");
    assert!(s.force_record().is_some());
}

/// Two confirmations of the same state at once: exactly one commits, the other finds the
/// shutdown over. Short on purpose.
#[test]
fn two_racing_commits_commit_exactly_once() {
    for round in 0..200 {
        let (s, _held) = draining();
        let av = s.admin_view();
        let both = [as_shown(&av), as_shown(&av)];
        let barrier = Barrier::new(2);
        let commits = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for expected in both {
                let (s, barrier, commits) = (&s, &barrier, &commits);
                scope.spawn(move || {
                    let record = force_record(&expected);
                    barrier.wait();
                    match SavesGate(s).check(&expected) {
                        Ok(permit) => {
                            permit.commit(record);
                            commits.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(ForceRefusal::ShutdownFinished) => {}
                        Err(e) => panic!("round {round}: {e:?}"),
                    }
                });
            }
        });
        assert_eq!(commits.load(Ordering::SeqCst), 1, "round {round}");
        assert!(s.is_forced() && s.force_record().is_some(), "round {round}");
    }
}

/// `is_forced` takes no lock: it answers while another thread holds the mutex.
#[test]
fn is_forced_needs_no_lock() {
    let (s, _held) = draining();
    let ask = |s: &Arc<Saves>| {
        let (tx, rx) = mpsc::channel();
        let s = s.clone();
        std::thread::spawn(move || {
            let _ = tx.send(s.is_forced());
        });
        rx.recv_timeout(Duration::from_secs(5))
    };
    {
        let _g = s.inner.lock().unwrap();
        assert_eq!(ask(&s), Ok(false), "it waited for the mutex");
    }
    let expected = as_shown(&s.admin_view());
    SavesGate(&s)
        .check(&expected)
        .unwrap()
        .commit(force_record(&expected));
    let _g = s.inner.lock().unwrap();
    assert_eq!(ask(&s), Ok(true), "it waited for the mutex");
}

/// One state read: `seq` is assigned in the section that reads the state, so a higher `seq`
/// never shows an older revision or lock. Two readers, one writer, briefly.
#[test]
fn admin_view_assigns_seq_with_the_state() {
    let s = saves();
    let samples = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                for _ in 0..200 {
                    let av = s.admin_view();
                    let seq = av.seq.unwrap();
                    // The lock and the unsaved list are from the same moment.
                    let listed = av.view.unsaved.iter().find_map(|(item, state)| {
                        (*item == SaveItem::EmergencyLock).then_some(*state)
                    });
                    let unsaved = av.lock.save.and_then(|s| wire::unsaved(s).map(|_| s));
                    assert_eq!(listed, unsaved, "{av:?}");
                    let state = Some((av.view.unsaved_revision, av.lock.epoch));
                    samples.lock().unwrap().push((seq, state));
                }
            });
        }
        scope.spawn(|| {
            for _ in 0..100 {
                let (_, cut, _, save) = s.apply_lock();
                cut.cut();
                drop(save);
                let next = s.next_seq().unwrap();
                samples.lock().unwrap().push((next, None));
            }
        });
    });
    let mut samples = samples.into_inner().unwrap();
    samples.sort_by_key(|(seq, _)| *seq);
    assert_eq!(samples.len(), 500);
    for pair in samples.windows(2) {
        assert!(pair[0].0 < pair[1].0, "a seq was used twice: {pair:?}");
    }
    let states: Vec<_> = samples.iter().filter_map(|(_, state)| *state).collect();
    assert_eq!(states.len(), 400);
    for pair in states.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        assert!(
            a.0 <= b.0 && a.1 <= b.1,
            "a newer seq shows an older state: {a:?} {b:?}"
        );
    }

    // The devices' revision follows the registry, and only its changes.
    let before = s.admin_view().devices_revision.unwrap();
    let applied = s.apply_revocation("d", OffsetDateTime::now_utc(), None, None);
    applied.cut.cut();
    assert_eq!(s.admin_view().devices_revision, Some(before + 1));
    let again = s.apply_revocation("d", OffsetDateTime::now_utc(), None, None);
    again.cut.cut();
    assert_eq!(s.admin_view().devices_revision, Some(before + 1));
    drop((applied.save, again.save));

    // It never repeats, and stops instead.
    s.inner.lock().unwrap().seq = MAX_WIRE;
    assert_eq!(s.admin_view().seq, Some(MAX_WIRE));
    assert_eq!(s.admin_view().seq, None);
    assert_eq!(s.next_seq(), None);

    // The same for the devices' revision: it reports that it is used up, never a repeat.
    s.inner.lock().unwrap().devices_revision = MAX_WIRE - 1;
    let applied = s.apply_revocation("e", OffsetDateTime::now_utc(), None, Some(record("e")));
    applied.cut.cut();
    assert_eq!(s.admin_view().devices_revision, Some(MAX_WIRE));
    s.inner.lock().unwrap().devices_changed();
    assert_eq!(s.admin_view().devices_revision, None);
    s.inner.lock().unwrap().devices_changed();
    assert_eq!(s.admin_view().devices_revision, None, "it came back");
    drop(applied.save);
}

/// The old way to force, which compares only the revision, exists only for tests. Nothing in
/// the program can reach it.
#[test]
fn the_revision_only_force_is_test_only() {
    let src = |file: &str| {
        let path = format!("{}/src/{file}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(path).unwrap()
    };
    for (file, function) in [
        ("saves.rs", "pub(crate) fn force(&self, revision: u64)"),
        (
            "bridge.rs",
            "pub fn force_shutdown(&self, unsaved_revision: u64)",
        ),
    ] {
        let text = src(file);
        let found: Vec<_> = text.match_indices(function).collect();
        assert_eq!(found.len(), 1, "{file}: {function}");
        let before = text[..found[0].0].trim_end();
        let attribute = before.lines().last().unwrap().trim();
        assert_eq!(
            attribute, "#[cfg(feature = \"test-hooks\")]",
            "{file}: {function} must be test-only"
        );
    }
    let main = src("main.rs");
    assert!(!main.contains("force_shutdown") && !main.contains(".force("));
}

/// The race of `two_racing_commits_commit_exactly_once`, in a fixed order: while A holds the
/// permit from its check, B's check waits for the mutex. Once A commits, B finds the shutdown
/// over.
#[test]
fn a_second_check_waits_for_the_first_commit_and_finds_it_finished() {
    let (s, _held) = draining();
    let av = s.admin_view();
    let (a, b) = (as_shown(&av), as_shown(&av));
    let gate = SavesGate(&s);
    let permit = gate.check(&a).unwrap();
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        let s = &s;
        let second = scope.spawn(move || {
            let result = check(s, &b);
            let _ = tx.send(());
            result
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_millis(300)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "B's check did not wait for A's permit"
        );
        permit.commit(force_record(&a));
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(second.join().unwrap(), Err(ForceRefusal::ShutdownFinished));
    });
    assert!(s.is_forced() && s.force_record().is_some());
}

/// A panic while a permit is held poisons the mutex: nothing was committed, and every later
/// check is `StateUnclear`, whatever the state looks like.
#[test]
fn a_panic_while_a_permit_is_held_leaves_every_later_check_unclear() {
    let (s, _held) = draining();
    let av = s.admin_view();
    let (expected, later) = (as_shown(&av), as_shown(&av));
    let shared: &Saves = &s;
    let died = std::thread::scope(|scope| {
        scope
            .spawn(move || {
                let gate = SavesGate(shared);
                let _permit = gate.check(&expected).unwrap();
                panic!("injected panic while a force permit is held");
            })
            .join()
    });
    assert!(died.is_err());
    assert_eq!(check(&s, &later), Err(ForceRefusal::StateUnclear));
    assert!(!s.is_forced() && s.force_record().is_none());
    assert!(s.view().poisoned);
}

/// Changes in the daemon itself after the owner's view, each compared on its own: the revision
/// is set back to the value that was shown, so only the comparison of that value can refuse.
#[test]
fn the_gate_sees_running_operations_and_saving_stopped_change_after_the_view() {
    // Another running operation.
    let (s, _held) = draining();
    let expected = as_shown(&s.admin_view());
    let shown_revision = s.view().unsaved_revision;
    let running = s.admit(Work::Safety).unwrap();
    s.inner.lock().unwrap().revision = shown_revision;
    assert_eq!(check(&s, &expected), Err(ForceRefusal::UnsavedChanged));
    assert!(!s.is_forced());
    drop(running);

    // Saving stopped.
    let (s, _held) = draining();
    let expected = as_shown(&s.admin_view());
    let shown_revision = s.view().unsaved_revision;
    s.read_ended::<()>(&Err(StoreError::NotSaved(StoreCause::permanent("test"))));
    assert!(s.view().saving_stopped);
    s.inner.lock().unwrap().revision = shown_revision;
    assert_eq!(check(&s, &expected), Err(ForceRefusal::UnsavedChanged));
    assert!(!s.is_forced());
}

/// `ShutdownView::poisoned` follows the mutex, so the final exit code cannot be built from a
/// view that hides a panic under the mutex. While draining, it has no ending yet (A31).
#[test]
fn a_poisoned_mutex_shows_in_the_shutdown_view() {
    let (s, _held) = draining();
    assert!(!s.view().poisoned);
    poison(&s);
    let view = s.view();
    assert!(view.poisoned);
    assert_eq!(crate::ending::ending(&view), crate::ending::Ending::NotOver);
}

// ------------------------------------------------------------------ abandoned shutdown (A30-가)

/// What a client would have been shown of this state for an abandon: the lifecycle that the
/// admin server would send, every exit blocker, the revision and the four concerns.
fn abandon_shown(s: &Saves) -> bridge_admin::proto::AbandonShown {
    use bridge_admin::proto::{AbandonShown, Lifecycle, UnsavedRevision};
    let v = s.view();
    let lifecycle = match v.phase {
        ShutdownPhase::Running => Lifecycle::Running,
        ShutdownPhase::Draining => Lifecycle::Draining,
        ShutdownPhase::BlockedUnsaved => Lifecycle::BlockedUnsaved,
        _ => Lifecycle::Closing,
    };
    let blockers = v.exit_blockers.iter().map(|b| wire::blocker(*b)).collect();
    let revision = json!(v.unsaved_revision);
    let revision: UnsavedRevision = serde_json::from_value(revision).unwrap();
    AbandonShown::for_test(lifecycle, blockers, revision, wire_concerns(&v))
}

/// The abandon gate's check and commit, as the admin server runs them.
fn abandon(
    s: &Saves,
    shown: Option<bridge_admin::proto::AbandonShown>,
) -> Result<(), ForceRefusal> {
    use bridge_admin::proto::{AbandonExpectation, AbandonGate, AbandonPermit, AbandonRecord};
    let id = RequestId::parse("ffffffff-ffff-4fff-8fff-ffffffffffff").unwrap();
    let instance = InstanceId::parse("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee").unwrap();
    let expected = AbandonExpectation::for_test(shown);
    let gate = SavesGate(s);
    let permit = AbandonGate::check(&gate, &expected)?;
    AbandonPermit::commit(permit, AbandonRecord::for_test(id, instance, shown));
    Ok(())
}

/// The same, through the gate's trait, with its permit dropped: nothing is committed.
fn abandon_check(
    s: &Saves,
    shown: Option<bridge_admin::proto::AbandonShown>,
) -> Result<(), ForceRefusal> {
    use bridge_admin::proto::{AbandonExpectation, AbandonGate};
    let expected = AbandonExpectation::for_test(shown);
    AbandonGate::check(&SavesGate(s), &expected).map(drop)
}

/// A close of the store with nothing unsaved, that has lasted the 30 s of A33 (by the test
/// clock), so it counts as stuck.
fn stuck_close() -> Arc<Saves> {
    let s = saves();
    s.begin_drain();
    assert!(matches!(s.next_step(), Step::Close));
    s.advance_clock(bridge_admin::proto::STORE_CLOSE_STUCK_AFTER);
    s
}

/// A33: the store's close counts as stuck only once it has lasted 30 s, by the daemon's
/// monotonic clock, read under the gate's mutex. Before that, exactly what was shown is
/// `notStuck`; the state replies send what is left, and at 30 s it is 0 and the gate commits.
#[test]
fn a_store_close_is_stuck_only_after_30_s() {
    use bridge_admin::proto::{STORE_CLOSE_STUCK_AFTER, store_close_stuck_after};
    let s = saves();
    s.begin_drain();
    assert!(matches!(s.next_step(), Step::Close));
    let shown = abandon_shown(&s);
    assert_eq!(s.view().exit_blockers, [ExitBlocker::StoreClosing]);
    // What a state reply sends: the view has when the close began, on the plain clock.
    let left = |s: &Saves| {
        let since = s.view().store_closing_since.unwrap();
        store_close_stuck_after(Instant::now().saturating_duration_since(since))
    };
    assert_eq!(abandon(&s, Some(shown)), Err(ForceRefusal::NotStuck));
    assert!(left(&s) > STORE_CLOSE_STUCK_AFTER - Duration::from_secs(5));
    // 5 s short, so that a slow test run can't reach it by itself.
    let slack = Duration::from_secs(5);
    s.advance_clock(STORE_CLOSE_STUCK_AFTER - slack);
    assert_eq!(abandon(&s, Some(shown)), Err(ForceRefusal::NotStuck));
    let short = left(&s);
    assert!(short > Duration::ZERO && short <= slack, "{short:?}");
    assert!(!s.is_abandoned());
    s.advance_clock(slack);
    assert_eq!(left(&s), Duration::ZERO);
    // Nothing that was shown changed with the time.
    assert_eq!(abandon_shown(&s), shown);
    assert_eq!(abandon(&s, Some(shown)), Ok(()));
    assert!(s.is_abandoned());
}

/// A33: a confirmation of a shown state is refused once the state is poisoned, even if every
/// value is still the same; the owner must read it again and confirm the unreadable state.
#[test]
fn a_shown_confirmation_is_refused_once_the_state_is_poisoned() {
    let s = stuck_close();
    let shown = abandon_shown(&s);
    assert_eq!(abandon_check(&s, Some(shown)), Ok(()));
    poison(&s);
    assert_eq!(abandon(&s, Some(shown)), Err(ForceRefusal::UnsavedChanged));
    assert!(!s.is_abandoned());
    assert_eq!(abandon(&s, None), Ok(()));
    assert!(s.is_abandoned());
}

/// A33: every part of what was shown is compared on its own. The blockers, each concern and the
/// revision, changed one at a time, are `unsavedChanged`, and nothing is committed. So is a
/// real change after it was shown: the shutdown task fails.
#[test]
fn an_abandon_is_refused_for_each_changed_value() {
    use bridge_admin::proto::{AbandonShown, ExitBlocker as W, ExitBlockerSet};
    let s = stuck_close();
    let shown = abandon_shown(&s);
    let with = |blockers: ExitBlockerSet, revision: u64, concerns: ShutdownConcerns| {
        let revision = serde_json::from_value(json!(revision)).unwrap();
        AbandonShown::for_test(shown.lifecycle(), blockers, revision, concerns)
    };
    let (blockers, revision, concerns) = (
        shown.exit_blockers(),
        shown.unsaved_revision().get(),
        shown.concerns(),
    );
    let more: ExitBlockerSet = [W::StoreClosing, W::WritesRunning].into_iter().collect();
    let fewer = ExitBlockerSet::default();
    let mut changed = vec![
        ("blockers +", with(more, revision, concerns)),
        ("blockers -", with(fewer, revision, concerns)),
        ("revision", with(blockers, revision + 1, concerns)),
    ];
    type Edit = fn(&mut ShutdownConcerns);
    let edits: [(&str, Edit); 4] = [
        ("uncertain", |c| c.uncertain = true),
        ("protection", |c| c.protection_behind = true),
        ("missed", |c| {
            c.missed_rejections = bridge_admin::proto::MissedRejections::new(0, 1)
        }),
        ("failed", |c| c.shutdown_failed = true),
    ];
    for (name, edit) in edits {
        let mut c = concerns;
        edit(&mut c);
        changed.push((name, with(blockers, revision, c)));
    }
    assert_eq!(with(blockers, revision, concerns), shown);
    for (name, other) in changed {
        assert_eq!(
            abandon(&s, Some(other)),
            Err(ForceRefusal::UnsavedChanged),
            "{name}"
        );
        assert!(!s.is_abandoned(), "{name}");
    }
    // The state itself changes after it was shown.
    s.shutdown_task_failed();
    assert_eq!(abandon(&s, Some(shown)), Err(ForceRefusal::UnsavedChanged));
    assert!(!s.is_abandoned());
    // What is shown now is stuck at once, whatever the clock says.
    assert_eq!(abandon(&s, Some(abandon_shown(&s))), Ok(()));
}

/// A33: two abandons of the same state at once. The second check waits for the first permit,
/// then finds the shutdown over: exactly one commit, and one record.
#[test]
fn two_abandons_at_once_commit_once() {
    let s = stuck_close();
    let shown = abandon_shown(&s);
    let expected = bridge_admin::proto::AbandonExpectation::for_test(Some(shown));
    let gate = SavesGate(&s);
    let permit = bridge_admin::proto::AbandonGate::check(&gate, &expected).unwrap();
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        let s = &s;
        let second = scope.spawn(move || {
            let result = abandon(s, Some(shown));
            let _ = tx.send(());
            result
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_millis(300)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "the second check did not wait for the first permit"
        );
        let id = RequestId::parse("cccccccc-cccc-4ccc-8ccc-cccccccccccc").unwrap();
        let instance = InstanceId::parse("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee").unwrap();
        let record = bridge_admin::proto::AbandonRecord::for_test(id, instance, Some(shown));
        bridge_admin::proto::AbandonPermit::commit(permit, record);
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(second.join().unwrap(), Err(ForceRefusal::ShutdownFinished));
    });
    assert!(s.abandon_record().is_some());
    assert!(s.is_abandoned() && !s.is_forced());
}

/// A33: a forced shutdown and an abandon at once, both ways round. Whichever holds the mutex
/// first commits; the other waits for it and finds the shutdown over. Never both flags.
#[test]
fn a_force_and_an_abandon_at_once_commit_once() {
    // The force first, on a state with something unsaved.
    let (s, _held) = draining();
    let expected = as_shown(&s.admin_view());
    let gate = SavesGate(&s);
    let permit = gate.check(&expected).unwrap();
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        let s = &s;
        let racing = scope.spawn(move || {
            let result = abandon(s, None);
            let _ = tx.send(());
            result
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_millis(300)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "the abandon did not wait for the force's permit"
        );
        permit.commit(force_record(&expected));
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(racing.join().unwrap(), Err(ForceRefusal::ShutdownFinished));
    });
    assert!(s.is_forced() && !s.is_abandoned());

    // The abandon first, on a stuck close; the force was confirmed for an earlier state.
    let (earlier, _held) = draining();
    let force = as_shown(&earlier.admin_view());
    let s = stuck_close();
    let shown = abandon_shown(&s);
    let expected = bridge_admin::proto::AbandonExpectation::for_test(Some(shown));
    let gate = SavesGate(&s);
    let permit = bridge_admin::proto::AbandonGate::check(&gate, &expected).unwrap();
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        let s = &s;
        let forced = scope.spawn(move || {
            let result = check(s, &force);
            let _ = tx.send(());
            result
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_millis(300)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "the force did not wait for the abandon's permit"
        );
        let id = RequestId::parse("cccccccc-cccc-4ccc-8ccc-cccccccccccc").unwrap();
        let instance = InstanceId::parse("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee").unwrap();
        let record = bridge_admin::proto::AbandonRecord::for_test(id, instance, Some(shown));
        bridge_admin::proto::AbandonPermit::commit(permit, record);
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(forced.join().unwrap(), Err(ForceRefusal::ShutdownFinished));
    });
    assert!(s.is_abandoned() && !s.is_forced());
}

/// A stuck close with nothing unsaved is abandoned for exactly what was shown: the exit flag is
/// set, the phase is `Abandoned` with its record, and the end is 5. Never forced.
#[test]
fn abandon_commits_a_stuck_close_with_nothing_unsaved() {
    let s = stuck_close();
    let shown = abandon_shown(&s);
    assert_eq!(abandon(&s, Some(shown)), Ok(()));
    assert!(s.is_abandoned() && !s.is_forced());
    assert!(s.abandon_record().is_some() && s.force_record().is_none());
    let view = s.view();
    assert_eq!(view.phase, ShutdownPhase::Abandoned);
    assert_eq!(
        crate::ending::ending(&view).exit_code(),
        Some(crate::ending::UNSAVED)
    );
    // Once over, nothing else commits.
    assert_eq!(
        abandon(&s, Some(shown)),
        Err(ForceRefusal::ShutdownFinished)
    );
}

/// **Never with anything unsaved**, even if every value that was shown is the same as now: a
/// stuck close with a late lock whose save waits. Nothing is committed.
#[test]
fn abandon_is_refused_with_anything_unsaved() {
    let s = saves();
    s.begin_drain();
    assert!(matches!(s.next_step(), Step::Close));
    let (_, cut, _, lock) = s.apply_lock();
    cut.cut();
    let _keep = lock;
    assert!(!s.view().unsaved.is_empty());
    // Exactly what a client would be shown now, unsaved lock included.
    let shown = abandon_shown(&s);
    assert_eq!(abandon(&s, Some(shown)), Err(ForceRefusal::UnsavedChanged));
    // Nor as an unreadable state, poisoned or not.
    assert_eq!(abandon(&s, None), Err(ForceRefusal::UnsavedChanged));
    poison(&s);
    assert_eq!(abandon(&s, None), Err(ForceRefusal::UnsavedChanged));
    assert!(!s.is_abandoned());
    assert!(!matches!(s.view().phase, ShutdownPhase::Abandoned));
}

/// Not while running, also with a poisoned state (the one reason that is not tied to a
/// shutdown); not while the shutdown can still finish. A poisoned state during a shutdown with
/// nothing unsaved can be abandoned, as unreadable (A31).
#[test]
fn abandon_needs_a_shutdown_that_is_stuck() {
    let s = saves();
    let shown = abandon_shown(&s);
    assert_eq!(abandon(&s, Some(shown)), Err(ForceRefusal::NotShuttingDown));
    poison(&s);
    assert_eq!(abandon(&s, None), Err(ForceRefusal::NotShuttingDown));
    assert!(!s.is_abandoned());

    // Draining, waiting for an operation that runs: not stuck.
    let s = saves();
    let running = s.admit(Work::Normal).unwrap();
    s.begin_drain();
    let shown = abandon_shown(&s);
    assert_eq!(s.view().exit_blockers, [ExitBlocker::OperationsRunning]);
    assert_eq!(abandon(&s, Some(shown)), Err(ForceRefusal::NotStuck));
    // An unreadable state is refused while it can be read.
    assert_eq!(abandon(&s, None), Err(ForceRefusal::UnsavedChanged));
    assert!(!s.is_abandoned());
    // The same, poisoned: stuck, and abandoned.
    poison(&s);
    assert_eq!(abandon(&s, None), Ok(()));
    assert!(s.is_abandoned());
    assert_eq!(s.view().phase, ShutdownPhase::Abandoned);
    drop(running);
}

/// A31 after acceptance: a poisoned state never lifts a lock, also for an unlock that was
/// accepted before, and never lets a device in.
#[test]
fn a_poisoned_state_lifts_no_lock_and_registers_no_device() {
    let s = saves();
    let (_, cut, _, lock) = s.apply_lock();
    cut.cut();
    drop(lock);
    let epoch = s.lock_view().epoch;
    let accepted = s.admit_unlock(epoch).unwrap();
    let permit = s.admit(Work::Normal).unwrap();
    poison(&s);
    assert!(!s.lift_lock(epoch));
    assert!(s.lock_view().locked);
    let added = s.add_registered(record("new"), &permit);
    assert_eq!(added, Err(NotRegistered::Poisoned));
    drop((accepted, permit));
}
