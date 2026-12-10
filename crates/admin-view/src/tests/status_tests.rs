//! `status_vm`, freshness, ordering and dialog invalidation.

use std::time::Instant;

use bridge_admin::proto::{
    DeviceId, ExitBlocker, Label, Lifecycle, NoDetails, OkResult, SaveState, ShutdownMeaning,
    StateLog, UnclearLock, UnsavedState,
};

use super::{Spec, inst, last, ms, secs, uuid, via_json};
use crate::actions::{ConnState, Link};
use crate::app::{AppVm, Dropped, Notice};
use crate::dialog::DialogClosed;
use crate::freshness::{DELAYED_AFTER, Freshness, UNCONFIRMED_AFTER, freshness};
use crate::status::{
    BlockerLine, LockLine, LockSaveLine, ModeLine, StateKind, UnsavedLine, status_vm,
};

#[test]
fn freshness_thresholds() {
    let t0 = Instant::now();
    assert_eq!(freshness(None, t0), Freshness::NeverRead);
    assert_eq!(freshness(Some(t0), t0), Freshness::Fresh);
    assert_eq!(
        freshness(Some(t0), t0 + DELAYED_AFTER - ms(1)),
        Freshness::Fresh
    );
    assert_eq!(freshness(Some(t0), t0 + DELAYED_AFTER), Freshness::Delayed);
    assert_eq!(
        freshness(Some(t0), t0 + UNCONFIRMED_AFTER - ms(1)),
        Freshness::Delayed
    );
    assert_eq!(
        freshness(Some(t0), t0 + UNCONFIRMED_AFTER),
        Freshness::Unconfirmed
    );
    // A time before the read counts as 0.
    assert_eq!(freshness(Some(t0 + secs(1)), t0), Freshness::Fresh);
}

#[test]
fn missing_state_is_unknown_never_safe() {
    let vm = status_vm(None, Instant::now());
    assert_eq!(vm.freshness, Freshness::NeverRead);
    assert_eq!(vm.lock, LockLine::Unknown);
    assert_eq!(vm.shutdown, None);
    assert_eq!(vm.unsaved, UnsavedLine::Unknown);
    assert_eq!(vm.blockers, None);
    assert_eq!(vm.saving, None);
    assert_eq!(vm.mode, ModeLine::Unknown);
    assert_eq!(vm.devices, None);
    let warnings = crate::health::warnings(None, vm.freshness, None);
    assert_eq!(warnings, vec![crate::health::Warning::StateUnreadable]);
}

#[test]
fn locked_states_and_staleness() {
    let t0 = Instant::now();
    let spec = Spec {
        lock: Some(SaveState::Pending),
        ..Spec::default()
    };
    let l = last(spec.kind(), 1, 1, 1, t0);
    let vm = status_vm(Some(&l), t0);
    assert_eq!(
        vm.lock,
        LockLine::Locked {
            number: Some(4),
            save: LockSaveLine::Known(SaveState::Pending),
            retry_ok: true,
            current: true
        }
    );
    let stale = status_vm(Some(&l), t0 + secs(5));
    assert!(matches!(
        stale.lock,
        LockLine::Locked { current: false, .. }
    ));
    // Unlocked, then stale: only "the last state", never a claim about now.
    let l = last(Spec::default().kind(), 1, 1, 1, t0);
    assert_eq!(
        status_vm(Some(&l), t0 + secs(5)).lock,
        LockLine::NotLocked {
            unclear: None,
            current: false
        }
    );
}

#[test]
fn minimal_snapshot_keeps_the_lock_and_knows_nothing_else() {
    let t0 = Instant::now();
    let spec = Spec {
        lock: Some(SaveState::Saved),
        ..Spec::default()
    };
    let minimal = StateKind::Minimal(spec.snapshot().minimal());
    let l = last(minimal, 1, 1, 1, t0);
    let vm = status_vm(Some(&l), t0);
    assert!(matches!(vm.lock, LockLine::Locked { .. }));
    assert_eq!(vm.mode, ModeLine::Unknown);
    assert_eq!(vm.devices, None);
    assert_eq!(vm.server.name, None);
    let mut app = AppVm::new();
    app.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        },
        t0,
    );
    app.on_state(l, &StateLog::new(), t0).unwrap();
    assert_eq!(app.conn_state(t0), ConnState::ModeUnknown);
}

#[test]
fn no_details_with_zero_is_unknown() {
    let t0 = Instant::now();
    let ok = no_details_snapshot();
    let OkResult::Snapshot(s) = ok else { panic!() };
    let l = last(StateKind::Full(Box::new(s)), 1, 1, 1, t0);
    let vm = status_vm(Some(&l), t0);
    assert_eq!(
        vm.unsaved,
        UnsavedLine::NoDetails {
            why: NoDetails::Unknown,
            reported: 0
        }
    );
    assert_eq!(vm.running, None);
    let text = crate::text::unsaved_line(&vm.unsaved);
    assert!(text.contains("알 수 없음") && !text.contains('0'), "{text}");
    // A saved lock can't be confirmed without details.
    assert!(matches!(
        vm.lock,
        LockLine::Locked {
            save: LockSaveLine::Unclear(UnclearLock::NoDetails),
            ..
        }
    ));
}

/// A saved lock, and `details` replaced by `null`.
fn no_details_snapshot() -> OkResult {
    let spec = Spec {
        lock: Some(SaveState::Saved),
        ..Spec::default()
    };
    let response = bridge_admin::proto::Response {
        id: Some(bridge_admin::proto::RequestId::parse(&uuid(0xabc)).unwrap()),
        instance_id: inst(1),
        seq: bridge_admin::proto::SafeU64::new(9).unwrap(),
        result: bridge_admin::proto::CommandResult::Ok(spec.ok()),
    };
    let json = serde_json::to_string(&response).unwrap();
    let start = json.find("\"details\":").unwrap() + "\"details\":".len();
    let end = json[start..].find(",\"observed\"").unwrap() + start;
    let json = format!("{}null{}", &json[..start], &json[end..]);
    match bridge_admin::proto::decode_response(json.as_bytes())
        .unwrap()
        .result
    {
        bridge_admin::proto::CommandResult::Ok(ok) => ok,
        other => panic!("{other:?}"),
    }
}

#[test]
fn unknown_blockers_modes_and_lifecycles_are_kept() {
    let t0 = Instant::now();
    let spec = Spec {
        lifecycle: Lifecycle::Closing,
        revocations: vec![(uuid(0xd1), UnsavedState::Pending)],
        exit_blockers: vec![ExitBlocker::Unsaved, ExitBlocker::StoreClosing],
        ..Spec::default()
    };
    let ok = via_json(spec.ok(), "\"storeClosing\"", "\"lateChange\"");
    let OkResult::Snapshot(s) = ok else { panic!() };
    let l = last(StateKind::Full(Box::new(s)), 1, 1, 1, t0);
    let vm = status_vm(Some(&l), t0);
    // In the server's order; the unknown one is kept, not dropped.
    let blockers = vm.blockers.clone().unwrap();
    assert_eq!(blockers.len(), 2, "{blockers:?}");
    assert!(blockers.contains(&BlockerLine::Known(ExitBlocker::Unsaved)));
    assert!(blockers.contains(&BlockerLine::Other));
    let text = crate::text::blockers(vm.blockers.as_deref());
    assert!(
        text.contains("저장 안 된 변경") && text.contains("다른 이유"),
        "{text}"
    );
    // An empty list is not "can exit".
    let empty = crate::text::blockers(Some(&[]));
    assert!(!empty.contains("종료할 수 있음"), "{empty}");

    // An unknown lifecycle: unclear, and only the lock.
    let mut snap = Spec::default().snapshot();
    snap.lifecycle = Label::from_stored("storeStuck");
    let l = last(StateKind::Full(Box::new(snap)), 1, 1, 1, t0);
    assert_eq!(
        status_vm(Some(&l), t0).shutdown,
        Some(ShutdownMeaning::Unclear)
    );
    let mut app = AppVm::new();
    app.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        },
        t0,
    );
    app.on_state(l, &StateLog::new(), t0).unwrap();
    assert_eq!(app.conn_state(t0), ConnState::ModeUnknown);
}

#[test]
fn ordering_drops_old_replies_and_a_new_run_clears() {
    let t0 = Instant::now();
    let log = StateLog::new();
    let mut vm = AppVm::new();
    vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 2,
        },
        t0,
    );
    let locked = Spec {
        lock: Some(SaveState::Saved),
        ..Spec::default()
    };
    // An older connection.
    assert_eq!(
        vm.on_state(last(locked.kind(), 1, 1, 5, t0), &log, t0),
        Err(Dropped::OldConnection)
    );
    vm.on_state(last(locked.kind(), 1, 2, 5, t0), &log, t0)
        .unwrap();
    // seq not newer.
    let unlocked = Spec::default();
    assert_eq!(
        vm.on_state(last(unlocked.kind(), 1, 2, 5, t0), &log, t0),
        Err(Dropped::OldSeq)
    );
    assert!(matches!(vm.status(t0).lock, LockLine::Locked { .. }));
    // Another run on the same connection can't be.
    assert_eq!(
        vm.on_state(last(unlocked.kind(), 2, 2, 9, t0), &log, t0),
        Err(Dropped::OtherInstance)
    );
    // An unlock dialog, then a new run on a new connection: banner, dialog gone.
    assert!(vm.open_unlock(t0));
    vm.set_unlock_checked(true);
    vm.on_link(
        Link::Connected {
            instance_id: inst(2),
            conn_no: 3,
        },
        t0,
    );
    vm.on_state(last(locked.kind(), 2, 3, 1, t0), &log, t0)
        .unwrap();
    assert_eq!(vm.notice(), Some(Notice::Restarted));
    assert!(vm.dialog().is_none());
    assert!(vm.confirm_unlock(t0).is_none());
}

#[test]
fn unlock_dialog_binds_the_epoch_it_was_opened_with() {
    let t0 = Instant::now();
    let log = StateLog::new();
    let mut vm = AppVm::new();
    vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        },
        t0,
    );
    let locked = |epoch| Spec {
        lock: Some(SaveState::Saved),
        epoch,
        ..Spec::default()
    };
    vm.on_state(last(locked(3).kind(), 1, 1, 1, t0), &log, t0)
        .unwrap();
    assert!(vm.open_unlock(t0));
    // Without the checkbox, nothing.
    assert!(vm.confirm_unlock(t0).is_none());
    // The same lock again: still open.
    vm.on_state(last(locked(3).kind(), 1, 1, 2, t0), &log, t0)
        .unwrap();
    assert!(vm.dialog().is_some());
    // A newer lock: closed.
    vm.on_state(last(locked(4).kind(), 1, 1, 3, t0), &log, t0)
        .unwrap();
    assert!(vm.dialog().is_none());
    assert_eq!(
        vm.notice(),
        Some(Notice::DialogClosed(DialogClosed::StateChanged))
    );

    // Opened again, ticked: sends the epoch of the state it was opened with.
    assert!(vm.open_unlock(t0));
    vm.set_unlock_checked(true);
    let Some(crate::Intent::Change(crate::ChangeIntent::Unlock {
        expected_epoch,
        instance_id,
    })) = vm.confirm_unlock(t0)
    else {
        panic!("no unlock");
    };
    assert_eq!(expected_epoch.to_daemon(), 4);
    assert_eq!(instance_id, inst(1));

    // Stale: the dialog closes and nothing can be confirmed.
    assert!(vm.open_unlock(t0));
    vm.set_unlock_checked(true);
    let late = t0 + secs(5);
    vm.tick(late);
    assert!(vm.dialog().is_none());
    assert_eq!(vm.notice(), Some(Notice::DialogClosed(DialogClosed::Stale)));
    assert!(vm.confirm_unlock(late).is_none());

    // Revoke: bound to the device ID, closed by staleness too.
    let mut vm = AppVm::new();
    vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        },
        t0,
    );
    vm.on_state(last(Spec::default().kind(), 1, 1, 1, t0), &log, t0)
        .unwrap();
    let device = DeviceId::parse(&uuid(0xd1)).unwrap();
    assert!(vm.open_revoke(device, Some("sha256:x".to_owned()), t0));
    let Some(crate::Intent::Change(crate::ChangeIntent::Revoke { device_id, .. })) =
        vm.confirm_revoke(t0)
    else {
        panic!("no revoke");
    };
    assert_eq!(device_id, device);
}

fn connected_vm(instance: u64, conn_no: u64, at: Instant) -> AppVm {
    let mut vm = AppVm::new();
    vm.on_link(
        Link::Connected {
            instance_id: inst(instance),
            conn_no,
        },
        at,
    );
    vm.on_state(
        last(Spec::default().kind(), instance, conn_no, 1, at),
        &StateLog::new(),
        at,
    )
    .unwrap();
    vm
}

/// The owner's "Bridge 종료(정상)", then the session closes: "Bridge 종료 중", not "stale" and
/// not yet "off". Its unreadable state is no warning during the grace; after it, the specific
/// warning that the end wasn't seen. No start while it may still run; the abandon stays.
#[test]
fn owner_shutdown_then_closed_session_is_stopping_until_the_exit_is_seen() {
    use crate::actions::UserAction as A;
    use crate::app::STOP_EXIT_GRACE;
    use crate::health::Warning;
    let t0 = Instant::now();
    let mut vm = connected_vm(1, 1, t0);
    assert_eq!(vm.conn_state(t0), ConnState::Connected);
    assert!(vm.shutdown(t0).is_some());
    let closed = t0 + secs(1);
    vm.on_link(Link::NotConnected, closed);
    let soon = closed + secs(2);
    assert_eq!(vm.conn_state(soon), ConnState::Stopping);
    let w = vm.warnings(soon);
    assert!(!w.contains(&Warning::StateUnreadable), "{w:?}");
    assert!(!w.contains(&Warning::StopNotFinished), "{w:?}");
    assert!(vm.allowed(A::EmergencyLock, soon));
    assert!(vm.allowed(A::AbandonShutdown, soon));
    assert!(!vm.allowed(A::StartBridge, soon));
    assert!(!vm.allowed(A::ShutdownGraceful, soon));

    // No evidence within the grace: a specific warning, still no start.
    let late = closed + STOP_EXIT_GRACE;
    assert_eq!(vm.conn_state(late), ConnState::Stopping);
    let w = vm.warnings(late);
    assert!(w.contains(&Warning::StopNotFinished), "{w:?}");
    assert!(!w.contains(&Warning::StateUnreadable), "{w:?}");
    assert!(
        !vm.warnings(late - ms(1))
            .contains(&Warning::StopNotFinished)
    );
    assert!(!vm.allowed(A::StartBridge, late));

    // A connect that fails otherwise (busy, refused) is no evidence.
    vm.on_connect_failed(false);
    vm.on_connect_failed(true);
    vm.on_connect_failed(false);
    vm.on_connect_failed(true);
    assert_eq!(vm.conn_state(late), ConnState::Stopping);
    // No admin endpoint twice in a row: the process is gone. Off as asked.
    vm.on_connect_failed(true);
    let off = late + secs(1);
    assert_eq!(vm.conn_state(off), ConnState::Stopped);
    let w = vm.warnings(off);
    assert!(!w.contains(&Warning::StateUnreadable), "{w:?}");
    assert!(!w.contains(&Warning::StopNotFinished), "{w:?}");
    assert!(vm.allowed(A::StartBridge, off));
    assert!(vm.allowed(A::EmergencyLock, off));
    assert!(!vm.allowed(A::AbandonShutdown, off));
    assert!(!vm.allowed(A::ShutdownGraceful, off));
}

/// The child that this GUI started, and that was the stopped run, exited: off at once, also
/// when its exit is seen before the session's close. Another run's exit says nothing.
#[test]
fn the_exit_of_the_stopped_child_is_the_evidence() {
    let t0 = Instant::now();
    let mut vm = connected_vm(1, 1, t0);
    assert!(vm.shutdown(t0).is_some());
    vm.on_link(Link::NotConnected, t0 + secs(1));
    vm.on_bridge_exited(inst(2));
    assert_eq!(vm.conn_state(t0 + secs(2)), ConnState::Stopping);
    vm.on_bridge_exited(inst(1));
    assert_eq!(vm.conn_state(t0 + secs(2)), ConnState::Stopped);

    // Exit first, then the close.
    let mut vm = connected_vm(1, 1, t0);
    assert!(vm.shutdown(t0).is_some());
    vm.on_bridge_exited(inst(1));
    assert_eq!(vm.conn_state(t0), ConnState::Connected);
    vm.on_link(Link::NotConnected, t0 + secs(1));
    assert_eq!(vm.conn_state(t0 + secs(1)), ConnState::Stopped);

    // Without the owner's stop, neither an exit nor an absent endpoint makes it "off".
    let mut vm = connected_vm(1, 1, t0);
    vm.on_link(Link::NotConnected, t0 + secs(1));
    vm.on_bridge_exited(inst(1));
    for _ in 0..3 {
        vm.on_connect_failed(true);
    }
    assert_eq!(vm.conn_state(t0 + secs(1)), ConnState::DisconnectedOrStale);
}

/// Reconnecting to the same run while it shuts down: it answers, so it is shown as shutting
/// down; when that session closes too, "종료 중" again with a new grace, and the earlier
/// absent endpoints don't count.
#[test]
fn a_new_session_of_the_stopped_run_starts_stopping_over() {
    use crate::app::STOP_EXIT_GRACE;
    use crate::health::Warning;
    let t0 = Instant::now();
    let mut vm = connected_vm(1, 1, t0);
    assert!(vm.shutdown(t0).is_some());
    vm.on_link(Link::NotConnected, t0 + secs(1));
    vm.on_connect_failed(true);
    let t2 = t0 + secs(20);
    vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 2,
        },
        t2,
    );
    assert_ne!(vm.conn_state(t2), ConnState::Stopping);
    vm.on_link(Link::NotConnected, t2 + secs(1));
    vm.on_connect_failed(true);
    assert_eq!(vm.conn_state(t2 + secs(2)), ConnState::Stopping);
    assert!(
        !vm.warnings(t2 + secs(2))
            .contains(&Warning::StopNotFinished)
    );
    assert!(
        vm.warnings(t2 + secs(1) + STOP_EXIT_GRACE)
            .contains(&Warning::StopNotFinished)
    );
}

/// Without the owner's stop, a closed session stays "disconnected or stale", with its warning.
#[test]
fn closed_session_without_owner_stop_is_not_stopped() {
    use crate::health::Warning;
    let t0 = Instant::now();
    let mut vm = connected_vm(1, 1, t0);
    vm.on_link(Link::NotConnected, t0 + secs(1));
    let later = t0 + secs(30);
    assert_eq!(vm.conn_state(later), ConnState::DisconnectedOrStale);
    assert!(vm.warnings(later).contains(&Warning::StateUnreadable));
    // A stop that was refused (nothing ran) isn't the stop either.
    let mut vm = connected_vm(1, 1, t0);
    assert!(vm.shutdown(t0).is_some());
    vm.on_shutdown_not_run();
    vm.on_link(Link::NotConnected, t0 + secs(1));
    assert_eq!(vm.conn_state(later), ConnState::DisconnectedOrStale);
}

/// A new connection ends the stopped state; a new run forgets the stop for good.
#[test]
fn stopped_is_cleared_on_reconnect() {
    let t0 = Instant::now();
    let mut vm = connected_vm(1, 1, t0);
    assert!(vm.shutdown(t0).is_some());
    vm.on_link(Link::NotConnected, t0 + secs(1));
    vm.on_bridge_exited(inst(1));
    assert_eq!(vm.conn_state(t0 + secs(2)), ConnState::Stopped);
    let t3 = t0 + secs(3);
    vm.on_link(
        Link::Connected {
            instance_id: inst(2),
            conn_no: 2,
        },
        t3,
    );
    vm.on_state(
        last(Spec::default().kind(), 2, 2, 1, t3),
        &StateLog::new(),
        t3,
    )
    .unwrap();
    assert_eq!(vm.conn_state(t3), ConnState::Connected);
    // The new run closing by itself is not the owner's stop.
    vm.on_link(Link::NotConnected, t3 + secs(1));
    assert_eq!(vm.conn_state(t3 + secs(30)), ConnState::DisconnectedOrStale);
}
