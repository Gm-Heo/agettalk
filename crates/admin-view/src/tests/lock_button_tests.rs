//! The emergency lock is enabled in every connection state, with and without a dialog.

use std::time::Instant;

use bridge_admin::proto::{DeviceId, Lifecycle, Mode, SaveState, StateLog};
use bridge_admin::transport::UntrustedReason;

use super::{Spec, inst, last, secs, uuid};
use crate::actions::{
    ButtonState, ConnState, DialogKind, Link, UserAction, is_allowed, lock_button,
};
use crate::app::AppVm;
use crate::intent::Intent;
use crate::status::StateKind;

#[test]
fn lock_enabled_in_every_state_and_dialog() {
    let dialogs = std::iter::once(None).chain(DialogKind::ALL.into_iter().map(Some));
    let dialogs: Vec<_> = dialogs.collect();
    assert_eq!(dialogs.len(), 7);
    for conn in ConnState::ALL {
        for dialog in &dialogs {
            assert_eq!(
                lock_button(conn, *dialog),
                ButtonState::Enabled,
                "{conn:?} with {dialog:?}"
            );
        }
        assert!(is_allowed(conn, UserAction::EmergencyLock), "{conn:?}");
    }
}

/// The same through the app, in each of the seven states that it can reach, with a dialog open
/// where one can be opened, and the lock press always gives the lock.
#[test]
fn app_lock_enabled_in_every_reached_state() {
    let t0 = Instant::now();
    let log = StateLog::new();
    let mut reached = Vec::new();

    let connected = |spec: &Spec| {
        let mut vm = AppVm::new();
        vm.on_link(
            Link::Connected {
                instance_id: inst(1),
                conn_no: 1,
            },
            t0,
        );
        vm.on_state(last(spec.kind(), 1, 1, 1, t0), &log, t0)
            .unwrap();
        vm
    };

    // Connected, locked, with the unlock dialog open.
    let mut vm = connected(&Spec {
        lock: Some(SaveState::Saved),
        ..Spec::default()
    });
    assert!(vm.open_unlock(t0));
    check(
        &mut vm,
        t0,
        ConnState::Connected,
        Some(DialogKind::Unlock),
        &mut reached,
    );

    // Shutting down, with the revoke dialog open.
    let mut vm = connected(&Spec {
        lifecycle: Lifecycle::Draining,
        ..Spec::default()
    });
    let device = DeviceId::parse(&uuid(0xd1)).unwrap();
    assert!(vm.open_revoke(device, None, t0));
    check(
        &mut vm,
        t0,
        ConnState::ShuttingDown,
        Some(DialogKind::Revoke),
        &mut reached,
    );

    // The same dialogs, then the state goes stale: the dialog closes, the lock stays.
    let later = t0 + secs(6);
    vm.tick(later);
    check(
        &mut vm,
        later,
        ConnState::DisconnectedOrStale,
        None,
        &mut reached,
    );

    // Unknown mode.
    let mut snap = Spec::default().snapshot();
    snap.mode = Mode::Unrecognized;
    let mut vm = AppVm::new();
    vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        },
        t0,
    );
    vm.on_state(last(StateKind::Full(Box::new(snap)), 1, 1, 1, t0), &log, t0)
        .unwrap();
    check(&mut vm, t0, ConnState::ModeUnknown, None, &mut reached);

    // Starting, untrusted, version mismatch: no state at all.
    let mut vm = AppVm::new();
    vm.on_link(Link::Starting { since: t0 }, t0);
    check(&mut vm, t0, ConnState::Starting, None, &mut reached);
    vm.on_link(Link::Untrusted(UntrustedReason::WrongOwner), t0);
    check(&mut vm, t0, ConnState::UntrustedServer, None, &mut reached);
    let mismatch = bridge_admin::proto::HelloMismatch {
        supported: bridge_admin::proto::SupportedVersions::new(vec![
            bridge_admin::proto::ProtocolVersion::new(2).unwrap(),
        ])
        .unwrap(),
        daemon_version: bridge_admin::proto::Version::new("0.2.0").unwrap(),
        instance_id: inst(1),
    };
    vm.on_link(Link::VersionMismatch(mismatch), t0);
    check(&mut vm, t0, ConnState::VersionMismatch, None, &mut reached);

    // After the owner's own stop: ending (no exit seen yet, also past the grace), then off.
    let mut vm = connected(&Spec::default());
    assert!(vm.shutdown(t0).is_some());
    vm.on_link(Link::NotConnected, t0);
    check(&mut vm, t0, ConnState::Stopping, None, &mut reached);
    let late = t0 + crate::app::STOP_EXIT_GRACE + secs(1);
    check(&mut vm, late, ConnState::Stopping, None, &mut reached);
    vm.on_bridge_exited(inst(1));
    check(&mut vm, late, ConnState::Stopped, None, &mut reached);

    for conn in ConnState::ALL {
        assert!(reached.contains(&conn), "{conn:?} not reached");
    }
}

fn check(
    vm: &mut AppVm,
    now: Instant,
    conn: ConnState,
    dialog: Option<DialogKind>,
    reached: &mut Vec<ConnState>,
) {
    assert_eq!(vm.conn_state(now), conn);
    assert_eq!(vm.open_dialog(), dialog);
    assert_eq!(vm.lock_button(now), ButtonState::Enabled, "{conn:?}");
    assert!(vm.allowed(UserAction::EmergencyLock, now));
    assert!(matches!(vm.press_lock(now), Intent::EmergencyLock));
    reached.push(conn);
}

/// A lock result says how old it is, and is marked old once a newer state shows no lock or
/// another daemon run. It is never dropped: an unconfirmed lock must stay visible.
#[test]
fn lock_result_shows_its_age_and_goes_old() {
    use crate::app::{LockResultAge, LockResultView};
    use crate::convert::{LockNotConfirmed, LockOutcome};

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
    let locked = Spec {
        lock: Some(SaveState::Saved),
        ..Spec::default()
    };
    vm.on_state(last(locked.kind(), 1, 1, 1, t0), &log, t0)
        .unwrap();
    let not_confirmed = LockOutcome::NotConfirmed(LockNotConfirmed::NoReplyInTime);
    let _ = vm.press_lock(t0);
    vm.on_lock_result(not_confirmed, t0 + secs(1));
    assert_eq!(
        vm.lock_result_age(t0 + secs(4)),
        Some(LockResultAge {
            secs: 3,
            old: false
        })
    );
    // Still locked: not old.
    vm.on_state(
        last(locked.kind(), 1, 1, 2, t0 + secs(2)),
        &log,
        t0 + secs(2),
    )
    .unwrap();
    assert_eq!(vm.lock_result_age(t0 + secs(2)).map(|a| a.old), Some(false));
    // Not locked any more: old, but still shown.
    vm.on_state(
        last(Spec::default().kind(), 1, 1, 3, t0 + secs(3)),
        &log,
        t0 + secs(3),
    )
    .unwrap();
    assert_eq!(vm.lock_result_age(t0 + secs(3)).map(|a| a.old), Some(true));
    assert_eq!(
        vm.lock_result(t0 + secs(3)),
        LockResultView::Outcome(not_confirmed)
    );

    // A new result is new again; another daemon run makes it old even while locked.
    let _ = vm.press_lock(t0 + secs(4));
    vm.on_lock_result(not_confirmed, t0 + secs(4));
    assert_eq!(vm.lock_result_age(t0 + secs(4)).map(|a| a.old), Some(false));
    vm.on_state(
        last(locked.kind(), 2, 2, 1, t0 + secs(5)),
        &log,
        t0 + secs(5),
    )
    .unwrap();
    assert_eq!(vm.lock_result_age(t0 + secs(5)).map(|a| a.old), Some(true));
}
