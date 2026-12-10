//! Allowed actions per connection state (design section 3.10).

use std::time::Instant;

use bridge_admin::proto::{Lifecycle, SaveState, StateLog, UnsavedState};

use super::{Spec, inst, last, secs, uuid};
use crate::actions::{ConnState, Link, UserAction, is_allowed};
use crate::app::AppVm;

#[test]
fn allowed_actions_table() {
    use UserAction as A;
    let allowed = |conn| -> Vec<UserAction> {
        UserAction::ALL
            .into_iter()
            .filter(|a| is_allowed(conn, *a))
            .collect()
    };
    assert_eq!(
        allowed(ConnState::Connected),
        vec![
            A::EmergencyLock,
            A::Unlock,
            A::PairingStart,
            A::PairingApprove,
            A::PairingReject,
            A::PairingCancel,
            A::Revoke,
            A::DevicesView,
            A::AuditLoad,
            A::ShutdownGraceful,
            A::ConfigChange,
        ]
    );
    assert_eq!(allowed(ConnState::Starting), vec![A::EmergencyLock]);
    assert_eq!(
        allowed(ConnState::DisconnectedOrStale),
        vec![A::EmergencyLock, A::AbandonShutdown, A::StartBridge]
    );
    assert_eq!(
        allowed(ConnState::ShuttingDown),
        vec![
            A::EmergencyLock,
            A::Revoke,
            A::DevicesView,
            A::ShutdownRetry,
            A::ForceShutdown,
            A::AbandonShutdown,
        ]
    );
    assert_eq!(
        allowed(ConnState::VersionMismatch),
        vec![A::EmergencyLock, A::ShutdownGraceful]
    );
    assert_eq!(allowed(ConnState::UntrustedServer), vec![A::EmergencyLock]);
    assert_eq!(
        allowed(ConnState::ModeUnknown),
        vec![A::EmergencyLock, A::AbandonShutdown]
    );
    // The owner's stop: no start while the process may still run, only once it was seen to end.
    assert_eq!(
        allowed(ConnState::Stopping),
        vec![A::EmergencyLock, A::AbandonShutdown]
    );
    assert_eq!(
        allowed(ConnState::Stopped),
        vec![A::EmergencyLock, A::StartBridge]
    );
}

#[test]
fn stale_state_turns_off_every_change_but_the_lock() {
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
    assert_eq!(vm.conn_state(t0 + secs(4)), ConnState::Connected);
    let late = t0 + secs(5);
    assert_eq!(vm.conn_state(late), ConnState::DisconnectedOrStale);
    for action in UserAction::ALL {
        // The abandon of a stuck shutdown also needs a current offer from a reply (below).
        let expected = matches!(
            action,
            UserAction::EmergencyLock | UserAction::StartBridge | UserAction::AbandonShutdown
        );
        assert_eq!(vm.allowed(action, late), expected, "{action:?}");
    }
    assert!(!vm.abandon_allowed(late));
    assert!(!vm.open_unlock(late));
    assert!(vm.load_audit(late).is_none());
    assert!(vm.start_pairing(late).is_none());
    assert!(vm.shutdown(late).is_none());
}

#[test]
fn retry_is_hidden_after_saving_stopped() {
    let t0 = Instant::now();
    let log = StateLog::new();
    for (stopped, shown) in [(false, true), (true, false)] {
        let mut vm = AppVm::new();
        vm.on_link(
            Link::Connected {
                instance_id: inst(1),
                conn_no: 1,
            },
            t0,
        );
        let spec = Spec {
            lifecycle: Lifecycle::BlockedUnsaved,
            revocations: vec![(uuid(0xd1), UnsavedState::NotSaved)],
            saving_stopped: stopped,
            ..Spec::default()
        };
        vm.on_state(last(spec.kind(), 1, 1, 1, t0), &log, t0)
            .unwrap();
        assert_eq!(vm.conn_state(t0), ConnState::ShuttingDown);
        assert_eq!(vm.retry_shown(UserAction::ShutdownRetry), shown);
        assert_eq!(vm.shutdown(t0).is_some(), shown);
    }
}
