//! Nothing changes anything by itself: timers, warnings, the 5-minute rule, reconnects, new
//! daemon runs and timeouts only ever give reads (design A21, section 10).

use std::time::Instant;

use bridge_admin::proto::{
    AdminChannel, AdminChannelProblem, DeviceId, Lifecycle, SafeU64, SaveState, ShutdownConcerns,
    StateLog, UnsavedState,
};

use super::{PairingSpec, Spec, inst, last, ms, uuid};
use crate::abandon::AbandonOffer;
use crate::actions::Link;
use crate::app::AppVm;
use crate::convert::{LockNotConfirmed, LockOutcome};
use crate::health::Warning;
use crate::intent::Intent;

fn assert_reads(intents: &[Intent], when: &str) {
    for intent in intents {
        assert!(!intent.is_change(), "{when}: {intent:?}");
    }
}

#[test]
fn timer_never_produces_a_change_intent() {
    let t0 = Instant::now();
    let log = StateLog::new();
    let mut vm = AppVm::new();
    // The daemon reports its admin channel as lost for good, with a restart advised (A32).
    let channel = AdminChannel {
        problem: AdminChannelProblem::Proven,
        restart_advised: true,
        lost_instances: SafeU64::new(1).unwrap(),
    };
    // Everything that could tempt code into acting: saving stopped, unsaved changes, a lock
    // that isn't saved, a failed shutdown task, a lost admin channel, an abandon offered, and a
    // pairing request with the box ticked.
    let spec = Spec {
        lifecycle: Lifecycle::BlockedUnsaved,
        lock: Some(SaveState::NotSaved),
        revocations: vec![(uuid(0xd1), UnsavedState::NotSaved)],
        saving_stopped: true,
        concerns: ShutdownConcerns {
            uncertain: true,
            protection_behind: true,
            shutdown_failed: true,
            ..ShutdownConcerns::default()
        },
        channel,
        ..Spec::default()
    };
    let pairing = Spec {
        pairing: Some(PairingSpec::pending()),
        ..Spec::default()
    };

    let mut all = Vec::new();
    let mut now = t0;
    let mut seq = 0;
    let mut conn = 1;
    vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: conn,
        },
        now,
    );
    // The pairing screen is shown, and every frame draws it.
    vm.set_pairing_screen(true, now);
    // 0 to 10 minutes, in steps of 100 ms.
    for step in 0..6_000u64 {
        now = t0 + ms(step * 100);
        vm.on_pairing_drawn(now);
        // A stuck shutdown offered for "확인 후 종료" by every reply: only the owner's click can
        // use it.
        if step % 5 == 0 {
            let offer = AbandonOffer {
                instance_id: inst(if step < 2_000 { 1 } else { 2 }),
                conn_no: conn,
                read_at: now,
                digits: 412,
            };
            vm.on_abandon_offer(conn, Some(offer), &log, now);
        }
        match step {
            // A pairing request; the owner ticks the box.
            10 => {
                seq += 1;
                vm.on_state(last(pairing.kind(), 1, conn, seq, now), &log, now)
                    .unwrap();
            }
            25 => vm.set_pairing_checked(true),
            // An unlock dialog with the box ticked, then left alone.
            30 => {
                seq += 1;
                let locked = Spec {
                    lock: Some(SaveState::Saved),
                    ..Spec::default()
                };
                vm.on_state(last(locked.kind(), 1, conn, seq, now), &log, now)
                    .unwrap();
                assert!(vm.open_unlock(now));
                vm.set_unlock_checked(true);
            }
            // The bad state, read again and again.
            50..=1_000 if step % 5 == 0 => {
                seq += 1;
                vm.on_state(last(spec.kind(), 1, conn, seq, now), &log, now)
                    .unwrap();
            }
            // A revoke dialog, then the state goes stale (timeouts).
            1_001 => {
                let device = DeviceId::parse(&uuid(0xd1)).unwrap();
                vm.open_revoke(device, None, now);
            }
            // The session closes: reconnects.
            1_200 => vm.on_link(Link::NotConnected, now),
            // A lock without a reply in time, then a reply from another run.
            1_300 => {
                let _ = vm.press_lock(now);
            }
            1_400 => vm.on_lock_result(
                LockOutcome::NotConfirmed(LockNotConfirmed::NoReplyInTime),
                now,
            ),
            // A new daemon run.
            2_000 => {
                conn += 1;
                seq = 0;
                vm.on_link(
                    Link::Connected {
                        instance_id: inst(2),
                        conn_no: conn,
                    },
                    now,
                );
            }
            2_001..=6_000 if step % 5 == 0 => {
                seq += 1;
                vm.on_state(last(spec.kind(), 2, conn, seq, now), &log, now)
                    .unwrap();
            }
            _ => {}
        }
        let intents = vm.tick(now);
        assert_reads(&intents, &format!("step {step}"));
        all.extend(intents);
        // Drawing must never send anything either.
        let _ = vm.status(now);
        let _ = vm.warnings(now);
        let _ = vm.pairing(now);
        let _ = vm.lock_result(now);
    }
    // The scenario did reach what it meant to.
    let warnings = vm.warnings(now);
    assert!(warnings.contains(&Warning::RestartAdvised), "{warnings:?}");
    assert!(warnings.contains(&Warning::ChannelLost { lost_instances: 1 }));
    assert!(vm.abandon_allowed(now) || vm.abandon_offer().is_some());
    assert!(warnings.contains(&Warning::SavingStopped));
    assert!(
        all.iter()
            .any(|i| matches!(i, Intent::Read(crate::ReadIntent::Reconnect)))
    );
    assert!(
        all.iter()
            .any(|i| matches!(i, Intent::Read(crate::ReadIntent::Snapshot)))
    );
}
