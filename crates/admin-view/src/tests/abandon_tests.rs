//! "확인 후 종료" (A30-가): the recorder, the `ABANDON <4>` phrase, and when the view-model
//! offers it. A real `AbandonWarning` only comes from a session's reply, so the dialog itself
//! is driven through `confirm_allowed` and the offer, like the forced shutdown's.

use std::time::Instant;

use bridge_admin::proto::{
    AbandonRisk, AbandonWarningScreen, AbandonWhy, ErrorCode, ExitBlocker, Lifecycle,
    SavingStopped, ShutdownConcerns, ShutdownMeaning, StateLog, UnsavedState,
};

use super::{Spec, inst, last, ms, secs, uuid};
use crate::abandon::{
    AbandonOffer, AbandonScreenRecorder, abandon_digits, abandon_phrase, confirm_allowed,
};
use crate::actions::{ButtonState, ConnState, DialogKind, Link, lock_button};
use crate::app::AppVm;
use crate::text;

fn stuck() -> Spec {
    Spec {
        lifecycle: Lifecycle::Closing,
        exit_blockers: vec![ExitBlocker::StoreClosing],
        // A33: closing for 30 s, so it counts as stuck.
        closing_for: Some(secs(30)),
        ..Spec::default()
    }
}

fn complete(at: Instant) -> AbandonScreenRecorder {
    let mut r = AbandonScreenRecorder::new();
    AbandonRisk::ALL.iter().for_each(|k| r.risk(*k).unwrap());
    r.why(AbandonWhy::StateUnreadable).unwrap();
    r.observed(None, at).unwrap();
    r
}

fn connected(at: Instant, conn_no: u64) -> AppVm {
    let mut vm = AppVm::new();
    vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no,
        },
        at,
    );
    vm
}

fn offer(conn_no: u64, at: Instant) -> AbandonOffer {
    AbandonOffer {
        instance_id: inst(1),
        conn_no,
        read_at: at,
        digits: 412,
    }
}

#[test]
fn recorder_needs_every_part() {
    let t0 = Instant::now();
    let mut r = AbandonScreenRecorder::new();
    assert!(!r.is_complete());
    AbandonRisk::ALL.iter().for_each(|k| r.risk(*k).unwrap());
    assert!(!r.is_complete());
    r.why(AbandonWhy::StateUnreadable).unwrap();
    assert!(!r.is_complete());
    r.observed(None, t0).unwrap();
    assert!(r.is_complete());
    let mut partial = r.clone();
    partial.risks.pop();
    assert!(!partial.is_complete());
    for risk in AbandonRisk::ALL {
        assert!(text::abandon_risk(risk).starts_with('▲'));
    }
    // The unreadable form says that nobody knows what is unsaved.
    let lines = text::abandon_why(&AbandonWhy::StateUnreadable);
    assert!(lines[0].contains("상태를 읽을 수 없습니다"), "{lines:?}");
    assert!(lines[0].contains("저장되지 않았는지 모릅니다"), "{lines:?}");
    // The shown form: why it is stuck, every blocker and the four concerns.
    let blockers: bridge_admin::proto::ExitBlockerSet =
        [ExitBlocker::StoreClosing, ExitBlocker::WritesRunning]
            .into_iter()
            .collect();
    let lines = text::abandon_why(&AbandonWhy::Shown {
        lifecycle: Lifecycle::Closing,
        exit_blockers: blockers,
        saving: SavingStopped::NotReported,
        concerns: ShutdownConcerns::default(),
    });
    let all = lines.join("\n");
    assert!(all.contains("저장소가 닫히기를"), "{all}");
    assert!(all.contains("저장소를 닫는 중") && all.contains("결과를 모르는 쓰기"));
    assert!(all.contains("종료 작업 오류: 보고되지 않음"), "{all}");
}

#[test]
fn a_wrong_phrase_is_refused() {
    let t0 = Instant::now();
    let screen = complete(t0);
    let phrase = abandon_phrase(abandon_digits(None, 20_412));
    assert_eq!(phrase, "ABANDON 0412");
    assert_eq!(abandon_phrase(7), "ABANDON 0007");
    let revision = stuck().snapshot().unsaved.revision();
    assert_eq!(abandon_digits(Some(revision), 99), 412);
    for typed in [
        "",
        "ABANDON 0413",
        "abandon 0412",
        "ABANDON 0412 ",
        " ABANDON 0412",
        "ABANDON 412",
        "FORCE 0412",
    ] {
        assert!(
            !confirm_allowed(true, &screen, &phrase, typed),
            "allowed {typed:?}"
        );
    }
    assert!(confirm_allowed(true, &screen, &phrase, &phrase));
    // Closed, or not every part shown: never.
    assert!(!confirm_allowed(false, &screen, &phrase, &phrase));
    assert!(!confirm_allowed(
        true,
        &AbandonScreenRecorder::new(),
        &phrase,
        &phrase
    ));
    // Without a dialog, the view-model confirms nothing.
    let mut vm = connected(t0, 1);
    vm.on_abandon_offer(1, Some(offer(1, t0)), &StateLog::new(), t0);
    assert!(vm.confirm_abandon(&StateLog::new(), t0).is_none());
}

/// A33: a store close that has not lasted 30 s yet. The state says how long is left, counted
/// down from when it arrived, and the button stays off, even with an offer from that read.
/// A newer state at 30 s has nothing left to wait for, and its offer shows the button.
#[test]
fn abandon_waits_until_the_store_close_has_lasted_30_s() {
    let t0 = Instant::now();
    let log = StateLog::new();
    let mut vm = connected(t0, 1);
    let young = Spec {
        closing_for: Some(secs(10)),
        ..stuck()
    };
    vm.on_state(last(young.kind(), 1, 1, 1, t0), &log, t0)
        .unwrap();
    assert_eq!(vm.abandon_wait(t0), Some(secs(20)));
    assert_eq!(vm.abandon_wait(t0 + secs(5)), Some(secs(15)));
    let line = text::abandon_wait(secs(15) - ms(1));
    assert!(line.contains("약 15초") && line.contains("30초"), "{line}");
    vm.on_abandon_offer(1, Some(offer(1, t0)), &log, t0);
    assert!(!vm.abandon_allowed(t0 + secs(1)));
    assert_eq!(vm.abandon_wait(t0 + secs(20)), None);
    // Without the time (an older daemon, or not known), nothing to wait for is shown.
    let unknown = Spec {
        closing_for: None,
        ..stuck()
    };
    let mut other = connected(t0, 1);
    other
        .on_state(last(unknown.kind(), 1, 1, 1, t0), &log, t0)
        .unwrap();
    assert_eq!(other.abandon_wait(t0), None);
    let later = t0 + secs(21);
    vm.on_state(last(stuck().kind(), 1, 1, 2, later), &log, later)
        .unwrap();
    vm.on_abandon_offer(1, Some(offer(1, later)), &log, later);
    assert_eq!(vm.abandon_wait(later), None);
    assert!(vm.abandon_allowed(later));
}

/// The button comes only from a reply's offer (bridge-admin's `abandon_warning`): never from a
/// state alone, not for another session, and not once the offer is 5 s old.
#[test]
fn abandon_is_offered_only_with_a_current_offer() {
    let t0 = Instant::now();
    let log = StateLog::new();
    let mut vm = connected(t0, 1);
    // A stuck shutdown with nothing unsaved, but no offer: not shown.
    vm.on_state(last(stuck().kind(), 1, 1, 1, t0), &log, t0)
        .unwrap();
    assert_eq!(vm.conn_state(t0), ConnState::ShuttingDown);
    assert!(!vm.abandon_allowed(t0));
    // Something unsaved: the reply has no offer, so nothing is offered.
    let unsaved = Spec {
        lifecycle: Lifecycle::BlockedUnsaved,
        revocations: vec![(uuid(0xd1), UnsavedState::NotSaved)],
        ..stuck()
    };
    vm.on_state(last(unsaved.kind(), 1, 1, 2, t0), &log, t0)
        .unwrap();
    vm.on_abandon_offer(1, None, &log, t0);
    assert!(!vm.abandon_allowed(t0));
    // An offer: shown, and still after the state went stale (an unreadable state).
    vm.on_abandon_offer(1, Some(offer(1, t0 + secs(4))), &log, t0);
    assert!(vm.abandon_allowed(t0 + secs(4)));
    assert_eq!(vm.conn_state(t0 + secs(6)), ConnState::DisconnectedOrStale);
    assert!(vm.abandon_allowed(t0 + secs(6)));
    // 5 s after the offer, without a new one: gone.
    assert!(!vm.abandon_allowed(t0 + secs(9)));
    // A reply without an offer takes it away at once.
    vm.on_abandon_offer(1, None, &log, t0 + secs(5));
    assert!(!vm.abandon_allowed(t0 + secs(5)));
    // Another session's offer counts for nothing; an older connection's is ignored.
    vm.on_abandon_offer(1, Some(offer(2, t0 + secs(5))), &log, t0 + secs(5));
    assert!(!vm.abandon_allowed(t0 + secs(5)));
    let mut vm = connected(t0, 3);
    vm.on_state(last(stuck().kind(), 1, 3, 1, t0), &log, t0)
        .unwrap();
    vm.on_abandon_offer(2, Some(offer(2, t0)), &log, t0);
    assert_eq!(vm.abandon_offer(), None);
    // While running, never.
    let mut vm = connected(t0, 1);
    vm.on_state(last(Spec::default().kind(), 1, 1, 1, t0), &log, t0)
        .unwrap();
    vm.on_abandon_offer(1, Some(offer(1, t0)), &log, t0);
    assert_eq!(vm.conn_state(t0 + ms(100)), ConnState::Connected);
    assert!(!vm.abandon_allowed(t0 + ms(100)));
}

#[test]
fn lock_stays_enabled_with_the_abandon_dialog_open() {
    for conn in ConnState::ALL {
        assert_eq!(
            lock_button(conn, Some(DialogKind::AbandonShutdown)),
            ButtonState::Enabled,
            "{conn:?}"
        );
    }
}

#[test]
fn abandon_texts() {
    assert!(
        text::shutdown_meaning(ShutdownMeaning::Abandoned).starts_with("확인 후 종료됨 (코드 5)")
    );
    assert!(text::ABANDON_COMMITTED.contains("종료 코드 5"));
    assert!(!text::ABANDON_COMMITTED.contains("실패"));
    let not_stuck = text::error_code(ErrorCode::NotStuck);
    assert!(not_stuck.contains("기다리세요"), "{not_stuck}");
    assert_eq!(
        crate::actions::conn_state(
            &Link::Connected {
                instance_id: inst(1),
                conn_no: 1
            },
            Some(&last(
                Spec {
                    lifecycle: Lifecycle::Abandoned,
                    ..Spec::default()
                }
                .kind(),
                1,
                1,
                1,
                Instant::now()
            )),
            crate::freshness::Freshness::Fresh,
        ),
        ConnState::ShuttingDown
    );
}
