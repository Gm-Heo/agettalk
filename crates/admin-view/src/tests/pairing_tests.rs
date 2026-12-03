//! The approval gate: all six shown values are bound, the checkbox resets, and the 1 s delay
//! starts again after any change.

use std::time::Instant;

use bridge_admin::proto::{PairingPhase, PairingView, Shown, StateLog};

use super::{PairingSpec, Spec, fingerprint, inst, last, ms, session, uuid};
use crate::actions::{DialogKind, Link};
use crate::app::AppVm;
use crate::intent::{ChangeIntent, Intent};
use crate::pairing::{ClearReason, GateContext, PairingGate, Visibility, differs, shown_of};

/// A state on the shown pairing screen, and a frame that draws it at once.
fn show(
    gate: &mut PairingGate,
    view: Option<&PairingView>,
    ctx: GateContext,
    blocked: Option<ClearReason>,
    at: Instant,
) {
    gate.observe(view, ctx, Visibility::Shown, blocked);
    gate.drawn(at);
}

/// A view-model connected to run 1, on the pairing screen, with a pending request as state 1.
fn vm_on_pairing(t0: Instant) -> (AppVm, StateLog) {
    let log = StateLog::new();
    let mut vm = AppVm::new();
    vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        },
        t0,
    );
    vm.set_pairing_screen(true, t0);
    let base = Spec {
        pairing: Some(PairingSpec::pending()),
        ..Spec::default()
    };
    vm.on_state(last(base.kind(), 1, 1, 1, t0), &log, t0)
        .unwrap();
    (vm, log)
}

fn pending_state(seq: u64, at: Instant) -> crate::status::LastState {
    let spec = Spec {
        pairing: Some(PairingSpec::pending()),
        ..Spec::default()
    };
    last(spec.kind(), 1, 1, seq, at)
}

/// Leaving the screen or minimising clears the values, and the next state must not bring them
/// back: only showing the screen again does, with a new delay from the next drawing.
#[test]
fn values_stay_cleared_for_new_states_after_leaving_or_minimising() {
    let t0 = Instant::now();
    let (mut vm, log) = vm_on_pairing(t0);
    assert!(vm.pairing(t0).shown.is_some());
    assert_eq!(vm.open_dialog(), Some(DialogKind::PairingApproval));

    // Another screen, then a new state with the same request.
    vm.on_left_pairing();
    let t1 = t0 + ms(500);
    vm.on_state(pending_state(2, t1), &log, t1).unwrap();
    assert!(vm.pairing(t1).shown.is_none(), "SAS back on another screen");
    assert_eq!(vm.open_dialog(), None);
    vm.set_pairing_checked(true);
    assert!(vm.approve_pairing(t1 + ms(5_000)).is_none());

    // Back on the screen: shown again, the delay from the next drawing.
    let t2 = t0 + ms(3_000);
    vm.set_pairing_screen(true, t2);
    assert!(vm.pairing(t2).shown.is_some());
    vm.set_pairing_checked(true);
    assert!(!vm.pairing(t2 + ms(5_000)).approve_enabled, "not drawn yet");
    vm.on_pairing_drawn(t2);
    assert!(!vm.pairing(t2 + ms(900)).approve_enabled);

    // Minimised, then a new state.
    vm.on_minimized(true, t2 + ms(1_000));
    let t3 = t2 + ms(1_500);
    vm.on_state(pending_state(3, t3), &log, t3).unwrap();
    assert!(vm.pairing(t3).shown.is_none(), "SAS back while minimised");
    assert_eq!(vm.open_dialog(), None);
    vm.on_pairing_drawn(t3);
    vm.set_pairing_checked(true);
    assert!(vm.approve_pairing(t3 + ms(2_000)).is_none());

    // Restored: shown again, nothing checked, the delay from the next drawing.
    let t4 = t3 + ms(500);
    vm.on_minimized(false, t4);
    assert!(vm.pairing(t4).shown.is_some());
    assert!(!vm.pairing(t4).checked);
    vm.set_pairing_checked(true);
    vm.on_pairing_drawn(t4 + ms(200));
    assert!(!vm.pairing(t4 + ms(1_100)).approve_enabled);
    assert!(vm.pairing(t4 + ms(1_200)).approve_enabled);
}

/// The 1 s counts from the first frame that drew the values, not from the state's arrival.
#[test]
fn delay_starts_when_the_values_are_drawn() {
    let t0 = Instant::now();
    let v = view(&PairingSpec::pending());
    let mut gate = PairingGate::new();
    gate.observe(Some(&v), ctx(1, 1), Visibility::Shown, None);
    gate.set_checked(true);
    let drawn = t0 + ms(5_000);
    assert!(!gate.approve_enabled(true, drawn), "enabled before drawing");
    gate.drawn(drawn);
    // Later frames don't move the start.
    gate.drawn(drawn + ms(500));
    assert!(!gate.approve_enabled(true, drawn + ms(999)));
    assert!(gate.approve_enabled(true, drawn + ms(1_000)));
    // The same values in a new state keep it.
    gate.observe(Some(&v), ctx(1, 1), Visibility::Shown, None);
    assert!(gate.approve_enabled(true, drawn + ms(1_000)));
    // Hidden, then shown again: from the next drawing.
    gate.observe(Some(&v), ctx(1, 1), Visibility::Minimized, None);
    assert!(!gate.has_values());
    gate.observe(Some(&v), ctx(1, 1), Visibility::Shown, None);
    gate.set_checked(true);
    assert!(!gate.approve_enabled(true, drawn + ms(9_000)));
}

fn view(p: &PairingSpec) -> PairingView {
    Spec {
        pairing: Some(p.clone()),
        ..Spec::default()
    }
    .snapshot()
    .pairing
    .expect("pairing")
}

fn ctx(instance: u64, conn_no: u64) -> GateContext {
    GateContext {
        instance_id: inst(instance),
        conn_no,
    }
}

type Change = (&'static str, fn(&mut PairingSpec));

/// Each of the six values, changed on its own.
const CHANGES: [Change; 6] = [
    ("sessionId", |p| p.session = session(2)),
    ("pairingId", |p| p.pairing_id = uuid(0x9c1e)),
    ("sas", |p| p.sas = "543210".to_owned()),
    ("deviceSpkiFingerprint", |p| {
        p.fingerprint = fingerprint('B')
    }),
    ("deviceName", |p| p.name = "Pixel 2".to_owned()),
    ("platform", |p| p.platform = "ios".to_owned()),
];

#[test]
fn every_shown_field_is_bound() {
    for (field, change) in CHANGES {
        let t0 = Instant::now();
        let base = PairingSpec::pending();
        let mut changed = base.clone();
        change(&mut changed);
        let (a, b) = (view(&base), view(&changed));
        let (sa, sb) = (shown_of(&a).unwrap(), shown_of(&b).unwrap());
        assert!(differs(&sa, &sb), "{field}: not compared");

        let mut gate = PairingGate::new();
        show(&mut gate, Some(&a), ctx(1, 1), None, t0);
        gate.set_checked(true);
        assert!(gate.approve_enabled(true, t0 + ms(1_500)), "{field}");

        // The change arrives at t1: the box goes off and the delay starts again.
        let t1 = t0 + ms(2_000);
        show(&mut gate, Some(&b), ctx(1, 1), None, t1);
        let screen = gate.screen(true, t1);
        assert!(!screen.checked, "{field}: checkbox stayed on");
        assert!(!screen.approve_enabled, "{field}");
        gate.set_checked(true);
        assert!(
            !gate.approve_enabled(true, t1 + ms(999)),
            "{field}: delay not restarted"
        );
        assert!(gate.approve_enabled(true, t1 + ms(1_000)), "{field}");

        // The click sends exactly what is on the screen now.
        let Some(ChangeIntent::PairingApprove { instance_id, shown }) =
            gate.approve(true, t1 + ms(1_000))
        else {
            panic!("{field}: no approval");
        };
        assert_eq!(instance_id, inst(1));
        assert!(
            shown == sb && !differs(&shown, &sb),
            "{field}: other values sent"
        );
    }
}

#[test]
fn the_same_values_again_keep_the_checkbox() {
    let t0 = Instant::now();
    let v = view(&PairingSpec::pending());
    let mut gate = PairingGate::new();
    show(&mut gate, Some(&v), ctx(1, 1), None, t0);
    gate.set_checked(true);
    show(&mut gate, Some(&v), ctx(1, 1), None, t0 + ms(600));
    assert!(gate.approve_enabled(true, t0 + ms(1_000)));
}

#[test]
fn connection_or_run_change_resets() {
    for next in [ctx(1, 2), ctx(2, 1)] {
        let t0 = Instant::now();
        let v = view(&PairingSpec::pending());
        let mut gate = PairingGate::new();
        show(&mut gate, Some(&v), ctx(1, 1), None, t0);
        gate.set_checked(true);
        let t1 = t0 + ms(3_000);
        show(&mut gate, Some(&v), next, None, t1);
        assert!(!gate.screen(true, t1).checked);
        gate.set_checked(true);
        assert!(!gate.approve_enabled(true, t1 + ms(500)));
        assert!(gate.approve_enabled(true, t1 + ms(1_000)));
    }
}

#[test]
fn no_approval_without_check_delay_or_fresh_state() {
    let t0 = Instant::now();
    let v = view(&PairingSpec::pending());
    let mut gate = PairingGate::new();
    show(&mut gate, Some(&v), ctx(1, 1), None, t0);
    // Not ticked.
    assert!(gate.approve(true, t0 + ms(5_000)).is_none());
    gate.set_checked(true);
    // Too early.
    assert!(gate.approve(true, t0 + ms(900)).is_none());
    // Stale.
    assert!(gate.approve(false, t0 + ms(5_000)).is_none());
    // Once, and then the box is off: a second click sends nothing.
    assert!(gate.approve(true, t0 + ms(5_000)).is_some());
    assert!(gate.approve(true, t0 + ms(5_100)).is_none());
}

#[test]
fn values_only_in_pending_and_cleared_on_lock_and_changes() {
    let t0 = Instant::now();
    for phase in [
        PairingPhase::Open,
        PairingPhase::AwaitingReveal,
        PairingPhase::Approving,
        PairingPhase::Closed,
    ] {
        let p = PairingSpec {
            phase,
            ..PairingSpec::pending()
        };
        assert!(shown_of(&view(&p)).is_none(), "{phase:?}");
    }
    let v = view(&PairingSpec::pending());
    for why in [
        ClearReason::Locked,
        ClearReason::ShuttingDown,
        ClearReason::Stale,
    ] {
        let mut gate = PairingGate::new();
        show(&mut gate, Some(&v), ctx(1, 1), None, t0);
        gate.set_checked(true);
        show(&mut gate, Some(&v), ctx(1, 1), Some(why), t0 + ms(2_000));
        assert!(!gate.has_values(), "{why:?}");
        assert!(gate.approve(true, t0 + ms(3_000)).is_none());
    }
    for why in [
        ClearReason::Minimized,
        ClearReason::LeftScreen,
        ClearReason::PairingChanged,
    ] {
        let mut gate = PairingGate::new();
        show(&mut gate, Some(&v), ctx(1, 1), None, t0);
        gate.set_checked(true);
        gate.clear(why);
        assert!(!gate.has_values());
        assert!(gate.approve(true, t0 + ms(3_000)).is_none());
        // Shown again later: from the beginning.
        let t1 = t0 + ms(4_000);
        show(&mut gate, Some(&v), ctx(1, 1), None, t1);
        assert!(!gate.screen(true, t1).checked);
        gate.set_checked(true);
        assert!(!gate.approve_enabled(true, t1 + ms(500)));
    }
}

/// Through the app: the frame of the click is what is sent, and a change between the tick and
/// the click is caught.
#[test]
fn app_sends_the_values_of_the_click_frame() {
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
    vm.set_pairing_screen(true, t0);
    let base = Spec {
        pairing: Some(PairingSpec::pending()),
        ..Spec::default()
    };
    vm.on_state(last(base.kind(), 1, 1, 1, t0), &log, t0)
        .unwrap();
    vm.on_pairing_drawn(t0);
    vm.set_pairing_checked(true);
    let mut changed = PairingSpec::pending();
    changed.sas = "999999".to_owned();
    let t1 = t0 + ms(1_500);
    let next = Spec {
        pairing: Some(changed.clone()),
        ..Spec::default()
    };
    vm.on_state(last(next.kind(), 1, 1, 2, t1), &log, t1)
        .unwrap();
    vm.on_pairing_drawn(t1);
    assert!(
        vm.approve_pairing(t1 + ms(100)).is_none(),
        "old check carried over"
    );
    vm.set_pairing_checked(true);
    let Some(Intent::Change(ChangeIntent::PairingApprove { shown, .. })) =
        vm.approve_pairing(t1 + ms(1_100))
    else {
        panic!("no approval");
    };
    let expected: Shown = shown_of(&view(&changed)).unwrap();
    assert_eq!(shown.sas.expose(), "999999");
    assert!(!differs(&shown, &expected));
}
