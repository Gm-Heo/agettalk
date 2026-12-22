//! Frame tests of the screens and dialogs of slices G4 and G5, without a window
//! (`Context::run_ui`): the lock with every dialog open, the pairing gate, the forced shutdown
//! phrase, the unlock epoch, Enter and Esc in risky dialogs, and no change without a click.

use std::time::{Duration, Instant};

use admin_view::abandon::{AbandonOffer, AbandonScreenRecorder, abandon_phrase};
use admin_view::actions::{DialogKind, Link};
use admin_view::force::{ForceScreenRecorder, force_phrase};
use admin_view::intent::{ChangeIntent, Intent};
use bridge_admin::proto::{
    AbandonRisk, AbandonWarningScreen, AbandonWhy, DeviceId, ForceRisk, ForceWarningScreen,
    Lifecycle, LockEpoch, PairingPhase, SaveState, SavingStopped, StateLog, UnsavedState,
};
use eframe::egui::{self, Event, Key, Modifiers, PointerButton, Pos2, RawInput, Rect, vec2};

use super::shell::{Screen, ShellOutput, ShellView};
use super::shutdown::{AbandonParts, ForceParts, abandon_dialog, force_dialog};
use super::{Frame, Probe, UiAction, UiState};
use crate::fonts::Lang;
use crate::model::Model;
use crate::test_support::{PairingSpec, Sent, Spec, fingerprint, inst, last, session, uuid};
use crate::worker::control::ControlCmd;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A model connected to run 1, with `spec` as state `seq`, read at `at`.
fn model_with(spec: &Spec, at: Instant) -> Model {
    let mut model = Model::new(StateLog::new());
    model.vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        },
        at,
    );
    feed(&mut model, spec, 1, at);
    model
}

fn feed(model: &mut Model, spec: &Spec, seq: u64, at: Instant) {
    let log = model.log().clone();
    model
        .vm
        .on_state(last(spec.kind(), 1, 1, seq, at), &log, at)
        .expect("state accepted");
}

fn locked() -> Spec {
    Spec {
        lock: Some(SaveState::Saved),
        ..Spec::default()
    }
}

fn pending() -> Spec {
    Spec {
        pairing: Some(PairingSpec::pending()),
        ..Spec::default()
    }
}

/// The seven parts of a forced shutdown warning, as the recorder takes them from a daemon.
fn force_screen(at: Instant) -> (ForceScreenRecorder, String) {
    let snap = Spec {
        lifecycle: Lifecycle::BlockedUnsaved,
        revocations: vec![(uuid(0xd1), UnsavedState::NotSaved)],
        ..Spec::default()
    }
    .snapshot();
    let details = snap.unsaved.details().expect("details");
    let mut r = ForceScreenRecorder::new();
    ForceRisk::ALL.iter().for_each(|k| r.risk(*k).unwrap());
    r.counts(details.counts()).unwrap();
    r.items(details.items(), details.items_omitted()).unwrap();
    r.running(details.running_operations()).unwrap();
    r.saving(SavingStopped::NotReported).unwrap();
    r.concerns(&snap.unsaved.concerns()).unwrap();
    r.observed(snap.unsaved.observed(), at).unwrap();
    assert!(r.is_complete());
    (r, force_phrase(snap.unsaved.revision()))
}

/// Every part of an abandon warning, as the recorder takes them from a daemon whose state can't
/// be read (the unreadable form), and its phrase.
fn abandon_screen(at: Instant) -> (AbandonScreenRecorder, String) {
    let mut r = AbandonScreenRecorder::new();
    AbandonRisk::ALL.iter().for_each(|k| r.risk(*k).unwrap());
    r.why(AbandonWhy::StateUnreadable).unwrap();
    r.observed(None, at).unwrap();
    assert!(r.is_complete());
    (r, abandon_phrase(412))
}

/// A forced shutdown dialog drawn over the frame, as the app would draw the view-model's.
struct Force<'a> {
    screen: &'a ForceScreenRecorder,
    phrase: &'a str,
    typed: &'a str,
}

struct Window {
    ctx: egui::Context,
    state: UiState,
    time: f64,
    /// An abandon dialog drawn over every frame: `(screen, phrase, typed)`.
    abandon: Option<(AbandonScreenRecorder, String, String)>,
    size: egui::Vec2,
    /// The banner's start lines and its "Bridge 시작" row.
    start_lines: Vec<(String, bool)>,
}

impl Window {
    fn new(screen: Screen) -> Self {
        let mut state = UiState::default();
        state.shell.screen = screen;
        Window {
            ctx: super::theme::test_context(),
            state,
            time: 0.0,
            abandon: None,
            size: vec2(1000.0, 900.0),
            start_lines: Vec::new(),
        }
    }

    /// One frame, with what the app does around it: the pairing screen's visibility before
    /// drawing, and what the frame drew after it.
    fn run(
        &mut self,
        model: &mut Model,
        force: Option<&Force<'_>>,
        events: Vec<Event>,
        now: Instant,
    ) -> (ShellOutput, Frame) {
        self.time += 1.0 / 60.0;
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size)),
            time: Some(self.time),
            events,
            ..Default::default()
        };
        let notes = Vec::new();
        let view = ShellView {
            lang: Lang::Korean,
            notes: &notes,
            gui_version: "0.1.0",
            no_target: None,
            start: super::shell::StartView {
                available: false,
                can_start: false,
                unavailable: None,
                dismissable: !self.start_lines.is_empty(),
                lines: self.start_lines.clone(),
            },
            tray: false,
            ai_rooms_running: Some(0),
            stop_sent: super::shutdown::stop_sent(model),
        };
        model
            .vm
            .set_pairing_screen(self.state.shell.screen == Screen::Pairing, now);
        let state = &mut self.state;
        let abandon = self.abandon.as_ref();
        let mut result = None;
        let drawn: &Model = model;
        let mut output = self.ctx.run_ui(input, |ui| {
            let (out, mut frame) = super::draw(ui, state, drawn, &view, now, &mut || {});
            if let Some(f) = force {
                let parts = ForceParts {
                    screen: f.screen,
                    phrase: f.phrase,
                    typed: f.typed,
                    open: true,
                    observed_age: 0,
                };
                force_dialog(ui.ctx(), out.content_rect, &parts, &mut frame);
            }
            if let Some((screen, phrase, typed)) = abandon {
                let parts = AbandonParts {
                    screen,
                    phrase,
                    typed,
                    open: true,
                    observed_age: 0,
                };
                abandon_dialog(ui.ctx(), out.content_rect, &parts, &mut frame);
            }
            result = Some((out, frame));
        });
        output.textures_delta.clear();
        let (out, frame) = result.expect("drawn");
        if frame.pairing_drawn {
            model.vm.on_pairing_drawn(now);
        }
        if frame.config_drawn {
            model.vm.on_config_drawn(now);
        }
        model.results_drawn(&frame.results_drawn);
        if out.left_pairing {
            model.vm.on_left_pairing();
        }
        (out, frame)
    }

    /// Two quiet frames, so that the layout has settled.
    fn settle(
        &mut self,
        model: &mut Model,
        force: Option<&Force<'_>>,
        now: Instant,
    ) -> (ShellOutput, Frame) {
        self.run(model, force, Vec::new(), now);
        self.run(model, force, Vec::new(), now)
    }

    /// A mouse click at `at`: the actions of both frames.
    fn click(
        &mut self,
        model: &mut Model,
        force: Option<&Force<'_>>,
        at: Pos2,
        now: Instant,
    ) -> (bool, Vec<UiAction>) {
        let button = |pressed| Event::PointerButton {
            pos: at,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        let (a, fa) = self.run(
            model,
            force,
            vec![Event::PointerMoved(at), button(true)],
            now,
        );
        let (b, fb) = self.run(model, force, vec![button(false)], now);
        let mut actions = fa.actions;
        actions.extend(fb.actions);
        (a.lock_pressed || b.lock_pressed, actions)
    }

    /// A key on the widget `id`, which gets the focus first.
    fn key_on(
        &mut self,
        model: &mut Model,
        force: Option<&Force<'_>>,
        id: egui::Id,
        key: Key,
        now: Instant,
    ) -> Vec<UiAction> {
        self.ctx.memory_mut(|m| m.request_focus(id));
        let press = |pressed| Event::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: Modifiers::NONE,
        };
        let (_, a) = self.run(model, force, vec![press(true)], now);
        let (_, b) = self.run(model, force, vec![press(false)], now);
        let mut actions = a.actions;
        actions.extend(b.actions);
        actions
    }
}

fn shortcut() -> Event {
    Event::Key {
        key: Key::L,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::CTRL | Modifiers::SHIFT,
    }
}

fn act_all(model: &mut Model, actions: Vec<UiAction>, now: Instant, sent: &Sent) {
    for action in actions {
        model.act(action, now, sent);
    }
}

/// One model with each kind of dialog open, and the screen it is on.
enum Case {
    Unlock,
    Revoke,
    Pairing,
    Force,
    Abandon,
}

#[test]
fn lock_button_stays_enabled_with_each_dialog_open() {
    let t0 = Instant::now();
    let (force_screen, phrase) = force_screen(t0);
    let (abandon_screen, abandon_phrase) = abandon_screen(t0);
    for case in [
        Case::Unlock,
        Case::Revoke,
        Case::Pairing,
        Case::Force,
        Case::Abandon,
    ] {
        let sent = Sent::default();
        let (mut model, screen, expected, probe) = match case {
            Case::Unlock => (
                model_with(&locked(), t0),
                Screen::Status,
                Some(DialogKind::Unlock),
                Probe::UnlockConfirm,
            ),
            Case::Revoke => (
                model_with(&Spec::default(), t0),
                Screen::Devices,
                Some(DialogKind::Revoke),
                Probe::RevokeConfirm,
            ),
            Case::Pairing => (
                model_with(&pending(), t0),
                Screen::Pairing,
                Some(DialogKind::PairingApproval),
                Probe::PairingApprove,
            ),
            Case::Force => (
                model_with(&Spec::default(), t0),
                Screen::Status,
                None,
                Probe::ForceConfirm,
            ),
            Case::Abandon => (
                model_with(&Spec::default(), t0),
                Screen::Status,
                None,
                Probe::AbandonConfirm,
            ),
        };
        match case {
            Case::Unlock => model.act(UiAction::OpenUnlock, t0, &sent),
            Case::Revoke => model.act(
                UiAction::OpenRevoke {
                    device_id: DeviceId::parse(&uuid(0xd1)).unwrap(),
                    fingerprint: None,
                },
                t0,
                &sent,
            ),
            Case::Pairing | Case::Force | Case::Abandon => {}
        }
        model.vm.set_pairing_screen(screen == Screen::Pairing, t0);
        assert_eq!(model.vm.open_dialog(), expected);
        let force = Force {
            screen: &force_screen,
            phrase: &phrase,
            typed: "",
        };
        let force = matches!(case, Case::Force).then_some(&force);
        let mut w = Window::new(screen);
        if matches!(case, Case::Abandon) {
            // With the exact phrase typed: the dialog is ready to confirm.
            w.abandon = Some((
                abandon_screen.clone(),
                abandon_phrase.clone(),
                abandon_phrase.clone(),
            ));
        }
        let now = t0 + ms(100);
        let (out, frame) = w.settle(&mut model, force, now);
        let what = format!("{probe:?}");
        assert!(
            frame.probes.contains_key(&probe),
            "dialog not drawn: {what}"
        );
        assert!(out.lock_enabled, "lock disabled: {what}");
        assert!(!out.content_rect.intersects(out.lock_rect), "{what}");
        let (pressed, actions) = w.click(&mut model, force, out.lock_rect.center(), now);
        assert!(pressed, "a click on the lock did nothing: {what}");
        assert!(actions.is_empty(), "{what}: {actions:?}");
        let (out, _) = w.run(&mut model, force, vec![shortcut()], now);
        assert!(out.lock_pressed, "Ctrl+Shift+L did nothing: {what}");
        assert_eq!(sent.changes(), 0, "{what}");
    }
}

#[test]
fn pairing_approve_waits_for_the_checkbox_and_one_second() {
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&pending(), t0);
    let mut w = Window::new(Screen::Pairing);

    // Long after the values appeared, but without the checkbox.
    let late = t0 + ms(1_500);
    let (_, frame) = w.settle(&mut model, None, late);
    let approve = frame.probes[&Probe::PairingApprove];
    assert!(!approve.enabled, "approve without the checkbox");
    let (_, actions) = w.click(&mut model, None, approve.rect.center(), late);
    act_all(&mut model, actions, late, &sent);
    assert_eq!(sent.changes(), 0);

    // The checkbox, then the delay counts from the first frame that drew the values (at
    // `tick`), not from the state's arrival (at `t0`).
    let mut model = model_with(&pending(), t0);
    let check = frame.probes[&Probe::PairingCheck];
    let tick = t0 + ms(200);
    let (_, actions) = w.click(&mut model, None, check.rect.center(), tick);
    assert_eq!(actions, vec![UiAction::SetPairingChecked(true)]);
    act_all(&mut model, actions, tick, &sent);
    let (_, frame) = w.settle(&mut model, None, t0 + ms(1_100));
    assert!(
        !frame.probes[&Probe::PairingApprove].enabled,
        "approve before 1 s of display"
    );
    let now = t0 + ms(1_200);
    let (_, frame) = w.settle(&mut model, None, now);
    let approve = frame.probes[&Probe::PairingApprove];
    assert!(approve.enabled, "approve after the checkbox and 1 s");

    // The click sends exactly the six values on the screen.
    let (_, actions) = w.click(&mut model, None, approve.rect.center(), now);
    assert_eq!(actions, vec![UiAction::ApprovePairing]);
    act_all(&mut model, actions, now, &sent);
    let cmds = sent.cmds.borrow();
    let Some(ControlCmd::Change {
        intent: ChangeIntent::PairingApprove { instance_id, shown },
        ..
    }) = cmds.last()
    else {
        panic!("no approval sent: {cmds:?}");
    };
    let p = PairingSpec::pending();
    assert_eq!(*instance_id, inst(1));
    assert_eq!(shown.session_id, p.session);
    assert_eq!(shown.pairing_id.to_string(), p.pairing_id);
    assert_eq!(shown.sas.expose(), p.sas);
    assert_eq!(shown.device_spki_fingerprint.as_str(), p.fingerprint);
    assert_eq!(shown.device_name.as_str(), p.name);
    assert_eq!(admin_view::text::platform(shown.platform), p.platform);
}

type Change = (&'static str, fn(&mut PairingSpec));

type RiskyCase = (&'static str, Screen, Vec<(Probe, UiAction)>);

#[test]
fn changing_any_shown_field_resets_the_approval() {
    let changes: [Change; 6] = [
        ("sessionId", |p| p.session = session(2)),
        ("pairingId", |p| p.pairing_id = uuid(0x9c1e)),
        ("sas", |p| p.sas = "543210".to_owned()),
        ("fingerprint", |p| p.fingerprint = fingerprint('B')),
        ("deviceName", |p| p.name = "Pixel 2".to_owned()),
        ("platform", |p| p.platform = "ios".to_owned()),
    ];
    for (field, change) in changes {
        let t0 = Instant::now();
        let sent = Sent::default();
        let mut model = model_with(&pending(), t0);
        let mut w = Window::new(Screen::Pairing);
        w.settle(&mut model, None, t0);
        model.act(UiAction::SetPairingChecked(true), t0, &sent);
        let t1 = t0 + ms(1_500);
        let (_, frame) = w.settle(&mut model, None, t1);
        assert!(frame.probes[&Probe::PairingApprove].enabled, "{field}");

        let mut spec = pending();
        change(spec.pairing.as_mut().unwrap());
        feed(&mut model, &spec, 2, t1);
        let (_, frame) = w.settle(&mut model, None, t1);
        assert!(
            !frame.probes[&Probe::PairingApprove].enabled,
            "{field}: still enabled"
        );
        assert!(!model.vm.pairing(t1).checked, "{field}: checkbox kept");

        // Ticked again at once: the 1 s starts again from the change.
        model.act(UiAction::SetPairingChecked(true), t1, &sent);
        let (_, frame) = w.settle(&mut model, None, t1 + ms(900));
        assert!(
            !frame.probes[&Probe::PairingApprove].enabled,
            "{field}: delay not restarted"
        );
        let (_, frame) = w.settle(&mut model, None, t1 + ms(1_000));
        assert!(frame.probes[&Probe::PairingApprove].enabled, "{field}");
        assert_eq!(sent.changes(), 0, "{field}");
    }
}

#[test]
fn force_dialog_refuses_a_wrong_phrase() {
    let t0 = Instant::now();
    let (screen, phrase) = force_screen(t0);
    assert_eq!(phrase, "FORCE 0412");
    let mut model = model_with(&Spec::default(), t0);
    let mut w = Window::new(Screen::Status);
    for typed in [
        "",
        "FORCE 0413",
        "force 0412",
        "FORCE 0412 ",
        " FORCE 0412",
        "FORCE 412",
    ] {
        let force = Force {
            screen: &screen,
            phrase: &phrase,
            typed,
        };
        let (_, frame) = w.settle(&mut model, Some(&force), t0);
        let confirm = frame.probes[&Probe::ForceConfirm];
        assert!(!confirm.enabled, "enabled with {typed:?}");
        let (_, actions) = w.click(&mut model, Some(&force), confirm.rect.center(), t0);
        assert!(
            !actions.contains(&UiAction::ConfirmForce),
            "confirmed with {typed:?}"
        );
    }
    // The exact phrase: enabled, and a click confirms.
    let force = Force {
        screen: &screen,
        phrase: &phrase,
        typed: &phrase,
    };
    let (_, frame) = w.settle(&mut model, Some(&force), t0);
    let confirm = frame.probes[&Probe::ForceConfirm];
    assert!(confirm.enabled);
    let (_, actions) = w.click(&mut model, Some(&force), confirm.rect.center(), t0);
    assert_eq!(actions, vec![UiAction::ConfirmForce]);
    // Without the view-model's dialog, a confirmation sends nothing.
    let sent = Sent::default();
    act_all(&mut model, actions, t0, &sent);
    assert_eq!(sent.changes(), 0);
}

#[test]
fn unlock_dialog_closes_when_the_epoch_changes() {
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&locked(), t0);
    let mut w = Window::new(Screen::Status);
    let (_, frame) = w.settle(&mut model, None, t0);
    let open = frame.probes[&Probe::UnlockOpen];
    assert!(open.enabled);
    let (_, actions) = w.click(&mut model, None, open.rect.center(), t0);
    assert_eq!(actions, vec![UiAction::OpenUnlock]);
    act_all(&mut model, actions, t0, &sent);
    let (_, frame) = w.settle(&mut model, None, t0);
    assert!(frame.probes.contains_key(&Probe::UnlockConfirm));
    assert!(
        !frame.probes[&Probe::UnlockConfirm].enabled,
        "checkbox starts off"
    );

    // Another lock with the same number, only the epoch differs.
    let t1 = t0 + ms(500);
    let newer = Spec {
        epoch: 5,
        ..locked()
    };
    feed(&mut model, &newer, 2, t1);
    let (_, frame) = w.settle(&mut model, None, t1);
    assert!(
        model.vm.dialog().is_none(),
        "the dialog survived the epoch change"
    );
    assert!(!frame.probes.contains_key(&Probe::UnlockConfirm));
    assert_eq!(sent.changes(), 0);

    // A newer state of the same lock keeps it, and the confirmation sends the opening epoch.
    model.act(UiAction::OpenUnlock, t1, &sent);
    feed(&mut model, &newer, 3, t1 + ms(500));
    let now = t1 + ms(500);
    let (_, frame) = w.settle(&mut model, None, now);
    let check = frame.probes[&Probe::UnlockCheck];
    let (_, actions) = w.click(&mut model, None, check.rect.center(), now);
    act_all(&mut model, actions, now, &sent);
    let (_, frame) = w.settle(&mut model, None, now);
    let confirm = frame.probes[&Probe::UnlockConfirm];
    assert!(confirm.enabled);
    let (_, actions) = w.click(&mut model, None, confirm.rect.center(), now);
    assert_eq!(actions, vec![UiAction::ConfirmUnlock]);
    act_all(&mut model, actions, now, &sent);
    let cmds = sent.cmds.borrow();
    assert!(matches!(
        cmds.last(),
        Some(ControlCmd::Change {
            intent: ChangeIntent::Unlock { expected_epoch, .. },
            ..
        }) if *expected_epoch == LockEpoch::from_daemon(5)
    ));
}

#[test]
fn risky_dialogs_ignore_enter_and_cancel_on_esc() {
    let t0 = Instant::now();
    let (screen, phrase) = force_screen(t0);
    let now = t0 + ms(1_500);
    // (dialog, screen, the widgets and what Space does on each)
    let (abandon_screen, abandon_phrase) = abandon_screen(t0);
    let cases: [RiskyCase; 5] = [
        (
            "unlock",
            Screen::Status,
            vec![
                (Probe::UnlockCheck, UiAction::SetUnlockChecked(false)),
                (Probe::UnlockConfirm, UiAction::ConfirmUnlock),
                (Probe::UnlockCancel, UiAction::CancelDialog),
            ],
        ),
        (
            "revoke",
            Screen::Devices,
            vec![
                (Probe::RevokeConfirm, UiAction::ConfirmRevoke),
                (Probe::RevokeCancel, UiAction::CancelDialog),
            ],
        ),
        (
            "pairing",
            Screen::Pairing,
            vec![
                (Probe::PairingCheck, UiAction::SetPairingChecked(false)),
                (Probe::PairingApprove, UiAction::ApprovePairing),
                (Probe::PairingReject, UiAction::RejectPairing),
            ],
        ),
        (
            "force",
            Screen::Status,
            vec![
                (Probe::ForceConfirm, UiAction::ConfirmForce),
                (Probe::ForceCancel, UiAction::CancelDialog),
            ],
        ),
        (
            "abandon",
            Screen::Status,
            vec![
                (Probe::AbandonConfirm, UiAction::ConfirmAbandon),
                (Probe::AbandonCancel, UiAction::CancelDialog),
            ],
        ),
    ];
    for (name, on, widgets) in cases {
        let sent = Sent::default();
        let mut model = match name {
            "unlock" => model_with(&locked(), t0),
            "pairing" => model_with(&pending(), t0),
            _ => model_with(&Spec::default(), t0),
        };
        let mut w = Window::new(on);
        if name == "abandon" {
            w.abandon = Some((
                abandon_screen.clone(),
                abandon_phrase.clone(),
                abandon_phrase.clone(),
            ));
        }
        if name == "pairing" {
            // Drawn from `t0`, so that the approval's 1 s has passed at `now`.
            w.settle(&mut model, None, t0);
        }
        match name {
            "unlock" => {
                model.act(UiAction::OpenUnlock, t0, &sent);
                model.act(UiAction::SetUnlockChecked(true), t0, &sent);
            }
            "revoke" => model.act(
                UiAction::OpenRevoke {
                    device_id: DeviceId::parse(&uuid(0xd1)).unwrap(),
                    fingerprint: None,
                },
                t0,
                &sent,
            ),
            "pairing" => model.act(UiAction::SetPairingChecked(true), t0, &sent),
            _ => {}
        }
        let force = Force {
            screen: &screen,
            phrase: &phrase,
            typed: &phrase,
        };
        let force = (name == "force").then_some(&force);
        let (_, frame) = w.settle(&mut model, force, now);
        for (probe, on_space) in widgets {
            let id = frame.probes[&probe].id;
            let enter = w.key_on(&mut model, force, id, Key::Enter, now);
            assert!(enter.is_empty(), "{name} {probe:?}: Enter did {enter:?}");
            // Space on the same widget works, so the focus was there.
            let space = w.key_on(&mut model, force, id, Key::Space, now);
            assert_eq!(space, vec![on_space.clone()], "{name} {probe:?}: Space");
        }
        assert_eq!(sent.changes(), 0, "{name}");

        // Esc cancels (and unticks the pairing checkbox).
        let (_, frame) = w.run(
            &mut model,
            force,
            vec![Event::Key {
                key: Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
            now,
        );
        let expected = if name == "pairing" {
            UiAction::SetPairingChecked(false)
        } else {
            UiAction::CancelDialog
        };
        assert!(
            frame.actions.contains(&expected),
            "{name}: Esc did {:?}",
            frame.actions
        );
    }
}

#[test]
fn every_screen_draws_and_sends_no_change_without_a_click() {
    let t0 = Instant::now();
    let specs = [
        locked(),
        pending(),
        Spec {
            lifecycle: Lifecycle::BlockedUnsaved,
            revocations: vec![(uuid(0xd1), UnsavedState::NotSaved)],
            ..Spec::default()
        },
        Spec {
            pairing: Some(PairingSpec {
                phase: PairingPhase::Open,
                ..PairingSpec::pending()
            }),
            ..Spec::default()
        },
    ];
    for spec in &specs {
        for screen in Screen::ALL {
            let sent = Sent::default();
            let mut model = model_with(spec, t0);
            let mut w = Window::new(screen);
            // 12 s of frames: the state goes stale, warnings come, nothing is clicked.
            for step in 0..60 {
                let now = t0 + ms(200 * step);
                model.tick(now, &sent);
                model.reads(
                    screen == Screen::Devices,
                    screen == Screen::Pairing,
                    now,
                    &sent,
                );
                let (out, frame) = w.run(&mut model, None, Vec::new(), now);
                assert!(out.lock_enabled);
                assert!(frame.actions.is_empty(), "{screen:?}: {:?}", frame.actions);
            }
            assert_eq!(sent.locks.get(), 0, "{screen:?}");
            assert_eq!(sent.changes(), 0, "{screen:?}");
            let cmds = sent.cmds.borrow();
            let devices = cmds
                .iter()
                .filter(|c| matches!(c, ControlCmd::DevicesPage { after: None }))
                .count();
            let qr = cmds
                .iter()
                .filter(|c| matches!(c, ControlCmd::PairingQr { .. }))
                .count();
            // The list once (no answer comes here), the QR once per `open` session.
            assert_eq!(
                devices,
                usize::from(screen == Screen::Devices),
                "{screen:?}"
            );
            let open = matches!(&spec.pairing, Some(p) if p.phase == PairingPhase::Open);
            assert_eq!(
                qr,
                usize::from(screen == Screen::Pairing && open),
                "{screen:?}"
            );
        }
    }
}

#[test]
fn audit_loads_only_on_a_click() {
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    let mut w = Window::new(Screen::Audit);
    let (_, frame) = w.settle(&mut model, None, t0);
    assert_eq!(sent.changes(), 0, "loaded on entering the screen");
    let load = frame.probes[&Probe::AuditLoad];
    assert!(load.enabled);
    let (_, actions) = w.click(&mut model, None, load.rect.center(), t0);
    assert_eq!(actions, vec![UiAction::LoadAudit]);
    act_all(&mut model, actions, t0, &sent);
    assert!(matches!(
        sent.cmds.borrow().last(),
        Some(ControlCmd::Change {
            intent: ChangeIntent::AuditLoad { .. },
            ..
        })
    ));
    // While it is on its way, the button waits.
    let (_, frame) = w.settle(&mut model, None, t0);
    assert!(!frame.probes[&Probe::AuditLoad].enabled);
}

/// The "확인 후 종료" button follows only the newest reply's offer (`abandon_warning()` was
/// `Ok`): never while something is unsaved, never from the state alone, and a click is one
/// `OpenAbandon`, which sends nothing by itself.
#[test]
fn abandon_button_appears_only_when_allowed() {
    use crate::worker::Event;
    use crate::worker::control::ControlEvent;

    let t0 = Instant::now();
    let sent = Sent::default();
    let unsaved = Spec {
        lifecycle: Lifecycle::BlockedUnsaved,
        revocations: vec![(uuid(0xd1), UnsavedState::NotSaved)],
        ..Spec::default()
    };
    // Shutting down with something unsaved: the reply has no abandon warning.
    let mut model = Model::new(StateLog::new());
    model.vm.on_link(
        Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        },
        t0,
    );
    model.apply(
        Event::Control(ControlEvent::State {
            state: last(unsaved.kind(), 1, 1, 1, t0),
            force_warning: None,
            abandon_warning: None,
        }),
        t0,
    );
    let mut w = Window::new(Screen::Status);
    let (_, frame) = w.settle(&mut model, None, t0);
    assert!(
        !frame.probes.contains_key(&Probe::Abandon),
        "abandon offered while something is unsaved"
    );
    // A stuck shutdown with nothing unsaved, but no offer from a reply: still nothing.
    let stuck = Spec {
        lifecycle: Lifecycle::Closing,
        ..Spec::default()
    };
    let mut model = model_with(&stuck, t0);
    let (_, frame) = w.settle(&mut model, None, t0);
    assert!(!frame.probes.contains_key(&Probe::Abandon));
    // The reply offered it: shown, enabled, and a click only opens the dialog.
    let offer = AbandonOffer {
        instance_id: inst(1),
        conn_no: 1,
        read_at: t0,
        digits: 412,
    };
    model
        .vm
        .on_abandon_offer(1, Some(offer), &model.log().clone(), t0);
    let (_, frame) = w.settle(&mut model, None, t0);
    let button = frame.probes[&Probe::Abandon];
    assert!(button.enabled);
    let (_, actions) = w.click(&mut model, None, button.rect.center(), t0);
    assert_eq!(actions, vec![UiAction::OpenAbandon]);
    act_all(&mut model, actions, t0, &sent);
    assert_eq!(sent.changes(), 0);
    // 5 s later without a new offer: gone.
    let (_, frame) = w.settle(&mut model, None, t0 + ms(5_000));
    assert!(!frame.probes.contains_key(&Probe::Abandon));
}

#[test]
fn abandon_dialog_refuses_a_wrong_phrase() {
    let t0 = Instant::now();
    let (screen, phrase) = abandon_screen(t0);
    assert_eq!(phrase, "ABANDON 0412");
    let mut model = model_with(&Spec::default(), t0);
    let mut w = Window::new(Screen::Status);
    for typed in [
        "",
        "ABANDON 0413",
        "abandon 0412",
        "ABANDON 0412 ",
        " ABANDON 0412",
        "ABANDON 412",
        "FORCE 0412",
    ] {
        w.abandon = Some((screen.clone(), phrase.clone(), typed.to_owned()));
        let (_, frame) = w.settle(&mut model, None, t0);
        let confirm = frame.probes[&Probe::AbandonConfirm];
        assert!(!confirm.enabled, "enabled with {typed:?}");
        let (_, actions) = w.click(&mut model, None, confirm.rect.center(), t0);
        assert!(
            !actions.contains(&UiAction::ConfirmAbandon),
            "confirmed with {typed:?}"
        );
    }
    // The exact phrase: enabled, and a click confirms.
    w.abandon = Some((screen.clone(), phrase.clone(), phrase.clone()));
    let (_, frame) = w.settle(&mut model, None, t0);
    let confirm = frame.probes[&Probe::AbandonConfirm];
    assert!(confirm.enabled);
    let (_, actions) = w.click(&mut model, None, confirm.rect.center(), t0);
    assert_eq!(actions, vec![UiAction::ConfirmAbandon]);
    // Without the view-model's dialog, a confirmation sends nothing.
    let sent = Sent::default();
    act_all(&mut model, actions, t0, &sent);
    assert_eq!(sent.changes(), 0);
}

/// The Bridge switch in the global bar, through the whole frame: turned off and confirmed (a
/// phone is connected), it is the graceful shutdown, one change sent; there is no "종료" screen.
#[test]
fn bridge_switch_off_sends_the_graceful_shutdown() {
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    assert!(!Screen::ALL.iter().any(|s| s.names().0 == "종료"));
    let mut w = Window::new(Screen::Status);
    let (out, _) = w.settle(&mut model, None, t0);
    let (switch, enabled) = out.power.expect("the switch");
    assert!(enabled);
    let (_, actions) = w.click(&mut model, None, switch.center(), t0);
    assert!(
        actions.is_empty(),
        "sent without the confirmation: {actions:?}"
    );
    let (out, _) = w.settle(&mut model, None, t0);
    let confirm = out.stop_confirm.expect("the inline confirmation");
    let (_, actions) = w.click(&mut model, None, confirm.center(), t0);
    assert_eq!(actions, vec![UiAction::Shutdown]);
    act_all(&mut model, actions, t0, &sent);
    assert_eq!(sent.changes(), 1);
    // Stopping: the switch waits, disabled.
    let (out, _) = w.settle(&mut model, None, t0);
    assert_eq!(out.power.map(|(_, e)| e), Some(false));
    assert!(out.stop_confirm.is_none());
}

/// admin-gui.md section 3.3: the revoke dialog shows the fingerprint from the device list, and
/// "알 수 없음" only when the list has none.
#[test]
fn revoke_dialog_shows_the_fingerprint() {
    use admin_view::dialog::Dialog;
    use bridge_admin::proto::{
        DEVICES_PAGE_MAX, DeviceInput, DevicesPage, OkResult, PageLimit, ReadResult,
    };

    use crate::worker::Event;
    use crate::worker::control::{ControlEvent, ReadKind};
    use crate::worker::port::ReadReply;

    let t0 = Instant::now();
    let sent = Sent::default();
    let fp = fingerprint('F');
    for known in [true, false] {
        let mut model = model_with(&Spec::default(), t0);
        let id = uuid(0xde01);
        let records = [DeviceInput {
            device_id: &id,
            name: "Pixel",
            platform: "android",
            serial: "0a",
            device_spki_fingerprint: known.then_some(fp.as_str()),
            registered_at: 0,
            expires_at: 0,
            revoked: None,
            permissions: vec!["room.read"],
            connection_count: 0,
            last_seen: None,
        }];
        let limit = PageLimit::<DEVICES_PAGE_MAX>::new(50).unwrap();
        model.reads(true, false, t0, &sent);
        model.apply(
            Event::Control(ControlEvent::Read {
                kind: ReadKind::Devices,
                conn_no: 1,
                result: Ok(ReadReply {
                    instance_id: inst(1),
                    seq: 2,
                    read_at: t0,
                    result: ReadResult::Answered(OkResult::Devices(DevicesPage::build(
                        7, records, None, limit,
                    ))),
                    force_warning: None,
                    abandon_warning: None,
                }),
            }),
            t0,
        );
        let mut w = Window::new(Screen::Devices);
        let (_, frame) = w.settle(&mut model, None, t0);
        let open = frame.probes[&Probe::RevokeOpen];
        let (_, actions) = w.click(&mut model, None, open.rect.center(), t0);
        assert_eq!(
            actions,
            vec![UiAction::OpenRevoke {
                device_id: DeviceId::parse(&id).unwrap(),
                fingerprint: known.then(|| fp.clone()),
            }]
        );
        act_all(&mut model, actions, t0, &sent);
        let Some(Dialog::Revoke(d)) = model.vm.dialog() else {
            panic!("no revoke dialog")
        };
        let line = admin_view::text::fingerprint_line(d.fingerprint.as_deref());
        if known {
            assert!(line.contains(&fp), "{line}");
            assert!(!line.contains("알 수 없음"), "{line}");
        } else {
            assert!(line.contains("알 수 없음"), "{line}");
        }
        let (_, frame) = w.settle(&mut model, None, t0);
        assert!(frame.probes.contains_key(&Probe::RevokeConfirm));
    }
    assert_eq!(sent.changes(), 0);
}

#[test]
fn devices_pages_restart_when_the_revision_changes() {
    use bridge_admin::proto::{
        DEVICES_PAGE_MAX, DeviceInput, DevicesPage, OkResult, PageLimit, ReadResult,
    };

    use crate::worker::Event;
    use crate::worker::control::{ControlEvent, ReadKind};
    use crate::worker::port::ReadReply;

    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    let ids: Vec<String> = (1..=60).map(|n| uuid(0xde00 + n)).collect();
    let page = |revision: u64, after: Option<DeviceId>| {
        let records = ids.iter().map(|id| DeviceInput {
            device_id: id,
            name: "Pixel",
            platform: "android",
            serial: "0a",
            device_spki_fingerprint: None,
            registered_at: 0,
            expires_at: 0,
            revoked: None,
            permissions: vec!["room.read"],
            connection_count: 0,
            last_seen: None,
        });
        let limit = PageLimit::<DEVICES_PAGE_MAX>::new(50).unwrap();
        Event::Control(ControlEvent::Read {
            kind: ReadKind::Devices,
            conn_no: 1,
            result: Ok(ReadReply {
                instance_id: inst(1),
                seq: 2,
                read_at: t0,
                result: ReadResult::Answered(OkResult::Devices(DevicesPage::build(
                    revision, records, after, limit,
                ))),
                force_warning: None,
                abandon_warning: None,
            }),
        })
    };
    let pages = |sent: &Sent| {
        sent.cmds
            .borrow()
            .iter()
            .filter_map(|c| match c {
                ControlCmd::DevicesPage { after } => Some(*after),
                _ => None,
            })
            .collect::<Vec<_>>()
    };

    model.reads(true, false, t0, &sent);
    model.reads(true, false, t0, &sent);
    assert_eq!(pages(&sent), vec![None], "one read at a time");
    model.apply(page(7, None), t0);
    assert_eq!(model.devices.items.len(), 50);
    let next = model.devices.next_after.expect("a second page");
    model.act(UiAction::DevicesMore, t0, &sent);
    assert_eq!(pages(&sent), vec![None, Some(next)]);
    // The second page has another revision: the list is read from the start.
    model.apply(page(8, Some(next)), t0);
    model.reads(true, false, t0, &sent);
    assert_eq!(pages(&sent), vec![None, Some(next), None]);
    model.apply(page(7, None), t0);
    model.act(UiAction::DevicesMore, t0, &sent);
    model.apply(page(7, Some(next)), t0);
    assert_eq!(model.devices.items.len(), 60);
    assert!(model.devices.next_after.is_none());
    // Nothing more while the revision stays.
    model.reads(true, false, t0, &sent);
    assert_eq!(pages(&sent).len(), 4);
    assert_eq!(sent.changes(), 0);
}

// ------------------------------------------------------------------ configuration screens

fn room_page() -> bridge_admin::proto::RoomsPage {
    use bridge_admin::proto::{Bounded, DisplayName, ProfileId, ProfileKind, RoomId, RoomView};
    bridge_admin::proto::RoomsPage {
        items: Bounded::new(vec![RoomView {
            room_id: RoomId::new(format!("room-{}", "ab".repeat(16))).unwrap(),
            name: DisplayName::new("운영 DB").unwrap(),
            kind: ProfileKind::Db,
            profile_id: ProfileId::new(format!("prof-{}", "cd".repeat(16))).unwrap(),
            creator_device_id: DeviceId::parse(&uuid(0xd1)).unwrap(),
            session: false,
        }])
        .unwrap(),
        omitted: 0,
    }
}

/// Rows read from another daemon run are drawn disabled, and their dialog never opens; the
/// same rows from the shown run can be acted on.
#[test]
fn rows_of_another_run_are_disabled_and_open_nothing() {
    use admin_view::config::ConfigTarget;
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    model.config.rooms.page = Some(room_page());
    model.config.rooms.instance = Some(inst(2));
    let mut w = Window::new(Screen::Rooms);
    let (_, frame) = w.settle(&mut model, None, t0);
    let row = frame.probes[&Probe::ConfigRow];
    assert!(!row.enabled, "a row of another run");
    let (_, actions) = w.click(&mut model, None, row.rect.center(), t0);
    assert!(actions.is_empty(), "{actions:?}");
    let room = &room_page().items.as_slice()[0].clone();
    let stale = ConfigTarget::room_remove(room, Some(inst(2)));
    model.act(UiAction::OpenConfig(Box::new(stale)), t0, &sent);
    assert!(model.vm.dialog().is_none(), "no dialog for another run");

    model.config.rooms.instance = Some(inst(1));
    let (_, frame) = w.settle(&mut model, None, t0);
    let row = frame.probes[&Probe::ConfigRow];
    assert!(row.enabled);
    let (_, actions) = w.click(&mut model, None, row.rect.center(), t0);
    act_all(&mut model, actions, t0, &sent);
    assert!(matches!(
        model.vm.dialog(),
        Some(admin_view::dialog::Dialog::Config(_))
    ));
    assert_eq!(sent.changes(), 0);
}

/// The approval code's field is masked, and egui's state of it (with its undo history) is
/// gone once the dialog is cancelled; the next dialog has a field of its own.
#[test]
fn the_code_field_is_forgotten_when_its_dialog_goes() {
    use admin_view::config::{ConfigTarget, Zeroizing};
    use bridge_admin::proto::{ApprovalKeyStatus, ApprovalKeyView, Fingerprint, UnixTime};
    use eframe::egui::text_edit::TextEditState;
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    let key = ApprovalKeyView {
        device_id: DeviceId::parse(&uuid(0xd1)).unwrap(),
        key_fingerprint: Fingerprint::new(fingerprint('K')).unwrap(),
        status: ApprovalKeyStatus::Pending,
        enrolled_at: UnixTime::from_seconds(1_767_225_600),
    };
    let open = |model: &mut Model| {
        let target = ConfigTarget::approval_approve(&key, Some(inst(1))).unwrap();
        model.act(UiAction::OpenConfig(Box::new(target)), t0, &sent);
    };
    let mut w = Window::new(Screen::ApprovalKeys);
    open(&mut model);
    model.act(
        UiAction::SetConfigTyped(0, Zeroizing::new("042137".into())),
        t0,
        &sent,
    );
    let (_, frame) = w.settle(&mut model, None, t0);
    let field = frame.probes[&Probe::ConfigInput].id;
    let state = |w: &Window| w.ctx.data_mut(|d| d.get_persisted::<TextEditState>(field));
    assert!(state(&w).is_some(), "drawn");
    let cancel = frame.probes[&Probe::ConfigCancel].rect.center();
    let (_, actions) = w.click(&mut model, None, cancel, t0);
    act_all(&mut model, actions, t0, &sent);
    assert!(model.vm.dialog().is_none());
    w.run(&mut model, None, Vec::new(), t0);
    assert!(state(&w).is_none(), "egui forgot the field");
    open(&mut model);
    let (_, frame) = w.settle(&mut model, None, t0);
    assert_ne!(frame.probes[&Probe::ConfigInput].id, field, "a new field");
    match model.vm.dialog() {
        Some(admin_view::dialog::Dialog::Config(d)) => assert_eq!(d.typed(0), ""),
        other => panic!("{other:?}"),
    }
}

/// The profile form closes once its creation is saved; while the change is in flight the
/// screen takes no other.
#[test]
fn the_profile_form_closes_once_saved() {
    use crate::worker::Event;
    use crate::worker::control::{ChangeReport, ControlEvent};
    use admin_view::config::{ConfigChange, ConfigTarget};
    use admin_view::convert::ChangeOutcome;
    use admin_view::profile_form::ProfileForm;
    use bridge_admin::proto::{
        ActionState, ConfigDone, ConfigSave, ConfigSaved, DbDialect, OkResult, ProfileId,
        ProfileKind, ProfileRef,
    };
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    let mut w = Window::new(Screen::Profiles);
    let mut form = ProfileForm::new(ProfileKind::Ssh, DbDialect::Mysql);
    form.user = "deploy".into();
    form.host = "srv.example".into();
    w.state.config.form = Some(form.clone());
    let spec = form.validate().unwrap();
    let id = model
        .dispatch(
            Intent::Change(ChangeIntent::Config {
                instance_id: inst(1),
                change: ConfigChange::ProfileCreate(spec),
            }),
            &sent,
        )
        .expect("an action");
    // In flight: no new change on this screen.
    assert!(model.config_busy(admin_view::config::ConfigScreen::Profiles));
    let target = ConfigTarget::profile_save(&form).unwrap();
    model.act(UiAction::OpenConfig(Box::new(target)), t0, &sent);
    assert!(model.vm.dialog().is_none(), "busy");
    w.settle(&mut model, None, t0);
    assert!(w.state.config.form.is_some(), "kept while in flight");
    let saved = OkResult::ConfigSaved(ConfigSaved {
        change: ConfigDone::ProfileCreated(ProfileRef {
            profile_id: ProfileId::new(format!("prof-{}", "1".repeat(32))).unwrap(),
        }),
        save: ConfigSave::Saved,
    });
    model.apply(
        Event::Control(ControlEvent::Change {
            id,
            report: ChangeReport::Change(
                ChangeOutcome::Answered {
                    ok: saved,
                    earlier_unknown: false,
                    instance_id: inst(1),
                    seq: 2,
                    force_warning: None,
                },
                ActionState::Answered,
            ),
        }),
        t0,
    );
    w.settle(&mut model, None, t0);
    assert!(w.state.config.form.is_none(), "closed once saved");
    assert!(!model.config_busy(admin_view::config::ConfigScreen::Profiles));
}

/// At the smallest window (720×480), with long start lines in the banner, the abandon
/// dialog's buttons stay inside the window and clear of the lock button: the banner's lines
/// scroll inside a capped height. (They may cover the foot strip, which is drawn below.)
#[test]
fn abandon_dialog_buttons_fit_the_smallest_window_with_long_start_lines() {
    let t0 = Instant::now();
    let (screen, phrase) = abandon_screen(t0);
    let mut model = model_with(&Spec::default(), t0);
    let mut w = Window::new(Screen::Status);
    w.size = vec2(720.0, 480.0);
    w.start_lines = vec![
        (admin_view::text::start_exited(Some(7), None), true),
        (admin_view::text::START_HOW_TO_SEE_WHY.to_owned(), false),
        (admin_view::text::start_exited(None, None), true),
        (admin_view::text::START_NO_BREAKAWAY.to_owned(), true),
    ];
    w.abandon = Some((screen, phrase.clone(), phrase));
    let (out, frame) = w.settle(&mut model, None, t0);
    let window = Rect::from_min_size(Pos2::ZERO, w.size);
    for probe in [Probe::AbandonConfirm, Probe::AbandonCancel] {
        let r = frame.probes[&probe].rect;
        assert!(
            window.contains_rect(r),
            "{probe:?} off screen: {r:?}, content {:?}",
            out.content_rect
        );
        assert!(
            !r.intersects(out.lock_rect),
            "{probe:?} over the lock button: {r:?}"
        );
    }
    assert!(window.contains_rect(out.lock_rect));
}

/// L2: a `room.create` change or a network save whose result is unclear (`configSaveUnknown`)
/// leaves its screen busy, but a change that only tightens may be sent again: the removal, or
/// access off. Giving the permission or turning access on stays held back. An answer
/// `configSaved` for the same setting clears it.
#[test]
fn an_unclear_permission_or_network_save_can_be_tightened_again() {
    use crate::worker::Event;
    use crate::worker::control::{ChangeReport, ControlEvent};
    use admin_view::config::{ConfigChange, ConfigScreen};
    use admin_view::convert::ChangeOutcome;
    use bridge_admin::proto::{
        ActionState, AttemptProblem, ConfigDone, ConfigSave, ConfigSaved, DevicePermissionSet,
        ErrorCode, GrantablePermission, NetworkSpec, OkResult, Refusal,
    };
    use bridge_admin::transport::LastAttempt;
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    let device = DeviceId::parse(&uuid(0xa1)).unwrap();
    let permission = |granted| DevicePermissionSet {
        device_id: device,
        permission: GrantablePermission::RoomCreate,
        granted,
    };
    let send = |model: &mut Model, change| {
        model
            .dispatch(
                Intent::Change(ChangeIntent::Config {
                    instance_id: inst(1),
                    change,
                }),
                &sent,
            )
            .expect("an action")
    };
    let unclear = || {
        ChangeReport::Change(
            ChangeOutcome::Unconfirmed(LastAttempt::Unclear(AttemptProblem::Refusal(
                Refusal::Error(ErrorCode::ConfigSaveUnknown),
            ))),
            ActionState::Unconfirmed,
        )
    };
    let saved = |change| {
        ChangeReport::Change(
            ChangeOutcome::Answered {
                ok: OkResult::ConfigSaved(ConfigSaved {
                    change,
                    save: ConfigSave::Saved,
                }),
                earlier_unknown: false,
                instance_id: inst(1),
                seq: 2,
                force_warning: None,
            },
            ActionState::Answered,
        )
    };
    let report = |model: &mut Model, id, report| {
        model.apply(Event::Control(ControlEvent::Change { id, report }), t0);
    };
    let screen = ConfigScreen::DevicePermissions;

    let id = send(
        &mut model,
        ConfigChange::DevicePermissionSet(permission(false)),
    );
    // In flight: nothing at all.
    assert!(model.config_blocks(screen, false) && model.config_blocks(screen, true));
    report(&mut model, id, unclear());
    assert!(model.config_busy(screen));
    assert!(model.permission_unclear(device, Some(inst(1))));
    assert!(
        !model.permission_unclear(device, Some(inst(2))),
        "another run"
    );
    assert!(!model.config_blocks(screen, false), "taking it again");
    assert!(model.config_blocks(screen, true), "never giving it");
    // Sent again and saved: known again.
    let again = send(
        &mut model,
        ConfigChange::DevicePermissionSet(permission(false)),
    );
    report(
        &mut model,
        again,
        saved(ConfigDone::DevicePermissionSet(permission(false))),
    );
    assert!(!model.permission_unclear(device, Some(inst(1))));
    assert!(!model.config_blocks(screen, true));

    // Unclear for this device, then a saved change for another one: the newest record is
    // settled, but giving stays held back until this device's removal is confirmed.
    let id = send(
        &mut model,
        ConfigChange::DevicePermissionSet(permission(false)),
    );
    report(&mut model, id, unclear());
    let other = DevicePermissionSet {
        device_id: DeviceId::parse(&uuid(0xb2)).unwrap(),
        permission: GrantablePermission::RoomCreate,
        granted: false,
    };
    let id = send(&mut model, ConfigChange::DevicePermissionSet(other.clone()));
    report(
        &mut model,
        id,
        saved(ConfigDone::DevicePermissionSet(other)),
    );
    assert!(model.permission_unclear(device, Some(inst(1))));
    assert!(model.config_blocks(screen, true), "still unclear");
    assert!(!model.config_blocks(screen, false));
    let id = send(
        &mut model,
        ConfigChange::DevicePermissionSet(permission(false)),
    );
    report(
        &mut model,
        id,
        saved(ConfigDone::DevicePermissionSet(permission(false))),
    );
    assert!(!model.config_blocks(screen, true));

    // The network: the same, for access off.
    let screen = ConfigScreen::Network;
    let on = NetworkSpec {
        server_name: None,
        lan_access: true,
        lan_address: Some(bridge_admin::proto::LanAddress::new("192.168.0.10").unwrap()),
        service_port: 18443,
        pairing_port: 18444,
        external_access: false,
        external_host: None,
    };
    let id = send(&mut model, ConfigChange::NetworkSet(on));
    report(&mut model, id, unclear());
    assert!(model.network_unclear(Some(inst(1))));
    assert!(!model.config_blocks(screen, false));
    assert!(model.config_blocks(screen, true));
}

/// Internet access turned on with its word: the firewall step (Windows) is asked for once, and
/// only after the save is confirmed on disk. A refused save asks for nothing. The model itself
/// runs nothing: the app takes `firewall_due` (never in tests).
#[test]
fn a_confirmed_network_save_asks_for_the_firewall_step_once() {
    use crate::worker::Event;
    use crate::worker::control::{ChangeReport, ControlEvent};
    use admin_view::config::{ConfigChange, ConfigTarget, NetworkForm};
    use admin_view::convert::ChangeOutcome;
    use bridge_admin::firewall::FirewallStep;
    use bridge_admin::proto::{
        ActionState, Bounded, ConfigDone, ConfigSave, ConfigSaved, Empty, ErrorCode, LanAddress,
        NetworkRunning, NetworkSpec, NetworkView, OkResult, Refusal,
    };
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    let off = NetworkSpec {
        server_name: None,
        lan_access: false,
        lan_address: None,
        service_port: 18443,
        pairing_port: 18444,
        external_access: false,
        external_host: None,
    };
    let view = NetworkView {
        saved: off,
        candidates: Bounded::new(vec![LanAddress::new("192.168.0.10").unwrap()]).unwrap(),
        running: NetworkRunning::LoopbackOnly(Empty {}),
        service_port: 18443,
        pairing_port: 18444,
        restart_needed: false,
    };
    let mut form = NetworkForm::from_saved(&view.saved);
    form.external_access = true;
    form.external_host = "home.example.net".into();
    let confirm = |model: &mut Model| {
        let target = ConfigTarget::network_set(&form, &view, Some(inst(1))).unwrap();
        model.act(UiAction::OpenConfig(Box::new(target)), t0, &sent);
        model.act(
            UiAction::SetConfigTyped(0, admin_view::text::EXTERNAL_WORD.to_owned().into()),
            t0,
            &sent,
        );
        model.act(UiAction::ConfirmConfig, t0, &sent);
        match sent.cmds.borrow().last() {
            Some(ControlCmd::Change {
                id,
                intent:
                    ChangeIntent::Config {
                        change: ConfigChange::NetworkSet(spec),
                        ..
                    },
            }) => (*id, spec.clone()),
            other => panic!("{other:?}"),
        }
    };
    let answer = |ok| {
        ChangeReport::Change(
            ChangeOutcome::Answered {
                ok,
                earlier_unknown: false,
                instance_id: inst(1),
                seq: 2,
                force_warning: None,
            },
            ActionState::Answered,
        )
    };
    let (id, spec) = confirm(&mut model);
    assert!(
        model.firewall_due.is_none(),
        "not before the save is on disk"
    );
    model.apply(
        Event::Control(ControlEvent::Change {
            id,
            report: answer(OkResult::ConfigSaved(ConfigSaved {
                change: ConfigDone::NetworkSaved(spec),
                save: ConfigSave::Saved,
            })),
        }),
        t0,
    );
    assert_eq!(
        model.firewall_due.take(),
        Some(FirewallStep::Allow {
            service_port: 18443,
            pairing_port: 18444
        })
    );
    // A save that was refused asks for nothing.
    let (id, _) = confirm(&mut model);
    model.apply(
        Event::Control(ControlEvent::Change {
            id,
            report: ChangeReport::Change(
                ChangeOutcome::NotRun(Refusal::Error(ErrorCode::InvalidSetting)),
                ActionState::Answered,
            ),
        }),
        t0,
    );
    assert!(model.firewall_due.is_none());
}

// ------------------------------------------------------------------ AI CLI profiles (S5b)

fn exec_view(state: bridge_admin::proto::ExecState) -> bridge_admin::proto::ExecProfileView {
    use bridge_admin::proto::{
        Bounded, DisplayName, ExecAccess, ExecApproval, ExecClass, ExecDetectors, ExecPath,
        ExecProfileId, ExecProfileView, ExecPty, ExecReadiness, ExecState, HashPrefix,
        ReapprovalCode, SafeU64, Sha256Hex,
    };
    let reasons = match state {
        ExecState::NeedsReapproval => vec![ReapprovalCode::FileHash],
        ExecState::Approved | ExecState::Disabled => vec![],
    };
    ExecProfileView {
        profile_id: ExecProfileId::new(format!("exec-{}", "1".repeat(32))).unwrap(),
        name: DisplayName::new("코드 도우미").unwrap(),
        class: ExecClass::Cli,
        requested_path: ExecPath::new(r"C:\Tools\ai.exe").unwrap(),
        canonical_path: ExecPath::new(r"C:\Tools\ai.exe").unwrap(),
        file_sha256_prefix: HashPrefix::new("0123456789ab").unwrap(),
        file_size: SafeU64::new(4096).unwrap(),
        state,
        reapproval_reasons: Bounded::new(reasons).unwrap(),
        partial_check: false,
        entry_files: Bounded::new(vec![]).unwrap(),
        args: Bounded::new(vec![]).unwrap(),
        resume_args: None,
        cwd_choices: Bounded::new(vec![ExecPath::new(r"C:\Work").unwrap()]).unwrap(),
        cwd_labels: Bounded::new(vec![]).unwrap(),
        env_set: Bounded::new(vec![]).unwrap(),
        env_pass: Bounded::new(vec![]).unwrap(),
        access: ExecAccess::Workdir,
        approval: ExecApproval {
            sign_allow: true,
            detectors: ExecDetectors::Basic,
            interaction_ttl_sec: 300,
        },
        readiness: ExecReadiness::UserConfirm,
        pty_default: ExecPty {
            rows: 40,
            cols: 100,
        },
        digest: Sha256Hex::new(format!("sha256:{}", "d".repeat(64))).unwrap(),
    }
}

fn exec_page(items: Vec<bridge_admin::proto::ExecProfileView>) -> admin_view::config::ExecPages {
    admin_view::config::ExecPages {
        items,
        omitted: 0,
        more: None,
    }
}

/// The screen is a menu entry of its own, its rows are drawn disabled for another run, and its
/// buttons only open dialogs: the click sends nothing.
#[test]
fn the_ai_cli_screen_opens_dialogs_and_sends_nothing() {
    use admin_view::dialog::Dialog;
    use bridge_admin::proto::ExecState;
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    assert_eq!(
        Screen::ExecProfiles.config_screen(),
        Some(admin_view::config::ConfigScreen::ExecProfiles)
    );
    model.config.exec_profiles.page = Some(exec_page(vec![exec_view(ExecState::NeedsReapproval)]));
    model.config.exec_profiles.instance = Some(inst(2));
    let mut w = Window::new(Screen::ExecProfiles);
    let (_, frame) = w.settle(&mut model, None, t0);
    let button = frame.probes[&Probe::ConfigRow];
    assert!(!button.enabled, "a row of another run");

    model.config.exec_profiles.instance = Some(inst(1));
    let (_, frame) = w.settle(&mut model, None, t0);
    let button = frame.probes[&Probe::ConfigRow];
    assert!(button.enabled);
    let (_, actions) = w.click(&mut model, None, button.rect.center(), t0);
    act_all(&mut model, actions, t0, &sent);
    match model.vm.dialog() {
        Some(Dialog::Config(d)) => {
            assert_eq!(d.title(), "AI CLI 프로필 재승인");
            assert!(d.lines().join("\n").contains("실행 파일 내용이 바뀜"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(sent.changes(), 0, "opening a dialog sends nothing");
}

/// The form closes once a registration is saved; a review that answers the registration opens
/// its dialog; the word and the review's digest go back with the same command; a review that
/// comes after that says the content changed.
#[test]
fn a_review_opens_its_dialog_and_is_confirmed_with_the_word() {
    use crate::worker::Event;
    use crate::worker::control::{ChangeReport, ControlEvent};
    use admin_view::config::{ConfigChange, ConfigScreen, ConfigTarget};
    use admin_view::convert::ChangeOutcome;
    use admin_view::dialog::Dialog;
    use admin_view::exec_profile::ExecForm;
    use bridge_admin::proto::{
        ActionState, Bounded, ConfigDone, ConfigSave, ConfigSaved, ConfirmText, DisplayName,
        EXEC_SHELL_WORD, EnvName, EnvValue, ExecApproval, ExecArg, ExecClass, ExecDetectors,
        ExecEnvVar, ExecPath, ExecProfileRef, ExecProfileReview, ExecPty, ExecReadiness,
        ExecReviewAction, OkResult, SafeU64, Sha256Hex,
    };
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    let mut w = Window::new(Screen::ExecProfiles);
    let mut form = ExecForm::new();
    form.name = "셸".into();
    form.path = r"C:\Windows\System32\cmd.exe".into();
    // No working folder: the form has no such input any more.
    w.state.config.exec_form = Some(form.clone());
    let sha = |c: char| Sha256Hex::new(format!("sha256:{}", c.to_string().repeat(64))).unwrap();
    let review = || ExecProfileReview {
        action: ExecReviewAction::Create,
        profile_id: None,
        name: DisplayName::new("셸").unwrap(),
        class: ExecClass::Shell,
        partial_check: false,
        requested_path: ExecPath::new(r"C:\Windows\System32\cmd.exe").unwrap(),
        canonical_path: ExecPath::new(r"C:\Windows\System32\cmd.exe").unwrap(),
        file_sha256: sha('b'),
        file_size: SafeU64::new(300_000).unwrap(),
        old_canonical_path: None,
        old_file_sha256: None,
        cwd_choices: Bounded::new(vec![]).unwrap(),
        entry_files: Bounded::new(vec![]).unwrap(),
        loosenings: Bounded::new(vec![]).unwrap(),
        args: Bounded::new(vec![
            ExecArg::new("--model").unwrap(),
            ExecArg::new("fast mode").unwrap(),
        ])
        .unwrap(),
        resume_args: Some(Bounded::new(vec![ExecArg::new("--resume").unwrap()]).unwrap()),
        env_set: Bounded::new(vec![ExecEnvVar {
            name: EnvName::new("LANG_MODE").unwrap(),
            value: EnvValue::new("ko").unwrap(),
        }])
        .unwrap(),
        env_pass: Bounded::new(vec![EnvName::new("API_KEY").unwrap()]).unwrap(),
        approval: ExecApproval {
            sign_allow: false,
            detectors: ExecDetectors::Off,
            interaction_ttl_sec: 123,
        },
        readiness: ExecReadiness::FirstOutput,
        pty_default: ExecPty {
            rows: 33,
            cols: 111,
        },
        truncated: false,
        reapproval_reasons: Bounded::new(vec![]).unwrap(),
        word: ConfirmText::new(EXEC_SHELL_WORD).unwrap(),
        review: sha('c'),
    };
    let answer = |ok| {
        ChangeReport::Change(
            ChangeOutcome::Answered {
                ok,
                earlier_unknown: false,
                instance_id: inst(1),
                seq: 2,
                force_warning: None,
            },
            ActionState::Answered,
        )
    };

    // The form's dialog: `yes`, then the first send (no confirmation).
    let target = ConfigTarget::exec_save(&form).unwrap();
    model.act(UiAction::OpenConfig(Box::new(target)), t0, &sent);
    model.act(
        UiAction::SetConfigTyped(0, "yes".to_owned().into()),
        t0,
        &sent,
    );
    model.act(UiAction::ConfirmConfig, t0, &sent);
    assert_eq!(sent.changes(), 1);
    let first_id = match sent.cmds.borrow().last() {
        Some(ControlCmd::Change {
            id,
            intent:
                ChangeIntent::Config {
                    change: ConfigChange::ExecProfileCreate(c),
                    ..
                },
        }) => {
            assert!(c.confirm.is_none());
            *id
        }
        other => panic!("{other:?}"),
    };
    assert!(model.config_busy(ConfigScreen::ExecProfiles), "in flight");

    // The review: nothing was changed; its dialog opens and the form stays.
    model.apply(
        Event::Control(ControlEvent::Change {
            id: first_id,
            report: answer(OkResult::ExecProfileReview(review())),
        }),
        t0,
    );
    w.settle(&mut model, None, t0);
    assert!(
        w.state.config.exec_form.is_some(),
        "kept: nothing was saved"
    );
    match model.vm.dialog() {
        Some(Dialog::Config(d)) => {
            assert_eq!(d.title(), "AI CLI 프로필 등록 확인");
            assert!(d.warnings().iter().any(|l| l.contains("명령으로 실행")));
            assert!(
                !d.warnings()
                    .iter()
                    .any(|l| l.contains("내용이 바뀌었습니다"))
            );
        }
        other => panic!("{other:?}"),
    }
    // A wrong word sends nothing; the exact one sends the same command with the confirmation.
    model.act(
        UiAction::SetConfigTyped(0, "셸실행".to_owned().into()),
        t0,
        &sent,
    );
    model.act(UiAction::ConfirmConfig, t0, &sent);
    assert_eq!(sent.changes(), 1);
    model.act(
        UiAction::SetConfigTyped(0, EXEC_SHELL_WORD.to_owned().into()),
        t0,
        &sent,
    );
    model.act(UiAction::ConfirmConfig, t0, &sent);
    assert_eq!(sent.changes(), 2);
    let second_id = match sent.cmds.borrow().last() {
        Some(ControlCmd::Change {
            id,
            intent:
                ChangeIntent::Config {
                    change: ConfigChange::ExecProfileCreate(c),
                    ..
                },
        }) => {
            let confirm = c.confirm.as_ref().expect("the confirmation");
            assert_eq!(confirm.word.as_str(), EXEC_SHELL_WORD);
            assert_eq!(confirm.review, sha('c'));
            assert_eq!(c.spec, form.validate().unwrap());
            *id
        }
        other => panic!("{other:?}"),
    };

    // Another review after the confirmation: the content changed, nothing is applied.
    let mut changed = review();
    changed.review = sha('d');
    model.apply(
        Event::Control(ControlEvent::Change {
            id: second_id,
            report: answer(OkResult::ExecProfileReview(changed)),
        }),
        t0,
    );
    match model.vm.dialog() {
        Some(Dialog::Config(d)) => assert!(
            d.warnings()
                .iter()
                .any(|l| l.contains("내용이 바뀌었습니다. 다시 확인하세요")),
            "{:?}",
            d.warnings()
        ),
        other => panic!("{other:?}"),
    }
    assert_eq!(sent.changes(), 2, "nothing is sent by itself");
    model.act(UiAction::CancelDialog, t0, &sent);

    // Saved: the form closes.
    let third = model
        .dispatch(
            Intent::Change(ChangeIntent::Config {
                instance_id: inst(1),
                change: ConfigChange::ExecProfileCreate(bridge_admin::proto::ExecProfileCreate {
                    spec: form.validate().unwrap(),
                    confirm: None,
                }),
            }),
            &sent,
        )
        .expect("an action");
    let saved = OkResult::ConfigSaved(ConfigSaved {
        change: ConfigDone::ExecProfileCreated(ExecProfileRef {
            profile_id: bridge_admin::proto::ExecProfileId::new(format!("exec-{}", "2".repeat(32)))
                .unwrap(),
        }),
        save: ConfigSave::Saved,
    });
    model.apply(
        Event::Control(ControlEvent::Change {
            id: third,
            report: answer(saved),
        }),
        t0,
    );
    w.settle(&mut model, None, t0);
    assert!(w.state.config.exec_form.is_none(), "closed once saved");
    assert!(model.vm.dialog().is_none(), "a saved change has no review");
}

/// "폴더 이름…" opens the label form filled from the list (sends nothing); its dialog asks
/// nothing to type and sends only the labels; once saved, the form closes.
#[test]
fn folder_labels_open_a_form_and_close_once_saved() {
    use crate::worker::Event;
    use crate::worker::control::{ChangeReport, ControlEvent};
    use admin_view::config::{ConfigChange, ConfigTarget};
    use admin_view::convert::ChangeOutcome;
    use admin_view::dialog::Dialog;
    use bridge_admin::proto::{
        ActionState, ConfigDone, ConfigSave, ConfigSaved, ExecProfileRef, ExecState, OkResult,
    };
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    model.config.exec_profiles.page = Some(exec_page(vec![exec_view(ExecState::Approved)]));
    model.config.exec_profiles.instance = Some(inst(1));
    let mut w = Window::new(Screen::ExecProfiles);
    let (_, frame) = w.settle(&mut model, None, t0);
    let button = frame.probes[&Probe::ExecLabels];
    assert!(button.enabled);
    let (_, actions) = w.click(&mut model, None, button.rect.center(), t0);
    act_all(&mut model, actions, t0, &sent);
    assert_eq!(sent.changes(), 0, "the form sends nothing");
    let form = w.state.config.exec_labels.clone().expect("the label form");
    assert_eq!(form.labels, vec![String::new()]);

    let mut form = form;
    form.labels[0] = "회사 일".into();
    let target = ConfigTarget::exec_labels(&form).unwrap();
    model.act(UiAction::OpenConfig(Box::new(target)), t0, &sent);
    match model.vm.dialog() {
        Some(Dialog::Config(d)) => {
            assert_eq!(d.title(), "작업 폴더 이름 저장");
            assert!(d.prompts().is_empty());
        }
        other => panic!("{other:?}"),
    }
    w.settle(&mut model, None, t0);
    let later = t0 + ms(400);
    w.settle(&mut model, None, later);
    model.act(UiAction::ConfirmConfig, later, &sent);
    assert_eq!(sent.changes(), 1);
    let id = match sent.cmds.borrow().last() {
        Some(ControlCmd::Change {
            id,
            intent:
                ChangeIntent::Config {
                    change: ConfigChange::ExecProfileCwdLabelsSet(s),
                    ..
                },
        }) => {
            assert_eq!(s.cwd_labels.as_slice()[0].as_str(), "회사 일");
            // The digest of the profile as listed goes with the labels.
            assert_eq!(s.expected_digest, form.profile.digest);
            *id
        }
        other => panic!("{other:?}"),
    };
    let saved = OkResult::ConfigSaved(ConfigSaved {
        change: ConfigDone::ExecProfileCwdLabelsSaved(ExecProfileRef {
            profile_id: form.profile.profile_id.clone(),
        }),
        save: ConfigSave::Saved,
    });
    model.apply(
        Event::Control(ControlEvent::Change {
            id,
            report: ChangeReport::Change(
                ChangeOutcome::Answered {
                    ok: saved,
                    earlier_unknown: false,
                    instance_id: inst(1),
                    seq: 2,
                    force_warning: None,
                },
                ActionState::Answered,
            ),
        }),
        later,
    );
    w.settle(&mut model, None, later);
    assert!(w.state.config.exec_labels.is_none(), "closed once saved");
    assert_eq!(model.exec_saved, 0, "not a profile save");
}

/// SEC-ISO-LABEL on the drawing code too: the screen's own labels never say that a profile is
/// isolated, restricted, a workspace or a sandbox.
#[test]
fn the_ai_cli_screen_code_never_says_isolated() {
    for source in [
        include_str!("config.rs"),
        include_str!("config_dialog.rs"),
        include_str!("shell.rs"),
        include_str!("mcp.rs"),
        include_str!("schedule.rs"),
    ] {
        let lower = source.to_lowercase();
        for word in ["restricted", "workspace", "제한 모드", "격리됨", "샌드박스"] {
            assert!(!lower.contains(word), "{word}");
        }
    }
}

/// Mono Dusk: the home screen's stippled head is drawn on the home screen, and never under a
/// dialog (the unlock dialog is a confirmation). With motion off it is drawn, and still.
#[test]
fn the_home_backdrop_is_never_under_a_dialog() {
    use admin_view::grain::Grain;

    let t0 = Instant::now();
    let now = t0 + ms(100);
    let home = egui::Id::unique("agettalk-home-grain");
    let backdrop = |w: &Window| w.ctx.data(|d| d.get_temp::<Grain>(home));

    let mut model = model_with(&locked(), t0);
    let mut w = Window::new(Screen::Status);
    w.settle(&mut model, None, now);
    assert!(backdrop(&w).is_some(), "no backdrop on the home screen");

    let mut w = Window::new(Screen::Status);
    w.state.shell.motion.choice = Some(false);
    w.settle(&mut model, None, now);
    let still = backdrop(&w).expect("a backdrop with motion off");
    assert!(still.is_still() && still.max_moved() == 0.0);

    // The system asks for less animation: ignored, motion stays on until the owner turns it
    // off.
    let mut w = Window::new(Screen::Status);
    w.state.shell.motion.os_reduced = true;
    w.settle(&mut model, None, now);
    assert!(crate::ui::motion::allowed(&w.ctx), "the system setting is ignored");
    assert!(backdrop(&w).is_some(), "a backdrop with the system's motion off");
    w.state.shell.motion.choice = Some(false);
    w.settle(&mut model, None, now);
    assert!(!crate::ui::motion::allowed(&w.ctx), "the owner's choice turns it off");

    let sent = Sent::default();
    model.act(UiAction::OpenUnlock, t0, &sent);
    assert_eq!(model.vm.open_dialog(), Some(DialogKind::Unlock));
    let mut w = Window::new(Screen::Status);
    w.settle(&mut model, None, now);
    assert!(backdrop(&w).is_none(), "a backdrop under the unlock dialog");
    assert_eq!(sent.changes(), 0);
}

/// L5: the backup screen has its own menu entry (on the profile screen's lists and results).
/// The summary that "파일 검사" answers is kept with the path it was asked for, a restore is
/// offered for that file only, and a finished restore drops it. Opening a screen or a dialog
/// sends nothing, and no passphrase is ever in the screen's state.
#[test]
fn the_backup_screen_keeps_the_inspected_file_until_it_is_restored() {
    use crate::worker::Event;
    use crate::worker::control::{ChangeReport, ControlEvent};
    use admin_view::config::{ConfigChange, ConfigScreen, ConfigTarget};
    use admin_view::convert::ChangeOutcome;
    use admin_view::dialog::Dialog;
    use bridge_admin::proto::{
        ActionState, BackupFileRef, BackupPassphrase, BackupProfileView, BackupRestore,
        BackupRestoredView, BackupStamp, BackupSummaryView, Bounded, ConfigDone, ConfigSave,
        ConfigSaved, OkResult, PcPath, Sha256Hex,
    };
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    assert_eq!(Screen::Backup.config_screen(), Some(ConfigScreen::Profiles));
    assert!(Screen::ALL.contains(&Screen::Backup));
    let path = if cfg!(windows) {
        r"D:\backups\a.agtbak"
    } else {
        "/backups/a.agtbak"
    };
    let summary = BackupSummaryView {
        created_at: BackupStamp::new("2026-12-08T10:00:00Z").unwrap(),
        profiles: Bounded::new(Vec::<BackupProfileView>::new()).unwrap(),
        ssh_keys: Bounded::new(Vec::new()).unwrap(),
        sha256: Sha256Hex::new(format!("sha256:{}", "ab".repeat(32))).unwrap(),
    };
    let answer = |ok: OkResult| {
        Event::Control(ControlEvent::Change {
            id: crate::worker::control::ActionId(0),
            report: ChangeReport::Change(
                ChangeOutcome::Answered {
                    ok,
                    earlier_unknown: false,
                    instance_id: inst(1),
                    seq: 2,
                    force_warning: None,
                },
                ActionState::Answered,
            ),
        })
    };
    let saved = |change| {
        OkResult::ConfigSaved(ConfigSaved {
            change,
            save: ConfigSave::Saved,
        })
    };
    let mut w = Window::new(Screen::Backup);
    w.state.config.backup_path = path.to_owned();
    // What the click of "파일 검사" leaves behind.
    w.state.config.backup_asked = Some(path.to_owned());
    let passphrase = "correct horse battery";
    let id = model
        .dispatch(
            Intent::Change(ChangeIntent::Config {
                instance_id: inst(1),
                change: ConfigChange::BackupInspect(BackupFileRef {
                    path: PcPath::new(path).unwrap(),
                    passphrase: BackupPassphrase::new(passphrase).unwrap(),
                }),
            }),
            &sent,
        )
        .expect("an action");
    let Event::Control(ControlEvent::Change { report, .. }) =
        answer(saved(ConfigDone::BackupInspected(summary.clone())))
    else {
        unreachable!()
    };
    model.apply(Event::Control(ControlEvent::Change { id, report }), t0);
    let (_, frame) = w.settle(&mut model, None, t0);
    assert!(frame.actions.is_empty());
    let (seen_path, seen) = w.state.config.backup_inspected.clone().expect("kept");
    assert_eq!(seen_path, path);
    assert_eq!(seen, summary);
    assert!(w.state.config.backup_asked.is_none());
    // The restore dialog is for exactly that file and its hash, and asks for the word.
    let target = ConfigTarget::backup_restore(path, &seen, Some(inst(1))).unwrap();
    model.act(UiAction::OpenConfig(Box::new(target)), t0, &sent);
    match model.vm.dialog() {
        Some(Dialog::Config(d)) => {
            assert_eq!(d.title(), "백업 복원");
            assert!(d.lines().join("\n").contains(summary.sha256.as_str()));
            assert_eq!(d.prompts().len(), 2, "passphrase and the word");
        }
        other => panic!("{other:?}"),
    }
    model.act(UiAction::CancelDialog, t0, &sent);
    assert_eq!(
        sent.changes(),
        1,
        "only the inspect above; the dialog sent nothing"
    );
    // A finished restore drops the summary.
    let id = model
        .dispatch(
            Intent::Change(ChangeIntent::Config {
                instance_id: inst(1),
                change: ConfigChange::BackupRestore(BackupRestore {
                    path: PcPath::new(path).unwrap(),
                    passphrase: BackupPassphrase::new(passphrase).unwrap(),
                    sha256_confirm: summary.sha256.clone(),
                }),
            }),
            &sent,
        )
        .expect("an action");
    let Event::Control(ControlEvent::Change { report, .. }) =
        answer(saved(ConfigDone::BackupRestored(BackupRestoredView {
            profiles: 1,
            ssh_keys: 0,
            skipped: 0,
        })))
    else {
        unreachable!()
    };
    model.apply(Event::Control(ControlEvent::Change { id, report }), t0);
    w.settle(&mut model, None, t0);
    assert!(w.state.config.backup_inspected.is_none());
}

// ------------------------------------------------------------------ G6: AI chat settings

/// The menu has the AI chat settings screen, which draws without sending anything.
#[test]
fn the_ai_chat_screen_is_in_the_menu_and_sends_nothing() {
    use admin_view::config::ConfigScreen;
    assert!(Screen::ALL.contains(&Screen::AiChat));
    assert_eq!(Screen::AiChat.config_screen(), Some(ConfigScreen::AiChat));
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    let mut w = Window::new(Screen::AiChat);
    let (_, frame) = w.settle(&mut model, None, t0);
    assert!(frame.actions.is_empty());
    // The root button waits for the list and a valid path.
    assert_eq!(sent.changes(), 0);
    // The profile screen draws its agent area (no agents listed yet) too.
    let mut w = Window::new(Screen::ExecProfiles);
    let (_, frame) = w.settle(&mut model, None, t0);
    assert!(frame.actions.is_empty());
}

/// The root change: the first send has no confirmation; the review's dialog needs the exact
/// word; the word and the digest go back with the same command; once saved, the typed path goes.
#[test]
fn a_root_change_is_sent_twice_and_the_word_decides() {
    use crate::worker::Event;
    use crate::worker::control::{ChangeReport, ControlEvent};
    use admin_view::config::{ConfigChange, ConfigTarget};
    use admin_view::convert::ChangeOutcome;
    use admin_view::dialog::Dialog;
    use bridge_admin::proto::{
        AI_ROOT_WORD, ActionState, AiRootReview, AiRootWarning, AiSettingsView, Bounded,
        ConfigDone, ConfigSave, ConfigSaved, ConfirmText, ExecPath, OkResult, SafeU64, Sha256Hex,
    };
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    let mut w = Window::new(Screen::AiChat);
    let root = if cfg!(windows) { r"D:\ai" } else { "/ai" };
    w.state.config.ai_root_path = root.to_owned();
    let view = AiSettingsView {
        root_path: None,
        revision: SafeU64::new(0).unwrap(),
    };
    let target = ConfigTarget::ai_root_set(root, &view, Some(inst(1))).unwrap();
    model.act(UiAction::OpenConfig(Box::new(target)), t0, &sent);
    w.settle(&mut model, None, t0);
    let later = t0 + ms(400);
    w.settle(&mut model, None, later);
    model.act(UiAction::ConfirmConfig, later, &sent);
    assert_eq!(sent.changes(), 1);
    let first_id = match sent.cmds.borrow().last() {
        Some(ControlCmd::Change {
            id,
            intent:
                ChangeIntent::Config {
                    change: ConfigChange::AiSettingsSet(s),
                    ..
                },
        }) => {
            assert!(s.confirm.is_none(), "the first send only asks for a check");
            *id
        }
        other => panic!("{other:?}"),
    };
    let sha = Sha256Hex::new(format!("sha256:{}", "e".repeat(64))).unwrap();
    let review = AiRootReview {
        root_path: ExecPath::new(root).unwrap(),
        warnings: Bounded::new(vec![AiRootWarning::CanonicalDiffers]).unwrap(),
        running_lanes: 1,
        lanes_end: true,
        word: ConfirmText::new(AI_ROOT_WORD).unwrap(),
        review: sha.clone(),
    };
    let answer = |ok| {
        ChangeReport::Change(
            ChangeOutcome::Answered {
                ok,
                earlier_unknown: false,
                instance_id: inst(1),
                seq: 2,
                force_warning: None,
            },
            ActionState::Answered,
        )
    };
    model.apply(
        Event::Control(ControlEvent::Change {
            id: first_id,
            report: answer(OkResult::AiRootReview(review)),
        }),
        later,
    );
    match model.vm.dialog() {
        Some(Dialog::Config(d)) => {
            assert_eq!(d.title(), "AI 루트 폴더 변경 확인");
            assert_eq!(d.prompts().len(), 1);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(w.state.config.ai_root_path, root, "kept: nothing was saved");
    // A wrong word sends nothing.
    model.act(
        UiAction::SetConfigTyped(0, "루트변경".to_owned().into()),
        later,
        &sent,
    );
    model.act(UiAction::ConfirmConfig, later, &sent);
    assert_eq!(sent.changes(), 1);
    model.act(
        UiAction::SetConfigTyped(0, AI_ROOT_WORD.to_owned().into()),
        later,
        &sent,
    );
    model.act(UiAction::ConfirmConfig, later, &sent);
    assert_eq!(sent.changes(), 2);
    let second_id = match sent.cmds.borrow().last() {
        Some(ControlCmd::Change {
            id,
            intent:
                ChangeIntent::Config {
                    change: ConfigChange::AiSettingsSet(s),
                    ..
                },
        }) => {
            let c = s.confirm.as_ref().expect("the confirmation");
            assert_eq!(c.word.as_str(), AI_ROOT_WORD);
            assert_eq!(c.review, sha);
            *id
        }
        other => panic!("{other:?}"),
    };
    let saved = OkResult::ConfigSaved(ConfigSaved {
        change: ConfigDone::AiSettingsSaved(bridge_admin::proto::AiSettingsSaved {
            revision: SafeU64::new(1).unwrap(),
            root_changed: true,
            lanes_ended: 1,
        }),
        save: ConfigSave::Saved,
    });
    model.apply(
        Event::Control(ControlEvent::Change {
            id: second_id,
            report: answer(saved),
        }),
        later,
    );
    w.settle(&mut model, None, later);
    assert!(w.state.config.ai_root_path.is_empty(), "closed once saved");
}

/// A refusal of the root is shown in words and opens no dialog.
#[test]
fn a_refused_root_opens_no_dialog() {
    use crate::worker::Event;
    use crate::worker::control::{ChangeReport, ControlEvent};
    use admin_view::config::{ConfigChange, ConfigTarget};
    use admin_view::convert::ChangeOutcome;
    use bridge_admin::proto::{
        ActionState, AiRootForbidden, AiRootRefusal, AiRootRefused, AiSettingsView, OkResult,
        SafeU64,
    };
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    let mut w = Window::new(Screen::AiChat);
    let root = if cfg!(windows) { r"C:\" } else { "/" };
    let view = AiSettingsView {
        root_path: None,
        revision: SafeU64::new(0).unwrap(),
    };
    let target = ConfigTarget::ai_root_set(root, &view, Some(inst(1))).unwrap();
    model.act(UiAction::OpenConfig(Box::new(target)), t0, &sent);
    w.settle(&mut model, None, t0);
    let later = t0 + ms(400);
    w.settle(&mut model, None, later);
    model.act(UiAction::ConfirmConfig, later, &sent);
    let id = match sent.cmds.borrow().last() {
        Some(ControlCmd::Change {
            id,
            intent:
                ChangeIntent::Config {
                    change: ConfigChange::AiSettingsSet(_),
                    ..
                },
        }) => *id,
        other => panic!("{other:?}"),
    };
    model.apply(
        Event::Control(ControlEvent::Change {
            id,
            report: ChangeReport::Change(
                ChangeOutcome::Answered {
                    ok: OkResult::AiRootRefused(AiRootRefused {
                        reason: AiRootRefusal::RootForbidden,
                        forbidden: Some(AiRootForbidden::Home),
                    }),
                    earlier_unknown: false,
                    instance_id: inst(1),
                    seq: 2,
                    force_warning: None,
                },
                ActionState::Answered,
            ),
        }),
        later,
    );
    assert!(model.vm.dialog().is_none());
    assert_eq!(sent.changes(), 1);
}

/// The icon path field never reaches `Debug`, and the AI chat screen's drawing code says nothing
/// about isolation.
#[test]
fn the_ai_chat_code_never_says_isolated_and_hides_the_icon_path() {
    let state = format!(
        "{:?}",
        admin_view::ai_group::PathInput(r"D:\secret-dir\a.png".to_owned())
    );
    assert!(!state.contains("secret-dir"), "{state}");
    for src in [
        include_str!("agent_icon.rs"),
        include_str!("config.rs"),
        include_str!("shell.rs"),
    ] {
        let lower = src.to_lowercase();
        for word in ["restricted", "workspace", "제한 모드", "격리됨", "샌드박스"] {
            assert!(!lower.contains(word), "{word}");
        }
    }
}

// ------------------------------------------------------------------ MCP connection (P3g2)

mod mcp_screen {
    use std::time::Instant;

    use admin_view::config::{AiCatalogs, ConfigChange, ConfigList, ConfigScreen, ConfigTarget};
    use admin_view::convert::ChangeOutcome;
    use admin_view::dialog::Dialog;
    use bridge_admin::proto::{
        ActionState, AiAdapterKind, AiCwdPolicy, AiModelCatalog, AiParticipantState,
        AiParticipantView, AiParticipantsPage, Bounded, ConfigDone, ConfigSave, ConfigSaved,
        ConfirmText, DisplayName, ExecProfileId, MCP_DEFAULT_PORT, MCP_STATIC_TOKEN_WORD,
        McpAdapter, McpAgentView, McpConnection, McpFeature, McpFeatureView, McpGuide,
        McpGuideStep, McpLine, McpPreviewView, McpReason, McpReviewAction, McpReviewView,
        McpStaticToken, McpStaticTokenIssued, McpStatusView, McpText, ModelName, OkResult,
        ReadResult, SafeU64, Sha256Hex,
    };

    use super::{Window, act_all, inst, model_with, ms};
    use crate::model::Model;
    use crate::test_support::{Sent, Spec};
    use crate::ui::shell::Screen;
    use crate::ui::{Probe, UiAction, result_lines};
    use crate::worker::Event;
    use crate::worker::control::{ActionId, ChangeReport, ControlCmd, ControlEvent};
    use crate::worker::port::ReadReply;
    use admin_view::intent::ChangeIntent;

    const SECRET: &str = "tok_SECRETvalue-0123456789abcdefXYZ";

    fn id(c: char) -> ExecProfileId {
        ExecProfileId::new(format!("exec-{}", c.to_string().repeat(32))).unwrap()
    }

    fn sha(c: char) -> Sha256Hex {
        Sha256Hex::new(format!("sha256:{}", c.to_string().repeat(64))).unwrap()
    }

    fn agent() -> McpAgentView {
        McpAgentView {
            profile_id: id('1'),
            name: DisplayName::new("코드 도우미").unwrap(),
            adapter: McpAdapter::Claude,
            connection: McpConnection::None,
            detected_version: None,
            verified: false,
            static_token: false,
            lane_running: false,
            // Every MCP-capable CLI gets the server per lane (2026-12-11).
            lane_config: true,
            target_file: McpLine::new("~/.claude.json").unwrap(),
        }
    }

    /// A CLI that still uses its config file (not `laneConfig`): detect, preview and apply.
    fn file_agent() -> McpAgentView {
        McpAgentView {
            lane_config: false,
            ..agent()
        }
    }

    /// As this build has it: every feature off, `cli_reg_auto_apply` not built.
    fn status() -> McpStatusView {
        status_of(vec![agent()])
    }

    fn status_of(agents: Vec<McpAgentView>) -> McpStatusView {
        McpStatusView {
            features: Bounded::new(
                McpFeature::ALL
                    .iter()
                    .map(|f| McpFeatureView {
                        feature: *f,
                        built: *f != McpFeature::CliRegAutoApply,
                        owner_on: false,
                        effective: false,
                    })
                    .collect(),
            )
            .unwrap(),
            features_revision: SafeU64::new(1).unwrap(),
            port: MCP_DEFAULT_PORT,
            port_saved: false,
            settings_revision: SafeU64::new(1).unwrap(),
            verified: Bounded::new(vec![]).unwrap(),
            verified_revision: SafeU64::new(0).unwrap(),
            agents: Bounded::new(agents).unwrap(),
            omitted: 0,
        }
    }

    fn preview() -> McpPreviewView {
        McpPreviewView {
            profile_id: id('1'),
            adapter: McpAdapter::Claude,
            target_file: McpLine::new("~/.claude.json").unwrap(),
            connection: McpConnection::None,
            plan: None,
            guide: McpGuide {
                adapter: McpAdapter::Claude,
                label: McpLine::new("문서 기준, 확인되지 않음").unwrap(),
                steps: Bounded::new(vec![McpGuideStep {
                    title: McpLine::new("항목 넣기").unwrap(),
                    snippet: McpText::new("{ \"agettalk\": {} }").unwrap(),
                }])
                .unwrap(),
            },
            auto_apply: false,
            reason: Some(McpReason::FeatureOff),
        }
    }

    fn read(model: &mut Model, list: ConfigList, ok: OkResult, at: Instant) {
        model.apply(
            Event::Control(ControlEvent::Config {
                list,
                result: Ok(ReadReply {
                    instance_id: inst(1),
                    seq: 2,
                    read_at: at,
                    result: ReadResult::Answered(ok),
                    force_warning: None,
                    abandon_warning: None,
                }),
            }),
            at,
        );
    }

    fn answer(model: &mut Model, id: ActionId, ok: OkResult, at: Instant) {
        model.apply(
            Event::Control(ControlEvent::Change {
                id,
                report: ChangeReport::Change(
                    ChangeOutcome::Answered {
                        ok,
                        earlier_unknown: false,
                        instance_id: inst(1),
                        seq: 3,
                        force_warning: None,
                    },
                    ActionState::Answered,
                ),
            }),
            at,
        );
    }

    fn last_change(sent: &Sent) -> (ActionId, ConfigChange) {
        match sent.cmds.borrow().last() {
            Some(ControlCmd::Change {
                id,
                intent: ChangeIntent::Config { change, .. },
            }) => (*id, change.clone()),
            other => panic!("{other:?}"),
        }
    }

    /// The menu has the MCP screen. Opening it reads `mcpStatus` only; for a CLI that still uses
    /// its config file "감지" and "미리보기" are reads; nothing is changed; the manual guide is
    /// drawn with the preview, and "적용…" stays off while the daemon does not allow it.
    #[test]
    fn the_mcp_screen_only_reads_and_shows_the_guide() {
        assert!(Screen::ALL.contains(&Screen::Mcp));
        assert_eq!(Screen::Mcp.config_screen(), Some(ConfigScreen::Mcp));
        let t0 = Instant::now();
        let sent = Sent::default();
        let mut model = model_with(&Spec::default(), t0);
        model.config_reads(Some(ConfigScreen::Mcp), &sent);
        assert!(matches!(
            sent.cmds.borrow().as_slice(),
            [ControlCmd::ConfigList(ConfigList::McpStatus)]
        ));
        let mut w = Window::new(Screen::Mcp);
        w.size = eframe::egui::vec2(1000.0, 2400.0);
        let (_, frame) = w.settle(&mut model, None, t0);
        assert!(frame.actions.is_empty());
        read(
            &mut model,
            ConfigList::McpStatus,
            OkResult::McpStatus(status_of(vec![file_agent()])),
            t0,
        );
        let (_, frame) = w.settle(&mut model, None, t0);
        assert!(frame.actions.is_empty(), "drawing sends nothing");
        assert!(
            frame.probes[&Probe::McpFeature].enabled,
            "a feature can be turned on"
        );
        let detect = frame.probes[&Probe::McpDetect];
        assert!(detect.enabled);
        let (_, actions) = w.click(&mut model, None, detect.rect.center(), t0);
        assert!(actions.iter().any(|a| matches!(
            a,
            UiAction::ConfigRead(ConfigList::McpDetect { profile_id }) if *profile_id == id('1')
        )));
        act_all(&mut model, actions, t0, &sent);
        model.config_reads(Some(ConfigScreen::Mcp), &sent);
        assert!(
            sent.cmds
                .borrow()
                .iter()
                .any(|c| matches!(c, ControlCmd::ConfigList(ConfigList::McpDetect { .. })))
        );
        // A preview that the daemon does not allow to apply: the guide, "적용…" off.
        model.act(
            UiAction::ConfigRead(ConfigList::McpPreview {
                profile_id: id('1'),
            }),
            t0,
            &sent,
        );
        read(
            &mut model,
            ConfigList::McpPreview {
                profile_id: id('1'),
            },
            OkResult::McpPreview(preview()),
            t0,
        );
        let (_, frame) = w.settle(&mut model, None, t0);
        assert!(!frame.probes[&Probe::McpApply].enabled);
        assert!(model.config.mcp_preview.page.is_some());
        assert_eq!(sent.changes(), 0, "only reads");
    }

    /// The emergency lock: the loosening buttons are off; removing an old entry only narrows.
    #[test]
    fn the_lock_turns_off_the_loosening_buttons() {
        let t0 = Instant::now();
        let mut model = model_with(&super::locked(), t0);
        let mut old = agent();
        old.connection = McpConnection::Auto;
        model.config.mcp.page = Some(status_of(vec![old]));
        model.config.mcp.instance = Some(inst(1));
        let mut w = Window::new(Screen::Mcp);
        w.size = eframe::egui::vec2(1000.0, 2400.0);
        let (_, frame) = w.settle(&mut model, None, t0);
        assert!(
            !frame.probes[&Probe::McpFeature].enabled,
            "turning on loosens"
        );
        assert!(!frame.probes[&Probe::McpTokenIssue].enabled);
        assert!(!frame.probes[&Probe::McpVerifiedAdd].enabled);
        assert!(frame.probes[&Probe::McpRemove].enabled, "removing narrows");
    }

    /// 2026-12-11: a `laneConfig` agent's card (a claude agent here) has no "감지", "미리보기"
    /// or "적용…", and no preview section; "제거…" only when an old entry the Bridge wrote is
    /// left in its file (one added by hand gets its removal command instead). The read-only
    /// token stays.
    #[test]
    fn a_lane_config_card_has_no_apply_and_offers_removal_only_for_an_old_entry() {
        let t0 = Instant::now();
        let mut model = model_with(&Spec::default(), t0);
        model.config.mcp.instance = Some(inst(1));
        let mut w = Window::new(Screen::Mcp);
        w.size = eframe::egui::vec2(1000.0, 2400.0);
        for connection in McpConnection::ALL {
            let mut a = agent();
            a.connection = *connection;
            model.config.mcp.page = Some(status_of(vec![a]));
            let (_, frame) = w.settle(&mut model, None, t0);
            assert!(frame.actions.is_empty(), "drawing sends nothing");
            for gone in [Probe::McpDetect, Probe::McpPreview, Probe::McpApply] {
                assert!(!frame.probes.contains_key(&gone), "{connection:?} {gone:?}");
            }
            assert_eq!(
                frame.probes.contains_key(&Probe::McpRemove),
                *connection == McpConnection::Auto,
                "{connection:?}"
            );
            assert!(frame.probes[&Probe::McpTokenIssue].enabled, "{connection:?}");
        }
        // The Bridge's old entry: "제거…" opens its dialog.
        let mut a = agent();
        a.connection = McpConnection::Auto;
        model.config.mcp.page = Some(status_of(vec![a]));
        let (_, frame) = w.settle(&mut model, None, t0);
        let remove = frame.probes[&Probe::McpRemove];
        assert!(remove.enabled);
        let later = t0 + ms(400);
        let (_, actions) = w.click(&mut model, None, remove.rect.center(), later);
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, UiAction::OpenConfig(_))),
            "{actions:?}"
        );
        // A CLI that still uses its config file keeps its buttons.
        model.config.mcp.page = Some(status_of(vec![file_agent()]));
        let (_, frame) = w.settle(&mut model, None, t0);
        assert!(frame.probes.contains_key(&Probe::McpDetect));
        assert!(frame.probes.contains_key(&Probe::McpPreview));
        assert!(!frame.probes.contains_key(&Probe::McpRemove) || !frame.probes[&Probe::McpRemove].enabled);
    }

    /// The token: issued after the review's word, shown once in its own window with a copy
    /// button, never in the action list's `Debug` or result lines, and gone once closed.
    #[test]
    fn the_token_is_shown_once_and_gone_after_close() {
        let t0 = Instant::now();
        let sent = Sent::default();
        let mut model = model_with(&Spec::default(), t0);
        model.config.mcp.page = Some(status());
        model.config.mcp.instance = Some(inst(1));
        let mut w = Window::new(Screen::Mcp);
        w.size = eframe::egui::vec2(1000.0, 2400.0);
        let target = ConfigTarget::mcp_token_issue(&agent(), Some(inst(1))).unwrap();
        model.act(UiAction::OpenConfig(Box::new(target)), t0, &sent);
        w.settle(&mut model, None, t0);
        let later = t0 + ms(400);
        w.settle(&mut model, None, later);
        model.act(UiAction::ConfirmConfig, later, &sent);
        let (first, change) = last_change(&sent);
        assert!(matches!(change, ConfigChange::McpStaticTokenIssue(ref i) if i.confirm.is_none()));
        answer(
            &mut model,
            first,
            OkResult::McpReview(McpReviewView {
                action: McpReviewAction::StaticToken,
                profile_id: Some(id('1')),
                detail: McpText::new("읽기 도구만").unwrap(),
                word: ConfirmText::new(MCP_STATIC_TOKEN_WORD).unwrap(),
                review: sha('e'),
            }),
            later,
        );
        assert!(
            matches!(model.vm.dialog(), Some(Dialog::Config(_))),
            "the review's dialog"
        );
        // A wrong word sends nothing.
        model.act(
            UiAction::SetConfigTyped(0, "읽기토큰발급".to_owned().into()),
            later,
            &sent,
        );
        model.act(UiAction::ConfirmConfig, later, &sent);
        assert_eq!(sent.changes(), 1);
        model.act(
            UiAction::SetConfigTyped(0, MCP_STATIC_TOKEN_WORD.to_owned().into()),
            later,
            &sent,
        );
        model.act(UiAction::ConfirmConfig, later, &sent);
        assert_eq!(sent.changes(), 2);
        let (second, change) = last_change(&sent);
        assert!(matches!(change, ConfigChange::McpStaticTokenIssue(ref i) if i.confirm.is_some()));
        answer(
            &mut model,
            second,
            OkResult::ConfigSaved(ConfigSaved {
                change: ConfigDone::McpStaticTokenIssued(McpStaticTokenIssued {
                    profile_id: id('1'),
                    token: McpStaticToken::new(SECRET).unwrap(),
                }),
                save: ConfigSave::Saved,
            }),
            later,
        );
        let reveal = model.mcp_token.as_ref().expect("the one-time window");
        assert_eq!(reveal.value(), SECRET);
        assert!(!format!("{reveal:?}").contains(SECRET));
        // Nowhere else: not in the kept answer, not in its result lines.
        let kept = format!("{:?}", model.actions);
        assert!(!kept.contains(SECRET), "{kept}");
        for records in model.actions.values() {
            for r in records {
                for line in result_lines(r) {
                    assert!(!line.contains(SECRET), "{line}");
                }
            }
        }
        let (_, frame) = w.settle(&mut model, None, later);
        assert!(frame.probes.contains_key(&Probe::McpTokenCopy));
        let close = frame.probes[&Probe::McpTokenClose];
        let (_, actions) = w.click(&mut model, None, close.rect.center(), later);
        assert!(actions.contains(&UiAction::McpTokenClose));
        act_all(&mut model, actions, later, &sent);
        assert!(model.mcp_token.is_none(), "gone once closed");
        let (_, frame) = w.settle(&mut model, None, later);
        assert!(!frame.probes.contains_key(&Probe::McpTokenClose));
        assert_eq!(sent.changes(), 2, "closing sends nothing");
    }

    /// The agent area's optional step: it detects (a read), offers the static list of the kind
    /// and a free field, and the chosen model goes through the reviewed model change.
    #[test]
    fn the_model_list_step_detects_and_opens_the_model_review() {
        let t0 = Instant::now();
        let sent = Sent::default();
        let mut model = model_with(&Spec::default(), t0);
        let view = AiParticipantView {
            profile_id: id('1'),
            name: DisplayName::new("코드 도우미").unwrap(),
            handle: None,
            adapter_kind: AiAdapterKind::Claude,
            icon: None,
            cwd_policy: AiCwdPolicy::Choices,
            model: None,
            model_args: None,
            digest: sha('d'),
            participant: false,
            state: AiParticipantState::Unknown,
            mcp: bridge_admin::proto::AiMcpAccess::OFF,
        };
        model.config.ai_participants.page = Some(AiParticipantsPage {
            items: Bounded::new(vec![view]).unwrap(),
            omitted: 0,
        });
        model.config.ai_participants.instance = Some(inst(1));
        model.config.ai_models.page = Some(AiCatalogs {
            items: vec![AiModelCatalog {
                adapter_kind: AiAdapterKind::Claude,
                suggested_models: Bounded::new(vec![ModelName::new("fast-1").unwrap()]).unwrap(),
                default_model_args: None,
                catalog_refresh: false,
                verified: false,
            }],
        });
        model.config.ai_models.instance = Some(inst(1));
        let mut w = Window::new(Screen::ExecProfiles);
        w.size = eframe::egui::vec2(1000.0, 2400.0);
        let (_, frame) = w.settle(&mut model, None, t0);
        let step = frame.probes[&Probe::AiModelList];
        let (_, actions) = w.click(&mut model, None, step.rect.center(), t0);
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, UiAction::ConfigRead(ConfigList::McpDetect { .. })))
        );
        act_all(&mut model, actions, t0, &sent);
        assert_eq!(sent.changes(), 0, "a read");
        let mut form = w.state.config.ai_model_list.clone().expect("the step");
        assert_eq!(
            form.suggestions(
                model
                    .config
                    .ai_models
                    .page
                    .as_ref()
                    .and_then(|c| c.of(AiAdapterKind::Claude))
            )
            .len(),
            1
        );
        form.pick(&ModelName::new("fast-1").unwrap());
        let target = ConfigTarget::ai_model_default(&form).unwrap();
        model.act(UiAction::OpenConfig(Box::new(target)), t0, &sent);
        match model.vm.dialog() {
            Some(Dialog::Config(d)) => assert!(d.prompts().is_empty(), "the review follows"),
            other => panic!("{other:?}"),
        }
        assert_eq!(sent.changes(), 0, "nothing sent before the dialog's button");
    }
}

/// The "AI 예약" screen (P4e): in the menu, reads `scheduleList` when it opens, no approve
/// button; each button opens its dialog only (nothing is sent before the dialog's button), and
/// resume is off during the emergency lock.
mod schedule_screen {
    use std::time::Instant;

    use admin_view::config::{ConfigList, ConfigScreen};
    use bridge_admin::proto::{
        AiProjectName, Bounded, DisplayName, ExecProfileId, ScheduleAdminView, ScheduleId,
        ScheduleLine, ScheduleListView, ScheduleState,
    };
    use eframe::egui::{Pos2, RawInput, Rect, vec2};

    use super::{Window, inst, model_with};
    use crate::model::Model;
    use crate::test_support::{Sent, Spec};
    use crate::ui::shell::Screen;
    use crate::ui::{Frame, Probe, UiAction};
    use crate::worker::control::ControlCmd;

    fn row(state: ScheduleState) -> ScheduleAdminView {
        ScheduleAdminView {
            schedule_id: ScheduleId::new("sch-0123456789abcdef0123456789abcdef").unwrap(),
            profile_id: ExecProfileId::new(format!("exec-{}", "1".repeat(32))).unwrap(),
            agent_name: DisplayName::new("코드 도우미").unwrap(),
            handle: None,
            project: AiProjectName::new("web").unwrap(),
            rule_text: ScheduleLine::new("매일 09:00").unwrap(),
            tz: ScheduleLine::new("Asia/Seoul").unwrap(),
            next_run: None,
            state,
            reason: None,
            fired_count: 0,
            last_run: None,
        }
    }

    fn list(state: ScheduleState) -> ScheduleListView {
        ScheduleListView {
            schedules: Bounded::new(vec![row(state)]).unwrap(),
            scheduler_on: true,
            omitted: 0,
        }
    }

    /// The model holds `list` as read from run 1 (the run of the shown state).
    fn listed(spec: &Spec, state: ScheduleState, t0: Instant) -> Model {
        let mut model = model_with(spec, t0);
        model.config.schedules.page = Some(list(state));
        model.config.schedules.instance = Some(inst(1));
        model
    }

    #[test]
    fn the_schedule_screen_reads_its_list_and_draws_without_sending() {
        assert!(Screen::ALL.contains(&Screen::Schedules));
        assert_eq!(Screen::Schedules.names().0, "AI 예약");
        assert_eq!(
            Screen::Schedules.config_screen(),
            Some(ConfigScreen::Schedules)
        );
        let t0 = Instant::now();
        let sent = Sent::default();
        let mut model = model_with(&Spec::default(), t0);
        model.config_reads(Some(ConfigScreen::Schedules), &sent);
        assert!(matches!(
            sent.cmds.borrow().as_slice(),
            [ControlCmd::ConfigList(ConfigList::Schedules)]
        ));
        let mut w = Window::new(Screen::Schedules);
        let (_, frame) = w.settle(&mut model, None, t0);
        assert!(frame.actions.is_empty());
        assert!(
            !frame.probes.contains_key(&Probe::SchedulePause),
            "no list, no row"
        );
        assert_eq!(sent.changes(), 0);
    }

    /// A list that is not the model's (another run): every button stays off.
    #[test]
    fn rows_of_another_list_have_no_buttons() {
        let t0 = Instant::now();
        let model = model_with(&Spec::default(), t0);
        let ctx = crate::ui::theme::test_context();
        let mut frame = Frame::default();
        let shown = list(ScheduleState::Active);
        for time in [0.0, 1.0 / 60.0] {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1000.0, 1600.0))),
                time: Some(time),
                ..Default::default()
            };
            frame = Frame::default();
            // The painter's work is not done here: dropped on purpose (epaint asserts otherwise).
            ctx.run_ui(input, |ui| {
                crate::ui::schedule::table(ui, Some(&shown), &model, t0, &mut frame);
            })
            .textures_delta
            .clear();
        }
        for p in [
            Probe::SchedulePause,
            Probe::ScheduleResume,
            Probe::ScheduleDelete,
        ] {
            assert!(!frame.probes[&p].enabled, "{p:?}");
        }
        assert!(frame.actions.is_empty());
    }

    /// An active row: pause and delete on, resume off (it fits paused only). A click opens the
    /// dialog and sends nothing.
    #[test]
    fn a_click_opens_the_dialog_only() {
        let t0 = Instant::now();
        let sent = Sent::default();
        let mut model = listed(&Spec::default(), ScheduleState::Active, t0);
        let mut w = Window::new(Screen::Schedules);
        w.size = vec2(1000.0, 1600.0);
        let (_, frame) = w.settle(&mut model, None, t0);
        assert!(frame.actions.is_empty(), "drawing sends nothing");
        let pause = frame.probes[&Probe::SchedulePause];
        assert!(pause.enabled);
        assert!(!frame.probes[&Probe::ScheduleResume].enabled);
        assert!(frame.probes[&Probe::ScheduleDelete].enabled);
        let (_, actions) = w.click(&mut model, None, pause.rect.center(), t0);
        assert!(
            actions.iter().any(|a| matches!(a, UiAction::OpenConfig(_))),
            "{actions:?}"
        );
        assert_eq!(sent.changes(), 0, "nothing sent before the dialog's button");
    }

    /// The emergency lock: resume (it loosens) is off; pause and delete narrow and stay on.
    #[test]
    fn the_lock_turns_off_resume_only() {
        let t0 = Instant::now();
        let mut model = listed(&super::locked(), ScheduleState::Paused, t0);
        let mut w = Window::new(Screen::Schedules);
        w.size = vec2(1000.0, 1600.0);
        let (_, frame) = w.settle(&mut model, None, t0);
        assert!(
            !frame.probes[&Probe::ScheduleResume].enabled,
            "resuming loosens"
        );
        assert!(
            frame.probes[&Probe::ScheduleDelete].enabled,
            "deleting narrows"
        );
        assert!(
            !frame.probes[&Probe::SchedulePause].enabled,
            "a paused one can't pause"
        );
    }
}

/// The desktop VM screen reads the Bridge's idle time when it opens (1 hour until set). "저장…"
/// stays off for the saved time; for another time it opens the confirmation dialog only, and
/// nothing is sent until that dialog is confirmed.
#[test]
fn the_vm_idle_time_is_read_and_only_opens_its_dialog() {
    use admin_view::config::{ConfigList, ConfigScreen};
    use bridge_admin::proto::{DesktopVmSpec, OkResult, ReadResult};

    use super::desktop_vm::idle_off_section;
    use crate::desktop_vm::Form;
    use crate::worker::Event as WorkerEvent;
    use crate::worker::control::ControlEvent;
    use crate::worker::port::ReadReply;

    assert_eq!(
        Screen::DesktopVm.config_screen(),
        Some(ConfigScreen::DesktopVm)
    );
    let t0 = Instant::now();
    let sent = Sent::default();
    let mut model = model_with(&Spec::default(), t0);
    model.config_reads(Some(ConfigScreen::DesktopVm), &sent);
    assert!(matches!(
        sent.cmds.borrow().as_slice(),
        [ControlCmd::ConfigList(ConfigList::DesktopVm)]
    ));
    model.apply(
        WorkerEvent::Control(ControlEvent::Config {
            list: ConfigList::DesktopVm,
            result: Ok(ReadReply {
                instance_id: inst(1),
                seq: 2,
                read_at: t0,
                result: ReadResult::Answered(OkResult::DesktopVm(DesktopVmSpec {
                    idle_off_minutes: Some(60),
                })),
                force_warning: None,
                abandon_warning: None,
            }),
        }),
        t0,
    );
    let ctx = super::theme::test_context();
    let mut form = Form::default();
    let mut time = 0.0;
    let mut frame_with = |form: &mut Form, model: &Model, events: Vec<Event>| {
        time += 1.0 / 60.0;
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1000.0, 900.0))),
            time: Some(time),
            events,
            ..Default::default()
        };
        let mut frame = Frame::default();
        let mut out = ctx.run_ui(input, |ui| {
            idle_off_section(ui, form, model, t0, &mut frame);
        });
        out.textures_delta.clear();
        frame
    };
    let frame = frame_with(&mut form, &model, Vec::new());
    assert_eq!(form.idle_choice, Some(Some(60)));
    assert!(
        !frame.probes[&Probe::DesktopIdleSave].enabled,
        "the saved time"
    );
    form.idle_choice = Some(Some(15));
    let frame = frame_with(&mut form, &model, Vec::new());
    let save = frame.probes[&Probe::DesktopIdleSave];
    assert!(save.enabled);
    assert!(frame.actions.is_empty(), "drawing sends nothing");
    let at = save.rect.center();
    let button = |pressed| Event::PointerButton {
        pos: at,
        button: PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    let mut actions = frame_with(
        &mut form,
        &model,
        vec![Event::PointerMoved(at), button(true)],
    )
    .actions;
    actions.extend(frame_with(&mut form, &model, vec![button(false)]).actions);
    assert!(
        actions.iter().any(|a| matches!(a, UiAction::OpenConfig(_))),
        "{actions:?}"
    );
    act_all(&mut model, actions, t0, &sent);
    assert!(model.vm.dialog().is_some());
    assert_eq!(sent.changes(), 0, "only the dialog");
}
