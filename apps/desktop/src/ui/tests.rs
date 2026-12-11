//! Headless frames of the shell (design sections 9 and 10, "차단 버튼"): every connection state,
//! with and without a dialog, in both languages. Nothing may panic, and the lock button must be
//! enabled, clickable, and reachable with Ctrl+Shift+L while a dialog's text field has the
//! focus.

use std::time::Instant;

use admin_view::actions::{ConnState, Link};
use admin_view::app::AppVm;
use admin_view::status::StateKind;
use bridge_admin::proto::{
    HelloMismatch, Lifecycle, ProtocolVersion, StateLog, SupportedVersions, Version,
};
use bridge_admin::transport::UntrustedReason;
use eframe::egui::{
    self, Event, FontId, Key, Modifiers, PointerButton, Pos2, RawInput, Rect, vec2,
};

use super::shell::{self, ShellOutput, ShellState, ShellView};
use crate::fonts::Lang;
use crate::test_support::{full, inst, last, snapshot};

/// A view-model in `state`. With `dialog`, a real unlock dialog where the state allows one.
fn vm_in(state: ConnState, dialog: bool, now: Instant) -> AppVm {
    let log = StateLog::new();
    let mut vm = AppVm::new();
    let connected = Link::Connected {
        instance_id: inst(1),
        conn_no: 1,
    };
    let with_state = |vm: &mut AppVm, kind: StateKind| {
        vm.on_link(connected.clone(), now);
        vm.on_state(last(kind, 1, 1, 1, now), &log, now)
            .expect("state accepted");
    };
    match state {
        ConnState::Connected => with_state(&mut vm, full(Lifecycle::Running, dialog)),
        ConnState::Starting => vm.on_link(Link::Starting { since: now }, now),
        ConnState::DisconnectedOrStale => {}
        ConnState::ShuttingDown => with_state(&mut vm, full(Lifecycle::Draining, false)),
        ConnState::VersionMismatch => vm.on_link(
            Link::VersionMismatch(HelloMismatch {
                supported: SupportedVersions::new(vec![ProtocolVersion::V1]).unwrap(),
                daemon_version: Version::new("9.9.9").unwrap(),
                instance_id: inst(1),
            }),
            now,
        ),
        ConnState::UntrustedServer => vm.on_link(Link::Untrusted(UntrustedReason::WrongOwner), now),
        ConnState::ModeUnknown => with_state(
            &mut vm,
            StateKind::Minimal(snapshot(Lifecycle::Running, false).minimal()),
        ),
        // The owner's own stop, then the session closes: ending until the process is seen to
        // end.
        ConnState::Stopping => {
            with_state(&mut vm, full(Lifecycle::Running, false));
            assert!(vm.shutdown(now).is_some());
            vm.on_link(Link::NotConnected, now);
        }
        // The same, and then no admin endpoint twice in a row: off.
        ConnState::Stopped => {
            with_state(&mut vm, full(Lifecycle::Running, false));
            assert!(vm.shutdown(now).is_some());
            vm.on_link(Link::NotConnected, now);
            vm.on_connect_failed(true);
            vm.on_connect_failed(true);
        }
    }
    if dialog && state == ConnState::Connected {
        assert!(vm.open_unlock(now), "no unlock dialog");
        assert!(vm.open_dialog().is_some());
    }
    assert_eq!(vm.conn_state(now), state, "the test didn't make this state");
    vm
}

struct Frames {
    ctx: egui::Context,
    shell: ShellState,
    text: String,
    time: f64,
    /// How often the shell sent the lock (`on_lock`).
    sent: usize,
    /// Whether this GUI may start a Bridge (`StartView::available`).
    start_available: bool,
    /// No start is on its way (`StartView::can_start`).
    can_start: bool,
    /// The banner's start lines.
    start_lines: Vec<(String, bool)>,
    /// The window's size.
    size: egui::Vec2,
}

impl Frames {
    fn new() -> Self {
        Frames {
            ctx: super::theme::test_context(),
            shell: ShellState::default(),
            text: String::new(),
            time: 0.0,
            sent: 0,
            size: vec2(1000.0, 700.0),
            start_available: false,
            can_start: true,
            start_lines: Vec::new(),
        }
    }

    /// One frame. With `dialog`, a dialog with a focused text field over the content.
    fn run(
        &mut self,
        vm: &AppVm,
        lang: Lang,
        dialog: bool,
        events: Vec<Event>,
        now: Instant,
    ) -> ShellOutput {
        self.time += 1.0 / 60.0;
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size)),
            time: Some(self.time),
            events,
            ..Default::default()
        };
        let notes = ["시작 안내".to_owned()];
        let view = ShellView {
            lang,
            notes: &notes,
            gui_version: "0.1.0",
            no_target: None,
            start: super::shell::StartView {
                available: self.start_available,
                can_start: self.can_start,
                unavailable: None,
                dismissable: !self.start_lines.is_empty(),
                lines: self.start_lines.clone(),
            },
            tray: false,
            ai_rooms_running: Some(0),
            stop_sent: false,
        };
        let mut out = None;
        let (shell_state, text, sent) = (&mut self.shell, &mut self.text, &mut self.sent);
        let before = *sent;
        let mut output = self.ctx.run_ui(input, |ui| {
            let o = shell::draw(
                ui,
                shell_state,
                vm,
                &view,
                now,
                &mut || *sent += 1,
                &mut |ui, _| {
                    ui.label("내용");
                },
            );
            if dialog {
                shell::dialog(ui.ctx(), o.content_rect, "test", "대화상자", |ui| {
                    ui.label("확인 문구");
                    ui.text_edit_singleline(text).request_focus();
                });
            }
            out = Some(o);
        });
        // Headless: no renderer takes the font atlas.
        output.textures_delta.clear();
        let out: ShellOutput = out.expect("the shell drew");
        // The shell sends exactly when it reports a press, once per frame at most.
        assert_eq!(self.sent - before, usize::from(out.lock_pressed));
        out
    }
}

fn lock_key(pressed: bool, repeat: bool) -> Event {
    Event::Key {
        key: Key::L,
        physical_key: None,
        pressed,
        repeat,
        modifiers: Modifiers::CTRL | Modifiers::SHIFT,
    }
}

/// Holding Ctrl+Shift+L sends one lock: the key repeats that the OS sends while it is held
/// are taken (no widget gets them) but never count. A new real press sends again.
#[test]
fn holding_the_lock_shortcut_sends_once() {
    let now = Instant::now();
    let vm = vm_in(ConnState::Connected, true, now);
    let mut frames = Frames::new();
    frames.run(&vm, Lang::Korean, true, Vec::new(), now);
    let first = frames.run(&vm, Lang::Korean, true, vec![lock_key(true, false)], now);
    assert!(first.lock_pressed);
    // Held: a repeat in each of 30 frames, sometimes two in one frame.
    for i in 0..30 {
        let mut events = vec![lock_key(true, true)];
        if i % 3 == 0 {
            events.push(lock_key(true, true));
        }
        let held = frames.run(&vm, Lang::Korean, true, events, now);
        assert!(!held.lock_pressed, "a key repeat sent the lock (frame {i})");
    }
    frames.run(&vm, Lang::Korean, true, vec![lock_key(false, false)], now);
    assert_eq!(frames.sent, 1, "holding the key sent more than once");
    // Released and pressed again: a new press.
    let again = frames.run(&vm, Lang::Korean, true, vec![lock_key(true, false)], now);
    assert!(again.lock_pressed);
    assert_eq!(frames.sent, 2);
}

#[test]
fn lock_button_works_in_every_state_with_and_without_a_dialog() {
    let now = Instant::now();
    for lang in [Lang::Korean, Lang::English] {
        for state in ConnState::ALL {
            for dialog in [false, true] {
                let case = format!("{state:?}, dialog {dialog}, {lang:?}");
                let vm = vm_in(state, dialog, now);
                let mut frames = Frames::new();
                let none = Modifiers::NONE;

                // Two frames, so that the layout has settled.
                frames.run(&vm, lang, dialog, Vec::new(), now);
                let out = frames.run(&vm, lang, dialog, Vec::new(), now);
                assert!(out.lock_enabled, "lock button disabled: {case}");
                assert!(!out.lock_pressed, "pressed by itself: {case}");
                assert!(out.lock_rect.is_positive(), "no lock button: {case}");
                assert!(
                    !out.content_rect.intersects(out.lock_rect),
                    "dialogs could cover the lock button: {case}"
                );

                // A click on the button.
                let at = out.lock_rect.center();
                let press = |pressed| Event::PointerButton {
                    pos: at,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: none,
                };
                let a = frames.run(
                    &vm,
                    lang,
                    dialog,
                    vec![Event::PointerMoved(at), press(true)],
                    now,
                );
                let b = frames.run(&vm, lang, dialog, vec![press(false)], now);
                assert!(
                    a.lock_pressed || b.lock_pressed,
                    "a click on the lock button did nothing: {case}"
                );
                assert!(
                    !(a.lock_pressed && b.lock_pressed),
                    "one click, two presses: {case}"
                );
                frames.run(&vm, lang, dialog, Vec::new(), now);

                // Ctrl+Shift+L, with the dialog's text field focused.
                let keys = Modifiers::CTRL | Modifiers::SHIFT;
                let shortcut = frames.run(
                    &vm,
                    lang,
                    dialog,
                    vec![Event::Key {
                        key: Key::L,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: keys,
                    }],
                    now,
                );
                assert!(shortcut.lock_pressed, "Ctrl+Shift+L did nothing: {case}");
            }
        }
    }
}

/// A mouse click at `at` over two frames: both frames' outputs.
fn click_at(frames: &mut Frames, vm: &AppVm, at: Pos2, now: Instant) -> (ShellOutput, ShellOutput) {
    let press = |pressed| Event::PointerButton {
        pos: at,
        button: PointerButton::Primary,
        pressed,
        modifiers: Modifiers::NONE,
    };
    let a = frames.run(
        vm,
        Lang::Korean,
        false,
        vec![Event::PointerMoved(at), press(true)],
        now,
    );
    let b = frames.run(vm, Lang::Korean, false, vec![press(false)], now);
    (a, b)
}

/// The one Bridge switch in the global bar: off, a click starts it (section 5, option B); on, a
/// click stops it with the graceful shutdown, after a short inline confirmation when a phone is
/// connected; busy and disabled while a start or a stop is on its way. Never pressed by itself,
/// and there in the English fallback too.
#[test]
fn the_bridge_switch_starts_when_off_stops_when_on_and_waits_while_busy() {
    use super::shell::{StartView, power};
    use admin_view::text;

    let now = Instant::now();
    let start = StartView {
        available: true,
        can_start: true,
        ..StartView::default()
    };
    for state in ConnState::ALL {
        let vm = vm_in(state, false, now);
        let mut frames = Frames::new();
        frames.start_available = true;
        frames.run(&vm, Lang::Korean, false, Vec::new(), now);
        let out = frames.run(&vm, Lang::Korean, false, Vec::new(), now);
        assert!(
            !out.start_bridge && !out.stop_bridge,
            "{state:?}: by itself"
        );
        assert!(out.stop_confirm.is_none(), "{state:?}");
        let (_, enabled) = out.power.expect("the switch is always there");
        let usable = matches!(
            state,
            ConnState::Connected
                | ConnState::VersionMismatch
                | ConnState::DisconnectedOrStale
                | ConnState::Stopped
        );
        assert_eq!(enabled, usable, "{state:?}");
        let p = power(&vm, &start, false, now);
        let busy = matches!(
            state,
            ConnState::Starting | ConnState::ShuttingDown | ConnState::Stopping
        );
        assert_eq!(p.busy, busy, "{state:?}");
        assert!(!(p.busy && p.enabled), "{state:?}: busy but enabled");
        // English: the switch is a safety control too, the same as in Korean.
        let english = frames.run(&vm, Lang::English, false, Vec::new(), now);
        assert_eq!(
            english.power.map(|(_, e)| e),
            Some(usable),
            "{state:?}"
        );
    }

    // Off: one click, one start, and no stop.
    let off = vm_in(ConnState::DisconnectedOrStale, false, now);
    let mut frames = Frames::new();
    frames.start_available = true;
    frames.run(&off, Lang::Korean, false, Vec::new(), now);
    let out = frames.run(&off, Lang::Korean, false, Vec::new(), now);
    let (rect, enabled) = out.power.expect("drawn");
    assert!(enabled);
    let (a, b) = click_at(&mut frames, &off, rect.center(), now);
    assert!(a.start_bridge != b.start_bridge, "one click, one start");
    assert!(!a.stop_bridge && !b.stop_bridge);
    assert!(!a.lock_pressed && !b.lock_pressed);

    // A start on its way: "켜는 중…", disabled, and a click does nothing.
    frames.can_start = false;
    let out = frames.run(&off, Lang::Korean, false, Vec::new(), now);
    assert_eq!(out.power.map(|(_, e)| e), Some(false));
    let busy = StartView {
        available: true,
        can_start: false,
        ..StartView::default()
    };
    let p = power(&off, &busy, false, now);
    assert!(p.busy && !p.enabled);
    assert_eq!(p.words, text::POWER_STARTING);
    let (a, b) = click_at(&mut frames, &off, rect.center(), now);
    assert!(!a.start_bridge && !b.start_bridge, "started while busy");

    // No folder (or a refused process): off, disabled.
    let mut frames = Frames::new();
    frames.run(&off, Lang::Korean, false, Vec::new(), now);
    let out = frames.run(&off, Lang::Korean, false, Vec::new(), now);
    assert_eq!(out.power.map(|(_, e)| e), Some(false));

    // On, with a phone connected: the first click only asks, the confirmation's "끄기" sends
    // the shutdown once, a second click on the switch cancels.
    let on = vm_in(ConnState::Connected, false, now);
    assert_eq!(power(&on, &start, false, now).words, text::POWER_ON);
    let sent = power(&on, &start, true, now);
    assert!(sent.busy && !sent.enabled && sent.words == text::POWER_STOPPING);
    let mut frames = Frames::new();
    frames.run(&on, Lang::Korean, false, Vec::new(), now);
    let out = frames.run(&on, Lang::Korean, false, Vec::new(), now);
    let (switch, enabled) = out.power.expect("drawn");
    assert!(enabled);
    let (a, b) = click_at(&mut frames, &on, switch.center(), now);
    assert!(
        !a.stop_bridge && !b.stop_bridge,
        "stopped without the confirmation"
    );
    assert!(!a.start_bridge && !b.start_bridge);
    let confirm = b.stop_confirm.expect("the inline confirmation");
    assert!(frames.shell.stop_confirm);
    let (a, b) = click_at(&mut frames, &on, confirm.center(), now);
    assert!(a.stop_bridge != b.stop_bridge, "one confirmation, one stop");
    assert!(!frames.shell.stop_confirm, "closed once sent");
    let out = frames.run(&on, Lang::Korean, false, Vec::new(), now);
    assert!(out.stop_confirm.is_none());
    // Asked again, then cancelled from the switch: nothing sent.
    click_at(&mut frames, &on, switch.center(), now);
    assert!(frames.shell.stop_confirm);
    let (a, b) = click_at(&mut frames, &on, switch.center(), now);
    assert!(!a.stop_bridge && !b.stop_bridge);
    assert!(!frames.shell.stop_confirm);
}

/// What the switch's confirmation says: known counts over zero, and a count that is not known
/// (no activity list of this run read; no phone or operation count) asks too. It stops without
/// asking only when every count is known and zero. The same in the English fallback.
#[test]
fn the_switch_asks_when_a_count_is_not_known() {
    use admin_view::text;

    assert_eq!(text::stop_cuts(Some(0), Some(0), Some(0)), None);
    assert_eq!(super::english::stop_cuts(Some(0), Some(0), Some(0)), None);
    let ai = text::stop_cuts(Some(0), Some(0), None).expect("asks");
    assert!(ai.contains("실행 중인 AI 방이 있을 수 있습니다"), "{ai}");
    let others = text::stop_cuts(None, Some(0), Some(0)).expect("asks");
    assert!(others.contains(text::STOP_MAY_CUT_OTHERS), "{others}");
    let others = text::stop_cuts(Some(0), None, Some(0)).expect("asks");
    assert!(others.contains(text::STOP_MAY_CUT_OTHERS), "{others}");
    let known = text::stop_cuts(Some(1), Some(0), Some(2)).expect("asks");
    assert!(
        known.contains("연결된 기기 1대") && known.contains("실행 중인 AI 방 2개"),
        "{known}"
    );
    assert!(!known.contains(text::STOP_MAY_CUT_AI));
    let en = super::english::stop_cuts(Some(0), Some(0), None).expect("asks");
    assert!(en.contains("AI rooms may be running"), "{en}");
    assert!(en.is_ascii());
}

/// Design section 7: at the smallest window (720×480), in every state, with a dialog and the
/// start notes, the lock button is whole inside the window, enabled, and clear of the content
/// area where dialogs go.
#[test]
fn lock_button_fits_the_smallest_window() {
    let now = Instant::now();
    let window = Rect::from_min_size(Pos2::ZERO, vec2(720.0, 480.0));
    for lang in [Lang::Korean, Lang::English] {
        for state in ConnState::ALL {
            let case = format!("{state:?}, {lang:?}");
            let vm = vm_in(state, true, now);
            let mut frames = Frames::new();
            frames.size = window.size();
            // Long start lines, as after an exit that may have lost changes.
            frames.start_lines = vec![
                (admin_view::text::start_exited(Some(7), None), true),
                (admin_view::text::START_HOW_TO_SEE_WHY.to_owned(), false),
                (admin_view::text::start_exited(None, None), true),
                (admin_view::text::START_NO_BREAKAWAY.to_owned(), true),
            ];
            frames.run(&vm, lang, true, Vec::new(), now);
            let out = frames.run(&vm, lang, true, Vec::new(), now);
            assert!(out.lock_enabled, "lock button disabled: {case}");
            assert!(out.lock_rect.is_positive(), "no lock button: {case}");
            assert!(
                window.contains_rect(out.lock_rect),
                "lock button cut off: {case}: {:?}",
                out.lock_rect
            );
            assert!(
                !out.content_rect.intersects(out.lock_rect),
                "dialogs could cover the lock button: {case}"
            );
            let shortcut = frames.run(&vm, lang, true, vec![lock_key(true, false)], now);
            assert!(shortcut.lock_pressed, "Ctrl+Shift+L did nothing: {case}");
        }
    }
}

/// The English fallback runs without the Korean font: every character of its texts must be in
/// egui's own fonts.
#[test]
fn english_fallback_texts_have_glyphs_in_the_default_fonts() {
    use admin_view::app::LockResultView;
    use admin_view::convert::{LockNotConfirmed, LockOutcome};
    use admin_view::status::LockLine;

    use super::english;

    let ctx = egui::Context::default();
    ctx.run_ui(RawInput::default(), |_| {})
        .textures_delta
        .clear();
    let mut texts = vec![
        english::LOCK_BUTTON.to_owned(),
        english::FONT_MISSING.to_owned(),
        english::NOT_AVAILABLE.to_owned(),
        english::RESTARTED.to_owned(),
        english::warnings(2),
        english::lock_line(&LockLine::Unknown),
        english::lock_line(&LockLine::Locked {
            number: Some(4),
            save: admin_view::status::LockSaveLine::Known(bridge_admin::proto::SaveState::Pending),
            retry_ok: true,
            current: false,
        }),
        english::lock_line(&LockLine::NotLocked {
            unclear: None,
            current: false,
        }),
        "- Later -".to_owned(),
    ];
    texts.extend(ConnState::ALL.map(|c| english::conn_state(c).to_owned()));
    texts.extend(english::lock_result(LockResultView::Requesting));
    texts.extend(english::lock_result(LockResultView::Outcome(
        LockOutcome::NotConfirmed(LockNotConfirmed::NoReplyInTime),
    )));
    let missing: String = texts
        .concat()
        .chars()
        .filter(|c| !ctx.fonts_mut(|f| f.has_glyph(&FontId::proportional(14.0), *c)))
        .collect();
    assert!(missing.is_empty(), "no glyph for {missing:?}");
}
