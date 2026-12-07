//! The shell (design sections 3, 3.1, 3.10 and 7): the global bar, the connection banner, the
//! left menu and the content area. The screens (slices G4 and G5) are drawn through
//! [`content`] by the caller's `screens` function.
//!
//! # The lock button
//! - It is drawn first, outside every scroll area and dialog, and **it has no disabled state**:
//!   it is added with `ui.add`, never `add_enabled`, in every connection state.
//! - Ctrl+Shift+L is consumed before any widget, so that it works also while a text field in
//!   a dialog has the focus. Only a real key press counts: the repeats of a held key are
//!   consumed and ignored ([`take_lock_shortcut`]).
//! - A press goes to the safety worker through `on_lock` **as soon as it is known**: the
//!   shortcut before anything is drawn, a click right after the global bar, before the banner,
//!   the menu and the screens. A slow screen can't hold it up.
//! - Dialogs must use [`dialog`]: a window kept inside the content area, never `egui::Modal`,
//!   which would block the global bar.

use std::time::Instant;

use admin_view::actions::{ConnState, Link, UserAction};
use admin_view::app::{AppVm, LockResultView, Notice};
use admin_view::config::ConfigScreen;
use admin_view::convert::{LockNotConfirmed, LockOutcome};
use admin_view::status::LockLine;
use admin_view::text;
use bridge_admin::transport::NothingThisTime;
use eframe::egui::{
    self, Align2, Color32, CornerRadius, Frame, Id, Key, Margin, Modifiers, Panel, Rect, RichText,
    ScrollArea, Stroke, Ui, Vec2,
};

use crate::fonts::Lang;
use crate::ui::{english, theme};

/// The left menu (section 3). The first seven have Ctrl+1 to Ctrl+7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Status,
    Devices,
    Pairing,
    Audit,
    Shutdown,
    Warnings,
    Help,
    Network,
    Profiles,
    ExecProfiles,
    SshKeys,
    HostKeys,
    ApprovalKeys,
    Rooms,
}

impl Screen {
    pub const ALL: [Screen; 14] = [
        Screen::Status,
        Screen::Devices,
        Screen::Pairing,
        Screen::Audit,
        Screen::Shutdown,
        Screen::Warnings,
        Screen::Help,
        Screen::Network,
        Screen::Profiles,
        Screen::ExecProfiles,
        Screen::SshKeys,
        Screen::HostKeys,
        Screen::ApprovalKeys,
        Screen::Rooms,
    ];

    const SHORTCUTS: [Key; 7] = [
        Key::Num1,
        Key::Num2,
        Key::Num3,
        Key::Num4,
        Key::Num5,
        Key::Num6,
        Key::Num7,
    ];

    /// `(full, short)`: the short names below 800 px (section 7).
    pub fn names(self) -> (&'static str, &'static str) {
        match self {
            Screen::Status => ("상태", "상태"),
            Screen::Devices => ("기기", "기기"),
            Screen::Pairing => ("페어링", "페어링"),
            Screen::Audit => ("감사 기록", "감사"),
            Screen::Shutdown => ("종료", "종료"),
            Screen::Warnings => ("경고", "경고"),
            Screen::Help => ("도움말·복구", "도움말"),
            Screen::Network => ("네트워크", "네트워크"),
            Screen::Profiles => ("접속 프로필", "프로필"),
            Screen::ExecProfiles => ("AI CLI 프로필", "AI CLI"),
            Screen::SshKeys => ("SSH 키", "SSH"),
            Screen::HostKeys => ("호스트 키", "호스트"),
            Screen::ApprovalKeys => ("승인 키", "승인 키"),
            Screen::Rooms => ("SSH·DB 방", "방"),
        }
    }

    fn english_name(self) -> &'static str {
        match self {
            Screen::Status => "Status",
            Screen::Devices => "Devices",
            Screen::Pairing => "Pairing",
            Screen::Audit => "Audit",
            Screen::Shutdown => "Shutdown",
            Screen::Warnings => "Warnings",
            Screen::Help => "Help",
            Screen::Network => "Network",
            Screen::Profiles => "Profiles",
            Screen::ExecProfiles => "AI CLI profiles",
            Screen::SshKeys => "SSH keys",
            Screen::HostKeys => "Host keys",
            Screen::ApprovalKeys => "Approval keys",
            Screen::Rooms => "Rooms",
        }
    }

    /// The SSH/DB configuration screens, under their own heading in the menu.
    pub fn config_screen(self) -> Option<ConfigScreen> {
        match self {
            Screen::Profiles => Some(ConfigScreen::Profiles),
            Screen::ExecProfiles => Some(ConfigScreen::ExecProfiles),
            Screen::SshKeys => Some(ConfigScreen::SshKeys),
            Screen::HostKeys => Some(ConfigScreen::HostKeys),
            Screen::ApprovalKeys => Some(ConfigScreen::ApprovalKeys),
            Screen::Rooms => Some(ConfigScreen::Rooms),
            Screen::Network => Some(ConfigScreen::Network),
            Screen::Status
            | Screen::Devices
            | Screen::Pairing
            | Screen::Audit
            | Screen::Shutdown
            | Screen::Warnings
            | Screen::Help => None,
        }
    }

    fn config(self) -> bool {
        self != Screen::Network && self.config_screen().is_some()
    }
}

#[derive(Debug)]
pub struct ShellState {
    pub screen: Screen,
}

impl Default for ShellState {
    fn default() -> Self {
        ShellState {
            screen: Screen::Status,
        }
    }
}

/// What the shell needs besides the view-model.
pub struct ShellView<'a> {
    pub lang: Lang,
    /// Problems found at start (font, data folder, process check), shown in the banner.
    pub notes: &'a [String],
    pub gui_version: &'a str,
    /// Why this GUI can't send anything at all (no process token, no data folder), for the
    /// lock result. `None` when it can.
    pub no_target: Option<&'a str>,
    /// Starting the Bridge from here (section 5, option B).
    pub start: StartView,
}

/// What the banner shows about starting the Bridge.
#[derive(Debug, Default)]
pub struct StartView {
    /// This GUI may start one at all (a folder, a process that the admin channel accepts).
    pub available: bool,
    /// No start is on its way and no child started here runs.
    pub can_start: bool,
    /// Why it may not start one at all (the hover of the disabled button).
    pub unavailable: Option<&'static str>,
    /// What happened to the last start: (text, needs attention).
    pub lines: Vec<(String, bool)>,
    /// The result of the last start can be closed.
    pub dismissable: bool,
}

/// What the owner did in this frame. The app turns it into view-model calls.
#[derive(Debug, Clone, Copy)]
#[allow(
    dead_code,
    reason = "the lock button's state and place are for the frame tests"
)]
pub struct ShellOutput {
    /// The button or Ctrl+Shift+L.
    pub lock_pressed: bool,
    /// Whether the lock button could be used in this frame. Always true.
    pub lock_enabled: bool,
    pub lock_rect: Rect,
    /// Where dialogs go: below the global bar and the banner.
    pub content_rect: Rect,
    /// The owner went from the pairing screen to another one.
    pub left_pairing: bool,
    pub dismiss_notice: bool,
    /// The owner closed the result of the last start.
    pub dismiss_start: bool,
    /// The owner pressed "Bridge 시작" in this frame.
    pub start_bridge: bool,
    /// Where "Bridge 시작" was drawn and whether it was enabled, if it was.
    pub start_button: Option<(Rect, bool)>,
}

/// Colours that never mean "safe": no green (section 7). Shapes and words carry the meaning.
/// ■ 차단됨 is the accent (blue), as in section 7.
fn locked_color(ui: &Ui) -> Color32 {
    theme::palette(ui).accent
}

fn warning_color(ui: &Ui) -> Color32 {
    theme::palette(ui).warning
}

/// The menu's width: the short names below 800 px (section 7).
const MENU_WIDTH: f32 = 176.0;
const MENU_WIDTH_SHORT: f32 = 112.0;

/// Takes every Ctrl+Shift+L key event of this frame, so that no widget sees one. Returns
/// whether one of them was a real press: the repeats of a held key never count.
pub fn take_lock_shortcut(input: &mut egui::InputState) -> bool {
    let wanted = Modifiers::CTRL | Modifiers::SHIFT;
    let mut pressed = false;
    input.events.retain(|event| match event {
        egui::Event::Key {
            key: Key::L,
            pressed: true,
            repeat,
            modifiers,
            ..
        } if modifiers.matches_logically(wanted) => {
            pressed |= !*repeat;
            false
        }
        _ => true,
    });
    pressed
}

/// One frame of the shell. `on_lock` sends the lock; it runs at most once per frame, as soon
/// as a press is known.
pub fn draw(
    ui: &mut Ui,
    state: &mut ShellState,
    vm: &AppVm,
    view: &ShellView<'_>,
    now: Instant,
    on_lock: &mut dyn FnMut(),
    screens: &mut dyn FnMut(&mut Ui, Screen),
) -> ShellOutput {
    // Before any widget, so that no text field or dialog can take it.
    let shortcut = ui.ctx().input_mut(take_lock_shortcut);
    if shortcut {
        on_lock();
    }
    let before = state.screen;
    for (screen, key) in Screen::ALL.iter().zip(Screen::SHORTCUTS) {
        if ui.ctx().input_mut(|i| i.consume_key(Modifiers::CTRL, key)) {
            state.screen = *screen;
        }
    }

    let conn = vm.conn_state(now);
    let status = vm.status(now);
    let warning_count = vm.warnings(now).len();

    // The global bar: outside the scroll area and every dialog.
    let bar_frame = Frame::new()
        .fill(theme::palette(ui).bg)
        .inner_margin(Margin::symmetric(theme::SCREEN_MARGIN, 12));
    let bar = Panel::top("global-bar")
        .resizable(false)
        .frame(bar_frame)
        .show(ui, |ui| {
            let mut lock_response = None;
            ui.horizontal(|ui| {
                let label = match view.lang {
                    Lang::Korean => text::LOCK_BUTTON,
                    Lang::English => english::LOCK_BUTTON,
                };
                let p = theme::palette(ui);
                // Solid, the one accent: the most visible control of the window.
                let button = egui::Button::new(RichText::new(label).strong().color(p.on_accent))
                    .fill(p.accent)
                    .stroke(Stroke::new(1.0, p.accent))
                    .corner_radius(CornerRadius::same(theme::CONTROL_RADIUS))
                    .min_size(Vec2::new(0.0, 40.0));
                // No `add_enabled`: the lock has no disabled state.
                let response = ui.add(button);
                lock_response = Some(response);
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    let shown = vm.lock_result(now);
                    if matches!(shown, LockResultView::None) {
                        // One line only: level with the button's text.
                        ui.add_space(10.0);
                    }
                    let (line, color) = lock_line(ui, &status.lock, view.lang);
                    ui.label(RichText::new(line).color(color).strong());
                    if let Some(result) = lock_result(shown, view.lang) {
                        let age = vm.lock_result_age(now);
                        let old = age.is_some_and(|a| a.old);
                        let result = if old {
                            RichText::new(result).weak()
                        } else {
                            RichText::new(result)
                        };
                        ui.label(result);
                        if view.lang == Lang::Korean {
                            if let (Some(reason), LockResultView::Outcome(outcome)) =
                                (view.no_target, shown)
                                && not_sent_here(&outcome)
                            {
                                ui.label(text::lock_not_sent_here(reason));
                            }
                            if let Some(age) = age {
                                ui.weak(text::lock_result_age(age));
                            }
                        }
                    }
                });
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let age = status.read_at.map(|at| now.saturating_duration_since(at));
                let (dot, filled) = conn_dot(ui, conn);
                theme::dot(ui, dot, filled);
                let muted = theme::palette(ui).muted;
                let small = |s: &str| RichText::new(s).small().color(muted);
                match view.lang {
                    Lang::Korean => {
                        ui.label(RichText::new(text::conn_state(conn)).small());
                        ui.label(small("·"));
                        ui.label(small(&text::freshness(status.freshness, age)));
                        ui.label(small("·"));
                        ui.label(small(&text::channel_line(vm.channel(now).as_ref())));
                    }
                    Lang::English => {
                        ui.label(RichText::new(english::conn_state(conn)).small());
                    }
                }
                ui.label(small("·"));
                let warnings = match view.lang {
                    Lang::Korean => format!("▲ 경고 {warning_count}"),
                    Lang::English => english::warnings(warning_count),
                };
                if ui
                    .link(RichText::new(warnings).small().color(warning_color(ui)))
                    .clicked()
                {
                    state.screen = Screen::Warnings;
                }
            });
            lock_response
        });
    let lock = bar.inner;
    let lock_clicked = lock.as_ref().is_some_and(|r| r.clicked());
    // Right after the bar, before anything else is drawn. One send per frame at most.
    if lock_clicked && !shortcut {
        on_lock();
    }
    let lock_enabled = lock.as_ref().is_some_and(|r| r.enabled());
    let lock_rect = lock.as_ref().map_or(Rect::NOTHING, |r| r.rect);

    let banner = banner(ui, vm, view, conn, now);
    foot(ui, view);
    menu(ui, state, view, warning_count);

    let frame = Frame::new()
        .fill(theme::palette(ui).bg)
        .inner_margin(Margin {
            left: theme::SCREEN_MARGIN,
            right: theme::SCREEN_MARGIN - 8,
            top: 16,
            bottom: 0,
        });
    let content = egui::CentralPanel::default().frame(frame).show(ui, |ui| {
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Room for the scroll bar, so that it never covers a card's border.
                Frame::new()
                    .inner_margin(Margin {
                        left: 0,
                        right: 8,
                        top: 0,
                        bottom: 16,
                    })
                    .show(ui, |ui| content(ui, state.screen, view, screens));
            });
        ui.max_rect()
    });

    ShellOutput {
        lock_pressed: shortcut || lock_clicked,
        lock_enabled,
        lock_rect,
        content_rect: content.inner,
        left_pairing: before == Screen::Pairing && state.screen != Screen::Pairing,
        dismiss_notice: banner.dismiss_notice,
        dismiss_start: banner.dismiss_start,
        start_bridge: banner.start,
        start_button: banner.button,
    }
}

fn lock_line(ui: &Ui, line: &LockLine, lang: Lang) -> (String, Color32) {
    let color = match line {
        LockLine::Locked { current: true, .. } => locked_color(ui),
        LockLine::Locked { current: false, .. }
        | LockLine::Unknown
        | LockLine::NotLocked { .. } => ui.visuals().text_color(),
    };
    let text = match lang {
        Lang::Korean => text::lock_line(line),
        Lang::English => english::lock_line(line),
    };
    (text, color)
}

/// The dot before the connection words: filled when connected, hollow when not known, the
/// warning or danger colour when something is off. The words say it all the same.
fn conn_dot(ui: &Ui, conn: ConnState) -> (Color32, bool) {
    let p = theme::palette(ui);
    match conn {
        ConnState::Connected => (p.accent, true),
        ConnState::Starting | ConnState::DisconnectedOrStale => (p.muted, false),
        ConnState::ShuttingDown | ConnState::VersionMismatch | ConnState::ModeUnknown => {
            (p.warning, true)
        }
        ConnState::UntrustedServer => (p.danger, true),
    }
}

/// The press wrote nothing at all.
fn not_sent_here(outcome: &LockOutcome) -> bool {
    match outcome {
        LockOutcome::NotConfirmed(LockNotConfirmed::NothingThisTime(NothingThisTime::NotSent(
            _,
        ))) => true,
        LockOutcome::NotConfirmed(
            LockNotConfirmed::NothingThisTime(NothingThisTime::Refused(_))
            | LockNotConfirmed::Unconfirmed(_)
            | LockNotConfirmed::NoReplyInTime,
        )
        | LockOutcome::Confirmed { .. }
        | LockOutcome::ConfirmedOtherRun { .. } => false,
    }
}

fn lock_result(view: LockResultView, lang: Lang) -> Option<String> {
    match lang {
        Lang::English => english::lock_result(view),
        Lang::Korean => match view {
            LockResultView::None => None,
            LockResultView::Requesting => Some(text::LOCK_REQUESTING.to_owned()),
            LockResultView::Outcome(outcome) => Some(text::lock_outcome(&outcome)),
        },
    }
}

/// The connection banner (section 3.10), start problems and notices. Returns whether the owner
/// closed the notice, and whether they pressed "Bridge 시작".
fn banner(ui: &mut Ui, vm: &AppVm, view: &ShellView<'_>, conn: ConnState, now: Instant) -> Banner {
    let status = vm.status(now);
    let mut lines: Vec<String> = view.notes.to_vec();
    let korean = view.lang == Lang::Korean;
    let state_line = match conn {
        ConnState::Connected => None,
        ConnState::Starting => Some(text::conn_state(conn).to_owned()),
        ConnState::DisconnectedOrStale => Some(match status.read_at {
            Some(at) => text::freshness(status.freshness, Some(now.saturating_duration_since(at))),
            None => text::conn_state(conn).to_owned(),
        }),
        ConnState::ShuttingDown => status
            .shutdown
            .map(|m| format!("{} · {}", text::conn_state(conn), text::shutdown_meaning(m))),
        ConnState::VersionMismatch => match vm.link() {
            Link::VersionMismatch(m) => Some(format!(
                "{} · {}",
                text::conn_state(conn),
                text::version_mismatch(m, view.gui_version)
            )),
            Link::NotConnected
            | Link::Starting { .. }
            | Link::Connected { .. }
            | Link::Untrusted(_) => Some(text::conn_state(conn).to_owned()),
        },
        ConnState::UntrustedServer => match vm.link() {
            Link::Untrusted(why) => Some(format!(
                "{} · {}",
                text::conn_state(conn),
                text::untrusted(*why)
            )),
            Link::NotConnected
            | Link::Starting { .. }
            | Link::Connected { .. }
            | Link::VersionMismatch(_) => Some(text::conn_state(conn).to_owned()),
        },
        ConnState::ModeUnknown => Some(format!(
            "{} · {}",
            text::conn_state(conn),
            text::mode(status.mode)
        )),
    };
    if korean && let Some(line) = state_line {
        lines.push(line);
    }
    let notice = vm.notice().map(|n| match (n, view.lang) {
        (Notice::Restarted, Lang::English) => english::RESTARTED.to_owned(),
        (Notice::Restarted, Lang::Korean) => text::RESTARTED_BANNER.to_owned(),
        (Notice::DialogClosed(why), _) => text::dialog_closed(why).to_owned(),
        (Notice::ForceClosed(why), _) => text::force_closed(why).to_owned(),
    });
    let start_row = korean && conn == ConnState::DisconnectedOrStale;
    let start_lines: &[(String, bool)] = if korean { &view.start.lines } else { &[] };
    if lines.is_empty() && notice.is_none() && !start_row && start_lines.is_empty() {
        return Banner::default();
    }
    let mut out = Banner::default();
    // The lines scroll inside a capped height, so that a long start result or many notes
    // never push a dialog (which stays inside the content area) off the smallest window.
    let cap = (ui.ctx().content_rect().height() * 0.15).clamp(48.0, 180.0);
    let outer = Frame::new()
        .fill(theme::palette(ui).bg)
        .inner_margin(Margin {
            left: theme::SCREEN_MARGIN,
            right: theme::SCREEN_MARGIN,
            top: 12,
            bottom: 12,
        });
    Panel::top("banner")
        .resizable(false)
        .frame(outer)
        .show_separator_line(true)
        .show(ui, |ui| {
            let p = *theme::palette(ui);
            Frame::new()
                .fill(p.surface)
                .stroke(Stroke::new(1.0, p.warning))
                .corner_radius(CornerRadius::same(theme::CONTROL_RADIUS))
                .inner_margin(Margin::symmetric(16, 12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ScrollArea::vertical()
                        .id_salt("banner-lines")
                        .max_height(cap)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 6.0;
                            for line in &lines {
                                ui.label(RichText::new(line).color(p.warning));
                            }
                            if let Some(notice) = &notice {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(notice).strong());
                                    if ui.button("닫기").clicked() {
                                        out.dismiss_notice = true;
                                    }
                                });
                            }
                            for (line, attention) in start_lines {
                                let color = if *attention { p.warning } else { p.text };
                                ui.label(RichText::new(line).color(color));
                            }
                        });
                    let dismissable = korean && view.start.dismissable;
                    if dismissable && !start_row && ui.button(text::START_DISMISS).clicked() {
                        out.dismiss_start = true;
                    }
                    if start_row {
                        // Section 5, option B: only the owner's press starts it, never a timer.
                        ui.horizontal_wrapped(|ui| {
                            let enabled = view.start.available
                                && view.start.can_start
                                && vm.allowed(UserAction::StartBridge, now);
                            let r = ui.add_enabled(enabled, theme::primary(ui, text::START_BUTTON));
                            let r = match view.start.unavailable {
                                Some(why) if !view.start.available => r.on_disabled_hover_text(why),
                                _ => r,
                            };
                            out.start = r.clicked();
                            out.button = Some((r.rect, r.enabled()));
                            // On the same row: the banner stays as low as it can.
                            if dismissable && ui.button(text::START_DISMISS).clicked() {
                                out.dismiss_start = true;
                            }
                            ui.label(RichText::new(text::START_NOTE).color(p.muted));
                        });
                    }
                });
        });
    out
}

/// What the banner reports of this frame.
#[derive(Default)]
struct Banner {
    dismiss_notice: bool,
    dismiss_start: bool,
    start: bool,
    button: Option<(Rect, bool)>,
}

fn menu(ui: &mut Ui, state: &mut ShellState, view: &ShellView<'_>, warning_count: usize) {
    let short = ui.ctx().content_rect().width() < 800.0;
    let frame = Frame::new()
        .fill(theme::palette(ui).bg)
        .inner_margin(Margin::symmetric(12, 12));
    Panel::left("menu")
        .resizable(false)
        .exact_size(if short { MENU_WIDTH_SHORT } else { MENU_WIDTH })
        .frame(frame)
        .show(ui, |ui| {
            ScrollArea::vertical()
                .id_salt("menu-scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    let mut config_heading = false;
                    for screen in Screen::ALL {
                        if screen.config() && !config_heading {
                            config_heading = true;
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                ui.add_space(14.0);
                                theme::caption(
                                    ui,
                                    match view.lang {
                                        Lang::Korean => "SSH·DB·AI CLI",
                                        Lang::English => "SSH/DB/AI CLI",
                                    },
                                );
                            });
                            ui.add_space(2.0);
                        }
                        let (full, abbreviated) = screen.names();
                        let name = if short { abbreviated } else { full };
                        let name = if screen == Screen::Warnings {
                            format!("{name} ({warning_count})")
                        } else {
                            name.to_owned()
                        };
                        let name = match view.lang {
                            Lang::Korean => name,
                            Lang::English => screen.english_name().to_owned(),
                        };
                        if theme::nav_item(ui, state.screen == screen, &name).clicked() {
                            state.screen = screen;
                        }
                    }
                });
        });
}

/// The strip under the menu and the screen: the theme choice, and that closing the window
/// doesn't stop Bridge (and to stop it before logging off). Its own panel across the whole
/// width, outside every scroll area, so that it is never cut off and is seen at the smallest
/// window without scrolling.
fn foot(ui: &mut Ui, view: &ShellView<'_>) {
    let frame = Frame::new()
        .fill(theme::palette(ui).bg)
        .inner_margin(Margin::symmetric(12, 6));
    Panel::bottom("foot")
        .resizable(false)
        .frame(frame)
        .show_separator_line(true)
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                theme::theme_choice(
                    ui,
                    match view.lang {
                        Lang::Korean => ["시스템", "어둡게", "밝게"],
                        Lang::English => ["System", "Dark", "Light"],
                    },
                );
                if view.lang == Lang::Korean {
                    ui.add_space(8.0);
                    theme::caption(ui, format!("{} {}", text::CLOSE_WINDOW, text::LOGOFF_NOTE));
                }
            });
        });
}

/// The selected screen, with its heading. Without the Korean font, only the English notice:
/// the screens' safety texts are Korean.
fn content(
    ui: &mut Ui,
    screen: Screen,
    view: &ShellView<'_>,
    screens: &mut dyn FnMut(&mut Ui, Screen),
) {
    match view.lang {
        Lang::English => {
            theme::card(ui, |ui| {
                ui.label(theme::attention(ui, english::FONT_MISSING));
                ui.label(english::NOT_AVAILABLE);
            });
        }
        Lang::Korean => {
            ui.label(RichText::new(screen.names().0).size(22.0).strong());
            ui.add_space(theme::GAP);
            screens(ui, screen);
        }
    }
}

/// The only way to show a dialog: a window inside `content`, the area below the global bar,
/// so that the lock button stays visible and usable. Never `egui::Modal`.
pub fn dialog<R>(
    ctx: &egui::Context,
    content: Rect,
    id: &str,
    title: &str,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> Option<R> {
    // Wide enough for the safety texts to read as paragraphs, never wider than the content.
    let width = (content.width() - 48.0).clamp(240.0, 560.0);
    egui::Window::new(RichText::new(title).size(17.0).strong())
        .id(Id::unique(("agettalk-dialog", id)))
        .collapsible(false)
        .resizable(false)
        .default_width(width)
        .min_width(width)
        .max_width(width)
        .constrain_to(content)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, add_contents)
        .and_then(|r| r.inner)
}
