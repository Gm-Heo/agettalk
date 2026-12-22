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
    self, Align, Align2, Color32, CornerRadius, FontId, Frame, Id, Key, Layout, Margin, Modifiers,
    Panel, Rect, RichText, ScrollArea, Shape, Stroke, Ui, Vec2,
};

use crate::fonts::{Lang, title_family};
use crate::ui::grain::{self, Look};
use crate::ui::motion::{self, MotionPrefs};
use crate::ui::theme::Mark;
use crate::ui::{english, risky, theme};
use admin_view::grain::GrainShape;

/// The left menu (section 3). The first seven have Ctrl+1 to Ctrl+7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Status,
    Devices,
    Pairing,
    Audit,
    Warnings,
    Help,
    Network,
    /// The agent desktop VM: Hyper-V, the VM helper, the Windows install, on/off (slice 1).
    DesktopVm,
    Profiles,
    ExecProfiles,
    /// The AI chat settings: root folder, projects and agents (G6).
    AiChat,
    /// The MCP connection of the AI CLIs: feature switches, port, verified versions (P3g2).
    Mcp,
    /// The AI agents' schedules: list, pause, resume, delete; never approve (P4e).
    Schedules,
    /// The agent browser's saved logins (step 5).
    BrowserSites,
    SshKeys,
    HostKeys,
    ApprovalKeys,
    Rooms,
    /// What runs and what was refused, ending every CLI, history and retention (J2-J4, B5, H4).
    Activity,
    /// The encrypted backup of the profiles and SSH key files (L5).
    Backup,
}

impl Screen {
    pub const ALL: [Screen; 20] = [
        Screen::Status,
        Screen::Devices,
        Screen::Pairing,
        Screen::Audit,
        Screen::Warnings,
        Screen::Help,
        Screen::Network,
        Screen::DesktopVm,
        Screen::Profiles,
        Screen::ExecProfiles,
        Screen::AiChat,
        Screen::Mcp,
        Screen::Schedules,
        Screen::BrowserSites,
        Screen::SshKeys,
        Screen::HostKeys,
        Screen::ApprovalKeys,
        Screen::Rooms,
        Screen::Activity,
        Screen::Backup,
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
            Screen::Warnings => ("경고", "경고"),
            Screen::Help => ("도움말·복구", "도움말"),
            Screen::Network => ("네트워크", "네트워크"),
            Screen::DesktopVm => ("데스크톱 VM", "VM"),
            Screen::Profiles => ("접속 프로필", "프로필"),
            Screen::ExecProfiles => ("AI CLI 프로필", "AI CLI"),
            Screen::AiChat => ("AI 채팅 설정", "AI 채팅"),
            Screen::Mcp => ("MCP 연결", "MCP"),
            Screen::Schedules => ("AI 예약", "예약"),
            Screen::BrowserSites => ("저장된 로그인", "로그인"),
            Screen::SshKeys => ("SSH 키", "SSH"),
            Screen::HostKeys => ("호스트 키", "호스트"),
            Screen::ApprovalKeys => ("승인 키", "승인 키"),
            Screen::Rooms => ("SSH·DB 방", "방"),
            Screen::Activity => ("활동·보관", "활동"),
            Screen::Backup => ("백업", "백업"),
        }
    }

    fn english_name(self) -> &'static str {
        match self {
            Screen::Status => "Status",
            Screen::Devices => "Devices",
            Screen::Pairing => "Pairing",
            Screen::Audit => "Audit",
            Screen::Warnings => "Warnings",
            Screen::Help => "Help",
            Screen::Network => "Network",
            Screen::DesktopVm => "Desktop VM",
            Screen::Profiles => "Profiles",
            Screen::ExecProfiles => "AI CLI profiles",
            Screen::AiChat => "AI chat settings",
            Screen::Mcp => "MCP connection",
            Screen::Schedules => "AI schedules",
            Screen::BrowserSites => "Saved logins",
            Screen::SshKeys => "SSH keys",
            Screen::HostKeys => "Host keys",
            Screen::ApprovalKeys => "Approval keys",
            Screen::Rooms => "Rooms",
            Screen::Activity => "Activity",
            Screen::Backup => "Backup",
        }
    }

    /// The SSH/DB configuration screens, under their own heading in the menu.
    pub fn config_screen(self) -> Option<ConfigScreen> {
        match self {
            Screen::Profiles => Some(ConfigScreen::Profiles),
            Screen::ExecProfiles => Some(ConfigScreen::ExecProfiles),
            Screen::AiChat => Some(ConfigScreen::AiChat),
            Screen::Mcp => Some(ConfigScreen::Mcp),
            // P4e: `scheduleList`, read when the screen opens (PROTOCOL §13.6 appendix).
            Screen::Schedules => Some(ConfigScreen::Schedules),
            Screen::BrowserSites => Some(ConfigScreen::BrowserSites),
            Screen::SshKeys => Some(ConfigScreen::SshKeys),
            Screen::HostKeys => Some(ConfigScreen::HostKeys),
            Screen::ApprovalKeys => Some(ConfigScreen::ApprovalKeys),
            Screen::Rooms => Some(ConfigScreen::Rooms),
            Screen::Activity => Some(ConfigScreen::Activity),
            // Its changes are profile and key changes: the profile and key lists are read for
            // it, and its results are those of the profile screen.
            Screen::Backup => Some(ConfigScreen::Profiles),
            Screen::Network => Some(ConfigScreen::Network),
            // The Bridge's idle time for the VM (`desktopVmGet`), read when the screen opens.
            Screen::DesktopVm => Some(ConfigScreen::DesktopVm),
            Screen::Status
            | Screen::Devices
            | Screen::Pairing
            | Screen::Audit
            | Screen::Warnings
            | Screen::Help => None,
        }
    }

    fn config(self) -> bool {
        !matches!(self, Screen::Network | Screen::DesktopVm) && self.config_screen().is_some()
    }

    /// Screens with approvals or the buttons that open risky dialogs: they appear at once, with
    /// no fade (`ui-style.md`: no effect that hides or hurries a confirmation).
    pub fn calm(self) -> bool {
        matches!(
            self,
            Screen::Pairing
                | Screen::HostKeys
                | Screen::ApprovalKeys
                | Screen::Mcp
                | Screen::Schedules
                | Screen::BrowserSites
                | Screen::DesktopVm
        )
    }
}

#[derive(Debug)]
pub struct ShellState {
    pub screen: Screen,
    /// The owner's "움직임" choice, if any, and the system's (`motion`).
    pub motion: MotionPrefs,
    /// The owner turned the Bridge switch off while something would be cut: the short inline
    /// confirmation is shown next to it. Nothing is sent until its button.
    pub stop_confirm: bool,
}

impl Default for ShellState {
    fn default() -> Self {
        ShellState {
            screen: Screen::Status,
            motion: MotionPrefs::default(),
            stop_confirm: false,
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
    /// The notification-area icon exists: closing the window hides it there (B2).
    pub tray: bool,
    /// AI rooms with a CLI running, from the newest activity list of the shown run (`None` when
    /// none was read: not known, the switch asks): turning the Bridge off ends them.
    pub ai_rooms_running: Option<usize>,
    /// The owner's last stop was sent and has no answer yet: the switch waits.
    pub stop_sent: bool,
}

/// What the Bridge switch knows about starting the Bridge.
#[derive(Debug, Default)]
pub struct StartView {
    /// This GUI may start one at all (a folder, a process that the admin channel accepts).
    pub available: bool,
    /// No start is on its way and no child started here runs.
    pub can_start: bool,
    /// Why it may not start one at all (the hover of the disabled switch).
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
    /// The owner turned the Bridge switch on in this frame.
    pub start_bridge: bool,
    /// The owner turned it off (at once, or with the inline confirmation's button): the
    /// graceful shutdown, [`super::UiAction::Shutdown`].
    pub stop_bridge: bool,
    /// Where the Bridge switch was drawn and whether it was enabled, if it was.
    pub power: Option<(Rect, bool)>,
    /// Where the inline confirmation's "끄기" was drawn, if it was.
    pub stop_confirm: Option<Rect>,
}

/// What the Bridge switch shows and does, from the connection state and the start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Power {
    pub words: &'static str,
    pub on: bool,
    /// Starting or stopping: the switch waits, disabled.
    pub busy: bool,
    pub enabled: bool,
}

/// One switch for starting and stopping. On: a connected Bridge; a press sends the graceful
/// shutdown. Off: no Bridge answers; a press starts one (section 5, option B). Busy while a
/// start or a stop is on its way (`stop_sent`: the stop has no answer yet; once answered, the
/// state says). A Bridge that can't be vouched for is neither.
pub fn power(vm: &AppVm, start: &StartView, stop_sent: bool, now: Instant) -> Power {
    let conn = vm.conn_state(now);
    let (words, on, busy, action) = match conn {
        ConnState::Connected | ConnState::VersionMismatch | ConnState::ModeUnknown if stop_sent => {
            (text::POWER_STOPPING, true, true, None)
        }
        ConnState::Connected | ConnState::VersionMismatch | ConnState::ModeUnknown => (
            text::POWER_ON,
            true,
            false,
            Some(UserAction::ShutdownGraceful),
        ),
        ConnState::Starting => (text::POWER_STARTING, false, true, None),
        ConnState::ShuttingDown | ConnState::Stopping => (text::POWER_STOPPING, true, true, None),
        // A start on its way, or a child of this window that runs but doesn't answer yet.
        ConnState::DisconnectedOrStale | ConnState::Stopped if !start.can_start => {
            (text::POWER_STARTING, false, true, None)
        }
        ConnState::Stopped => (text::POWER_OFF, false, false, Some(UserAction::StartBridge)),
        ConnState::DisconnectedOrStale => (
            text::POWER_NOT_CONNECTED,
            false,
            false,
            Some(UserAction::StartBridge),
        ),
        ConnState::UntrustedServer => (text::POWER_UNKNOWN, false, false, None),
    };
    let enabled = match action {
        Some(UserAction::StartBridge) => {
            start.available && vm.allowed(UserAction::StartBridge, now)
        }
        Some(a) => vm.allowed(a, now),
        None => false,
    };
    Power {
        words,
        on,
        busy,
        enabled,
    }
}

/// What turning the Bridge off would cut, if anything: the phones connected, the AI rooms
/// running, the operations in progress. A count that is not known asks too (it may be more
/// than zero): `None` only when every count is known and zero.
fn stop_cuts(vm: &AppVm, view: &ShellView<'_>, now: Instant) -> Option<String> {
    let (devices, running) = stop_counts(vm, now);
    match view.lang {
        Lang::Korean => text::stop_cuts(devices, running, view.ai_rooms_running),
        Lang::English => english::stop_cuts(devices, running, view.ai_rooms_running),
    }
}

/// The phones connected and the operations in progress, from the newest state (`None`: not
/// known).
fn stop_counts(vm: &AppVm, now: Instant) -> (Option<u32>, Option<u64>) {
    let status = vm.status(now);
    let devices = status.devices.map(|(_, connected)| connected);
    let running = status
        .running
        .as_deref()
        .map(|list| list.iter().map(|r| r.count.unwrap_or(1)).sum::<u64>());
    (devices, running)
}

/// Colours that never mean "safe": no green (section 7). Shapes and words carry the meaning.
/// ■ 차단됨 is the accent: blue in section 7, white (dark) or black (light) since Mono Dusk
/// (`ui-style.md`), set apart by its ■, its words and its weight.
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
    motion::set(ui.ctx(), state.motion.allowed());
    let before = state.screen;
    for (screen, key) in Screen::ALL.iter().zip(Screen::SHORTCUTS) {
        if ui.ctx().input_mut(|i| i.consume_key(Modifiers::CTRL, key)) {
            state.screen = *screen;
        }
    }

    let conn = vm.conn_state(now);
    let status = vm.status(now);
    let warning_count = vm.warnings(now).len();
    // The Bridge switch's press and its inline confirmation, in the global bar.
    let mut power_out = PowerOut::default();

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
                // Solid, the danger colour: the most visible control of the window.
                let button = theme::lock_button(ui, label);
                // No `add_enabled`: the lock has no disabled state.
                let response = ui.add(button);
                lock_response = Some(response);
                ui.add_space(4.0);
                // The Bridge switch at the right end, placed first so that it keeps its room;
                // the lock's lines take what is left.
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    // In the English fallback too: turning the Bridge off is a safety control.
                    power_out = power_row(ui, &mut state.stop_confirm, vm, view, now);
                    ui.with_layout(Layout::left_to_right(Align::Min), |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            let shown = vm.lock_result(now);
                            if matches!(shown, LockResultView::None) {
                                // One line only: level with the button's text.
                                ui.add_space(10.0);
                            }
                            let (line, color) = lock_line(ui, &status.lock, view.lang);
                            // A state: fixed-width.
                            ui.label(
                                RichText::new(line)
                                    .font(FontId::new(14.0, title_family()))
                                    .color(color),
                            );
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
                });
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let age = status.read_at.map(|at| now.saturating_duration_since(at));
                let (dot, mark) = conn_dot(ui, conn);
                theme::dot(ui, Id::unique("agettalk-conn-dot"), dot, mark);
                let muted = theme::palette(ui).muted;
                // The separators are decoration: the faintest grey.
                let dim = theme::palette(ui).dim;
                let sep = || RichText::new("·").small().color(dim);
                let small = |s: &str| RichText::new(s).small().color(muted);
                // The connection state: fixed-width.
                let state_text = |s: &str| RichText::new(s).font(FontId::new(12.0, title_family()));
                match view.lang {
                    // Ending or off as the owner asked: only that. Its old state and channel
                    // aren't "unconfirmed", there is nothing to confirm (a stop that doesn't
                    // end has its own warning).
                    Lang::Korean if matches!(conn, ConnState::Stopping | ConnState::Stopped) => {
                        ui.label(state_text(text::conn_state(conn)));
                    }
                    Lang::Korean => {
                        // No session at all reads differently from a connected but stale one.
                        let words = match (conn, vm.link()) {
                            (ConnState::DisconnectedOrStale, Link::NotConnected) => {
                                text::CONN_NOT_CONNECTED
                            }
                            _ => text::conn_state(conn),
                        };
                        ui.label(state_text(words));
                        ui.label(sep());
                        ui.label(small(&text::freshness(status.freshness, age)));
                        ui.label(sep());
                        ui.label(small(&text::channel_line(vm.channel(now).as_ref())));
                    }
                    Lang::English => {
                        ui.label(state_text(english::conn_state(conn)));
                    }
                }
                ui.label(sep());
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
    foot(ui, view, &mut state.motion);
    menu(ui, state, view, warning_count);
    let dialog_open = vm.dialog().is_some();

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
                    .show(ui, |ui| {
                        content(ui, state.screen, view, dialog_open, screens)
                    });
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
        start_bridge: power_out.start,
        stop_bridge: power_out.stop,
        power: power_out.rect,
        stop_confirm: power_out.confirm,
    }
}

/// What the Bridge switch reports of this frame.
#[derive(Default)]
struct PowerOut {
    start: bool,
    stop: bool,
    rect: Option<(Rect, bool)>,
    confirm: Option<Rect>,
}

/// The Bridge switch and, after a press that would cut something, its short confirmation, in a
/// right-to-left layout: the switch at the right end, then "취소", "끄기" and what is cut. Only
/// the owner's click starts or stops it, never Enter (as in the risky dialogs) and never a
/// timer.
fn power_row(
    ui: &mut Ui,
    confirm: &mut bool,
    vm: &AppVm,
    view: &ShellView<'_>,
    now: Instant,
) -> PowerOut {
    let mut out = PowerOut::default();
    let p = power(vm, &view.start, view.stop_sent, now);
    // Only a switch that is on and usable can be confirmed off.
    if !(p.on && !p.busy && p.enabled) {
        *confirm = false;
    }
    let korean = view.lang == Lang::Korean;
    let words = if korean {
        p.words
    } else {
        english::power_words(p.words)
    };
    let (shutdown_note, start_note, cancel, stop_word) = if korean {
        (
            text::SHUTDOWN_NOTE,
            text::START_NOTE,
            text::CANCEL,
            text::STOP_CONFIRM,
        )
    } else {
        (
            english::SHUTDOWN_NOTE,
            english::START_NOTE,
            english::CANCEL,
            english::STOP_CONFIRM,
        )
    };
    let r = ui
        .add_enabled_ui(p.enabled, |ui| theme::switch(ui, p.on, p.busy, words))
        .inner;
    let r = match view.start.unavailable {
        Some(why) if !p.on && !p.busy && !view.start.available => {
            r.on_disabled_hover_text(if korean { why } else { english::START_UNAVAILABLE })
        }
        _ if p.on && !p.busy => r.on_hover_text(shutdown_note),
        _ if !p.on && !p.busy => r.on_hover_text(start_note),
        _ => r,
    };
    out.rect = Some((r.rect, r.enabled()));
    if risky::clicked(ui, &r) {
        if !p.on {
            out.start = true;
        } else if *confirm {
            // A second press on the switch: the same as "취소".
            *confirm = false;
        } else if stop_cuts(vm, view, now).is_some() {
            *confirm = true;
        } else {
            out.stop = true;
        }
    }
    if *confirm {
        let cuts = stop_cuts(vm, view, now).unwrap_or_else(|| shutdown_note.to_owned());
        ui.add_space(8.0);
        let cancel = ui.add(theme::button(cancel));
        let stop = ui.add(theme::danger(ui, stop_word));
        ui.label(RichText::new(cuts).color(theme::palette(ui).warning));
        out.confirm = Some(stop.rect);
        if risky::clicked(ui, &stop) {
            out.stop = true;
            *confirm = false;
        } else if risky::clicked(ui, &cancel) || risky::escape(ui) {
            *confirm = false;
        }
    }
    out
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

/// The mark before the connection words: a filled dot when connected, a hollow one when not
/// known, a warning triangle or a danger diamond when something is off. The words say it all
/// the same.
fn conn_dot(ui: &Ui, conn: ConnState) -> (Color32, Mark) {
    let p = theme::palette(ui);
    match conn {
        ConnState::Connected => (p.accent, Mark::Filled),
        ConnState::Starting
        | ConnState::DisconnectedOrStale
        | ConnState::Stopping
        | ConnState::Stopped => (p.muted, Mark::Hollow),
        ConnState::ShuttingDown | ConnState::VersionMismatch | ConnState::ModeUnknown => {
            (p.warning, Mark::Triangle)
        }
        ConnState::UntrustedServer => (p.danger, Mark::Diamond),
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
/// closed the notice or the result of the last start.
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
        // Ending or off as asked: no "마지막으로 확인한 상태", which reads as a problem.
        ConnState::Stopping | ConnState::Stopped => Some(text::conn_state(conn).to_owned()),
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
    let start_lines: &[(String, bool)] = if korean { &view.start.lines } else { &[] };
    if lines.is_empty() && notice.is_none() && start_lines.is_empty() {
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
                    // Starting is the global bar's Bridge switch: here only its result.
                    if korean && view.start.dismissable && ui.button(text::START_DISMISS).clicked()
                    {
                        out.dismiss_start = true;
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
                    // The selection's mark goes behind the rows, and moves to the selected one.
                    let mark = ui.painter().add(Shape::Noop);
                    let origin = ui.cursor().top();
                    let mut selected: Option<Rect> = None;
                    // Narrow: less indent and spacing, so that the label fits the short menu.
                    let group = |ui: &mut Ui, label: &str| {
                        ui.horizontal(|ui| {
                            ui.add_space(if short { 6.0 } else { 14.0 });
                            let mut text = theme::label_text(ui, label);
                            if short {
                                text = text.extra_letter_spacing(0.4);
                            }
                            ui.add(egui::Label::new(text).truncate());
                        });
                        ui.add_space(4.0);
                    };
                    group(ui, "Bridge");
                    let mut config_heading = false;
                    for screen in Screen::ALL {
                        if screen.config() && !config_heading {
                            config_heading = true;
                            ui.add_space(12.0);
                            group(
                                ui,
                                match view.lang {
                                    Lang::Korean => "SSH·DB·AI CLI",
                                    Lang::English => "SSH/DB/AI CLI",
                                },
                            );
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
                        let r = theme::nav_item(ui, state.screen == screen, &name);
                        if state.screen == screen {
                            selected = Some(r.rect);
                        }
                        if r.clicked() {
                            state.screen = screen;
                        }
                    }
                    if let Some(rect) = selected {
                        // Measured from the top of the rows, so that scrolling doesn't animate.
                        let ctx = ui.ctx();
                        let offset = ctx.animate_value_with_time(
                            Id::unique("agettalk-menu-mark"),
                            rect.top() - origin,
                            motion::time(ctx, motion::NORMAL),
                        );
                        let p = theme::palette(ui);
                        ui.painter().set(
                            mark,
                            theme::nav_mark(p, rect.left(), origin + offset, rect.width()),
                        );
                    }
                });
        });
}

/// The strip under the menu and the screen: the theme choice, and that closing the window
/// doesn't stop Bridge (and to stop it before logging off). Its own panel across the whole
/// width, outside every scroll area, so that it is never cut off and is seen at the smallest
/// window without scrolling.
fn foot(ui: &mut Ui, view: &ShellView<'_>, motion_prefs: &mut MotionPrefs) {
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
                ui.add_space(4.0);
                theme::motion_choice(
                    ui,
                    motion_prefs,
                    match view.lang {
                        Lang::Korean => theme::MOTION_KOREAN,
                        Lang::English => theme::MOTION_ENGLISH,
                    },
                );
                if view.lang == Lang::Korean {
                    ui.add_space(8.0);
                    let close = if view.tray {
                        text::CLOSE_TO_TRAY
                    } else {
                        text::CLOSE_WINDOW
                    };
                    theme::caption(ui, format!("{close} {}", text::LOGOFF_NOTE));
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
    dialog_open: bool,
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
            // A new screen fades in, except the calm ones and under a dialog. Only its
            // opacity: nothing moves, so no click lands elsewhere.
            let opacity = fade_in(ui, screen, screen.calm() || dialog_open);
            if opacity < 1.0 {
                ui.multiply_opacity(opacity);
            }
            // The home screen's head has the stippled backdrop; never under a dialog.
            let backdrop = (screen == Screen::Status && !dialog_open).then(|| grain::reserve(ui));
            let top = ui.cursor().left_top();
            let width = ui.available_width();
            theme::section_label(ui, screen.english_name());
            theme::dim_headline(ui, screen.names().0, theme::HEADLINE_SIZE);
            if let Some(slot) = backdrop {
                let used = ui.cursor().top() - top.y;
                if used < HOME_HEAD {
                    ui.add_space(HOME_HEAD - used);
                }
                let rect = Rect::from_min_size(top, Vec2::new(width, ui.cursor().top() - top.y));
                grain::paint_behind(
                    ui,
                    slot,
                    rect,
                    Id::unique("agettalk-home-grain"),
                    Look {
                        shape: GrainShape::Hills,
                        seed: 7,
                        // Behind the headline: fainter.
                        intensity: 0.6,
                    },
                );
            }
            ui.add_space(theme::GAP);
            screens(ui, screen);
        }
    }
}

/// The height of the home screen's head, over its backdrop.
const HOME_HEAD: f32 = 112.0;

/// The opacity of a screen's content: from 0 to 1 over [`motion::PAGE`] after the screen was
/// chosen, 1 at once when `calm` or with motion off. Asks for frames only while it fades.
fn fade_in(ui: &Ui, screen: Screen, calm: bool) -> f32 {
    let ctx = ui.ctx();
    let id = Id::unique("agettalk-screen-fade");
    let now = ctx.input(|i| i.time);
    let since = ctx.data_mut(|d| {
        let shown = d.get_temp_mut_or_insert_with(id, || (screen, now));
        if shown.0 != screen {
            *shown = (screen, now);
        }
        shown.1
    });
    let time = motion::time(ctx, motion::PAGE);
    if calm || time <= 0.0 {
        return 1.0;
    }
    let t = (((now - since) as f32) / time).clamp(0.0, 1.0);
    if t < 1.0 {
        ctx.request_repaint();
    }
    egui::emath::easing::cubic_out(t)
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
    egui::Window::new(RichText::new(title).font(FontId::new(17.0, title_family())))
        .id(Id::unique(("agettalk-dialog", id)))
        // A confirmation appears and goes at once: no effect hides or hurries it.
        .fade_in(false)
        .fade_out(false)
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
