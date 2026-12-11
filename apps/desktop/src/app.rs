//! The eframe app: drains the workers' events, ticks the view-model, and draws the shell, the
//! screens and the dialogs. **The UI thread does no I/O**: everything goes through [`Workers`].

use std::time::{Duration, Instant};

use eframe::egui;

use crate::fonts::Lang;
use admin_view::actions::ConnState;
use bridge_admin::proto::{InstanceId, ShutdownMeaning};

use crate::launch::{self, LaunchEvent, LaunchState, Launcher};
use crate::model::{ChildExit, Model};
use crate::tray::{self, Tray, TrayState};
use crate::ui::shell::{Screen, ShellView, StartView};
use crate::ui::{self, UiState};
use crate::worker::Workers;
use crate::worker::control::ControlCmd;

/// The freshness texts count seconds, so redraw at least this often.
const REFRESH: Duration = Duration::from_millis(250);

pub struct DesktopApp {
    model: Model,
    workers: Workers,
    /// Starts the Bridge (section 5, option B). `None` when this GUI may not start one.
    launcher: Option<Launcher>,
    launch: LaunchState,
    /// Why this GUI may not start a Bridge (the hover of the disabled switch).
    start_unavailable: Option<&'static str>,
    /// The run shown when the Bridge switch was turned on: the child's own run is any other one.
    start_before: Option<InstanceId>,
    /// The run that the running child serves, and the newest shutdown meaning read from it.
    child_run: Option<(InstanceId, ShutdownMeaning)>,
    /// The meaning read from the run of the child whose exit is shown, if it served one.
    exit_meaning: Option<ShutdownMeaning>,
    ui: UiState,
    lang: Lang,
    notes: Vec<String>,
    /// Why nothing at all can be sent, for the lock result.
    no_target: Option<&'static str>,
    /// Minimised, or hidden in the tray: both slow the polls and drop the pairing values.
    minimized: Option<bool>,
    last_screen: Option<Screen>,
    /// The notification-area icon (B2, Windows). `None`: closing the window ends the program.
    tray: Option<Tray>,
    /// The window was closed into the tray.
    hidden: bool,
    /// The owner chose "Quit" in the tray's menu: the next close request isn't cancelled.
    quitting: bool,
    /// The firewall step running off the UI thread (the administrator prompt waits there).
    firewall: Option<FirewallTask>,
    /// Writes the owner's "움직임" choice off the UI thread (`ui::motion::spawn_saver`). `None`:
    /// no file for it, the choice lasts for this run.
    motion_saver: Option<std::sync::mpsc::Sender<bool>>,
    /// The choice last sent to be saved (or read at start).
    motion_saved: Option<bool>,
}

type FirewallTask = std::sync::mpsc::Receiver<(
    bridge_admin::firewall::FirewallStep,
    Result<(), bridge_admin::firewall::FirewallError>,
)>;

/// The firewall step through the one administrator prompt, for Windows' own `netsh.exe` only:
/// the command line is computed here, unelevated (`bridge_admin::firewall::apply_with_prompt`).
/// No program of this (user-writable) install is ever started as administrator, and this window
/// itself never runs as administrator.
fn start_firewall(step: bridge_admin::firewall::FirewallStep) -> FirewallTask {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = bridge_admin::firewall::apply_with_prompt(step);
        let _ = tx.send((step, result));
    });
    rx
}

/// AI rooms with a CLI running, from the newest activity list if it is of the shown run: the
/// Bridge switch asks before it ends them. `None` when no such list was read: not known, so
/// the switch asks too.
fn ai_rooms_running(model: &Model) -> Option<usize> {
    let list = &model.config.activity;
    let shown = model.vm.last_state().map(|l| l.instance_id);
    match &list.page {
        Some(page) if list.instance.is_some() && list.instance == shown => Some(
            page.ai_rooms
                .as_slice()
                .iter()
                .filter(|r| r.phase.is_running())
                .count(),
        ),
        _ => None,
    }
}

impl DesktopApp {
    pub fn new(
        model: Model,
        workers: Workers,
        launcher: Option<Launcher>,
        start_unavailable: Option<&'static str>,
        lang: Lang,
        notes: Vec<String>,
        no_target: Option<&'static str>,
    ) -> Self {
        DesktopApp {
            model,
            workers,
            launcher,
            launch: LaunchState::default(),
            start_unavailable,
            start_before: None,
            child_run: None,
            exit_meaning: None,
            ui: {
                let mut ui = UiState::default();
                // Read once: the system's "show animations" setting.
                ui.shell.motion.os_reduced = ui::motion::os_reduced();
                ui
            },
            lang,
            notes,
            no_target,
            minimized: None,
            last_screen: None,
            firewall: None,
            tray: None,
            hidden: false,
            quitting: false,
            motion_saver: None,
            motion_saved: None,
        }
    }

    /// With the notification-area icon (B2): closing the window then hides it there.
    pub fn with_tray(mut self, tray: Option<Tray>) -> Self {
        self.tray = tray;
        self
    }

    /// The owner's saved "움직임" choice (read at start) and where a new one is written. It wins
    /// over the system's setting.
    pub fn with_motion_file(mut self, file: Option<std::path::PathBuf>) -> Self {
        if let Some(file) = file {
            let saved = ui::motion::load_choice(&file);
            self.ui.shell.motion.choice = saved;
            self.motion_saved = saved;
            self.motion_saver = Some(ui::motion::spawn_saver(file));
        }
        self
    }

    /// The tray's clicks and menu choices, then what a close request does. Its events wake
    /// egui, so this runs while the window is hidden too.
    fn tray_logic(&mut self, ctx: &egui::Context, now: Instant) {
        use egui::ViewportCommand;
        let inputs = self.tray.as_ref().map(Tray::drain).unwrap_or_default();
        let mut actions: Vec<tray::Action> = inputs
            .into_iter()
            .map(|input| tray::action(input, TrayState::of(&self.model.vm, now)))
            .collect();
        // Another copy of this program was started: it ended and asks this one to show itself.
        if crate::single_instance::take_show_request() {
            actions.push(tray::Action::Show { pairing: false });
        }
        for action in actions {
            match action {
                tray::Action::Show { pairing } => {
                    // The request's own prompt. Only ever entering the pairing screen, never
                    // leaving it: leaving is the shell's to report.
                    if pairing {
                        self.ui.shell.screen = Screen::Pairing;
                    }
                    self.hidden = false;
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    // Only when minimised: a restore would also undo a maximised window.
                    if ctx.input(|i| i.viewport().minimized) == Some(true) {
                        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
                    }
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                }
                tray::Action::Quit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
            ctx.request_repaint();
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            match tray::on_close(self.tray.is_some(), self.quitting) {
                tray::OnClose::Hide => {
                    ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                    ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                    self.hidden = true;
                }
                tray::OnClose::Exit => {}
            }
        }
    }
}

impl eframe::App for DesktopApp {
    /// Also runs while the window is minimised, whenever a worker reports something.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let now = Instant::now();
        for event in self.workers.drain() {
            self.model.apply(event, now);
        }
        self.tray_logic(ctx, now);
        // While the child started here runs, any run other than the one shown at the press is
        // its own: remember the newest meaning read from it, for its exit code (7).
        if matches!(
            self.launch,
            LaunchState::Requested | LaunchState::Running { .. }
        ) && let Some(last) = self.model.vm.last_state()
            && Some(last.instance_id) != self.start_before
        {
            self.child_run = Some((last.instance_id, last.state.shutdown_meaning()));
        }
        if let Some(launcher) = &self.launcher {
            for event in launcher.drain() {
                if let LaunchEvent::Exited(code) = event {
                    // Code 1: the child never served (another Bridge may hold the folder),
                    // so the run seen meanwhile isn't its own. An exit without a run of its own
                    // leaves what is known of an earlier one.
                    let run = self.child_run.take();
                    self.exit_meaning = run.map(|(_, meaning)| meaning);
                    if let Some((run, meaning)) = run
                        && code != Some(1)
                    {
                        // Its own run has ended: the evidence that the owner's stop of that
                        // run is over ("Bridge 꺼짐"), which a closed session alone isn't.
                        self.model.vm.on_bridge_exited(run);
                        self.model.child_exit = Some(ChildExit { code, run, meaning });
                    }
                }
                self.launch.apply(event, now);
            }
        }
        if self.model.vm.conn_state(now) == ConnState::Connected {
            self.launch.on_connected();
        }
        // The firewall rule after a confirmed network save or the owner's retry (Windows): one
        // at a time, off the UI thread. Elsewhere the step is dropped (nothing to do).
        if let Some(rx) = &self.firewall
            && let Ok((step, result)) = rx.try_recv()
        {
            self.model.firewall_line = Some(admin_view::text::firewall_result(step, &result));
            self.model.firewall_busy = false;
            self.firewall = None;
        }
        if self.firewall.is_none()
            && let Some(step) = self.model.firewall_due.take()
            && cfg!(windows)
        {
            self.model.firewall_busy = true;
            self.firewall = Some(start_firewall(step));
        }
        // Hidden in the tray counts as minimised.
        let away = match ctx.input(|i| i.viewport().minimized) {
            Some(minimized) => Some(minimized || self.hidden),
            None => self.hidden.then_some(true),
        };
        if let Some(minimized) = away
            && self.minimized != Some(minimized)
        {
            self.minimized = Some(minimized);
            self.model.vm.on_minimized(minimized, now);
            if minimized {
                self.model.forget_qr();
            }
            self.workers.send(ControlCmd::Minimized(minimized));
        }
        // Reads only.
        self.model.tick(now, &self.workers);
        let screen = self.ui.shell.screen;
        if screen == Screen::Devices && self.last_screen != Some(Screen::Devices) {
            self.model.entered_devices();
        }
        self.last_screen = Some(screen);
        // The pairing values are only kept while their screen can be drawn.
        self.model
            .vm
            .set_pairing_screen(screen == Screen::Pairing && self.lang == Lang::Korean, now);
        let shown = self.minimized != Some(true) && self.lang == Lang::Korean;
        self.model.reads(
            shown && screen == Screen::Devices,
            shown && screen == Screen::Pairing,
            now,
            &self.workers,
        );
        // The open configuration screen's lists. Reads only.
        let config = screen.config_screen().filter(|_| shown);
        self.model.config_reads(config, &self.workers);
        // The newest state that the window has: no reads of its own.
        if let Some(tray) = &mut self.tray {
            tray.show(TrayState::of(&self.model.vm, now));
        }
        ctx.request_repaint_after(REFRESH);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let now = Instant::now();
        // An exit's meaning (7) only from the state of the run that the child served.
        let start_lines = launch::lines(
            &self.launch,
            self.model.vm.conn_state(now),
            self.exit_meaning,
            now,
        );
        let view = ShellView {
            lang: self.lang,
            notes: &self.notes,
            gui_version: env!("CARGO_PKG_VERSION"),
            no_target: self.no_target,
            start: StartView {
                available: self.launcher.is_some(),
                can_start: self.launch.can_start(),
                unavailable: self.start_unavailable,
                dismissable: self.launch.dismissable() && !start_lines.is_empty(),
                lines: start_lines,
            },
            tray: self.tray.is_some(),
            ai_rooms_running: ai_rooms_running(&self.model),
            stop_sent: ui::shutdown::stop_sent(&self.model),
        };
        // The lock goes to the safety worker from inside the shell, as soon as the press is
        // known: before the screens are drawn, so that a slow frame can't hold it up.
        let workers = &self.workers;
        let (out, frame) = ui::draw(ui, &mut self.ui, &self.model, &view, now, &mut || {
            workers.press_lock()
        });
        if out.lock_pressed {
            self.model.lock_sent(now);
        }
        if frame.pairing_drawn {
            self.model.vm.on_pairing_drawn(now);
        }
        if frame.config_drawn {
            self.model.vm.on_config_drawn(now);
        }
        self.model.results_drawn(&frame.results_drawn);
        if out.left_pairing {
            self.model.vm.on_left_pairing();
            self.model.forget_qr();
        }
        if out.dismiss_notice {
            self.model.vm.dismiss_notice();
        }
        if out.dismiss_start {
            self.launch.dismiss();
        }
        // The owner's own press only: nothing starts the Bridge by itself (A21). The shell
        // only offers it in a state that allows it.
        if out.start_bridge
            && self.launch.can_start()
            && let Some(launcher) = &self.launcher
        {
            self.launch = LaunchState::Requested;
            self.start_before = self.model.vm.last_state().map(|l| l.instance_id);
            self.child_run = None;
            launcher.start();
        }
        // A new "움직임" choice is kept for the next start.
        let motion = self.ui.shell.motion.choice;
        if motion != self.motion_saved
            && let (Some(on), Some(saver)) = (motion, &self.motion_saver)
        {
            let _ = saver.send(on);
            self.motion_saved = motion;
        }
        // The owner's clicks of this frame, with the same `now` that drew them.
        for action in frame.actions {
            self.model.act(action, now, &self.workers);
        }
    }
}
