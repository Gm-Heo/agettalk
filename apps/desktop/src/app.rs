//! The eframe app: drains the workers' events, ticks the view-model, and draws the shell, the
//! screens and the dialogs. **The UI thread does no I/O**: everything goes through [`Workers`].

use std::time::{Duration, Instant};

use eframe::egui;

use crate::fonts::Lang;
use crate::model::Model;
use crate::ui::shell::{Screen, ShellView};
use crate::ui::{self, UiState};
use crate::worker::Workers;
use crate::worker::control::ControlCmd;

/// The freshness texts count seconds, so redraw at least this often.
const REFRESH: Duration = Duration::from_millis(250);

pub struct DesktopApp {
    model: Model,
    workers: Workers,
    ui: UiState,
    lang: Lang,
    notes: Vec<String>,
    /// Why nothing at all can be sent, for the lock result.
    no_target: Option<&'static str>,
    minimized: Option<bool>,
    last_screen: Option<Screen>,
}

impl DesktopApp {
    pub fn new(
        model: Model,
        workers: Workers,
        lang: Lang,
        notes: Vec<String>,
        no_target: Option<&'static str>,
    ) -> Self {
        DesktopApp {
            model,
            workers,
            ui: UiState::default(),
            lang,
            notes,
            no_target,
            minimized: None,
            last_screen: None,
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
        if let Some(minimized) = ctx.input(|i| i.viewport().minimized)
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
        ctx.request_repaint_after(REFRESH);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let now = Instant::now();
        let view = ShellView {
            lang: self.lang,
            notes: &self.notes,
            gui_version: env!("CARGO_PKG_VERSION"),
            no_target: self.no_target,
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
        // The owner's clicks of this frame, with the same `now` that drew them.
        for action in frame.actions {
            self.model.act(action, now, &self.workers);
        }
    }
}
