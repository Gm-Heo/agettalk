//! The "AI 예약" screen (P4e; design `admin-gui.md` §3.16): the AI agents' schedules, with
//! pause, resume and delete. Only drawing; the rules and every text are `admin_view`'s
//! ([`admin_view::schedule`], `admin_view::text`).
//!
//! `scheduleList` is read when the screen opens ([`crate::model::Model::config_reads`],
//! `ConfigScreen::Schedules`); each button opens its [`ConfigTarget::schedule`] dialog (delete
//! asks for `예약 삭제`), and only the dialog's button sends a change. **The PC never
//! approves**: there is no approve button at all, and the notes say that approving is the
//! phone's. Resume loosens, so it is off during the emergency lock.

use std::time::Instant;

use admin_view::config::{ConfigScreen, ConfigTarget};
use admin_view::schedule::{self as rules, ADMIN_COMMANDS_WIRED, ScheduleAction};
use admin_view::text;
use bridge_admin::proto::ScheduleListView;
use eframe::egui::{Button, Grid, RichText, Ui};

use super::config::{can_change, list_head, not_read, notes, open, results, same_run};
use super::{Frame, Probe, theme};
use crate::model::Model;

pub fn draw(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    let screen = ConfigScreen::Schedules;
    results(ui, model, screen, frame);
    let list = &model.config.schedules;
    list_head(ui, list, 0, screen, frame);
    let fresh = same_run(model, list);
    notes(ui, model, screen, fresh || list.page.is_none(), true);
    table(ui, list.page.as_ref(), model, now, frame);
}

/// The screen for `list` (`None`: not read yet).
pub fn table(
    ui: &mut Ui,
    list: Option<&ScheduleListView>,
    model: &Model,
    now: Instant,
    frame: &mut Frame,
) {
    for note in text::SCHEDULE_NOTES {
        theme::caption(ui, note);
    }
    ui.add_space(4.0);
    if !ADMIN_COMMANDS_WIRED {
        ui.label(theme::attention(ui, text::SCHEDULE_NOT_WIRED).strong());
    }
    let Some(list) = list else {
        not_read(ui, model, &model.config.schedules);
        return;
    };
    if !list.scheduler_on {
        ui.label(theme::attention(ui, text::SCHEDULE_SCHEDULER_OFF).strong());
    }
    if let Some(line) = text::schedule_omitted(list.omitted) {
        ui.label(theme::attention(ui, line).strong());
    }
    let shown = &model.config.schedules;
    // Rows of another run (or a list that isn't the model's): greyed out, no dialog.
    let run = shown.instance;
    let fresh = shown.page.as_ref() == Some(list) && same_run(model, shown);
    let change = ADMIN_COMMANDS_WIRED && fresh && can_change(model, now, ConfigScreen::Schedules);
    let locked = model.vm.config_locked();
    theme::section(ui, text::SCHEDULE_TITLE, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        let items = list.schedules.as_slice();
        if items.is_empty() {
            ui.weak(text::SCHEDULE_EMPTY);
            return;
        }
        Grid::new("ai-schedules")
            .num_columns(text::SCHEDULE_COLUMNS.len())
            .striped(true)
            .spacing([14.0, 8.0])
            .show(ui, |ui| {
                for head in text::SCHEDULE_COLUMNS {
                    theme::caption(ui, head);
                }
                ui.end_row();
                for s in items {
                    for cell in text::schedule_cells(s) {
                        ui.label(cell);
                    }
                    ui.end_row();
                }
            });
        // Each schedule's buttons, below the table (wrapped to the window's width).
        for (i, s) in items.iter().enumerate() {
            theme::card(ui, |ui| {
                let [agent, project, ..] = text::schedule_cells(s);
                ui.label(RichText::new(format!("{agent} · {project}")).strong());
                ui.horizontal_wrapped(|ui| {
                    for action in ScheduleAction::ALL {
                        let fits = rules::allowed(s, action);
                        // Resuming loosens: not during the emergency lock.
                        let enabled = change && fits.is_ok() && !(locked && action.loosens());
                        let label = match action {
                            ScheduleAction::Pause => text::SCHEDULE_PAUSE_BUTTON,
                            ScheduleAction::Resume => text::SCHEDULE_RESUME_BUTTON,
                            ScheduleAction::Delete => text::SCHEDULE_DELETE_BUTTON,
                        };
                        let r = ui.add_enabled(enabled, Button::new(label));
                        let r = match fits {
                            Err(why) => r.on_disabled_hover_text(why),
                            Ok(()) if !ADMIN_COMMANDS_WIRED => {
                                r.on_disabled_hover_text(text::SCHEDULE_NOT_WIRED)
                            }
                            Ok(()) => r,
                        };
                        if i == 0 {
                            frame.probe(
                                match action {
                                    ScheduleAction::Pause => Probe::SchedulePause,
                                    ScheduleAction::Resume => Probe::ScheduleResume,
                                    ScheduleAction::Delete => Probe::ScheduleDelete,
                                },
                                &r,
                            );
                        }
                        // The click opens the dialog only; its button sends the change.
                        if r.clicked()
                            && let Ok(target) = ConfigTarget::schedule(s, action, run)
                        {
                            open(frame, target);
                        }
                    }
                });
            });
        }
    });
}
