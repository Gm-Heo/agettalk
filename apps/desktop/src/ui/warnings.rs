//! Warnings (design section 3.7). They stay until a newer state no longer shows them, and
//! nothing runs because of one: this screen only draws.

use std::time::Instant;

use admin_view::text;
use eframe::egui::Ui;

use super::theme;
use crate::model::Model;

pub fn draw(ui: &mut Ui, model: &Model, now: Instant) {
    let warnings = model.vm.warnings(now);
    theme::card(ui, |ui| {
        ui.label(text::channel_line(model.vm.channel(now).as_ref()));
    });
    if warnings.is_empty() {
        theme::card(ui, |ui| {
            ui.label(text::NO_KNOWN_WARNINGS);
        });
    }
    for warning in warnings {
        theme::card(ui, |ui| {
            ui.label(theme::attention(ui, format!("▲ {}", text::warning(warning))).strong());
        });
    }
    theme::caption(ui, text::WARNINGS_STAY);
}
