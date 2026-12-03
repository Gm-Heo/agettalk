//! Warnings (design section 3.7). They stay until a newer state no longer shows them, and
//! nothing runs because of one: this screen only draws.

use std::time::Instant;

use admin_view::text;
use eframe::egui::{RichText, Ui};

use crate::model::Model;

pub fn draw(ui: &mut Ui, model: &Model, now: Instant) {
    let warnings = model.vm.warnings(now);
    ui.label(text::channel_line(model.vm.channel(now).as_ref()));
    ui.separator();
    if warnings.is_empty() {
        ui.label(text::NO_KNOWN_WARNINGS);
    }
    for warning in warnings {
        ui.label(RichText::new(format!("▲ {}", text::warning(warning))).strong());
        ui.add_space(4.0);
    }
    ui.separator();
    ui.weak(text::WARNINGS_STAY);
}
