//! The audit list (design section 3.5). `auditList` can write while it repairs the store, so it
//! is a change: it is only loaded when the owner clicks, each click a new action, never on a
//! timer or on entering the screen.

use std::time::Instant;

use admin_view::actions::UserAction;
use admin_view::convert::ChangeOutcome;
use admin_view::text;
use bridge_admin::proto::OkResult;
use eframe::egui::{Button, Grid, RichText, Ui};

use super::{Frame, Probe, UiAction, earlier_results, result_lines};
use crate::model::{ActionKind, Model};
use crate::worker::control::ChangeReport;

pub fn draw(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    ui.label(RichText::new(text::AUDIT_NOTE).strong());
    ui.weak(text::AUDIT_WRITE_NOTE);
    let record = model.action(ActionKind::Audit);
    let waiting = record.is_some_and(|r| r.report.is_none());
    let enabled = model.vm.allowed(UserAction::AuditLoad, now) && !waiting;
    let r = ui.add_enabled(enabled, Button::new(text::AUDIT_LOAD));
    frame.probe(Probe::AuditLoad, &r);
    if r.clicked() {
        frame.act(UiAction::LoadAudit);
    }
    let Some(record) = record else {
        return;
    };
    ui.separator();
    if let Some(ChangeReport::Change(
        ChangeOutcome::Answered {
            ok: OkResult::Audit(page),
            ..
        },
        _,
    )) = &record.report
    {
        if let Some(warning) = text::audit_omitted(page.omitted) {
            ui.label(RichText::new(warning).strong());
        }
        if page.entries.as_slice().is_empty() {
            ui.label("기록이 없습니다 (기록되는 5종 사건 가운데).");
        }
        Grid::new("audit-grid")
            .num_columns(4)
            .striped(true)
            .show(ui, |ui| {
                ui.strong("순번");
                ui.strong("시각");
                ui.strong("사건");
                ui.strong("기기");
                ui.end_row();
                for entry in page.entries.as_slice() {
                    ui.label(entry.seq.get().to_string());
                    ui.label(text::unix_time(entry.at));
                    ui.label(text::audit_event(&entry.event));
                    ui.label(text::audit_device(&entry.device));
                    ui.end_row();
                }
            });
    } else {
        for line in result_lines(record) {
            ui.label(line);
        }
    }
    earlier_results(ui, model, ActionKind::Audit, frame);
}
