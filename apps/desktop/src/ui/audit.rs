//! The audit list (design section 3.5). `auditList` can write while it repairs the store, so it
//! is a change: it is only loaded when the owner clicks, each click a new action, never on a
//! timer or on entering the screen.

use std::time::Instant;

use admin_view::actions::UserAction;
use admin_view::convert::ChangeOutcome;
use admin_view::text;
use bridge_admin::proto::OkResult;
use eframe::egui::{Grid, RichText, Ui};

use super::{Frame, Probe, UiAction, earlier_results, result_lines, theme};
use crate::model::{ActionKind, Model};
use crate::worker::control::ChangeReport;

pub fn draw(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    let record = model.action(ActionKind::Audit);
    theme::card(ui, |ui| {
        ui.label(RichText::new(text::AUDIT_NOTE).strong());
        ui.weak(text::AUDIT_WRITE_NOTE);
        ui.add_space(4.0);
        let waiting = record.is_some_and(|r| r.report.is_none());
        let enabled = model.vm.allowed(UserAction::AuditLoad, now) && !waiting;
        let r = ui.add_enabled(enabled, theme::primary(ui, text::AUDIT_LOAD));
        frame.probe(Probe::AuditLoad, &r);
        if r.clicked() {
            frame.act(UiAction::LoadAudit);
        }
    });
    let Some(record) = record else {
        return;
    };
    theme::card(ui, |ui| {
        if let Some(ChangeReport::Change(
            ChangeOutcome::Answered {
                ok: OkResult::Audit(page),
                ..
            },
            _,
        )) = &record.report
        {
            if let Some(warning) = text::audit_omitted(page.omitted) {
                ui.label(theme::attention(ui, warning));
            }
            if page.entries.as_slice().is_empty() {
                ui.weak("기록이 없습니다 (기록되는 5종 사건 가운데).");
            }
            Grid::new("audit-grid")
                .num_columns(4)
                .striped(true)
                .spacing([16.0, 8.0])
                .show(ui, |ui| {
                    for head in ["순번", "시각", "사건", "기기"] {
                        theme::caption(ui, head);
                    }
                    ui.end_row();
                    for entry in page.entries.as_slice() {
                        ui.label(RichText::new(entry.seq.get().to_string()).monospace());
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
    });
}
