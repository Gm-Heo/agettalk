//! The home screen (design section 3.2). A stale state is drawn greyed out as "마지막으로
//! 확인한 상태". The unlock button only opens the dialog ([`super::unlock`]); the unlock itself
//! is only ever the dialog's confirm button.

use std::time::Instant;

use admin_view::actions::UserAction;
use admin_view::freshness::Freshness;
use admin_view::status::LockLine;
use admin_view::text;
use eframe::egui::{Grid, RichText, Ui};

use super::{Frame, Probe, UiAction, earlier_results, result_lines};
use crate::model::{ActionKind, Model};

pub fn draw(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    let vm = &model.vm;
    let status = vm.status(now);
    let current = status.freshness != Freshness::Unconfirmed;
    let age = status
        .read_at
        .map(|at| now.saturating_duration_since(at).as_secs());
    let value = |ui: &mut Ui, s: String| {
        if current { ui.label(s) } else { ui.weak(s) }
    };
    if !current {
        ui.weak(text::freshness(
            status.freshness,
            status.read_at.map(|at| now.saturating_duration_since(at)),
        ));
    }

    Grid::new("status-grid")
        .num_columns(2)
        .spacing([16.0, 6.0])
        .show(ui, |ui| {
            ui.strong("Bridge");
            let server = &status.server;
            value(
                ui,
                format!(
                    "{} · {} · 서버 키 {}",
                    server
                        .name
                        .as_deref()
                        .map_or(text::UNKNOWN.to_owned(), |n| {
                            text::quoted_name(&text::safe_name(n))
                        }),
                    server.addr.as_deref().unwrap_or(text::UNKNOWN),
                    server.fingerprint.as_deref().unwrap_or(text::UNKNOWN),
                ),
            );
            ui.end_row();

            ui.strong("긴급 차단");
            ui.horizontal_wrapped(|ui| {
                value(ui, text::lock_line(&status.lock));
                let locked = matches!(status.lock, LockLine::Locked { current: true, .. });
                if locked {
                    let enabled = vm.allowed(UserAction::Unlock, now) && vm.dialog().is_none();
                    let r = ui.add_enabled(enabled, eframe::egui::Button::new(text::UNLOCK_BUTTON));
                    frame.probe(Probe::UnlockOpen, &r);
                    if r.clicked() {
                        frame.act(UiAction::OpenUnlock);
                    }
                }
            });
            ui.end_row();

            ui.strong("연결");
            value(ui, text::devices_line(status.devices));
            ui.end_row();

            ui.strong("외부 접속");
            value(ui, text::EXTERNAL_ACCESS.to_owned());
            ui.end_row();

            ui.strong("종료 단계");
            ui.vertical(|ui| {
                match status.shutdown {
                    Some(m) => value(ui, text::shutdown_meaning(m).to_owned()),
                    None => value(ui, text::UNKNOWN.to_owned()),
                };
                value(ui, text::blockers(status.blockers.as_deref()));
            });
            ui.end_row();

            ui.strong("저장 안 된 차단·폐기");
            let mut line = text::unsaved_line(&status.unsaved);
            if let Some(age) = age {
                line.push(' ');
                line.push_str(&text::read_age(age));
            }
            value(ui, line);
            ui.end_row();

            ui.strong("저장 중단");
            value(
                ui,
                status
                    .saving
                    .map_or(text::UNKNOWN, text::saving_stopped)
                    .to_owned(),
            );
            ui.end_row();

            ui.strong("실행 방식");
            value(ui, text::mode(status.mode).to_owned());
            ui.end_row();
        });

    if let Some(record) = model.action(ActionKind::Unlock) {
        ui.separator();
        ui.strong("마지막 차단 해제 요청");
        for line in result_lines(record) {
            ui.label(line);
        }
        earlier_results(ui, model, ActionKind::Unlock, frame);
    }
    ui.separator();
    ui.label(RichText::new(text::DEV_BUILD_NOTE).weak());
}
