//! The home screen (design section 3.2). A stale state is drawn greyed out as "마지막으로
//! 확인한 상태". The unlock button only opens the dialog ([`super::unlock`]); the unlock itself
//! is only ever the dialog's confirm button. Under the state: what a stop that doesn't end by
//! itself needs ([`super::shutdown::recovery`]).

use std::time::Instant;

use admin_view::actions::UserAction;
use admin_view::freshness::Freshness;
use admin_view::status::LockLine;
use admin_view::text;
use eframe::egui::{RichText, Ui};

use super::{Frame, Probe, UiAction, earlier_results, result_lines, theme};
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
        ui.label(theme::attention(
            ui,
            text::freshness(
                status.freshness,
                status.read_at.map(|at| now.saturating_duration_since(at)),
            ),
        ));
        ui.add_space(4.0);
    }

    theme::card(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 12.0;
        let server = &status.server;
        theme::row(ui, "Bridge", |ui| {
            value(
                ui,
                format!(
                    "{} · {}",
                    server
                        .name
                        .as_deref()
                        .map_or(text::UNKNOWN.to_owned(), |n| {
                            text::quoted_name(&text::safe_name(n))
                        }),
                    server.addr.as_deref().unwrap_or(text::UNKNOWN),
                ),
            );
            let key = format!(
                "서버 키 {}",
                server.fingerprint.as_deref().unwrap_or(text::UNKNOWN)
            );
            if current {
                ui.label(RichText::new(key).monospace().small());
            } else {
                ui.weak(RichText::new(key).monospace().small());
            }
            // SEC-KEY-02: days left on the server certificate; a warning once it is due.
            if let Some(cert) = &server.cert {
                let line = text::server_cert_line(cert);
                if cert.renew_due && current {
                    ui.label(theme::attention(ui, format!("▲ {line}")));
                } else {
                    ui.weak(RichText::new(line).small());
                }
            }
        });

        theme::row(ui, "긴급 차단", |ui| {
            let line = text::lock_line(&status.lock);
            let locked = matches!(status.lock, LockLine::Locked { current: true, .. });
            if locked && current {
                ui.label(
                    RichText::new(line)
                        .color(theme::palette(ui).accent)
                        .strong(),
                );
            } else {
                value(ui, line);
            }
            if locked {
                let enabled = vm.allowed(UserAction::Unlock, now) && vm.dialog().is_none();
                let r = ui.add_enabled(enabled, theme::button(text::UNLOCK_BUTTON));
                frame.probe(Probe::UnlockOpen, &r);
                if r.clicked() {
                    frame.act(UiAction::OpenUnlock);
                }
            }
        });

        theme::row(ui, "연결", |ui| {
            value(ui, text::devices_line(status.devices))
        });
        theme::row(ui, "외부 접속", |ui| {
            value(ui, text::EXTERNAL_ACCESS.to_owned())
        });
        theme::row(ui, "종료 단계", |ui| {
            match status.shutdown {
                Some(m) => value(ui, text::shutdown_meaning(m).to_owned()),
                None => value(ui, text::UNKNOWN.to_owned()),
            };
            value(ui, text::blockers(status.blockers.as_deref()))
        });
        theme::row(ui, "저장 안 된 차단·폐기", |ui| {
            let mut line = text::unsaved_line(&status.unsaved);
            if let Some(age) = age {
                line.push(' ');
                line.push_str(&text::read_age(age));
            }
            value(ui, line)
        });
        theme::row(ui, "저장 중단", |ui| {
            value(
                ui,
                status
                    .saving
                    .map_or(text::UNKNOWN, text::saving_stopped)
                    .to_owned(),
            )
        });
        theme::row(ui, "실행 방식", |ui| {
            value(ui, text::mode(status.mode).to_owned())
        });
    });

    if let Some(record) = model.action(ActionKind::Unlock) {
        theme::section(ui, "마지막 차단 해제 요청", |ui| {
            for line in result_lines(record) {
                ui.label(line);
            }
            earlier_results(ui, model, ActionKind::Unlock, frame);
        });
    }
    // A stop that needs more than the Bridge switch, and the results of the stop requests.
    super::shutdown::recovery(ui, model, now, frame);
    theme::caption(ui, text::DEV_BUILD_NOTE);
}
