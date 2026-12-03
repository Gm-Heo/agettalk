//! Pairing (design section 3.4): start, QR with the time left, "휴대폰 응답을 기다리는 중",
//! the code check, approving, the result.
//!
//! - All six shown values (`Shown`) are on the screen while a request can be approved. The
//!   approve button is the view-model's gate (`admin_view::pairing::PairingGate`): off until
//!   the checkbox is ticked **and** 1 s has passed since a frame first drew the values (after
//!   they appeared or changed, or the screen was entered or restored). The
//!   click sends what the gate holds in this frame, which is what this frame drew.
//! - The QR is drawn as shapes ([`super::qr::paint`]), only while the view-model keeps it. Its
//!   content never goes to AccessKit or the clipboard. The SAS is plain text, so a screen
//!   reader reads it.
//! - Esc unticks the checkbox; Enter does nothing; nothing takes the focus.

use std::time::Instant;

use admin_view::actions::UserAction;
use admin_view::text;
use bridge_admin::proto::{PairingPhase, PairingQr, SessionId};
use eframe::egui::{Button, RichText, Ui};

use super::qr::{self, QrModules};
use super::{Frame, Probe, UiAction, earlier_results, result_lines, risky, short_session};
use crate::model::{ActionKind, Model};

/// The QR's modules, made once per payload. Dropped as soon as the view-model has no QR.
#[derive(Default)]
pub struct PairingUi {
    qr: Option<(SessionId, QrModules)>,
}

impl PairingUi {
    /// Drops the QR as soon as the pairing screen is not shown.
    pub fn clear(&mut self) {
        self.qr = None;
    }

    fn modules(&mut self, qr: Option<&PairingQr>) -> Option<&QrModules> {
        let Some(qr) = qr else {
            self.qr = None;
            return None;
        };
        if self.qr.as_ref().map(|(s, _)| *s) != Some(qr.session_id) {
            self.qr = qr
                .payload
                .to_qr_json()
                .ok()
                .and_then(|json| qr::modules(&json))
                .map(|m| (qr.session_id, m));
        }
        self.qr.as_ref().map(|(_, m)| m)
    }
}

fn remaining(ms: Option<u64>) -> String {
    match ms {
        Some(ms) => {
            let s = ms / 1_000;
            format!("남은 시간 {}:{:02} (상태를 읽은 때 기준)", s / 60, s % 60)
        }
        None => format!("남은 시간 {}", text::UNKNOWN),
    }
}

pub fn draw(ui: &mut Ui, state: &mut PairingUi, model: &Model, now: Instant, frame: &mut Frame) {
    let vm = &model.vm;
    let screen = vm.pairing(now);
    let phase = screen.phase.map(|(_, p)| p);
    let active = matches!(
        phase,
        Some(
            PairingPhase::Open
                | PairingPhase::AwaitingReveal
                | PairingPhase::Pending
                | PairingPhase::Approving
        )
    );

    ui.horizontal(|ui| {
        let start = vm.allowed(UserAction::PairingStart, now) && !active;
        if ui.add_enabled(start, Button::new("페어링 시작")).clicked() {
            frame.act(UiAction::StartPairing);
        }
        let cancellable = matches!(
            phase,
            Some(PairingPhase::Open | PairingPhase::AwaitingReveal | PairingPhase::Pending)
        );
        let cancel = vm.allowed(UserAction::PairingCancel, now) && cancellable;
        if ui.add_enabled(cancel, Button::new("페어링 취소")).clicked() {
            frame.act(UiAction::CancelPairing);
        }
    });

    match screen.phase {
        Some((session, phase)) => {
            ui.label(format!(
                "페어링 요청   세션 {} · {} · {}",
                short_session(session),
                text::pairing_phase(phase),
                remaining(screen.remaining_ms)
            ));
        }
        None => {
            ui.label("진행 중인 페어링 없음");
        }
    }
    if let Some(why) = screen.last_clear {
        ui.weak(text::clear_reason(why));
    }

    // QR: only in `open`, only while the view-model keeps it.
    let modules = state.modules(screen.qr);
    if phase == Some(PairingPhase::Open) {
        match modules {
            Some(modules) => {
                ui.horizontal(|ui| {
                    qr::paint(ui, modules, 220.0);
                    ui.label("휴대폰의 AGETTALK 앱으로 이 QR을 읽으세요.");
                });
            }
            None => {
                ui.horizontal(|ui| {
                    ui.label("QR을 불러오는 중…");
                    if ui.button("QR 다시 불러오기").clicked() {
                        frame.act(UiAction::QrAgain);
                    }
                });
            }
        }
    }
    if phase == Some(PairingPhase::AwaitingReveal) {
        ui.label(text::WAITING_FOR_PHONE);
    }

    if let Some(shown) = screen.shown {
        // The approval delay starts with the first frame that draws these values.
        frame.pairing_drawn = true;
        if risky::escape(ui) && screen.checked {
            frame.act(UiAction::SetPairingChecked(false));
        }
        ui.separator();
        ui.label(format!("세션 ID: {}", shown.session_id));
        ui.label(format!("요청 ID: {}", shown.pairing_id));
        ui.label(text::PHONE_NAME_LABEL);
        ui.label(
            RichText::new(text::quoted_name(&text::safe_name(
                shown.device_name.as_str(),
            )))
            .strong(),
        );
        ui.label(format!("플랫폼: {}", text::platform(shown.platform)));
        ui.label(text::fingerprint_line(Some(
            shown.device_spki_fingerprint.as_str(),
        )));
        ui.horizontal(|ui| {
            let sas = shown.sas.expose();
            let (a, b) = sas.split_at(sas.len() / 2);
            ui.label(
                RichText::new(format!("{a} {b}"))
                    .size(36.0)
                    .monospace()
                    .strong(),
            );
            ui.vertical(|ui| {
                for step in text::PAIRING_STEPS {
                    ui.label(step);
                }
            });
        });
        ui.label(RichText::new(text::PAIRING_WARNING).strong());
        let (r, changed) = risky::checkbox(ui, screen.checked, text::PAIRING_CHECKBOX);
        frame.probe(Probe::PairingCheck, &r);
        if let Some(on) = changed {
            frame.act(UiAction::SetPairingChecked(on));
        }
        ui.weak(text::DIALOG_KEYS);
        ui.horizontal(|ui| {
            let reject = ui.add_enabled(
                vm.allowed(UserAction::PairingReject, now),
                Button::new("거절"),
            );
            frame.probe(Probe::PairingReject, &reject);
            if risky::clicked(ui, &reject) {
                frame.act(UiAction::RejectPairing);
            }
            ui.add_space(40.0);
            let approve = ui.add_enabled(screen.approve_enabled, Button::new("승인"));
            frame.probe(Probe::PairingApprove, &approve);
            if risky::clicked(ui, &approve) {
                frame.act(UiAction::ApprovePairing);
            }
        });
    }

    if let Some(record) = model.action(ActionKind::Pairing) {
        ui.separator();
        ui.strong("마지막 페어링 요청");
        for line in result_lines(record) {
            ui.label(line);
        }
        earlier_results(ui, model, ActionKind::Pairing, frame);
    }
}
