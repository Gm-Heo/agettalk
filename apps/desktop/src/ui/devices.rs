//! The device list (design section 3.3): 50 per page, read again from the start whenever
//! `devicesRevision` changes ([`crate::model::Model::reads`]). The phone's name is on its own
//! line, quoted, checked again, and marked as unconfirmed. "폐기…" opens the dialog of
//! [`super::revoke`], bound to the device's full ID.

use std::time::Instant;

use admin_view::actions::UserAction;
use admin_view::text;
use eframe::egui::{Button, RichText, Ui};

use super::{Frame, Probe, UiAction, earlier_results, result_lines};
use crate::model::{ActionKind, DevicesError, Model};

pub fn draw(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    let vm = &model.vm;
    let list = &model.devices;
    ui.weak(text::DEVICES_NOTE);
    if let Some(record) = model.action(ActionKind::Revoke) {
        ui.strong("마지막 폐기 요청");
        for line in result_lines(record) {
            ui.label(line);
        }
        earlier_results(ui, model, ActionKind::Revoke, frame);
        ui.separator();
    }
    match &list.error {
        Some(DevicesError::Read(e)) => {
            ui.label(text::read_error("기기 목록", e));
        }
        Some(DevicesError::NoAnswer) => {
            ui.label("기기 목록의 응답을 받지 못했습니다. 다시 읽으세요.");
        }
        Some(DevicesError::OutOfOrder) => {
            ui.label(text::DEVICES_OUT_OF_ORDER);
        }
        None => {}
    }
    if let Some(warning) = text::devices_omitted(list.omitted) {
        ui.label(RichText::new(warning).strong());
    }
    if list.waiting.is_some() {
        ui.label(text::DEVICES_LOADING);
    }

    let can_revoke = vm.allowed(UserAction::Revoke, now) && vm.dialog().is_none();
    for (i, device) in list.items.iter().enumerate() {
        ui.separator();
        ui.label(text::PHONE_NAME_LABEL);
        ui.label(
            RichText::new(text::device_name(device.name.as_ref().map(|n| n.as_str()))).strong(),
        );
        let id = device.device_id.to_string();
        ui.label(format!(
            "ID {} · {} · 일련번호 {}",
            text::short_id(&id),
            text::platform_label(&device.platform),
            device.serial.as_ref().map_or(text::UNKNOWN, |s| s.as_str()),
        ));
        ui.label(text::fingerprint_line(
            device.device_spki_fingerprint.as_ref().map(|f| f.as_str()),
        ));
        ui.label(text::times(device));
        ui.label(text::revocation(&device.revocation));
        ui.label(format!(
            "{} · {}",
            text::permissions(device),
            text::connections(device)
        ));
        if let Some(hidden) = text::hidden(&device.hidden) {
            ui.label(RichText::new(hidden).strong());
        }
        let r = ui.add_enabled(can_revoke, Button::new(text::REVOKE_BUTTON));
        if i == 0 {
            frame.probe(Probe::RevokeOpen, &r);
        }
        if r.clicked() {
            // The fingerprint from the list, or "알 수 없음" in the dialog.
            frame.act(UiAction::OpenRevoke {
                device_id: device.device_id,
                fingerprint: device
                    .device_spki_fingerprint
                    .as_ref()
                    .map(|f| f.as_str().to_owned()),
            });
        }
    }
    ui.separator();
    ui.horizontal(|ui| {
        let idle = list.waiting.is_none();
        if list.next_after.is_some() {
            if ui
                .add_enabled(idle, Button::new(text::DEVICES_MORE))
                .clicked()
            {
                frame.act(UiAction::DevicesMore);
            }
        } else if list.revision.is_some() {
            ui.label(text::DEVICES_END);
        }
        if ui
            .add_enabled(idle, Button::new(text::DEVICES_RELOAD))
            .clicked()
        {
            frame.act(UiAction::DevicesReload);
        }
    });
}
