//! The device list (design section 3.3): 50 per page, read again from the start whenever
//! `devicesRevision` changes ([`crate::model::Model::reads`]). The phone's name is on its own
//! line, quoted, checked again, and marked as unconfirmed. "폐기…" opens the dialog of
//! [`super::revoke`], bound to the device's full ID.

use std::time::Instant;

use admin_view::actions::UserAction;
use admin_view::config::{ConfigScreen, ConfigTarget};
use admin_view::text;
use bridge_admin::proto::{GrantablePermission, Permission};
use eframe::egui::{RichText, Ui};

use super::{Frame, Probe, UiAction, earlier_results, result_lines, theme};
use crate::model::{ActionKind, DevicesError, Model};

pub fn draw(ui: &mut Ui, model: &Model, now: Instant, frame: &mut Frame) {
    let vm = &model.vm;
    let list = &model.devices;
    theme::caption(ui, text::DEVICES_NOTE);
    ui.add_space(4.0);
    if let Some(record) = model.action(ActionKind::Revoke) {
        theme::section(ui, "마지막 폐기 요청", |ui| {
            for line in result_lines(record) {
                ui.label(line);
            }
            earlier_results(ui, model, ActionKind::Revoke, frame);
        });
    }
    let error = match &list.error {
        Some(DevicesError::Read(e)) => Some(text::read_error("기기 목록", e)),
        Some(DevicesError::NoAnswer) => {
            Some("기기 목록의 응답을 받지 못했습니다. 다시 읽으세요.".to_owned())
        }
        Some(DevicesError::OutOfOrder) => Some(text::DEVICES_OUT_OF_ORDER.to_owned()),
        None => None,
    };
    let omitted = text::devices_omitted(list.omitted);
    if error.is_some() || omitted.is_some() || list.waiting.is_some() {
        theme::card(ui, |ui| {
            if let Some(error) = error {
                ui.label(theme::attention(ui, error));
            }
            if let Some(warning) = omitted {
                ui.label(theme::attention(ui, warning));
            }
            if list.waiting.is_some() {
                ui.weak(text::DEVICES_LOADING);
            }
        });
    }

    let can_revoke = vm.allowed(UserAction::Revoke, now) && vm.dialog().is_none();
    // Taking room.create may be sent again after an unclear answer; giving it may not.
    let can_permission = |loosens| {
        vm.allowed(UserAction::ConfigChange, now)
            && vm.dialog().is_none()
            && !model.config_blocks(ConfigScreen::DevicePermissions, loosens)
    };
    if let Some(record) = model.action(ActionKind::Config(ConfigScreen::DevicePermissions)) {
        theme::section(ui, "마지막 권한 변경 요청", |ui| {
            for line in result_lines(record) {
                ui.label(line);
            }
        });
    }
    // The whole list was read and has nothing: say so, over the stippled backdrop (never
    // under a dialog).
    if list.items.is_empty()
        && list.waiting.is_none()
        && list.error.is_none()
        && list.revision.is_some()
        && list.next_after.is_none()
    {
        theme::empty_state(ui, text::DEVICES_EMPTY, vm.dialog().is_none());
    }
    for (i, device) in list.items.iter().enumerate() {
        theme::card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            theme::caption(ui, text::PHONE_NAME_LABEL);
            ui.label(
                RichText::new(text::device_name(device.name.as_ref().map(|n| n.as_str())))
                    .size(16.0)
                    .strong(),
            );
            let id = device.device_id.to_string();
            ui.label(format!(
                "ID {} · {} · 일련번호 {}",
                text::short_id(&id),
                text::platform_label(&device.platform),
                device.serial.as_ref().map_or(text::UNKNOWN, |s| s.as_str()),
            ));
            ui.label(
                RichText::new(text::fingerprint_line(
                    device.device_spki_fingerprint.as_ref().map(|f| f.as_str()),
                ))
                .monospace()
                .small(),
            );
            ui.weak(text::times(device));
            ui.weak(text::revocation(&device.revocation));
            ui.weak(format!(
                "{} · {} · {}",
                text::permissions(device),
                text::connections(device),
                text::last_seen(device)
            ));
            if let Some(hidden) = text::hidden(&device.hidden) {
                ui.label(theme::attention(ui, hidden));
            }
            let room_create = device
                .permissions
                .as_slice()
                .iter()
                .any(|p| p.known() == Some(Permission::RoomCreate));
            ui.weak(text::room_create_line(room_create));
            let browser_cred = device
                .permissions
                .as_slice()
                .iter()
                .any(|p| p.known() == Some(Permission::BrowserCredential));
            ui.weak(text::browser_credential_line(browser_cred));
            // Its newest change isn't known to be on disk: the permission may come back at
            // the next start, so taking it is offered again.
            let unclear = model.permission_unclear(device.device_id, list.instance);
            if unclear {
                ui.label(theme::attention(ui, text::PERMISSION_UNCLEAR).strong());
            }
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let r = ui.add_enabled(can_revoke, theme::danger(ui, text::REVOKE_BUTTON));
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
                // Give or take room.create: its own dialog, bound to this ID and this run.
                // Giving is refused during the emergency lock.
                if let Some(target) = ConfigTarget::permission_set(
                    device,
                    GrantablePermission::RoomCreate,
                    !room_create,
                    list.instance,
                ) {
                    let label = if room_create {
                        "방 만들기 권한 빼기…"
                    } else {
                        "방 만들기 권한 주기…"
                    };
                    let allowed =
                        can_permission(!room_create) && (room_create || !vm.config_locked());
                    if ui.add_enabled(allowed, theme::button(label)).clicked() {
                        frame.act(UiAction::OpenConfig(Box::new(target)));
                    }
                }
                if unclear
                    && !room_create
                    && let Some(target) = ConfigTarget::permission_set(
                        device,
                        GrantablePermission::RoomCreate,
                        false,
                        list.instance,
                    )
                    && ui
                        .add_enabled(
                            can_permission(false),
                            theme::button(text::PERMISSION_REMOVE_AGAIN),
                        )
                        .clicked()
                {
                    frame.act(UiAction::OpenConfig(Box::new(target)));
                }
                // Give or take browser.credential (step 5): the same dialog, its own words.
                if let Some(target) = ConfigTarget::permission_set(
                    device,
                    GrantablePermission::BrowserCredential,
                    !browser_cred,
                    list.instance,
                ) {
                    let label = if browser_cred {
                        "로그인 승인 권한 빼기…"
                    } else {
                        "로그인 승인 권한 주기…"
                    };
                    let allowed =
                        can_permission(!browser_cred) && (browser_cred || !vm.config_locked());
                    if ui.add_enabled(allowed, theme::button(label)).clicked() {
                        frame.act(UiAction::OpenConfig(Box::new(target)));
                    }
                }
            });
        });
    }
    ui.horizontal(|ui| {
        let idle = list.waiting.is_none();
        if list.next_after.is_some() {
            if ui
                .add_enabled(idle, theme::button(text::DEVICES_MORE))
                .clicked()
            {
                frame.act(UiAction::DevicesMore);
            }
        } else if list.revision.is_some() {
            ui.weak(text::DEVICES_END);
        }
        if ui
            .add_enabled(idle, theme::button(text::DEVICES_RELOAD))
            .clicked()
        {
            frame.act(UiAction::DevicesReload);
        }
    });
}
