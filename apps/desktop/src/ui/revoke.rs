//! The revoke dialog (design section 3.3): bound to the full device ID, not to a row, with the
//! fingerprint where one is known. Same keys as every risky dialog.

use std::time::Instant;

use admin_view::actions::UserAction;
use admin_view::app::AppVm;
use admin_view::dialog::RevokeDialog;
use admin_view::text;
use eframe::egui::{Context, Rect, RichText};

use super::{Frame, Probe, UiAction, risky, shell, theme};

pub fn draw(
    ctx: &Context,
    content: Rect,
    vm: &AppVm,
    dialog: &RevokeDialog,
    now: Instant,
    frame: &mut Frame,
) {
    shell::dialog(ctx, content, "revoke", text::REVOKE_TITLE, |ui| {
        if risky::escape(ui) {
            frame.act(UiAction::CancelDialog);
        }
        ui.label(text::REVOKE_BODY);
        ui.label(RichText::new(format!("기기 ID: {}", dialog.device_id)).monospace());
        ui.label(text::fingerprint_line(dialog.fingerprint.as_deref()));
        theme::caption(ui, text::DIALOG_KEYS);
        ui.horizontal(|ui| {
            let cancel = ui.add(theme::button(text::CANCEL));
            frame.probe(Probe::RevokeCancel, &cancel);
            if risky::clicked(ui, &cancel) {
                frame.act(UiAction::CancelDialog);
            }
            let enabled = vm.allowed(UserAction::Revoke, now);
            let confirm = ui.add_enabled(enabled, theme::danger(ui, text::REVOKE_CONFIRM));
            frame.probe(Probe::RevokeConfirm, &confirm);
            if risky::clicked(ui, &confirm) {
                frame.act(UiAction::ConfirmRevoke);
            }
        });
    });
}
