//! The unlock dialog (design section 3.2). It shows the lock number that was on the screen, and
//! sends the epoch of the state that it was opened with (`admin_view::dialog::UnlockDialog`).
//! The checkbox starts off, Cancel comes first, Enter does nothing, Esc cancels, nothing takes
//! the focus. The view-model closes it when the state changes or goes stale.

use std::time::Instant;

use admin_view::actions::UserAction;
use admin_view::app::AppVm;
use admin_view::dialog::UnlockDialog;
use admin_view::text;
use eframe::egui::{Context, Rect};

use super::{Frame, Probe, UiAction, risky, shell, theme};

pub fn draw(
    ctx: &Context,
    content: Rect,
    vm: &AppVm,
    dialog: &UnlockDialog,
    now: Instant,
    frame: &mut Frame,
) {
    shell::dialog(ctx, content, "unlock", text::UNLOCK_TITLE, |ui| {
        if risky::escape(ui) {
            frame.act(UiAction::CancelDialog);
        }
        ui.label(text::unlock_body(dialog.number));
        theme::caption(ui, text::DIALOG_KEYS);
        let (r, changed) = risky::checkbox(ui, dialog.checked(), text::UNLOCK_CHECKBOX);
        frame.probe(Probe::UnlockCheck, &r);
        if let Some(on) = changed {
            frame.act(UiAction::SetUnlockChecked(on));
        }
        ui.horizontal(|ui| {
            let cancel = ui.add(theme::button(text::CANCEL));
            frame.probe(Probe::UnlockCancel, &cancel);
            if risky::clicked(ui, &cancel) {
                frame.act(UiAction::CancelDialog);
            }
            let enabled = dialog.checked() && vm.allowed(UserAction::Unlock, now);
            let confirm = ui.add_enabled(enabled, theme::primary(ui, text::UNLOCK_CONFIRM));
            frame.probe(Probe::UnlockConfirm, &confirm);
            if risky::clicked(ui, &confirm) {
                frame.act(UiAction::ConfirmUnlock);
            }
        });
    });
}
