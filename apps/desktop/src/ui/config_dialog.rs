//! The dialog of one SSH/DB configuration change (`admin_view::config::ConfigDialog`): what
//! the CLI prints, then each typed confirmation that the CLI asks for. Same keys as every risky
//! dialog: Esc cancels, Enter does nothing, nothing takes the focus. The button is enabled only
//! once every field holds what it must (and, for a dialog with nothing to type, once it has
//! been on screen for `ARM_DELAY`); the view-model checks it all again on the click.
//!
//! **The approval code.** Its field is drawn masked (`password`), and what is typed goes to the
//! view-model in a `Zeroizing` buffer only. Every dialog's fields have ids of their own
//! (`ConfigDialog::serial`), and once the dialog is gone [`forget_fields`] removes egui's state
//! of them (its cursor and **undo history, which keeps copies of the text**). What is left: egui
//! and the platform layers (text layout, accessibility, the input events of the frames in
//! which it was typed) hold copies of the typed text in ordinary buffers that are freed, not
//! wiped, and this crate can't reach them.

use std::time::Instant;

use admin_view::actions::UserAction;
use admin_view::app::AppVm;
use admin_view::config::{ConfigDialog, Expect, Zeroizing};
use admin_view::text;
use eframe::egui::text_edit::TextEditState;
use eframe::egui::{Context, Id, Rect, RichText, ScrollArea, TextEdit};

use super::{Frame, Probe, UiAction, risky, shell, theme};

/// The id of input field `i` of the dialog with this serial.
fn field_id(serial: u64, i: usize) -> Id {
    Id::unique(("config-dialog-field", serial, i))
}

/// The fields of the dialog drawn last: `(serial, number of fields)`.
pub type DrawnFields = Option<(u64, usize)>;

/// After the dialogs of a frame: if the dialog whose fields were drawn is gone (confirmed,
/// cancelled, closed by a stale state or another run) or another one is open, egui's state of
/// its fields is removed, undo history included.
pub fn forget_fields(ctx: &Context, drawn: &mut DrawnFields, open: Option<&ConfigDialog>) {
    let now = open.map(|d| (d.serial(), d.prompts().len()));
    if let Some((serial, count)) = *drawn
        && now.map(|n| n.0) != Some(serial)
    {
        ctx.data_mut(|data| {
            for i in 0..count {
                data.remove::<TextEditState>(field_id(serial, i));
            }
        });
    }
    *drawn = now;
}

pub fn draw(
    ctx: &Context,
    content: Rect,
    vm: &AppVm,
    dialog: &ConfigDialog,
    now: Instant,
    frame: &mut Frame,
) {
    frame.config_drawn = true;
    shell::dialog(ctx, content, "config", dialog.title(), |ui| {
        if risky::escape(ui) {
            frame.act(UiAction::CancelDialog);
        }
        let locked = dialog.loosens() && vm.config_locked();
        // The whole body scrolls inside the dialog; only the buttons stay below it, so that
        // they are in the window even when the warnings and fields are long (a saved login's
        // dialog has two long warnings and three fields) and the window is at its smallest.
        ScrollArea::vertical()
            .max_height((content.height() - 170.0).max(120.0))
            .show(ui, |ui| {
                for line in dialog.warnings() {
                    ui.label(theme::attention(ui, line).strong());
                }
                for line in dialog.lines() {
                    ui.label(line);
                }
                for (i, prompt) in dialog.prompts().iter().enumerate() {
                    ui.label(prompt.label);
                    // The exact words to type, set apart from the prose, right above the field.
                    if let Expect::Exact(word) = &prompt.expect
                        && !word.is_empty()
                    {
                        ui.horizontal(|ui| {
                            ui.label(text::CONFIG_TYPE_EXACT_LABEL);
                            ui.label(RichText::new(word.as_str()).monospace().strong());
                        });
                    }
                    let before = dialog.typed(i);
                    let mut typed = Zeroizing::new(before.to_owned());
                    let width = match prompt.expect {
                        Expect::SixDigits => 80.0,
                        Expect::Exact(_) | Expect::Passphrase | Expect::SiteSecret => 360.0,
                    };
                    let r = ui.add(
                        TextEdit::singleline(&mut *typed)
                            .id(field_id(dialog.serial(), i))
                            .password(prompt.expect.secret())
                            .hint_text(text::CONFIG_TYPE_HINT)
                            .desired_width(width),
                    );
                    if i == 0 {
                        frame.probe(Probe::ConfigInput, &r);
                    }
                    if typed.as_str() != before {
                        frame.act(UiAction::SetConfigTyped(i, typed));
                    }
                }
                if locked {
                    ui.label(theme::attention(ui, text::CONFIG_LOCKED_NOTE).strong());
                }
            });
        theme::caption(ui, text::DIALOG_KEYS);
        ui.horizontal(|ui| {
            let cancel = ui.add(theme::button(text::CANCEL));
            frame.probe(Probe::ConfigCancel, &cancel);
            if risky::clicked(ui, &cancel) {
                frame.act(UiAction::CancelDialog);
            }
            ui.add_space(40.0);
            let enabled = dialog.ready()
                && dialog.armed(now)
                && !locked
                && vm.allowed(UserAction::ConfigChange, now);
            let confirm = ui.add_enabled(enabled, theme::primary(ui, dialog.confirm_label()));
            frame.probe(Probe::ConfigConfirm, &confirm);
            if risky::clicked(ui, &confirm) {
                frame.act(UiAction::ConfirmConfig);
            }
        });
    });
    if !dialog.armed(now) {
        // Draw again when it arms, even without input.
        ctx.request_repaint_after(admin_view::config::ARM_DELAY);
    }
}
